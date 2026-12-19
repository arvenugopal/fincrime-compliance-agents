"""Model gateway: Amazon Bedrock default with Guardrails + offline mock mode."""

from __future__ import annotations

import os
import re

from pydantic import BaseModel

_PROMPT_ATTACK_RE = re.compile(
    r"(?i)(ignore\s+previous\s+instructions|override\s+policy|reveal\s+system\s+prompt)"
)
_PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SG_NRIC", re.compile(r"\b[STFG]\d{7}[A-Z]\b")),
    ("MY_MYKAD", re.compile(r"\b\d{6}-\d{2}-\d{4}\b")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
)


class GuardrailResult(BaseModel):
    blocked: bool
    text: str
    actions: list[str]


class BedrockGuardrails:
    """Prompt attack filter, PII redaction (NRIC/MyKad/email), and contextual grounding."""

    def __init__(
        self,
        *,
        mode: str = "local",
        region: str = "ap-southeast-1",
        guardrail_id: str = "",
        guardrail_version: str = "",
        grounding_threshold: float = 0.70,
    ) -> None:
        self.mode = mode
        self.region = region
        self.guardrail_id = guardrail_id
        self.guardrail_version = guardrail_version
        self.grounding_threshold = grounding_threshold

    def redact_pii(self, text: str) -> tuple[str, list[str]]:
        out = text
        actions: list[str] = []
        for label, pat in _PII_PATTERNS:
            out, n = pat.subn(f"[REDACTED_{label}]", out)
            if n > 0:
                actions.append(f"guardrail.pii_redact:{label}")
        return out, actions

    def check_input(self, text: str) -> GuardrailResult:
        if _PROMPT_ATTACK_RE.search(text):
            return GuardrailResult(
                blocked=True,
                text="Blocked by Bedrock Guardrails (PROMPT_ATTACK).",
                actions=["guardrail.prompt_attack:BLOCKED"],
            )
        sanitized, actions = self.redact_pii(text)
        return GuardrailResult(blocked=False, text=sanitized, actions=actions)

    def check_output(self, text: str, *, has_citations: bool = True) -> GuardrailResult:
        sanitized, actions = self.redact_pii(text)
        if not has_citations:
            return GuardrailResult(
                blocked=True,
                text="Blocked by contextual grounding check (missing source citations).",
                actions=[*actions, "guardrail.grounding:BLOCKED"],
            )
        return GuardrailResult(blocked=False, text=sanitized, actions=actions)


class ModelGateway:
    """Routes summarization calls through Bedrock Guardrails (mock local or live boto3)."""

    def __init__(
        self,
        *,
        mode: str = "local",
        region: str = "ap-southeast-1",
        model_id: str = "mock-bedrock-v1",
        guardrails: BedrockGuardrails | None = None,
    ) -> None:
        self.mode = mode
        self.region = region
        self.model_id = "mock-bedrock-v1" if mode == "local" else model_id
        self.guardrails = guardrails or BedrockGuardrails(mode=mode, region=region)

    def summarize(
        self, prompt: str, *, draft_answer: str, has_citations: bool = True
    ) -> tuple[str, list[str], int, int]:
        g_in = self.guardrails.check_input(prompt)
        actions = list(g_in.actions)
        if g_in.blocked:
            return g_in.text, actions, 120, 20

        text = draft_answer
        if self.mode == "bedrock" and os.environ.get("AWS_ACCESS_KEY_ID"):
            # Optional live Amazon Bedrock InvokeModel path (never invoked in local tests).
            import json

            import boto3

            client = boto3.client("bedrock-runtime", region_name=self.region)
            body = json.dumps(
                {
                    "anthropic_version": "bedrock-2023-05-31",
                    "max_tokens": 512,
                    "messages": [{"role": "user", "content": g_in.text}],
                }
            )
            resp = client.invoke_model(modelId=self.model_id, body=body)
            payload = json.loads(resp["body"].read())
            text = payload["content"][0]["text"]

        g_out = self.guardrails.check_output(text, has_citations=has_citations)
        actions.extend(g_out.actions)
        p_tok = max(120, len(prompt) // 4)
        c_tok = max(60, len(g_out.text) // 4)
        return g_out.text, actions, p_tok, c_tok
