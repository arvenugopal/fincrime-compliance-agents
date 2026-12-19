"""Runtime configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

RunMode = Literal["local", "bedrock"]
TenantId = Literal["sg-bank", "my-bank"]


@dataclass(frozen=True)
class Settings:
    repo_root: Path
    state_dir: Path
    mode: RunMode
    aws_region: str
    bedrock_model_id: str
    guardrail_id: str
    guardrail_version: str
    kill_switch_env: bool
    permissions_path: Path
    budgets_path: Path
    eval_thresholds_path: Path
    policies_dir: Path
    oscal_path: Path
    opensanctions_path: Path
    kyc_samples_dir: Path
    soc2_samples_dir: Path
    evals_dir: Path

    @property
    def db_path(self) -> Path:
        return self.state_dir / "cases.sqlite"

    @property
    def audit_log_path(self) -> Path:
        return self.state_dir / "audit.jsonl"

    @property
    def kill_switch_file(self) -> Path:
        return self.state_dir / "KILL_SWITCH"

    @classmethod
    def from_env(
        cls,
        repo_root: Path | None = None,
        *,
        state_dir: Path | None = None,
        mode: RunMode | None = None,
    ) -> Settings:
        root = (repo_root or Path.cwd()).resolve()
        s_dir = (state_dir or (root / os.environ.get("FINCRIME_STATE_DIR", ".fincrime"))).resolve()
        raw_mode = (mode or os.environ.get("FINCRIME_MODE", "local")).strip().lower()
        resolved_mode: RunMode = "bedrock" if raw_mode == "bedrock" else "local"
        kill_raw = os.environ.get("FINCRIME_KILL_SWITCH", "0").strip().lower()
        return cls(
            repo_root=root,
            state_dir=s_dir,
            mode=resolved_mode,
            aws_region=os.environ.get("AWS_REGION", "ap-southeast-1"),
            bedrock_model_id=os.environ.get(
                "BEDROCK_MODEL_ID", "anthropic.claude-3-5-sonnet-20241022-v2:0"
            ),
            guardrail_id=os.environ.get("BEDROCK_GUARDRAIL_ID", ""),
            guardrail_version=os.environ.get("BEDROCK_GUARDRAIL_VERSION", ""),
            kill_switch_env=kill_raw in {"1", "true", "yes", "on"},
            permissions_path=root / "config" / "permissions.yaml",
            budgets_path=root / "config" / "budgets.yaml",
            eval_thresholds_path=root / "config" / "eval_thresholds.yaml",
            policies_dir=root / "data" / "policies",
            oscal_path=root / "data" / "oscal" / "mas_trm_nist_oscal.json",
            opensanctions_path=root / "data" / "opensanctions" / "sample_entities.json",
            kyc_samples_dir=root / "data" / "kyc_samples",
            soc2_samples_dir=root / "data" / "soc2_samples",
            evals_dir=root / "evals",
        )
