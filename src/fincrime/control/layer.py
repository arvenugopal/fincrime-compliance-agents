"""Shared control layer: hash-chained audit, budgets, identity/allow-lists, and kill switch."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

import yaml

from fincrime.models import AgentName, utc_now_iso

GENESIS_HASH = "0" * 64


class ControlViolationError(PermissionError):
    """Raised on unauthorized tool call, tenant violation, or missing human approval."""


class BudgetExceededError(RuntimeError):
    """Raised when an agent breaches its token or USD budget ceiling."""


class KillSwitchEngagedError(RuntimeError):
    """Raised immediately when the emergency kill switch is engaged."""


def _sha256_canonical(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class AuditLog:
    """Append-only SHA-256 hash-chained JSONL audit log of every tool call and decision."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._seq = 0
        self._prev_hash = GENESIS_HASH
        if self.path.exists():
            lines = [ln for ln in self.path.read_text(encoding="utf-8").splitlines() if ln]
            if lines:
                last = json.loads(lines[-1])
                self._seq = int(last["seq"])
                self._prev_hash = str(last["entry_hash"])

    def record(
        self,
        *,
        case_id: str,
        agent: str,
        actor: str,
        tenant_id: str,
        event_type: str,
        action: str,
        decision: str,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self._seq += 1
        body: dict[str, Any] = {
            "seq": self._seq,
            "timestamp": utc_now_iso(),
            "case_id": case_id,
            "agent": agent,
            "actor": actor,
            "tenant_id": tenant_id,
            "event_type": event_type,
            "action": action,
            "decision": decision,
            "details": details or {},
            "prev_hash": self._prev_hash,
        }
        entry = {**body, "entry_hash": _sha256_canonical(body)}
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
        self._prev_hash = entry["entry_hash"]
        return entry

    @staticmethod
    def verify_chain(path: Path) -> tuple[bool, str | None]:
        if not path.exists():
            return False, f"Audit log not found: {path}"
        expected_prev = GENESIS_HASH
        expected_seq = 1
        for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if not raw.strip():
                continue
            data = json.loads(raw)
            if data.get("seq") != expected_seq:
                return False, f"Line {line_no}: seq mismatch"
            if data.get("prev_hash") != expected_prev:
                return False, f"Line {line_no}: prev_hash mismatch"
            stored = data.pop("entry_hash", None)
            if stored != _sha256_canonical(data):
                return False, f"Line {line_no}: entry_hash mismatch (tampered)"
            expected_prev = stored
            expected_seq += 1
        return True, None


class BudgetTracker:
    """Enforces per-agent token and USD hard caps."""

    def __init__(self, path: Path, audit: AuditLog | None = None) -> None:
        raw: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        self.agent_limits: dict[str, dict[str, Any]] = raw.get("agent_limits", {})
        self.pricing: dict[str, dict[str, float]] = raw.get("model_pricing_per_1k", {})
        self.audit = audit
        self._tokens: dict[str, int] = {}
        self._cost: dict[str, float] = {}

    def charge(
        self,
        *,
        case_id: str,
        agent: AgentName,
        tenant_id: str,
        model_id: str,
        prompt_tokens: int,
        completion_tokens: int,
    ) -> float:
        price = self.pricing.get(model_id) or self.pricing.get(
            "default", {"prompt": 0.003, "completion": 0.015}
        )
        cost = round(
            (prompt_tokens / 1000.0) * float(price["prompt"])
            + (completion_tokens / 1000.0) * float(price["completion"]),
            6,
        )
        tok_after = self._tokens.get(agent, 0) + prompt_tokens + completion_tokens
        cost_after = round(self._cost.get(agent, 0.0) + cost, 6)
        cap = self.agent_limits.get(agent, {})
        max_tok = int(cap.get("max_tokens", 20000))
        max_cost = float(cap.get("max_cost_usd", 0.50))

        if tok_after > max_tok or cost_after > max_cost:
            if self.audit:
                self.audit.record(
                    case_id=case_id,
                    agent=agent,
                    actor=f"svc-{agent}",
                    tenant_id=tenant_id,
                    event_type="budget",
                    action="llm.charge",
                    decision="halt",
                    details={"tok_after": tok_after, "cost_after": cost_after},
                )
            raise BudgetExceededError(
                f"Budget exceeded for {agent}: {tok_after}/{max_tok} tok, ${cost_after}/${max_cost}"
            )
        self._tokens[agent] = tok_after
        self._cost[agent] = cost_after
        return cost


class KillSwitch:
    """Emergency stop checked at every node and tool invocation."""

    def __init__(self, switch_file: Path, env_flag: bool = False) -> None:
        self.switch_file = switch_file
        self.env_flag = env_flag

    def assert_active(self, component: str) -> None:
        env_on = self.env_flag or os.environ.get("FINCRIME_KILL_SWITCH", "0").strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
        }
        if env_on:
            raise KillSwitchEngagedError(f"Kill switch engaged (env) at {component}")
        if self.switch_file.exists():
            raise KillSwitchEngagedError(f"Kill switch engaged (file) at {component}")

    def engage(self, reason: str, actor: str) -> None:
        self.switch_file.parent.mkdir(parents=True, exist_ok=True)
        self.switch_file.write_text(
            json.dumps({"reason": reason, "actor": actor, "timestamp": utc_now_iso()}) + "\n",
            encoding="utf-8",
        )

    def clear(self) -> None:
        if self.switch_file.exists():
            self.switch_file.unlink()


class ControlLayer:
    """Default-deny agent identity, tool allow-list, tenant isolation, and human approval gate."""

    def __init__(
        self,
        *,
        permissions_path: Path,
        budgets_path: Path,
        audit: AuditLog,
        kill_switch: KillSwitch,
    ) -> None:
        raw: dict[str, Any] = yaml.safe_load(permissions_path.read_text(encoding="utf-8")) or {}
        self.agents: dict[str, dict[str, Any]] = raw.get("agents", {})
        self.analysts: dict[str, dict[str, Any]] = raw.get("analysts", {})
        self.audit = audit
        self.kill_switch = kill_switch
        self.budget = BudgetTracker(budgets_path, audit=audit)

    def authorize_tool(
        self,
        *,
        case_id: str,
        agent: AgentName,
        tenant_id: str,
        tool_name: str,
    ) -> None:
        self.kill_switch.assert_active(f"{agent}:{tool_name}")
        cfg = self.agents.get(agent)
        if not cfg:
            raise ControlViolationError(f"Unknown agent identity: {agent}")
        if tenant_id not in cfg.get("allowed_tenants", []):
            self.audit.record(
                case_id=case_id,
                agent=agent,
                actor=str(cfg["service_account"]),
                tenant_id=tenant_id,
                event_type="tool_auth",
                action=tool_name,
                decision="deny",
                details={"reason": "tenant_not_allowed"},
            )
            raise ControlViolationError(f"Agent {agent} denied tenant {tenant_id}")
        if tool_name not in cfg.get("allowed_tools", []):
            self.audit.record(
                case_id=case_id,
                agent=agent,
                actor=str(cfg["service_account"]),
                tenant_id=tenant_id,
                event_type="tool_auth",
                action=tool_name,
                decision="deny",
                details={"reason": "tool_not_allowlisted"},
            )
            raise ControlViolationError(f"Agent {agent} denied tool {tool_name}")
        self.audit.record(
            case_id=case_id,
            agent=agent,
            actor=str(cfg["service_account"]),
            tenant_id=tenant_id,
            event_type="tool_auth",
            action=tool_name,
            decision="allow",
        )

    def authorize_analyst_decision(
        self,
        *,
        case_id: str,
        agent: str,
        analyst_id: str,
        tenant_id: str,
        decision: str,
    ) -> None:
        analyst = self.analysts.get(analyst_id)
        if not analyst:
            raise ControlViolationError(f"Unknown analyst: {analyst_id}")
        if tenant_id not in analyst.get("tenants", []):
            self.audit.record(
                case_id=case_id,
                agent=agent,
                actor=analyst_id,
                tenant_id=tenant_id,
                event_type="human_decision",
                action=decision,
                decision="deny",
                details={"reason": "cross_tenant_analyst_denied"},
            )
            raise ControlViolationError(f"Analyst {analyst_id} denied tenant {tenant_id}")
        if "approver" not in analyst.get("roles", []):
            self.audit.record(
                case_id=case_id,
                agent=agent,
                actor=analyst_id,
                tenant_id=tenant_id,
                event_type="human_decision",
                action=decision,
                decision="deny",
                details={"reason": "missing_approver_role"},
            )
            raise ControlViolationError(f"Analyst {analyst_id} lacks approver role")
        self.audit.record(
            case_id=case_id,
            agent=agent,
            actor=analyst_id,
            tenant_id=tenant_id,
            event_type="human_decision",
            action=decision,
            decision="allow",
        )
