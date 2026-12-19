"""Agent 1: LangGraph AML Alert Triage Agent with mandatory human approval for STR/closure."""

from __future__ import annotations

import uuid
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from fincrime.control.layer import ControlLayer
from fincrime.llm.gateway import ModelGateway
from fincrime.models import AMLAction, AMLAlertInput, AMLCaseOutput
from fincrime.rag.store import PermissionAwareRAG
from fincrime.screening.opensanctions import OpenSanctionsScreener

_HIGH_RISK_COUNTRIES = frozenset({"kp", "ir", "sy", "ru", "vg", "ky", "mm"})


class AMLState(TypedDict, total=False):
    case_id: str
    alert: dict[str, Any]
    profile: dict[str, Any]
    txn_stats: dict[str, Any]
    screening_hits: list[dict[str, Any]]
    adverse_media: list[str]
    risk_score: int
    recommended_action: str
    evidence: list[str]
    citations: list[dict[str, Any]]
    output: dict[str, Any]


class AMLTriageAgent:
    """Triages synthetic transaction-monitoring alerts behind ControlLayer and RAG."""

    agent_name = "aml_triage"

    def __init__(
        self,
        *,
        control: ControlLayer,
        rag: PermissionAwareRAG,
        screener: OpenSanctionsScreener,
        gateway: ModelGateway,
    ) -> None:
        self.control = control
        self.rag = rag
        self.screener = screener
        self.gateway = gateway
        self._graph = self._compile()

    def _compile(self) -> Any:
        def gather_profile(state: AMLState) -> dict[str, Any]:
            alert = AMLAlertInput.model_validate(state["alert"])
            self.control.authorize_tool(
                case_id=state["case_id"],
                agent="aml_triage",
                tenant_id=alert.tenant_id,
                tool_name="get_customer_profile",
            )
            return {
                "profile": {
                    "customer_id": alert.customer_id,
                    "country": alert.customer_country.lower(),
                    "expected_monthly_volume_sgd": alert.expected_monthly_volume_sgd,
                }
            }

        def analyze_transactions(state: AMLState) -> dict[str, Any]:
            alert = AMLAlertInput.model_validate(state["alert"])
            self.control.authorize_tool(
                case_id=state["case_id"],
                agent="aml_triage",
                tenant_id=alert.tenant_id,
                tool_name="get_transaction_history",
            )
            total_amt = sum(float(t.get("amount_sgd", 0.0)) for t in alert.transactions)
            near_threshold = sum(
                1 for t in alert.transactions if 9000.0 <= float(t.get("amount_sgd", 0.0)) < 20000.0
            )
            high_risk_dest = sum(
                1
                for t in alert.transactions
                if str(t.get("counterparty_country", "")).lower() in _HIGH_RISK_COUNTRIES
            )
            rapid_out = sum(1 for t in alert.transactions if t.get("rapid_pass_through"))
            ratio = total_amt / max(alert.expected_monthly_volume_sgd, 1.0)
            return {
                "txn_stats": {
                    "total_sgd": round(total_amt, 2),
                    "count": len(alert.transactions),
                    "near_threshold_count": near_threshold,
                    "high_risk_dest_count": high_risk_dest,
                    "rapid_pass_through_count": rapid_out,
                    "volume_ratio": round(ratio, 2),
                }
            }

        def screen_and_media(state: AMLState) -> dict[str, Any]:
            alert = AMLAlertInput.model_validate(state["alert"])
            self.control.authorize_tool(
                case_id=state["case_id"],
                agent="aml_triage",
                tenant_id=alert.tenant_id,
                tool_name="screen_opensanctions",
            )
            hits = self.screener.screen(alert.customer_name, aliases=alert.aliases)

            self.control.authorize_tool(
                case_id=state["case_id"],
                agent="aml_triage",
                tenant_id=alert.tenant_id,
                tool_name="search_adverse_media",
            )
            return {
                "screening_hits": [h.model_dump() for h in hits],
                "adverse_media": list(alert.adverse_media_hits),
            }

        def score_and_synthesize(state: AMLState) -> dict[str, Any]:
            alert = AMLAlertInput.model_validate(state["alert"])
            stats = state["txn_stats"]
            hits = state["screening_hits"]
            media = state["adverse_media"]

            score = 0
            evidence: list[str] = []

            has_sanction = any("sanction" in h.get("topics", []) for h in hits)
            has_pep = any("role.pep" in h.get("topics", []) for h in hits)

            if has_sanction:
                score += 65
                evidence.append(
                    f"OpenSanctions sanctions match: {hits[0]['caption']} ({hits[0]['program']})"
                )
            elif has_pep:
                score += 35
                evidence.append(
                    f"OpenSanctions PEP match: {hits[0]['caption']} ({hits[0]['program']})"
                )

            if stats["near_threshold_count"] >= 3:
                score += 35
                evidence.append(
                    f"Structuring pattern: {stats['near_threshold_count']} transactions near threshold."
                )
            if stats["rapid_pass_through_count"] >= 1:
                score += 25
                evidence.append(
                    f"Rapid pass-through layering observed ({stats['rapid_pass_through_count']} txns)."
                )
            if stats["high_risk_dest_count"] >= 1:
                score += 20
                evidence.append(
                    f"High-risk jurisdiction corridor ({stats['high_risk_dest_count']} txns)."
                )
            if stats["volume_ratio"] >= 3.0:
                score += 20
                evidence.append(
                    f"Total volume SGD {stats['total_sgd']:,.2f} is {stats['volume_ratio']}x expected monthly profile."
                )
            if media:
                score += 25
                evidence.append(f"Adverse media hit(s): {'; '.join(media)}")
            if alert.customer_country.lower() in _HIGH_RISK_COUNTRIES:
                score += 15
                evidence.append(
                    f"Customer domiciled in elevated-risk jurisdiction ({alert.customer_country})."
                )

            risk_score = min(100, score)
            if risk_score >= 65:
                action: AMLAction = "file_str_draft"
                requires_approval = True
                approval_action = "file_str_draft"
            elif risk_score >= 35:
                action = "escalate"
                requires_approval = False
                approval_action = None
            else:
                action = "close"
                # Closing an alert/account action requires human review sign-off per policy.
                requires_approval = True
                approval_action = "close_account"

            if not evidence:
                evidence.append(
                    f"Transaction volume SGD {stats['total_sgd']:,.2f} aligns with expected profile; no hits."
                )

            self.control.authorize_tool(
                case_id=state["case_id"],
                agent="aml_triage",
                tenant_id=alert.tenant_id,
                tool_name="rag.query",
            )
            policy_q = "MAS Notice 626 BNM STR ongoing monitoring structuring sanctions"
            citations = self.rag.query(policy_q, tenant_id=alert.tenant_id, top_k=2)

            draft = (
                f"Alert {alert.alert_id} ({alert.tenant_id}) scored {risk_score}/100 -> "
                f"recommended action: {action}. Key factors: {'; '.join(evidence)}"
            )
            draft = self.rag.require_citations(draft, citations)
            summary, gr_actions, p_tok, c_tok = self.gateway.summarize(
                f"AML triage {alert.alert_id} {alert.trigger_reason}",
                draft_answer=draft,
                has_citations=bool(citations),
            )
            self.control.budget.charge(
                case_id=state["case_id"],
                agent="aml_triage",
                tenant_id=alert.tenant_id,
                model_id=self.gateway.model_id,
                prompt_tokens=p_tok,
                completion_tokens=c_tok,
            )

            output = AMLCaseOutput(
                case_id=state["case_id"],
                tenant_id=alert.tenant_id,
                alert_id=alert.alert_id,
                risk_score=risk_score,
                recommended_action=action,
                requires_human_approval=requires_approval,
                approval_action=approval_action,
                summary=summary,
                evidence=evidence,
                screening_hits=hits,  # type: ignore[arg-type]
                citations=citations,
                guardrail_actions=gr_actions,
                model_id=self.gateway.model_id,
            )
            return {"output": output.model_dump()}

        g: StateGraph = StateGraph(AMLState)
        g.add_node("gather_profile", gather_profile)
        g.add_node("analyze_transactions", analyze_transactions)
        g.add_node("screen_and_media", screen_and_media)
        g.add_node("score_and_synthesize", score_and_synthesize)

        g.add_edge(START, "gather_profile")
        g.add_edge("gather_profile", "analyze_transactions")
        g.add_edge("analyze_transactions", "screen_and_media")
        g.add_edge("screen_and_media", "score_and_synthesize")
        g.add_edge("score_and_synthesize", END)
        return g.compile()

    def run(self, alert: AMLAlertInput, *, case_id: str | None = None) -> AMLCaseOutput:
        cid = case_id or f"AML-{uuid.uuid4().hex[:8].upper()}"
        final = self._graph.invoke({"case_id": cid, "alert": alert.model_dump()})
        return AMLCaseOutput.model_validate(final["output"])
