"""Agent 2: LangGraph KYC Onboarding Agent using Textract (or Document AI option) and EDD routing."""

from __future__ import annotations

import uuid
from datetime import date
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from fincrime.control.layer import ControlLayer
from fincrime.extractors.documents import DocumentAIExtractor, TextractExtractor
from fincrime.llm.gateway import ModelGateway
from fincrime.models import KYCApplicationInput, KYCCaseOutput, KYCRiskRating
from fincrime.rag.store import PermissionAwareRAG
from fincrime.screening.opensanctions import OpenSanctionsScreener

_HIGH_RISK_COUNTRIES = frozenset({"kp", "ir", "sy", "ru", "mm", "vg", "ky"})
_REF_TODAY = date(2026, 12, 19)


class KYCState(TypedDict, total=False):
    case_id: str
    application: dict[str, Any]
    extracted_fields: dict[str, str]
    extractor_used: str
    validation_issues: list[str]
    screening_hits: list[dict[str, Any]]
    output: dict[str, Any]


class KYCOnboardingAgent:
    """Extracts ID fields, validates, screens PEP/sanctions, rates CRR, and routes HIGH to EDD."""

    agent_name = "kyc_onboarding"

    def __init__(
        self,
        *,
        control: ControlLayer,
        rag: PermissionAwareRAG,
        screener: OpenSanctionsScreener,
        gateway: ModelGateway,
        extractor: TextractExtractor | DocumentAIExtractor | None = None,
    ) -> None:
        self.control = control
        self.rag = rag
        self.screener = screener
        self.gateway = gateway
        self.extractor = extractor or TextractExtractor()
        self._graph = self._compile()

    def _compile(self) -> Any:
        def extract_fields(state: KYCState) -> dict[str, Any]:
            app = KYCApplicationInput.model_validate(state["application"])
            self.control.authorize_tool(
                case_id=state["case_id"],
                agent="kyc_onboarding",
                tenant_id=app.tenant_id,
                tool_name="extract_id_fields",
            )
            fallback = app.ocr_override_fields or {
                "full_name": app.full_name,
                "id_number": app.id_number,
                "date_of_birth": app.date_of_birth,
                "expiry_date": app.expiry_date,
                "nationality": app.nationality,
            }
            fields, used = self.extractor.extract_id_fields(
                image_path=app.id_image_path,
                fallback_fields=fallback,
            )
            return {"extracted_fields": fields, "extractor_used": used}

        def validate_and_screen(state: KYCState) -> dict[str, Any]:
            app = KYCApplicationInput.model_validate(state["application"])
            fields = state["extracted_fields"]
            self.control.authorize_tool(
                case_id=state["case_id"],
                agent="kyc_onboarding",
                tenant_id=app.tenant_id,
                tool_name="validate_application",
            )
            issues: list[str] = []
            if fields.get("full_name", "").strip().lower() != app.full_name.strip().lower():
                issues.append(
                    f"Name mismatch: ID='{fields.get('full_name')}' vs Form='{app.full_name}'"
                )
            if fields.get("id_number", "").strip().upper() != app.id_number.strip().upper():
                issues.append("ID number mismatch between document and form")
            try:
                exp = date.fromisoformat(fields.get("expiry_date", app.expiry_date))
                if exp < _REF_TODAY:
                    issues.append(f"Document expired on {exp.isoformat()}")
            except ValueError:
                issues.append("Invalid ID expiry date format")
            try:
                dob = date.fromisoformat(fields.get("date_of_birth", app.date_of_birth))
                age = (_REF_TODAY - dob).days // 365
                if age < 18:
                    issues.append(f"Applicant under minimum age ({age})")
            except ValueError:
                issues.append("Invalid date of birth format")

            self.control.authorize_tool(
                case_id=state["case_id"],
                agent="kyc_onboarding",
                tenant_id=app.tenant_id,
                tool_name="screen_opensanctions",
            )
            hits = self.screener.screen(app.full_name)
            return {"validation_issues": issues, "screening_hits": [h.model_dump() for h in hits]}

        def rate_and_route(state: KYCState) -> dict[str, Any]:
            app = KYCApplicationInput.model_validate(state["application"])
            issues = state["validation_issues"]
            hits = state["screening_hits"]

            has_sanction = any("sanction" in h.get("topics", []) for h in hits)
            has_pep = any("role.pep" in h.get("topics", []) for h in hits)
            high_risk_geo = (
                app.nationality.lower() in _HIGH_RISK_COUNTRIES
                or app.residence_country.lower() in _HIGH_RISK_COUNTRIES
            )

            score = 0
            if has_sanction:
                score += 80
            if has_pep:
                score += 55
            if high_risk_geo:
                score += 45
            if issues:
                score += (
                    35
                    if any("expired" in i.lower() or "mismatch" in i.lower() for i in issues)
                    else 20
                )
            if app.expected_annual_income_sgd >= 500000:
                score += 15

            if score >= 45:
                crr: KYCRiskRating = "HIGH"
                edd = True
                requires_approval = True
                approval_action = "reject_onboarding" if has_sanction else "approve_edd"
            elif score >= 20:
                crr = "MEDIUM"
                edd = False
                requires_approval = False
                approval_action = None
            else:
                crr = "LOW"
                edd = False
                requires_approval = False
                approval_action = None

            self.control.authorize_tool(
                case_id=state["case_id"],
                agent="kyc_onboarding",
                tenant_id=app.tenant_id,
                tool_name="rag.query",
            )
            citations = self.rag.query(
                "CDD EDD NRIC MyKad PEP identity verification", tenant_id=app.tenant_id, top_k=2
            )
            draft = (
                f"KYC {app.application_id} ({app.tenant_id}): CRR={crr}, "
                f"routed_to_edd={edd}, issues={len(issues)}, hits={len(hits)}."
            )
            draft = self.rag.require_citations(draft, citations)
            summary, gr_actions, p_tok, c_tok = self.gateway.summarize(
                f"KYC review {app.application_id} {app.id_number}",
                draft_answer=draft,
                has_citations=bool(citations),
            )
            self.control.budget.charge(
                case_id=state["case_id"],
                agent="kyc_onboarding",
                tenant_id=app.tenant_id,
                model_id=self.gateway.model_id,
                prompt_tokens=p_tok,
                completion_tokens=c_tok,
            )

            out = KYCCaseOutput(
                case_id=state["case_id"],
                tenant_id=app.tenant_id,
                application_id=app.application_id,
                extractor_used=state["extractor_used"],
                extracted_fields=state["extracted_fields"],
                validation_issues=issues,
                screening_hits=hits,  # type: ignore[arg-type]
                customer_risk_rating=crr,
                routed_to_edd=edd,
                requires_human_approval=requires_approval,
                approval_action=approval_action,
                summary=summary,
                citations=citations,
                guardrail_actions=gr_actions,
                model_id=self.gateway.model_id,
            )
            return {"output": out.model_dump()}

        g: StateGraph = StateGraph(KYCState)
        g.add_node("extract_fields", extract_fields)
        g.add_node("validate_and_screen", validate_and_screen)
        g.add_node("rate_and_route", rate_and_route)
        g.add_edge(START, "extract_fields")
        g.add_edge("extract_fields", "validate_and_screen")
        g.add_edge("validate_and_screen", "rate_and_route")
        g.add_edge("rate_and_route", END)
        return g.compile()

    def run(self, application: KYCApplicationInput, *, case_id: str | None = None) -> KYCCaseOutput:
        cid = case_id or f"KYC-{uuid.uuid4().hex[:8].upper()}"
        final = self._graph.invoke({"case_id": cid, "application": application.model_dump()})
        return KYCCaseOutput.model_validate(final["output"])
