"""FastAPI backend exposing AML, KYC, SOC 2 agents, case queue, approvals, RAG, and audit checks."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException, Query, status

from fincrime import __version__
from fincrime.agents.aml_triage import AMLTriageAgent
from fincrime.agents.kyc_onboarding import KYCOnboardingAgent
from fincrime.agents.soc2_review import SOC2ReviewAgent
from fincrime.config import Settings
from fincrime.control.layer import AuditLog, ControlLayer, ControlViolationError, KillSwitch
from fincrime.llm.gateway import ModelGateway
from fincrime.models import (
    AMLAlertInput,
    CaseRecord,
    HumanDecisionRequest,
    KYCApplicationInput,
    SOC2Input,
    TenantId,
)
from fincrime.rag.store import PermissionAwareRAG
from fincrime.screening.opensanctions import OpenSanctionsScreener
from fincrime.storage.case_store import CaseStore


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or Settings.from_env()
    cfg.state_dir.mkdir(parents=True, exist_ok=True)
    app = FastAPI(title="FinCrime Compliance Agents API (Reference Build)", version=__version__)

    audit = AuditLog(cfg.audit_log_path)
    ks = KillSwitch(cfg.kill_switch_file, env_flag=cfg.kill_switch_env)
    control = ControlLayer(
        permissions_path=cfg.permissions_path,
        budgets_path=cfg.budgets_path,
        audit=audit,
        kill_switch=ks,
    )
    rag = PermissionAwareRAG(cfg.policies_dir, cfg.oscal_path)
    screener = OpenSanctionsScreener(cfg.opensanctions_path)
    gateway = ModelGateway(mode=cfg.mode, region=cfg.aws_region, model_id=cfg.bedrock_model_id)
    store = CaseStore(cfg.db_path)

    aml_agent = AMLTriageAgent(control=control, rag=rag, screener=screener, gateway=gateway)
    kyc_agent = KYCOnboardingAgent(control=control, rag=rag, screener=screener, gateway=gateway)
    soc2_agent = SOC2ReviewAgent(control=control, rag=rag, gateway=gateway)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__, "mode": cfg.mode}

    @app.post("/api/v1/aml/triage", response_model=CaseRecord, status_code=status.HTTP_201_CREATED)
    def run_aml(alert: AMLAlertInput) -> CaseRecord:
        out = aml_agent.run(alert)
        rec = CaseRecord(
            case_id=out.case_id,
            agent="aml_triage",
            tenant_id=out.tenant_id,
            status="awaiting_approval" if out.requires_human_approval else "pending_review",
            risk_label=f"SCORE-{out.risk_score}",
            title=f"AML Alert {out.alert_id} — {alert.customer_name}",
            summary=out.summary,
            requires_human_approval=out.requires_human_approval,
            approval_action=out.approval_action,
            payload=out.model_dump(),
            citations=out.citations,
        )
        store.upsert(rec)
        return rec

    @app.post("/api/v1/kyc/onboard", response_model=CaseRecord, status_code=status.HTTP_201_CREATED)
    def run_kyc(application: KYCApplicationInput) -> CaseRecord:
        out = kyc_agent.run(application)
        rec = CaseRecord(
            case_id=out.case_id,
            agent="kyc_onboarding",
            tenant_id=out.tenant_id,
            status="awaiting_approval" if out.requires_human_approval else "pending_review",
            risk_label=out.customer_risk_rating,
            title=f"KYC {out.application_id} — {application.full_name}",
            summary=out.summary,
            requires_human_approval=out.requires_human_approval,
            approval_action=out.approval_action,
            payload=out.model_dump(),
            citations=out.citations,
        )
        store.upsert(rec)
        return rec

    @app.post("/api/v1/soc2/review", response_model=CaseRecord, status_code=status.HTTP_201_CREATED)
    def run_soc2(review: SOC2Input) -> CaseRecord:
        out = soc2_agent.run(review)
        rec = CaseRecord(
            case_id=out.case_id,
            agent="soc2_review",
            tenant_id=out.tenant_id,
            status="awaiting_approval" if out.requires_human_approval else "pending_review",
            risk_label=out.overall_recommendation.upper(),
            title=f"SOC 2 — {out.vendor_name} ({review.report_period})",
            summary=out.reviewer_report_md[:300],
            requires_human_approval=out.requires_human_approval,
            approval_action=out.approval_action,
            payload=out.model_dump(),
            citations=out.citations,
        )
        store.upsert(rec)
        return rec

    @app.get("/api/v1/cases", response_model=list[CaseRecord])
    def list_cases(
        tenant_id: TenantId | None = None,
        agent: str | None = None,
    ) -> list[CaseRecord]:
        return store.list_cases(tenant_id=tenant_id, agent=agent)

    @app.get("/api/v1/cases/{case_id}", response_model=CaseRecord)
    def get_case(case_id: str) -> CaseRecord:
        rec = store.get(case_id)
        if rec is None:
            raise HTTPException(status_code=404, detail="Case not found")
        return rec

    @app.post("/api/v1/cases/{case_id}/decision", response_model=CaseRecord)
    def decide_case(case_id: str, req: HumanDecisionRequest) -> CaseRecord:
        rec = store.get(case_id)
        if rec is None:
            raise HTTPException(status_code=404, detail="Case not found")
        try:
            control.authorize_analyst_decision(
                case_id=case_id,
                agent=rec.agent,
                analyst_id=req.analyst_id,
                tenant_id=rec.tenant_id,
                decision=req.decision,
            )
        except ControlViolationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return store.apply_decision(
            case_id=case_id,
            analyst_id=req.analyst_id,
            decision=req.decision,
            comment=req.comment,
        )

    @app.get("/api/v1/rag/query")
    def rag_query(
        q: str,
        tenant_id: TenantId,
        top_k: int = Query(default=3, ge=1, le=10),  # noqa: B008
    ) -> dict[str, Any]:
        cites = rag.query(q, tenant_id=tenant_id, top_k=top_k)
        return {"tenant_id": tenant_id, "citations": [c.model_dump() for c in cites]}

    @app.get("/api/v1/audit/verify")
    def verify_audit() -> dict[str, Any]:
        ok, err = AuditLog.verify_chain(cfg.audit_log_path)
        return {"valid": ok, "error": err}

    return app


app = create_app()
