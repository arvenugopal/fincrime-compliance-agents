"""Typed Pydantic models shared across AML, KYC, SOC 2 agents, control layer, RAG, and API."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

AgentName = Literal["aml_triage", "kyc_onboarding", "soc2_review"]
TenantId = Literal["sg-bank", "my-bank"]
AMLAction = Literal["close", "escalate", "file_str_draft"]
KYCRiskRating = Literal["LOW", "MEDIUM", "HIGH"]
CaseStatus = Literal[
    "pending_review",
    "awaiting_approval",
    "approved",
    "rejected",
    "closed",
]


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


class Citation(BaseModel):
    source_id: str
    source_path: str
    section: str
    page: int | None = None
    excerpt: str
    score: float = 0.0


class ScreeningHit(BaseModel):
    entity_id: str
    caption: str
    topics: list[str]
    program: str
    match_score: float
    matched_alias: str


# --- Agent 1: AML Alert Triage ---
class AMLAlertInput(BaseModel):
    alert_id: str
    tenant_id: TenantId
    customer_id: str
    customer_name: str
    customer_country: str
    expected_monthly_volume_sgd: float
    trigger_reason: str
    transactions: list[dict[str, Any]]
    adverse_media_hits: list[str] = Field(default_factory=list)
    aliases: list[str] = Field(default_factory=list)


class AMLCaseOutput(BaseModel):
    case_id: str
    agent: AgentName = "aml_triage"
    tenant_id: TenantId
    alert_id: str
    risk_score: int = Field(..., ge=0, le=100)
    recommended_action: AMLAction
    requires_human_approval: bool
    approval_action: str | None = None
    summary: str
    evidence: list[str]
    screening_hits: list[ScreeningHit] = Field(default_factory=list)
    citations: list[Citation] = Field(default_factory=list)
    guardrail_actions: list[str] = Field(default_factory=list)
    model_id: str = "mock-bedrock-v1"


# --- Agent 2: KYC Onboarding ---
class KYCApplicationInput(BaseModel):
    application_id: str
    tenant_id: TenantId
    full_name: str
    id_number: str
    id_type: Literal["NRIC", "MYKAD", "PASSPORT"]
    date_of_birth: str
    expiry_date: str
    nationality: str
    residence_country: str
    declared_occupation: str = "Software Engineer"
    expected_annual_income_sgd: float = 80000.0
    id_image_path: str | None = None
    ocr_override_fields: dict[str, str] = Field(default_factory=dict)


class KYCCaseOutput(BaseModel):
    case_id: str
    agent: AgentName = "kyc_onboarding"
    tenant_id: TenantId
    application_id: str
    extractor_used: str
    extracted_fields: dict[str, str]
    validation_issues: list[str] = Field(default_factory=list)
    screening_hits: list[ScreeningHit] = Field(default_factory=list)
    customer_risk_rating: KYCRiskRating
    routed_to_edd: bool
    requires_human_approval: bool
    approval_action: str | None = None
    summary: str
    citations: list[Citation] = Field(default_factory=list)
    guardrail_actions: list[str] = Field(default_factory=list)
    model_id: str = "mock-bedrock-v1"


# --- Agent 3: SOC 2 Report Review ---
class SOC2FindingItem(BaseModel):
    finding_type: Literal["exception", "missing_control", "carve_out"]
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    mas_trm_control_id: str
    nist_800_53: str
    tsc_id: str
    page: int
    section: str
    description: str


class SOC2Input(BaseModel):
    review_id: str
    tenant_id: TenantId
    vendor_name: str
    report_period: str
    opinion_type: Literal["unqualified", "qualified", "adverse"] = "unqualified"
    pdf_path: str | None = None
    raw_sections: list[dict[str, Any]] = Field(default_factory=list)


class SOC2CaseOutput(BaseModel):
    case_id: str
    agent: AgentName = "soc2_review"
    tenant_id: TenantId
    review_id: str
    vendor_name: str
    opinion_type: str
    findings: list[SOC2FindingItem] = Field(default_factory=list)
    mapped_controls_count: int
    exceptions_count: int
    missing_controls_count: int
    carve_outs_count: int
    requires_human_approval: bool
    approval_action: str | None = None
    overall_recommendation: Literal["approve", "conditional_approve", "reject"]
    reviewer_report_md: str
    citations: list[Citation] = Field(default_factory=list)
    guardrail_actions: list[str] = Field(default_factory=list)
    model_id: str = "mock-bedrock-v1"


# --- Persisted Case Queue Record ---
class CaseRecord(BaseModel):
    case_id: str
    agent: AgentName
    tenant_id: TenantId
    status: CaseStatus
    risk_label: str
    title: str
    summary: str
    requires_human_approval: bool
    approval_action: str | None = None
    payload: dict[str, Any]
    citations: list[Citation] = Field(default_factory=list)
    decision_by: str | None = None
    decision_comment: str = ""
    decision_at: str | None = None
    created_at: str = Field(default_factory=utc_now_iso)


class HumanDecisionRequest(BaseModel):
    analyst_id: str
    decision: Literal["approve", "reject"]
    comment: str = ""
