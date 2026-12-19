"""Unit tests for AML, KYC, and SOC 2 compliance agents."""

from __future__ import annotations

from fincrime.agents.aml_triage import AMLTriageAgent
from fincrime.agents.kyc_onboarding import KYCOnboardingAgent
from fincrime.agents.soc2_review import SOC2ReviewAgent
from fincrime.config import Settings
from fincrime.control.layer import AuditLog, ControlLayer, KillSwitch
from fincrime.extractors.documents import DocumentAIExtractor
from fincrime.llm.gateway import ModelGateway
from fincrime.models import AMLAlertInput, KYCApplicationInput, SOC2Input
from fincrime.rag.store import PermissionAwareRAG
from fincrime.screening.opensanctions import OpenSanctionsScreener


def _deps(settings: Settings):
    audit = AuditLog(settings.audit_log_path)
    ks = KillSwitch(settings.kill_switch_file)
    control = ControlLayer(
        permissions_path=settings.permissions_path,
        budgets_path=settings.budgets_path,
        audit=audit,
        kill_switch=ks,
    )
    rag = PermissionAwareRAG(settings.policies_dir, settings.oscal_path)
    screener = OpenSanctionsScreener(settings.opensanctions_path)
    gw = ModelGateway(mode="local")
    return control, rag, screener, gw, audit


def test_aml_triage_agent_sanctions_and_benign(settings: Settings) -> None:
    control, rag, screener, gw, audit = _deps(settings)
    agent = AMLTriageAgent(control=control, rag=rag, screener=screener, gateway=gw)

    hit = agent.run(
        AMLAlertInput(
            alert_id="ALT-1",
            tenant_id="sg-bank",
            customer_id="C1",
            customer_name="Viktor Kestrel",
            customer_country="SG",
            expected_monthly_volume_sgd=20000.0,
            trigger_reason="sanctions_check",
            transactions=[{"amount_sgd": 50000.0, "counterparty_country": "IR"}],
            adverse_media_hits=["Sanctions evasion report"],
        )
    )
    assert hit.recommended_action == "file_str_draft"
    assert hit.requires_human_approval is True
    assert hit.risk_score >= 65
    assert hit.citations

    ok, err = AuditLog.verify_chain(audit.path)
    assert ok, err


def test_kyc_onboarding_agent_textract_and_document_ai_option(settings: Settings) -> None:
    control, rag, screener, gw, _ = _deps(settings)
    agent = KYCOnboardingAgent(control=control, rag=rag, screener=screener, gateway=gw)

    high = agent.run(
        KYCApplicationInput(
            application_id="APP-MY-1",
            tenant_id="my-bank",
            full_name="Dato Farid Halim",
            id_number="681122-14-5678",
            id_type="MYKAD",
            date_of_birth="1968-11-22",
            expiry_date="2030-11-22",
            nationality="MY",
            residence_country="MY",
            id_image_path=str(settings.kyc_samples_dir / "sample_my_mykad.png"),
        )
    )
    assert high.customer_risk_rating == "HIGH"
    assert high.routed_to_edd is True
    assert high.requires_human_approval is True

    gcp_agent = KYCOnboardingAgent(
        control=control,
        rag=rag,
        screener=screener,
        gateway=gw,
        extractor=DocumentAIExtractor(),
    )
    low = gcp_agent.run(
        KYCApplicationInput(
            application_id="APP-SG-1",
            tenant_id="sg-bank",
            full_name="Mei Ling Tan",
            id_number="S1234567A",
            id_type="NRIC",
            date_of_birth="1991-04-14",
            expiry_date="2031-04-14",
            nationality="SG",
            residence_country="SG",
        )
    )
    assert low.extractor_used.startswith("gcp-document-ai")
    assert low.customer_risk_rating == "LOW"
    assert "S1234567A" not in low.summary  # PII redacted by Guardrails


def test_soc2_review_agent_parses_real_synthetic_pdf(settings: Settings) -> None:
    control, rag, _, gw, _ = _deps(settings)
    agent = SOC2ReviewAgent(control=control, rag=rag, gateway=gw)

    pdf_path = settings.soc2_samples_dir / "cloudpay_soc2_type2.pdf"
    assert pdf_path.exists()
    out = agent.run(
        SOC2Input(
            review_id="REV-PDF-1",
            tenant_id="sg-bank",
            vendor_name="CloudPay Asia Pte Ltd (Synthetic)",
            report_period="2026-01 to 2026-12",
            opinion_type="qualified",
            pdf_path=str(pdf_path),
        )
    )
    assert out.exceptions_count >= 1
    assert out.missing_controls_count >= 1
    assert out.carve_outs_count >= 1
    assert out.overall_recommendation == "reject"  # Critical encryption gap
    assert all(f.page >= 1 and f.section for f in out.findings)
