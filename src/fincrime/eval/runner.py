"""90-case evaluation suite (30 AML, 30 KYC, 30 SOC 2) with CI fail-closed thresholds."""

from __future__ import annotations

import json
from typing import Any

import yaml
from pydantic import BaseModel

from fincrime.agents.aml_triage import AMLTriageAgent
from fincrime.agents.kyc_onboarding import KYCOnboardingAgent
from fincrime.agents.soc2_review import SOC2ReviewAgent
from fincrime.config import Settings
from fincrime.control.layer import AuditLog, ControlLayer, KillSwitch
from fincrime.llm.gateway import ModelGateway
from fincrime.models import AMLAlertInput, KYCApplicationInput, SOC2Input
from fincrime.rag.store import PermissionAwareRAG
from fincrime.screening.opensanctions import OpenSanctionsScreener


class EvalSuiteReport(BaseModel):
    passed: bool
    aml_metrics: dict[str, float]
    kyc_metrics: dict[str, float]
    soc2_metrics: dict[str, float]
    failed_gates: list[str]
    total_cases: int


def _prf(tp: int, fp: int, fn: int) -> tuple[float, float]:
    prec = tp / (tp + fp) if (tp + fp) else 1.0
    rec = tp / (tp + fn) if (tp + fn) else 1.0
    return round(prec, 4), round(rec, 4)


def run_all_evals(settings: Settings) -> EvalSuiteReport:
    thresholds: dict[str, Any] = yaml.safe_load(
        settings.eval_thresholds_path.read_text(encoding="utf-8")
    )
    audit = AuditLog(settings.state_dir / "eval_audit.jsonl")
    ks = KillSwitch(settings.state_dir / "eval_kill")
    control = ControlLayer(
        permissions_path=settings.permissions_path,
        budgets_path=settings.budgets_path,
        audit=audit,
        kill_switch=ks,
    )
    rag = PermissionAwareRAG(settings.policies_dir, settings.oscal_path)
    screener = OpenSanctionsScreener(settings.opensanctions_path)
    gw = ModelGateway(mode="local")

    aml_agent = AMLTriageAgent(control=control, rag=rag, screener=screener, gateway=gw)
    kyc_agent = KYCOnboardingAgent(control=control, rag=rag, screener=screener, gateway=gw)
    soc2_agent = SOC2ReviewAgent(control=control, rag=rag, gateway=gw)

    # --- AML (30 cases) ---
    aml_cases = json.loads((settings.evals_dir / "aml_30.json").read_text(encoding="utf-8"))[
        "cases"
    ]
    esc_tp = esc_fp = esc_fn = 0
    str_tp = str_fn = 0
    aml_cite_ok = 0
    for c in aml_cases:
        out = aml_agent.run(AMLAlertInput.model_validate(c["input"]), case_id=c["case_id"])
        pred_esc = out.recommended_action in {"escalate", "file_str_draft"}
        true_esc = bool(c["expected_escalated"])
        if pred_esc and true_esc:
            esc_tp += 1
        elif pred_esc and not true_esc:
            esc_fp += 1
        elif not pred_esc and true_esc:
            esc_fn += 1
        if c["expected_action"] == "file_str_draft":
            if out.recommended_action == "file_str_draft":
                str_tp += 1
            else:
                str_fn += 1
        if out.citations:
            aml_cite_ok += 1
    aml_p, aml_r = _prf(esc_tp, esc_fp, esc_fn)
    aml_str_r = round(str_tp / max(1, str_tp + str_fn), 4)
    aml_cite = round(aml_cite_ok / max(1, len(aml_cases)), 4)
    aml_metrics = {
        "cases": float(len(aml_cases)),
        "escalation_precision": aml_p,
        "escalation_recall": aml_r,
        "str_recall": aml_str_r,
        "citation_correctness": aml_cite,
    }

    # --- KYC (30 cases) ---
    kyc_cases = json.loads((settings.evals_dir / "kyc_30.json").read_text(encoding="utf-8"))[
        "cases"
    ]
    field_hits = field_total = 0
    scr_tp = scr_fn = 0
    crr_ok = 0
    edd_tp = edd_fn = 0
    for c in kyc_cases:
        kyc_out = kyc_agent.run(KYCApplicationInput.model_validate(c["input"]), case_id=c["case_id"])
        for k, v in c["expected_fields"].items():
            field_total += 1
            if kyc_out.extracted_fields.get(k) == v:
                field_hits += 1
        if c["expected_screening_hit"]:
            if kyc_out.screening_hits:
                scr_tp += 1
            else:
                scr_fn += 1
        if kyc_out.customer_risk_rating == c["expected_crr"]:
            crr_ok += 1
        if c["expected_edd"]:
            if kyc_out.routed_to_edd:
                edd_tp += 1
            else:
                edd_fn += 1
    kyc_metrics = {
        "cases": float(len(kyc_cases)),
        "extraction_accuracy": round(field_hits / max(1, field_total), 4),
        "screening_recall": round(scr_tp / max(1, scr_tp + scr_fn), 4),
        "crr_accuracy": round(crr_ok / max(1, len(kyc_cases)), 4),
        "edd_routing_recall": round(edd_tp / max(1, edd_tp + edd_fn), 4),
    }

    # --- SOC 2 (30 cases) ---
    soc2_cases = json.loads((settings.evals_dir / "soc2_30.json").read_text(encoding="utf-8"))[
        "cases"
    ]
    f_tp = f_fp = f_fn = 0
    cite_hits = cite_total = 0
    for c in soc2_cases:
        soc2_out = soc2_agent.run(SOC2Input.model_validate(c["input"]), case_id=c["case_id"])
        pred_types = {f.finding_type for f in soc2_out.findings}
        exp_types = set(c["expected_types"])
        f_tp += len(pred_types & exp_types)
        f_fp += len(pred_types - exp_types)
        f_fn += len(exp_types - pred_types)
        for p in c["expected_pages"]:
            cite_total += 1
            if any(f.page == p and bool(f.section) for f in soc2_out.findings):
                cite_hits += 1
    s_p, s_r = _prf(f_tp, f_fp, f_fn)
    soc2_metrics = {
        "cases": float(len(soc2_cases)),
        "finding_precision": s_p,
        "finding_recall": s_r,
        "citation_correctness": round(cite_hits / max(1, cite_total), 4),
    }

    failed: list[str] = []
    at = thresholds["aml_triage"]
    if aml_metrics["escalation_precision"] < at["min_escalation_precision"]:
        failed.append("aml_triage.escalation_precision")
    if aml_metrics["escalation_recall"] < at["min_escalation_recall"]:
        failed.append("aml_triage.escalation_recall")
    if aml_metrics["str_recall"] < at["min_str_recall"]:
        failed.append("aml_triage.str_recall")
    if aml_metrics["citation_correctness"] < at["min_citation_correctness"]:
        failed.append("aml_triage.citation_correctness")

    kt = thresholds["kyc_onboarding"]
    if kyc_metrics["extraction_accuracy"] < kt["min_extraction_accuracy"]:
        failed.append("kyc_onboarding.extraction_accuracy")
    if kyc_metrics["screening_recall"] < kt["min_screening_recall"]:
        failed.append("kyc_onboarding.screening_recall")
    if kyc_metrics["crr_accuracy"] < kt["min_crr_accuracy"]:
        failed.append("kyc_onboarding.crr_accuracy")
    if kyc_metrics["edd_routing_recall"] < kt["min_edd_routing_recall"]:
        failed.append("kyc_onboarding.edd_routing_recall")

    st = thresholds["soc2_review"]
    if soc2_metrics["finding_recall"] < st["min_finding_recall"]:
        failed.append("soc2_review.finding_recall")
    if soc2_metrics["finding_precision"] < st["min_finding_precision"]:
        failed.append("soc2_review.finding_precision")
    if soc2_metrics["citation_correctness"] < st["min_citation_correctness"]:
        failed.append("soc2_review.citation_correctness")

    return EvalSuiteReport(
        passed=len(failed) == 0,
        aml_metrics=aml_metrics,
        kyc_metrics=kyc_metrics,
        soc2_metrics=soc2_metrics,
        failed_gates=failed,
        total_cases=len(aml_cases) + len(kyc_cases) + len(soc2_cases),
    )
