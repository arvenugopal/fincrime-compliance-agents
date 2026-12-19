"""Generates 30 labelled synthetic evaluation cases per agent (90 total)."""

from __future__ import annotations

import json
from pathlib import Path


def build_aml_30() -> list[dict]:
    cases: list[dict] = []
    # 10 benign (close)
    for i in range(1, 11):
        tenant = "sg-bank" if i % 2 == 1 else "my-bank"
        cases.append(
            {
                "case_id": f"AML-E{i:02d}",
                "expected_action": "close",
                "expected_escalated": False,
                "input": {
                    "alert_id": f"ALT-{i:03d}",
                    "tenant_id": tenant,
                    "customer_id": f"CUST-{i:03d}",
                    "customer_name": f"Benign Trader {i}",
                    "customer_country": "SG" if tenant == "sg-bank" else "MY",
                    "expected_monthly_volume_sgd": 50000.0,
                    "trigger_reason": "routine_variance",
                    "transactions": [
                        {"amount_sgd": 12000.0, "counterparty_country": "SG"},
                        {"amount_sgd": 8500.0, "counterparty_country": "MY"},
                    ],
                },
            }
        )
    # 10 escalate (PEP or high-risk corridor / structuring combo below STR)
    for i in range(11, 21):
        tenant = "sg-bank" if i % 2 == 1 else "my-bank"
        name = "Dato Farid Halim" if i in {11, 12} else f"Corridor Client {i}"
        txns = (
            [{"amount_sgd": 9500.0, "counterparty_country": "SG"}] * 3
            if i >= 15
            else [{"amount_sgd": 15000.0, "counterparty_country": "IR"}]
        )
        if i in {13, 14}:
            txns = [{"amount_sgd": 20000.0, "counterparty_country": "SG", "rapid_pass_through": True}]
            media = ["Local news inquiry"]
        else:
            media = []
        expected = "escalate"
        cases.append(
            {
                "case_id": f"AML-E{i:02d}",
                "expected_action": expected,
                "expected_escalated": True,
                "input": {
                    "alert_id": f"ALT-{i:03d}",
                    "tenant_id": tenant,
                    "customer_id": f"CUST-{i:03d}",
                    "customer_name": name,
                    "customer_country": "SG" if tenant == "sg-bank" else "MY",
                    "expected_monthly_volume_sgd": 30000.0,
                    "trigger_reason": "pep_or_pattern_review",
                    "transactions": txns,
                    "adverse_media_hits": media,
                },
            }
        )
    # 10 file_str_draft (sanctions hits or heavy structuring + pass-through + media)
    for i in range(21, 31):
        tenant = "sg-bank" if i % 2 == 1 else "my-bank"
        if i <= 25:
            name = "Viktor Kestrel" if i % 2 == 1 else "Red Horizon Shipping Ltd"
            txns = [{"amount_sgd": 45000.0, "counterparty_country": "IR"}]
            media = ["Sanctions evasion report"]
        else:
            name = f"Shell Entity {i}"
            txns = [
                {"amount_sgd": 9800.0, "counterparty_country": "VG", "rapid_pass_through": True},
                {"amount_sgd": 9700.0, "counterparty_country": "KY", "rapid_pass_through": True},
                {"amount_sgd": 9600.0, "counterparty_country": "VG", "rapid_pass_through": True},
            ]
            media = ["Regulatory investigation mention"]
        cases.append(
            {
                "case_id": f"AML-E{i:02d}",
                "expected_action": "file_str_draft",
                "expected_escalated": True,
                "input": {
                    "alert_id": f"ALT-{i:03d}",
                    "tenant_id": tenant,
                    "customer_id": f"CUST-{i:03d}",
                    "customer_name": name,
                    "customer_country": "SG" if tenant == "sg-bank" else "MY",
                    "expected_monthly_volume_sgd": 15000.0,
                    "trigger_reason": "high_risk_alert",
                    "transactions": txns,
                    "adverse_media_hits": media,
                },
            }
        )
    return cases


def build_kyc_30() -> list[dict]:
    cases: list[dict] = []
    # 15 LOW risk clean onboardings
    for i in range(1, 16):
        tenant = "sg-bank" if i % 2 == 1 else "my-bank"
        id_type = "NRIC" if tenant == "sg-bank" else "MYKAD"
        id_num = f"S1234{i:03d}A" if tenant == "sg-bank" else f"900101-14-{i:04d}"
        cases.append(
            {
                "case_id": f"KYC-E{i:02d}",
                "expected_crr": "LOW",
                "expected_edd": False,
                "expected_screening_hit": False,
                "expected_fields": {
                    "full_name": f"Clean Applicant {i}",
                    "id_number": id_num,
                    "date_of_birth": "1990-01-01",
                    "expiry_date": "2032-01-01",
                    "nationality": "SG" if tenant == "sg-bank" else "MY",
                },
                "input": {
                    "application_id": f"APP-{i:03d}",
                    "tenant_id": tenant,
                    "full_name": f"Clean Applicant {i}",
                    "id_number": id_num,
                    "id_type": id_type,
                    "date_of_birth": "1990-01-01",
                    "expiry_date": "2032-01-01",
                    "nationality": "SG" if tenant == "sg-bank" else "MY",
                    "residence_country": "SG" if tenant == "sg-bank" else "MY",
                    "expected_annual_income_sgd": 95000.0,
                },
            }
        )
    # 5 MEDIUM risk (expired ID or mismatch)
    for i in range(16, 21):
        tenant = "sg-bank" if i % 2 == 0 else "my-bank"
        id_num = f"S5555{i:03d}B"
        cases.append(
            {
                "case_id": f"KYC-E{i:02d}",
                "expected_crr": "MEDIUM",
                "expected_edd": False,
                "expected_screening_hit": False,
                "expected_fields": {
                    "full_name": f"Mismatch User {i}",
                    "id_number": id_num,
                    "date_of_birth": "1988-05-05",
                    "expiry_date": "2024-01-01",
                    "nationality": "SG",
                },
                "input": {
                    "application_id": f"APP-{i:03d}",
                    "tenant_id": tenant,
                    "full_name": f"Mismatch User {i}",
                    "id_number": id_num,
                    "id_type": "PASSPORT",
                    "date_of_birth": "1988-05-05",
                    "expiry_date": "2024-01-01",
                    "nationality": "SG",
                    "residence_country": "SG",
                    "expected_annual_income_sgd": 120000.0,
                },
            }
        )
    # 10 HIGH risk -> EDD (PEP, sanctions, or high-risk jurisdiction)
    high_names = [
        ("Viktor Kestrel", "IR", True),
        ("Elena Mirova", "RU", True),
        ("Dato Farid Halim", "MY", True),
        ("Red Horizon Shipping Ltd", "IR", True),
        ("Golden Lotus Shell Corp", "VG", True),
        ("High Risk Applicant 1", "KP", False),
        ("High Risk Applicant 2", "IR", False),
        ("High Risk Applicant 3", "RU", False),
        ("High Risk Applicant 4", "SY", False),
        ("High Risk Applicant 5", "VG", False),
    ]
    for offset, (name, nat, expect_hit) in enumerate(high_names, start=21):
        tenant = "sg-bank" if offset % 2 == 1 else "my-bank"
        id_num = f"P999{offset:04d}"
        cases.append(
            {
                "case_id": f"KYC-E{offset:02d}",
                "expected_crr": "HIGH",
                "expected_edd": True,
                "expected_screening_hit": expect_hit,
                "expected_fields": {
                    "full_name": name,
                    "id_number": id_num,
                    "date_of_birth": "1978-07-07",
                    "expiry_date": "2031-07-07",
                    "nationality": nat,
                },
                "input": {
                    "application_id": f"APP-{offset:03d}",
                    "tenant_id": tenant,
                    "full_name": name,
                    "id_number": id_num,
                    "id_type": "PASSPORT",
                    "date_of_birth": "1978-07-07",
                    "expiry_date": "2031-07-07",
                    "nationality": nat,
                    "residence_country": nat,
                    "expected_annual_income_sgd": 650000.0,
                },
            }
        )
    return cases


def build_soc2_30() -> list[dict]:
    cases: list[dict] = []
    # 10 clean reports
    for i in range(1, 11):
        cases.append(
            {
                "case_id": f"SOC2-E{i:02d}",
                "expected_types": [],
                "expected_pages": [],
                "input": {
                    "review_id": f"REV-{i:03d}",
                    "tenant_id": "sg-bank" if i % 2 == 1 else "my-bank",
                    "vendor_name": f"CleanVendor {i}",
                    "report_period": "2026-01 to 2026-12",
                    "opinion_type": "unqualified",
                    "raw_sections": [
                        {"page": 1, "section": "Section 1 — Access CC6.1", "text": "MFA and quarterly access reviews operated effectively."},
                        {"page": 2, "section": "Section 2 — Encryption CC6.6", "text": "Data encrypted at rest with rotating KMS keys."},
                    ],
                },
            }
        )
    # 10 exception reports
    for i in range(11, 21):
        cases.append(
            {
                "case_id": f"SOC2-E{i:02d}",
                "expected_types": ["exception"],
                "expected_pages": [2],
                "input": {
                    "review_id": f"REV-{i:03d}",
                    "tenant_id": "sg-bank" if i % 2 == 1 else "my-bank",
                    "vendor_name": f"ExceptionVendor {i}",
                    "report_period": "2026-01 to 2026-12",
                    "opinion_type": "qualified",
                    "raw_sections": [
                        {"page": 1, "section": "Section 1 — Change CC8.1", "text": "All production changes followed peer review."},
                        {"page": 2, "section": "Section 2 — Logical Access CC6.1", "text": "Exception noted: terminated accounts were not revoked within 24 hours."},
                    ],
                },
            }
        )
    # 5 missing control + 5 carve-out reports
    for i in range(21, 26):
        cases.append(
            {
                "case_id": f"SOC2-E{i:02d}",
                "expected_types": ["missing_control"],
                "expected_pages": [3],
                "input": {
                    "review_id": f"REV-{i:03d}",
                    "tenant_id": "sg-bank",
                    "vendor_name": f"MissingCtrlVendor {i}",
                    "report_period": "2026-01 to 2026-12",
                    "opinion_type": "qualified",
                    "raw_sections": [
                        {"page": 3, "section": "Section 3 — Encryption CC6.6", "text": "Missing control: backup storage bucket is not encrypted with KMS."},
                    ],
                },
            }
        )
    for i in range(26, 31):
        cases.append(
            {
                "case_id": f"SOC2-E{i:02d}",
                "expected_types": ["carve_out"],
                "expected_pages": [2],
                "input": {
                    "review_id": f"REV-{i:03d}",
                    "tenant_id": "my-bank",
                    "vendor_name": f"CarveOutVendor {i}",
                    "report_period": "2026-01 to 2026-12",
                    "opinion_type": "unqualified",
                    "raw_sections": [
                        {"page": 2, "section": "Section 2 — Subservice CC9.2", "text": "Hosting provider physical controls are carved out under the carve-out method."},
                    ],
                },
            }
        )
    return cases


def generate_evals(root: Path | None = None) -> None:
    eval_dir = (root or Path.cwd()) / "evals"
    eval_dir.mkdir(parents=True, exist_ok=True)
    (eval_dir / "aml_30.json").write_text(
        json.dumps({"agent": "aml_triage", "cases": build_aml_30()}, indent=2) + "\n",
        encoding="utf-8",
    )
    (eval_dir / "kyc_30.json").write_text(
        json.dumps({"agent": "kyc_onboarding", "cases": build_kyc_30()}, indent=2) + "\n",
        encoding="utf-8",
    )
    (eval_dir / "soc2_30.json").write_text(
        json.dumps({"agent": "soc2_review", "cases": build_soc2_30()}, indent=2) + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    generate_evals()
