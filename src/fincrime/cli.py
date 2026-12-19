"""CLI entry point for fincrime-compliance-agents."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from fincrime.config import Settings
from fincrime.control.layer import AuditLog
from fincrime.eval.runner import run_all_evals


def _cmd_eval(args: argparse.Namespace) -> int:
    settings = Settings.from_env(Path(args.repo_root))
    report = run_all_evals(settings)
    print(report.model_dump_json(indent=2))
    return 0 if report.passed else 1


def _cmd_audit(args: argparse.Namespace) -> int:
    settings = Settings.from_env(Path(args.repo_root))
    ok, err = AuditLog.verify_chain(settings.audit_log_path)
    print(json.dumps({"valid": ok, "error": err, "path": str(settings.audit_log_path)}, indent=2))
    return 0 if ok else 1


def _cmd_seed_demo(args: argparse.Namespace) -> int:
    import httpx

    base = args.api_url.rstrip("/")
    httpx.post(
        f"{base}/api/v1/aml/triage",
        json={
            "alert_id": "DEMO-AML-001",
            "tenant_id": "sg-bank",
            "customer_id": "CUST-DEMO-1",
            "customer_name": "Viktor Kestrel",
            "customer_country": "SG",
            "expected_monthly_volume_sgd": 20000.0,
            "trigger_reason": "sanctions_and_corridor",
            "transactions": [{"amount_sgd": 45000.0, "counterparty_country": "IR"}],
            "adverse_media_hits": ["Synthetic sanctions evasion article"],
        },
        timeout=10,
    ).raise_for_status()
    httpx.post(
        f"{base}/api/v1/kyc/onboard",
        json={
            "application_id": "DEMO-KYC-001",
            "tenant_id": "my-bank",
            "full_name": "Dato Farid Halim",
            "id_number": "681122-14-5678",
            "id_type": "MYKAD",
            "date_of_birth": "1968-11-22",
            "expiry_date": "2030-11-22",
            "nationality": "MY",
            "residence_country": "MY",
            "id_image_path": "data/kyc_samples/sample_my_mykad.png",
        },
        timeout=10,
    ).raise_for_status()
    httpx.post(
        f"{base}/api/v1/soc2/review",
        json={
            "review_id": "DEMO-SOC2-001",
            "tenant_id": "sg-bank",
            "vendor_name": "CloudPay Asia Pte Ltd (Synthetic)",
            "report_period": "2026-01 to 2026-12",
            "opinion_type": "qualified",
            "pdf_path": "data/soc2_samples/cloudpay_soc2_type2.pdf",
        },
        timeout=10,
    ).raise_for_status()
    print("Seeded 3 demo cases (AML, KYC, SOC 2).")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="fincrime", description="FinCrime Compliance Agents CLI.")
    parser.add_argument("--repo-root", default=".")
    sub = parser.add_subparsers(dest="command", required=True)

    p_eval = sub.add_parser("eval", help="Run 90-case evaluation suite with CI thresholds.")
    p_eval.set_defaults(func=_cmd_eval)

    p_aud = sub.add_parser("audit-verify", help="Verify SHA-256 hash-chained audit log.")
    p_aud.set_defaults(func=_cmd_audit)

    p_seed = sub.add_parser("seed-demo", help="Seed 3 synthetic demo cases into running API.")
    p_seed.add_argument("--api-url", default="http://127.0.0.1:8000")
    p_seed.set_defaults(func=_cmd_seed_demo)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
