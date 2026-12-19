"""Integration tests for FastAPI workflows and the 90-case evaluation CI gate."""

from __future__ import annotations

from fastapi.testclient import TestClient

from fincrime.api.app import create_app
from fincrime.config import Settings
from fincrime.eval.runner import run_all_evals


def test_api_end_to_end_and_rbac_approvals(settings: Settings) -> None:
    client = TestClient(create_app(settings))
    assert client.get("/health").status_code == 200

    res = client.post(
        "/api/v1/aml/triage",
        json={
            "alert_id": "API-AML-1",
            "tenant_id": "sg-bank",
            "customer_id": "CUST-1",
            "customer_name": "Viktor Kestrel",
            "customer_country": "SG",
            "expected_monthly_volume_sgd": 25000.0,
            "trigger_reason": "sanctions",
            "transactions": [{"amount_sgd": 40000.0, "counterparty_country": "IR"}],
        },
    )
    assert res.status_code == 201
    case_id = res.json()["case_id"]
    assert res.json()["status"] == "awaiting_approval"

    # Cross-tenant analyst denied (403)
    assert (
        client.post(
            f"/api/v1/cases/{case_id}/decision",
            json={"analyst_id": "hafiz-my", "decision": "approve"},
        ).status_code
        == 403
    )
    # Read-only auditor denied (403)
    assert (
        client.post(
            f"/api/v1/cases/{case_id}/decision",
            json={"analyst_id": "jun-auditor", "decision": "approve"},
        ).status_code
        == 403
    )
    # Authorized SG analyst approves
    ok = client.post(
        f"/api/v1/cases/{case_id}/decision",
        json={"analyst_id": "priya-sg", "decision": "approve", "comment": "STR draft filed"},
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "approved"

    assert len(client.get("/api/v1/cases", params={"tenant_id": "sg-bank"}).json()) == 1
    assert client.get("/api/v1/audit/verify").json()["valid"] is True


def test_90_case_evaluation_ci_gate(settings: Settings) -> None:
    report = run_all_evals(settings)
    assert report.total_cases == 90
    assert report.passed is True, f"Failed eval gates: {report.failed_gates} | {report}"
