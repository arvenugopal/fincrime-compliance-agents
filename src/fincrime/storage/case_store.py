"""SQLite case queue mimicking the AWS DynamoDB table schema."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from fincrime.models import CaseRecord, TenantId, utc_now_iso


class CaseStore:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS cases (
                case_id TEXT PRIMARY KEY,
                agent TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                status TEXT NOT NULL,
                risk_label TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def upsert(self, record: CaseRecord) -> None:
        self._conn.execute(
            """
            INSERT INTO cases (case_id, agent, tenant_id, status, risk_label, payload_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(case_id) DO UPDATE SET
                status=excluded.status,
                risk_label=excluded.risk_label,
                payload_json=excluded.payload_json
            """,
            (
                record.case_id,
                record.agent,
                record.tenant_id,
                record.status,
                record.risk_label,
                record.model_dump_json(),
                record.created_at,
            ),
        )
        self._conn.commit()

    def get(self, case_id: str) -> CaseRecord | None:
        row = self._conn.execute(
            "SELECT payload_json FROM cases WHERE case_id = ?", (case_id,)
        ).fetchone()
        return CaseRecord.model_validate_json(row[0]) if row else None

    def list_cases(
        self, *, tenant_id: TenantId | None = None, agent: str | None = None
    ) -> list[CaseRecord]:
        if tenant_id and agent:
            rows = self._conn.execute(
                "SELECT payload_json FROM cases WHERE tenant_id = ? AND agent = ? ORDER BY created_at DESC",
                (tenant_id, agent),
            ).fetchall()
        elif tenant_id:
            rows = self._conn.execute(
                "SELECT payload_json FROM cases WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            ).fetchall()
        elif agent:
            rows = self._conn.execute(
                "SELECT payload_json FROM cases WHERE agent = ? ORDER BY created_at DESC",
                (agent,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT payload_json FROM cases ORDER BY created_at DESC"
            ).fetchall()
        return [CaseRecord.model_validate_json(r[0]) for r in rows]

    def apply_decision(
        self,
        *,
        case_id: str,
        analyst_id: str,
        decision: str,
        comment: str,
    ) -> CaseRecord:
        record = self.get(case_id)
        if record is None:
            raise KeyError(f"Case not found: {case_id}")
        new_status = "approved" if decision == "approve" else "rejected"
        updated = record.model_copy(
            update={
                "status": new_status,
                "decision_by": analyst_id,
                "decision_comment": comment,
                "decision_at": utc_now_iso(),
            }
        )
        self.upsert(updated)
        return updated
