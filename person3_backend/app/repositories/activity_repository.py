"""SQLite repository for Person 5 observed activity events and separate risk assessments."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from app.database import DEFAULT_BUSY_TIMEOUT_MS, get_connection, utc_now_iso
from app.models.activity import (
    ActivityEventRecord,
    ActivityEventType,
    ActivityRiskAssessment,
    ActivitySource,
    ActivityTimelineItem,
    AssessmentStatus,
    EvidenceStatus,
)
from app.schemas import SeverityLevel


class EventIdConflictError(ValueError):
    """Raised when an existing event_id is resubmitted with a different payload."""


class ActivityRepository:
    """Transactional data-access layer for observed activity evidence and risk assessments."""

    def __init__(self, db_path: str, *, busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS) -> None:
        self.db_path = db_path
        self.busy_timeout_ms = busy_timeout_ms

    def _conn(self, *, immediate: bool = False):
        return get_connection(
            self.db_path,
            immediate=immediate,
            busy_timeout_ms=self.busy_timeout_ms,
        )

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> ActivityEventRecord:
        return ActivityEventRecord(
            id=row["id"],
            event_id=row["event_id"],
            event_type=ActivityEventType(row["event_type"]),
            source=ActivitySource(row["source"]),
            timestamp_utc=row["timestamp_utc"],
            device_id=row["device_id"],
            correlation_id=row["correlation_id"],
            evidence_status=EvidenceStatus(row["evidence_status"]),
            details=json.loads(row["details_json"]),
            agent_name=row["agent_name"],
            created_at=row["created_at"],
        )

    @staticmethod
    def _row_to_assessment(row: sqlite3.Row) -> ActivityRiskAssessment:
        return ActivityRiskAssessment(
            id=row["id"],
            activity_event_id=row["activity_event_id"],
            correlation_id=row["correlation_id"],
            assessment_status=AssessmentStatus(row["assessment_status"]),
            risk_score=row["risk_score"],
            severity=SeverityLevel(row["severity"]),
            summary=row["summary"],
            reasons=json.loads(row["reasons_json"]),
            matched_evidence_id=row["matched_evidence_id"],
            evaluated_at=row["evaluated_at"],
        )

    def store_event_with_assessment(
        self,
        *,
        event_id: str,
        event_type: ActivityEventType,
        source: ActivitySource,
        timestamp_utc: str,
        device_id: str,
        correlation_id: str | None,
        evidence_status: EvidenceStatus,
        details: dict[str, Any],
        payload_sha256: str,
        agent_name: str,
        assessment_status: AssessmentStatus,
        risk_score: int,
        severity: SeverityLevel,
        summary: str,
        reasons: list[str],
        matched_evidence_id: int | None,
    ) -> tuple[bool, ActivityEventRecord, ActivityRiskAssessment]:
        """Atomically persist an observed activity event and its separate risk assessment.

        Idempotency:
        - If `event_id` already exists with the same `payload_sha256`, returns
          `(True, existing_event, existing_assessment)` without creating duplicates.
        - If `event_id` already exists with a different `payload_sha256`, raises
          `EventIdConflictError`.
        """
        now = utc_now_iso()
        with self._conn(immediate=True) as conn:
            existing = conn.execute(
                "SELECT * FROM activity_events WHERE event_id = ?",
                (event_id,),
            ).fetchone()
            if existing is not None:
                if existing["payload_sha256"] != payload_sha256:
                    raise EventIdConflictError(
                        f"Event ID '{event_id}' already exists with a different payload."
                    )
                existing_assess = conn.execute(
                    "SELECT * FROM activity_risk_assessments WHERE activity_event_id = ?",
                    (existing["id"],),
                ).fetchone()
                return (
                    True,
                    self._row_to_event(existing),
                    self._row_to_assessment(existing_assess),
                )

            cur = conn.execute(
                """
                INSERT INTO activity_events (
                    event_id, event_type, source, timestamp_utc, device_id,
                    correlation_id, evidence_status, details_json, payload_sha256,
                    agent_name, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    event_type.value,
                    source.value,
                    timestamp_utc,
                    device_id,
                    correlation_id,
                    evidence_status.value,
                    json.dumps(details, sort_keys=True),
                    payload_sha256,
                    agent_name,
                    now,
                ),
            )
            row_id = cur.lastrowid

            a_cur = conn.execute(
                """
                INSERT INTO activity_risk_assessments (
                    activity_event_id, correlation_id, assessment_status, risk_score,
                    severity, summary, reasons_json, matched_evidence_id, evaluated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row_id,
                    correlation_id,
                    assessment_status.value,
                    risk_score,
                    severity.value,
                    summary,
                    json.dumps(reasons),
                    matched_evidence_id,
                    now,
                ),
            )

            ev_row = conn.execute(
                "SELECT * FROM activity_events WHERE id = ?",
                (row_id,),
            ).fetchone()
            as_row = conn.execute(
                "SELECT * FROM activity_risk_assessments WHERE id = ?",
                (a_cur.lastrowid,),
            ).fetchone()
            return False, self._row_to_event(ev_row), self._row_to_assessment(as_row)

    def get_event_by_event_id(self, event_id: str) -> ActivityTimelineItem | None:
        with self._conn() as conn:
            ev_row = conn.execute(
                "SELECT * FROM activity_events WHERE event_id = ?",
                (event_id,),
            ).fetchone()
            if ev_row is None:
                return None
            as_row = conn.execute(
                "SELECT * FROM activity_risk_assessments WHERE activity_event_id = ?",
                (ev_row["id"],),
            ).fetchone()
            return ActivityTimelineItem(
                event=self._row_to_event(ev_row),
                risk_assessment=self._row_to_assessment(as_row) if as_row else None,
            )

    def list_by_correlation(self, correlation_id: str) -> list[ActivityTimelineItem]:
        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT * FROM activity_events
                WHERE correlation_id = ?
                ORDER BY timestamp_utc ASC, id ASC
                """,
                (correlation_id,),
            ).fetchall()
            items: list[ActivityTimelineItem] = []
            for ev_row in rows:
                as_row = conn.execute(
                    "SELECT * FROM activity_risk_assessments WHERE activity_event_id = ?",
                    (ev_row["id"],),
                ).fetchone()
                items.append(
                    ActivityTimelineItem(
                        event=self._row_to_event(ev_row),
                        risk_assessment=self._row_to_assessment(as_row) if as_row else None,
                    )
                )
            return items

    def list_timeline(
        self,
        *,
        device_id: str | None = None,
        correlation_id: str | None = None,
        event_type: ActivityEventType | None = None,
        source: ActivitySource | None = None,
        from_utc: str | None = None,
        to_utc: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[int, list[ActivityTimelineItem]]:
        clauses: list[str] = []
        params: list[Any] = []
        if device_id is not None:
            clauses.append("device_id = ?")
            params.append(device_id)
        if correlation_id is not None:
            clauses.append("correlation_id = ?")
            params.append(correlation_id)
        if event_type is not None:
            clauses.append("event_type = ?")
            params.append(event_type.value)
        if source is not None:
            clauses.append("source = ?")
            params.append(source.value)
        if from_utc is not None:
            clauses.append("timestamp_utc >= ?")
            params.append(from_utc)
        if to_utc is not None:
            clauses.append("timestamp_utc <= ?")
            params.append(to_utc)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._conn() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) FROM activity_events {where_sql}",
                params,
            ).fetchone()[0]
            rows = conn.execute(
                f"""
                SELECT * FROM activity_events
                {where_sql}
                ORDER BY timestamp_utc DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
            items: list[ActivityTimelineItem] = []
            for ev_row in rows:
                as_row = conn.execute(
                    "SELECT * FROM activity_risk_assessments WHERE activity_event_id = ?",
                    (ev_row["id"],),
                ).fetchone()
                items.append(
                    ActivityTimelineItem(
                        event=self._row_to_event(ev_row),
                        risk_assessment=self._row_to_assessment(as_row) if as_row else None,
                    )
                )
            return total, items

    def list_pending_periodic_events(self, *, limit: int = 100) -> list[ActivityEventRecord]:
        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT e.*
                FROM activity_events e
                JOIN activity_risk_assessments a ON a.activity_event_id = e.id
                WHERE a.assessment_status = 'pending_periodic'
                ORDER BY e.id ASC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [self._row_to_event(r) for r in rows]

    def update_assessment(
        self,
        *,
        activity_event_id: int,
        assessment_status: AssessmentStatus,
        risk_score: int,
        severity: SeverityLevel,
        summary: str,
        reasons: list[str],
        matched_evidence_id: int | None,
    ) -> None:
        now = utc_now_iso()
        with self._conn(immediate=True) as conn:
            conn.execute(
                """
                UPDATE activity_risk_assessments
                SET assessment_status = ?,
                    risk_score = ?,
                    severity = ?,
                    summary = ?,
                    reasons_json = ?,
                    matched_evidence_id = ?,
                    evaluated_at = ?
                WHERE activity_event_id = ?
                """,
                (
                    assessment_status.value,
                    risk_score,
                    severity.value,
                    summary,
                    json.dumps(reasons),
                    matched_evidence_id,
                    now,
                    activity_event_id,
                ),
            )
