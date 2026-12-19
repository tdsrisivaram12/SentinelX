"""SQLite repository for scan history, Evidence Book, auth, alerts, modes, and reports."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import sqlite3
from typing import Any

from app.database import DEFAULT_BUSY_TIMEOUT_MS, get_connection, utc_now_iso
from app.schemas import (
    AlertItem,
    AlertStatus,
    EvidenceCreate,
    EvidenceEntry,
    EvidenceUpdate,
    EvidenceVerificationAuditItem,
    IndicatorType,
    ModeConfig,
    ModeUpdateRequest,
    MonitoringAgentOut,
    OperatingMode,
    PeriodicRunRecord,
    PromotionIndicatorType,
    ReportItem,
    ReportStatus,
    ScanResponse,
    ScanSource,
    SecurityAction,
    SeverityLevel,
    StatsSummary,
    ThreatStatus,
    UserOut,
    UserRole,
)
from app.services.url_analyzer import normalize_domain_indicator, validate_and_normalize_url

_SEVERITY_RANK = {
    SeverityLevel.LOW: 1,
    SeverityLevel.MEDIUM: 2,
    SeverityLevel.HIGH: 3,
    SeverityLevel.CRITICAL: 4,
}


class DuplicateIndicatorError(ValueError):
    """Raised when attempting to insert a duplicate Evidence Book entry."""


class DuplicateUserError(ValueError):
    """Raised when attempting to register a duplicate username or monitoring agent."""


class ReportNotFoundError(LookupError):
    """Raised when a report ID does not exist."""


class ReportAlreadyReviewedError(ValueError):
    """Raised when trying to re-review an already finalized user report."""


class Repository:
    """Data-access layer encapsulating all SQLite queries and atomic transactions."""

    def __init__(self, db_path: str, *, busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS) -> None:
        self.db_path = db_path
        self.busy_timeout_ms = busy_timeout_ms

    def _conn(self, *, immediate: bool = False):
        return get_connection(
            self.db_path,
            immediate=immediate,
            busy_timeout_ms=self.busy_timeout_ms,
        )

    # ------------------------------------------------------------------
    # Users, Tokens & Monitoring Agents
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_user(row: sqlite3.Row) -> UserOut:
        return UserOut(
            id=row["id"],
            username=row["username"],
            role=UserRole(row["role"]),
            is_active=bool(row["is_active"]),
            created_at=row["created_at"],
        )

    def create_user(self, *, username: str, password_hash: str, role: UserRole) -> UserOut:
        now = utc_now_iso()
        try:
            with self._conn(immediate=True) as conn:
                cur = conn.execute(
                    """
                    INSERT INTO users (username, password_hash, role, is_active, created_at, updated_at)
                    VALUES (?, ?, ?, 1, ?, ?)
                    """,
                    (username, password_hash, role.value, now, now),
                )
                row = conn.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()
                return self._row_to_user(row)
        except sqlite3.IntegrityError as exc:
            raise DuplicateUserError(f"Username '{username}' is already registered.") from exc

    def get_user_auth_record(self, username: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            return dict(row) if row else None

    def get_user_by_id(self, user_id: int) -> UserOut | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return self._row_to_user(row) if row else None

    def list_users(self) -> list[UserOut]:
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM users ORDER BY id ASC").fetchall()
            return [self._row_to_user(r) for r in rows]

    def revoke_token(self, *, jti: str, expires_at: str) -> None:
        with self._conn(immediate=True) as conn:
            conn.execute(
                "INSERT OR IGNORE INTO revoked_tokens (jti, expires_at, revoked_at) VALUES (?, ?, ?)",
                (jti, expires_at, utc_now_iso()),
            )

    def is_token_revoked(self, jti: str) -> bool:
        with self._conn() as conn:
            row = conn.execute("SELECT 1 FROM revoked_tokens WHERE jti = ?", (jti,)).fetchone()
            return row is not None

    @staticmethod
    def _row_to_agent(row: sqlite3.Row) -> MonitoringAgentOut:
        return MonitoringAgentOut(
            id=row["id"],
            agent_name=row["agent_name"],
            key_prefix=row["key_prefix"],
            is_active=bool(row["is_active"]),
            created_by=row["created_by"],
            created_at=row["created_at"],
            last_seen_at=row["last_seen_at"],
        )

    def create_monitoring_agent(
        self,
        *,
        agent_name: str,
        key_prefix: str,
        api_key_hash: str,
        created_by: str,
    ) -> MonitoringAgentOut:
        now = utc_now_iso()
        try:
            with self._conn(immediate=True) as conn:
                cur = conn.execute(
                    """
                    INSERT INTO monitoring_agents (
                        agent_name, key_prefix, api_key_hash, is_active, created_by, created_at
                    ) VALUES (?, ?, ?, 1, ?, ?)
                    """,
                    (agent_name, key_prefix, api_key_hash, created_by, now),
                )
                row = conn.execute(
                    "SELECT * FROM monitoring_agents WHERE id = ?",
                    (cur.lastrowid,),
                ).fetchone()
                return self._row_to_agent(row)
        except sqlite3.IntegrityError as exc:
            raise DuplicateUserError(f"Monitoring agent '{agent_name}' already exists.") from exc

    def authenticate_monitoring_agent(self, api_key_hash: str) -> MonitoringAgentOut | None:
        now = utc_now_iso()
        with self._conn(immediate=True) as conn:
            row = conn.execute(
                "SELECT * FROM monitoring_agents WHERE api_key_hash = ? AND is_active = 1",
                (api_key_hash,),
            ).fetchone()
            if row is None:
                return None
            conn.execute(
                "UPDATE monitoring_agents SET last_seen_at = ? WHERE id = ?",
                (now, row["id"]),
            )
            updated = conn.execute(
                "SELECT * FROM monitoring_agents WHERE id = ?",
                (row["id"],),
            ).fetchone()
            return self._row_to_agent(updated)

    def list_monitoring_agents(self) -> list[MonitoringAgentOut]:
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM monitoring_agents ORDER BY id ASC").fetchall()
            return [self._row_to_agent(r) for r in rows]

    def revoke_monitoring_agent(self, agent_id: int) -> bool:
        with self._conn(immediate=True) as conn:
            cur = conn.execute(
                "UPDATE monitoring_agents SET is_active = 0 WHERE id = ?",
                (agent_id,),
            )
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Evidence Book
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_evidence(row: sqlite3.Row) -> EvidenceEntry:
        keys = row.keys()
        return EvidenceEntry(
            id=row["id"],
            indicator_type=IndicatorType(row["indicator_type"]),
            value=row["value"],
            threat_type=row["threat_type"],
            severity=SeverityLevel(row["severity"]),
            confidence=row["confidence"],
            verified=bool(row["verified"]),
            source=row["source"],
            description=row["description"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            verified_by=row["verified_by"] if "verified_by" in keys else None,
            verified_at=row["verified_at"] if "verified_at" in keys else None,
            created_by=row["created_by"] if "created_by" in keys else None,
        )

    @staticmethod
    def _row_to_verification_audit(row: sqlite3.Row) -> EvidenceVerificationAuditItem:
        return EvidenceVerificationAuditItem(
            id=row["id"],
            evidence_id=row["evidence_id"],
            old_verified=bool(row["old_verified"]),
            new_verified=bool(row["new_verified"]),
            changed_by=row["changed_by"],
            reason=row["reason"],
            report_id=row["report_id"],
            changed_at=row["changed_at"],
        )

    def create_evidence(
        self,
        payload: EvidenceCreate,
        normalized_value: str,
        *,
        actor_username: str = "system",
    ) -> EvidenceEntry:
        now = utc_now_iso()
        verified_by = actor_username if payload.verified else None
        verified_at = now if payload.verified else None
        try:
            with self._conn(immediate=True) as conn:
                cur = conn.execute(
                    """
                    INSERT INTO evidence_entries (
                        indicator_type, value, threat_type, severity, confidence,
                        verified, source, description, created_at, updated_at,
                        verified_by, verified_at, created_by
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        payload.indicator_type.value,
                        normalized_value,
                        payload.threat_type.strip().lower(),
                        payload.severity.value,
                        payload.confidence,
                        1 if payload.verified else 0,
                        payload.source.strip(),
                        payload.description.strip(),
                        now,
                        now,
                        verified_by,
                        verified_at,
                        actor_username,
                    ),
                )
                entry_id = cur.lastrowid
                if payload.verified:
                    conn.execute(
                        """
                        INSERT INTO evidence_verification_audit (
                            evidence_id, old_verified, new_verified, changed_by, reason, report_id, changed_at
                        ) VALUES (?, 0, 1, ?, 'Created as verified evidence', NULL, ?)
                        """,
                        (entry_id, actor_username, now),
                    )
                row = conn.execute(
                    "SELECT * FROM evidence_entries WHERE id = ?",
                    (entry_id,),
                ).fetchone()
                return self._row_to_evidence(row)
        except sqlite3.IntegrityError as exc:
            raise DuplicateIndicatorError(
                f"Indicator ({payload.indicator_type.value}, '{normalized_value}') already exists."
            ) from exc

    def get_evidence(self, entry_id: int) -> EvidenceEntry | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM evidence_entries WHERE id = ?",
                (entry_id,),
            ).fetchone()
            return self._row_to_evidence(row) if row else None

    def list_evidence(
        self,
        *,
        indicator_type: IndicatorType | None = None,
        verified: bool | None = None,
        search: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[int, list[EvidenceEntry]]:
        clauses: list[str] = []
        params: list[Any] = []
        if indicator_type is not None:
            clauses.append("indicator_type = ?")
            params.append(indicator_type.value)
        if verified is not None:
            clauses.append("verified = ?")
            params.append(1 if verified else 0)
        if search:
            clauses.append("(value LIKE ? OR threat_type LIKE ? OR description LIKE ?)")
            pattern = f"%{search.strip()}%"
            params.extend([pattern, pattern, pattern])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._conn() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) FROM evidence_entries {where_sql}",
                params,
            ).fetchone()[0]
            rows = conn.execute(
                f"""
                SELECT * FROM evidence_entries
                {where_sql}
                ORDER BY verified DESC, confidence DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
            return total, [self._row_to_evidence(r) for r in rows]

    def update_evidence(
        self,
        entry_id: int,
        payload: EvidenceUpdate,
        *,
        actor_username: str = "system",
    ) -> EvidenceEntry | None:
        with self._conn(immediate=True) as conn:
            existing = conn.execute(
                "SELECT * FROM evidence_entries WHERE id = ?",
                (entry_id,),
            ).fetchone()
            if existing is None:
                return None

            now = utc_now_iso()
            updates: list[str] = []
            params: list[Any] = []
            if payload.threat_type is not None:
                updates.append("threat_type = ?")
                params.append(payload.threat_type.strip().lower())
            if payload.severity is not None:
                updates.append("severity = ?")
                params.append(payload.severity.value)
            if payload.confidence is not None:
                updates.append("confidence = ?")
                params.append(payload.confidence)
            if payload.description is not None:
                updates.append("description = ?")
                params.append(payload.description.strip())

            old_verified = bool(existing["verified"])
            verification_changed = (
                payload.verified is not None and payload.verified != old_verified
            )
            if payload.verified is not None:
                updates.append("verified = ?")
                params.append(1 if payload.verified else 0)
                if verification_changed:
                    updates.append("verified_by = ?")
                    params.append(actor_username)
                    updates.append("verified_at = ?")
                    params.append(now)

            if not updates:
                return self._row_to_evidence(existing)

            updates.append("updated_at = ?")
            params.append(now)
            params.append(entry_id)

            conn.execute(
                f"UPDATE evidence_entries SET {', '.join(updates)} WHERE id = ?",
                params,
            )

            if verification_changed:
                reason = (
                    (payload.verification_reason or "").strip()
                    or ("Verified by reviewer" if payload.verified else "Unverified by reviewer")
                )
                conn.execute(
                    """
                    INSERT INTO evidence_verification_audit (
                        evidence_id, old_verified, new_verified, changed_by, reason, report_id, changed_at
                    ) VALUES (?, ?, ?, ?, ?, NULL, ?)
                    """,
                    (
                        entry_id,
                        1 if old_verified else 0,
                        1 if payload.verified else 0,
                        actor_username,
                        reason,
                        now,
                    ),
                )

            row = conn.execute(
                "SELECT * FROM evidence_entries WHERE id = ?",
                (entry_id,),
            ).fetchone()
            return self._row_to_evidence(row)

    def list_evidence_verification_audit(self, entry_id: int) -> list[EvidenceVerificationAuditItem]:
        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT * FROM evidence_verification_audit
                WHERE evidence_id = ?
                ORDER BY id DESC
                """,
                (entry_id,),
            ).fetchall()
            return [self._row_to_verification_audit(r) for r in rows]

    def delete_evidence(self, entry_id: int) -> bool:
        with self._conn(immediate=True) as conn:
            cur = conn.execute("DELETE FROM evidence_entries WHERE id = ?", (entry_id,))
            return cur.rowcount > 0

    def find_exact_evidence(self, indicator_type: IndicatorType, value: str) -> EvidenceEntry | None:
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT * FROM evidence_entries
                WHERE indicator_type = ? AND value = ?
                ORDER BY verified DESC, confidence DESC
                LIMIT 1
                """,
                (indicator_type.value, value),
            ).fetchone()
            return self._row_to_evidence(row) if row else None

    def find_domain_candidates(self, domain_candidates: list[str]) -> list[EvidenceEntry]:
        if not domain_candidates:
            return []
        placeholders = ",".join("?" for _ in domain_candidates)
        with self._conn() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM evidence_entries
                WHERE indicator_type = 'domain' AND value IN ({placeholders})
                ORDER BY verified DESC, confidence DESC
                """,
                domain_candidates,
            ).fetchall()
            return [self._row_to_evidence(r) for r in rows]

    def list_pattern_evidence(self) -> list[EvidenceEntry]:
        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT * FROM evidence_entries
                WHERE indicator_type = 'pattern'
                ORDER BY verified DESC, confidence DESC
                """
            ).fetchall()
            return [self._row_to_evidence(r) for r in rows]

    # ------------------------------------------------------------------
    # Scan History
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_scan(row: sqlite3.Row) -> ScanResponse:
        return ScanResponse(
            scan_id=row["id"],
            url=row["original_url"],
            normalized_url=row["normalized_url"],
            hostname=row["hostname"],
            domain=row["domain"],
            source=ScanSource(row["source"]),
            mode=OperatingMode(row["mode"]),
            status=ThreatStatus(row["status"]),
            action=SecurityAction(row["action"]),
            risk_score=row["risk_score"],
            threat_type=row["threat_type"],
            evidence_matched=bool(row["evidence_matched"]),
            evidence_id=row["evidence_id"],
            ml_used=bool(row["ml_used"]),
            ml_available=bool(row["ml_available"]),
            reasons=json.loads(row["reasons_json"]),
            created_at=row["created_at"],
        )

    def create_scan_record(
        self,
        *,
        original_url: str,
        normalized_url: str,
        hostname: str,
        domain: str,
        source: ScanSource,
        mode: OperatingMode,
        status: ThreatStatus,
        action: SecurityAction,
        risk_score: int,
        threat_type: str,
        evidence_matched: bool,
        evidence_id: int | None,
        ml_used: bool,
        ml_available: bool,
        reasons: list[str],
    ) -> ScanResponse:
        now = utc_now_iso()
        with self._conn(immediate=True) as conn:
            cur = conn.execute(
                """
                INSERT INTO scan_history (
                    original_url, normalized_url, hostname, domain, source, mode,
                    status, action, risk_score, threat_type, evidence_matched,
                    evidence_id, ml_used, ml_available, reasons_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    original_url,
                    normalized_url,
                    hostname,
                    domain,
                    source.value,
                    mode.value,
                    status.value,
                    action.value,
                    risk_score,
                    threat_type,
                    1 if evidence_matched else 0,
                    evidence_id,
                    1 if ml_used else 0,
                    1 if ml_available else 0,
                    json.dumps(reasons),
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM scan_history WHERE id = ?",
                (cur.lastrowid,),
            ).fetchone()
            return self._row_to_scan(row)

    def get_scan(self, scan_id: int) -> ScanResponse | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM scan_history WHERE id = ?",
                (scan_id,),
            ).fetchone()
            return self._row_to_scan(row) if row else None

    def list_scans(
        self,
        *,
        status: ThreatStatus | None = None,
        mode: OperatingMode | None = None,
        source: ScanSource | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[int, list[ScanResponse]]:
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)
        if mode is not None:
            clauses.append("mode = ?")
            params.append(mode.value)
        if source is not None:
            clauses.append("source = ?")
            params.append(source.value)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._conn() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) FROM scan_history {where_sql}",
                params,
            ).fetchone()[0]
            rows = conn.execute(
                f"""
                SELECT * FROM scan_history
                {where_sql}
                ORDER BY id DESC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()
            return total, [self._row_to_scan(r) for r in rows]

    # ------------------------------------------------------------------
    # Alerts
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_alert(row: sqlite3.Row) -> AlertItem:
        return AlertItem(
            id=row["id"],
            scan_id=row["scan_id"],
            url=row["url"],
            domain=row["domain"],
            severity=SeverityLevel(row["severity"]),
            threat_type=row["threat_type"],
            action=SecurityAction(row["action"]),
            status=AlertStatus(row["status"]),
            message=row["message"],
            source=row["source"],
            created_at=row["created_at"],
            acknowledged_at=row["acknowledged_at"],
        )

    def create_alert(
        self,
        *,
        scan_id: int | None,
        url: str,
        domain: str,
        severity: SeverityLevel,
        threat_type: str,
        action: SecurityAction,
        message: str,
        source: str,
    ) -> AlertItem:
        now = utc_now_iso()
        with self._conn(immediate=True) as conn:
            cur = conn.execute(
                """
                INSERT INTO alerts (
                    scan_id, url, domain, severity, threat_type,
                    action, status, message, source, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)
                """,
                (
                    scan_id,
                    url,
                    domain,
                    severity.value,
                    threat_type,
                    action.value,
                    message,
                    source,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM alerts WHERE id = ?", (cur.lastrowid,)).fetchone()
            return self._row_to_alert(row)

    def list_alerts(
        self,
        *,
        status: AlertStatus | None = None,
        severity: SeverityLevel | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[int, list[AlertItem]]:
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)
        if severity is not None:
            clauses.append("severity = ?")
            params.append(severity.value)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._conn() as conn:
            total = conn.execute(f"SELECT COUNT(*) FROM alerts {where_sql}", params).fetchone()[0]
            rows = conn.execute(
                f"SELECT * FROM alerts {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
            return total, [self._row_to_alert(r) for r in rows]

    def update_alert_status(self, alert_id: int, status: AlertStatus) -> AlertItem | None:
        ack_at = utc_now_iso() if status in (AlertStatus.ACKNOWLEDGED, AlertStatus.RESOLVED) else None
        with self._conn(immediate=True) as conn:
            cur = conn.execute(
                "UPDATE alerts SET status = ?, acknowledged_at = COALESCE(?, acknowledged_at) WHERE id = ?",
                (status.value, ack_at, alert_id),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            return self._row_to_alert(row)

    # ------------------------------------------------------------------
    # Operating Modes & Periodic Schedule State
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_mode(row: sqlite3.Row) -> ModeConfig:
        keys = row.keys()
        return ModeConfig(
            active_mode=OperatingMode(row["active_mode"]),
            periodic_interval_minutes=row["periodic_interval_minutes"],
            auto_block_threshold=row["auto_block_threshold"],
            warn_threshold=row["warn_threshold"],
            monitoring_enabled=bool(row["monitoring_enabled"]),
            updated_at=row["updated_at"],
            last_periodic_run_at=row["last_periodic_run_at"] if "last_periodic_run_at" in keys else None,
            next_periodic_run_at=row["next_periodic_run_at"] if "next_periodic_run_at" in keys else None,
        )

    def get_mode_config(self) -> ModeConfig:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM mode_settings WHERE id = 1").fetchone()
            return self._row_to_mode(row)

    def update_mode_config(self, payload: ModeUpdateRequest) -> ModeConfig:
        with self._conn(immediate=True) as conn:
            row = conn.execute("SELECT * FROM mode_settings WHERE id = 1").fetchone()
            current = self._row_to_mode(row)
            new_mode = payload.active_mode or current.active_mode
            new_interval = (
                payload.periodic_interval_minutes
                if payload.periodic_interval_minutes is not None
                else current.periodic_interval_minutes
            )
            new_block = (
                payload.auto_block_threshold
                if payload.auto_block_threshold is not None
                else current.auto_block_threshold
            )
            new_warn = (
                payload.warn_threshold
                if payload.warn_threshold is not None
                else current.warn_threshold
            )
            if new_warn >= new_block:
                raise ValueError("warn_threshold must be strictly lower than auto_block_threshold.")

            new_monitoring = (
                payload.monitoring_enabled
                if payload.monitoring_enabled is not None
                else current.monitoring_enabled
            )
            now_dt = datetime.now(timezone.utc)
            now_iso = now_dt.isoformat()

            next_run = current.next_periodic_run_at
            last_run = current.last_periodic_run_at
            if new_mode == OperatingMode.PERIODIC and new_monitoring:
                # If newly switched into periodic mode or interval changed, schedule cleanly
                if (
                    current.active_mode != OperatingMode.PERIODIC
                    or not current.monitoring_enabled
                ):
                    # Due immediately on first periodic sweep unless a recent run exists
                    next_run = now_iso
                elif payload.periodic_interval_minutes is not None and last_run:
                    last_dt = datetime.fromisoformat(last_run)
                    next_run = (last_dt + timedelta(minutes=new_interval)).isoformat()
            elif new_mode != OperatingMode.PERIODIC:
                next_run = None

            conn.execute(
                """
                UPDATE mode_settings
                SET active_mode = ?,
                    periodic_interval_minutes = ?,
                    auto_block_threshold = ?,
                    warn_threshold = ?,
                    monitoring_enabled = ?,
                    next_periodic_run_at = ?,
                    updated_at = ?
                WHERE id = 1
                """,
                (
                    new_mode.value,
                    new_interval,
                    new_block,
                    new_warn,
                    1 if new_monitoring else 0,
                    next_run,
                    now_iso,
                ),
            )
            updated = conn.execute("SELECT * FROM mode_settings WHERE id = 1").fetchone()
            return self._row_to_mode(updated)

    def try_acquire_periodic_lease(self, *, owner_id: str, lease_seconds: int = 30) -> bool:
        """Atomically acquire the periodic scheduler lease to avoid duplicate jobs across workers."""
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        lease_until = (now_dt + timedelta(seconds=lease_seconds)).isoformat()
        with self._conn(immediate=True) as conn:
            cur = conn.execute(
                """
                UPDATE mode_settings
                SET worker_lock_owner = ?, worker_lock_until = ?
                WHERE id = 1
                  AND active_mode = 'periodic'
                  AND monitoring_enabled = 1
                  AND (worker_lock_until IS NULL OR worker_lock_until <= ? OR worker_lock_owner = ?)
                """,
                (owner_id, lease_until, now_iso, owner_id),
            )
            return cur.rowcount == 1

    def release_periodic_lease(self, *, owner_id: str) -> None:
        with self._conn(immediate=True) as conn:
            conn.execute(
                """
                UPDATE mode_settings
                SET worker_lock_owner = NULL, worker_lock_until = NULL
                WHERE id = 1 AND worker_lock_owner = ?
                """,
                (owner_id,),
            )

    def mark_periodic_run_completed(
        self,
        *,
        triggered_by: str,
        status: str,
        events_evaluated: int,
        started_at: str,
        completed_at: str,
        notes: str,
        interval_minutes: int,
    ) -> PeriodicRunRecord:
        completed_dt = datetime.fromisoformat(completed_at)
        next_run_iso = (completed_dt + timedelta(minutes=interval_minutes)).isoformat()
        with self._conn(immediate=True) as conn:
            conn.execute(
                """
                UPDATE mode_settings
                SET last_periodic_run_at = ?, next_periodic_run_at = ?, updated_at = ?
                WHERE id = 1
                """,
                (completed_at, next_run_iso, completed_at),
            )
            cur = conn.execute(
                """
                INSERT INTO periodic_scan_runs (
                    triggered_by, status, events_evaluated, started_at, completed_at, notes
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (triggered_by, status, events_evaluated, started_at, completed_at, notes),
            )
            row = conn.execute(
                "SELECT * FROM periodic_scan_runs WHERE id = ?",
                (cur.lastrowid,),
            ).fetchone()
            return PeriodicRunRecord(
                id=row["id"],
                triggered_by=row["triggered_by"],
                status=row["status"],
                events_evaluated=row["events_evaluated"],
                started_at=row["started_at"],
                completed_at=row["completed_at"],
                notes=row["notes"],
            )

    def list_periodic_runs(self, *, limit: int = 20) -> list[PeriodicRunRecord]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM periodic_scan_runs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [
                PeriodicRunRecord(
                    id=r["id"],
                    triggered_by=r["triggered_by"],
                    status=r["status"],
                    events_evaluated=r["events_evaluated"],
                    started_at=r["started_at"],
                    completed_at=r["completed_at"],
                    notes=r["notes"],
                )
                for r in rows
            ]

    # ------------------------------------------------------------------
    # User Reports & Transactional Promotion
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_report(row: sqlite3.Row) -> ReportItem:
        keys = row.keys()
        return ReportItem(
            id=row["id"],
            url=row["url"],
            normalized_url=row["normalized_url"],
            hostname=row["hostname"],
            domain=row["domain"],
            threat_type=row["threat_type"],
            description=row["description"],
            reporter=row["reporter"],
            status=ReportStatus(row["status"]),
            promoted_evidence_id=row["promoted_evidence_id"],
            created_at=row["created_at"],
            reviewed_at=row["reviewed_at"],
            reviewed_by=row["reviewed_by"] if "reviewed_by" in keys else None,
        )

    def create_report(
        self,
        *,
        url: str,
        normalized_url: str,
        hostname: str,
        domain: str,
        threat_type: str,
        description: str,
        reporter: str,
    ) -> ReportItem:
        now = utc_now_iso()
        with self._conn(immediate=True) as conn:
            cur = conn.execute(
                """
                INSERT INTO user_reports (
                    url, normalized_url, hostname, domain, threat_type,
                    description, reporter, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)
                """,
                (
                    url,
                    normalized_url,
                    hostname,
                    domain,
                    threat_type.strip().lower(),
                    description.strip(),
                    reporter.strip(),
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM user_reports WHERE id = ?",
                (cur.lastrowid,),
            ).fetchone()
            return self._row_to_report(row)

    def get_report(self, report_id: int) -> ReportItem | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM user_reports WHERE id = ?",
                (report_id,),
            ).fetchone()
            return self._row_to_report(row) if row else None

    def list_reports(
        self,
        *,
        status: ReportStatus | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[int, list[ReportItem]]:
        where_sql = "WHERE status = ?" if status is not None else ""
        params: list[Any] = [status.value] if status is not None else []
        with self._conn() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) FROM user_reports {where_sql}",
                params,
            ).fetchone()[0]
            rows = conn.execute(
                f"SELECT * FROM user_reports {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
            return total, [self._row_to_report(r) for r in rows]

    def review_and_promote_report(
        self,
        report_id: int,
        *,
        status: ReportStatus,
        promote_to_evidence: bool,
        indicator_type: PromotionIndicatorType,
        severity: SeverityLevel,
        reviewer_username: str,
        review_notes: str = "",
        max_url_length: int = 2048,
        before_commit_hook: Any = None,
    ) -> ReportItem:
        """Atomically review a user report and (if verified + requested) promote/verify evidence.

        Handles:
        - Single `BEGIN IMMEDIATE` transaction so report review and Evidence Book update
          either succeed together or roll back completely.
        - Existing unverified Evidence Book entries: upgrades `verified` from 0 -> 1,
          records reviewer and timestamp, preserves original history, and avoids duplicates.
        - Clear distinction between `url`, `domain` (registrable domain), and `subdomain`
          (exact hostname). Never converts hostnames into regex patterns.
        """
        now = utc_now_iso()
        with self._conn(immediate=True) as conn:
            report_row = conn.execute(
                "SELECT * FROM user_reports WHERE id = ?",
                (report_id,),
            ).fetchone()
            if report_row is None:
                raise ReportNotFoundError(f"Report {report_id} not found.")

            current_status = ReportStatus(report_row["status"])
            if current_status != ReportStatus.PENDING:
                raise ReportAlreadyReviewedError(
                    f"Report {report_id} was already reviewed with status '{current_status.value}'."
                )

            promoted_id: int | None = None
            if status == ReportStatus.VERIFIED and promote_to_evidence:
                if indicator_type == PromotionIndicatorType.PATTERN:
                    raise ValueError(
                        "Cannot automatically promote a report into a regex pattern."
                    )

                if indicator_type == PromotionIndicatorType.URL:
                    target_type = IndicatorType.URL
                    target_value = validate_and_normalize_url(
                        report_row["normalized_url"], max_length=max_url_length
                    ).normalized_url
                elif indicator_type == PromotionIndicatorType.SUBDOMAIN:
                    target_type = IndicatorType.DOMAIN
                    target_value = normalize_domain_indicator(report_row["hostname"])
                else:
                    # PromotionIndicatorType.DOMAIN -> registrable domain
                    target_type = IndicatorType.DOMAIN
                    target_value = normalize_domain_indicator(report_row["domain"])

                existing = conn.execute(
                    """
                    SELECT * FROM evidence_entries
                    WHERE indicator_type = ? AND value = ?
                    """,
                    (target_type.value, target_value),
                ).fetchone()

                note_suffix = (
                    f"Verified from user report #{report_id} by {reviewer_username}"
                    + (f": {review_notes.strip()}" if review_notes.strip() else "")
                )

                if existing is not None:
                    promoted_id = existing["id"]
                    old_verified = bool(existing["verified"])
                    existing_sev = SeverityLevel(existing["severity"])
                    new_sev = (
                        severity
                        if _SEVERITY_RANK[severity] > _SEVERITY_RANK[existing_sev]
                        else existing_sev
                    )
                    new_conf = max(int(existing["confidence"]), 92)
                    existing_desc = (existing["description"] or "").strip()
                    merged_desc = (
                        f"{existing_desc} | {note_suffix}" if existing_desc else note_suffix
                    )[:1000]

                    conn.execute(
                        """
                        UPDATE evidence_entries
                        SET verified = 1,
                            severity = ?,
                            confidence = ?,
                            description = ?,
                            verified_by = ?,
                            verified_at = ?,
                            updated_at = ?
                        WHERE id = ?
                        """,
                        (
                            new_sev.value,
                            new_conf,
                            merged_desc,
                            reviewer_username,
                            now,
                            now,
                            promoted_id,
                        ),
                    )
                    conn.execute(
                        """
                        INSERT INTO evidence_verification_audit (
                            evidence_id, old_verified, new_verified, changed_by, reason, report_id, changed_at
                        ) VALUES (?, ?, 1, ?, ?, ?, ?)
                        """,
                        (
                            promoted_id,
                            1 if old_verified else 0,
                            reviewer_username,
                            note_suffix,
                            report_id,
                            now,
                        ),
                    )
                else:
                    desc = (report_row["description"] or "").strip()
                    full_desc = (f"{desc} | {note_suffix}" if desc else note_suffix)[:1000]
                    cur = conn.execute(
                        """
                        INSERT INTO evidence_entries (
                            indicator_type, value, threat_type, severity, confidence,
                            verified, source, description, created_at, updated_at,
                            verified_by, verified_at, created_by
                        ) VALUES (?, ?, ?, ?, 92, 1, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            target_type.value,
                            target_value,
                            report_row["threat_type"],
                            severity.value,
                            f"user_report:{report_id}",
                            full_desc,
                            now,
                            now,
                            reviewer_username,
                            now,
                            reviewer_username,
                        ),
                    )
                    promoted_id = cur.lastrowid
                    conn.execute(
                        """
                        INSERT INTO evidence_verification_audit (
                            evidence_id, old_verified, new_verified, changed_by, reason, report_id, changed_at
                        ) VALUES (?, 0, 1, ?, ?, ?, ?)
                        """,
                        (
                            promoted_id,
                            reviewer_username,
                            note_suffix,
                            report_id,
                            now,
                        ),
                    )

            # Optional test hook to verify rollback behavior when a failure occurs mid-transaction
            if before_commit_hook is not None:
                before_commit_hook(conn)

            conn.execute(
                """
                UPDATE user_reports
                SET status = ?,
                    promoted_evidence_id = COALESCE(?, promoted_evidence_id),
                    reviewed_at = ?,
                    reviewed_by = ?
                WHERE id = ?
                """,
                (status.value, promoted_id, now, reviewer_username, report_id),
            )
            updated = conn.execute(
                "SELECT * FROM user_reports WHERE id = ?",
                (report_id,),
            ).fetchone()
            return self._row_to_report(updated)

    # ------------------------------------------------------------------
    # Statistics
    # ------------------------------------------------------------------

    def get_stats_summary(self) -> StatsSummary:
        with self._conn() as conn:
            total_scans = conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
            action_rows = conn.execute(
                "SELECT action, COUNT(*) AS cnt FROM scan_history GROUP BY action"
            ).fetchall()
            actions = {r["action"]: r["cnt"] for r in action_rows}

            status_rows = conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM scan_history GROUP BY status"
            ).fetchall()
            statuses = {r["status"]: r["cnt"] for r in status_rows}

            source_rows = conn.execute(
                "SELECT source, COUNT(*) AS cnt FROM scan_history GROUP BY source"
            ).fetchall()
            mode_rows = conn.execute(
                "SELECT mode, COUNT(*) AS cnt FROM scan_history GROUP BY mode"
            ).fetchall()
            threat_rows = conn.execute(
                """
                SELECT threat_type, COUNT(*) AS cnt
                FROM scan_history
                WHERE status IN ('malicious', 'suspicious')
                GROUP BY threat_type
                ORDER BY cnt DESC
                LIMIT 5
                """
            ).fetchall()

            open_alerts = conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE status = 'open'"
            ).fetchone()[0]
            total_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            evidence_count = conn.execute("SELECT COUNT(*) FROM evidence_entries").fetchone()[0]
            pending_reports = conn.execute(
                "SELECT COUNT(*) FROM user_reports WHERE status = 'pending'"
            ).fetchone()[0]
            active_mode_row = conn.execute(
                "SELECT active_mode FROM mode_settings WHERE id = 1"
            ).fetchone()

        return StatsSummary(
            total_scans=total_scans,
            blocked_count=actions.get("block", 0),
            warned_count=actions.get("warn", 0),
            allowed_count=actions.get("allow", 0),
            malicious_count=statuses.get("malicious", 0),
            suspicious_count=statuses.get("suspicious", 0),
            safe_count=statuses.get("safe", 0),
            unknown_count=statuses.get("unknown", 0),
            open_alerts=open_alerts,
            total_alerts=total_alerts,
            evidence_entries_count=evidence_count,
            pending_reports=pending_reports,
            active_mode=OperatingMode(active_mode_row["active_mode"]),
            scans_by_source={r["source"]: r["cnt"] for r in source_rows},
            scans_by_mode={r["mode"]: r["cnt"] for r in mode_rows},
            top_threat_types=[
                {"threat_type": r["threat_type"], "count": r["cnt"]} for r in threat_rows
            ],
        )
