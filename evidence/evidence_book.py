"""SQLite Evidence Book, Scan History, Threat Reports, Alerts, Model Registry & Delayed URL Store.

Implements the 5 core Sentinel Rural X tables plus operating-mode persistence and
tamper-evident SHA-256 hash chaining on scan history.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from model1.domain_features import split_host
from model1.reputation_checker import ReputationChecker
from model1.url_normalizer import normalize_url

from .evidence_hash import compute_chain_hash, sha256_url

DEFAULT_DB_PATH = Path(
    os.getenv(
        "SENTINEL_EVIDENCE_DB",
        str(Path(__file__).resolve().parent / "sentinel_rural_x.db"),
    )
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _utc_future(days: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()


def _extract_host_and_domain(url: str) -> tuple[str, str, str]:
    norm = normalize_url(url)
    host = (norm.host or "").lower().strip(".")
    reg = split_host(host).registered_domain or host
    return norm.normalized, host, reg


class EvidenceBook:
    """Thread-safe SQLite Evidence Book with exact, normalized, domain, and hash matching."""

    _instance: Optional["EvidenceBook"] = None
    _singleton_lock = threading.Lock()

    def __init__(self, db_path: Path | str = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    @classmethod
    def get(cls, db_path: Path | str | None = None) -> "EvidenceBook":
        if db_path is not None:
            return cls(db_path)
        with cls._singleton_lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS evidence_book (
                    id TEXT PRIMARY KEY,
                    original_url TEXT,
                    normalized_url TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    url_hash TEXT NOT NULL,
                    threat_type TEXT NOT NULL,
                    source TEXT NOT NULL,
                    confidence REAL NOT NULL DEFAULT 0.9,
                    verification_status TEXT NOT NULL DEFAULT 'CONFIRMED',
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    expiry_date TEXT,
                    model_version TEXT,
                    evidence_details TEXT DEFAULT '{}'
                );
                CREATE INDEX IF NOT EXISTS idx_eb_norm ON evidence_book(normalized_url);
                CREATE INDEX IF NOT EXISTS idx_eb_domain ON evidence_book(domain);
                CREATE INDEX IF NOT EXISTS idx_eb_hash ON evidence_book(url_hash);

                CREATE TABLE IF NOT EXISTS scan_history (
                    scan_id TEXT PRIMARY KEY,
                    url TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    model_prediction TEXT,
                    threat_status TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    action TEXT NOT NULL,
                    scan_time TEXT NOT NULL,
                    model_version TEXT,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_sh_time ON scan_history(scan_time);

                CREATE TABLE IF NOT EXISTS threat_reports (
                    report_id TEXT PRIMARY KEY,
                    url TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    detection_source TEXT NOT NULL,
                    verification_status TEXT NOT NULL DEFAULT 'UNVERIFIED',
                    reasons TEXT DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    verified_at TEXT
                );

                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    url TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    alert_type TEXT NOT NULL,
                    message TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'OPEN',
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts(created_at);

                CREATE TABLE IF NOT EXISTS model_registry (
                    model_id TEXT PRIMARY KEY,
                    model_name TEXT NOT NULL,
                    model_version TEXT NOT NULL,
                    training_date TEXT NOT NULL,
                    evaluation_metrics TEXT DEFAULT '{}',
                    deployment_status TEXT NOT NULL DEFAULT 'ACTIVE'
                );

                CREATE TABLE IF NOT EXISTS app_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS monitored_urls (
                    url_hash TEXT PRIMARY KEY,
                    url TEXT NOT NULL,
                    normalized_url TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    source_doc TEXT,
                    previous_status TEXT,
                    current_status TEXT NOT NULL,
                    previous_risk_score INTEGER,
                    current_risk_score INTEGER NOT NULL,
                    last_checked TEXT NOT NULL
                );
                """
            )
            now = _utc_now()
            conn.execute(
                "INSERT OR IGNORE INTO app_settings(key, value, updated_at) VALUES (?, ?, ?)",
                ("operating_mode", "24x7", now),
            )
            conn.execute(
                "INSERT OR IGNORE INTO app_settings(key, value, updated_at) VALUES (?, ?, ?)",
                ("periodic_interval_minutes", "30", now),
            )
            conn.commit()

    # ------------------------------------------------------------------ Evidence Book CRUD & Matching
    def add_indicator(
        self,
        url: str,
        threat_type: str,
        source: str = "admin_verified",
        confidence: float = 0.95,
        verification_status: str = "CONFIRMED",
        expiry_days: int = 90,
        model_version: str | None = None,
        evidence_details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        norm_url, host, reg = _extract_host_and_domain(url)
        domain = reg or host
        u_hash = sha256_url(norm_url)
        now = _utc_now()
        expiry = _utc_future(expiry_days) if expiry_days > 0 else None
        details_json = json.dumps(evidence_details or {}, default=str)

        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM evidence_book WHERE url_hash = ? LIMIT 1", (u_hash,)
            ).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE evidence_book
                    SET threat_type = ?, source = ?, confidence = ?, verification_status = ?,
                        last_seen = ?, expiry_date = ?, model_version = ?, evidence_details = ?
                    WHERE id = ?
                    """,
                    (
                        threat_type.upper(),
                        source,
                        float(confidence),
                        verification_status.upper(),
                        now,
                        expiry,
                        model_version,
                        details_json,
                        existing["id"],
                    ),
                )
                conn.commit()
                row = conn.execute("SELECT * FROM evidence_book WHERE id = ?", (existing["id"],)).fetchone()
                return self._row_to_evidence(row)

            eid = f"eb-{uuid.uuid4().hex[:12]}"
            conn.execute(
                """
                INSERT INTO evidence_book(
                    id, original_url, normalized_url, domain, url_hash, threat_type,
                    source, confidence, verification_status, first_seen, last_seen,
                    expiry_date, model_version, evidence_details
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    eid,
                    url,
                    norm_url,
                    domain,
                    u_hash,
                    threat_type.upper(),
                    source,
                    float(confidence),
                    verification_status.upper(),
                    now,
                    now,
                    expiry,
                    model_version,
                    details_json,
                ),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM evidence_book WHERE id = ?", (eid,)).fetchone()
            return self._row_to_evidence(row)

    @staticmethod
    def _is_expired(expiry_date: str | None) -> bool:
        if not expiry_date:
            return False
        try:
            exp = datetime.fromisoformat(expiry_date.replace("Z", "+00:00"))
            return exp < datetime.now(timezone.utc)
        except Exception:
            return False

    @staticmethod
    def _row_to_evidence(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        try:
            d["evidence_details"] = json.loads(d.get("evidence_details") or "{}")
        except Exception:
            d["evidence_details"] = {}
        return d

    def match_url(self, url: str) -> Optional[dict[str, Any]]:
        """Match by exact URL, normalized URL, hash, or registrable domain (respecting shared hosts & expiry)."""
        norm_url, host, reg = _extract_host_and_domain(url)
        u_hash = sha256_url(norm_url)
        rc = ReputationChecker.get()
        is_shared = rc.is_shared_hosting(host) or (reg in rc.trusted)

        with self._lock, self._connect() as conn:
            # 1. Exact / normalized / hash match
            rows = conn.execute(
                """
                SELECT * FROM evidence_book
                WHERE (url_hash = ? OR normalized_url = ? OR original_url = ?)
                  AND verification_status = 'CONFIRMED'
                ORDER BY confidence DESC LIMIT 5
                """,
                (u_hash, norm_url, url),
            ).fetchall()
            for r in rows:
                if not self._is_expired(r["expiry_date"]):
                    out = self._row_to_evidence(r)
                    out["match_type"] = "exact_url_or_hash"
                    return out

            # 2. Domain match (never block an entire shared hosting or trusted platform from a single URL)
            if not is_shared and (reg or host):
                rows = conn.execute(
                    """
                    SELECT * FROM evidence_book
                    WHERE domain IN (?, ?) AND verification_status = 'CONFIRMED'
                    ORDER BY confidence DESC LIMIT 5
                    """,
                    (reg, host),
                ).fetchall()
                for r in rows:
                    if not self._is_expired(r["expiry_date"]):
                        out = self._row_to_evidence(r)
                        out["match_type"] = "domain"
                        return out
        return None

    def list_evidence(
        self,
        limit: int = 100,
        status: str | None = None,
        threat_type: str | None = None,
        include_expired: bool = False,
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM evidence_book WHERE 1=1"
        params: list[Any] = []
        if status:
            query += " AND verification_status = ?"
            params.append(status.upper())
        if threat_type:
            query += " AND threat_type = ?"
            params.append(threat_type.upper())
        query += " ORDER BY last_seen DESC LIMIT ?"
        params.append(limit)
        with self._lock, self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        items = [self._row_to_evidence(r) for r in rows]
        if not include_expired:
            items = [i for i in items if not self._is_expired(i.get("expiry_date"))]
        return items

    def update_verification_status(self, evidence_id: str, new_status: str) -> Optional[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE evidence_book SET verification_status = ?, last_seen = ? WHERE id = ?",
                (new_status.upper(), _utc_now(), evidence_id),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM evidence_book WHERE id = ?", (evidence_id,)).fetchone()
            return self._row_to_evidence(row) if row else None

    # ------------------------------------------------------------------ Scan History (Tamper-Evident Chain)
    def record_scan(
        self,
        url: str,
        source_type: str,
        model_prediction: str | None,
        threat_status: str,
        risk_score: int,
        action: str,
        model_version: str | None = None,
    ) -> dict[str, Any]:
        scan_id = f"scan-{uuid.uuid4().hex[:12]}"
        now = _utc_now()
        with self._lock, self._connect() as conn:
            last = conn.execute(
                "SELECT entry_hash FROM scan_history ORDER BY rowid DESC LIMIT 1"
            ).fetchone()
            prev_hash = last["entry_hash"] if last else "GENESIS"
            payload = {
                "scan_id": scan_id,
                "url": url,
                "source_type": source_type,
                "model_prediction": model_prediction,
                "threat_status": threat_status,
                "risk_score": int(risk_score),
                "action": action,
                "scan_time": now,
                "model_version": model_version,
            }
            entry_hash = compute_chain_hash(prev_hash, payload)
            conn.execute(
                """
                INSERT INTO scan_history(
                    scan_id, url, source_type, model_prediction, threat_status,
                    risk_score, action, scan_time, model_version, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    url,
                    source_type,
                    model_prediction,
                    threat_status,
                    int(risk_score),
                    action,
                    now,
                    model_version,
                    prev_hash,
                    entry_hash,
                ),
            )
            conn.commit()
            return {**payload, "prev_hash": prev_hash, "entry_hash": entry_hash}

    def list_history(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM scan_history ORDER BY rowid DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def verify_history_chain(self) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM scan_history ORDER BY rowid ASC").fetchall()
        prev = "GENESIS"
        for idx, r in enumerate(rows):
            payload = {
                "scan_id": r["scan_id"],
                "url": r["url"],
                "source_type": r["source_type"],
                "model_prediction": r["model_prediction"],
                "threat_status": r["threat_status"],
                "risk_score": int(r["risk_score"]),
                "action": r["action"],
                "scan_time": r["scan_time"],
                "model_version": r["model_version"],
            }
            expected = compute_chain_hash(prev, payload)
            if r["prev_hash"] != prev or r["entry_hash"] != expected:
                return {"valid": False, "checked": idx + 1, "broken_scan_id": r["scan_id"]}
            prev = r["entry_hash"]
        return {"valid": True, "checked": len(rows), "broken_scan_id": None}

    # ------------------------------------------------------------------ Candidate Threat Reports
    def add_threat_report(
        self,
        url: str,
        risk_score: int,
        detection_source: str,
        reasons: list[str],
        verification_status: str = "UNVERIFIED",
    ) -> dict[str, Any]:
        _, host, reg = _extract_host_and_domain(url)
        rid = f"rep-{uuid.uuid4().hex[:12]}"
        now = _utc_now()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO threat_reports(
                    report_id, url, domain, risk_score, detection_source,
                    verification_status, reasons, created_at, verified_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rid,
                    url,
                    reg or host,
                    int(risk_score),
                    detection_source,
                    verification_status.upper(),
                    json.dumps(reasons),
                    now,
                    now if verification_status.upper() == "CONFIRMED" else None,
                ),
            )
            conn.commit()
        return {
            "report_id": rid,
            "url": url,
            "domain": reg or host,
            "risk_score": int(risk_score),
            "detection_source": detection_source,
            "verification_status": verification_status.upper(),
            "reasons": reasons,
            "created_at": now,
        }

    def list_threat_reports(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM threat_reports ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["reasons"] = json.loads(d.get("reasons") or "[]")
            except Exception:
                d["reasons"] = []
            out.append(d)
        return out

    # ------------------------------------------------------------------ Alerts
    def create_alert(
        self,
        url: str,
        severity: str,
        alert_type: str,
        message: str,
        status: str = "OPEN",
    ) -> dict[str, Any]:
        aid = f"alrt-{uuid.uuid4().hex[:12]}"
        now = _utc_now()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO alerts(alert_id, url, severity, alert_type, message, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (aid, url, severity.upper(), alert_type, message, status.upper(), now),
            )
            conn.commit()
        return {
            "alert_id": aid,
            "url": url,
            "severity": severity.upper(),
            "alert_type": alert_type,
            "message": message,
            "status": status.upper(),
            "created_at": now,
        }

    def list_alerts(self, limit: int = 100, severity: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT * FROM alerts WHERE 1=1"
        params: list[Any] = []
        if severity:
            query += " AND severity = ?"
            params.append(severity.upper())
        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)
        with self._lock, self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------ Monitored URLs (Delayed Rescan)
    def upsert_monitored_url(
        self,
        url: str,
        status: str,
        risk_score: int,
        source_doc: str | None = None,
    ) -> dict[str, Any]:
        norm_url, host, reg = _extract_host_and_domain(url)
        u_hash = sha256_url(norm_url)
        now = _utc_now()
        with self._lock, self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM monitored_urls WHERE url_hash = ?", (u_hash,)
            ).fetchone()
            prev_status = existing["current_status"] if existing else None
            prev_score = existing["current_risk_score"] if existing else None
            if existing:
                conn.execute(
                    """
                    UPDATE monitored_urls
                    SET previous_status = ?, current_status = ?,
                        previous_risk_score = ?, current_risk_score = ?,
                        last_checked = ?, source_doc = COALESCE(?, source_doc)
                    WHERE url_hash = ?
                    """,
                    (prev_status, status, prev_score, int(risk_score), now, source_doc, u_hash),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO monitored_urls(
                        url_hash, url, normalized_url, domain, source_doc,
                        previous_status, current_status, previous_risk_score,
                        current_risk_score, last_checked
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (u_hash, url, norm_url, reg or host, source_doc, None, status, None, int(risk_score), now),
                )
            conn.commit()
        return {
            "url": url,
            "normalized_url": norm_url,
            "domain": reg or host,
            "previous_status": prev_status,
            "current_status": status,
            "previous_risk_score": prev_score,
            "current_risk_score": int(risk_score),
            "last_checked": now,
            "escalated": prev_status in {"NO_THREAT_DETECTED", "UNKNOWN", "SUSPICIOUS"}
            and status == "MALICIOUS",
        }

    def list_monitored_urls(self, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM monitored_urls ORDER BY last_checked ASC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------ Operating Mode & Registry & Stats
    def get_setting(self, key: str, default: str = "") -> str:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT value FROM app_settings WHERE key = ?", (key,)).fetchone()
            return row["value"] if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO app_settings(key, value, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (key, value, _utc_now()),
            )
            conn.commit()

    def register_model(
        self,
        model_id: str,
        model_name: str,
        model_version: str,
        training_date: str,
        evaluation_metrics: dict[str, Any],
        deployment_status: str = "ACTIVE",
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO model_registry(
                    model_id, model_name, model_version, training_date, evaluation_metrics, deployment_status
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(model_id) DO UPDATE SET
                    model_version = excluded.model_version,
                    training_date = excluded.training_date,
                    evaluation_metrics = excluded.evaluation_metrics,
                    deployment_status = excluded.deployment_status
                """,
                (model_id, model_name, model_version, training_date, json.dumps(evaluation_metrics), deployment_status),
            )
            conn.commit()

    def list_models(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM model_registry ORDER BY model_name ASC").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["evaluation_metrics"] = json.loads(d.get("evaluation_metrics") or "{}")
            except Exception:
                d["evaluation_metrics"] = {}
            out.append(d)
        return out

    def get_stats(self) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            total_scans = conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
            malicious = conn.execute(
                "SELECT COUNT(*) FROM scan_history WHERE threat_status = 'MALICIOUS'"
            ).fetchone()[0]
            suspicious = conn.execute(
                "SELECT COUNT(*) FROM scan_history WHERE threat_status = 'SUSPICIOUS'"
            ).fetchone()[0]
            safe = conn.execute(
                "SELECT COUNT(*) FROM scan_history WHERE threat_status = 'NO_THREAT_DETECTED'"
            ).fetchone()[0]
            unknown = conn.execute(
                "SELECT COUNT(*) FROM scan_history WHERE threat_status = 'UNKNOWN'"
            ).fetchone()[0]
            active_alerts = conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE status = 'OPEN'"
            ).fetchone()[0]
            evidence_size = conn.execute(
                "SELECT COUNT(*) FROM evidence_book WHERE verification_status = 'CONFIRMED'"
            ).fetchone()[0]
            monitored_count = conn.execute("SELECT COUNT(*) FROM monitored_urls").fetchone()[0]
        return {
            "total_scans": total_scans,
            "malicious_detected": malicious,
            "suspicious_detected": suspicious,
            "no_threat_detected": safe,
            "unknown_detected": unknown,
            "active_alerts": active_alerts,
            "evidence_book_size": evidence_size,
            "monitored_urls": monitored_count,
            "operating_mode": self.get_setting("operating_mode", "24x7"),
            "periodic_interval_minutes": int(self.get_setting("periodic_interval_minutes", "30")),
        }
