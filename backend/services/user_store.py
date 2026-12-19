"""SQLite store for Sentinel Rural X user accounts, sessions, device permissions, and live Allow/Block interventions."""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from evidence.evidence_book import DEFAULT_DB_PATH


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
    return f"pbkdf2_sha256${salt}${dk}"


def _verify_password(password: str, stored: str) -> bool:
    try:
        scheme, salt, expected = stored.split("$", 2)
        if scheme != "pbkdf2_sha256":
            return False
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


class UserAndInterventionStore:
    _instance: Optional["UserAndInterventionStore"] = None
    _singleton_lock = threading.Lock()

    def __init__(self, db_path: Path | str = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    @classmethod
    def get(cls, db_path: Path | str | None = None) -> "UserAndInterventionStore":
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
                CREATE TABLE IF NOT EXISTS sentinel_users (
                    id TEXT PRIMARY KEY,
                    full_name TEXT NOT NULL,
                    email TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sentinel_sessions (
                    token TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(user_id) REFERENCES sentinel_users(id)
                );

                CREATE TABLE IF NOT EXISTS device_permissions (
                    user_id TEXT PRIMARY KEY,
                    browser_link_guard INTEGER NOT NULL DEFAULT 0,
                    download_pdf_guard INTEGER NOT NULL DEFAULT 0,
                    process_data_guard INTEGER NOT NULL DEFAULT 0,
                    overlay_alerts INTEGER NOT NULL DEFAULT 0,
                    periodic_recheck INTEGER NOT NULL DEFAULT 0,
                    all_granted INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY(user_id) REFERENCES sentinel_users(id)
                );

                CREATE TABLE IF NOT EXISTS threat_interventions (
                    id TEXT PRIMARY KEY,
                    source_type TEXT NOT NULL,
                    source_path_or_url TEXT NOT NULL,
                    threat_type TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    community_flagged INTEGER NOT NULL DEFAULT 0,
                    title TEXT NOT NULL,
                    message TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    user_decision TEXT,
                    created_at TEXT NOT NULL,
                    resolved_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_ti_status ON threat_interventions(status);
                """
            )

    # ------------------------------------------------------------------ Auth
    def create_user(self, full_name: str, email: str, password: str) -> dict[str, Any]:
        clean_email = email.strip().lower()
        clean_name = full_name.strip()
        if not clean_name or "@" not in clean_email or len(password) < 6:
            raise ValueError("Provide a valid name, email, and password (min 6 characters).")

        uid = f"usr-{uuid.uuid4().hex[:12]}"
        now = _utc_now()
        pw_hash = _hash_password(password)
        token = secrets.token_urlsafe(32)

        with self._lock, self._connect() as conn:
            existing = conn.execute("SELECT id FROM sentinel_users WHERE email = ?", (clean_email,)).fetchone()
            if existing:
                raise ValueError("An account with this email already exists.")
            conn.execute(
                "INSERT INTO sentinel_users(id, full_name, email, password_hash, created_at) VALUES (?, ?, ?, ?, ?)",
                (uid, clean_name, clean_email, pw_hash, now),
            )
            conn.execute(
                "INSERT INTO device_permissions(user_id, updated_at) VALUES (?, ?)",
                (uid, now),
            )
            conn.execute(
                "INSERT INTO sentinel_sessions(token, user_id, created_at) VALUES (?, ?, ?)",
                (token, uid, now),
            )

        return {
            "token": token,
            "user": {"id": uid, "full_name": clean_name, "email": clean_email, "created_at": now},
            "permissions": self.get_permissions(uid),
        }

    def authenticate(self, email: str, password: str) -> Optional[dict[str, Any]]:
        clean_email = email.strip().lower()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM sentinel_users WHERE email = ?", (clean_email,)).fetchone()
            if not row or not _verify_password(password, row["password_hash"]):
                return None
            token = secrets.token_urlsafe(32)
            conn.execute(
                "INSERT INTO sentinel_sessions(token, user_id, created_at) VALUES (?, ?, ?)",
                (token, row["id"], _utc_now()),
            )
            user = {"id": row["id"], "full_name": row["full_name"], "email": row["email"], "created_at": row["created_at"]}
        return {"token": token, "user": user, "permissions": self.get_permissions(user["id"])}

    def get_user_by_token(self, token: str) -> Optional[dict[str, Any]]:
        if not token:
            return None
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT u.id, u.full_name, u.email, u.created_at
                FROM sentinel_sessions s
                JOIN sentinel_users u ON u.id = s.user_id
                WHERE s.token = ?
                """,
                (token,),
            ).fetchone()
            if not row:
                return None
            user = dict(row)
        return {"user": user, "permissions": self.get_permissions(user["id"])}

    # ------------------------------------------------------------------ Permissions
    def get_permissions(self, user_id: str) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM device_permissions WHERE user_id = ?", (user_id,)).fetchone()
            if not row:
                return {
                    "browser_link_guard": False,
                    "download_pdf_guard": False,
                    "process_data_guard": False,
                    "overlay_alerts": False,
                    "periodic_recheck": False,
                    "all_granted": False,
                }
            return {
                "browser_link_guard": bool(row["browser_link_guard"]),
                "download_pdf_guard": bool(row["download_pdf_guard"]),
                "process_data_guard": bool(row["process_data_guard"]),
                "overlay_alerts": bool(row["overlay_alerts"]),
                "periodic_recheck": bool(row["periodic_recheck"]),
                "all_granted": bool(row["all_granted"]),
                "updated_at": row["updated_at"],
            }

    def update_permissions(
        self,
        user_id: str,
        browser_link_guard: bool,
        download_pdf_guard: bool,
        process_data_guard: bool,
        overlay_alerts: bool,
        periodic_recheck: bool,
    ) -> dict[str, Any]:
        all_ok = bool(
            browser_link_guard
            and download_pdf_guard
            and process_data_guard
            and overlay_alerts
            and periodic_recheck
        )
        now = _utc_now()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO device_permissions(
                    user_id, browser_link_guard, download_pdf_guard, process_data_guard,
                    overlay_alerts, periodic_recheck, all_granted, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    browser_link_guard = excluded.browser_link_guard,
                    download_pdf_guard = excluded.download_pdf_guard,
                    process_data_guard = excluded.process_data_guard,
                    overlay_alerts = excluded.overlay_alerts,
                    periodic_recheck = excluded.periodic_recheck,
                    all_granted = excluded.all_granted,
                    updated_at = excluded.updated_at
                """,
                (
                    user_id,
                    int(browser_link_guard),
                    int(download_pdf_guard),
                    int(process_data_guard),
                    int(overlay_alerts),
                    int(periodic_recheck),
                    int(all_ok),
                    now,
                ),
            )
        return self.get_permissions(user_id)

    # ------------------------------------------------------------------ Live Threat Interventions (Allow / Block)
    def create_intervention(
        self,
        source_type: str,
        source_path_or_url: str,
        threat_type: str,
        risk_score: int,
        title: str,
        message: str,
        community_flagged: bool = False,
    ) -> dict[str, Any]:
        iid = f"int-{uuid.uuid4().hex[:10]}"
        now = _utc_now()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO threat_interventions(
                    id, source_type, source_path_or_url, threat_type, risk_score,
                    community_flagged, title, message, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?)
                """,
                (
                    iid,
                    source_type,
                    source_path_or_url,
                    threat_type.upper(),
                    int(risk_score),
                    int(community_flagged),
                    title,
                    message,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM threat_interventions WHERE id = ?", (iid,)).fetchone()
            return self._row_to_intervention(row)

    @staticmethod
    def _row_to_intervention(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["community_flagged"] = bool(d.get("community_flagged"))
        return d

    def list_interventions(self, status: Optional[str] = None, limit: int = 50) -> list[dict[str, Any]]:
        query = "SELECT * FROM threat_interventions"
        params: list[Any] = []
        if status:
            query += " WHERE status = ?"
            params.append(status.upper())
        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(limit)
        with self._lock, self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._row_to_intervention(r) for r in rows]

    def resolve_intervention(self, intervention_id: str, decision: str) -> Optional[dict[str, Any]]:
        clean = decision.strip().upper()
        if clean not in {"ALLOW", "BLOCK"}:
            raise ValueError("Decision must be 'ALLOW' or 'BLOCK'")
        new_status = "ALLOWED" if clean == "ALLOW" else "BLOCKED"
        now = _utc_now()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE threat_interventions
                SET status = ?, user_decision = ?, resolved_at = ?
                WHERE id = ?
                """,
                (new_status, clean, now, intervention_id),
            )
            row = conn.execute("SELECT * FROM threat_interventions WHERE id = ?", (intervention_id,)).fetchone()
        return self._row_to_intervention(row) if row else None
