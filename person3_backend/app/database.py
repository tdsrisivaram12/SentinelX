"""SQLite database initialization, safe versioned migrations, and transaction management."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import contextmanager
from datetime import datetime, timezone
import logging
from pathlib import Path
import shutil
import sqlite3
from typing import Iterator

logger = logging.getLogger(__name__)

DEFAULT_BUSY_TIMEOUT_MS = 5000

SCHEMA_V1_SQL = """
CREATE TABLE IF NOT EXISTS evidence_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator_type TEXT NOT NULL CHECK (indicator_type IN ('url', 'domain', 'pattern')),
    value TEXT NOT NULL,
    threat_type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    confidence INTEGER NOT NULL CHECK (confidence BETWEEN 0 AND 100),
    verified INTEGER NOT NULL DEFAULT 0 CHECK (verified IN (0, 1)),
    source TEXT NOT NULL DEFAULT 'evidence_book',
    description TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (indicator_type, value)
);

CREATE INDEX IF NOT EXISTS idx_evidence_type_value
    ON evidence_entries (indicator_type, value);

CREATE TABLE IF NOT EXISTS scan_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    original_url TEXT NOT NULL,
    normalized_url TEXT NOT NULL,
    hostname TEXT NOT NULL,
    domain TEXT NOT NULL,
    source TEXT NOT NULL,
    mode TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('safe', 'suspicious', 'malicious', 'unknown')),
    action TEXT NOT NULL CHECK (action IN ('allow', 'warn', 'block')),
    risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    threat_type TEXT NOT NULL,
    evidence_matched INTEGER NOT NULL DEFAULT 0 CHECK (evidence_matched IN (0, 1)),
    evidence_id INTEGER,
    ml_used INTEGER NOT NULL DEFAULT 0 CHECK (ml_used IN (0, 1)),
    ml_available INTEGER NOT NULL DEFAULT 0 CHECK (ml_available IN (0, 1)),
    reasons_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (evidence_id) REFERENCES evidence_entries(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_scan_history_created_at
    ON scan_history (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scan_history_status
    ON scan_history (status);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER,
    url TEXT NOT NULL,
    domain TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    threat_type TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('allow', 'warn', 'block')),
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved')),
    message TEXT NOT NULL,
    source TEXT NOT NULL,
    created_at TEXT NOT NULL,
    acknowledged_at TEXT,
    FOREIGN KEY (scan_id) REFERENCES scan_history(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_status_created
    ON alerts (status, created_at DESC);

CREATE TABLE IF NOT EXISTS mode_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    active_mode TEXT NOT NULL CHECK (active_mode IN ('24x7', 'periodic', 'manual')),
    periodic_interval_minutes INTEGER NOT NULL CHECK (periodic_interval_minutes >= 1),
    auto_block_threshold INTEGER NOT NULL CHECK (auto_block_threshold BETWEEN 50 AND 100),
    warn_threshold INTEGER NOT NULL CHECK (warn_threshold BETWEEN 10 AND 90),
    monitoring_enabled INTEGER NOT NULL DEFAULT 1 CHECK (monitoring_enabled IN (0, 1)),
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT NOT NULL,
    normalized_url TEXT NOT NULL,
    hostname TEXT NOT NULL,
    domain TEXT NOT NULL,
    threat_type TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    reporter TEXT NOT NULL DEFAULT 'anonymous',
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'verified', 'rejected')),
    promoted_evidence_id INTEGER,
    created_at TEXT NOT NULL,
    reviewed_at TEXT,
    FOREIGN KEY (promoted_evidence_id) REFERENCES evidence_entries(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_user_reports_status
    ON user_reports (status, created_at DESC);
"""

SCHEMA_V2_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('user', 'reviewer', 'admin', 'agent')),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_users_role ON users (role);

CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti TEXT PRIMARY KEY,
    expires_at TEXT NOT NULL,
    revoked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS monitoring_agents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_name TEXT NOT NULL UNIQUE,
    key_prefix TEXT NOT NULL,
    api_key_hash TEXT NOT NULL UNIQUE,
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_seen_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_monitoring_agents_active
    ON monitoring_agents (is_active, agent_name);

CREATE TABLE IF NOT EXISTS evidence_verification_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id INTEGER NOT NULL,
    old_verified INTEGER NOT NULL CHECK (old_verified IN (0, 1)),
    new_verified INTEGER NOT NULL CHECK (new_verified IN (0, 1)),
    changed_by TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    report_id INTEGER,
    changed_at TEXT NOT NULL,
    FOREIGN KEY (evidence_id) REFERENCES evidence_entries(id) ON DELETE CASCADE,
    FOREIGN KEY (report_id) REFERENCES user_reports(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_evidence_audit_evidence_id
    ON evidence_verification_audit (evidence_id, changed_at DESC);
"""

SCHEMA_V3_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS periodic_scan_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    triggered_by TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('completed', 'skipped', 'failed')),
    events_evaluated INTEGER NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL,
    completed_at TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_periodic_scan_runs_started
    ON periodic_scan_runs (started_at DESC);
"""

SCHEMA_V4_ACTIVITY_SQL = """
CREATE TABLE IF NOT EXISTS activity_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    event_type TEXT NOT NULL CHECK (
        event_type IN (
            'browser_link_click',
            'browser_navigation',
            'browser_redirect',
            'browser_download',
            'windows_process_create',
            'windows_process_terminate',
            'windows_network_connection',
            'android_apk_download',
            'android_app_install'
        )
    ),
    source TEXT NOT NULL CHECK (
        source IN ('browser_extension', 'windows_agent', 'android_agent', 'monitoring_agent')
    ),
    timestamp_utc TEXT NOT NULL,
    device_id TEXT NOT NULL,
    correlation_id TEXT,
    evidence_status TEXT NOT NULL DEFAULT 'observed' CHECK (
        evidence_status IN ('observed', 'corroborated', 'matched_indicator', 'benign_observed')
    ),
    details_json TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    agent_name TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_activity_events_device_time
    ON activity_events (device_id, timestamp_utc DESC);
CREATE INDEX IF NOT EXISTS idx_activity_events_correlation
    ON activity_events (correlation_id, timestamp_utc ASC);
CREATE INDEX IF NOT EXISTS idx_activity_events_type_time
    ON activity_events (event_type, timestamp_utc DESC);
CREATE INDEX IF NOT EXISTS idx_activity_events_source_time
    ON activity_events (source, timestamp_utc DESC);

CREATE TABLE IF NOT EXISTS activity_risk_assessments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    activity_event_id INTEGER NOT NULL UNIQUE,
    correlation_id TEXT,
    assessment_status TEXT NOT NULL CHECK (
        assessment_status IN ('informational', 'needs_review', 'suspicious', 'high_risk', 'pending_periodic')
    ),
    risk_score INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    summary TEXT NOT NULL,
    reasons_json TEXT NOT NULL,
    matched_evidence_id INTEGER,
    evaluated_at TEXT NOT NULL,
    FOREIGN KEY (activity_event_id) REFERENCES activity_events(id) ON DELETE CASCADE,
    FOREIGN KEY (matched_evidence_id) REFERENCES evidence_entries(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_activity_assessments_corr
    ON activity_risk_assessments (correlation_id);
CREATE INDEX IF NOT EXISTS idx_activity_assessments_status
    ON activity_risk_assessments (assessment_status, evaluated_at DESC);
"""

SCHEMA_V5_INDEXES_SQL = """
CREATE INDEX IF NOT EXISTS idx_evidence_verified
    ON evidence_entries (verified, indicator_type);
CREATE INDEX IF NOT EXISTS idx_scan_history_domain
    ON scan_history (domain, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_domain
    ON alerts (domain, status);
CREATE INDEX IF NOT EXISTS idx_user_reports_domain
    ON user_reports (domain, status);
"""

# Safe RFC 2606 (.test / .example) seed indicators for local demos.
DEMO_EVIDENCE_SEED = [
    (
        "domain",
        "phishing-bank.test",
        "phishing",
        "critical",
        98,
        1,
        "evidence_book_seed",
        "Verified demo phishing domain targeting rural banking credentials.",
    ),
    (
        "domain",
        "malware-drop.example",
        "malware_download",
        "critical",
        96,
        1,
        "evidence_book_seed",
        "Verified demo malicious APK/installer distribution domain.",
    ),
    (
        "url",
        "http://credential-harvest.test/verify-kyc",
        "phishing",
        "high",
        95,
        1,
        "evidence_book_seed",
        "Verified demo KYC phishing URL.",
    ),
]


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def _column_exists(conn: sqlite3.Connection, table: str, column: str) -> bool:
    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return any(row["name"] == column for row in rows)


def _add_column_if_missing(conn: sqlite3.Connection, table: str, column_ddl: str, column_name: str) -> None:
    if not _column_exists(conn, table, column_name):
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column_ddl}")


def _migrate_v1(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA_V1_SQL)


def _migrate_v2(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA_V2_TABLES_SQL)
    _add_column_if_missing(conn, "evidence_entries", "verified_by TEXT", "verified_by")
    _add_column_if_missing(conn, "evidence_entries", "verified_at TEXT", "verified_at")
    _add_column_if_missing(conn, "evidence_entries", "created_by TEXT", "created_by")
    _add_column_if_missing(conn, "user_reports", "reviewed_by TEXT", "reviewed_by")


def _migrate_v3(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA_V3_TABLES_SQL)
    _add_column_if_missing(conn, "mode_settings", "last_periodic_run_at TEXT", "last_periodic_run_at")
    _add_column_if_missing(conn, "mode_settings", "next_periodic_run_at TEXT", "next_periodic_run_at")
    _add_column_if_missing(conn, "mode_settings", "worker_lock_owner TEXT", "worker_lock_owner")
    _add_column_if_missing(conn, "mode_settings", "worker_lock_until TEXT", "worker_lock_until")


def _migrate_v4(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA_V4_ACTIVITY_SQL)


def _migrate_v5(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA_V5_INDEXES_SQL)


MIGRATIONS: list[tuple[int, str, Callable[[sqlite3.Connection], None]]] = [
    (1, "initial_core_schema", _migrate_v1),
    (2, "auth_rbac_and_verification_audit", _migrate_v2),
    (3, "monitoring_mode_schedule_and_locks", _migrate_v3),
    (4, "activity_events_and_risk_assessments", _migrate_v4),
    (5, "query_performance_indexes", _migrate_v5),
]


def backup_database(db_path: str) -> Path | None:
    """Create a timestamped copy of an existing file-backed SQLite DB before migrating."""
    if db_path == ":memory:":
        return None
    src = Path(db_path)
    if not src.exists() or src.stat().st_size == 0:
        return None
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_path = src.with_name(f"{src.name}.bak.{stamp}")
    shutil.copy2(src, backup_path)
    logger.info("Created pre-migration SQLite backup at %s", backup_path)
    return backup_path


def _configure_connection(conn: sqlite3.Connection, *, db_path: str, busy_timeout_ms: int) -> None:
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)};")
    if db_path != ":memory:":
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")


@contextmanager
def get_connection(
    db_path: str,
    *,
    immediate: bool = False,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
) -> Iterator[sqlite3.Connection]:
    """Yield a configured SQLite connection with explicit transaction control.

    When `immediate=True`, opens a `BEGIN IMMEDIATE` transaction so concurrent
    read-modify-write operations serialize safely without race conditions.
    """
    if db_path != ":memory:":
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)

    # Use manual transaction control (isolation_level=None) for reliable BEGIN IMMEDIATE / COMMIT / ROLLBACK
    conn = sqlite3.connect(
        db_path,
        timeout=max(busy_timeout_ms / 1000.0, 1.0),
        isolation_level=None,
        check_same_thread=False,
    )
    try:
        _configure_connection(conn, db_path=db_path, busy_timeout_ms=busy_timeout_ms)
        conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
        yield conn
        if conn.in_transaction:
            conn.execute("COMMIT")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def apply_migrations(
    db_path: str,
    *,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    backup_existing: bool = True,
) -> list[int]:
    """Safely apply any pending schema migrations without dropping or wiping existing data."""
    if db_path != ":memory:":
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)

    existing_file = db_path != ":memory:" and Path(db_path).exists() and Path(db_path).stat().st_size > 0
    applied_now: list[int] = []

    conn = sqlite3.connect(
        db_path,
        timeout=max(busy_timeout_ms / 1000.0, 1.0),
        isolation_level=None,
        check_same_thread=False,
    )
    try:
        _configure_connection(conn, db_path=db_path, busy_timeout_ms=busy_timeout_ms)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                applied_at TEXT NOT NULL
            )
            """
        )
        applied_versions = {
            row["version"]
            for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
        }
        pending = [m for m in MIGRATIONS if m[0] not in applied_versions]
        if not pending:
            return []

        if existing_file and backup_existing:
            conn.close()
            backup_database(db_path)
            conn = sqlite3.connect(
                db_path,
                timeout=max(busy_timeout_ms / 1000.0, 1.0),
                isolation_level=None,
                check_same_thread=False,
            )
            _configure_connection(conn, db_path=db_path, busy_timeout_ms=busy_timeout_ms)

        for version, name, migrate_fn in pending:
            logger.info("Applying database migration %03d_%s...", version, name)
            try:
                migrate_fn(conn)
                conn.execute(
                    "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                    (version, name, utc_now_iso()),
                )
                applied_now.append(version)
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                logger.exception("Migration %03d_%s failed.", version, name)
                raise
    finally:
        conn.close()

    return applied_now


def init_db(
    db_path: str,
    *,
    default_mode: str = "24x7",
    periodic_interval_minutes: int = 15,
    auto_block_threshold: int = 80,
    warn_threshold: int = 40,
    seed_demo_evidence: bool = True,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    backup_before_migration: bool = True,
) -> None:
    """Run pending migrations, initialize default mode settings, and optionally seed demo threats."""
    applied = apply_migrations(
        db_path,
        busy_timeout_ms=busy_timeout_ms,
        backup_existing=backup_before_migration,
    )
    now = utc_now_iso()
    with get_connection(db_path, immediate=True, busy_timeout_ms=busy_timeout_ms) as conn:
        conn.execute(
            """
            INSERT OR IGNORE INTO mode_settings (
                id, active_mode, periodic_interval_minutes,
                auto_block_threshold, warn_threshold, monitoring_enabled, updated_at
            ) VALUES (1, ?, ?, ?, ?, 1, ?)
            """,
            (
                default_mode,
                periodic_interval_minutes,
                auto_block_threshold,
                warn_threshold,
                now,
            ),
        )

        if seed_demo_evidence:
            count = conn.execute("SELECT COUNT(*) FROM evidence_entries").fetchone()[0]
            if count == 0:
                conn.executemany(
                    """
                    INSERT OR IGNORE INTO evidence_entries (
                        indicator_type, value, threat_type, severity, confidence,
                        verified, source, description, created_at, updated_at,
                        verified_by, verified_at, created_by
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'system_seed', ?, 'system_seed')
                    """,
                    [(*row, now, now, now) for row in DEMO_EVIDENCE_SEED],
                )
    logger.info(
        "SQLite database ready at %s (migrations_applied=%s)",
        db_path,
        applied,
    )
