"""Tests for monitoring modes (24x7/periodic/manual), Person 5 activity API, and DB migrations."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sqlite3

from app.database import SCHEMA_V1_SQL, init_db
from app.schemas import UserRole
from tests.helpers import make_test_client, provision_agent_headers, provision_user_headers


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def test_manual_periodic_and_disabled_monitoring_modes(tmp_path: Path) -> None:
    with make_test_client(tmp_path, db_name="modes_behavior.db") as client:
        admin_headers = provision_user_headers(client, username="mode_admin", role=UserRole.ADMIN)
        user_headers = provision_user_headers(client, username="mode_user", role=UserRole.USER)
        _, agent_headers = provision_agent_headers(client, agent_name="agent-modes")

        # Ordinary user cannot change modes
        assert (
            client.put("/api/modes", headers=user_headers, json={"active_mode": "manual"}).status_code
            == 403
        )

        # 1. MANUAL MODE: blocks automated monitoring scans & activity ingestion; explicit manual scan works
        res = client.put("/api/modes", headers=admin_headers, json={"active_mode": "manual"})
        assert res.status_code == 200

        policy = client.get("/api/modes/monitoring-status").json()
        assert policy["active_mode"] == "manual"
        assert policy["should_monitor"] is False
        assert policy["continuous_ingestion_allowed"] is False

        auto_scan = client.post(
            "/api/scan",
            json={"url": "https://example-site.test/page", "source": "monitoring"},
        )
        assert auto_scan.status_code == 409

        manual_scan = client.post(
            "/api/scan",
            json={"url": "https://example-site.test/page", "source": "manual"},
        )
        assert manual_scan.status_code == 200

        manual_act = client.post(
            "/api/activity/browser",
            headers=agent_headers,
            json={
                "event_id": "evt-manual-1",
                "event_type": "browser_link_click",
                "source": "browser_extension",
                "timestamp_utc": _now_iso(),
                "device_id": "dev-001",
                "details": {"url": "https://example.test/a"},
            },
        )
        assert manual_act.status_code == 409

        # 2. PERIODIC MODE: enforces interval on automated monitoring scans & queues activity for periodic sweep
        per_res = client.put(
            "/api/modes",
            headers=admin_headers,
            json={"active_mode": "periodic", "periodic_interval_minutes": 15, "monitoring_enabled": True},
        )
        assert per_res.status_code == 200
        per_policy = client.get("/api/modes/monitoring-status").json()
        assert per_policy["should_monitor"] is True
        assert per_policy["periodic_scan_due"] is True

        # First monitoring scan succeeds in due window; second immediate scan is rate-limited by periodic interval
        first_mon = client.post(
            "/api/scan",
            json={"url": "https://example-site.test/p1", "source": "monitoring"},
        )
        assert first_mon.status_code == 200

        early_mon = client.post(
            "/api/scan",
            json={"url": "https://example-site.test/p2", "source": "monitoring"},
        )
        assert early_mon.status_code == 409
        assert "retry-after" in {k.lower() for k in early_mon.headers}

        # Activity event submitted in periodic mode is stored safely and queued as pending_periodic
        queued = client.post(
            "/api/activity/browser",
            headers=agent_headers,
            json={
                "event_id": "evt-periodic-1",
                "event_type": "browser_navigation",
                "source": "browser_extension",
                "timestamp_utc": _now_iso(),
                "device_id": "dev-001",
                "details": {"url": "https://example.test/queued?token=secret123"},
            },
        )
        assert queued.status_code == 201
        assert queued.json()["risk_assessment"]["assessment_status"] == "pending_periodic"
        # Query string stripped!
        assert queued.json()["event"]["details"]["sanitized_url"] == "https://example.test/queued"
        assert "secret123" not in str(queued.json())

        # Trigger periodic sweep -> evaluates queued event and updates risk assessment
        sweep = client.post("/api/modes/periodic/run?force=true", headers=admin_headers)
        assert sweep.status_code == 200
        assert sweep.json()["events_evaluated"] == 1

        ev_after = client.get("/api/activity/events/evt-periodic-1", headers=admin_headers).json()
        assert ev_after["risk_assessment"]["assessment_status"] == "informational"

        # 3. MONITORING DISABLED: blocks automated scans & activity ingestion even in 24x7 mode
        client.put(
            "/api/modes",
            headers=admin_headers,
            json={"active_mode": "24x7", "monitoring_enabled": False},
        )
        dis_policy = client.get("/api/modes/monitoring-status").json()
        assert dis_policy["monitoring_enabled"] is False
        assert dis_policy["should_monitor"] is False

        assert (
            client.post(
                "/api/scan",
                json={"url": "https://example-site.test/disabled", "source": "monitoring"},
            ).status_code
            == 409
        )
        assert (
            client.post(
                "/api/activity/browser",
                headers=agent_headers,
                json={
                    "event_id": "evt-disabled-1",
                    "event_type": "browser_link_click",
                    "source": "browser_extension",
                    "timestamp_utc": _now_iso(),
                    "device_id": "dev-001",
                    "details": {"url": "https://example.test/a"},
                },
            ).status_code
            == 409
        )


def test_activity_agent_auth_validation_idempotency_and_size_limit(tmp_path: Path) -> None:
    with make_test_client(tmp_path, db_name="activity_sec.db", max_activity_payload_bytes=2048) as client:
        admin_headers = provision_user_headers(client, username="act_admin", role=UserRole.ADMIN)
        user_headers = provision_user_headers(client, username="act_user", role=UserRole.USER)
        agent_id, agent_headers = provision_agent_headers(client, agent_name="win-agent-sec")

        base_event = {
            "event_id": "evt-idemp-001",
            "event_type": "browser_link_click",
            "source": "browser_extension",
            "timestamp_utc": _now_iso(),
            "device_id": "dev-hash-99a1",
            "correlation_id": "corr-100",
            "details": {
                "url": "https://rural-news.example/article?otp=999999&user=alice",
                "referrer_domain": "search.example",
            },
        }

        # Unauthorized requests: missing auth (401), forged key (401), ordinary user JWT (403)
        assert client.post("/api/activity/browser", json=base_event).status_code == 401
        assert (
            client.post(
                "/api/activity/browser",
                headers={"X-Agent-Key": "srx_agent_forged_invalid_key"},
                json=base_event,
            ).status_code
            == 401
        )
        assert client.post("/api/activity/browser", headers=user_headers, json=base_event).status_code == 403

        # Reject PII-like email in device_id and reject forbidden command_line field
        bad_device = {**base_event, "event_id": "evt-bad-dev", "device_id": "alice@example.com"}
        assert client.post("/api/activity/browser", headers=agent_headers, json=bad_device).status_code == 422

        bad_cmdline = {
            "event_id": "evt-bad-cli",
            "event_type": "windows_process_create",
            "source": "windows_agent",
            "timestamp_utc": _now_iso(),
            "device_id": "dev-hash-99a1",
            "details": {
                "pid": 1234,
                "process_name": "powershell.exe",
                "command_line": "powershell -p SuperSecretPassword",
            },
        }
        assert client.post("/api/activity/processes", headers=agent_headers, json=bad_cmdline).status_code == 422

        # Reject oversized payload with 413
        oversized = {
            **base_event,
            "event_id": "evt-huge-1",
            "details": {"url": "https://example.test/" + "a" * 2000, "file_name": "x" * 200},
        }
        assert client.post("/api/activity/browser", headers=agent_headers, json=oversized).status_code == 413

        # First valid submission -> 201 Created, query string stripped
        first = client.post("/api/activity/browser", headers=agent_headers, json=base_event)
        assert first.status_code == 201
        assert first.json()["duplicate"] is False
        assert first.json()["event"]["details"]["sanitized_url"] == "https://rural-news.example/article"
        assert "999999" not in str(first.json())

        # Exact duplicate retry -> idempotent 200 OK with duplicate=True and same DB id
        dup = client.post("/api/activity/browser", headers=agent_headers, json=base_event)
        assert dup.status_code == 200
        assert dup.json()["duplicate"] is True
        assert dup.json()["event"]["id"] == first.json()["event"]["id"]

        # Same event_id with altered payload -> 409 Conflict
        tampered = {**base_event, "details": {"url": "https://other.example/path"}}
        assert client.post("/api/activity/browser", headers=agent_headers, json=tampered).status_code == 409

        # Revoking agent key immediately blocks further submissions (401)
        assert client.delete(f"/api/auth/agents/{agent_id}", headers=admin_headers).status_code == 204
        assert (
            client.post(
                "/api/activity/browser",
                headers=agent_headers,
                json={**base_event, "event_id": "evt-after-revoke"},
            ).status_code
            == 401
        )


def test_windows_process_network_and_android_install_evidence_separation(tmp_path: Path) -> None:
    with make_test_client(tmp_path, db_name="activity_corr.db", seed_demo_evidence=True) as client:
        reviewer_headers = provision_user_headers(client, username="corr_rev", role=UserRole.REVIEWER)
        _, agent_headers = provision_agent_headers(client, agent_name="win-and-agent")
        sha = "a" * 64

        # 1. Windows process create (path stripped to basename)
        proc = client.post(
            "/api/activity/processes",
            headers=agent_headers,
            json={
                "event_id": "win-proc-1",
                "event_type": "windows_process_create",
                "source": "windows_agent",
                "timestamp_utc": _now_iso(),
                "device_id": "win-dev-01",
                "correlation_id": "win-chain-1",
                "details": {
                    "pid": 4402,
                    "ppid": 1004,
                    "process_name": r"C:\Users\Ramesh\Downloads\helper.exe",
                    "parent_process_name": r"C:\Windows\explorer.exe",
                    "sha256": sha,
                    "executable": {
                        "file_name": r"C:\Users\Ramesh\Downloads\helper.exe",
                        "publisher": "Unknown",
                        "signed": False,
                    },
                },
            },
        )
        assert proc.status_code == 201
        assert proc.json()["event"]["details"]["process_name"] == "helper.exe"
        assert "Ramesh" not in str(proc.json())

        # 2. Windows outbound network connection -> NEVER auto-declared malicious / data theft!
        net = client.post(
            "/api/activity/network",
            headers=agent_headers,
            json={
                "event_id": "win-net-1",
                "event_type": "windows_network_connection",
                "source": "windows_agent",
                "timestamp_utc": _now_iso(),
                "device_id": "win-dev-01",
                "correlation_id": "win-chain-1",
                "details": {
                    "pid": 4402,
                    "process_name": "helper.exe",
                    "process_sha256": sha,
                    "destination_ip": "198.51.100.25",
                    "destination_domain": "updates.benign-vendor.example",
                    "destination_port": 443,
                    "protocol": "tcp",
                },
            },
        )
        assert net.status_code == 201
        net_body = net.json()
        assert net_body["event"]["evidence_status"] == "observed"
        assert net_body["risk_assessment"]["assessment_status"] == "informational"
        assert "not proof of data theft" in " ".join(net_body["risk_assessment"]["reasons"]).lower()

        # 3. Android APK download -> NOT proof of installation & NOT auto-malicious
        apk_dl = client.post(
            "/api/activity/downloads",
            headers=agent_headers,
            json={
                "event_id": "and-dl-1",
                "event_type": "android_apk_download",
                "source": "android_agent",
                "timestamp_utc": _now_iso(),
                "device_id": "and-dev-02",
                "correlation_id": "and-chain-1",
                "details": {
                    "file_name": "/storage/emulated/0/Download/kisan_helper.apk",
                    "file_extension": ".apk",
                    "sha256": "b" * 64,
                    "source_url": "https://files.rural-apps.example/kisan_helper.apk?ref=sms",
                    "package_name": "com.rural.kisanhelper",
                    "quarantined": True,
                },
            },
        )
        assert apk_dl.status_code == 201
        dl_body = apk_dl.json()
        assert dl_body["event"]["details"]["file_name"] == "kisan_helper.apk"
        assert dl_body["event"]["details"]["installation_confirmed"] is False
        assert dl_body["risk_assessment"]["assessment_status"] != "high_risk"
        assert "not proof of application installation" in " ".join(
            dl_body["risk_assessment"]["reasons"]
        ).lower()

        # 4. Confirmed Android app installation (separate event, correlated via correlation_id)
        apk_inst = client.post(
            "/api/activity/android/installs",
            headers=agent_headers,
            json={
                "event_id": "and-inst-1",
                "event_type": "android_app_install",
                "source": "android_agent",
                "timestamp_utc": _now_iso(),
                "device_id": "and-dev-02",
                "correlation_id": "and-chain-1",
                "details": {
                    "package_name": "com.rural.kisanhelper",
                    "package_version": "1.2.0",
                    "version_code": 12,
                    "installer_package": "com.google.android.packageinstaller",
                    "sha256": "b" * 64,
                    "confirmed_installed": True,
                    "requested_permissions": [
                        "android.permission.READ_SMS",
                        "android.permission.SYSTEM_ALERT_WINDOW",
                    ],
                },
            },
        )
        assert apk_inst.status_code == 201
        inst_body = apk_inst.json()
        assert inst_body["event"]["details"]["confirmed_installed"] is True
        assert inst_body["risk_assessment"]["assessment_status"] == "suspicious"

        # 5. Timeline & correlation retrieval (authorized reviewer)
        timeline = client.get("/api/activity/timeline?device_id=and-dev-02", headers=reviewer_headers)
        assert timeline.status_code == 200
        assert timeline.json()["total"] == 2

        chain = client.get("/api/activity/correlations/and-chain-1", headers=reviewer_headers)
        assert chain.status_code == 200
        assert chain.json()["event_count"] == 2
        assert chain.json()["has_confirmed_android_install"] is True


def test_non_destructive_migration_preserves_existing_v1_data_and_enables_wal(tmp_path: Path) -> None:
    db_file = tmp_path / "legacy_v1.db"
    # Simulate an existing pre-upgrade v1 database with user data
    conn = sqlite3.connect(str(db_file))
    conn.executescript(SCHEMA_V1_SQL)
    conn.execute(
        """
        INSERT INTO evidence_entries (
            indicator_type, value, threat_type, severity, confidence, verified,
            source, description, created_at, updated_at
        ) VALUES ('domain', 'legacy-phish.test', 'phishing', 'critical', 99, 1,
                  'legacy_seed', 'Existing row before upgrade', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')
        """
    )
    conn.execute(
        """
        INSERT INTO mode_settings (
            id, active_mode, periodic_interval_minutes, auto_block_threshold,
            warn_threshold, monitoring_enabled, updated_at
        ) VALUES (1, '24x7', 20, 82, 42, 1, '2026-01-01T00:00:00+00:00')
        """
    )
    conn.commit()
    conn.close()

    # Run safe migration with backup enabled
    init_db(str(db_file), seed_demo_evidence=False, backup_before_migration=True)

    # Verify backup file was created
    backups = list(tmp_path.glob("legacy_v1.db.bak.*"))
    assert len(backups) == 1

    # Verify WAL mode is active and existing rows were completely preserved
    conn = sqlite3.connect(str(db_file))
    journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
    assert journal_mode.lower() == "wal"

    ev_rows = conn.execute("SELECT value, verified FROM evidence_entries").fetchall()
    assert ev_rows == [("legacy-phish.test", 1)]

    mode_row = conn.execute(
        "SELECT active_mode, periodic_interval_minutes, auto_block_threshold FROM mode_settings WHERE id = 1"
    ).fetchone()
    assert mode_row == ("24x7", 20, 82)

    migrations = [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version")]
    assert migrations == [1, 2, 3, 4, 5]
    conn.close()
