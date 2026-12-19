"""Person 5 Monitoring Agent — FastAPI Backend Telemetry, Correlation Chains, Dedup & Android Contract Tests."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import uuid

import httpx
import pytest

from server.main import create_app

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.asyncio
async def test_person5_monitoring_batch_ingest_dedup_privacy_and_chains():
    with tempfile.TemporaryDirectory(prefix="sx-p5-api-") as tmp:
        db_url = f"sqlite+aiosqlite:///{Path(tmp) / 'p5_test.db'}"
        app = create_app(database_url=db_url, max_rpm=500)

        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                corr_win = f"corr-win-{uuid.uuid4().hex[:8]}"
                corr_and = f"corr-and-{uuid.uuid4().hex[:8]}"
                ev1_id = str(uuid.uuid4())
                ev2_id = str(uuid.uuid4())
                ev3_id = str(uuid.uuid4())
                ev4_id = str(uuid.uuid4())

                batch = {
                    "events": [
                        {
                            "event_id": ev1_id,
                            "correlation_id": corr_win,
                            "device_id": "win-laptop-01",
                            "source": "BROWSER_EXTENSION",
                            "event_type": "BROWSER_CLICK",
                            "timestamp_utc": "2026-12-18T10:00:00Z",
                            "severity": "INFO",
                            "payload": {
                                "domain": "evil-phish-login.test",
                                "raw_url_check": "https://evil-phish-login.test/login?otp=998877&token=secret",
                            },
                        },
                        {
                            "event_id": ev2_id,
                            "correlation_id": corr_win,
                            "device_id": "win-laptop-01",
                            "source": "WINDOWS_AGENT",
                            "event_type": "PROCESS_START",
                            "timestamp_utc": "2026-12-18T10:00:02Z",
                            "severity": "MEDIUM",
                            "payload": {
                                "pid": 5510,
                                "ppid": 1020,
                                "processName": "setup_helper.exe",
                                "executionDistinction": "EXECUTED_FROM_DOWNLOAD",
                            },
                        },
                        {
                            "event_id": ev3_id,
                            "correlation_id": corr_and,
                            "device_id": "android-phone-01",
                            "source": "ANDROID_AGENT",
                            "event_type": "ANDROID_APK_DOWNLOAD",
                            "timestamp_utc": "2026-12-18T10:01:00Z",
                            "severity": "MEDIUM",
                            "payload": {
                                "fileName": "dummy_risky.apk",
                                "packageName": "com.testfixture.riskyhelper",
                                "confirmedInstalled": False,
                            },
                        },
                        {
                            "event_id": ev4_id,
                            "correlation_id": corr_and,
                            "device_id": "android-phone-01",
                            "source": "ANDROID_AGENT",
                            "event_type": "ANDROID_PKG_INSTALL",
                            "timestamp_utc": "2026-12-18T10:01:25Z",
                            "severity": "HIGH",
                            "payload": {
                                "packageName": "com.testfixture.riskyhelper",
                                "versionName": "1.0.4",
                                "versionCode": 104,
                                "isUpdate": False,
                                "confirmedInstalled": True,
                            },
                        },
                    ]
                }

                r1 = await client.post("/monitoring/events/batch", json=batch)
                assert r1.status_code == 201, r1.text
                body1 = r1.json()
                assert body1["accepted_count"] == 4
                assert body1["duplicate_count"] == 0

                # Re-submitting exact same batch MUST be idempotently deduplicated
                r2 = await client.post("/monitoring/events/batch", json=batch)
                assert r2.status_code == 201
                body2 = r2.json()
                assert body2["accepted_count"] == 0
                assert body2["duplicate_count"] == 4

                # Verify privacy query-string redaction
                chain_win = (await client.get(f"/monitoring/chains/{corr_win}")).json()
                assert chain_win["event_count"] == 2
                raw_check = chain_win["events"][0]["payload"]["raw_url_check"]
                assert "998877" not in raw_check and "secret" not in raw_check

                # Verify Android download vs confirmed install are distinct events in same chain
                chain_and = (await client.get(f"/monitoring/chains/{corr_and}")).json()
                assert [e["event_type"] for e in chain_and["events"]] == [
                    "ANDROID_APK_DOWNLOAD",
                    "ANDROID_PKG_INSTALL",
                ]
                assert chain_and["events"][1]["payload"]["versionName"] == "1.0.4"
                assert chain_and["events"][1]["payload"]["confirmedInstalled"] is True

                # Summary & chains listing
                summary = (await client.get("/monitoring/summary")).json()
                assert summary["total_events"] == 4
                assert summary["total_correlated_chains"] == 2


def test_person5_schema_contract_and_android_source_completeness():
    assert (REPO_ROOT / "docs" / "API_CONTRACT.md").is_file()
    schema = json.loads((REPO_ROOT / "shared" / "schemas" / "monitoring_events.schema.json").read_text("utf-8"))
    assert "PROCESS_START" in schema["properties"]["event_type"]["enum"]
    assert "NETWORK_CONNECT" in schema["properties"]["event_type"]["enum"]
    assert "ANDROID_PKG_INSTALL" in schema["properties"]["event_type"]["enum"]

    auditor_src = (
        REPO_ROOT / "android" / "app" / "src" / "main" / "kotlin" / "com" / "sentinelx" / "apk" / "PackageAndServiceAuditor.kt"
    ).read_text("utf-8")
    assert "longVersionCode" in auditor_src
    assert "EXTRA_REPLACING" in auditor_src
    assert "emitPackageInstallOrUpdate" in auditor_src
    assert "HoldAlertActivity" in auditor_src

    telemetry_src = (
        REPO_ROOT / "android" / "app" / "src" / "main" / "kotlin" / "com" / "sentinelx" / "sync" / "AndroidTelemetryClient.kt"
    ).read_text("utf-8")
    assert "/monitoring/events/batch" in telemetry_src
    assert "ANDROID_PKG_UPDATE" in telemetry_src
