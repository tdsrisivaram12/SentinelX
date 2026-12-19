"""End-to-end integration test for the unified SENTINEL RURAL X platform.

Verifies:
  1. Evidence Book (exact/normalized/domain/hash matching, shared-hosting safety, expiry, SHA-256 chain)
  2. Model 1 URL + QR scanning through Unified FastAPI Backend (/api/scan, /api/scan/qr)
  3. Model 2 PDF & Document static/ML analysis + embedded URL delayed monitoring (/api/scan/pdf)
  4. Periodic Delayed Threat Rescanner escalation detection (/api/periodic/run)
  5. Operating Mode persistence (/api/mode) & Real Model Registry (/api/models)
  6. Preserved Model 1 (/api/v1/*) & SENTINELX1 server routers (/auth, /threats, /pairing, /monitoring)
"""
from __future__ import annotations

import tempfile
from pathlib import Path

import cv2
from fastapi.testclient import TestClient

from backend.main import app
from backend.services.periodic_scanner import PeriodicRescanner
from evidence.evidence_book import EvidenceBook


def test_evidence_book_matching_and_integrity():
    with tempfile.TemporaryDirectory() as td:
        eb = EvidenceBook(Path(td) / "test_eb.db")

        # Exact & domain match
        entry = eb.add_indicator(
            url="http://scam-rural-kyc.xyz/login?id=1",
            threat_type="PHISHING",
            source="unit_test",
            confidence=0.96,
            expiry_days=30,
        )
        assert entry["verification_status"] == "CONFIRMED"
        m_exact = eb.match_url("http://scam-rural-kyc.xyz/login?id=1")
        assert m_exact is not None and m_exact["match_type"] == "exact_url_or_hash"
        m_dom = eb.match_url("http://sub.scam-rural-kyc.xyz/other")
        assert m_dom is not None and m_dom["match_type"] == "domain"

        # Shared hosting / trusted platform protection: single URL must not block entire github.io or google.com
        eb.add_indicator("https://evil-user.github.io/fake-login", "PHISHING", "unit_test")
        assert eb.match_url("https://evil-user.github.io/fake-login") is not None
        assert eb.match_url("https://clean-user.github.io/docs") is None

        # False-positive correction
        eb.update_verification_status(entry["id"], "FALSE_POSITIVE")
        assert eb.match_url("http://scam-rural-kyc.xyz/login?id=1") is None

        # Tamper-evident scan history chain
        eb.record_scan("https://www.google.com", "manual", "GENUINE", "NO_THREAT_DETECTED", 2, "ALLOW", "url-xgb-v1")
        eb.record_scan("http://scam-rural-kyc.xyz", "browser", "PHISHING", "MALICIOUS", 98, "BLOCK", "url-xgb-v1")
        v = eb.verify_history_chain()
        assert v["valid"] is True and v["checked"] == 2, v
    print("[PASS] Evidence Book matching, shared-hosting protection, false-positive correction & SHA-256 chain")


def test_unified_backend_all_modules():
    with TestClient(app) as client:
        # 1. Health & real model registry
        h = client.get("/api/health").json()
        assert h["status"] == "ok" and h["model1_loaded"] is True and h["model2_artifact_present"] is True, h

        models = client.get("/api/models").json()["models"]
        assert len(models) >= 3, models

        # 1b. Member 2 (sentinelx_ml) + Member 4 (threat_intelligence) + Member 3 (/person3)
        ti_status = client.get("/api/threat-intel/status").json()
        assert ti_status["available"] is True and ti_status["secondary_ml_available"] is True, ti_status
        assert ti_status["person3_backend_mounted"] is True, ti_status

        sync_res = client.post("/api/threat-intel/sync?use_sample_feed=true").json()
        assert sync_res["status"] == "synced" and sync_res["imported_indicators"] >= 1, sync_res

        p3_health = client.get("/person3/health")
        assert p3_health.status_code == 200, p3_health.text

        # 2. URL Scan (Genuine + Phishing + Sensitive query redaction)
        r_good = client.post("/api/scan", json={"url": "https://www.google.com/?token=secret123", "source": "test"}).json()
        assert r_good["status"] == "NO_THREAT_DETECTED" and r_good["action"] == "ALLOW", r_good
        assert "secret123" not in r_good["url"], r_good["url"]

        r_phish = client.post(
            "/api/scan",
            json={"url": "http://paypal.com.account-verify-login.xyz/signin", "source": "test"},
        ).json()
        assert r_phish["status"] in {"MALICIOUS", "SUSPICIOUS"} and r_phish["action"] in {"BLOCK", "WARN"}, r_phish

        # 3. QR Scan
        enc = cv2.QRCodeEncoder_create()
        qr = enc.encode("http://paypal.com.secure-verify-account.xyz/login.php")
        qr_big = cv2.resize(qr, (320, 320), interpolation=cv2.INTER_NEAREST)
        qr_pad = cv2.copyMakeBorder(qr_big, 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255)
        ok, buf = cv2.imencode(".png", qr_pad)
        assert ok
        r_qr = client.post("/api/scan/qr", files={"file": ("qr.png", buf.tobytes(), "image/png")}).json()
        assert r_qr["qr_detected"] is True and r_qr["overall_decision"] in {"WARN", "BLOCK"}, r_qr

        # 4. PDF Scan via Model 2 + embedded URL extraction
        minimal_pdf = (
            b"%PDF-1.4\n"
            b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
            b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Annots [4 0 R] >> endobj\n"
            b"4 0 obj << /Type /Annot /Subtype /Link /A << /S /URI /URI (http://paypal.com.verify-kyc.xyz/login) >> >> endobj\n"
            b"xref\n0 5\n0000000000 65535 f \n"
            b"trailer << /Size 5 /Root 1 0 R >>\nstartxref\n0\n%%EOF\n"
        )
        r_pdf = client.post("/api/scan/pdf", files={"file": ("notice.pdf", minimal_pdf, "application/pdf")}).json()
        assert r_pdf["filename"] == "notice.pdf" and r_pdf["status"] in {"MALICIOUS", "SUSPICIOUS", "NO_THREAT_DETECTED", "UNKNOWN"}, r_pdf

        # 5. Operating Mode persistence & Periodic delayed rescan
        m = client.post("/api/mode", json={"mode": "periodic", "periodic_interval_minutes": 15}).json()
        assert m["mode"] == "periodic" and m["periodic_interval_minutes"] == 15, m
        client.post("/api/mode", json={"mode": "24x7", "periodic_interval_minutes": 30})

        p_res = client.post("/api/periodic/run").json()
        assert "checked_urls" in p_res and p_res["checked_urls"] >= 1, p_res

        # 6. Preserved Model 1 (/api/v1/url/predict) & SENTINELX1 routes mounted
        r_m1 = client.post("/api/v1/url/predict", json={"url": "https://www.google.com", "emit_alert": False}).json()
        assert r_m1["decision"] == "allow", r_m1

        openapi_paths = set(client.get("/openapi.json").json()["paths"].keys())
        assert "/api/scan" in openapi_paths
        assert "/api/v1/events/unauthorized" in openapi_paths
        assert any(p.startswith("/auth/") for p in openapi_paths), f"SENTINELX1 auth router missing: {openapi_paths}"
        assert any(p.startswith("/threats/") for p in openapi_paths), "SENTINELX1 threats router missing"
        assert any(p.startswith("/pairing/") for p in openapi_paths), "SENTINELX1 pairing router missing"
        assert any(p.startswith("/monitoring/") for p in openapi_paths), "SENTINELX1 monitoring router missing"

        # 7. Verify tamper-evident history chain
        verify = client.get("/api/history/verify").json()
        assert verify["valid"] is True, verify

    print("[PASS] Unified FastAPI Backend: Model 1 + Model 2 + Evidence Book + Periodic Scanner + SENTINELX1 routers")


def test_delayed_threat_escalation():
    with tempfile.TemporaryDirectory() as td:
        eb = EvidenceBook(Path(td) / "delayed.db")
        url = "https://delayed-scam-demo.example/offer"
        eb.upsert_monitored_url(url, "NO_THREAT_DETECTED", 5, source_doc="scheme.pdf")
        # Later, the URL is confirmed malicious in Evidence Book
        eb.add_indicator(url, "PHISHING", source="threat_feed_sync", confidence=0.98)
        scanner = PeriodicRescanner(evidence_book=eb)
        summary = scanner.run_once(limit=50)
        assert summary["escalations_found"] == 1, summary
        assert summary["escalations"][0]["previous_status"] == "NO_THREAT_DETECTED"
        assert summary["escalations"][0]["current_status"] == "MALICIOUS"
    print("[PASS] Periodic Delayed Threat Detection: Escalation from NO_THREAT_DETECTED -> MALICIOUS alerted")


def run_all():
    test_evidence_book_matching_and_integrity()
    test_delayed_threat_escalation()
    test_unified_backend_all_modules()
    print("\nALL SENTINEL RURAL X UNIFIED INTEGRATION TESTS PASSED!")


if __name__ == "__main__":
    run_all()
