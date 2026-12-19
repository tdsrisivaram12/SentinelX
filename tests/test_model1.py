"""End-to-end verification suite for SentinelX Model 1 (all 15 features)."""
from __future__ import annotations

import base64
import tempfile
import time
import zipfile
from pathlib import Path

import cv2
import numpy as np

from model1.alerts import AlertManager
from model1.brand_similarity import analyze_brand
from model1.domain_features import domain_features, split_host
from model1.download_monitor import DownloadMonitor
from model1.file_inspector import inspect_file
from model1.homoglyph_detection import analyze_host
from model1.predict_url import URLThreatPredictor
from model1.process_monitor import ExternalProcessMonitor
from model1.qr_detector import scan_qr_base64, scan_qr_file
from model1.reputation_checker import ReputationChecker
from model1.url_extractor import extract_urls_from_html, extract_urls_from_text
from model1.url_features import FEATURE_NAMES, extract_features
from model1.url_normalizer import normalize_url


def test_feature1_url_extraction():
    txt = "Urgent! Verify at hxxps://paypal-verify[.]xyz/login or visit www.github.com/openai."
    urls = extract_urls_from_text(txt)
    assert len(urls) == 2
    assert any("paypal-verify.xyz" in u for u in urls)
    html = '<a href="https://example.com/a">click</a><form action="http://evil.tk/post"></form>'
    h_urls = extract_urls_from_html(html)
    assert len(h_urls) >= 2
    print("[PASS] Feature 1: URL extraction (text & HTML)")


def test_feature2_url_normalization():
    n = normalize_url("HTTP://WWW.Example.COM:80/a/./b/../c/?utm_source=x&z=1&a=2#top")
    assert n.normalized == "http://www.example.com/a/c/?a=2&z=1"
    assert "utm_source" in n.removed_params
    u = normalize_url("https://www.google.com/url?q=https://evil.xyz/signin&sa=D")
    assert u.normalized == "https://evil.xyz/signin"
    assert len(u.unwrapped_from) == 1
    print("[PASS] Feature 2: URL normalization & redirect unwrapping")


def test_feature3_feature_engineering():
    feats = extract_features("http://paypal.com.verify-account.xyz/webscr/login.php?id=991823")
    assert len(feats) == len(FEATURE_NAMES)
    assert feats["url_entropy"] > 3.0
    assert feats["phish_keyword_count"] >= 2
    assert feats["tld_is_suspicious"] == 1
    df = domain_features("login.paypal.com.secure-check.xyz")
    assert df["host_has_tld_in_subdomain"] == 1
    print(f"[PASS] Feature 3: Feature engineering ({len(feats)} features)")


def test_feature4_brand_similarity():
    r1 = analyze_brand("paypal-secure-login.com", "", "/")
    assert r1.combosquat and r1.impersonated_brand == "paypal"
    r2 = analyze_brand("paypai.com", "", "/")
    assert r2.typosquat and r2.impersonated_brand == "paypal"
    r3 = analyze_brand("google.com", "mail", "/")
    assert r3.is_official_domain and not r3.brand_mismatch
    print("[PASS] Feature 4: Brand similarity (typo/combo/subdomain/official)")


def test_feature5_homoglyph_detection():
    h1 = analyze_host("xn--pple-43d.com")
    assert h1.is_punycode and h1.mixed_script and h1.brand_skeleton_match and h1.impersonated_brand == "apple"
    h2 = analyze_host("paypa1.com")
    assert h2.brand_skeleton_match and h2.impersonated_brand == "paypal"
    h3 = analyze_host("microsoft.com", "microsoft.com")
    assert not h3.is_suspicious
    print("[PASS] Feature 5: Homoglyph detection (IDN + ASCII lookalikes)")


def test_feature6_reputation():
    rc = ReputationChecker.get()
    assert rc.check("https://www.google.com").status == "trusted"
    assert rc.check("https://paypal.com").status == "trusted"
    print("[PASS] Feature 6: Domain reputation checker")


def test_feature7_10_11_prediction_and_decisions():
    pred = URLThreatPredictor.get()
    assert pred.booster is not None, "Trained XGBoost model must be loaded"

    v_good = pred.predict("https://www.wikipedia.org/wiki/Machine_learning")
    assert v_good.decision == "allow" and v_good.label == "Genuine", v_good

    v_phish = pred.predict("http://paypal.com.account-verify-login.xyz/webscr/signin.php")
    assert v_phish.decision in ("warn", "block") and v_phish.label in ("Phishing", "Malware"), v_phish

    v_homo = pred.predict("http://xn--pple-43d.com/icloud/login")
    assert v_homo.decision == "block" and v_homo.label == "Phishing", v_homo

    v_mal = pred.predict("http://185.220.101.4/bins/mozi.arm7.exe")
    assert v_mal.decision == "block" and v_mal.label == "Malware", v_mal

    v_proto = pred.predict("ms-msdt:/id PCWDiagnostic /skip force /param IT_RebrowseForFile=\\\\evil\\a")
    assert v_proto.decision == "block" and v_proto.label == "Malware", v_proto

    print("[PASS] Features 7, 10, 11: XGBoost prediction + Allow/Warn/Block decisions")


def test_feature8_qr_detection():
    # Generate a real QR code using OpenCV's QRCodeEncoder (no extra deps needed)
    enc = cv2.QRCodeEncoder_create()
    qr = enc.encode("http://paypal.com.secure-verify-account.xyz/login.php")
    qr_big = cv2.resize(qr, (320, 320), interpolation=cv2.INTER_NEAREST)
    qr_padded = cv2.copyMakeBorder(qr_big, 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255)
    with tempfile.TemporaryDirectory() as td:
        img_path = Path(td) / "phish_qr.png"
        cv2.imwrite(str(img_path), qr_padded)
        res = scan_qr_file(img_path, emit_alert=False)
        assert res["qr_detected"] and res["count"] == 1, res
        assert res["overall_decision"] in ("warn", "block"), res
        b64 = base64.b64encode(img_path.read_bytes()).decode("ascii")
        res2 = scan_qr_base64(b64, emit_alert=False)
        assert res2["qr_detected"] and res2["overall_decision"] in ("warn", "block"), res2
    print("[PASS] Feature 8: QR code detection & embedded URL analysis")


def test_feature12_13_14_15_monitors_and_file_inspector():
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        # 1. Fake PE binary with double extension (.pdf.exe)
        fake_exe = td_path / "invoice.pdf.exe"
        fake_exe.write_bytes(b"MZ" + b"\x90" * 2048)
        rep_exe = inspect_file(fake_exe, check_signature=False)
        assert rep_exe.double_extension and rep_exe.decision == "block", rep_exe

        # 2. Fake Android APK (ZIP with AndroidManifest.xml + classes.dex)
        fake_apk = td_path / "free_app.apk"
        with zipfile.ZipFile(fake_apk, "w") as zf:
            zf.writestr("AndroidManifest.xml", b"manifest")
            zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 256)
        rep_apk = inspect_file(fake_apk, check_signature=False)
        assert rep_apk.detected_type == "Android Package (APK)" and rep_apk.decision in ("warn", "block"), rep_apk

        # 3. Live download monitor detection
        dmon = DownloadMonitor(td_path)
        dmon.start()
        try:
            dropped = td_path / "payload_installer.msi"
            dropped.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 1024)
            events = []
            for _ in range(32):
                events = dmon.recent_downloads()
                if any(e.get("filename") == "payload_installer.msi" for e in events):
                    break
                time.sleep(0.25)
            assert any(e.get("filename") == "payload_installer.msi" for e in events), events
        finally:
            dmon.stop()

    # 4. External process monitor click correlation & alert log
    pmon = ExternalProcessMonitor()
    pmon.record_link_click("http://evil.xyz/dropper", "warn")
    assert pmon._latest_click(time.time()) is not None

    alerts = AlertManager.get().recent(limit=10)
    assert len(alerts) >= 1
    print("[PASS] Features 12, 13, 14, 15: Process monitor, Download monitor, File inspector & Security alerts")


def test_unauthorized_activity_and_auto_blacklist():
    from model1.realtime_server import (
        UnauthorizedAccessRequest,
        UserAuthorizationRequest,
        api_list_reputation_overrides,
        api_list_unauthorized,
        api_unauthorized_access,
        api_user_authorization,
    )

    rc = ReputationChecker.get()
    test_domain = "scam-auto-blacklist-test.xyz"
    scam_url = f"http://paypal.com.{test_domain}/signin"

    try:
        rc.remove_custom(test_domain)
        res = api_unauthorized_access(
            UnauthorizedAccessRequest(
                url=scam_url,
                activity_type="credential_harvest",
                page_url=f"http://{test_domain}/login",
                details={"crossOrigin": True, "insecureHttp": True},
            )
        )
        assert res["blocked"] is True, res
        assert res["auto_blacklisted"] is True, res
        assert res["blacklisted_domain"] == test_domain, res
        assert test_domain in rc.custom_block, rc.custom_block

        # Trusted domains must never be auto-blacklisted
        trusted_res = api_unauthorized_access(
            UnauthorizedAccessRequest(
                url="https://www.google.com/search?q=test",
                activity_type="hidden_iframe",
                page_url="https://www.google.com/",
            )
        )
        assert trusted_res["auto_blacklisted"] is False, trusted_res

        # Listing unauthorized events & authorization audit trail
        summary = api_list_unauthorized(limit=10)
        assert summary["total_blocked"] >= 2, summary
        assert test_domain in summary["auto_blacklisted_domains"], summary

        auth_res = api_user_authorization(
            UserAuthorizationRequest(url=scam_url, action="proceed_once", target=test_domain, confirmed=True)
        )
        assert auth_res["recorded"] is True, auth_res

        overrides = api_list_reputation_overrides()
        assert test_domain in overrides["block"], overrides
    finally:
        rc.remove_custom(test_domain)

    print("[PASS] Upgraded Feature: Unauthorized background activity, auto-blacklist & authorization audit")


def run_all():
    test_feature1_url_extraction()
    test_feature2_url_normalization()
    test_feature3_feature_engineering()
    test_feature4_brand_similarity()
    test_feature5_homoglyph_detection()
    test_feature6_reputation()
    test_feature7_10_11_prediction_and_decisions()
    test_feature8_qr_detection()
    test_feature12_13_14_15_monitors_and_file_inspector()
    test_unauthorized_activity_and_auto_blacklist()
    print("\nALL MODEL 1 END-TO-END TESTS PASSED!")


if __name__ == "__main__":
    run_all()
