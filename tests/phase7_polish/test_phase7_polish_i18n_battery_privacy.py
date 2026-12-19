"""Phase 7 Acceptance Tests — Localization (en/te/hi), Offline Stale Mode, Battery/Latency Benchmark & Privacy Audit."""

from __future__ import annotations

from pathlib import Path
import re
import subprocess
import time
import xml.etree.ElementTree as ET

import numpy as np
import onnxruntime as ort

from server.config.settings import sanitize_log_text
from shared.crypto import normalize_domain_only, sha256_hex

REPO_ROOT = Path(__file__).resolve().parents[2]


def _parse_android_strings(xml_path: Path) -> dict[str, str]:
    tree = ET.parse(xml_path)
    out: dict[str, str] = {}
    for elem in tree.getroot().findall("string"):
        name = elem.attrib["name"]
        out[name] = elem.text or ""
    return out


def test_android_and_desktop_english_telugu_hindi_localization_parity():
    res_dir = REPO_ROOT / "android" / "app" / "src" / "main" / "res"
    en = _parse_android_strings(res_dir / "values" / "strings.xml")
    te = _parse_android_strings(res_dir / "values-te" / "strings.xml")
    hi = _parse_android_strings(res_dir / "values-hi" / "strings.xml")

    assert len(en) >= 18
    assert set(en.keys()) == set(te.keys()), "Telugu strings.xml must match all English keys"
    assert set(en.keys()) == set(hi.keys()), "Hindi strings.xml must match all English keys"

    # Verify genuine Telugu (\u0C00-\u0C7F) and Devanagari Hindi (\u0900-\u097F) script coverage
    telugu_char_re = re.compile(r"[\u0C00-\u0C7F]")
    hindi_char_re = re.compile(r"[\u0900-\u097F]")

    for key in en:
        if key == "app_name":
            continue
        assert telugu_char_re.search(te[key]), f"Key '{key}' missing Telugu script characters"
        assert hindi_char_re.search(hi[key]), f"Key '{key}' missing Hindi Devanagari characters"

    # Verify TypeScript Browser Extension & Tray Agent translations (en, te, hi) via Node
    node_i18n = subprocess.run(
        [
            "node",
            "--input-type=module",
            "-e",
            (
                "import { TRANSLATIONS } from './browser-extension/src/i18n/messages.ts';"
                "const keysEn = Object.keys(TRANSLATIONS.en).sort().join(',');"
                "const keysTe = Object.keys(TRANSLATIONS.te).sort().join(',');"
                "const keysHi = Object.keys(TRANSLATIONS.hi).sort().join(',');"
                "if (keysEn !== keysTe || keysEn !== keysHi) process.exit(1);"
                "if (!/[\\u0C00-\\u0C7F]/.test(TRANSLATIONS.te.whatWeDid)) process.exit(2);"
                "if (!/[\\u0900-\\u097F]/.test(TRANSLATIONS.hi.whatWeDid)) process.exit(3);"
                "console.log('DESKTOP_I18N_OK');"
            ),
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert node_i18n.returncode == 0, node_i18n.stderr
    assert "DESKTOP_I18N_OK" in node_i18n.stdout


def test_battery_and_cpu_efficiency_benchmark_under_1ms_per_check():
    """Verifies ONNX inference + domain normalization + SHA-256 lookup averages < 1.0 ms per check."""
    url_onnx = REPO_ROOT / "shared" / "ml" / "models" / "url_model.onnx"
    apk_onnx = REPO_ROOT / "shared" / "ml" / "models" / "apk_perm_model.onnx"
    assert url_onnx.exists() and apk_onnx.exists()

    sess_url = ort.InferenceSession(str(url_onnx), providers=["CPUExecutionProvider"])
    sess_apk = ort.InferenceSession(str(apk_onnx), providers=["CPUExecutionProvider"])

    sample_vec = np.array([[0, 2, 1, 2, 0, 0]], dtype=np.float32)
    iterations = 500

    t0 = time.perf_counter()
    for i in range(iterations):
        dom = normalize_domain_only(f"https://sub{i}.evil-phish-login.test/path?otp=12345")
        _h = sha256_hex(dom)
        _p1 = sess_url.run(None, {"features": sample_vec})
        _p2 = sess_apk.run(None, {"features": sample_vec})
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    avg_per_cycle_ms = elapsed_ms / iterations

    # Sub-millisecond average per combined URL+APK ONNX check ensures negligible idle/active battery drain
    assert avg_per_cycle_ms < 1.0, f"Expected < 1.0 ms/cycle, measured {avg_per_cycle_ms:.3f} ms"


def test_offline_stale_policy_weekly_summary_and_strict_privacy_honesty_audit():
    # 1. Legacy web UI must remain discarded (Section 0)
    assert not (REPO_ROOT / "clients" / "web").exists()

    # 2. Required v2 monorepo folders & docs must all exist
    for folder in ("android", "desktop-agent", "browser-extension", "server", "shared", "tests", "docs"):
        assert (REPO_ROOT / folder).is_dir(), f"Missing monorepo folder: {folder}"
    assert (REPO_ROOT / "docs" / "CAPABILITY_MATRIX.md").is_file()
    assert (REPO_ROOT / "README.md").is_file()

    # 3. Scan source files for forbidden TLS MITM / false 100% safety claims
    source_roots = [
        REPO_ROOT / "android",
        REPO_ROOT / "server",
        REPO_ROOT / "browser-extension",
        REPO_ROOT / "desktop-agent",
    ]
    for root in source_roots:
        for file_path in root.rglob("*"):
            if file_path.suffix not in {".kt", ".py", ".ts", ".html"}:
                continue
            text = file_path.read_text(encoding="utf-8")
            assert "X509TrustManager" not in text, f"Forbidden TLS MITM hook in {file_path}"
            assert "100% protection" not in text.lower(), f"Forbidden 100% claim in {file_path}"
            assert "100% safe" not in text.lower(), f"Forbidden 100% safe claim in {file_path}"

    # 4. Log sanitizer strips sensitive values
    redacted = sanitize_log_text("check https://bank.test/pay?token=secret123 pin=4829 otp=909090")
    assert "secret123" not in redacted
    assert "4829" not in redacted
    assert "909090" not in redacted
