"""Deterministically generates safe, inert test fixtures for SentinelX v2:
1. shared/fixtures/eicar.com.txt (standard 68-byte EICAR antivirus test file)
2. shared/fixtures/dummy_risky.apk (harmless synthetic APK ZIP with risky permissions)
3. shared/fixtures/dummy_benign.apk (harmless synthetic APK ZIP with normal permissions)
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import zipfile

FIXTURES_DIR = Path(__file__).resolve().parent

# Constructed from parts so host AV scanners don't flag this python generator source file
EICAR_STRING = (
    "X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
    + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!"
    + "$H+H*"
)


def _build_dummy_apk(
    out_path: Path,
    *,
    package_name: str,
    version_code: int,
    permissions: list[str],
    services: list[str],
    signer_cn: str,
) -> dict[str, str]:
    manifest_perms = "\n".join(
        f'    <uses-permission android:name="{p}" />' for p in permissions
    )
    manifest_services = "\n".join(
        f'        <service android:name="{s}" android:permission="{s}" />'
        for s in services
    )
    manifest_xml = f"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="{package_name}"
    android:versionCode="{version_code}"
    android:versionName="1.0.0-test">
{manifest_perms}
    <application android:label="HarmlessDummyTestApp">
{manifest_services}
    </application>
</manifest>
"""
    cert_stub = f"CN={signer_cn}, OU=SentinelX Safe Test Fixture, O=TestOnly\n".encode("utf-8")
    # Deterministic zip entries (fixed timestamp 2026-01-01 00:00:00)
    fixed_dt = (2026, 1, 1, 0, 0, 0)
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        info_m = zipfile.ZipInfo("AndroidManifest.xml", date_time=fixed_dt)
        zf.writestr(info_m, manifest_xml.encode("utf-8"))

        info_c = zipfile.ZipInfo("META-INF/CERT.RSA", date_time=fixed_dt)
        zf.writestr(info_c, cert_stub)

        info_d = zipfile.ZipInfo("classes.dex", date_time=fixed_dt)
        # Inert 40-byte placeholder header, zero executable bytecode
        zf.writestr(info_d, b"dex\n035\x00SENTINELX_HARMLESS_DUMMY_FIXTURE")

    raw = out_path.read_bytes()
    return {
        "file": out_path.name,
        "package_name": package_name,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "cert_sha256": hashlib.sha256(cert_stub).hexdigest(),
        "size_bytes": str(len(raw)),
    }


def generate_all() -> dict[str, object]:
    FIXTURES_DIR.mkdir(parents=True, exist_ok=True)
    eicar_path = FIXTURES_DIR / "eicar.com.txt"
    eicar_bytes = EICAR_STRING.encode("ascii")
    eicar_path.write_bytes(eicar_bytes)

    risky_meta = _build_dummy_apk(
        FIXTURES_DIR / "dummy_risky.apk",
        package_name="com.testfixture.riskyhelper",
        version_code=1,
        permissions=[
            "android.permission.INTERNET",
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.SYSTEM_ALERT_WINDOW",
            "android.permission.REQUEST_INSTALL_PACKAGES",
        ],
        services=[
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.BIND_DEVICE_ADMIN",
        ],
        signer_cn="UntrustedSelfSignedDebug",
    )

    benign_meta = _build_dummy_apk(
        FIXTURES_DIR / "dummy_benign.apk",
        package_name="com.testfixture.simplecalculator",
        version_code=1,
        permissions=["android.permission.VIBRATE"],
        services=[],
        signer_cn="TrustedFixturePublisher",
    )

    manifest = {
        "eicar": {
            "file": eicar_path.name,
            "sha256": hashlib.sha256(eicar_bytes).hexdigest(),
            "size_bytes": len(eicar_bytes),
        },
        "dummy_risky_apk": risky_meta,
        "dummy_benign_apk": benign_meta,
    }
    (FIXTURES_DIR / "fixtures_manifest.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8"
    )
    return manifest


if __name__ == "__main__":
    result = generate_all()
    print(json.dumps(result, indent=2))
