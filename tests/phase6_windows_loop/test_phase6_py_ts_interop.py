"""Phase 6 Cross-Language Interop Test — Verifies Python FastAPI Ed25519 Signed Bundles & Commands inside Node TypeScript."""

from __future__ import annotations

from datetime import UTC, datetime
import json
from pathlib import Path
import subprocess

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from server.auth.device_crypto import build_signed_command_canonical_bytes
from server.main import create_app
from shared.crypto import canonical_json_bytes, sha256_hex, sign_ed25519_b64


def test_python_fastapi_ed25519_bundle_and_remote_command_verified_by_typescript_desktop_agent(
    tmp_path: Path,
):
    db_url = f"sqlite+aiosqlite:///{(tmp_path / 'phase6_interop.db').as_posix()}"
    app = create_app(database_url=db_url)

    phone_priv = Ed25519PrivateKey.generate()
    phone_pub = (
        phone_priv.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )
    laptop_priv = Ed25519PrivateKey.generate()
    laptop_pub = (
        laptop_priv.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )

    with TestClient(app) as client:
        client.post(
            "/auth/register",
            json={"email": "win@example.org", "password": "WindowsLoop!2026"},
        )
        phone = client.post(
            "/auth/login",
            json={
                "email": "win@example.org",
                "password": "WindowsLoop!2026",
                "register_device": {
                    "name": "Primary Android Phone",
                    "device_type": "ANDROID_PHONE",
                    "public_key_pem": phone_pub,
                },
            },
        ).json()

        # Report a KNOWN_BAD threat & fetch signed bundle from FastAPI
        client.post(
            "/threats/report",
            json={
                "indicator_type": "DOMAIN_HASH",
                "domain": "evil-phish-login.test",
                "category": "phishing",
                "signal": "BLOCK",
                "scan_confirmed": True,
            },
            headers={"Authorization": f"Bearer {phone['access_token']}"},
        )
        bundle_doc = client.get("/threats/bundle").json()

        # Pair Windows Laptop & trigger cross-device hold + Primary signed command
        inv = client.post(
            "/pairing/invites",
            headers={"Authorization": f"Bearer {phone['access_token']}"},
        ).json()
        u_tok = client.post(
            "/auth/login",
            json={"email": "win@example.org", "password": "WindowsLoop!2026"},
        ).json()["access_token"]
        laptop = client.post(
            "/pairing/invites/accept",
            json={
                "invite_token": inv["invite_token"],
                "confirmation_code_6": inv["confirmation_code_6"],
                "device_name": "Windows 11 Laptop",
                "device_type": "WINDOWS_LAPTOP",
                "public_key_pem": laptop_pub,
            },
            headers={"Authorization": f"Bearer {u_tok}"},
        ).json()

        ev = client.post(
            "/pairing/events/hold",
            json={
                "item_type": "LINK",
                "indicator_hash": sha256_hex("evil-phish-login.test"),
                "display_label": "evil-phish-login.test",
                "category": "phishing",
                "why_dangerous": "Known phishing site",
            },
            headers={"Authorization": f"Bearer {laptop['access_token']}"},
        ).json()

        ts = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        sig = sign_ed25519_b64(
            phone_priv,
            build_signed_command_canonical_bytes(
                event_id=ev["event_id"],
                target_device_id=laptop["device_id"],
                action="BLOCK",
                signer_device_id=phone["device_id"],
                issued_at_iso=ts,
            ),
        )
        cmd_resp = client.post(
            f"/pairing/events/{ev['event_id']}/command",
            json={"action": "BLOCK", "issued_at_iso": ts, "signature_b64": sig},
            headers={"Authorization": f"Bearer {phone['access_token']}"},
        ).json()

    payload_file = tmp_path / "interop_payload.json"
    payload_file.write_text(
        json.dumps(
            {
                "canonical_bundle_b64": canonical_json_bytes(bundle_doc["bundle"]).decode("utf-8"),
                "bundle_sig_b64": bundle_doc["signature_b64"],
                "bundle_pub_pem": bundle_doc["public_key_pem"],
                "command_envelope": cmd_resp["command"],
                "primary_pub_pem": phone_pub,
            }
        ),
        encoding="utf-8",
    )

    node_check = subprocess.run(
        [
            "node",
            "--input-type=module",
            "-e",
            (
                "import fs from 'node:fs';"
                "import { verifyEd25519SignedBundle, verifySignedRemoteCommand } from './desktop-agent/src/crypto/deviceSecurity.ts';"
                f"const d = JSON.parse(fs.readFileSync({json.dumps(payload_file.as_posix())}, 'utf8'));"
                "const bOk = verifyEd25519SignedBundle(d.bundle_pub_pem, Buffer.from(d.canonical_bundle_b64, 'utf8'), d.bundle_sig_b64);"
                "const cOk = verifySignedRemoteCommand(d.command_envelope, d.primary_pub_pem);"
                "if (!bOk || !cOk) process.exit(1);"
                "console.log('TS_CRYPTO_INTEROP_OK', { bOk, cOk });"
            ),
        ],
        cwd=Path(__file__).resolve().parents[2],
        capture_output=True,
        text=True,
        check=False,
    )
    assert node_check.returncode == 0, node_check.stderr
    assert "TS_CRYPTO_INTEROP_OK" in node_check.stdout
