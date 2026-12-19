"""Phase 5 Short Demo Script — Device Pairing (Invite + 6-Digit Code) & Signed Remote Block/Allow."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from server.auth.device_crypto import (
    build_signed_command_canonical_bytes,
    verify_signed_device_command,
)
from server.main import create_app
from shared.crypto import sha256_hex, sign_ed25519_b64


def _kp() -> tuple[Ed25519PrivateKey, str]:
    k = Ed25519PrivateKey.generate()
    pem = (
        k.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )
    return k, pem


def demo_phase5() -> None:
    print("=== SentinelX v2 — Phase 5 Cross-Device Pairing & Remote Command Demo ===")
    with tempfile.TemporaryDirectory() as tmp:
        db_url = f"sqlite+aiosqlite:///{(Path(tmp) / 'demo5.db').as_posix()}"
        app = create_app(database_url=db_url)
        phone_priv, phone_pub = _kp()
        _tab_priv, tab_pub = _kp()

        with TestClient(app) as client:
            client.post("/auth/register", json={"email": "karthik@example.org", "password": "MyPassword!2026"})
            phone = client.post(
                "/auth/login",
                json={
                    "email": "karthik@example.org",
                    "password": "MyPassword!2026",
                    "register_device": {
                        "name": "Primary Phone",
                        "device_type": "ANDROID_PHONE",
                        "public_key_pem": phone_pub,
                    },
                },
            ).json()
            print(f"\n[1] Primary Phone logged in: is_primary={phone['is_primary_device']}")

            inv = client.post(
                "/pairing/invites",
                headers={"Authorization": f"Bearer {phone['access_token']}"},
            ).json()
            print(f"[2] Created 10-min single-use invite: {inv['invite_link'][:38]}...")
            print(f"    6-digit confirmation code shown on both screens: {inv['confirmation_code_6']}")

            tab_user = client.post(
                "/auth/login",
                json={"email": "karthik@example.org", "password": "MyPassword!2026"},
            ).json()
            tab = client.post(
                "/pairing/invites/accept",
                json={
                    "invite_token": inv["invite_token"],
                    "confirmation_code_6": inv["confirmation_code_6"],
                    "device_name": "Android Tablet",
                    "device_type": "ANDROID_TABLET",
                    "public_key_pem": tab_pub,
                },
                headers={"Authorization": f"Bearer {tab_user['access_token']}"},
            ).json()
            print(f"[3] Tablet paired with matching 6-digit code -> device_id={tab['device_id'][:12]}...")

            with (
                client.websocket_connect(
                    f"/pairing/ws/{phone['device_id']}?token={phone['access_token']}"
                ) as ws_p,
                client.websocket_connect(
                    f"/pairing/ws/{tab['device_id']}?token={tab['access_token']}"
                ) as ws_t,
            ):
                ev = client.post(
                    "/pairing/events/hold",
                    json={
                        "item_type": "APK",
                        "indicator_hash": sha256_hex("dummy_risky.apk"),
                        "display_label": "dummy_risky.apk",
                        "category": "risky_apk",
                        "why_dangerous": "Asks to read SMS and control the screen",
                    },
                    headers={"Authorization": f"Bearer {tab['access_token']}"},
                ).json()
                popup = ws_p.receive_json()
                print(f"\n[4] Primary Phone receives live WebSocket alert:\n    \"{popup['popup_headline']}\"")

                ts = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
                sig = sign_ed25519_b64(
                    phone_priv,
                    build_signed_command_canonical_bytes(
                        event_id=ev["event_id"],
                        target_device_id=tab["device_id"],
                        action="BLOCK",
                        signer_device_id=phone["device_id"],
                        issued_at_iso=ts,
                    ),
                )
                client.post(
                    f"/pairing/events/{ev['event_id']}/command",
                    json={"action": "BLOCK", "issued_at_iso": ts, "signature_b64": sig},
                    headers={"Authorization": f"Bearer {phone['access_token']}"},
                )
                cmd = ws_t.receive_json()
                verified = verify_signed_device_command(
                    public_key_pem=cmd["signer_public_key_pem"],
                    event_id=cmd["event_id"],
                    target_device_id=cmd["target_device_id"],
                    action=cmd["action"],
                    signer_device_id=cmd["signer_device_id"],
                    issued_at_iso=cmd["issued_at_iso"],
                    signature_b64=cmd["signature_b64"],
                )
                print(
                    f"[5] Tablet receives signed '{cmd['action']}' command -> "
                    f"Ed25519 Verified={verified} -> Permanently deletes quarantined APK!"
                )
    print("\n=== Phase 5 Demo Complete ===")


if __name__ == "__main__":
    demo_phase5()
