"""Phase 5 Acceptance Tests — Device Pairing, 6-Digit Code, Primary Alerts (WS+FCM) & Signed Remote Commands."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from httpx import ASGITransport, AsyncClient
import pytest

from server.auth.device_crypto import (
    build_signed_command_canonical_bytes,
    verify_signed_device_command,
)
from server.database.session import create_all_tables, init_engine
from server.main import create_app
from server.pairing.hub import realtime_hub
from shared.crypto import sha256_hex, sign_ed25519_b64


def _gen_keypair() -> tuple[Ed25519PrivateKey, str]:
    priv = Ed25519PrivateKey.generate()
    pub_pem = (
        priv.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )
    return priv, pub_pem


@pytest.mark.asyncio
async def test_phase5_invite_confirmation_code_devices_management_and_revocation(tmp_path: Path):
    db_url = f"sqlite+aiosqlite:///{(tmp_path / 'phase5.db').as_posix()}"
    eng = init_engine(db_url)
    await create_all_tables(eng)
    app = create_app(database_url=db_url)

    _phone_priv, phone_pub = _gen_keypair()
    _tablet_priv, tablet_pub = _gen_keypair()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        await client.post(
            "/auth/register",
            json={"email": "family@example.org", "password": "FamilyPassword!2026"},
        )

        # 1. Phone logs in & becomes Primary device automatically
        phone_login = (
            await client.post(
                "/auth/login",
                json={
                    "email": "family@example.org",
                    "password": "FamilyPassword!2026",
                    "register_device": {
                        "name": "Karthik Primary Phone",
                        "device_type": "ANDROID_PHONE",
                        "public_key_pem": phone_pub,
                    },
                },
            )
        ).json()
        assert phone_login["is_primary_device"] is True
        phone_token = phone_login["access_token"]
        phone_id = phone_login["device_id"]

        # Register FCM token on Primary phone
        await client.patch(
            f"/pairing/devices/{phone_id}",
            json={"fcm_token": "fcm-test-primary-token-001"},
            headers={"Authorization": f"Bearer {phone_token}"},
        )

        # 2. Primary taps "Add device" -> 10-min single-use invite + 6-digit code
        inv = (
            await client.post(
                "/pairing/invites",
                headers={"Authorization": f"Bearer {phone_token}"},
            )
        ).json()
        assert inv["invite_link"].startswith("sentinelx://pair?token=")
        assert len(inv["confirmation_code_6"]) == 6
        assert inv["expires_in_seconds"] == 600

        # 3. Tablet logs into same account (before pairing a device_id)
        tablet_user_login = (
            await client.post(
                "/auth/login",
                json={"email": "family@example.org", "password": "FamilyPassword!2026"},
            )
        ).json()
        tablet_init_token = tablet_user_login["access_token"]

        # Wrong 6-digit code is rejected
        bad_code = "000000" if inv["confirmation_code_6"] != "000000" else "999999"
        r_wrong_code = await client.post(
            "/pairing/invites/accept",
            json={
                "invite_token": inv["invite_token"],
                "confirmation_code_6": bad_code,
                "device_name": "Living Room Tablet",
                "device_type": "ANDROID_TABLET",
                "public_key_pem": tablet_pub,
            },
            headers={"Authorization": f"Bearer {tablet_init_token}"},
        )
        assert r_wrong_code.status_code == 400

        # Matching 6-digit code pairs immediately
        r_pair = await client.post(
            "/pairing/invites/accept",
            json={
                "invite_token": inv["invite_token"],
                "confirmation_code_6": inv["confirmation_code_6"],
                "device_name": "Living Room Tablet",
                "device_type": "ANDROID_TABLET",
                "public_key_pem": tablet_pub,
            },
            headers={"Authorization": f"Bearer {tablet_init_token}"},
        )
        assert r_pair.status_code == 200
        tablet_paired = r_pair.json()
        tablet_id = tablet_paired["device_id"]
        tablet_token = tablet_paired["access_token"]
        assert tablet_paired["is_primary"] is False

        # Replaying the single-use invite token fails immediately
        r_replay = await client.post(
            "/pairing/invites/accept",
            json={
                "invite_token": inv["invite_token"],
                "confirmation_code_6": inv["confirmation_code_6"],
                "device_name": "Clone Device",
                "device_type": "ANDROID_TABLET",
                "public_key_pem": tablet_pub,
            },
            headers={"Authorization": f"Bearer {tablet_init_token}"},
        )
        assert r_replay.status_code == 400

        # 4. Devices list, Rename, Make Primary, and Revoke
        devs = (
            await client.get(
                "/pairing/devices",
                headers={"Authorization": f"Bearer {phone_token}"},
            )
        ).json()
        assert len(devs) == 2

        r_ren = await client.patch(
            f"/pairing/devices/{tablet_id}",
            json={"name": "Kids Study Tablet", "protection_status": "LIMITED"},
            headers={"Authorization": f"Bearer {phone_token}"},
        )
        assert r_ren.json()["name"] == "Kids Study Tablet"
        assert r_ren.json()["status"] == "LIMITED"

        # Revoke tablet -> token immediately stops working
        r_del = await client.delete(
            f"/pairing/devices/{tablet_id}",
            headers={"Authorization": f"Bearer {phone_token}"},
        )
        assert r_del.status_code == 204
        r_revoked_call = await client.get(
            "/pairing/devices",
            headers={"Authorization": f"Bearer {tablet_token}"},
        )
        assert r_revoked_call.status_code == 401

    await eng.dispose()


def test_phase5_live_websocket_and_fcm_primary_alert_and_signed_remote_commands(tmp_path: Path):
    db_url = f"sqlite+aiosqlite:///{(tmp_path / 'phase5_ws.db').as_posix()}"
    app = create_app(database_url=db_url)
    realtime_hub.fcm_outbox.clear()

    phone_priv, phone_pub = _gen_keypair()
    laptop_priv, laptop_pub = _gen_keypair()

    with TestClient(app) as client:
        client.post(
            "/auth/register",
            json={"email": "loop@example.org", "password": "LoopPassword!2026"},
        )
        phone = client.post(
            "/auth/login",
            json={
                "email": "loop@example.org",
                "password": "LoopPassword!2026",
                "register_device": {
                    "name": "Primary Android Phone",
                    "device_type": "ANDROID_PHONE",
                    "public_key_pem": phone_pub,
                },
            },
        ).json()
        phone_token = phone["access_token"]
        phone_id = phone["device_id"]

        client.patch(
            f"/pairing/devices/{phone_id}",
            json={"fcm_token": "fcm-primary-wake-token"},
            headers={"Authorization": f"Bearer {phone_token}"},
        )

        # Pair secondary laptop
        inv = client.post(
            "/pairing/invites",
            headers={"Authorization": f"Bearer {phone_token}"},
        ).json()
        user_tok = client.post(
            "/auth/login",
            json={"email": "loop@example.org", "password": "LoopPassword!2026"},
        ).json()["access_token"]
        laptop = client.post(
            "/pairing/invites/accept",
            json={
                "invite_token": inv["invite_token"],
                "confirmation_code_6": inv["confirmation_code_6"],
                "device_name": "Work Laptop",
                "device_type": "WINDOWS_LAPTOP",
                "public_key_pem": laptop_pub,
            },
            headers={"Authorization": f"Bearer {user_tok}"},
        ).json()
        laptop_id = laptop["device_id"]
        laptop_token = laptop["access_token"]

        # Open live WebSockets for both Primary phone and Secondary laptop
        with (
            client.websocket_connect(f"/pairing/ws/{phone_id}?token={phone_token}") as ws_phone,
            client.websocket_connect(f"/pairing/ws/{laptop_id}?token={laptop_token}") as ws_laptop,
        ):
            # Secondary holds evil-phish-login.test locally and notifies backend (metadata only)
            bad_hash = sha256_hex("evil-phish-login.test")
            hold_res = client.post(
                "/pairing/events/hold",
                json={
                    "item_type": "LINK",
                    "indicator_hash": bad_hash,
                    "display_label": "evil-phish-login.test",
                    "category": "phishing",
                    "why_dangerous": "Known phishing site reported by 42 users",
                },
                headers={"Authorization": f"Bearer {laptop_token}"},
            )
            assert hold_res.status_code == 200
            event_id = hold_res.json()["event_id"]
            assert hold_res.json()["primary_delivery"]["websocket_delivered"] is True
            assert hold_res.json()["primary_delivery"]["fcm_dispatched"] is True
            assert len(realtime_hub.fcm_outbox) == 1

            # Primary phone receives real-time WebSocket popup alert
            alert = ws_phone.receive_json()
            assert alert["type"] == "CROSS_DEVICE_HOLD_ALERT"
            assert alert["popup_headline"] == "Your Work Laptop is trying to open evil-phish-login.test. Held."

            # Secondary device cannot forge a Primary command (403)
            issued_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            forged_sig = sign_ed25519_b64(
                laptop_priv,
                build_signed_command_canonical_bytes(
                    event_id=event_id,
                    target_device_id=laptop_id,
                    action="ALLOW_ONCE",
                    signer_device_id=laptop_id,
                    issued_at_iso=issued_iso,
                ),
            )
            r_non_primary = client.post(
                f"/pairing/events/{event_id}/command",
                json={
                    "action": "ALLOW_ONCE",
                    "issued_at_iso": issued_iso,
                    "signature_b64": forged_sig,
                },
                headers={"Authorization": f"Bearer {laptop_token}"},
            )
            assert r_non_primary.status_code == 403

            # Primary phone with tampered signature (signed by wrong key) is rejected (401)
            r_bad_sig = client.post(
                f"/pairing/events/{event_id}/command",
                json={
                    "action": "BLOCK",
                    "issued_at_iso": issued_iso,
                    "signature_b64": forged_sig,
                },
                headers={"Authorization": f"Bearer {phone_token}"},
            )
            assert r_bad_sig.status_code == 401

            # Primary phone signs genuine BLOCK command with Primary's Ed25519 private key
            valid_sig = sign_ed25519_b64(
                phone_priv,
                build_signed_command_canonical_bytes(
                    event_id=event_id,
                    target_device_id=laptop_id,
                    action="BLOCK",
                    signer_device_id=phone_id,
                    issued_at_iso=issued_iso,
                ),
            )
            r_cmd = client.post(
                f"/pairing/events/{event_id}/command",
                json={
                    "action": "BLOCK",
                    "issued_at_iso": issued_iso,
                    "signature_b64": valid_sig,
                },
                headers={"Authorization": f"Bearer {phone_token}"},
            )
            assert r_cmd.status_code == 200
            assert r_cmd.json()["origin_delivery"]["websocket_delivered"] is True

            # Origin device receives signed command over WebSocket & verifies Ed25519 signature locally
            cmd_msg = ws_laptop.receive_json()
            assert cmd_msg["type"] == "SIGNED_REMOTE_COMMAND"
            assert cmd_msg["action"] == "BLOCK"
            assert verify_signed_device_command(
                public_key_pem=cmd_msg["signer_public_key_pem"],
                event_id=cmd_msg["event_id"],
                target_device_id=cmd_msg["target_device_id"],
                action=cmd_msg["action"],
                signer_device_id=cmd_msg["signer_device_id"],
                issued_at_iso=cmd_msg["issued_at_iso"],
                signature_b64=cmd_msg["signature_b64"],
            )
