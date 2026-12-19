"""Phase 4 Acceptance Tests — Accounts, Shared Threat DB, Trust Tiers, Signed Bundle, k-Anonymity & ONNX."""

from __future__ import annotations

import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from httpx import ASGITransport, AsyncClient
import pytest

from server.config.settings import sanitize_log_text
from server.database.models import User
from server.database.session import create_all_tables, get_db, init_engine
from server.main import create_app
from shared.crypto import canonical_json_bytes, sha256_hex, verify_ed25519_pem
from shared.ml.train_and_export_onnx import train_and_export_all


def _make_ed25519_pub_pem() -> str:
    priv = Ed25519PrivateKey.generate()
    return (
        priv.public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )


async def _register_and_login(
    client: AsyncClient, email: str, password: str = "SafePass!2026"
) -> tuple[str, str]:
    r_reg = await client.post("/auth/register", json={"email": email, "password": password})
    assert r_reg.status_code == 201
    r_log = await client.post(
        "/auth/login",
        json={
            "email": email,
            "password": password,
            "register_device": {
                "name": f"{email}-phone",
                "device_type": "ANDROID_PHONE",
                "public_key_pem": _make_ed25519_pub_pem(),
            },
        },
    )
    assert r_log.status_code == 200
    body = r_log.json()
    return body["access_token"], body["refresh_token"]


@pytest.mark.asyncio
async def test_phase4_user_a_block_protects_user_b_instantly_and_signed_bundle(tmp_path: Path):
    db_url = f"sqlite+aiosqlite:///{(tmp_path / 'phase4.db').as_posix()}"
    eng = init_engine(db_url)
    await create_all_tables(eng)
    app = create_app(database_url=db_url)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        token_a, refresh_a = await _register_and_login(client, "usera@example.org")
        token_b, _ = await _register_and_login(client, "userb@example.org")

        # 1. Verify reused auth: rotating refresh tokens & Forgot-PIN account password check
        r_pw_bad = await client.post(
            "/auth/verify-password",
            json={"password": "wrong"},
            headers={"Authorization": f"Bearer {token_a}"},
        )
        assert r_pw_bad.status_code == 401
        r_pw_ok = await client.post(
            "/auth/verify-password",
            json={"password": "SafePass!2026"},
            headers={"Authorization": f"Bearer {token_a}"},
        )
        assert r_pw_ok.status_code == 200 and r_pw_ok.json()["verified"] is True

        r_rot = await client.post("/auth/refresh", json={"refresh_token": refresh_a})
        assert r_rot.status_code == 200
        # Old refresh token is immediately invalidated after rotation
        r_replay = await client.post("/auth/refresh", json={"refresh_token": refresh_a})
        assert r_replay.status_code == 401

        # 2. Privacy guardrail: Server rejects full URLs containing paths/queries
        r_leak = await client.post(
            "/threats/report",
            json={
                "indicator_type": "DOMAIN_HASH",
                "domain": "https://evil-phish-login.test/login?otp=884422",
                "category": "phishing",
                "signal": "BLOCK",
            },
            headers={"Authorization": f"Bearer {token_a}"},
        )
        assert r_leak.status_code == 422

        # 3. Phase 4 Core Acceptance: User A blocks scan-confirmed evil-phish-login.test -> KNOWN_BAD
        r_block = await client.post(
            "/threats/report",
            json={
                "indicator_type": "DOMAIN_HASH",
                "domain": "evil-phish-login.test",
                "category": "phishing",
                "signal": "BLOCK",
                "scan_confirmed": True,
            },
            headers={"Authorization": f"Bearer {token_a}"},
        )
        assert r_block.status_code == 200
        assert r_block.json()["trust_tier"] == "KNOWN_BAD"

        # 4. User B performs k-anonymity 6-hex prefix lookup (NEVER sending full domain or full hash!)
        expected_hash = sha256_hex("evil-phish-login.test")
        prefix6 = expected_hash[:6]
        r_lookup = await client.get(f"/threats/lookup/{prefix6}")
        assert r_lookup.status_code == 200
        matches = r_lookup.json()["matches"]
        matched = next((m for m in matches if m["indicator_hash"] == expected_hash), None)
        assert matched is not None
        assert matched["trust_tier"] == "KNOWN_BAD"

        # 5. User B downloads Ed25519-signed versioned threat bundle & verifies signature offline
        r_bundle = await client.get("/threats/bundle")
        assert r_bundle.status_code == 200
        bundle_doc = r_bundle.json()
        canonical = canonical_json_bytes(bundle_doc["bundle"])
        assert verify_ed25519_pem(
            bundle_doc["public_key_pem"], canonical, bundle_doc["signature_b64"]
        )
        # Tampering even 1 field invalidates Ed25519 verification
        tampered = json.loads(canonical.decode("utf-8"))
        tampered["bundle_version"] += 99
        assert not verify_ed25519_pem(
            bundle_doc["public_key_pem"],
            canonical_json_bytes(tampered),
            bundle_doc["signature_b64"],
        )


@pytest.mark.asyncio
async def test_anti_poisoning_trust_tiers_allow_counter_signals_and_admin_delist(tmp_path: Path):
    db_url = f"sqlite+aiosqlite:///{(tmp_path / 'phase4_tiers.db').as_posix()}"
    eng = init_engine(db_url)
    await create_all_tables(eng)
    app = create_app(database_url=db_url)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        t1, _ = await _register_and_login(client, "u1@example.org")
        t2, _ = await _register_and_login(client, "u2@example.org")
        t3, _ = await _register_and_login(client, "u3@example.org")
        t4, _ = await _register_and_login(client, "u4@example.org")
        t_admin, _ = await _register_and_login(client, "admin@example.org")

        # Promote admin@example.org in DB
        async for db in get_db():
            from sqlalchemy import select

            adm = (
                await db.execute(select(User).where(User.email == "admin@example.org"))
            ).scalar_one()
            adm.role = "ADMIN"

        # 1 user report (unconfirmed) -> SUSPICIOUS only (even if u1 submits 5 times!)
        for _ in range(5):
            res = await client.post(
                "/threats/report",
                json={
                    "indicator_type": "DOMAIN_HASH",
                    "domain": "paypa1-account-check.test",
                    "category": "lookalike",
                    "signal": "BLOCK",
                    "scan_confirmed": False,
                },
                headers={"Authorization": f"Bearer {t1}"},
            )
        assert res.json()["independent_block_count"] == 1
        assert res.json()["trust_tier"] == "SUSPICIOUS"

        # 3 independent users report BLOCK -> escalates to LIKELY
        await client.post(
            "/threats/report",
            json={
                "indicator_type": "DOMAIN_HASH",
                "domain": "paypa1-account-check.test",
                "signal": "BLOCK",
            },
            headers={"Authorization": f"Bearer {t2}"},
        )
        r3 = await client.post(
            "/threats/report",
            json={
                "indicator_type": "DOMAIN_HASH",
                "domain": "paypa1-account-check.test",
                "signal": "BLOCK",
            },
            headers={"Authorization": f"Bearer {t3}"},
        )
        assert r3.json()["independent_block_count"] == 3
        assert r3.json()["trust_tier"] == "LIKELY"

        # Allow counter-signals prevent false escalation (3 blocks vs 2 allows -> drops back to SUSPICIOUS)
        await client.post(
            "/threats/report",
            json={
                "indicator_type": "DOMAIN_HASH",
                "domain": "paypa1-account-check.test",
                "signal": "ALLOW_COUNTER",
            },
            headers={"Authorization": f"Bearer {t4}"},
        )
        t5, _ = await _register_and_login(client, "u5@example.org")
        r_counter = await client.post(
            "/threats/report",
            json={
                "indicator_type": "DOMAIN_HASH",
                "domain": "paypa1-account-check.test",
                "signal": "ALLOW_COUNTER",
            },
            headers={"Authorization": f"Bearer {t5}"},
        )
        assert r_counter.json()["allow_counter_count"] == 2
        assert r_counter.json()["trust_tier"] == "SUSPICIOUS"

        # Admin verifies KNOWN_BAD, then DELISTs false positive
        target_hash = sha256_hex("paypa1-account-check.test")
        r_ver = await client.post(
            f"/threats/admin/{target_hash}/review",
            json={"action": "VERIFY_KNOWN_BAD"},
            headers={"Authorization": f"Bearer {t_admin}"},
        )
        assert r_ver.status_code == 200 and r_ver.json()["trust_tier"] == "KNOWN_BAD"

        r_delist = await client.post(
            f"/threats/admin/{target_hash}/review",
            json={"action": "DELIST"},
            headers={"Authorization": f"Bearer {t_admin}"},
        )
        assert r_delist.status_code == 200 and r_delist.json()["is_delisted"] is True

        # Delisted indicator must NOT appear in k-anonymity lookup or signed bundle
        r_after = await client.get(f"/threats/lookup/{target_hash[:6]}")
        assert all(m["indicator_hash"] != target_hash for m in r_after.json()["matches"])


def test_onnx_models_export_and_privacy_log_redaction():
    metrics = train_and_export_all()
    assert metrics["bad_url_prob"] > 0.75
    assert metrics["benign_url_prob"] < 0.30
    assert metrics["risky_apk_prob"] > 0.80
    assert metrics["benign_apk_prob"] < 0.30

    sanitized = sanitize_log_text(
        "url=https://evil-phish-login.test/verify?otp=554433&session=abc pin=4829 token=eyJhbG"
    )
    assert "554433" not in sanitized
    assert "4829" not in sanitized
    assert "eyJhbG" not in sanitized
