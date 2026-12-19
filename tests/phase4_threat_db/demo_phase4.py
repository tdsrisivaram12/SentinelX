"""Phase 4 Short Demo Script — User A Block Protects User B Instantly (Ed25519 Bundle + k-Anonymity)."""

from __future__ import annotations

import asyncio
from pathlib import Path
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from httpx import ASGITransport, AsyncClient

from server.database.session import create_all_tables, init_engine
from server.main import create_app
from shared.crypto import canonical_json_bytes, sha256_hex, verify_ed25519_pem
from shared.ml.train_and_export_onnx import train_and_export_all


def _pub_pem() -> str:
    return (
        Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("utf-8")
    )


async def run_demo() -> None:
    print("=== SentinelX v2 — Phase 4 Shared Threat DB & Signed Bundle Live Demo ===")
    onnx_scores = train_and_export_all()
    print(
        f"\n[1] Exported ONNX models verified in ONNX Runtime: "
        f"bad_url={onnx_scores['bad_url_prob']:.3f}, risky_apk={onnx_scores['risky_apk_prob']:.3f}"
    )

    with tempfile.TemporaryDirectory() as tmp:
        db_url = f"sqlite+aiosqlite:///{(Path(tmp) / 'demo4.db').as_posix()}"
        eng = init_engine(db_url)
        await create_all_tables(eng)
        app = create_app(database_url=db_url)

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://sentinelx.local") as client:
            for email in ("alice@example.org", "bob@example.org"):
                await client.post("/auth/register", json={"email": email, "password": "StrongPassword!99"})

            alice_login = (
                await client.post(
                    "/auth/login",
                    json={
                        "email": "alice@example.org",
                        "password": "StrongPassword!99",
                        "register_device": {
                            "name": "Alice Pixel 9",
                            "device_type": "ANDROID_PHONE",
                            "public_key_pem": _pub_pem(),
                        },
                    },
                )
            ).json()

            print("\n[2] User A (Alice) blocks scan-confirmed 'fake-upi-claim.test':")
            rep = (
                await client.post(
                    "/auth/verify-password",
                    json={"password": "StrongPassword!99"},
                    headers={"Authorization": f"Bearer {alice_login['access_token']}"},
                )
            ).json()
            print(f"    (Forgot-PIN password verification check ready: verified={rep['verified']})")

            block_res = (
                await client.post(
                    "/threats/report",
                    json={
                        "indicator_type": "DOMAIN_HASH",
                        "domain": "fake-upi-claim.test",
                        "category": "payment_scam",
                        "signal": "BLOCK",
                        "scan_confirmed": True,
                    },
                    headers={"Authorization": f"Bearer {alice_login['access_token']}"},
                )
            ).json()
            print(f"    Saved hash={block_res['indicator_hash'][:18]}... -> Tier={block_res['trust_tier']}")

            print("\n[3] User B (Bob) checks 'fake-upi-claim.test' via k-anonymity 6-hex prefix ONLY:")
            full_hash = sha256_hex("fake-upi-claim.test")
            prefix = full_hash[:6]
            lookup = (await client.get(f"/threats/lookup/{prefix}")).json()
            hit = next(m for m in lookup["matches"] if m["indicator_hash"] == full_hash)
            print(
                f"    Sent ONLY prefix '{prefix}' (never full domain) -> "
                f"Instant match: Tier={hit['trust_tier']} (zero rescan needed!)"
            )

            print("\n[4] User B downloads Ed25519-signed offline Threat Bundle:")
            bundle_resp = (await client.get("/threats/bundle")).json()
            valid_sig = verify_ed25519_pem(
                bundle_resp["public_key_pem"],
                canonical_json_bytes(bundle_resp["bundle"]),
                bundle_resp["signature_b64"],
            )
            print(
                f"    Bundle v{bundle_resp['bundle']['bundle_version']} "
                f"({len(bundle_resp['bundle']['indicators'])} indicators) -> Ed25519 Signature Valid={valid_sig}"
            )
        await eng.dispose()

    print("\n=== Phase 4 Demo Complete ===")


if __name__ == "__main__":
    asyncio.run(run_demo())
