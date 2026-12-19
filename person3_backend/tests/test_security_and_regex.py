"""Security tests: JWT/RBAC auth, Evidence Book verification controls, and ReDoS protection."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import secrets

from fastapi.testclient import TestClient
import jwt
import pytest

from app.config import ConfigurationError, Settings
from app.main import create_app
from app.schemas import UserRole
from app.security import JWT_ISSUER
from app.services.regex_guard import RegexValidationError, safe_regex_search, validate_safe_regex
from tests.helpers import make_test_client, provision_user_headers


def test_missing_or_short_jwt_secret_fails_fast(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("JWT_SECRET_KEY", raising=False)
    bad_settings = Settings(
        database_path=str(tmp_path / "no_secret.db"),
        jwt_secret_key=None,
        enable_periodic_worker=False,
    )
    app = create_app(settings=bad_settings)
    with pytest.raises(ConfigurationError):
        with TestClient(app):
            pass

    short_settings = Settings(
        database_path=str(tmp_path / "short_secret.db"),
        jwt_secret_key="too-short",
        enable_periodic_worker=False,
    )
    app2 = create_app(settings=short_settings)
    with pytest.raises(ConfigurationError):
        with TestClient(app2):
            pass


def test_auth_register_login_me_logout_and_expired_token(tmp_path: Path) -> None:
    with make_test_client(tmp_path, db_name="auth.db") as client:
        password = f"StrongPass-{secrets.token_hex(4)}!"
        # Public registration always creates 'user' role
        reg = client.post(
            "/api/auth/register",
            json={"username": "rural_citizen", "password": password},
        )
        assert reg.status_code == 201
        assert reg.json()["role"] == "user"
        assert "password_hash" not in reg.json()

        # Wrong password -> generic 401
        bad_login = client.post(
            "/api/auth/login",
            json={"username": "rural_citizen", "password": "wrong-password"},
        )
        assert bad_login.status_code == 401
        assert bad_login.json()["detail"] == "Invalid credentials."

        # Valid login -> JWT token
        login = client.post(
            "/api/auth/login",
            json={"username": "rural_citizen", "password": password},
        )
        assert login.status_code == 200
        token = login.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # /me works with valid token
        me = client.get("/api/auth/me", headers=headers)
        assert me.status_code == 200
        assert me.json()["username"] == "rural_citizen"

        # Logout revokes token immediately
        logout = client.post("/api/auth/logout", headers=headers)
        assert logout.status_code == 204
        assert client.get("/api/auth/me", headers=headers).status_code == 401

        # Expired token is rejected with 401
        cfg = client.app.state.settings
        expired_payload = {
            "sub": str(reg.json()["id"]),
            "username": "rural_citizen",
            "role": "user",
            "jti": "expired-jti-1",
            "iss": JWT_ISSUER,
            "iat": int((datetime.now(timezone.utc) - timedelta(hours=2)).timestamp()),
            "exp": int((datetime.now(timezone.utc) - timedelta(hours=1)).timestamp()),
            "type": "access",
        }
        expired_token = jwt.encode(expired_payload, cfg.require_jwt_secret(), algorithm=cfg.jwt_algorithm)
        expired_res = client.get("/api/auth/me", headers={"Authorization": f"Bearer {expired_token}"})
        assert expired_res.status_code == 401


def test_unauthorized_evidence_book_operations_and_verification_audit(tmp_path: Path) -> None:
    with make_test_client(tmp_path, db_name="ev_sec.db") as client:
        user_headers = provision_user_headers(client, username="normal_user", role=UserRole.USER)
        reviewer_headers = provision_user_headers(client, username="sec_reviewer", role=UserRole.REVIEWER)
        admin_headers = provision_user_headers(client, username="sec_admin", role=UserRole.ADMIN)

        # 1. Unauthenticated caller cannot create, update, or delete evidence
        assert (
            client.post(
                "/api/evidence",
                json={"indicator_type": "domain", "value": "unauth.test", "threat_type": "phishing", "verified": True},
            ).status_code
            == 401
        )
        assert client.patch("/api/evidence/1", json={"verified": True}).status_code == 401
        assert client.delete("/api/evidence/1").status_code == 401

        # 2. Ordinary user CANNOT create a verified indicator (403)
        forged_verified = client.post(
            "/api/evidence",
            headers=user_headers,
            json={
                "indicator_type": "domain",
                "value": "spoofed-verified.test",
                "threat_type": "phishing",
                "verified": True,
            },
        )
        assert forged_verified.status_code == 403

        # 3. Ordinary user submitting without `verified` gets `verified=False` (default)
        unverified_res = client.post(
            "/api/evidence",
            headers=user_headers,
            json={
                "indicator_type": "domain",
                "value": "community-suspect.test",
                "threat_type": "phishing",
            },
        )
        assert unverified_res.status_code == 201
        entry = unverified_res.json()
        assert entry["verified"] is False
        assert entry["verified_by"] is None
        entry_id = entry["id"]

        # Unverified indicator must NOT automatically block
        scan_unverified = client.post(
            "/api/scan",
            json={"url": "https://community-suspect.test/login", "source": "manual"},
        )
        assert scan_unverified.status_code == 200
        assert scan_unverified.json()["action"] == "warn"

        # 4. Ordinary user CANNOT verify, update, or delete evidence
        assert (
            client.patch(
                f"/api/evidence/{entry_id}",
                headers=user_headers,
                json={"verified": True},
            ).status_code
            == 403
        )
        assert client.delete(f"/api/evidence/{entry_id}", headers=user_headers).status_code == 403

        # 5. Authorized reviewer verifies the indicator -> recorded with reviewer + timestamp + audit log
        verified_res = client.patch(
            f"/api/evidence/{entry_id}",
            headers=reviewer_headers,
            json={"verified": True, "verification_reason": "Confirmed credential harvesting kit"},
        )
        assert verified_res.status_code == 200
        v_body = verified_res.json()
        assert v_body["verified"] is True
        assert v_body["verified_by"] == "sec_reviewer"
        assert v_body["verified_at"] is not None

        audit_res = client.get(f"/api/evidence/{entry_id}/audit", headers=reviewer_headers)
        assert audit_res.status_code == 200
        audit_items = audit_res.json()
        assert len(audit_items) == 1
        assert audit_items[0]["old_verified"] is False
        assert audit_items[0]["new_verified"] is True
        assert audit_items[0]["changed_by"] == "sec_reviewer"

        # Now scanning that domain immediately BLOCKS
        scan_verified = client.post(
            "/api/scan",
            json={"url": "https://community-suspect.test/login", "source": "manual"},
        )
        assert scan_verified.status_code == 200
        assert scan_verified.json()["action"] == "block"

        # 6. Reviewer cannot permanently delete; admin can
        assert client.delete(f"/api/evidence/{entry_id}", headers=reviewer_headers).status_code == 403
        assert client.delete(f"/api/evidence/{entry_id}", headers=admin_headers).status_code == 204


@pytest.mark.parametrize(
    "malicious_pattern",
    [
        r"(a+)+$",
        r"(a*)*b",
        r"([a-zA-Z]+)*$",
        r"(a|aa)+$",
        r"(ab|a)+$",
        r"^(a{1,5})+$",
        r"(a+){1,10}b",
        r"(\w+)\1+",
        r"(?=.*phishing)example",
        r".*phishing.*bank.*",
        r"a{1,5000}",
        "a" * 300,
    ],
)
def test_malicious_regex_patterns_rejected(tmp_path: Path, malicious_pattern: str) -> None:
    with pytest.raises(RegexValidationError):
        validate_safe_regex(malicious_pattern)

    with make_test_client(tmp_path, db_name="regex_reject.db") as client:
        admin_headers = provision_user_headers(client, username="regex_admin", role=UserRole.ADMIN)
        res = client.post(
            "/api/evidence",
            headers=admin_headers,
            json={
                "indicator_type": "pattern",
                "value": malicious_pattern,
                "threat_type": "phishing",
                "verified": True,
            },
        )
        assert res.status_code == 422


def test_regex_submission_restricted_to_admin_and_valid_regex_works(tmp_path: Path) -> None:
    with make_test_client(tmp_path, db_name="regex_ok.db") as client:
        user_headers = provision_user_headers(client, username="reg_user", role=UserRole.USER)
        reviewer_headers = provision_user_headers(client, username="reg_rev", role=UserRole.REVIEWER)
        admin_headers = provision_user_headers(client, username="reg_adm", role=UserRole.ADMIN)

        payload = {
            "indicator_type": "pattern",
            "value": r"/pm-kisan-kyc-[0-9]{4}\.apk$",
            "threat_type": "malware_download",
            "severity": "critical",
            "confidence": 95,
            "verified": True,
        }

        # Non-admins cannot submit regex patterns
        assert client.post("/api/evidence", headers=user_headers, json=payload).status_code == 403
        assert client.post("/api/evidence", headers=reviewer_headers, json=payload).status_code == 403

        # Admin can submit a safe, legitimate regex pattern
        ok = client.post("/api/evidence", headers=admin_headers, json=payload)
        assert ok.status_code == 201

        # Matching URL is blocked via Evidence Book
        hit = client.post(
            "/api/scan",
            json={"url": "https://cdn.example/pm-kisan-kyc-2026.apk", "source": "download"},
        )
        assert hit.status_code == 200
        assert hit.json()["evidence_matched"] is True
        assert hit.json()["action"] == "block"

        # Non-matching URL does not match pattern
        miss = client.post(
            "/api/scan",
            json={"url": "https://cdn.example/pm-kisan-guide.pdf", "source": "browser"},
        )
        assert miss.status_code == 200
        assert miss.json()["evidence_matched"] is False


def test_safe_regex_search_handles_timeout_gracefully(caplog: pytest.LogCaptureFixture) -> None:
    import time

    # Even if an adversarial regex existed directly in DB, safe_regex_search aborts at timeout
    # and returns False without blocking the API worker.
    start = time.perf_counter()
    matched = safe_regex_search(
        r"(a+)+b",
        "a" * 200 + "!",
        timeout_seconds=0.02,
        entry_id=999,
    )
    elapsed = time.perf_counter() - start
    assert matched is False
    assert elapsed < 0.5
    assert "timed out" in caplog.text.lower()
