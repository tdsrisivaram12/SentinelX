"""Shared authentication and test-app helpers for backend test suites."""

from __future__ import annotations

from pathlib import Path
import secrets
from typing import Any

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.schemas import UserRole
from app.security import generate_agent_api_key, hash_password


def make_test_settings(
    tmp_path: Path,
    db_name: str = "test.db",
    *,
    seed_demo_evidence: bool = False,
    enable_periodic_worker: bool = False,
    **overrides: Any,
) -> Settings:
    """Create isolated per-test Settings with a freshly generated ephemeral JWT secret."""
    return Settings(
        database_path=str(tmp_path / db_name),
        seed_demo_evidence=seed_demo_evidence,
        jwt_secret_key=overrides.pop("jwt_secret_key", secrets.token_urlsafe(48)),
        enable_periodic_worker=enable_periodic_worker,
        backup_before_migration=False,
        **overrides,
    )


def make_test_client(
    tmp_path: Path,
    db_name: str = "test.db",
    *,
    seed_demo_evidence: bool = False,
    ml_predict_fn: Any = None,
    enable_periodic_worker: bool = False,
    **overrides: Any,
) -> TestClient:
    settings = make_test_settings(
        tmp_path,
        db_name=db_name,
        seed_demo_evidence=seed_demo_evidence,
        enable_periodic_worker=enable_periodic_worker,
        **overrides,
    )
    return TestClient(create_app(settings=settings, ml_predict_fn=ml_predict_fn))


def provision_user_headers(
    client: TestClient,
    *,
    username: str,
    role: UserRole,
) -> dict[str, str]:
    """Create a user directly in the test DB with an ephemeral password and log in for a Bearer header."""
    password = f"Pwd-{secrets.token_urlsafe(12)}!"
    repo = client.app.state.repository
    repo.create_user(
        username=username,
        password_hash=hash_password(password),
        role=role,
    )
    res = client.post("/api/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200, res.text
    token = res.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def provision_agent_headers(client: TestClient, *, agent_name: str = "win-agent-1") -> tuple[int, dict[str, str]]:
    """Register a Person 5 monitoring agent in the test DB and return `(agent_id, headers)`."""
    raw_key, key_prefix, key_hash = generate_agent_api_key()
    agent = client.app.state.repository.create_monitoring_agent(
        agent_name=agent_name,
        key_prefix=key_prefix,
        api_key_hash=key_hash,
        created_by="test_admin",
    )
    return agent.id, {"X-Agent-Key": raw_key}
