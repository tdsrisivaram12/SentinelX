"""Person 5 Monitoring Agent authentication and request-size enforcement.

Supports two mutually secure authentication channels for monitoring agents:
1. `X-Agent-Key` header containing a registered monitoring-agent API key (hashed in SQLite
   or optionally configured via `MONITORING_AGENT_API_KEY` env var for local development).
2. `Authorization: Bearer <jwt>` issued to an account with role `agent`.

Ordinary users (`user`), unauthenticated callers, and revoked/unknown keys are strictly rejected.
"""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt

from app.config import Settings
from app.schemas import UserRole
from app.security import (
    decode_access_token,
    hash_api_key,
    verify_secret_constant_time,
)

_OPTIONAL_BEARER = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class AuthenticatedMonitoringAgent:
    """Verified identity of a Person 5 monitoring agent."""

    agent_name: str
    auth_method: str  # "api_key" | "env_api_key" | "jwt_agent"


def authenticate_monitoring_agent(
    request: Request,
    x_agent_key: str | None = Header(default=None, alias="X-Agent-Key"),
    credentials: HTTPAuthorizationCredentials | None = Depends(_OPTIONAL_BEARER),
) -> AuthenticatedMonitoringAgent:
    """Validate monitoring agent credentials from `X-Agent-Key` or an `agent`-role Bearer JWT."""
    settings: Settings = request.app.state.settings
    repo = request.app.state.repository

    # 1. Preferred: X-Agent-Key header
    if x_agent_key is not None:
        candidate = x_agent_key.strip()
        if not candidate:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Monitoring agent API key cannot be empty.",
            )

        # Check database-registered hashed agent keys first
        key_hash = hash_api_key(candidate)
        agent = repo.authenticate_monitoring_agent(key_hash)
        if agent is not None:
            return AuthenticatedMonitoringAgent(agent_name=agent.agent_name, auth_method="api_key")

        # Check optional env-configured agent key (constant-time compare, never hard-coded)
        if settings.monitoring_agent_api_key and verify_secret_constant_time(
            settings.monitoring_agent_api_key, candidate
        ):
            return AuthenticatedMonitoringAgent(
                agent_name="env-configured-agent",
                auth_method="env_api_key",
            )

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or revoked monitoring agent API key.",
        )

    # 2. Alternative: Bearer JWT with `agent` role
    if credentials is not None and credentials.scheme.lower() == "bearer":
        try:
            payload = decode_access_token(credentials.credentials, settings)
        except jwt.ExpiredSignatureError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Monitoring agent token has expired.",
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc
        except jwt.InvalidTokenError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid monitoring agent token.",
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

        jti = str(payload["jti"])
        if repo.is_token_revoked(jti):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Monitoring agent token has been revoked.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        role = payload.get("role")
        if role != UserRole.AGENT.value:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only authorized monitoring agents may submit telemetry events.",
            )

        user_id = int(payload["sub"])
        user = repo.get_user_by_id(user_id)
        if user is None or not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Monitoring agent account is inactive.",
            )
        return AuthenticatedMonitoringAgent(agent_name=user.username, auth_method="jwt_agent")

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Monitoring agent authentication required (X-Agent-Key or agent Bearer token).",
        headers={"WWW-Authenticate": "Bearer"},
    )


async def enforce_activity_payload_size(request: Request) -> None:
    """Reject oversized activity event payloads with HTTP 413 before parsing."""
    max_bytes: int = request.app.state.settings.max_activity_payload_bytes
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > max_bytes:
                raise HTTPException(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail=f"Activity event payload exceeds maximum size of {max_bytes} bytes.",
                )
        except ValueError:
            pass

    body = await request.body()
    if len(body) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"Activity event payload exceeds maximum size of {max_bytes} bytes.",
        )
