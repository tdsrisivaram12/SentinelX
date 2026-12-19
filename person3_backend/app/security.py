"""Authentication, Argon2id password hashing, JWT validation, and RBAC dependencies.

SECURITY GUARANTEES:
- Uses Argon2id for password hashing (never stores plaintext passwords).
- Signs and verifies JWTs exclusively with `JWT_SECRET_KEY` from environment configuration.
  Never falls back to a hard-coded secret.
- Supports token revocation on logout via `jti` claim.
- Enforces strict role-based permissions (`user`, `reviewer`, `admin`, `agent`).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import secrets
from typing import Any
import uuid

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt

from app.config import Settings
from app.schemas import UserOut, UserRole

_PASSWORD_HASHER = PasswordHasher(
    time_cost=2,
    memory_cost=32768,
    parallelism=2,
    hash_len=32,
    salt_len=16,
)

_BEARER_SCHEME = HTTPBearer(auto_error=False)
JWT_ISSUER = "sentinel-rural-x"


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    """Verified user context attached to protected requests."""

    user: UserOut
    jti: str
    exp_iso: str


def hash_password(plain_password: str) -> str:
    """Hash a password with Argon2id."""
    return _PASSWORD_HASHER.hash(plain_password)


def verify_password(password_hash: str, plain_password: str) -> bool:
    """Verify a password against its Argon2id hash in constant time."""
    try:
        return _PASSWORD_HASHER.verify(password_hash, plain_password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def generate_agent_api_key() -> tuple[str, str, str]:
    """Generate a high-entropy monitoring agent API key -> (raw_key, key_prefix, sha256_hash)."""
    raw_key = f"srx_agent_{secrets.token_urlsafe(32)}"
    key_prefix = raw_key[:16]
    key_hash = hash_api_key(raw_key)
    return raw_key, key_prefix, key_hash


def hash_api_key(raw_key: str) -> str:
    """Return hex SHA-256 hash of an API key for storage and constant-time comparison."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def verify_secret_constant_time(expected: str, provided: str) -> bool:
    """Compare two secret strings in constant time."""
    return hmac.compare_digest(expected.encode("utf-8"), provided.encode("utf-8"))


def create_access_token(*, user: UserOut, settings: Settings) -> tuple[str, int]:
    """Create a signed JWT access token using the environment-configured secret."""
    secret = settings.require_jwt_secret()
    now = datetime.now(timezone.utc)
    expires_delta = timedelta(minutes=settings.jwt_expire_minutes)
    exp = now + expires_delta
    payload: dict[str, Any] = {
        "sub": str(user.id),
        "username": user.username,
        "role": user.role.value,
        "jti": str(uuid.uuid4()),
        "iss": JWT_ISSUER,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
        "type": "access",
    }
    token = jwt.encode(payload, secret, algorithm=settings.jwt_algorithm)
    return token, int(expires_delta.total_seconds())


def decode_access_token(token: str, settings: Settings) -> dict[str, Any]:
    """Decode and strictly validate a JWT access token."""
    secret = settings.require_jwt_secret()
    payload = jwt.decode(
        token,
        secret,
        algorithms=[settings.jwt_algorithm],
        issuer=JWT_ISSUER,
        options={"require": ["sub", "username", "role", "jti", "exp", "iat", "iss"]},
    )
    if payload.get("type") != "access":
        raise jwt.InvalidTokenError("Unsupported token type.")
    return payload


def _unauthorized(detail: str = "Authentication required.") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_principal(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_BEARER_SCHEME),
) -> AuthenticatedPrincipal:
    """Authenticate a Bearer JWT, verify revocation status, and load active user."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthorized("Missing or malformed Bearer token.")

    settings: Settings = request.app.state.settings
    repo = request.app.state.repository

    try:
        payload = decode_access_token(credentials.credentials, settings)
    except jwt.ExpiredSignatureError as exc:
        raise _unauthorized("Authentication token has expired.") from exc
    except jwt.InvalidTokenError as exc:
        raise _unauthorized("Invalid authentication token.") from exc

    jti = str(payload["jti"])
    if repo.is_token_revoked(jti):
        raise _unauthorized("Authentication token has been revoked.")

    try:
        user_id = int(payload["sub"])
    except (TypeError, ValueError) as exc:
        raise _unauthorized("Invalid authentication token subject.") from exc

    user = repo.get_user_by_id(user_id)
    if user is None or not user.is_active:
        raise _unauthorized("Account is inactive or no longer exists.")

    exp_iso = datetime.fromtimestamp(int(payload["exp"]), tz=timezone.utc).isoformat()
    return AuthenticatedPrincipal(user=user, jti=jti, exp_iso=exp_iso)


def get_optional_principal(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_BEARER_SCHEME),
) -> AuthenticatedPrincipal | None:
    """Return authenticated principal when a Bearer token is supplied, or None if anonymous."""
    if credentials is None:
        return None
    return get_current_principal(request, credentials)


def require_roles(*allowed_roles: UserRole):
    """Dependency factory enforcing that the authenticated user holds one of the allowed roles."""
    allowed_set = set(allowed_roles)

    def _dependency(
        principal: AuthenticatedPrincipal = Depends(get_current_principal),
    ) -> AuthenticatedPrincipal:
        if principal.user.role not in allowed_set:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this operation.",
            )
        return principal

    return _dependency
