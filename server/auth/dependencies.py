"""Reused FastAPI JWT authentication, session validation & role dependencies."""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from server.auth.tokens import decode_access_token
from server.database.models import Device, DeviceSession, User
from server.database.session import get_db

_bearer = HTTPBearer(auto_error=False)


@dataclass
class AuthenticatedContext:
    user: User
    device_id: str | None = None
    session_id: str | None = None


async def get_current_auth(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: AsyncSession = Depends(get_db),
) -> AuthenticatedContext:
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing bearer token",
        )
    try:
        payload = decode_access_token(credentials.credentials)
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
        ) from exc

    user_id = str(payload["sub"])
    user = (await db.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account not active",
        )

    session_id = payload.get("session_id")
    if session_id:
        sess = (
            await db.execute(select(DeviceSession).where(DeviceSession.id == session_id))
        ).scalar_one_or_none()
        if sess is None or sess.is_revoked:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session revoked",
            )

    device_id = payload.get("device_id")
    if device_id:
        dev = (
            await db.execute(
                select(Device).where(Device.id == device_id, Device.user_id == user.id)
            )
        ).scalar_one_or_none()
        if dev is None or dev.is_revoked:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Device revoked",
            )

    return AuthenticatedContext(user=user, device_id=device_id, session_id=session_id)


async def require_admin(
    ctx: AuthenticatedContext = Depends(get_current_auth),
) -> AuthenticatedContext:
    if ctx.user.role != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin role required",
        )
    return ctx
