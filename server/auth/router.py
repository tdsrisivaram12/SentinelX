"""Reused & extended Authentication router: register, login, refresh rotation, logout, me, Forgot-PIN password verify."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, EmailStr, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from server.auth.dependencies import AuthenticatedContext, get_current_auth
from server.auth.device_crypto import validate_ed25519_public_key_pem
from server.auth.password import hash_password, verify_password
from server.auth.tokens import (
    create_access_token,
    generate_refresh_token,
    hash_refresh_token,
)
from server.config.settings import get_settings
from server.database.models import Device, DeviceSession, User
from server.database.session import get_db

router = APIRouter(prefix="/auth", tags=["Authentication"])


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)


class InitialDeviceSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(..., min_length=1, max_length=120)
    device_type: str = Field(..., pattern="^(ANDROID_PHONE|ANDROID_TABLET|WINDOWS_LAPTOP)$")
    public_key_pem: str = Field(..., min_length=32)


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)
    device_id: str | None = Field(default=None, max_length=36)
    register_device: InitialDeviceSpec | None = None


class RefreshRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    refresh_token: str = Field(..., min_length=16, max_length=256)


class VerifyPasswordForPinResetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    password: str = Field(..., min_length=1, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    user_id: str
    role: str
    device_id: str | None = None
    is_primary_device: bool = False


class UserProfileResponse(BaseModel):
    user_id: str
    email: str
    role: str
    device_id: str | None = None
    require_pairing_code: bool = True


@router.post("/register", response_model=UserProfileResponse, status_code=status.HTTP_201_CREATED)
async def register_user(req: RegisterRequest, db: AsyncSession = Depends(get_db)):
    existing = (
        await db.execute(select(User).where(User.email == req.email.lower()))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email already registered",
        )
    user = User(
        email=req.email.lower(),
        password_hash=hash_password(req.password),
        role="USER",
    )
    db.add(user)
    await db.flush()
    return UserProfileResponse(
        user_id=user.id,
        email=user.email,
        role=user.role,
        require_pairing_code=user.require_pairing_code,
    )


@router.post("/login", response_model=TokenResponse)
async def login(req: LoginRequest, db: AsyncSession = Depends(get_db)):
    user = (
        await db.execute(select(User).where(User.email == req.email.lower()))
    ).scalar_one_or_none()
    if user is None or not verify_password(user.password_hash, req.password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account disabled")

    device_id = req.device_id
    is_primary = False

    if device_id:
        device = (
            await db.execute(
                select(Device).where(Device.id == device_id, Device.user_id == user.id)
            )
        ).scalar_one_or_none()
        if device is None or device.is_revoked:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Device not found or revoked",
            )
        device.last_seen_at = datetime.now(UTC)
        is_primary = device.is_primary
    elif req.register_device is not None:
        if not validate_ed25519_public_key_pem(req.register_device.public_key_pem):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Invalid Ed25519 device public key PEM",
            )
        existing_devices = (
            await db.execute(
                select(Device).where(Device.user_id == user.id, Device.is_revoked.is_(False))
            )
        ).scalars().all()
        # First phone/device automatically becomes Primary (Section 4)
        is_primary = len(existing_devices) == 0
        new_dev = Device(
            user_id=user.id,
            name=req.register_device.name,
            device_type=req.register_device.device_type,
            public_key_pem=req.register_device.public_key_pem,
            is_primary=is_primary,
            protection_status="PROTECTED",
        )
        db.add(new_dev)
        await db.flush()
        device_id = new_dev.id

    settings = get_settings()
    refresh_raw = generate_refresh_token()
    sess = DeviceSession(
        user_id=user.id,
        device_id=device_id,
        refresh_token_hash=hash_refresh_token(refresh_raw),
        expires_at=datetime.now(UTC) + timedelta(days=settings.refresh_token_expire_days),
    )
    db.add(sess)
    await db.flush()

    access_token, expires_in = create_access_token(
        user_id=user.id,
        role=user.role,
        device_id=device_id,
        session_id=sess.id,
    )
    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_raw,
        expires_in=expires_in,
        user_id=user.id,
        role=user.role,
        device_id=device_id,
        is_primary_device=is_primary,
    )


@router.post("/refresh", response_model=TokenResponse)
async def refresh_tokens(req: RefreshRequest, db: AsyncSession = Depends(get_db)):
    token_hash = hash_refresh_token(req.refresh_token)
    sess = (
        await db.execute(
            select(DeviceSession).where(DeviceSession.refresh_token_hash == token_hash)
        )
    ).scalar_one_or_none()
    if sess is None or sess.is_revoked:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token",
        )

    exp = sess.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=UTC)
    if exp <= datetime.now(UTC):
        sess.is_revoked = True
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token expired",
        )

    user = (await db.execute(select(User).where(User.id == sess.user_id))).scalar_one()
    if not user.is_active:
        sess.is_revoked = True
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User disabled")

    is_primary = False
    if sess.device_id:
        dev = (await db.execute(select(Device).where(Device.id == sess.device_id))).scalar_one()
        if dev.is_revoked:
            sess.is_revoked = True
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Device revoked")
        is_primary = dev.is_primary

    settings = get_settings()
    new_refresh = generate_refresh_token()
    sess.refresh_token_hash = hash_refresh_token(new_refresh)
    sess.expires_at = datetime.now(UTC) + timedelta(days=settings.refresh_token_expire_days)
    await db.flush()

    access_token, expires_in = create_access_token(
        user_id=user.id,
        role=user.role,
        device_id=sess.device_id,
        session_id=sess.id,
    )
    return TokenResponse(
        access_token=access_token,
        refresh_token=new_refresh,
        expires_in=expires_in,
        user_id=user.id,
        role=user.role,
        device_id=sess.device_id,
        is_primary_device=is_primary,
    )


@router.post("/verify-password")
async def verify_account_password_for_pin_reset(
    req: VerifyPasswordForPinResetRequest,
    ctx: AuthenticatedContext = Depends(get_current_auth),
):
    """Section 3.4: 'Forgot PIN' resets via account password verification."""
    if not verify_password(ctx.user.password_hash, req.password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect account password",
        )
    return {"verified": True}


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    ctx: AuthenticatedContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    if ctx.session_id:
        sess = (
            await db.execute(select(DeviceSession).where(DeviceSession.id == ctx.session_id))
        ).scalar_one_or_none()
        if sess:
            sess.is_revoked = True


@router.get("/me", response_model=UserProfileResponse)
async def get_me(ctx: AuthenticatedContext = Depends(get_current_auth)):
    return UserProfileResponse(
        user_id=ctx.user.id,
        email=ctx.user.email,
        role=ctx.user.role,
        device_id=ctx.device_id,
        require_pairing_code=ctx.user.require_pairing_code,
    )
