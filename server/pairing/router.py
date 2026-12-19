"""Cross-Platform Device Pairing & Ed25519-Signed Remote Command Router (Section 4):
- Single-use 10-minute invite link/QR + 6-digit confirmation code (optional toggle in Settings).
- Devices management: list with truthful Protected/Limited/Offline status, Rename, Make Primary, Revoke.
- Cross-device HOLD event -> immediate WebSocket + FCM alert to Primary device.
- Primary device taps Block or Allow(PIN) -> Ed25519-signed command verified by server & relayed to origin device.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
import hashlib
import secrets

from fastapi import APIRouter, Depends, HTTPException, Query, WebSocket, WebSocketDisconnect, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from server.auth.dependencies import AuthenticatedContext, get_current_auth
from server.auth.device_crypto import (
    validate_ed25519_public_key_pem,
    verify_signed_device_command,
)
from server.auth.tokens import (
    create_access_token,
    decode_access_token,
    generate_refresh_token,
    hash_refresh_token,
)
from server.config.settings import get_settings
from server.database.models import (
    CrossDeviceHoldEvent,
    Device,
    DeviceSession,
    PairingInvite,
    ThreatIndicator,
)
from server.database.session import get_db
from server.pairing.hub import realtime_hub
from shared.crypto import normalize_domain_only, sha256_hex

router = APIRouter(prefix="/pairing", tags=["Device Pairing & Cross-Device Hold"])

INVITE_TTL_MINUTES = 10
OFFLINE_THRESHOLD_SECONDS = 180


def _hash_invite_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _effective_device_status(dev: Device) -> str:
    if realtime_hub.is_device_connected(dev.id):
        return dev.protection_status
    last = dev.last_seen_at
    if last.tzinfo is None:
        last = last.replace(tzinfo=UTC)
    if (datetime.now(UTC) - last).total_seconds() > OFFLINE_THRESHOLD_SECONDS:
        return "OFFLINE"
    return dev.protection_status


class CreateInviteResponse(BaseModel):
    invite_token: str
    invite_link: str
    qr_payload: str
    confirmation_code_6: str
    require_confirmation_code: bool
    expires_in_seconds: int


class AcceptInviteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    invite_token: str = Field(..., min_length=16, max_length=256)
    confirmation_code_6: str | None = Field(default=None, pattern="^\\d{6}$")
    device_name: str = Field(..., min_length=1, max_length=120)
    device_type: str = Field(..., pattern="^(ANDROID_PHONE|ANDROID_TABLET|WINDOWS_LAPTOP)$")
    public_key_pem: str = Field(..., min_length=32)
    fcm_token: str | None = Field(default=None, max_length=255)


class AcceptInviteResponse(BaseModel):
    device_id: str
    device_name: str
    is_primary: bool
    access_token: str
    refresh_token: str


class DeviceOut(BaseModel):
    device_id: str
    name: str
    device_type: str
    is_primary: bool
    status: str
    last_seen_at: str
    public_key_pem: str


class UpdateDeviceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=1, max_length=120)
    protection_status: str | None = Field(default=None, pattern="^(PROTECTED|LIMITED|OFFLINE)$")
    fcm_token: str | None = Field(default=None, max_length=255)


class PairingSettingsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    require_pairing_code: bool


class CrossDeviceHoldRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    item_type: str = Field(..., pattern="^(LINK|FILE|APK)$")
    indicator_hash: str = Field(..., pattern="^[0-9a-f]{64}$")
    display_label: str = Field(..., min_length=1, max_length=255)
    category: str = Field(default="phishing", max_length=64)
    why_dangerous: str = Field(..., min_length=1, max_length=255)


class SignedRemoteCommandRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: str = Field(..., pattern="^(BLOCK|ALLOW_ONCE)$")
    issued_at_iso: str = Field(..., min_length=10, max_length=40)
    signature_b64: str = Field(..., min_length=40, max_length=256)


@router.patch("/settings")
async def update_pairing_settings(
    req: PairingSettingsRequest,
    ctx: AuthenticatedContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    ctx.user.require_pairing_code = req.require_pairing_code
    await db.flush()
    return {"require_pairing_code": ctx.user.require_pairing_code}


@router.post("/invites", response_model=CreateInviteResponse, status_code=status.HTTP_201_CREATED)
async def create_pairing_invite(
    ctx: AuthenticatedContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    if not ctx.device_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Log in from an active device before creating a pairing invite",
        )
    raw_token = secrets.token_urlsafe(32)
    code6 = f"{secrets.randbelow(1_000_000):06d}"
    expires_at = datetime.now(UTC) + timedelta(minutes=INVITE_TTL_MINUTES)

    invite = PairingInvite(
        user_id=ctx.user.id,
        inviter_device_id=ctx.device_id,
        invite_token_hash=_hash_invite_token(raw_token),
        confirmation_code_6=code6,
        expires_at=expires_at,
    )
    db.add(invite)
    await db.flush()

    deep_link = f"sentinelx://pair?token={raw_token}"
    return CreateInviteResponse(
        invite_token=raw_token,
        invite_link=deep_link,
        qr_payload=deep_link,
        confirmation_code_6=code6,
        require_confirmation_code=ctx.user.require_pairing_code,
        expires_in_seconds=INVITE_TTL_MINUTES * 60,
    )


@router.post("/invites/accept", response_model=AcceptInviteResponse)
async def accept_pairing_invite(
    req: AcceptInviteRequest,
    ctx: AuthenticatedContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    if not validate_ed25519_public_key_pem(req.public_key_pem):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Invalid Ed25519 device public key PEM",
        )

    token_hash = _hash_invite_token(req.invite_token)
    invite = (
        await db.execute(
            select(PairingInvite).where(
                PairingInvite.invite_token_hash == token_hash,
                PairingInvite.user_id == ctx.user.id,
            )
        )
    ).scalar_one_or_none()

    if invite is None or invite.is_used:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Pairing invite is invalid or has already been used",
        )

    exp = invite.expires_at if invite.expires_at.tzinfo else invite.expires_at.replace(tzinfo=UTC)
    if exp <= datetime.now(UTC):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Pairing invite expired (valid for 10 minutes)",
        )

    if ctx.user.require_pairing_code:
        if req.confirmation_code_6 != invite.confirmation_code_6:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="6-digit confirmation code does not match",
            )

    # Mark single-use invite consumed
    invite.is_used = True

    active_devices = (
        await db.execute(
            select(Device).where(Device.user_id == ctx.user.id, Device.is_revoked.is_(False))
        )
    ).scalars().all()
    is_primary = len(active_devices) == 0

    new_device = Device(
        user_id=ctx.user.id,
        name=req.device_name,
        device_type=req.device_type,
        public_key_pem=req.public_key_pem,
        is_primary=is_primary,
        protection_status="PROTECTED",
        fcm_token=req.fcm_token,
    )
    db.add(new_device)
    await db.flush()

    settings = get_settings()
    refresh_raw = generate_refresh_token()
    sess = DeviceSession(
        user_id=ctx.user.id,
        device_id=new_device.id,
        refresh_token_hash=hash_refresh_token(refresh_raw),
        expires_at=datetime.now(UTC) + timedelta(days=settings.refresh_token_expire_days),
    )
    db.add(sess)
    await db.flush()

    access_token, _ = create_access_token(
        user_id=ctx.user.id,
        role=ctx.user.role,
        device_id=new_device.id,
        session_id=sess.id,
    )
    return AcceptInviteResponse(
        device_id=new_device.id,
        device_name=new_device.name,
        is_primary=new_device.is_primary,
        access_token=access_token,
        refresh_token=refresh_raw,
    )


@router.get("/devices", response_model=list[DeviceOut])
async def list_paired_devices(
    ctx: AuthenticatedContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    rows = (
        await db.execute(
            select(Device)
            .where(Device.user_id == ctx.user.id, Device.is_revoked.is_(False))
            .order_by(Device.created_at.asc())
        )
    ).scalars().all()

    return [
        DeviceOut(
            device_id=d.id,
            name=d.name,
            device_type=d.device_type,
            is_primary=d.is_primary,
            status=_effective_device_status(d),
            last_seen_at=d.last_seen_at.isoformat(),
            public_key_pem=d.public_key_pem,
        )
        for d in rows
    ]


@router.patch("/devices/{device_id}", response_model=DeviceOut)
async def rename_or_heartbeat_device(
    device_id: str,
    req: UpdateDeviceRequest,
    ctx: AuthenticatedContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    dev = (
        await db.execute(
            select(Device).where(
                Device.id == device_id,
                Device.user_id == ctx.user.id,
                Device.is_revoked.is_(False),
            )
        )
    ).scalar_one_or_none()
    if dev is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")

    if req.name is not None:
        dev.name = req.name
    if req.protection_status is not None:
        dev.protection_status = req.protection_status
    if req.fcm_token is not None:
        dev.fcm_token = req.fcm_token
    dev.last_seen_at = datetime.now(UTC)
    await db.flush()

    return DeviceOut(
        device_id=dev.id,
        name=dev.name,
        device_type=dev.device_type,
        is_primary=dev.is_primary,
        status=_effective_device_status(dev),
        last_seen_at=dev.last_seen_at.isoformat(),
        public_key_pem=dev.public_key_pem,
    )


@router.post("/devices/{device_id}/make-primary", response_model=DeviceOut)
async def promote_device_to_primary(
    device_id: str,
    ctx: AuthenticatedContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    target = (
        await db.execute(
            select(Device).where(
                Device.id == device_id,
                Device.user_id == ctx.user.id,
                Device.is_revoked.is_(False),
            )
        )
    ).scalar_one_or_none()
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")

    await db.execute(
        update(Device).where(Device.user_id == ctx.user.id).values(is_primary=False)
    )
    target.is_primary = True
    await db.flush()

    return DeviceOut(
        device_id=target.id,
        name=target.name,
        device_type=target.device_type,
        is_primary=True,
        status=_effective_device_status(target),
        last_seen_at=target.last_seen_at.isoformat(),
        public_key_pem=target.public_key_pem,
    )


@router.delete("/devices/{device_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_paired_device(
    device_id: str,
    ctx: AuthenticatedContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    target = (
        await db.execute(
            select(Device).where(Device.id == device_id, Device.user_id == ctx.user.id)
        )
    ).scalar_one_or_none()
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")

    was_primary = target.is_primary
    target.is_revoked = True
    target.is_primary = False
    await db.execute(
        update(DeviceSession).where(DeviceSession.device_id == device_id).values(is_revoked=True)
    )

    if was_primary:
        fallback = (
            await db.execute(
                select(Device)
                .where(Device.user_id == ctx.user.id, Device.is_revoked.is_(False))
                .order_by(Device.created_at.asc())
            )
        ).scalars().first()
        if fallback:
            fallback.is_primary = True


@router.post("/events/hold")
async def publish_cross_device_hold_event(
    req: CrossDeviceHoldRequest,
    ctx: AuthenticatedContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    """Origin device holds threat locally, then sends domain/hash + device name ONLY to alert Primary."""
    if not ctx.device_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Device token required")

    # Privacy check: never allow URL paths or query strings in display_label
    if "://" in req.display_label or "?" in req.display_label:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="display_label must be normalized domain or filename only — never full URLs",
        )

    origin = (
        await db.execute(select(Device).where(Device.id == ctx.device_id))
    ).scalar_one()

    clean_label = (
        normalize_domain_only(req.display_label)
        if req.item_type == "LINK"
        else req.display_label
    )

    ev = CrossDeviceHoldEvent(
        user_id=ctx.user.id,
        origin_device_id=origin.id,
        origin_device_name=origin.name,
        item_type=req.item_type,
        indicator_hash=req.indicator_hash,
        display_label=clean_label,
        category=req.category,
        why_dangerous=req.why_dangerous,
        state="HELD",
    )
    db.add(ev)
    await db.flush()

    primary = (
        await db.execute(
            select(Device).where(
                Device.user_id == ctx.user.id,
                Device.is_primary.is_(True),
                Device.is_revoked.is_(False),
            )
        )
    ).scalar_one_or_none()

    verb = "open" if req.item_type == "LINK" else "download"
    alert_payload = {
        "type": "CROSS_DEVICE_HOLD_ALERT",
        "event_id": ev.id,
        "origin_device_id": origin.id,
        "origin_device_name": origin.name,
        "item_type": ev.item_type,
        "indicator_hash": ev.indicator_hash,
        "display_label": ev.display_label,
        "why_dangerous": ev.why_dangerous,
        "popup_headline": f"Your {origin.name} is trying to {verb} {ev.display_label}. Held.",
    }

    delivery = {"websocket_delivered": False, "fcm_dispatched": False}
    if primary and primary.id != origin.id:
        delivery = await realtime_hub.send_to_device(
            device_id=primary.id,
            fcm_token=primary.fcm_token,
            payload=alert_payload,
        )

    return {
        "event_id": ev.id,
        "state": "HELD",
        "primary_device_id": primary.id if primary else None,
        "primary_delivery": delivery,
    }


@router.post("/events/{event_id}/command")
async def dispatch_signed_primary_command(
    event_id: str,
    req: SignedRemoteCommandRequest,
    ctx: AuthenticatedContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    """Primary device signs BLOCK or ALLOW_ONCE with its Ed25519 key; server verifies & relays to origin."""
    if not ctx.device_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Device token required")

    signer = (
        await db.execute(
            select(Device).where(
                Device.id == ctx.device_id,
                Device.user_id == ctx.user.id,
                Device.is_revoked.is_(False),
            )
        )
    ).scalar_one_or_none()
    if signer is None or not signer.is_primary:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the Primary device can issue remote Block/Allow commands",
        )

    ev = (
        await db.execute(
            select(CrossDeviceHoldEvent).where(
                CrossDeviceHoldEvent.id == event_id,
                CrossDeviceHoldEvent.user_id == ctx.user.id,
            )
        )
    ).scalar_one_or_none()
    if ev is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Hold event not found")

    valid_sig = verify_signed_device_command(
        public_key_pem=signer.public_key_pem,
        event_id=ev.id,
        target_device_id=ev.origin_device_id,
        action=req.action,
        signer_device_id=signer.id,
        issued_at_iso=req.issued_at_iso,
        signature_b64=req.signature_b64,
    )
    if not valid_sig:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Ed25519 device command signature",
        )

    ev.state = "BLOCKED" if req.action == "BLOCK" else "ALLOWED_ONCE"
    ev.resolved_by_device_id = signer.id
    ev.command_signature_b64 = req.signature_b64

    # If BLOCKED, also ensure indicator is recorded in Shared Threat DB
    if req.action == "BLOCK":
        ind_type = "DOMAIN_HASH" if ev.item_type == "LINK" else "APK_SHA256"
        existing = (
            await db.execute(
                select(ThreatIndicator).where(ThreatIndicator.indicator_hash == ev.indicator_hash)
            )
        ).scalar_one_or_none()
        if existing is None:
            db.add(
                ThreatIndicator(
                    indicator_type=ind_type,
                    indicator_hash=ev.indicator_hash,
                    hash_prefix=ev.indicator_hash[:6],
                    normalized_domain_or_pkg=ev.display_label if ev.item_type == "LINK" else None,
                    category=ev.category,
                    source="primary_remote_block",
                    trust_tier="SUSPICIOUS",
                    independent_block_count=1,
                )
            )
    await db.flush()

    origin = (
        await db.execute(select(Device).where(Device.id == ev.origin_device_id))
    ).scalar_one()

    signed_command_envelope = {
        "type": "SIGNED_REMOTE_COMMAND",
        "event_id": ev.id,
        "target_device_id": origin.id,
        "action": req.action,
        "indicator_hash": ev.indicator_hash,
        "display_label": ev.display_label,
        "signer_device_id": signer.id,
        "signer_public_key_pem": signer.public_key_pem,
        "issued_at_iso": req.issued_at_iso,
        "signature_b64": req.signature_b64,
    }
    delivery = await realtime_hub.send_to_device(
        device_id=origin.id,
        fcm_token=origin.fcm_token,
        payload=signed_command_envelope,
    )
    return {
        "event_id": ev.id,
        "state": ev.state,
        "origin_delivery": delivery,
        "command": signed_command_envelope,
    }


@router.get("/events/{event_id}")
async def get_hold_event_state(
    event_id: str,
    ctx: AuthenticatedContext = Depends(get_current_auth),
    db: AsyncSession = Depends(get_db),
):
    ev = (
        await db.execute(
            select(CrossDeviceHoldEvent).where(
                CrossDeviceHoldEvent.id == event_id,
                CrossDeviceHoldEvent.user_id == ctx.user.id,
            )
        )
    ).scalar_one_or_none()
    if ev is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Event not found")
    return {
        "event_id": ev.id,
        "state": ev.state,
        "resolved_by_device_id": ev.resolved_by_device_id,
        "command_signature_b64": ev.command_signature_b64,
    }


@router.websocket("/ws/{device_id}")
async def device_realtime_websocket(
    websocket: WebSocket,
    device_id: str,
    token: str = Query(...),
):
    try:
        payload = decode_access_token(token)
    except Exception:
        await websocket.close(code=4401)
        return

    if payload.get("device_id") != device_id:
        await websocket.close(code=4403)
        return

    await realtime_hub.connect(device_id, websocket)
    try:
        while True:
            msg = await websocket.receive_json()
            if msg.get("type") == "PING":
                await websocket.send_json({"type": "PONG", "device_id": device_id})
    except WebSocketDisconnect:
        realtime_hub.disconnect(device_id, websocket)
    except Exception:
        realtime_hub.disconnect(device_id, websocket)
