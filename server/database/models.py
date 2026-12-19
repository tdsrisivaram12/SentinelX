"""SQLAlchemy 2.0 async models for SentinelX v2 (PostgreSQL in prod, SQLite in dev/test)."""

from __future__ import annotations

from datetime import UTC, datetime
import uuid

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def _uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(20), default="USER", nullable=False)  # USER | ADMIN
    require_pairing_code: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    device_type: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # ANDROID_PHONE | ANDROID_TABLET | WINDOWS_LAPTOP
    public_key_pem: Mapped[str] = mapped_column(Text, nullable=False)
    is_primary: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    protection_status: Mapped[str] = mapped_column(
        String(24), default="PROTECTED", nullable=False
    )  # PROTECTED | LIMITED | OFFLINE
    fcm_token: Mapped[str | None] = mapped_column(String(255), nullable=True)
    is_revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class DeviceSession(Base):
    __tablename__ = "device_sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    device_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("devices.id", ondelete="CASCADE"), nullable=True
    )
    refresh_token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    is_revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class ThreatIndicator(Base):
    """Shared Threat Database entry (Section 5). Never stores personal content or URL query strings."""

    __tablename__ = "threat_indicators"
    __table_args__ = (
        Index("ix_threat_hash_prefix", "hash_prefix"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    indicator_type: Mapped[str] = mapped_column(
        String(24), nullable=False
    )  # DOMAIN_HASH | APK_SHA256
    indicator_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    hash_prefix: Mapped[str] = mapped_column(String(8), nullable=False)
    normalized_domain_or_pkg: Mapped[str | None] = mapped_column(String(255), nullable=True)
    signing_cert_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    category: Mapped[str] = mapped_column(String(64), default="uncategorized", nullable=False)
    source: Mapped[str] = mapped_column(String(64), default="user_block", nullable=False)
    trust_tier: Mapped[str] = mapped_column(
        String(24), default="SUSPICIOUS", nullable=False
    )  # KNOWN_BAD | LIKELY | SUSPICIOUS | DELISTED
    independent_block_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    allow_counter_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    scan_confirmed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    analyst_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_delisted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class ThreatSignalVote(Base):
    """Deduplicates user reports so 1 account cannot poison an indicator into LIKELY/KNOWN_BAD."""

    __tablename__ = "threat_signal_votes"
    __table_args__ = (
        UniqueConstraint("indicator_id", "user_id", name="uq_indicator_user_vote"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    indicator_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("threat_indicators.id", ondelete="CASCADE"), index=True, nullable=False
    )
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    signal_type: Mapped[str] = mapped_column(String(16), nullable=False)  # BLOCK | ALLOW
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class ThreatBundleVersion(Base):
    __tablename__ = "threat_bundle_versions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class PairingInvite(Base):
    """Single-use, 10-minute device pairing invite with 6-digit confirmation code (Section 4)."""

    __tablename__ = "pairing_invites"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    inviter_device_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False
    )
    invite_token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    confirmation_code_6: Mapped[str] = mapped_column(String(6), nullable=False)
    is_used: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class CrossDeviceHoldEvent(Base):
    """Metadata-only cross-device hold event (domain/hash + device name only, never private content)."""

    __tablename__ = "cross_device_hold_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    origin_device_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False
    )
    origin_device_name: Mapped[str] = mapped_column(String(120), nullable=False)
    item_type: Mapped[str] = mapped_column(String(16), nullable=False)  # LINK | FILE | APK
    indicator_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    display_label: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    why_dangerous: Mapped[str] = mapped_column(String(255), nullable=False)
    state: Mapped[str] = mapped_column(
        String(20), default="HELD", nullable=False
    )  # HELD | BLOCKED | ALLOWED_ONCE
    resolved_by_device_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    command_signature_b64: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class MonitoringEvent(Base):
    """Person 5 Monitoring Agent telemetry event with idempotent event_id & correlation_id."""

    __tablename__ = "monitoring_events"
    __table_args__ = (
        Index("ix_monitoring_corr_ts", "correlation_id", "timestamp_utc"),
        Index("ix_monitoring_device_type", "device_id", "event_type"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    event_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    correlation_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    device_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    event_type: Mapped[str] = mapped_column(String(48), index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), default="INFO", nullable=False)
    timestamp_utc: Mapped[str] = mapped_column(String(48), nullable=False)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
