"""Pydantic models for Person 5 monitoring-agent activity events and separate risk assessments.

PRIVACY & EVIDENCE GUARANTEES:
- `extra="forbid"` rejects sensitive/unneeded fields such as raw command-line arguments.
- URLs have query strings and fragments stripped prior to storage.
- Filenames are reduced to basenames so local user directory paths are never persisted.
- Observed facts (`ActivityEventRecord`) are stored strictly separately from risk evaluations
  (`ActivityRiskAssessment`).
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
import ipaddress
from pathlib import PurePosixPath, PureWindowsPath
import re
from typing import Any, Literal
from urllib.parse import urlunsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.schemas import SeverityLevel
from app.services.url_analyzer import (
    URLValidationError,
    normalize_domain_indicator,
    validate_and_normalize_url,
)

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_ANDROID_PKG_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$")
_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9._:-]{1,128}$")


class ActivityEventType(str, Enum):
    BROWSER_LINK_CLICK = "browser_link_click"
    BROWSER_NAVIGATION = "browser_navigation"
    BROWSER_REDIRECT = "browser_redirect"
    BROWSER_DOWNLOAD = "browser_download"
    WINDOWS_PROCESS_CREATE = "windows_process_create"
    WINDOWS_PROCESS_TERMINATE = "windows_process_terminate"
    WINDOWS_NETWORK_CONNECTION = "windows_network_connection"
    ANDROID_APK_DOWNLOAD = "android_apk_download"
    ANDROID_APP_INSTALL = "android_app_install"


class ActivitySource(str, Enum):
    BROWSER_EXTENSION = "browser_extension"
    WINDOWS_AGENT = "windows_agent"
    ANDROID_AGENT = "android_agent"
    MONITORING_AGENT = "monitoring_agent"


class EvidenceStatus(str, Enum):
    OBSERVED = "observed"
    CORROBORATED = "corroborated"
    MATCHED_INDICATOR = "matched_indicator"
    BENIGN_OBSERVED = "benign_observed"


class AssessmentStatus(str, Enum):
    INFORMATIONAL = "informational"
    NEEDS_REVIEW = "needs_review"
    SUSPICIOUS = "suspicious"
    HIGH_RISK = "high_risk"
    PENDING_PERIODIC = "pending_periodic"


def sanitize_basename(raw_name: str) -> str:
    """Strip directory paths (Windows or POSIX) to avoid persisting usernames or local paths."""
    cleaned = raw_name.strip()
    if "\\" in cleaned:
        cleaned = PureWindowsPath(cleaned).name
    if "/" in cleaned:
        cleaned = PurePosixPath(cleaned).name
    if not cleaned:
        raise ValueError("Filename cannot be empty after path sanitization.")
    return cleaned[:255]


def sanitize_url_strip_query(raw_url: str, *, max_length: int = 2048) -> tuple[str, str, str]:
    """Validate an HTTP(S) URL and strip sensitive query parameters & fragments.

    Returns `(sanitized_url, hostname, domain)`.
    """
    analyzed = validate_and_normalize_url(raw_url, max_length=max_length)
    host_fmt = f"[{analyzed.hostname}]" if (analyzed.is_ip_literal and ":" in analyzed.hostname) else analyzed.hostname
    netloc = f"{host_fmt}:{analyzed.port}" if analyzed.port is not None else host_fmt
    sanitized = urlunsplit((analyzed.scheme, netloc, analyzed.path, "", ""))
    return sanitized, analyzed.hostname, analyzed.domain


def _normalize_utc_timestamp(value: str) -> str:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("timestamp_utc must be a valid ISO-8601 timestamp.") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def _validate_pseudonymous_id(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if "@" in cleaned or not _SAFE_ID_RE.match(cleaned):
        raise ValueError(
            f"{field_name} must be a pseudonymous identifier (alphanumeric/._:-, no emails or spaces)."
        )
    return cleaned


def _normalize_optional_sha256(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip().lower()
    if not _SHA256_RE.match(cleaned):
        raise ValueError("sha256 must be a 64-character hexadecimal string.")
    return cleaned


class BaseActivityEventEnvelope(BaseModel):
    """Common fields required across all Person 5 monitoring-agent events."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(..., min_length=4, max_length=128)
    source: ActivitySource
    timestamp_utc: str = Field(..., min_length=10, max_length=64)
    device_id: str = Field(..., min_length=4, max_length=128)
    correlation_id: str | None = Field(default=None, min_length=2, max_length=128)
    evidence_status: EvidenceStatus = Field(default=EvidenceStatus.OBSERVED)

    @field_validator("event_id")
    @classmethod
    def validate_event_id(cls, value: str) -> str:
        return _validate_pseudonymous_id(value, "event_id")

    @field_validator("device_id")
    @classmethod
    def validate_device_id(cls, value: str) -> str:
        return _validate_pseudonymous_id(value, "device_id")

    @field_validator("correlation_id")
    @classmethod
    def validate_correlation_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_pseudonymous_id(value, "correlation_id")

    @field_validator("timestamp_utc")
    @classmethod
    def validate_timestamp(cls, value: str) -> str:
        return _normalize_utc_timestamp(value)


# ---------------------------------------------------------------------------
# Browser Activity Events
# ---------------------------------------------------------------------------


class BrowserEventDetails(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(..., min_length=1, max_length=2048)
    referrer_domain: str | None = Field(default=None, max_length=255)
    redirect_chain: list[str] = Field(default_factory=list, max_length=10)
    file_name: str | None = Field(default=None, max_length=255)
    file_extension: str | None = Field(default=None, max_length=24)
    file_size_bytes: int | None = Field(default=None, ge=0)
    sha256: str | None = Field(default=None)

    @field_validator("sha256")
    @classmethod
    def check_sha256(cls, value: str | None) -> str | None:
        return _normalize_optional_sha256(value)

    @field_validator("referrer_domain")
    @classmethod
    def check_referrer_domain(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            return normalize_domain_indicator(value)
        except URLValidationError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("file_name")
    @classmethod
    def check_file_name(cls, value: str | None) -> str | None:
        return sanitize_basename(value) if value is not None else None


class BrowserActivityEventRequest(BaseActivityEventEnvelope):
    event_type: Literal[
        ActivityEventType.BROWSER_LINK_CLICK,
        ActivityEventType.BROWSER_NAVIGATION,
        ActivityEventType.BROWSER_REDIRECT,
        ActivityEventType.BROWSER_DOWNLOAD,
    ]
    details: BrowserEventDetails


# ---------------------------------------------------------------------------
# Windows Process Activity Events (command-line arguments strictly excluded)
# ---------------------------------------------------------------------------


class ExecutableMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file_name: str = Field(..., min_length=1, max_length=255)
    file_version: str | None = Field(default=None, max_length=64)
    publisher: str | None = Field(default=None, max_length=160)
    signed: bool | None = None
    signature_valid: bool | None = None
    file_size_bytes: int | None = Field(default=None, ge=0)

    @field_validator("file_name")
    @classmethod
    def check_file_name(cls, value: str) -> str:
        return sanitize_basename(value)


class WindowsProcessDetails(BaseModel):
    """Observed Windows process creation/termination metadata.

    NOTE: Raw command-line arguments are intentionally excluded (`extra="forbid"`)
    to prevent leaking passwords, tokens, or personal document paths.
    """

    model_config = ConfigDict(extra="forbid")

    pid: int = Field(..., ge=0, le=2_147_483_647)
    ppid: int | None = Field(default=None, ge=0, le=2_147_483_647)
    process_name: str = Field(..., min_length=1, max_length=255)
    parent_process_name: str | None = Field(default=None, max_length=255)
    executable: ExecutableMetadata | None = None
    sha256: str | None = Field(default=None)
    exit_code: int | None = None

    @field_validator("process_name")
    @classmethod
    def check_process_name(cls, value: str) -> str:
        return sanitize_basename(value)

    @field_validator("parent_process_name")
    @classmethod
    def check_parent_process_name(cls, value: str | None) -> str | None:
        return sanitize_basename(value) if value is not None else None

    @field_validator("sha256")
    @classmethod
    def check_sha256(cls, value: str | None) -> str | None:
        return _normalize_optional_sha256(value)


class WindowsProcessEventRequest(BaseActivityEventEnvelope):
    event_type: Literal[
        ActivityEventType.WINDOWS_PROCESS_CREATE,
        ActivityEventType.WINDOWS_PROCESS_TERMINATE,
    ]
    details: WindowsProcessDetails


# ---------------------------------------------------------------------------
# Windows Outbound Network Connection Events
# ---------------------------------------------------------------------------


class WindowsNetworkDetails(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pid: int = Field(..., ge=0, le=2_147_483_647)
    process_name: str = Field(..., min_length=1, max_length=255)
    process_sha256: str | None = None
    destination_ip: str | None = Field(default=None, max_length=64)
    destination_domain: str | None = Field(default=None, max_length=255)
    destination_port: int = Field(..., ge=1, le=65535)
    protocol: Literal["tcp", "udp"] = "tcp"
    direction: Literal["outbound"] = "outbound"
    bytes_sent: int | None = Field(default=None, ge=0)
    bytes_received: int | None = Field(default=None, ge=0)

    @field_validator("process_name")
    @classmethod
    def check_process_name(cls, value: str) -> str:
        return sanitize_basename(value)

    @field_validator("process_sha256")
    @classmethod
    def check_sha256(cls, value: str | None) -> str | None:
        return _normalize_optional_sha256(value)

    @field_validator("destination_ip")
    @classmethod
    def check_dest_ip(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            return str(ipaddress.ip_address(value.strip()))
        except ValueError as exc:
            raise ValueError(f"Invalid destination_ip: '{value}'.") from exc

    @field_validator("destination_domain")
    @classmethod
    def check_dest_domain(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            return normalize_domain_indicator(value)
        except URLValidationError as exc:
            raise ValueError(str(exc)) from exc

    @model_validator(mode="after")
    def require_ip_or_domain(self) -> "WindowsNetworkDetails":
        if not self.destination_ip and not self.destination_domain:
            raise ValueError("Either destination_ip or destination_domain must be provided.")
        return self


class WindowsNetworkEventRequest(BaseActivityEventEnvelope):
    event_type: Literal[ActivityEventType.WINDOWS_NETWORK_CONNECTION] = (
        ActivityEventType.WINDOWS_NETWORK_CONNECTION
    )
    details: WindowsNetworkDetails


# ---------------------------------------------------------------------------
# Download Events (Browser Download or Android APK Download — NOT Proof of Install)
# ---------------------------------------------------------------------------


class DownloadEventDetails(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file_name: str = Field(..., min_length=1, max_length=255)
    file_extension: str | None = Field(default=None, max_length=24)
    file_size_bytes: int | None = Field(default=None, ge=0)
    sha256: str | None = None
    source_url: str | None = Field(default=None, max_length=2048)
    package_name: str | None = Field(default=None, max_length=200)
    quarantined: bool = False

    @field_validator("file_name")
    @classmethod
    def check_file_name(cls, value: str) -> str:
        return sanitize_basename(value)

    @field_validator("sha256")
    @classmethod
    def check_sha256(cls, value: str | None) -> str | None:
        return _normalize_optional_sha256(value)

    @field_validator("package_name")
    @classmethod
    def check_package_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not _ANDROID_PKG_RE.match(cleaned):
            raise ValueError(f"Invalid Android package_name: '{value}'.")
        return cleaned


class DownloadEventRequest(BaseActivityEventEnvelope):
    event_type: Literal[
        ActivityEventType.BROWSER_DOWNLOAD,
        ActivityEventType.ANDROID_APK_DOWNLOAD,
    ]
    details: DownloadEventDetails


# ---------------------------------------------------------------------------
# Android Confirmed App Installation Events
# ---------------------------------------------------------------------------


class AndroidInstallDetails(BaseModel):
    model_config = ConfigDict(extra="forbid")

    package_name: str = Field(..., min_length=3, max_length=200)
    package_version: str | None = Field(default=None, max_length=64)
    version_code: int | None = Field(default=None, ge=0)
    installer_package: str | None = Field(default=None, max_length=200)
    sha256: str | None = None
    confirmed_installed: bool = True
    requested_permissions: list[str] = Field(default_factory=list, max_length=100)

    @field_validator("package_name")
    @classmethod
    def check_package_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not _ANDROID_PKG_RE.match(cleaned):
            raise ValueError(f"Invalid Android package_name: '{value}'.")
        return cleaned

    @field_validator("sha256")
    @classmethod
    def check_sha256(cls, value: str | None) -> str | None:
        return _normalize_optional_sha256(value)


class AndroidInstallEventRequest(BaseActivityEventEnvelope):
    event_type: Literal[ActivityEventType.ANDROID_APP_INSTALL] = (
        ActivityEventType.ANDROID_APP_INSTALL
    )
    details: AndroidInstallDetails


# ---------------------------------------------------------------------------
# Stored Records & API Responses (Observed Evidence Separate from Assessments)
# ---------------------------------------------------------------------------


class ActivityEventRecord(BaseModel):
    id: int
    event_id: str
    event_type: ActivityEventType
    source: ActivitySource
    timestamp_utc: str
    device_id: str
    correlation_id: str | None = None
    evidence_status: EvidenceStatus
    details: dict[str, Any]
    agent_name: str
    created_at: str


class ActivityRiskAssessment(BaseModel):
    id: int
    activity_event_id: int
    correlation_id: str | None = None
    assessment_status: AssessmentStatus
    risk_score: int = Field(ge=0, le=100)
    severity: SeverityLevel
    summary: str
    reasons: list[str]
    matched_evidence_id: int | None = None
    evaluated_at: str


class ActivityEventIngestResponse(BaseModel):
    duplicate: bool = False
    event: ActivityEventRecord
    risk_assessment: ActivityRiskAssessment


class ActivityTimelineItem(BaseModel):
    event: ActivityEventRecord
    risk_assessment: ActivityRiskAssessment | None = None


class ActivityTimelineResponse(BaseModel):
    total: int
    items: list[ActivityTimelineItem]


class CorrelationChainResponse(BaseModel):
    correlation_id: str
    event_count: int
    has_confirmed_android_install: bool
    has_network_connection: bool
    highest_severity: SeverityLevel
    summary: str
    items: list[ActivityTimelineItem]
