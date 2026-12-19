"""Shared Pydantic request/response schemas for Sentinel Rural X API Contract."""
from __future__ import annotations

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


class URLScanRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=4096)
    source: str = Field(default="manual")
    mode: str = Field(default="24x7")
    check_online: bool = False


class URLScanResponse(BaseModel):
    url: str
    status: Literal["MALICIOUS", "SUSPICIOUS", "NO_THREAT_DETECTED", "UNKNOWN"]
    risk_score: int = Field(..., ge=0, le=100)
    threat_type: Optional[str] = None
    action: Literal["ALLOW", "WARN", "BLOCK"]
    model_version: str
    matched_indicator: bool = False
    reasons: list[str] = Field(default_factory=list)
    probabilities: Optional[dict[str, float]] = None
    timestamp: str


class EvidenceAddRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=4096)
    threat_type: str = Field(default="PHISHING")
    source: str = Field(default="admin_verified")
    confidence: float = Field(default=0.95, ge=0.0, le=1.0)
    verification_status: Literal["CONFIRMED", "UNVERIFIED", "FALSE_POSITIVE"] = "CONFIRMED"
    expiry_days: int = Field(default=90, ge=0, le=3650)
    evidence_details: dict[str, Any] = Field(default_factory=dict)


class EvidenceStatusUpdateRequest(BaseModel):
    verification_status: Literal["CONFIRMED", "UNVERIFIED", "FALSE_POSITIVE"]


class ModeUpdateRequest(BaseModel):
    mode: Literal["24x7", "periodic", "manual", "off"]
    periodic_interval_minutes: Optional[int] = Field(default=None, ge=1, le=1440)


class RegisterAccountRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=100)
    email: str = Field(..., min_length=4, max_length=160)
    password: str = Field(..., min_length=6, max_length=128)


class LoginAccountRequest(BaseModel):
    email: str = Field(..., min_length=4, max_length=160)
    password: str = Field(..., min_length=1, max_length=128)


class PermissionsUpdateRequest(BaseModel):
    browser_link_guard: bool = True
    download_pdf_guard: bool = True
    process_data_guard: bool = True
    overlay_alerts: bool = True
    periodic_recheck: bool = True


class InterventionTriggerRequest(BaseModel):
    source_type: Literal["link", "pdf_file", "delayed_behavior", "unauthorized_process"] = "link"
    source_path_or_url: str = Field(..., min_length=3, max_length=2048)
    threat_type: str = Field(default="MALWARE")
    risk_score: int = Field(default=92, ge=0, le=100)
    reason: str = Field(default="Unauthorized background access / data exfiltration attempt detected")


class InterventionDecisionRequest(BaseModel):
    decision: Literal["ALLOW", "BLOCK"]
