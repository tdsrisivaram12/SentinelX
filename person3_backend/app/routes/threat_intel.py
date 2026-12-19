"""Threat Intelligence management, feed refresh, verification, delisting & export routes (Person 4).

SECURITY:
- All mutating endpoints (`/refresh`, `/expire`, `/indicators/{id}/verify`, `/indicators/{id}/delist`)
  fail CLOSED and require either:
  1. A valid Person 3 Bearer JWT with the required role (`admin`, or `reviewer`/`admin` for verify), OR
  2. A valid `X-Admin-Token` header when `THREAT_INTEL_ADMIN_TOKEN` is explicitly configured.
- The audited `actor` is always derived from the authenticated principal (never trusted from client input).
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from app.schemas import UserRole
from app.security import AuthenticatedPrincipal, get_optional_principal, verify_secret_constant_time

router = APIRouter(prefix="/api/threat-intel", tags=["Threat Intelligence (Person 4)"])


class DelistRequest(BaseModel):
    reason: str = Field(..., min_length=3, max_length=500)
    actor: str = Field(default="admin", min_length=1, max_length=120)


class VerifyRequest(BaseModel):
    actor: str = Field(default="admin", min_length=1, max_length=120)
    notes: str = Field(default="", max_length=500)


def _require_ti_runtime(request: Request) -> dict[str, Any]:
    runtime = getattr(request.app.state, "threat_intel", None)
    if runtime is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Threat Intelligence module is not enabled or unavailable.",
        )
    return runtime


def _authorize_ti_action(
    runtime: dict[str, Any],
    *,
    principal: AuthenticatedPrincipal | None,
    x_admin_token: str | None,
    allowed_roles: tuple[UserRole, ...],
) -> tuple[str, str | None, bool]:
    """Fail-closed authorization returning `(audited_actor, internal_admin_token, server_authorized)`."""
    ti_settings = runtime["settings"]
    configured_token = ti_settings.admin_token.strip()

    # 1. Preferred: Person 3 JWT RBAC
    if principal is not None:
        if principal.user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient role permissions for this Threat Intelligence operation.",
            )
        return principal.user.username, (configured_token or None), True

    # 2. Fallback: Explicit X-Admin-Token (ONLY when THREAT_INTEL_ADMIN_TOKEN is configured)
    if x_admin_token is not None:
        if not configured_token or not verify_secret_constant_time(configured_token, x_admin_token.strip()):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid Threat Intelligence admin authorization token.",
            )
        return "threat_intel_admin_token", x_admin_token.strip(), True

    # 3. Neither provided -> fail closed
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required (Bearer JWT with authorized role or valid X-Admin-Token).",
        headers={"WWW-Authenticate": "Bearer"},
    )


@router.get("/status", summary="Get Threat Intelligence stats, feeds, runs, and scheduler status")
def threat_intel_status(request: Request) -> dict[str, Any]:
    runtime = _require_ti_runtime(request)
    repo = runtime["repository"]
    scheduler = runtime["scheduler"]
    return {
        "summary": repo.get_summary_stats(),
        "feeds": [f.model_dump() for f in repo.list_feed_sources()],
        "recent_runs": [r.model_dump() for r in repo.list_feed_runs(limit=10)],
        "scheduler": scheduler.status(),
    }


@router.get("/indicators", summary="List Threat Intelligence indicators with filters")
def list_threat_indicators(
    request: Request,
    indicator_type: str | None = Query(default=None),
    verification_status: str | None = Query(default=None),
    trust_level: str | None = Query(default=None),
    active_only: bool = Query(default=False),
    search: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    from threat_intel.models import IndicatorType, TrustLevel, VerificationStatus

    runtime = _require_ti_runtime(request)
    repo = runtime["repository"]
    try:
        it = IndicatorType(indicator_type) if indicator_type else None
        vs = VerificationStatus(verification_status) if verification_status else None
        tl = TrustLevel(trust_level) if trust_level else None
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid filter value: {exc}",
        ) from exc

    total, items = repo.list_indicators(
        indicator_type=it,
        verification_status=vs,
        trust_level=tl,
        active_only=active_only,
        search=search,
        limit=limit,
        offset=offset,
    )
    return {"total": total, "items": [item.model_dump() for item in items]}


@router.post("/refresh", summary="Trigger manual threat feed collection (admin only)")
def trigger_feed_refresh(
    request: Request,
    force: bool = Query(default=False),
    feed: str | None = Query(default=None),
    x_admin_token: str | None = Header(default=None),
    principal: AuthenticatedPrincipal | None = Depends(get_optional_principal),
) -> dict[str, Any]:
    runtime = _require_ti_runtime(request)
    _authorize_ti_action(
        runtime,
        principal=principal,
        x_admin_token=x_admin_token,
        allowed_roles=(UserRole.ADMIN,),
    )
    collector = runtime["collector"]
    summary = collector.collect_all(force=force, only_feed=feed)
    return summary.model_dump()


@router.post("/expire", summary="Run expiry sweep and deactivate stale/expired indicators (admin only)")
def run_expiry_sweep(
    request: Request,
    x_admin_token: str | None = Header(default=None),
    principal: AuthenticatedPrincipal | None = Depends(get_optional_principal),
) -> dict[str, int]:
    runtime = _require_ti_runtime(request)
    _authorize_ti_action(
        runtime,
        principal=principal,
        x_admin_token=x_admin_token,
        allowed_roles=(UserRole.ADMIN,),
    )
    repo = runtime["repository"]
    expired = repo.expire_stale_indicators()
    synced = repo.sync_all_to_evidence_book()
    return {"expired_count": expired, "synced_evidence_count": synced}


@router.post("/indicators/{indicator_id}/verify", summary="Verify a threat indicator (reviewer/admin)")
def verify_indicator(
    indicator_id: int,
    payload: VerifyRequest,
    request: Request,
    x_admin_token: str | None = Header(default=None),
    principal: AuthenticatedPrincipal | None = Depends(get_optional_principal),
) -> dict[str, Any]:
    runtime = _require_ti_runtime(request)
    actor, internal_token, server_auth = _authorize_ti_action(
        runtime,
        principal=principal,
        x_admin_token=x_admin_token,
        allowed_roles=(UserRole.REVIEWER, UserRole.ADMIN),
    )
    rec = runtime["repository"].verify_indicator(
        indicator_id,
        actor=actor,
        admin_token=internal_token,
        server_authorized=server_auth,
        notes=payload.notes,
    )
    if rec is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Indicator not found.")
    return rec.model_dump()


@router.post(
    "/indicators/{indicator_id}/delist",
    summary="Delist an indicator and suppress from active Evidence Book (admin only)",
)
def delist_indicator(
    indicator_id: int,
    payload: DelistRequest,
    request: Request,
    x_admin_token: str | None = Header(default=None),
    principal: AuthenticatedPrincipal | None = Depends(get_optional_principal),
) -> dict[str, Any]:
    runtime = _require_ti_runtime(request)
    actor, internal_token, server_auth = _authorize_ti_action(
        runtime,
        principal=principal,
        x_admin_token=x_admin_token,
        allowed_roles=(UserRole.ADMIN,),
    )
    rec = runtime["repository"].delist_indicator(
        indicator_id,
        reason=payload.reason,
        actor=actor,
        admin_token=internal_token,
        server_authorized=server_auth,
    )
    if rec is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Indicator not found.")
    return rec.model_dump()


@router.get("/export", summary="Export integration-ready threat intelligence bundle")
def export_threat_intel(
    request: Request,
    active_only: bool = Query(default=True),
    limit: int = Query(default=5000, ge=1, le=20000),
) -> dict[str, Any]:
    runtime = _require_ti_runtime(request)
    bundle = runtime["exporter"].build_export_bundle(active_only=active_only, limit=limit)
    return bundle.model_dump()
