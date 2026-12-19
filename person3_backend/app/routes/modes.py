"""Operating mode configuration and monitoring policy API routes (24x7, periodic, manual)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.schemas import (
    ModeConfig,
    ModeUpdateRequest,
    MonitoringPolicyResponse,
    PeriodicRunRecord,
    UserRole,
)
from app.security import AuthenticatedPrincipal, require_roles

router = APIRouter(prefix="/api/modes", tags=["Operating Modes"])


@router.get(
    "",
    response_model=ModeConfig,
    summary="Get active operating mode and risk thresholds",
)
def get_modes(request: Request) -> ModeConfig:
    repo = request.app.state.repository
    return repo.get_mode_config()


@router.get(
    "/monitoring-status",
    response_model=MonitoringPolicyResponse,
    summary="Get authoritative monitoring policy for Person 5 agents (should_monitor, mode, interval, thresholds)",
)
def get_monitoring_status(request: Request) -> MonitoringPolicyResponse:
    return request.app.state.monitoring_policy.get_policy()


@router.put(
    "",
    response_model=ModeConfig,
    summary="Update active operating mode (24x7, periodic, manual) and thresholds (admin only)",
)
def update_modes(
    payload: ModeUpdateRequest,
    request: Request,
    _admin: AuthenticatedPrincipal = Depends(require_roles(UserRole.ADMIN)),
) -> ModeConfig:
    repo = request.app.state.repository
    try:
        return repo.update_mode_config(payload)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc


@router.post(
    "/periodic/run",
    response_model=PeriodicRunRecord,
    summary="Execute a periodic monitoring evaluation sweep (admin only)",
)
def trigger_periodic_run(
    request: Request,
    force: bool = Query(default=False, description="Force immediate run even before interval elapses."),
    admin: AuthenticatedPrincipal = Depends(require_roles(UserRole.ADMIN)),
) -> PeriodicRunRecord:
    policy = request.app.state.monitoring_policy
    record = policy.run_periodic_cycle(
        triggered_by=f"admin:{admin.user.username}",
        force=force,
    )
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Periodic sweep did not run: ensure active_mode is 'periodic', "
                "monitoring_enabled is true, and the interval has elapsed (or pass force=true)."
            ),
        )
    return record


@router.get(
    "/periodic/runs",
    response_model=list[PeriodicRunRecord],
    summary="List recent periodic monitoring sweep records (reviewer/admin only)",
)
def list_periodic_runs(
    request: Request,
    limit: int = Query(default=20, ge=1, le=100),
    _principal: AuthenticatedPrincipal = Depends(require_roles(UserRole.REVIEWER, UserRole.ADMIN)),
) -> list[PeriodicRunRecord]:
    return request.app.state.repository.list_periodic_runs(limit=limit)
