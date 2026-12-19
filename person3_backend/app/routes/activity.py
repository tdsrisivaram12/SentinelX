"""Person 5 Monitoring Agent activity ingestion and timeline retrieval API routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status

from app.integrations.monitoring_agent import (
    AuthenticatedMonitoringAgent,
    authenticate_monitoring_agent,
    enforce_activity_payload_size,
)
from app.models.activity import (
    ActivityEventIngestResponse,
    ActivityEventType,
    ActivitySource,
    ActivityTimelineItem,
    ActivityTimelineResponse,
    AndroidInstallEventRequest,
    BrowserActivityEventRequest,
    CorrelationChainResponse,
    DownloadEventRequest,
    WindowsNetworkEventRequest,
    WindowsProcessEventRequest,
)
from app.repositories.activity_repository import EventIdConflictError
from app.schemas import UserRole
from app.security import AuthenticatedPrincipal, require_roles
from app.services.monitoring_policy import MonitoringPolicyError
from app.services.url_analyzer import URLValidationError

router = APIRouter(prefix="/api/activity", tags=["Monitoring Activity (Person 5)"])


def _handle_ingest_errors(fn, response: Response) -> ActivityEventIngestResponse:
    try:
        result: ActivityEventIngestResponse = fn()
        response.status_code = (
            status.HTTP_200_OK if result.duplicate else status.HTTP_201_CREATED
        )
        return result
    except URLValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc
    except EventIdConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except MonitoringPolicyError as exc:
        headers = (
            {"Retry-After": str(exc.retry_after_seconds)}
            if exc.retry_after_seconds is not None
            else None
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
            headers=headers,
        ) from exc


@router.post(
    "/browser",
    response_model=ActivityEventIngestResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_activity_payload_size)],
    summary="Ingest browser activity event (link click, navigation, redirect, download)",
)
def ingest_browser_event(
    payload: BrowserActivityEventRequest,
    request: Request,
    response: Response,
    agent: AuthenticatedMonitoringAgent = Depends(authenticate_monitoring_agent),
) -> ActivityEventIngestResponse:
    svc = request.app.state.activity_service
    return _handle_ingest_errors(
        lambda: svc.ingest_browser_event(payload, agent_name=agent.agent_name),
        response,
    )


@router.post(
    "/processes",
    response_model=ActivityEventIngestResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_activity_payload_size)],
    summary="Ingest Windows process creation or termination event (no command-line arguments)",
)
def ingest_process_event(
    payload: WindowsProcessEventRequest,
    request: Request,
    response: Response,
    agent: AuthenticatedMonitoringAgent = Depends(authenticate_monitoring_agent),
) -> ActivityEventIngestResponse:
    svc = request.app.state.activity_service
    return _handle_ingest_errors(
        lambda: svc.ingest_process_event(payload, agent_name=agent.agent_name),
        response,
    )


@router.post(
    "/network",
    response_model=ActivityEventIngestResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_activity_payload_size)],
    summary="Ingest Windows outbound process network connection event",
)
def ingest_network_event(
    payload: WindowsNetworkEventRequest,
    request: Request,
    response: Response,
    agent: AuthenticatedMonitoringAgent = Depends(authenticate_monitoring_agent),
) -> ActivityEventIngestResponse:
    svc = request.app.state.activity_service
    return _handle_ingest_errors(
        lambda: svc.ingest_network_event(payload, agent_name=agent.agent_name),
        response,
    )


@router.post(
    "/downloads",
    response_model=ActivityEventIngestResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_activity_payload_size)],
    summary="Ingest browser or Android APK download event (observed download, not proof of install)",
)
def ingest_download_event(
    payload: DownloadEventRequest,
    request: Request,
    response: Response,
    agent: AuthenticatedMonitoringAgent = Depends(authenticate_monitoring_agent),
) -> ActivityEventIngestResponse:
    svc = request.app.state.activity_service
    return _handle_ingest_errors(
        lambda: svc.ingest_download_event(payload, agent_name=agent.agent_name),
        response,
    )


@router.post(
    "/android/installs",
    response_model=ActivityEventIngestResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_activity_payload_size)],
    summary="Ingest confirmed Android application installation event",
)
def ingest_android_install_event(
    payload: AndroidInstallEventRequest,
    request: Request,
    response: Response,
    agent: AuthenticatedMonitoringAgent = Depends(authenticate_monitoring_agent),
) -> ActivityEventIngestResponse:
    svc = request.app.state.activity_service
    return _handle_ingest_errors(
        lambda: svc.ingest_android_install_event(payload, agent_name=agent.agent_name),
        response,
    )


@router.get(
    "/timeline",
    response_model=ActivityTimelineResponse,
    summary="Retrieve activity timeline with separate risk assessments (reviewer/admin/agent)",
)
def get_activity_timeline(
    request: Request,
    device_id: str | None = Query(default=None, max_length=128),
    correlation_id: str | None = Query(default=None, max_length=128),
    event_type: ActivityEventType | None = Query(default=None),
    source: ActivitySource | None = Query(default=None),
    from_utc: str | None = Query(default=None),
    to_utc: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _principal: AuthenticatedPrincipal = Depends(
        require_roles(UserRole.REVIEWER, UserRole.ADMIN, UserRole.AGENT)
    ),
) -> ActivityTimelineResponse:
    repo = request.app.state.activity_repository
    total, items = repo.list_timeline(
        device_id=device_id,
        correlation_id=correlation_id,
        event_type=event_type,
        source=source,
        from_utc=from_utc,
        to_utc=to_utc,
        limit=limit,
        offset=offset,
    )
    return ActivityTimelineResponse(total=total, items=items)


@router.get(
    "/events/{event_id}",
    response_model=ActivityTimelineItem,
    summary="Retrieve a single activity event and its separate risk assessment",
)
def get_activity_event(
    event_id: str,
    request: Request,
    _principal: AuthenticatedPrincipal = Depends(
        require_roles(UserRole.REVIEWER, UserRole.ADMIN, UserRole.AGENT)
    ),
) -> ActivityTimelineItem:
    item = request.app.state.activity_repository.get_event_by_event_id(event_id)
    if item is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Activity event '{event_id}' not found.",
        )
    return item


@router.get(
    "/correlations/{correlation_id}",
    response_model=CorrelationChainResponse,
    summary="Retrieve a correlated multi-event chain and conservative summary",
)
def get_correlation_chain(
    correlation_id: str,
    request: Request,
    _principal: AuthenticatedPrincipal = Depends(
        require_roles(UserRole.REVIEWER, UserRole.ADMIN, UserRole.AGENT)
    ),
) -> CorrelationChainResponse:
    chain = request.app.state.process_correlator.summarize_correlation(correlation_id)
    if chain.event_count == 0:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No activity events found for correlation_id '{correlation_id}'.",
        )
    return chain
