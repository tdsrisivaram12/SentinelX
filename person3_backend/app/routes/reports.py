"""Community / user threat reporting API routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.repositories.repository import ReportAlreadyReviewedError, ReportNotFoundError
from app.schemas import (
    ReportCreate,
    ReportItem,
    ReportListResponse,
    ReportReviewRequest,
    ReportStatus,
    UserRole,
)
from app.security import AuthenticatedPrincipal, require_roles
from app.services.url_analyzer import URLValidationError, validate_and_normalize_url

router = APIRouter(prefix="/api/reports", tags=["User Reports"])


@router.post(
    "",
    response_model=ReportItem,
    status_code=status.HTTP_201_CREATED,
    summary="Submit a suspected malicious URL for review (always stored as pending)",
)
def submit_report(payload: ReportCreate, request: Request) -> ReportItem:
    repo = request.app.state.repository
    settings = request.app.state.settings
    try:
        analyzed = validate_and_normalize_url(payload.url, max_length=settings.max_url_length)
    except URLValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    return repo.create_report(
        url=payload.url,
        normalized_url=analyzed.normalized_url,
        hostname=analyzed.hostname,
        domain=analyzed.domain,
        threat_type=payload.threat_type,
        description=payload.description,
        reporter=payload.reporter,
    )


@router.get(
    "",
    response_model=ReportListResponse,
    summary="List user-submitted threat reports",
)
def list_reports(
    request: Request,
    report_status: ReportStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> ReportListResponse:
    repo = request.app.state.repository
    total, items = repo.list_reports(status=report_status, limit=limit, offset=offset)
    return ReportListResponse(total=total, items=items)


@router.patch(
    "/{report_id}/review",
    response_model=ReportItem,
    summary="Verify or reject a user report and optionally promote it atomically (reviewer/admin only)",
)
def review_report(
    report_id: int,
    payload: ReportReviewRequest,
    request: Request,
    reviewer: AuthenticatedPrincipal = Depends(require_roles(UserRole.REVIEWER, UserRole.ADMIN)),
) -> ReportItem:
    repo = request.app.state.repository
    settings = request.app.state.settings
    try:
        return repo.review_and_promote_report(
            report_id,
            status=payload.status,
            promote_to_evidence=payload.promote_to_evidence,
            indicator_type=payload.indicator_type,
            severity=payload.severity,
            reviewer_username=reviewer.user.username,
            review_notes=payload.review_notes,
            max_url_length=settings.max_url_length,
        )
    except ReportNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except ReportAlreadyReviewedError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except (URLValidationError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc
