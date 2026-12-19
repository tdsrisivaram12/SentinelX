"""Evidence Book CRUD API routes (Person 4 threat-intelligence integration)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status

from app.repositories.repository import DuplicateIndicatorError
from app.schemas import (
    EvidenceCreate,
    EvidenceEntry,
    EvidenceListResponse,
    EvidenceUpdate,
    EvidenceVerificationAuditItem,
    IndicatorType,
    UserRole,
)
from app.security import AuthenticatedPrincipal, get_current_principal, require_roles
from app.services.regex_guard import RegexValidationError, validate_safe_regex
from app.services.url_analyzer import (
    URLValidationError,
    normalize_domain_indicator,
    validate_and_normalize_url,
)

router = APIRouter(prefix="/api/evidence", tags=["Evidence Book"])


def _normalize_indicator_value(
    indicator_type: IndicatorType,
    raw_value: str,
    *,
    max_url_length: int,
    max_regex_length: int,
) -> str:
    if indicator_type == IndicatorType.URL:
        return validate_and_normalize_url(raw_value, max_length=max_url_length).normalized_url
    if indicator_type == IndicatorType.DOMAIN:
        return normalize_domain_indicator(raw_value)
    # Pattern indicator: strict ReDoS AST + timeout validation
    return validate_safe_regex(raw_value, max_length=max_regex_length)


@router.get(
    "",
    response_model=EvidenceListResponse,
    summary="List threat indicators in the Evidence Book",
)
def list_evidence(
    request: Request,
    indicator_type: IndicatorType | None = Query(default=None),
    verified: bool | None = Query(default=None),
    search: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> EvidenceListResponse:
    repo = request.app.state.repository
    total, items = repo.list_evidence(
        indicator_type=indicator_type,
        verified=verified,
        search=search,
        limit=limit,
        offset=offset,
    )
    return EvidenceListResponse(total=total, items=items)


@router.post(
    "",
    response_model=EvidenceEntry,
    status_code=status.HTTP_201_CREATED,
    summary="Add a threat indicator to the Evidence Book (authenticated; verification & regex restricted)",
)
def create_evidence(
    payload: EvidenceCreate,
    request: Request,
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> EvidenceEntry:
    role = principal.user.role

    # Restrict who can submit regex patterns (admin only)
    if payload.indicator_type == IndicatorType.PATTERN and role != UserRole.ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only administrators are authorized to submit regex pattern indicators.",
        )

    # Ordinary users and agents cannot create verified evidence
    if payload.verified and role not in (UserRole.REVIEWER, UserRole.ADMIN):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only authorized reviewers or administrators can create verified evidence.",
        )

    # Monitoring agents cannot write directly to the Evidence Book
    if role == UserRole.AGENT:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Monitoring agents are not authorized to modify the Evidence Book.",
        )

    repo = request.app.state.repository
    settings = request.app.state.settings
    try:
        normalized = _normalize_indicator_value(
            payload.indicator_type,
            payload.value,
            max_url_length=settings.max_url_length,
            max_regex_length=settings.max_regex_length,
        )
        return repo.create_evidence(
            payload,
            normalized,
            actor_username=principal.user.username,
        )
    except (URLValidationError, RegexValidationError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc
    except DuplicateIndicatorError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc


@router.get(
    "/{entry_id}",
    response_model=EvidenceEntry,
    summary="Get an Evidence Book entry by ID",
)
def get_evidence(entry_id: int, request: Request) -> EvidenceEntry:
    repo = request.app.state.repository
    entry = repo.get_evidence(entry_id)
    if entry is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Evidence entry {entry_id} not found.",
        )
    return entry


@router.get(
    "/{entry_id}/audit",
    response_model=list[EvidenceVerificationAuditItem],
    summary="List verification audit history for an Evidence Book entry (reviewer/admin only)",
)
def get_evidence_audit(
    entry_id: int,
    request: Request,
    _reviewer: AuthenticatedPrincipal = Depends(require_roles(UserRole.REVIEWER, UserRole.ADMIN)),
) -> list[EvidenceVerificationAuditItem]:
    repo = request.app.state.repository
    if repo.get_evidence(entry_id) is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Evidence entry {entry_id} not found.",
        )
    return repo.list_evidence_verification_audit(entry_id)


@router.patch(
    "/{entry_id}",
    response_model=EvidenceEntry,
    summary="Update or verify an Evidence Book entry (reviewer/admin only)",
)
def update_evidence(
    entry_id: int,
    payload: EvidenceUpdate,
    request: Request,
    reviewer: AuthenticatedPrincipal = Depends(require_roles(UserRole.REVIEWER, UserRole.ADMIN)),
) -> EvidenceEntry:
    repo = request.app.state.repository
    updated = repo.update_evidence(
        entry_id,
        payload,
        actor_username=reviewer.user.username,
    )
    if updated is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Evidence entry {entry_id} not found.",
        )
    return updated


@router.delete(
    "/{entry_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete an Evidence Book entry (admin only)",
)
def delete_evidence(
    entry_id: int,
    request: Request,
    _admin: AuthenticatedPrincipal = Depends(require_roles(UserRole.ADMIN)),
) -> Response:
    repo = request.app.state.repository
    deleted = repo.delete_evidence(entry_id)
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Evidence entry {entry_id} not found.",
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
