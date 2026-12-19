"""Authentication, user role management, and monitoring-agent credential routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status

from app.repositories.repository import DuplicateUserError
from app.schemas import (
    AdminCreateUserRequest,
    LoginRequest,
    MonitoringAgentCreatedResponse,
    MonitoringAgentCreateRequest,
    MonitoringAgentOut,
    RegisterRequest,
    TokenResponse,
    UserOut,
    UserRole,
)
from app.security import (
    AuthenticatedPrincipal,
    create_access_token,
    generate_agent_api_key,
    get_current_principal,
    hash_password,
    require_roles,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post(
    "/register",
    response_model=UserOut,
    status_code=status.HTTP_201_CREATED,
    summary="Register a standard community user account",
)
def register_user(payload: RegisterRequest, request: Request) -> UserOut:
    settings = request.app.state.settings
    if not settings.allow_public_registration:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Public registration is disabled by administrator policy.",
        )

    repo = request.app.state.repository
    try:
        return repo.create_user(
            username=payload.username.strip().lower(),
            password_hash=hash_password(payload.password),
            role=UserRole.USER,
        )
    except DuplicateUserError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Authenticate with username and password to receive a JWT access token",
)
def login(payload: LoginRequest, request: Request) -> TokenResponse:
    repo = request.app.state.repository
    settings = request.app.state.settings

    record = repo.get_user_auth_record(payload.username.strip().lower())
    if record is None or not verify_password(record["password_hash"], payload.password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not record["is_active"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled.",
        )

    user = UserOut(
        id=record["id"],
        username=record["username"],
        role=UserRole(record["role"]),
        is_active=bool(record["is_active"]),
        created_at=record["created_at"],
    )
    access_token, expires_in = create_access_token(user=user, settings=settings)
    return TokenResponse(
        access_token=access_token,
        expires_in=expires_in,
        user=user,
    )


@router.post(
    "/logout",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Revoke the current JWT access token",
)
def logout(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> Response:
    repo = request.app.state.repository
    repo.revoke_token(jti=principal.jti, expires_at=principal.exp_iso)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/me",
    response_model=UserOut,
    summary="Get the authenticated user's profile and role",
)
def get_me(principal: AuthenticatedPrincipal = Depends(get_current_principal)) -> UserOut:
    return principal.user


@router.post(
    "/users",
    response_model=UserOut,
    status_code=status.HTTP_201_CREATED,
    summary="Create a user with a specific role (admin only)",
)
def admin_create_user(
    payload: AdminCreateUserRequest,
    request: Request,
    _admin: AuthenticatedPrincipal = Depends(require_roles(UserRole.ADMIN)),
) -> UserOut:
    repo = request.app.state.repository
    try:
        return repo.create_user(
            username=payload.username.strip().lower(),
            password_hash=hash_password(payload.password),
            role=payload.role,
        )
    except DuplicateUserError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc


@router.get(
    "/users",
    response_model=list[UserOut],
    summary="List registered users (admin only)",
)
def admin_list_users(
    request: Request,
    _admin: AuthenticatedPrincipal = Depends(require_roles(UserRole.ADMIN)),
) -> list[UserOut]:
    return request.app.state.repository.list_users()


@router.post(
    "/agents",
    response_model=MonitoringAgentCreatedResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a Person 5 monitoring agent and issue a one-time API key (admin only)",
)
def create_monitoring_agent(
    payload: MonitoringAgentCreateRequest,
    request: Request,
    admin: AuthenticatedPrincipal = Depends(require_roles(UserRole.ADMIN)),
) -> MonitoringAgentCreatedResponse:
    repo = request.app.state.repository
    raw_key, key_prefix, key_hash = generate_agent_api_key()
    try:
        agent = repo.create_monitoring_agent(
            agent_name=payload.agent_name.strip().lower(),
            key_prefix=key_prefix,
            api_key_hash=key_hash,
            created_by=admin.user.username,
        )
    except DuplicateUserError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    return MonitoringAgentCreatedResponse(agent=agent, api_key=raw_key)


@router.get(
    "/agents",
    response_model=list[MonitoringAgentOut],
    summary="List registered monitoring agents (admin only)",
)
def list_monitoring_agents(
    request: Request,
    _admin: AuthenticatedPrincipal = Depends(require_roles(UserRole.ADMIN)),
) -> list[MonitoringAgentOut]:
    return request.app.state.repository.list_monitoring_agents()


@router.delete(
    "/agents/{agent_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Revoke a monitoring agent API key (admin only)",
)
def revoke_monitoring_agent(
    agent_id: int,
    request: Request,
    _admin: AuthenticatedPrincipal = Depends(require_roles(UserRole.ADMIN)),
) -> Response:
    revoked = request.app.state.repository.revoke_monitoring_agent(agent_id)
    if not revoked:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Monitoring agent {agent_id} not found.",
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
