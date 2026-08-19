from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session
from typing import Dict, Any

from app.core.database import get_db
from app.schemas.auth import (
    UserRegisterRequest,
    UserLoginRequest,
    TokenResponse,
    UserResponse,
    RoleResponse,
    PermissionResponse,
)
from app.services.auth.auth_service import AuthService
from app.api.v1.dependencies import get_current_user

router = APIRouter()


def format_user_response(user) -> UserResponse:
    """Format User model into UserResponse with role permissions."""
    role_perms = []
    perm_names = []
    if user.role and user.role.permissions:
        for p in user.role.permissions:
            role_perms.append(PermissionResponse(id=p.id, name=p.name, description=p.description))
            perm_names.append(p.name)

    role_resp = RoleResponse(
        id=user.role.id,
        name=user.role.name,
        description=user.role.description,
        permissions=role_perms,
    )

    return UserResponse(
        id=user.id,
        username=user.username,
        email=user.email,
        full_name=user.full_name,
        role=role_resp,
        is_active=user.is_active,
        is_verified=user.is_verified,
        last_login_at=user.last_login_at,
        created_at=user.created_at,
        permissions=perm_names,
    )


@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register(
    payload: UserRegisterRequest,
    db: Session = Depends(get_db),
):
    """Self-register a new user account with default 'viewer' role."""
    try:
        user = AuthService.register_user(
            db=db,
            username=payload.username,
            email=payload.email,
            password=payload.password,
            full_name=payload.full_name,
            role_name="viewer",
        )
        return format_user_response(user)
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.post("/login", response_model=TokenResponse)
def login(
    payload: UserLoginRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    """Authenticate user credentials and return signed JWT Bearer access token."""
    source_ip = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")

    try:
        user = AuthService.authenticate_user(
            db=db,
            username_or_email=payload.username_or_email,
            password=payload.password,
            source_ip=source_ip,
            user_agent=user_agent,
        )
        access_token = AuthService.create_user_token(user)
        return TokenResponse(
            access_token=access_token,
            token_type="bearer",
            user=format_user_response(user),
        )
    except ValueError as err:
        raise HTTPException(status_code=401, detail=str(err))


@router.post("/logout")
def logout(
    request: Request,
    current_user: UserResponse = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Logout current authenticated user and log audit trail."""
    source_ip = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    AuthService.record_audit_log(
        db=db,
        user_id=current_user.id,
        event_type="logout",
        success=True,
        source_ip=source_ip,
        user_agent=user_agent,
    )
    return {"message": "Successfully logged out."}


@router.get("/me", response_model=UserResponse)
def get_current_user_profile(
    current_user: UserResponse = Depends(get_current_user),
):
    """Retrieve profile and permissions for the currently authenticated user."""
    return format_user_response(current_user)
