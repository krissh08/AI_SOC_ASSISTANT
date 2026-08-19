from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from typing import List

from app.core.database import get_db
from app.models.user import User
from app.schemas.auth import UserResponse, UserRoleUpdateRequest, UserStatusUpdateRequest
from app.services.auth.auth_service import AuthService
from app.api.v1.dependencies import get_current_user, require_permission
from app.api.v1.endpoints.auth import format_user_response

router = APIRouter()


@router.get("", response_model=List[UserResponse])
def list_users(
    limit: int = Query(50, ge=1, le=200),
    current_user: User = Depends(require_permission("users.read")),
    db: Session = Depends(get_db),
):
    """List registered platform users (requires 'users.read')."""
    users = db.query(User).order_by(User.id.asc()).limit(limit).all()
    return [format_user_response(u) for u in users]


@router.get("/{user_id}", response_model=UserResponse)
def get_user_by_id(
    user_id: int,
    current_user: User = Depends(require_permission("users.read")),
    db: Session = Depends(get_db),
):
    """Retrieve user details by ID (requires 'users.read')."""
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail=f"User with ID {user_id} was not found.")
    return format_user_response(user)


@router.patch("/{user_id}/role", response_model=UserResponse)
def update_user_role(
    user_id: int,
    payload: UserRoleUpdateRequest,
    current_user: User = Depends(require_permission("users.manage")),
    db: Session = Depends(get_db),
):
    """Update assigned user role (requires 'users.manage'). Role escalation & Last Admin protected."""
    target_user = db.query(User).filter(User.id == user_id).first()
    if not target_user:
        raise HTTPException(status_code=404, detail=f"User with ID {user_id} was not found.")

    try:
        updated_user = AuthService.update_user_role(
            db=db,
            target_user=target_user,
            new_role_name=payload.role_name,
            actor=current_user,
        )
        return format_user_response(updated_user)
    except ValueError as err:
        status_code = status.HTTP_409_CONFLICT if "final active administrator" in str(err) else status.HTTP_400_BAD_REQUEST
        raise HTTPException(status_code=status_code, detail=str(err))


@router.patch("/{user_id}/status", response_model=UserResponse)
def update_user_status(
    user_id: int,
    payload: UserStatusUpdateRequest,
    current_user: User = Depends(require_permission("users.manage")),
    db: Session = Depends(get_db),
):
    """Activate or deactivate user account (requires 'users.manage'). Last Admin protected."""
    target_user = db.query(User).filter(User.id == user_id).first()
    if not target_user:
        raise HTTPException(status_code=404, detail=f"User with ID {user_id} was not found.")

    try:
        updated_user = AuthService.update_user_status(
            db=db,
            target_user=target_user,
            is_active=payload.is_active,
            actor=current_user,
        )
        return format_user_response(updated_user)
    except ValueError as err:
        status_code = status.HTTP_409_CONFLICT if "final active administrator" in str(err) else status.HTTP_400_BAD_REQUEST
        raise HTTPException(status_code=status_code, detail=str(err))
