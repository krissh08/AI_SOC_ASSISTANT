from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List

from app.core.database import get_db
from app.models.role import Role
from app.models.user import User
from app.schemas.auth import RoleResponse, PermissionResponse
from app.api.v1.dependencies import require_permission

router = APIRouter()


def format_role_response(role: Role) -> RoleResponse:
    """Format Role model into RoleResponse with associated permissions."""
    perms = [
        PermissionResponse(id=p.id, name=p.name, description=p.description)
        for p in role.permissions
    ] if role.permissions else []

    return RoleResponse(
        id=role.id,
        name=role.name,
        description=role.description,
        permissions=perms,
    )


@router.get("", response_model=List[RoleResponse])
def list_roles(
    current_user: User = Depends(require_permission("roles.read")),
    db: Session = Depends(get_db),
):
    """List system roles and permission matrices (requires 'roles.read')."""
    roles = db.query(Role).all()
    return [format_role_response(r) for r in roles]


@router.get("/{role_id}", response_model=RoleResponse)
def get_role_by_id(
    role_id: int,
    current_user: User = Depends(require_permission("roles.read")),
    db: Session = Depends(get_db),
):
    """Retrieve details for a single role by ID (requires 'roles.read')."""
    role = db.query(Role).filter(Role.id == role_id).first()
    if not role:
        raise HTTPException(status_code=404, detail=f"Role with ID {role_id} was not found.")
    return format_role_response(role)
