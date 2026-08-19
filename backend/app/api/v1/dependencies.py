from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from typing import Optional, Callable, List

from app.core.database import get_db
from app.core.security import decode_access_token
from app.models.user import User
from app.models.role import Role
from app.services.auth.rbac_initializer import seed_rbac_permissions

security_bearer = HTTPBearer(auto_error=False)


def get_current_user_optional(
    auth: Optional[HTTPAuthorizationCredentials] = Depends(security_bearer),
    db: Session = Depends(get_db),
) -> Optional[User]:
    """Retrieve current user from JWT Bearer token if provided, returning None if unauthenticated."""
    if not auth or not auth.credentials:
        return None

    try:
        payload = decode_access_token(auth.credentials)
        username = payload.get("sub")
        user_id = payload.get("user_id")

        if not username and not user_id:
            return None

        query = db.query(User)
        if user_id:
            user = query.filter(User.id == user_id).first()
        else:
            user = query.filter(User.username == username).first()

        if user and user.is_active:
            return user
    except Exception:
        return None

    return None


def get_current_user(
    auth: Optional[HTTPAuthorizationCredentials] = Depends(security_bearer),
    db: Session = Depends(get_db),
) -> User:
    """Retrieve and validate current authenticated user from JWT Bearer token.

    Raises:
        HTTP 401 Unauthorized if unauthenticated or token is expired/invalid.
    """
    user = get_current_user_optional(auth, db)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials or session expired.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def require_permission(permission_name: str) -> Callable:
    """FastAPI Dependency factory enforcing explicit RBAC permission checks."""
    def dependency(
        current_user: User = Depends(get_current_user),
    ) -> User:
        if current_user.role and current_user.role.name and current_user.role.name.lower() == "admin":
            return current_user

        if not current_user.role or not current_user.role.permissions:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: Account lacks permissions to perform this action.",
            )

        user_perms = {p.name for p in current_user.role.permissions}
        if permission_name not in user_perms:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: Lacks required permission '{permission_name}'.",
            )
        return current_user

    return dependency


def require_role(role_name: str) -> Callable:
    """FastAPI Dependency factory enforcing explicit role checks."""
    def dependency(
        current_user: User = Depends(get_current_user),
    ) -> User:
        if not current_user.role or current_user.role.name.lower() != role_name.lower():
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: Requires '{role_name}' role.",
            )
        return current_user

    return dependency
