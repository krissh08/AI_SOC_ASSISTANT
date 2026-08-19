from pydantic import BaseModel, Field, ConfigDict
from typing import Optional, List, Dict, Any
from datetime import datetime


class UserRegisterRequest(BaseModel):
    """Payload for user self-registration."""

    username: str = Field(..., min_length=3, max_length=50, description="Username (letters, numbers, underscores)")
    email: str = Field(..., description="Valid email address")
    password: str = Field(..., min_length=12, description="Password (minimum 12 characters)")
    full_name: Optional[str] = Field(None, max_length=100)


class UserLoginRequest(BaseModel):
    """Payload for user login."""

    username_or_email: str = Field(..., description="Username or Email address")
    password: str = Field(..., description="Account password")


class PermissionResponse(BaseModel):
    """Permission response schema."""

    id: int
    name: str
    description: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


class RoleResponse(BaseModel):
    """Role response schema including associated permissions."""

    id: int
    name: str
    description: Optional[str] = None
    permissions: List[PermissionResponse] = Field(default_factory=list)

    model_config = ConfigDict(from_attributes=True)


class UserResponse(BaseModel):
    """Authenticated user response schema (never exposes password hashes)."""

    id: int
    username: str
    email: str
    full_name: Optional[str] = None
    role: RoleResponse
    is_active: bool
    is_verified: bool
    last_login_at: Optional[datetime] = None
    created_at: datetime
    permissions: List[str] = Field(default_factory=list)

    model_config = ConfigDict(from_attributes=True)


class TokenResponse(BaseModel):
    """JWT Token authentication response."""

    access_token: str
    token_type: str = "bearer"
    user: UserResponse


class UserRoleUpdateRequest(BaseModel):
    """Administrative payload to update user role."""

    role_name: str = Field(..., description="Role name: admin, senior_analyst, analyst, viewer")


class UserStatusUpdateRequest(BaseModel):
    """Administrative payload to activate or deactivate user account."""

    is_active: bool = Field(..., description="True to activate, False to deactivate")


class AuthAuditLogResponse(BaseModel):
    """Authentication audit log item response schema."""

    id: int
    user_id: Optional[int] = None
    event_type: str
    success: bool
    source_ip: Optional[str] = None
    user_agent: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict, alias="log_metadata")
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
