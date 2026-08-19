from pydantic import BaseModel, Field, ConfigDict
from typing import Optional, List, Dict, Any
from datetime import datetime


class ResponseActionResponse(BaseModel):
    """API response schema for an allowlisted ResponseAction definition."""

    id: int
    name: str
    description: Optional[str] = None
    action_type: str
    risk_level: str
    enabled: bool
    requires_approval: bool
    configuration: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ResponsePlanItemCreate(BaseModel):
    """Payload to create an item within a response plan."""

    action_type: str = Field(..., description="Allowlisted action type string")
    parameters: Dict[str, Any] = Field(default_factory=dict, description="Action parameter values")
    reason: str = Field(..., min_length=1, description="Justification reason string")
    sequence: Optional[int] = Field(1, ge=1, description="Execution sequence position")


class ResponsePlanCreate(BaseModel):
    """Payload to create a manual or analyst response plan."""

    incident_id: int = Field(..., description="Target SecurityIncident ID")
    items: List[ResponsePlanItemCreate] = Field(..., min_length=1, description="List of plan action items")
    reason: Optional[str] = Field(None, description="Plan summary or scope justification")


class ResponsePlanItemResponse(BaseModel):
    """API response schema for a ResponsePlanItem."""

    id: int
    plan_id: int
    action_id: int
    action_type: Optional[str] = None
    action_name: Optional[str] = None
    sequence: int
    parameters: Dict[str, Any] = Field(default_factory=dict)
    reason: str
    risk_level: str
    status: str
    result: Optional[Dict[str, Any]] = None
    created_at: datetime
    completed_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


class ResponsePlanResponse(BaseModel):
    """API response schema for a ResponsePlan."""

    id: int
    incident_id: int
    created_by: str
    source: str
    status: str
    reason: Optional[str] = None
    expires_at: Optional[datetime] = None
    items: List[ResponsePlanItemResponse] = Field(default_factory=list)
    created_at: datetime
    approved_at: Optional[datetime] = None
    approved_by: Optional[str] = None
    executed_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    rejected_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


class PlanApproveRequest(BaseModel):
    """Payload for approving a pending ResponsePlan."""

    comment: Optional[str] = Field(None, description="Approver comment or notes")


class PlanRejectRequest(BaseModel):
    """Payload for rejecting a pending ResponsePlan."""

    reason: str = Field(..., min_length=1, description="Rejection reason string")


class ExecutionResponse(BaseModel):
    """API response schema for a ResponseExecution record."""

    id: int
    plan_id: int
    plan_item_id: int
    executor: str
    status: str
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    started_at: datetime
    completed_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


class ResponseAuditLogResponse(BaseModel):
    """API response schema for an append-only ResponseAuditLog entry."""

    id: int
    incident_id: int
    plan_id: Optional[int] = None
    actor: str
    action: str
    description: str
    old_value: Optional[str] = None
    new_value: Optional[str] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class WatchlistItemResponse(BaseModel):
    """API response schema for a ResponseWatchlist entry."""

    id: int
    indicator_type: str
    indicator_value: str
    reason: str
    created_by: str
    incident_id: Optional[int] = None
    active: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
