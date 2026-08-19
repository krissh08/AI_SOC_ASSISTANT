from pydantic import BaseModel, Field, ConfigDict
from typing import Optional, Dict, Any, List
from datetime import datetime
from app.schemas.processed_security_event import ProcessedSecurityEventResponse


class SecurityAlertResponse(BaseModel):
    """Base API response schema for a SecurityAlert."""

    id: int
    rule_id: str
    rule_name: str
    alert_type: str
    severity: str
    priority: int
    status: str
    title: str
    description: str
    username: Optional[str] = None
    source_ip: Optional[str] = None
    hostname: Optional[str] = None
    first_seen: datetime
    last_seen: datetime
    event_count: int
    confidence: float
    evidence: Dict[str, Any]
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class SecurityAlertDetailResponse(SecurityAlertResponse):
    """Detailed API response schema for a SecurityAlert including related processed events."""

    events: List[ProcessedSecurityEventResponse] = Field(default_factory=list)


class PaginatedAlertResponse(BaseModel):
    """Paginated security alerts response."""

    items: List[SecurityAlertResponse]
    page: int
    page_size: int
    total: int
    total_pages: int


class AlertStatusUpdate(BaseModel):
    """Payload for updating alert lifecycle status."""

    status: str = Field(..., description="Target status: new, acknowledged, investigating, resolved, false_positive")
    comment: Optional[str] = Field(None, description="Optional analyst comment")


class RuleInfoResponse(BaseModel):
    """Metadata response for a registered detection rule."""

    rule_id: str
    name: str
    alert_type: str
    severity: str
    priority: int
    description: str
    enabled: bool = True
    threshold_summary: str


class DetectionRunRequest(BaseModel):
    """Parameters for running the detection engine."""

    start_time: Optional[datetime] = Field(None, description="Filter events after timestamp")
    end_time: Optional[datetime] = Field(None, description="Filter events before timestamp")
    limit: Optional[int] = Field(1000, ge=1, le=10000, description="Max processed events to evaluate")


class DetectionRunResponse(BaseModel):
    """Summary result of a detection engine run."""

    success: bool
    rules_executed: int
    events_analyzed: int
    alerts_created: int
    alerts_updated: int


class AlertStatisticsResponse(BaseModel):
    """Aggregated alert statistics by status and severity."""

    total_alerts: int
    new: int
    acknowledged: int
    investigating: int
    resolved: int
    false_positive: int
    by_severity: Dict[str, int]
