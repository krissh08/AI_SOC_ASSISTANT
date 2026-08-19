from pydantic import BaseModel, Field, ConfigDict
from typing import Optional, Dict, Any, List
from datetime import datetime

from app.schemas.processed_security_event import ProcessedSecurityEventResponse
from app.schemas.security_alert import SecurityAlertResponse
from app.schemas.ml_detection import MLAnomalyResultResponse


class TimelineItemResponse(BaseModel):
    """Schema representing an item in the chronological evidence timeline."""

    timestamp: datetime
    item_type: str = Field(..., description="'event', 'alert', or 'anomaly'")
    id: int
    title: str
    summary: str
    details: Dict[str, Any] = Field(default_factory=dict)


class SecurityIncidentResponse(BaseModel):
    """Base API response schema for a SecurityIncident."""

    id: int
    incident_type: str
    title: str
    description: str
    severity: str
    priority: Optional[str] = "medium"
    status: str
    confidence: float
    username: Optional[str] = None
    source_ip: Optional[str] = None
    hostname: Optional[str] = None
    assigned_to: Optional[str] = None
    first_seen: datetime
    last_seen: datetime
    event_count: int
    alert_count: int
    anomaly_count: int
    evidence: Dict[str, Any]
    correlation_rule_id: str
    resolution_type: Optional[str] = None
    resolution_summary: Optional[str] = None
    resolved_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class SecurityIncidentDetailResponse(SecurityIncidentResponse):
    """Detailed API response schema for SecurityIncident including linked evidence and chronological timeline."""

    events: List[ProcessedSecurityEventResponse] = Field(default_factory=list)
    alerts: List[SecurityAlertResponse] = Field(default_factory=list)
    anomalies: List[MLAnomalyResultResponse] = Field(default_factory=list)
    timeline: List[TimelineItemResponse] = Field(default_factory=list)


class PaginatedIncidentResponse(BaseModel):
    """Paginated security incidents response."""

    items: List[SecurityIncidentResponse]
    page: int
    page_size: int
    total: int
    total_pages: int


class IncidentStatusUpdate(BaseModel):
    """Payload for updating incident lifecycle status."""

    status: str = Field(..., description="Target status: new, acknowledged, investigating, contained, resolved, false_positive")
    comment: Optional[str] = Field(None, description="Optional analyst comment")


class CorrelationRuleInfoResponse(BaseModel):
    """Metadata response for a registered correlation rule."""

    rule_id: str
    name: str
    description: str
    severity: str
    trigger_sequence: str
    window_minutes: int
    enabled: bool = True


class CorrelationRunRequest(BaseModel):
    """Parameters for running the correlation engine."""

    start_time: Optional[datetime] = Field(None, description="Filter events/alerts after timestamp")
    end_time: Optional[datetime] = Field(None, description="Filter events/alerts before timestamp")
    limit: Optional[int] = Field(1000, ge=1, le=10000, description="Max items to analyze")


class CorrelationRunResponse(BaseModel):
    """Summary result of a correlation engine run."""

    success: bool
    events_analyzed: int
    alerts_analyzed: int
    anomalies_analyzed: int
    rules_executed: int
    incidents_created: int
    incidents_updated: int


class IncidentStatisticsResponse(BaseModel):
    """Aggregated security incident statistics by status and severity."""

    total_incidents: int
    new: int
    acknowledged: int
    investigating: int
    contained: int
    resolved: int
    false_positive: int
    by_severity: Dict[str, int]
