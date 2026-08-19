from pydantic import BaseModel, Field, ConfigDict
from typing import Optional, List, Dict, Any
from datetime import datetime


class HuntQueryRequest(BaseModel):
    """Payload for structured threat hunting event searches."""

    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    username: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    hostname: Optional[str] = None
    event_category: Optional[str] = None
    event_subcategory: Optional[str] = None
    normalized_action: Optional[str] = None
    normalized_status: Optional[str] = None
    severity: Optional[str] = None
    is_failed_event: Optional[bool] = None
    is_privileged_action: Optional[bool] = None
    is_anomaly: Optional[bool] = None
    indicator: Optional[str] = None
    limit: Optional[int] = Field(100, ge=1, le=1000)
    offset: Optional[int] = Field(0, ge=0)


class HuntQueryResponse(BaseModel):
    """API response schema for threat hunting event search results."""

    events: List[Dict[str, Any]] = Field(default_factory=list)
    total: int
    query_execution_time_ms: float


class EntityInvestigationResponse(BaseModel):
    """API response schema for deep entity investigation details."""

    entity_type: str
    entity_value: str
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    event_count: int
    failed_events: int
    successful_events: int
    privileged_actions: int
    alert_count: int
    incident_count: int
    anomalies_count: int
    threat_intelligence_matches: List[Dict[str, Any]] = Field(default_factory=list)
    related_users: List[str] = Field(default_factory=list)
    related_hosts: List[str] = Field(default_factory=list)
    related_ips: List[str] = Field(default_factory=list)


class TimelineItemResponse(BaseModel):
    """API response schema for an investigation timeline item."""

    id: str
    reference_id: str
    timestamp: Optional[str] = None
    item_type: str
    title: str
    category: str
    severity: str
    status: Optional[str] = None
    entity: str
    description: str


class SavedHuntCreate(BaseModel):
    """Payload to save a threat hunting query."""

    name: str = Field(..., min_length=3, max_length=150)
    description: Optional[str] = Field(None, max_length=500)
    query_definition: Dict[str, Any] = Field(default_factory=dict)
    is_public: bool = True


class SavedHuntResponse(BaseModel):
    """API response schema for a saved threat hunt query."""

    id: int
    name: str
    description: Optional[str] = None
    query_definition: Dict[str, Any]
    created_by_user_id: Optional[int] = None
    is_public: bool
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class InvestigationSessionCreate(BaseModel):
    """Payload to create an investigation session."""

    title: str = Field(..., min_length=3, max_length=200)
    description: Optional[str] = Field(None, max_length=1000)
    query_definition: Dict[str, Any] = Field(default_factory=dict)


class InvestigationNoteCreate(BaseModel):
    """Payload to add a note to an investigation session."""

    text: str = Field(..., min_length=1, max_length=2000)


class InvestigationEvidenceCreate(BaseModel):
    """Payload to link an evidence item to an investigation session."""

    evidence_type: str = Field(..., description="event, alert, incident, indicator, anomaly, timeline")
    reference_id: str = Field(..., description="ID or value of evidence item")
    description: Optional[str] = Field(None, max_length=500)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class InvestigationEvidenceResponse(BaseModel):
    """API response schema for linked investigation evidence."""

    id: int
    investigation_id: int
    evidence_type: str
    reference_id: str
    description: Optional[str] = None
    created_by_user_id: Optional[int] = None
    evidence_metadata: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class InvestigationSessionResponse(BaseModel):
    """API response schema for an investigation session."""

    id: int
    title: str
    description: Optional[str] = None
    created_by_user_id: Optional[int] = None
    status: str
    query_definition: Dict[str, Any]
    notes: List[Dict[str, Any]] = Field(default_factory=list)
    evidence_items: List[InvestigationEvidenceResponse] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ExportHuntRequest(BaseModel):
    """Payload to export hunt search results."""

    events: List[Dict[str, Any]] = Field(default_factory=list)
    format: str = Field("csv", description="Export format: 'csv' or 'json'")


class HuntAIAnalysisRequest(BaseModel):
    """Payload to request AI threat hunt analysis."""

    events: List[Dict[str, Any]] = Field(default_factory=list)
    notes: Optional[str] = None
