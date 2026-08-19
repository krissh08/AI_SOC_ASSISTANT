from pydantic import BaseModel, Field, ConfigDict
from typing import Optional, Dict, Any, List
from datetime import datetime

from app.schemas.security_incident import SecurityIncidentResponse, SecurityIncidentDetailResponse


class IncidentAssignmentUpdate(BaseModel):
    """Payload to assign an analyst to an incident."""

    assigned_to: str = Field(..., description="Analyst identifier, e.g. analyst_001")


class IncidentPriorityUpdate(BaseModel):
    """Payload to update incident priority."""

    priority: str = Field(..., description="Target priority: low, medium, high, urgent")


class IncidentNoteCreate(BaseModel):
    """Payload to create an investigation note."""

    note_type: str = Field("analysis", description="Type of note: observation, analysis, action, decision, general")
    content: str = Field(..., min_length=1, description="Content of the investigation note")
    author: Optional[str] = Field("analyst_001", description="Author analyst identifier")


class IncidentNoteResponse(BaseModel):
    """API response schema for an IncidentNote."""

    id: int
    incident_id: int
    author: str
    note_type: str
    content: str
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class InvestigationActionCreate(BaseModel):
    """Payload to record an analyst investigation action."""

    action_type: str = Field(..., description="Action type: reviewed_logs, reviewed_alert, checked_user_activity, etc.")
    description: str = Field(..., min_length=1, description="Description of performed action")
    result: Optional[str] = Field(None, description="Outcome or findings of action")
    performed_by: Optional[str] = Field("analyst_001", description="Analyst identifier")


class InvestigationActionResponse(BaseModel):
    """API response schema for an InvestigationAction."""

    id: int
    incident_id: int
    performed_by: str
    action_type: str
    description: str
    result: Optional[str] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class IncidentEvidenceCreate(BaseModel):
    """Payload to attach an evidence reference to an incident."""

    evidence_type: str = Field(..., description="processed_event, security_alert, ml_anomaly, log_record, analyst_note, external_reference")
    reference_id: Optional[int] = Field(None, description="Internal DB ID of referenced item")
    description: str = Field(..., min_length=1, description="Analyst description of evidence relevance")
    importance: str = Field("supporting", description="supporting, key, contextual")
    added_by: Optional[str] = Field("analyst_001", description="Analyst identifier")


class IncidentEvidenceResponse(BaseModel):
    """API response schema for an IncidentEvidence reference."""

    id: int
    incident_id: int
    evidence_type: str
    reference_id: Optional[int] = None
    description: str
    importance: str
    added_by: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class IncidentAuditLogResponse(BaseModel):
    """API response schema for an IncidentAuditLog entry."""

    id: int
    incident_id: int
    actor: str
    action: str
    old_value: Optional[str] = None
    new_value: Optional[str] = None
    description: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class IncidentCaseCreate(BaseModel):
    """Payload to open an investigation case for an incident."""

    opened_by: Optional[str] = Field("analyst_001", description="Analyst identifier")
    assigned_to: Optional[str] = Field(None, description="Optional assigned analyst")
    priority: Optional[str] = Field("medium", description="Case priority: low, medium, high, urgent")
    summary: Optional[str] = Field(None, description="Case summary")


class IncidentCaseResponse(BaseModel):
    """API response schema for an IncidentCase."""

    id: int
    incident_id: int
    case_number: str
    opened_at: datetime
    opened_by: str
    assigned_to: Optional[str] = None
    priority: str
    status: str
    summary: str
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class IncidentResolutionUpdate(BaseModel):
    """Payload to record incident resolution or mark as false positive."""

    resolution_type: str = Field(..., description="confirmed_incident, false_positive, benign_activity, duplicate, insufficient_evidence, other")
    resolution_summary: str = Field(..., min_length=5, description="Analyst resolution explanation summary")


class IncidentSummaryResponse(BaseModel):
    """Executive incident summary view payload."""

    incident_id: int
    case_number: Optional[str] = None
    title: str
    severity: str
    priority: str
    status: str
    confidence: float
    assigned_to: Optional[str] = None
    event_count: int
    alert_count: int
    anomaly_count: int
    note_count: int
    evidence_count: int
    first_seen: datetime
    last_seen: datetime


class UnifiedTimelineItemResponse(BaseModel):
    """Unified chronological timeline item combining events, alerts, anomalies, notes, actions, and status updates."""

    timestamp: datetime
    type: str = Field(..., description="processed_event, security_alert, ml_anomaly, analyst_note, investigation_action, status_change")
    title: str
    summary: str
    reference_id: Optional[int] = None
    actor_or_source: Optional[str] = None
    details: Dict[str, Any] = Field(default_factory=dict)


class CaseDetailViewResponse(BaseModel):
    """Comprehensive analyst investigation view by case number or incident ID."""

    case: Optional[IncidentCaseResponse] = None
    incident: SecurityIncidentDetailResponse
    notes: List[IncidentNoteResponse] = Field(default_factory=list)
    actions: List[InvestigationActionResponse] = Field(default_factory=list)
    evidence: List[IncidentEvidenceResponse] = Field(default_factory=list)
    audit_logs: List[IncidentAuditLogResponse] = Field(default_factory=list)
    unified_timeline: List[UnifiedTimelineItemResponse] = Field(default_factory=list)
