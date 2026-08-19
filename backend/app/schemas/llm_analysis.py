from pydantic import BaseModel, Field, ConfigDict
from typing import Optional, List, Dict, Any
from datetime import datetime


class AttackSequenceItem(BaseModel):
    """Schema representing a step in the evidence-backed attack sequence."""

    timestamp: str = Field(..., description="Timestamp or chronological indicator of event")
    event: str = Field(..., description="Description of event or phase")
    evidence_type: str = Field(..., description="processed_event, security_alert, ml_anomaly, analyst_note")
    reference_id: Optional[int] = Field(None, description="Database ID of supporting evidence item")


class KeyEvidenceItem(BaseModel):
    """Schema representing an evidence-grounded claim."""

    claim: str = Field(..., description="Specific security claim or finding")
    evidence_type: str = Field(..., description="processed_event, security_alert, ml_anomaly, analyst_note")
    reference_id: Optional[int] = Field(None, description="Database ID of supporting evidence item")


class StructuredLLMResponse(BaseModel):
    """Pydantic schema for validating structured JSON responses from LLM providers."""

    summary: str = Field(..., min_length=1, description="Brief explanation of observed events based only on evidence")
    incident_assessment: str = Field(..., min_length=1, description="Explanation of incident significance and threat context")
    attack_sequence: List[AttackSequenceItem] = Field(default_factory=list, description="Chronological sequence of events")
    key_evidence: List[KeyEvidenceItem] = Field(default_factory=list, description="Evidence-backed claims with reference IDs")
    uncertainties: List[str] = Field(default_factory=list, description="Explicitly identified missing telemetry or ambiguities")
    recommended_investigation: List[str] = Field(default_factory=list, description="Non-autonomous next steps for SOC analyst")
    model_assessment_confidence: Optional[float] = Field(None, ge=0.0, le=1.0, description="Model's internal confidence assessment")


class LLMAnalyzeRequest(BaseModel):
    """Request payload to trigger LLM security analysis for an incident."""

    analysis_type: Optional[str] = Field("security_analysis", description="incident_summary, security_analysis, investigation_guidance")


class LLMAnalysisResponse(BaseModel):
    """Full API response schema for an LLMAnalysis record."""

    id: int
    incident_id: int
    analysis_type: str
    model_provider: str
    model_name: str
    prompt_version: str
    status: str
    summary: Optional[str] = None
    incident_assessment: Optional[str] = None
    attack_sequence: List[Dict[str, Any]] = Field(default_factory=list)
    key_evidence: List[Dict[str, Any]] = Field(default_factory=list)
    uncertainties: List[str] = Field(default_factory=list)
    recommended_investigation: List[str] = Field(default_factory=list)
    confidence: Optional[float] = None
    raw_response: Optional[str] = None
    error_message: Optional[str] = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class LLMAnalysisSummaryResponse(BaseModel):
    """Brief history summary item schema for an LLMAnalysis record."""

    id: int
    incident_id: int
    analysis_type: str
    model_provider: str
    model_name: str
    prompt_version: str
    status: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
