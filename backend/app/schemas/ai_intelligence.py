from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from datetime import datetime


class EvidenceItem(BaseModel):
    """Evidence item reference payload."""

    type: str
    id: Any
    reason: str


class AlertTriageResponse(BaseModel):
    """Response schema for AI Alert Triage endpoint."""

    analysis_id: Optional[int] = None
    alert_id: int
    classification: str  # benign, suspicious, likely_malicious, unknown
    ai_priority: str  # low, medium, high, critical
    existing_priority: str
    confidence: float
    summary: str
    key_evidence: List[Dict[str, Any]] = Field(default_factory=list)
    reasoning_factors: List[str] = Field(default_factory=list)
    recommended_next_steps: List[str] = Field(default_factory=list)


class IncidentIntelligenceResponse(BaseModel):
    """Response schema for Incident Intelligence endpoint."""

    analysis_id: Optional[int] = None
    incident_id: int
    executive_summary: str
    technical_summary: str
    attack_stage: str
    affected_entities: Dict[str, Any] = Field(default_factory=dict)
    key_evidence: List[Dict[str, Any]] = Field(default_factory=list)
    risk_assessment: str
    recommended_actions: List[str] = Field(default_factory=list)
    confidence: float


class NarrativeItem(BaseModel):
    """Chronological timeline narrative item."""

    timestamp: str
    event: str
    evidence_ids: List[str] = Field(default_factory=list)


class AttackNarrativeResponse(BaseModel):
    """Response schema for Attack Narrative endpoint."""

    analysis_id: Optional[int] = None
    incident_id: int
    narrative: str
    timeline: List[NarrativeItem] = Field(default_factory=list)
    confidence: float


class RiskExplanationResponse(BaseModel):
    """Response schema for Risk Explanation endpoint."""

    analysis_id: Optional[int] = None
    incident_id: int
    score: int
    level: str
    explanation: str
    contributing_factors: List[Dict[str, Any]] = Field(default_factory=list)
    risk_reduction_steps: List[str] = Field(default_factory=list)


class RecommendationItem(BaseModel):
    """Action recommendation item."""

    category: str
    action_type: str
    action: str
    target: str
    priority: str
    reason: str
    evidence_ids: List[str] = Field(default_factory=list)
    requires_approval: bool = True


class RecommendationResponse(BaseModel):
    """Response schema for Recommendations endpoint."""

    analysis_id: Optional[int] = None
    incident_id: int
    recommendations: List[RecommendationItem] = Field(default_factory=list)


class AIFeedbackRequest(BaseModel):
    """Payload to submit analyst feedback on AI analysis."""

    analysis_id: int
    rating: str  # helpful, not_helpful, incorrect
    comment: Optional[str] = None


class AIFeedbackResponse(BaseModel):
    """Response schema for AI Feedback submission."""

    id: int
    analysis_id: int
    rating: str
    comment: Optional[str] = None
    created_at: datetime


class AIAnalysisRecordResponse(BaseModel):
    """Response schema for historical AI analysis record."""

    id: int
    analysis_type: str
    target_type: str
    target_id: int
    model_provider: str
    model_name: str
    confidence: float
    result: Dict[str, Any]
    created_at: datetime
