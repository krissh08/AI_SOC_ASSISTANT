from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any


class TrendPoint(BaseModel):
    """Time-bucketed trend point."""

    bucket: str
    count: int


class TrendChange(BaseModel):
    """Percentage change trend metric."""

    change_percent: float
    direction: str
    formatted: str


class RiskFactor(BaseModel):
    """Factor contribution to Observed Security Risk Score."""

    factor: str
    title: str
    count: int
    contribution: float
    max_points: float


class RiskScoreResponse(BaseModel):
    """API response schema for Observed Security Risk Score."""

    score: int
    level: str
    factors: List[RiskFactor] = Field(default_factory=list)


class AnalyticsOverviewResponse(BaseModel):
    """API response schema for operational SOC analytics overview."""

    time_range: str
    total_events: int
    total_alerts: int
    total_incidents: int
    open_incidents: int
    critical_incidents: int
    ml_anomalies: int
    threat_intel_matches: int
    response_actions: int
    event_trend: Dict[str, Any]
    alert_trend: Dict[str, Any]
    incident_trend: Dict[str, Any]
    mttd_minutes: float
    mttr_hours: float
    alert_to_incident_rate: float
    false_positive_rate: float
    response_success_rate: float
    security_risk_score: int
    risk_level: str
    risk_factors: List[Dict[str, Any]] = Field(default_factory=list)
    top_categories: List[Dict[str, Any]] = Field(default_factory=list)
    top_users: List[Dict[str, Any]] = Field(default_factory=list)
    top_source_ips: List[Dict[str, Any]] = Field(default_factory=list)
    top_hosts: List[Dict[str, Any]] = Field(default_factory=list)
    heatmap: List[Dict[str, Any]] = Field(default_factory=list)


class ExecutiveOverviewResponse(BaseModel):
    """API response schema for C-suite Executive Overview."""

    time_range: str
    security_risk_score: int
    risk_level: str
    risk_factors: List[Dict[str, Any]] = Field(default_factory=list)
    critical_incidents: int
    open_incidents: int
    incident_trend: Dict[str, Any]
    alert_trend: Dict[str, Any]
    mttd_minutes: float
    mttr_hours: float
    threat_intel_matches: int
    top_risks: List[str] = Field(default_factory=list)
    priority_actions: List[str] = Field(default_factory=list)


class ExecutiveAISummaryRequest(BaseModel):
    """Payload to request AI executive briefing."""

    time_range: Optional[str] = "7d"


class ExecutiveAISummaryResponse(BaseModel):
    """API response schema for AI executive briefing."""

    executive_summary: str
    key_risks: List[str] = Field(default_factory=list)
    positive_signals: List[str] = Field(default_factory=list)
    priority_actions: List[str] = Field(default_factory=list)
    confidence: float
    evidence: Dict[str, Any] = Field(default_factory=dict)
