from pydantic import BaseModel, Field, ConfigDict
from typing import Optional, List, Dict, Any
from datetime import datetime


class TimeRangeFilter(BaseModel):
    """Filter parameters for time range filtering."""

    time_range: str = Field("last_24_hours", description="Time range preset or 'custom'")
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None


class GlobalFilterParams(BaseModel):
    """Global dashboard query filter parameters."""

    severity: Optional[str] = None
    incident_status: Optional[str] = None
    incident_type: Optional[str] = None
    source: Optional[str] = None
    event_category: Optional[str] = None
    assigned_to: Optional[str] = None


class DashboardSummaryResponse(BaseModel):
    """Master Dashboard Summary KPI metrics response."""

    time_range: Dict[str, str]
    total_events: int
    total_alerts: int
    total_incidents: int
    open_incidents: int
    critical_incidents: int
    high_incidents: int
    ml_anomalies: int
    threat_matches: int
    response_plans: int
    completed_response_actions: int
    mttd_seconds: Optional[float] = None
    mttr_seconds: Optional[float] = None
    false_positive_rate: float = 0.0

    model_config = ConfigDict(from_attributes=True)


class IncidentAnalyticsResponse(BaseModel):
    """Incident analytics breakdown response."""

    total: int
    by_severity: Dict[str, int]
    by_status: Dict[str, int]
    by_type: Dict[str, int]
    by_priority: Dict[str, int]
    by_assignee: Dict[str, int]

    model_config = ConfigDict(from_attributes=True)


class TrendPoint(BaseModel):
    """Time-series bucket data point."""

    timestamp: datetime
    count: int
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0


class IncidentTrendResponse(BaseModel):
    """Incident time-series trend response."""

    bucket_unit: str  # minute, hour, day
    data: List[TrendPoint]


class AlertAnalyticsResponse(BaseModel):
    """Rule threat detection alerts analytics response."""

    total: int
    by_rule: Dict[str, int]
    by_severity: Dict[str, int]
    by_status: Dict[str, int]
    top_rules: List[Dict[str, Any]]


class EventAnalyticsResponse(BaseModel):
    """Processed security events analytics response."""

    total_events: int
    by_category: Dict[str, int]
    by_subcategory: Dict[str, int]
    by_status: Dict[str, int]
    by_source: Dict[str, int]


class MLAnalyticsResponse(BaseModel):
    """ML anomaly detection analytics response."""

    total_predictions: int
    anomalies: int
    normal: int
    high_anomaly_count: int
    average_anomaly_score: float
    top_anomaly_categories: List[Dict[str, Any]] = Field(default_factory=list)


class ThreatIntelAnalyticsResponse(BaseModel):
    """Threat intelligence analytics response."""

    total_indicators: int
    malicious: int
    suspicious: int
    unknown: int
    benign: int
    provider_distribution: Dict[str, int]
    top_matched_indicators: List[Dict[str, Any]] = Field(default_factory=list)


class ResponseAnalyticsResponse(BaseModel):
    """SOAR response & execution analytics response."""

    total_response_plans: int
    pending_approval: int
    approved: int
    completed: int
    failed: int
    rejected: int
    cancelled: int
    action_success_rate: float


class SOCHealthResponse(BaseModel):
    """SOC Assistant Component Health Status response."""

    database: str
    log_ingestion: str
    processing: str
    detection: str
    ml: str
    llm: str
    rag: str
    threat_intelligence: str
    response_engine: str


class RecentIncidentItem(BaseModel):
    """Summary representation for recent incident table."""

    incident_id: int
    case_number: Optional[str] = None
    title: str
    severity: str
    priority: str
    status: str
    confidence: float
    assigned_to: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class RecentAlertItem(BaseModel):
    """Summary representation for recent alert table."""

    alert_id: int
    title: str
    severity: str
    rule_id: str
    status: str
    created_at: datetime


class TopSourceIPItem(BaseModel):
    """Top source IP analytics item."""

    source_ip: str
    event_count: int
    incident_count: int


class TopUserItem(BaseModel):
    """Top username analytics item."""

    username: str
    event_count: int
    failed_login_count: int
    incident_count: int


class TopIndicatorItem(BaseModel):
    """Top indicator analytics item."""

    indicator_value: str
    indicator_type: str
    match_count: int
    reputation: str
    incident_count: int


class DetectionFunnelResponse(BaseModel):
    """Detection Pipeline Funnel metrics response."""

    events_count: int
    alerts_count: int
    incidents_count: int
    confirmed_incidents_count: int


class DashboardReportCreate(BaseModel):
    """Payload to create a historical report snapshot."""

    title: Optional[str] = Field(None, description="Optional custom report title")
    time_range: str = Field("last_24_hours", description="Time range preset or custom")
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None


class DashboardReportResponse(BaseModel):
    """API response schema for a DashboardReport snapshot."""

    id: int
    title: str
    start_time: datetime
    end_time: datetime
    generated_by: str
    report_data: Dict[str, Any]
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
