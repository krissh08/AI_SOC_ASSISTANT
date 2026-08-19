from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session
from typing import Optional, List, Dict, Any

from app.core.database import get_db
from app.models.user import User
from app.api.v1.dependencies import require_permission
from app.schemas.analytics import (
    AnalyticsOverviewResponse,
    RiskScoreResponse,
    ExecutiveOverviewResponse,
    ExecutiveAISummaryRequest,
    ExecutiveAISummaryResponse,
)
from app.services.analytics.analytics_service import AnalyticsService
from app.services.analytics.risk_service import RiskService
from app.services.analytics.executive_service import ExecutiveService
from app.services.analytics.trend_service import TrendService

router = APIRouter()


@router.get("/overview", response_model=AnalyticsOverviewResponse)
def get_analytics_overview(
    time_range: str = Query("7d", description="Time period filter: 24h, 7d, 30d, 90d"),
    current_user: User = Depends(require_permission("analytics.read")),
    db: Session = Depends(get_db),
):
    """Retrieve operational SOC analytics overview."""
    return AnalyticsService.get_operational_overview(db, time_range=time_range)


@router.get("/events/trends")
def get_event_trends(
    time_range: str = Query("7d", description="Time period filter: 24h, 7d, 30d, 90d"),
    current_user: User = Depends(require_permission("analytics.read")),
    db: Session = Depends(get_db),
):
    """Retrieve time-bucketed event trends."""
    overview = AnalyticsService.get_operational_overview(db, time_range=time_range)
    return {"time_range": time_range, "event_trend": overview["event_trend"], "total_events": overview["total_events"]}


@router.get("/alerts/trends")
def get_alert_trends(
    time_range: str = Query("7d", description="Time period filter: 24h, 7d, 30d, 90d"),
    current_user: User = Depends(require_permission("analytics.read")),
    db: Session = Depends(get_db),
):
    """Retrieve alert trends by severity and category."""
    overview = AnalyticsService.get_operational_overview(db, time_range=time_range)
    return {"time_range": time_range, "alert_trend": overview["alert_trend"], "total_alerts": overview["total_alerts"]}


@router.get("/incidents/trends")
def get_incident_trends(
    time_range: str = Query("7d", description="Time period filter: 24h, 7d, 30d, 90d"),
    current_user: User = Depends(require_permission("analytics.read")),
    db: Session = Depends(get_db),
):
    """Retrieve incident creation and resolution trends."""
    overview = AnalyticsService.get_operational_overview(db, time_range=time_range)
    return {
        "time_range": time_range,
        "incident_trend": overview["incident_trend"],
        "total_incidents": overview["total_incidents"],
        "open_incidents": overview["open_incidents"],
        "critical_incidents": overview["critical_incidents"],
        "mttr_hours": overview["mttr_hours"],
    }


@router.get("/risk-score", response_model=RiskScoreResponse)
def get_security_risk_score(
    time_range: str = Query("7d", description="Time period filter"),
    current_user: User = Depends(require_permission("analytics.read")),
    db: Session = Depends(get_db),
):
    """Retrieve deterministic Observed Security Risk Score and factor breakdown."""
    start_dt, end_dt, _, _ = TrendService.get_period_date_ranges(time_range)
    return RiskService.calculate_observed_risk_score(db, start_dt, end_dt)


# -------------------------------------------------------------
# Executive Intelligence Endpoints
# -------------------------------------------------------------
@router.get("/executive", response_model=ExecutiveOverviewResponse)
def get_executive_overview(
    time_range: str = Query("7d", description="Time period filter: 24h, 7d, 30d, 90d"),
    current_user: User = Depends(require_permission("executive.read")),
    db: Session = Depends(get_db),
):
    """Retrieve concise business-level executive overview for C-suite."""
    return ExecutiveService.get_executive_overview(db, time_range=time_range)


@router.post("/executive/summary", response_model=ExecutiveAISummaryResponse)
def generate_executive_ai_summary(
    payload: ExecutiveAISummaryRequest,
    current_user: User = Depends(require_permission("executive.ai_summary")),
    db: Session = Depends(get_db),
):
    """Generate structured AI-assisted executive briefing based on evidence metrics."""
    return ExecutiveService.generate_executive_ai_summary(db, time_range=payload.time_range or "7d")


@router.get("/executive/export")
def export_executive_report(
    time_range: str = Query("7d", description="Time period filter"),
    format: str = Query("json", description="Export format: json or text"),
    current_user: User = Depends(require_permission("executive.export")),
    db: Session = Depends(get_db),
):
    """Export Executive Security Intelligence Report."""
    exported_content = ExecutiveService.export_executive_report(db, time_range=time_range, export_format=format)
    media_type = "application/json" if format.lower() == "json" else "text/plain"
    filename = f"executive_security_report_{time_range}.{format.lower()}"
    return Response(
        content=exported_content,
        media_type=media_type,
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )
