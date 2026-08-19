from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from typing import List, Optional, Dict, Any
from datetime import datetime

from app.core.database import get_db
from app.schemas.dashboard import (
    DashboardSummaryResponse,
    IncidentAnalyticsResponse,
    IncidentTrendResponse,
    AlertAnalyticsResponse,
    EventAnalyticsResponse,
    MLAnalyticsResponse,
    ThreatIntelAnalyticsResponse,
    ResponseAnalyticsResponse,
    SOCHealthResponse,
    RecentIncidentItem,
    RecentAlertItem,
    TopSourceIPItem,
    TopUserItem,
    TopIndicatorItem,
    DashboardReportCreate,
    DashboardReportResponse,
)
from app.services.dashboard.time_range_utils import parse_time_range
from app.services.dashboard.dashboard_service import DashboardService
from app.services.dashboard.incident_analytics import IncidentAnalytics
from app.services.dashboard.alert_analytics import AlertAnalytics
from app.services.dashboard.event_analytics import EventAnalytics
from app.services.dashboard.ml_analytics import MLAnalytics
from app.services.dashboard.threat_intel_analytics import ThreatIntelAnalytics
from app.services.dashboard.response_analytics import ResponseAnalytics
from app.services.dashboard.health_service import HealthService
from app.services.dashboard.report_service import ReportService

router = APIRouter()


@router.get("/summary", response_model=DashboardSummaryResponse)
def get_dashboard_summary(
    time_range: str = Query("last_24_hours", description="Time range preset"),
    start_time: Optional[datetime] = Query(None),
    end_time: Optional[datetime] = Query(None),
    severity: Optional[str] = Query(None),
    incident_status: Optional[str] = Query(None),
    incident_type: Optional[str] = Query(None),
    event_category: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    """Retrieve master dashboard summary KPI metrics."""
    global_filters = {
        "severity": severity,
        "incident_status": incident_status,
        "incident_type": incident_type,
        "event_category": event_category,
    }
    try:
        return DashboardService.get_dashboard_summary(db, time_range, start_time, end_time, global_filters)
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.get("/incidents", response_model=IncidentAnalyticsResponse)
def get_incident_analytics(
    time_range: str = Query("last_24_hours"),
    start_time: Optional[datetime] = Query(None),
    end_time: Optional[datetime] = Query(None),
    severity: Optional[str] = Query(None),
    incident_status: Optional[str] = Query(None),
    assigned_to: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    """Retrieve incident analytics breakdown by severity, status, type, priority, and assignee."""
    global_filters = {"severity": severity, "incident_status": incident_status, "assigned_to": assigned_to}
    try:
        start_dt, end_dt = parse_time_range(time_range, start_time, end_time)
        return IncidentAnalytics.get_incident_analytics(db, start_dt, end_dt, global_filters)
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.get("/incidents/trend", response_model=IncidentTrendResponse)
def get_incident_trend(
    time_range: str = Query("last_24_hours"),
    start_time: Optional[datetime] = Query(None),
    end_time: Optional[datetime] = Query(None),
    severity: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    """Retrieve time-series bucketed incident trend data."""
    try:
        start_dt, end_dt = parse_time_range(time_range, start_time, end_time)
        return IncidentAnalytics.get_incident_trend(db, start_dt, end_dt, severity)
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.get("/alerts", response_model=AlertAnalyticsResponse)
def get_alert_analytics(
    time_range: str = Query("last_24_hours"),
    start_time: Optional[datetime] = Query(None),
    end_time: Optional[datetime] = Query(None),
    severity: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    """Retrieve rule threat detection alerts breakdown."""
    try:
        start_dt, end_dt = parse_time_range(time_range, start_time, end_time)
        return AlertAnalytics.get_alert_analytics(db, start_dt, end_dt, {"severity": severity})
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.get("/events", response_model=EventAnalyticsResponse)
def get_event_analytics(
    time_range: str = Query("last_24_hours"),
    start_time: Optional[datetime] = Query(None),
    end_time: Optional[datetime] = Query(None),
    event_category: Optional[str] = Query(None),
    source: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    """Retrieve processed events breakdown."""
    try:
        start_dt, end_dt = parse_time_range(time_range, start_time, end_time)
        return EventAnalytics.get_event_analytics(db, start_dt, end_dt, {"event_category": event_category, "source": source})
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.get("/ml", response_model=MLAnalyticsResponse)
def get_ml_analytics(
    time_range: str = Query("last_24_hours"),
    start_time: Optional[datetime] = Query(None),
    end_time: Optional[datetime] = Query(None),
    db: Session = Depends(get_db),
):
    """Retrieve ML anomaly detection analytics metrics."""
    try:
        start_dt, end_dt = parse_time_range(time_range, start_time, end_time)
        return MLAnalytics.get_ml_analytics(db, start_dt, end_dt)
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.get("/threat-intelligence", response_model=ThreatIntelAnalyticsResponse)
def get_threat_intel_analytics(
    time_range: str = Query("last_24_hours"),
    start_time: Optional[datetime] = Query(None),
    end_time: Optional[datetime] = Query(None),
    db: Session = Depends(get_db),
):
    """Retrieve threat intelligence analytics metrics."""
    try:
        start_dt, end_dt = parse_time_range(time_range, start_time, end_time)
        return ThreatIntelAnalytics.get_threat_intel_analytics(db, start_dt, end_dt)
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.get("/response", response_model=ResponseAnalyticsResponse)
def get_response_analytics(
    time_range: str = Query("last_24_hours"),
    start_time: Optional[datetime] = Query(None),
    end_time: Optional[datetime] = Query(None),
    db: Session = Depends(get_db),
):
    """Retrieve SOAR response plan & execution analytics metrics."""
    try:
        start_dt, end_dt = parse_time_range(time_range, start_time, end_time)
        return ResponseAnalytics.get_response_analytics(db, start_dt, end_dt)
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.get("/health", response_model=SOCHealthResponse)
def get_soc_health(
    db: Session = Depends(get_db),
):
    """Retrieve non-destructive component health status across SOC Assistant engine modules."""
    return HealthService.check_soc_health(db)


@router.get("/recent-incidents", response_model=List[RecentIncidentItem])
def get_recent_incidents(
    limit: int = Query(10, ge=1, le=50),
    db: Session = Depends(get_db),
):
    """Retrieve recent incidents list for the dashboard recent incidents table."""
    return DashboardService.get_recent_incidents(db, limit)


@router.get("/recent-alerts", response_model=List[RecentAlertItem])
def get_recent_alerts(
    limit: int = Query(10, ge=1, le=50),
    db: Session = Depends(get_db),
):
    """Retrieve recent rule detection alerts for the dashboard table."""
    return AlertAnalytics.get_recent_alerts(db, limit)


@router.get("/top-source-ips", response_model=List[TopSourceIPItem])
def get_top_source_ips(
    time_range: str = Query("last_24_hours"),
    limit: int = Query(10, ge=1, le=50),
    db: Session = Depends(get_db),
):
    """Retrieve most frequently observed source IPs in selected time range."""
    start_dt, end_dt = parse_time_range(time_range)
    return EventAnalytics.get_top_source_ips(db, start_dt, end_dt, limit)


@router.get("/top-users", response_model=List[TopUserItem])
def get_top_users(
    time_range: str = Query("last_24_hours"),
    limit: int = Query(10, ge=1, le=50),
    db: Session = Depends(get_db),
):
    """Retrieve most active usernames observed in selected time range."""
    start_dt, end_dt = parse_time_range(time_range)
    return EventAnalytics.get_top_users(db, start_dt, end_dt, limit)


@router.get("/top-indicators", response_model=List[TopIndicatorItem])
def get_top_indicators(
    time_range: str = Query("last_24_hours"),
    limit: int = Query(10, ge=1, le=50),
    db: Session = Depends(get_db),
):
    """Retrieve top matched threat intelligence indicators."""
    start_dt, end_dt = parse_time_range(time_range)
    return ThreatIntelAnalytics.get_top_indicators(db, start_dt, end_dt, limit)


@router.get("/report", response_model=Dict[str, Any])
def generate_security_report(
    time_range: str = Query("last_24_hours"),
    start_time: Optional[datetime] = Query(None),
    end_time: Optional[datetime] = Query(None),
    db: Session = Depends(get_db),
):
    """Generate live security operations report dictionary."""
    try:
        return ReportService.generate_security_report(db, time_range, start_time, end_time)
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.post("/report/snapshot", response_model=DashboardReportResponse, status_code=status.HTTP_201_CREATED)
def create_report_snapshot(
    payload: DashboardReportCreate,
    db: Session = Depends(get_db),
):
    """Generate and store an immutable historical security report snapshot."""
    try:
        snapshot = ReportService.create_report_snapshot(
            db,
            title=payload.title,
            time_range=payload.time_range,
            start_time=payload.start_time,
            end_time=payload.end_time,
            generated_by="analyst_001",
        )
        return snapshot
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.get("/reports", response_model=List[DashboardReportResponse])
def list_reports(
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    """Retrieve list of historical report snapshots."""
    return ReportService.list_reports(db, limit)


@router.get("/reports/{report_id}", response_model=DashboardReportResponse)
def get_report_by_id(
    report_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve details for a single historical report snapshot."""
    report = ReportService.get_report_by_id(db, report_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Dashboard report snapshot with ID {report_id} was not found.")
    return report
