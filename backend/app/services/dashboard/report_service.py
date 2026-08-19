from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session
from sqlalchemy import desc
from datetime import datetime, timezone

from app.models.dashboard_report import DashboardReport
from app.services.dashboard.time_range_utils import parse_time_range
from app.services.dashboard.dashboard_service import DashboardService
from app.services.dashboard.incident_analytics import IncidentAnalytics
from app.services.dashboard.alert_analytics import AlertAnalytics
from app.services.dashboard.event_analytics import EventAnalytics
from app.services.dashboard.ml_analytics import MLAnalytics
from app.services.dashboard.threat_intel_analytics import ThreatIntelAnalytics
from app.services.dashboard.response_analytics import ResponseAnalytics
from app.services.dashboard.metrics_calculator import MetricsCalculator


def utc_now():
    return datetime.now(timezone.utc)


class ReportService:
    """Service handling security report generation, frozen historical snapshot creation, and historical report retrieval."""

    @classmethod
    def generate_security_report(
        cls,
        db: Session,
        time_range: str = "last_24_hours",
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Generate comprehensive live security operations report dictionary."""
        start_dt, end_dt = parse_time_range(time_range, start_time, end_time)

        summary = DashboardService.get_dashboard_summary(db, time_range, start_time, end_time)
        incidents = IncidentAnalytics.get_incident_analytics(db, start_dt, end_dt)
        alerts = AlertAnalytics.get_alert_analytics(db, start_dt, end_dt)
        events = EventAnalytics.get_event_analytics(db, start_dt, end_dt)
        ml = MLAnalytics.get_ml_analytics(db, start_dt, end_dt)
        threat_intel = ThreatIntelAnalytics.get_threat_intel_analytics(db, start_dt, end_dt)
        response = ResponseAnalytics.get_response_analytics(db, start_dt, end_dt)
        funnel = MetricsCalculator.get_detection_funnel(db, start_dt, end_dt)
        top_ips = EventAnalytics.get_top_source_ips(db, start_dt, end_dt, limit=10)
        top_users = EventAnalytics.get_top_users(db, start_dt, end_dt, limit=10)
        top_indicators = ThreatIntelAnalytics.get_top_indicators(db, start_dt, end_dt, limit=10)

        return {
            "title": f"Security Operations Report ({time_range})",
            "time_range": {
                "preset": time_range,
                "start": start_dt.isoformat(),
                "end": end_dt.isoformat(),
            },
            "summary_metrics": summary,
            "incident_analytics": incidents,
            "alert_analytics": alerts,
            "event_analytics": events,
            "ml_analytics": ml,
            "threat_intelligence": threat_intel,
            "response_soar": response,
            "detection_funnel": funnel,
            "top_source_ips": top_ips,
            "top_users": top_users,
            "top_indicators": top_indicators,
            "generated_at": utc_now().isoformat(),
        }

    @classmethod
    def create_report_snapshot(
        cls,
        db: Session,
        title: Optional[str] = None,
        time_range: str = "last_24_hours",
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        generated_by: str = "analyst_001",
    ) -> DashboardReport:
        """Generate and save an immutable historical report snapshot."""
        start_dt, end_dt = parse_time_range(time_range, start_time, end_time)
        report_data = cls.generate_security_report(db, time_range, start_time, end_time)

        report_title = title or f"Security Report Snapshot — {time_range.replace('_', ' ').title()}"

        snapshot = DashboardReport(
            title=report_title,
            start_time=start_dt,
            end_time=end_dt,
            generated_by=generated_by,
            report_data=report_data,
            created_at=utc_now(),
        )
        db.add(snapshot)
        db.commit()
        db.refresh(snapshot)
        return snapshot

    @staticmethod
    def list_reports(db: Session, limit: int = 50) -> List[DashboardReport]:
        """Retrieve historical report snapshot list."""
        return (
            db.query(DashboardReport)
            .order_by(desc(DashboardReport.created_at))
            .limit(limit)
            .all()
        )

    @staticmethod
    def get_report_by_id(db: Session, report_id: int) -> Optional[DashboardReport]:
        """Retrieve single historical report snapshot by ID."""
        return db.query(DashboardReport).filter(DashboardReport.id == report_id).first()
