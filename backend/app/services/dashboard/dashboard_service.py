from typing import Dict, Any, List
from sqlalchemy.orm import Session
from sqlalchemy import desc
from datetime import datetime

from app.models.security_log import SecurityLog
from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.security_alert import SecurityAlert
from app.models.security_incident import SecurityIncident
from app.models.ml_anomaly_result import MLAnomalyResult
from app.models.threat_indicator import ThreatIndicator
from app.models.response_plan import ResponsePlan
from app.models.response_execution import ResponseExecution

from app.services.dashboard.time_range_utils import parse_time_range
from app.services.dashboard.incident_analytics import IncidentAnalytics
from app.services.dashboard.alert_analytics import AlertAnalytics
from app.services.dashboard.event_analytics import EventAnalytics
from app.services.dashboard.ml_analytics import MLAnalytics
from app.services.dashboard.threat_intel_analytics import ThreatIntelAnalytics
from app.services.dashboard.response_analytics import ResponseAnalytics
from app.services.dashboard.health_service import HealthService
from app.services.dashboard.metrics_calculator import MetricsCalculator


class DashboardService:
    """Master SOC Dashboard Service aggregating analytics across all system components."""

    @classmethod
    def get_dashboard_summary(
        cls,
        db: Session,
        time_range: str = "last_24_hours",
        start_time: datetime = None,
        end_time: datetime = None,
        global_filters: Dict[str, Any] = None,
    ) -> Dict[str, Any]:
        """Aggregate master dashboard KPI summary metrics."""
        start_dt, end_dt = parse_time_range(time_range, start_time, end_time)

        # 1. Total events
        events_query = db.query(ProcessedSecurityEvent).filter(ProcessedSecurityEvent.created_at >= start_dt).filter(ProcessedSecurityEvent.created_at <= end_dt)
        if global_filters and global_filters.get("event_category"):
            events_query = events_query.filter(ProcessedSecurityEvent.event_category == global_filters["event_category"].lower())
        total_events = events_query.count()

        # 2. Total alerts
        alerts_query = db.query(SecurityAlert).filter(SecurityAlert.created_at >= start_dt).filter(SecurityAlert.created_at <= end_dt)
        if global_filters and global_filters.get("severity"):
            alerts_query = alerts_query.filter(SecurityAlert.severity == global_filters["severity"].lower())
        total_alerts = alerts_query.count()

        # 3. Incidents metrics
        inc_query = db.query(SecurityIncident).filter(SecurityIncident.created_at >= start_dt).filter(SecurityIncident.created_at <= end_dt)
        if global_filters:
            if global_filters.get("severity"):
                inc_query = inc_query.filter(SecurityIncident.severity == global_filters["severity"].lower())
            if global_filters.get("incident_status"):
                inc_query = inc_query.filter(SecurityIncident.status == global_filters["incident_status"].lower())
            if global_filters.get("incident_type"):
                inc_query = inc_query.filter(SecurityIncident.incident_type == global_filters["incident_type"].lower())

        incidents = inc_query.all()
        total_incidents = len(incidents)
        open_incidents = sum(1 for i in incidents if i.status in {"new", "open", "acknowledged", "investigating"})
        critical_incidents = sum(1 for i in incidents if (i.severity or "").lower() == "critical")
        high_incidents = sum(1 for i in incidents if (i.severity or "").lower() == "high")

        # 4. ML Anomalies
        ml_anomalies = (
            db.query(MLAnomalyResult)
            .filter(MLAnomalyResult.created_at >= start_dt)
            .filter(MLAnomalyResult.created_at <= end_dt)
            .filter(MLAnomalyResult.prediction == "anomalous")
            .count()
        )

        # 5. Threat matches
        threat_matches = (
            db.query(ThreatIndicator)
            .filter(ThreatIndicator.created_at >= start_dt)
            .filter(ThreatIndicator.created_at <= end_dt)
            .filter(ThreatIndicator.reputation.in_(["malicious", "suspicious"]))
            .count()
        )

        # 6. Response plans & executed actions
        response_plans = (
            db.query(ResponsePlan)
            .filter(ResponsePlan.created_at >= start_dt)
            .filter(ResponsePlan.created_at <= end_dt)
            .count()
        )
        completed_actions = (
            db.query(ResponseExecution)
            .filter(ResponseExecution.started_at >= start_dt)
            .filter(ResponseExecution.started_at <= end_dt)
            .filter(ResponseExecution.status == "completed")
            .count()
        )

        # 7. MTTD, MTTR & False-Positive Rate
        mttd = MetricsCalculator.calculate_mttd(db, start_dt, end_dt)
        mttr = MetricsCalculator.calculate_mttr(db, start_dt, end_dt)
        fp_rate = MetricsCalculator.calculate_false_positive_rate(db, start_dt, end_dt)

        return {
            "time_range": {
                "preset": time_range,
                "start": start_dt.isoformat(),
                "end": end_dt.isoformat(),
            },
            "total_events": total_events,
            "total_alerts": total_alerts,
            "total_incidents": total_incidents,
            "open_incidents": open_incidents,
            "critical_incidents": critical_incidents,
            "high_incidents": high_incidents,
            "ml_anomalies": ml_anomalies,
            "threat_matches": threat_matches,
            "response_plans": response_plans,
            "completed_response_actions": completed_actions,
            "mttd_seconds": mttd,
            "mttr_seconds": mttr,
            "false_positive_rate": fp_rate,
        }

    @staticmethod
    def get_recent_incidents(db: Session, limit: int = 10) -> List[Dict[str, Any]]:
        """Retrieve latest incidents for the dashboard recent incidents table."""
        incidents = (
            db.query(SecurityIncident)
            .order_by(desc(SecurityIncident.created_at))
            .limit(limit)
            .all()
        )
        return [
            {
                "incident_id": inc.id,
                "case_number": f"CASE-{inc.id:04d}",
                "title": inc.title,
                "severity": inc.severity,
                "priority": inc.priority,
                "status": inc.status,
                "confidence": inc.confidence,
                "assigned_to": inc.assigned_to,
                "created_at": inc.created_at,
                "updated_at": inc.updated_at,
            }
            for inc in incidents
        ]
