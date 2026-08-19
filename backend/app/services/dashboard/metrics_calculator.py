from typing import Dict, Any, Optional
from sqlalchemy.orm import Session
from sqlalchemy import func
from datetime import datetime

from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.security_alert import SecurityAlert
from app.models.security_incident import SecurityIncident
from app.models.response_plan import ResponsePlan


class MetricsCalculator:
    """Calculator for security operations performance metrics (MTTD, MTTR, False Positive Rate, Detection Funnel)."""

    @staticmethod
    def calculate_mttd(db: Session, start_dt: datetime, end_dt: datetime) -> Optional[float]:
        """Calculate Mean Time To Detect (MTTD) in seconds.

        MTTD = avg(incident.created_at - earliest_event.timestamp)
        """
        incidents = (
            db.query(SecurityIncident)
            .filter(SecurityIncident.created_at >= start_dt)
            .filter(SecurityIncident.created_at <= end_dt)
            .all()
        )
        if not incidents:
            return None

        diffs = []
        for inc in incidents:
            if inc.first_seen and inc.created_at:
                st = inc.first_seen if inc.first_seen.tzinfo else inc.first_seen
                ct = inc.created_at if inc.created_at.tzinfo else inc.created_at
                delta = (ct - st).total_seconds()
                if delta >= 0:
                    diffs.append(delta)

        if not diffs:
            return None
        return round(sum(diffs) / len(diffs), 2)

    @staticmethod
    def calculate_mttr(db: Session, start_dt: datetime, end_dt: datetime) -> Optional[float]:
        """Calculate Mean Time To Respond (MTTR) in seconds.

        MTTR = avg(first_response_plan_created_at - incident.created_at)
        """
        plans = (
            db.query(ResponsePlan)
            .filter(ResponsePlan.created_at >= start_dt)
            .filter(ResponsePlan.created_at <= end_dt)
            .all()
        )
        if not plans:
            return None

        diffs = []
        for plan in plans:
            if plan.incident and plan.incident.created_at:
                ict = plan.incident.created_at
                pct = plan.created_at
                delta = (pct - ict).total_seconds()
                if delta >= 0:
                    diffs.append(delta)

        if not diffs:
            return None
        return round(sum(diffs) / len(diffs), 2)

    @staticmethod
    def calculate_false_positive_rate(db: Session, start_dt: datetime, end_dt: datetime) -> float:
        """Calculate False Positive Rate percentage safely.

        False Positive Rate = (false_positive_incidents / resolved_incidents) * 100
        """
        resolved_cnt = (
            db.query(SecurityIncident)
            .filter(SecurityIncident.created_at >= start_dt)
            .filter(SecurityIncident.created_at <= end_dt)
            .filter(SecurityIncident.status.in_(["resolved", "closed", "false_positive"]))
            .count()
        )

        if resolved_cnt == 0:
            return 0.0

        fp_cnt = (
            db.query(SecurityIncident)
            .filter(SecurityIncident.created_at >= start_dt)
            .filter(SecurityIncident.created_at <= end_dt)
            .filter(
                (SecurityIncident.status == "false_positive") |
                (SecurityIncident.resolution_type == "false_positive")
            )
            .count()
        )

        return round((fp_cnt / resolved_cnt) * 100.0, 2)

    @staticmethod
    def get_detection_funnel(db: Session, start_dt: datetime, end_dt: datetime) -> Dict[str, int]:
        """Return Detection Pipeline Funnel conversion metrics.

        Pipeline Funnel: Events -> Alerts -> Incidents -> Confirmed Incidents
        """
        events_cnt = (
            db.query(ProcessedSecurityEvent)
            .filter(ProcessedSecurityEvent.created_at >= start_dt)
            .filter(ProcessedSecurityEvent.created_at <= end_dt)
            .count()
        )
        alerts_cnt = (
            db.query(SecurityAlert)
            .filter(SecurityAlert.created_at >= start_dt)
            .filter(SecurityAlert.created_at <= end_dt)
            .count()
        )
        incidents_cnt = (
            db.query(SecurityIncident)
            .filter(SecurityIncident.created_at >= start_dt)
            .filter(SecurityIncident.created_at <= end_dt)
            .count()
        )
        confirmed_cnt = (
            db.query(SecurityIncident)
            .filter(SecurityIncident.created_at >= start_dt)
            .filter(SecurityIncident.created_at <= end_dt)
            .filter(
                (SecurityIncident.status.in_(["investigating", "contained", "resolved", "closed"])) &
                (SecurityIncident.status != "false_positive")
            )
            .count()
        )

        return {
            "events_count": events_cnt,
            "alerts_count": alerts_cnt,
            "incidents_count": incidents_cnt,
            "confirmed_incidents_count": confirmed_cnt,
        }
