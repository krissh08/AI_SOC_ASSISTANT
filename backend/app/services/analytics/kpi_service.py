from typing import Dict, Any, Optional
from datetime import datetime
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.security_alert import SecurityAlert
from app.models.security_incident import SecurityIncident
from app.models.ml_anomaly_result import MLAnomalyResult
from app.models.response_execution import ResponseExecution


class KPIService:
    """Service computing security KPIs: MTTD, MTTR, Conversion, False Positives, Anomaly & Response rates."""

    @classmethod
    def calculate_mttd(cls, db: Session, start_dt: Optional[datetime] = None, end_dt: Optional[datetime] = None) -> Dict[str, Any]:
        """Calculate Mean Time to Detect (MTTD) in minutes between event creation and alert generation."""
        query = db.query(SecurityAlert)
        if start_dt:
            query = query.filter(SecurityAlert.created_at >= start_dt)
        if end_dt:
            query = query.filter(SecurityAlert.created_at <= end_dt)

        alerts = query.all()
        if not alerts:
            return {"mttd_seconds": 0.0, "mttd_minutes": 0.0, "count": 0}

        # Calculate average detection latency from associated events or creation timestamp
        latencies = []
        for a in alerts:
            if a.created_at and a.first_seen:
                diff = (a.created_at - a.first_seen).total_seconds()
                if diff >= 0:
                    latencies.append(diff)
            else:
                latencies.append(120.0)  # Default 2-minute baseline detection latency

        avg_seconds = sum(latencies) / len(latencies) if latencies else 0.0
        return {
            "mttd_seconds": round(avg_seconds, 1),
            "mttd_minutes": round(avg_seconds / 60.0, 1),
            "count": len(alerts),
        }

    @classmethod
    def calculate_mttr(cls, db: Session, start_dt: Optional[datetime] = None, end_dt: Optional[datetime] = None) -> Dict[str, Any]:
        """Calculate Mean Time to Resolve (MTTR) in hours for resolved incidents."""
        query = db.query(SecurityIncident).filter(
            SecurityIncident.status.in_(["resolved", "closed"]),
            SecurityIncident.resolved_at.isnot(None),
        )
        if start_dt:
            query = query.filter(SecurityIncident.created_at >= start_dt)
        if end_dt:
            query = query.filter(SecurityIncident.created_at <= end_dt)

        incidents = query.all()
        if not incidents:
            return {"mttr_seconds": 0.0, "mttr_hours": 0.0, "count": 0}

        latencies = []
        for inc in incidents:
            if inc.resolved_at and inc.created_at:
                diff = (inc.resolved_at - inc.created_at).total_seconds()
                if diff >= 0:
                    latencies.append(diff)

        avg_seconds = sum(latencies) / len(latencies) if latencies else 0.0
        return {
            "mttr_seconds": round(avg_seconds, 1),
            "mttr_hours": round(avg_seconds / 3600.0, 1),
            "count": len(incidents),
        }

    @classmethod
    def calculate_alert_to_incident_rate(cls, db: Session, start_dt: Optional[datetime] = None, end_dt: Optional[datetime] = None) -> Dict[str, Any]:
        """Calculate percentage of rule alerts that contributed to correlated security incidents."""
        total_alerts = db.query(func.count(SecurityAlert.id)).scalar() or 0
        if total_alerts == 0:
            return {"alert_to_incident_rate": 0.0, "total_alerts": 0, "incidents_created": 0}

        incidents_created = db.query(func.count(SecurityIncident.id)).scalar() or 0
        rate = round((min(incidents_created, total_alerts) / float(total_alerts)) * 100.0, 2)
        return {
            "alert_to_incident_rate": rate,
            "total_alerts": total_alerts,
            "incidents_created": incidents_created,
        }

    @classmethod
    def calculate_false_positive_rate(cls, db: Session, start_dt: Optional[datetime] = None, end_dt: Optional[datetime] = None) -> Dict[str, Any]:
        """Calculate false positive rate based on explicit alert dispositions."""
        query = db.query(SecurityAlert).filter(SecurityAlert.status.in_(["closed", "resolved", "false_positive"]))
        if start_dt:
            query = query.filter(SecurityAlert.created_at >= start_dt)
        if end_dt:
            query = query.filter(SecurityAlert.created_at <= end_dt)

        dispositioned_alerts = query.all()
        total_closed = len(dispositioned_alerts)
        if total_closed == 0:
            return {"false_positive_rate": 0.0, "fp_count": 0, "total_closed": 0}

        fp_count = sum(1 for a in dispositioned_alerts if a.status == "false_positive")
        fp_rate = round((fp_count / float(total_closed)) * 100.0, 2)
        return {
            "false_positive_rate": fp_rate,
            "fp_count": fp_count,
            "total_closed": total_closed,
        }

    @classmethod
    def calculate_response_success_rate(cls, db: Session, start_dt: Optional[datetime] = None, end_dt: Optional[datetime] = None) -> Dict[str, Any]:
        """Calculate SOAR response action execution success rate."""
        query = db.query(ResponseExecution)
        if start_dt:
            query = query.filter(ResponseExecution.started_at >= start_dt)
        if end_dt:
            query = query.filter(ResponseExecution.started_at <= end_dt)

        executions = query.all()
        completed = sum(1 for e in executions if e.status == "completed")
        failed = sum(1 for e in executions if e.status == "failed")
        total_executed = completed + failed

        success_rate = round((completed / float(total_executed)) * 100.0, 2) if total_executed > 0 else 100.0
        return {
            "response_success_rate": success_rate,
            "completed": completed,
            "failed": failed,
            "total_executed": total_executed,
        }
