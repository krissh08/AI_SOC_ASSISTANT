from sqlalchemy.orm import Session
from sqlalchemy import func, desc
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone

from app.models.security_incident import SecurityIncident
from app.schemas.security_incident import TimelineItemResponse

VALID_STATUS_TRANSITIONS = {
    "new": {"acknowledged", "investigating", "false_positive"},
    "acknowledged": {"investigating", "contained", "resolved", "false_positive"},
    "investigating": {"contained", "resolved", "false_positive"},
    "contained": {"resolved", "false_positive"},
    "resolved": {"investigating"},  # Re-opening
    "false_positive": {"investigating"},  # Re-opening
}


class IncidentService:
    """Service providing incident queries, evidence timeline assembly, status lifecycle, and statistics."""

    @staticmethod
    def get_incident_detail(db: Session, incident_id: int) -> Dict[str, Any]:
        """Fetch single SecurityIncident by ID and construct chronological evidence timeline."""
        incident = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
        if not incident:
            raise ValueError(f"Security incident with ID {incident_id} was not found.")

        # Build chronological timeline from events, alerts, and ML anomalies
        timeline_items: List[Dict[str, Any]] = []

        # 1. Linked Events
        for ev in incident.events:
            ev_time = ev.timestamp or incident.first_seen
            timeline_items.append({
                "timestamp": ev_time,
                "item_type": "event",
                "id": ev.id,
                "title": f"Security Event #{ev.id} — {ev.normalized_action or ev.raw_action}",
                "summary": f"Category: {ev.event_category} | User: {ev.username or 'N/A'} | IP: {ev.source_ip or 'N/A'} | Status: {ev.normalized_status}",
                "details": {
                    "event_category": ev.event_category,
                    "normalized_action": ev.normalized_action,
                    "raw_action": ev.raw_action,
                    "username": ev.username,
                    "source_ip": ev.source_ip,
                    "status": ev.normalized_status,
                },
            })

        # 2. Linked Rule Alerts
        for al in incident.alerts:
            al_time = al.first_seen or incident.first_seen
            timeline_items.append({
                "timestamp": al_time,
                "item_type": "alert",
                "id": al.id,
                "title": f"Rule Alert [{al.rule_id}] — {al.title}",
                "summary": f"Severity: {al.severity.upper()} | Rule: {al.rule_name} | User: {al.username or 'N/A'}",
                "details": {
                    "rule_id": al.rule_id,
                    "rule_name": al.rule_name,
                    "severity": al.severity,
                    "description": al.description,
                },
            })

        # 3. Linked ML Anomalies
        for anom in incident.anomalies:
            anom_time = anom.created_at or incident.first_seen
            timeline_items.append({
                "timestamp": anom_time,
                "item_type": "anomaly",
                "id": anom.id,
                "title": f"ML Anomaly Score: {anom.anomaly_score:.3f} ({anom.severity.upper()})",
                "summary": f"Prediction: {anom.prediction.upper()} | Model: #{anom.model_id} | Features: {len(anom.features_used or {})}",
                "details": {
                    "anomaly_score": anom.anomaly_score,
                    "prediction": anom.prediction,
                    "severity": anom.severity,
                    "explanation": anom.explanation,
                },
            })

        # Sort timeline items chronologically by timestamp
        timeline_items.sort(key=lambda x: x["timestamp"])

        return {
            "incident": incident,
            "events": incident.events,
            "alerts": incident.alerts,
            "anomalies": incident.anomalies,
            "timeline": [TimelineItemResponse(**item) for item in timeline_items],
        }

    @staticmethod
    def update_incident_status(db: Session, incident_id: int, new_status: str, comment: Optional[str] = None) -> SecurityIncident:
        """Validate and update incident lifecycle status."""
        incident = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
        if not incident:
            raise ValueError(f"Security incident with ID {incident_id} was not found.")

        target_status = new_status.strip().lower()
        allowed = VALID_STATUS_TRANSITIONS.get(incident.status, set())

        if target_status != incident.status and target_status not in allowed:
            raise ValueError(
                f"Invalid status transition from '{incident.status}' to '{target_status}'. "
                f"Allowed target statuses: {sorted(list(allowed))}."
            )

        incident.status = target_status
        incident.updated_at = datetime.now(timezone.utc)
        if comment:
            incident.evidence["last_comment"] = comment
            incident.evidence["comment_updated_at"] = datetime.now(timezone.utc).isoformat()

        db.commit()
        db.refresh(incident)
        return incident

    @staticmethod
    def get_statistics(db: Session) -> Dict[str, Any]:
        """Aggregate incident status and severity statistics."""
        total = db.query(SecurityIncident).count()

        status_counts = (
            db.query(SecurityIncident.status, func.count(SecurityIncident.id))
            .group_by(SecurityIncident.status)
            .all()
        )
        by_status = {"new": 0, "acknowledged": 0, "investigating": 0, "contained": 0, "resolved": 0, "false_positive": 0}
        for st, cnt in status_counts:
            if st in by_status:
                by_status[st] = cnt

        sev_counts = (
            db.query(SecurityIncident.severity, func.count(SecurityIncident.id))
            .group_by(SecurityIncident.severity)
            .all()
        )
        by_severity = {"low": 0, "medium": 0, "high": 0, "critical": 0}
        for sv, cnt in sev_counts:
            if sv in by_severity:
                by_severity[sv] = cnt

        return {
            "total_incidents": total,
            "new": by_status["new"],
            "acknowledged": by_status["acknowledged"],
            "investigating": by_status["investigating"],
            "contained": by_status["contained"],
            "resolved": by_status["resolved"],
            "false_positive": by_status["false_positive"],
            "by_severity": by_severity,
        }
