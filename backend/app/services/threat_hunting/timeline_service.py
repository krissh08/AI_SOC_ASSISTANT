from typing import Dict, Any, List, Optional
from datetime import datetime
from sqlalchemy.orm import Session
from sqlalchemy import or_

from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.security_alert import SecurityAlert
from app.models.ml_anomaly_result import MLAnomalyResult
from app.models.security_incident import SecurityIncident
from app.models.threat_intel_observation import ThreatIntelObservation
from app.models.response_audit_log import ResponseAuditLog


class TimelineService:
    """Service building unified, multi-source investigation timelines sorted chronologically."""

    @classmethod
    def build_investigation_timeline(
        cls,
        db: Session,
        params: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        """Combine security events, alerts, anomalies, incidents, TI observations, and SOAR audit logs into timeline."""
        timeline_items: List[Dict[str, Any]] = []

        entity_val = (params.get("entity") or params.get("username") or params.get("source_ip") or "").strip()
        limit = min(int(params.get("limit") or 150), 500)

        # 1. Processed Security Events
        event_q = db.query(ProcessedSecurityEvent)
        if entity_val:
            event_q = event_q.filter(
                or_(
                    ProcessedSecurityEvent.username.ilike(f"%{entity_val}%"),
                    ProcessedSecurityEvent.source_ip == entity_val,
                    ProcessedSecurityEvent.destination_ip == entity_val,
                    ProcessedSecurityEvent.hostname.ilike(f"%{entity_val}%"),
                )
            )
        events = event_q.order_by(ProcessedSecurityEvent.timestamp.desc()).limit(limit).all()

        for e in events:
            timeline_items.append({
                "id": f"event-{e.id}",
                "reference_id": str(e.id),
                "timestamp": e.timestamp.isoformat() if e.timestamp else None,
                "item_type": "event",
                "title": f"Event: {e.event_category} / {e.normalized_action}",
                "category": e.event_category,
                "severity": (e.features or {}).get("severity", "low"),
                "status": e.normalized_status,
                "entity": e.username or e.source_ip or e.hostname or "N/A",
                "description": f"Action '{e.normalized_action}' on host '{e.hostname or 'N/A'}' by user '{e.username or 'N/A'}' (Status: {e.normalized_status})",
            })

        # 2. Security Alerts
        alert_q = db.query(SecurityAlert)
        if entity_val:
            alert_q = alert_q.filter(
                or_(
                    SecurityAlert.username.ilike(f"%{entity_val}%"),
                    SecurityAlert.source_ip == entity_val,
                    SecurityAlert.hostname.ilike(f"%{entity_val}%"),
                )
            )
        alerts = alert_q.order_by(SecurityAlert.created_at.desc()).limit(limit).all()

        for a in alerts:
            timeline_items.append({
                "id": f"alert-{a.id}",
                "reference_id": str(a.id),
                "timestamp": a.created_at.isoformat() if a.created_at else None,
                "item_type": "alert",
                "title": f"Alert: {a.rule_title}",
                "category": a.rule_category,
                "severity": a.severity,
                "status": a.status,
                "entity": a.username or a.source_ip or a.hostname or "N/A",
                "description": f"Rule Alert '{a.rule_title}' triggered (Severity: {a.severity})",
            })

        # 3. ML Anomaly Results
        anom_q = db.query(MLAnomalyResult)
        anomalies = anom_q.order_by(MLAnomalyResult.created_at.desc()).limit(limit).all()

        for an in anomalies:
            timeline_items.append({
                "id": f"anomaly-{an.id}",
                "reference_id": str(an.id),
                "timestamp": an.created_at.isoformat() if an.created_at else None,
                "item_type": "anomaly",
                "title": f"ML Anomaly (Score: {an.anomaly_score:.2f})",
                "category": "ml_anomaly",
                "severity": "high" if an.anomaly_score > 0.8 else "medium",
                "status": "detected",
                "entity": f"Model: {an.model_name}",
                "description": f"Isolation Forest ML behavioral anomaly score {an.anomaly_score:.2f}",
            })

        # 4. Security Incidents
        inc_q = db.query(SecurityIncident)
        if entity_val:
            inc_q = inc_q.filter(SecurityIncident.description.ilike(f"%{entity_val}%"))
        incidents = inc_q.order_by(SecurityIncident.created_at.desc()).limit(limit).all()

        for inc in incidents:
            timeline_items.append({
                "id": f"incident-{inc.id}",
                "reference_id": str(inc.id),
                "timestamp": inc.created_at.isoformat() if inc.created_at else None,
                "item_type": "incident",
                "title": f"Incident {inc.incident_number}: {inc.title}",
                "category": inc.category,
                "severity": inc.severity,
                "status": inc.status,
                "entity": f"Priority: {inc.priority}",
                "description": f"Correlated Incident '{inc.title}' (Status: {inc.status})",
            })

        # Sort timeline strictly by timestamp
        timeline_items.sort(key=lambda x: x["timestamp"] or "", reverse=False)
        return timeline_items[:limit]
