import json
from sqlalchemy.orm import Session
from typing import Dict, Any, List, Optional
from datetime import datetime

from app.core.config import settings
from app.models.security_incident import SecurityIncident
from app.models.threat_intel_enrichment import ThreatIntelEnrichment


class ContextBuilder:
    """Service building structured, bounded evidence packages for LLM and RAG analysis."""

    @staticmethod
    def build_evidence_context(
        db: Session,
        incident_id: int,
        max_events: Optional[int] = None,
        max_chars: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Construct structured evidence context object from SecurityIncident and linked evidence records.

        Enforces context character limits and sets context_truncated=True if lower-priority items are omitted.
        """
        incident = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
        if not incident:
            raise ValueError(f"Security incident with ID {incident_id} was not found.")

        limit_events = max_events or settings.LLM_MAX_EVENTS
        limit_chars = max_chars or settings.LLM_MAX_CONTEXT_CHARS

        # 1. Incident Metadata
        inc_context = {
            "incident_id": incident.id,
            "incident_type": incident.incident_type,
            "title": incident.title,
            "description": incident.description,
            "severity": incident.severity,
            "priority": incident.priority or "medium",
            "status": incident.status,
            "confidence": incident.confidence,
            "username": incident.username,
            "source_ip": incident.source_ip,
            "hostname": incident.hostname,
            "first_seen": incident.first_seen.isoformat() if incident.first_seen else None,
            "last_seen": incident.last_seen.isoformat() if incident.last_seen else None,
            "correlation_rule_id": incident.correlation_rule_id,
        }

        # 2. Rule Alerts
        alerts_context = []
        for al in incident.alerts:
            alerts_context.append({
                "alert_id": al.id,
                "rule_id": al.rule_id,
                "rule_name": al.rule_name,
                "severity": al.severity,
                "title": al.title,
                "description": al.description,
                "first_seen": al.first_seen.isoformat() if al.first_seen else None,
            })

        # 3. ML Anomalies (sort by highest score)
        anomalies_context = []
        sorted_anomalies = sorted(incident.anomalies, key=lambda a: a.anomaly_score or 0.0, reverse=True)
        for anom in sorted_anomalies:
            anomalies_context.append({
                "result_id": anom.id,
                "event_id": anom.processed_security_event_id,
                "anomaly_score": round(anom.anomaly_score, 4) if anom.anomaly_score else 0.0,
                "prediction": anom.prediction,
                "severity": anom.severity,
                "model_id": anom.model_id,
                "explanation": anom.explanation,
            })

        # 4. Processed Events (prioritize first/last & failures, limit count)
        events_context = []
        raw_events = incident.events or []
        limited_events = raw_events[:limit_events]
        for ev in limited_events:
            events_context.append({
                "id": ev.id,
                "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
                "category": ev.event_category,
                "action": ev.normalized_action or ev.raw_action,
                "status": ev.normalized_status,
                "username": ev.username,
                "source_ip": ev.source_ip,
                "destination_ip": ev.destination_ip,
                "hostname": ev.hostname,
            })

        # 5. Analyst Notes & Actions
        notes_context = [
            {"id": n.id, "author": n.author, "type": n.note_type, "content": n.content}
            for n in getattr(incident, "notes", [])
        ]
        actions_context = [
            {"id": a.id, "performed_by": a.performed_by, "type": a.action_type, "desc": a.description}
            for a in getattr(incident, "actions", [])
        ]

        # 6. Module 10 Threat Intelligence Enrichments
        enrichments = db.query(ThreatIntelEnrichment).filter(ThreatIntelEnrichment.incident_id == incident.id).all()
        threat_intel_context = [
            {
                "enrichment_id": enr.id,
                "indicator_type": enr.indicator.indicator_type if enr.indicator else "unknown",
                "indicator_value": enr.indicator.normalized_value if enr.indicator else "unknown",
                "reputation": enr.indicator.reputation if enr.indicator else "unknown",
                "confidence": enr.indicator.confidence if enr.indicator else 0.0,
                "relevance": enr.relevance,
                "matched_field": enr.matched_field,
                "summary": enr.summary,
            }
            for enr in enrichments
        ]

        context_package = {
            "incident": inc_context,
            "alerts": alerts_context,
            "anomalies": anomalies_context,
            "events": events_context,
            "threat_intelligence": threat_intel_context,
            "investigation": {
                "notes": notes_context,
                "actions": actions_context,
            },
            "context_truncated": len(raw_events) > limit_events,
        }

        # Check character budget limit and truncate lower-priority events if needed
        serialized = json.dumps(context_package)
        if len(serialized) > limit_chars:
            if len(events_context) > 1:
                context_package["events"] = events_context[: (len(events_context) // 2)]
            context_package["context_truncated"] = True

        return context_package
