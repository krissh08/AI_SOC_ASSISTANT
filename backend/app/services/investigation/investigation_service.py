from sqlalchemy.orm import Session
from sqlalchemy import desc
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone

from app.models.security_incident import SecurityIncident
from app.models.incident_case import IncidentCase
from app.models.incident_note import IncidentNote
from app.models.investigation_action import InvestigationAction
from app.models.incident_evidence import IncidentEvidence
from app.models.incident_audit_log import IncidentAuditLog
from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.security_alert import SecurityAlert
from app.models.ml_anomaly_result import MLAnomalyResult
from app.schemas.incident_management import UnifiedTimelineItemResponse

VALID_PRIORITIES = {"low", "medium", "high", "urgent"}
VALID_NOTE_TYPES = {"observation", "analysis", "action", "decision", "general"}
VALID_IMPORTANCE_LEVELS = {"supporting", "key", "contextual"}


class InvestigationService:
    """Service handling analyst assignment, priority management, notes, actions, evidence validation, audit trails, and unified timelines."""

    @staticmethod
    def update_assignment(db: Session, incident_id: int, assigned_to: str, actor: str = "analyst_001") -> SecurityIncident:
        """Assign or re-assign an incident to a SOC analyst."""
        incident = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
        if not incident:
            raise ValueError(f"Security incident with ID {incident_id} was not found.")

        old_assigned = incident.assigned_to
        new_assigned = assigned_to.strip()

        incident.assigned_to = new_assigned

        case = db.query(IncidentCase).filter(IncidentCase.incident_id == incident_id).first()
        if case:
            case.assigned_to = new_assigned
            case.updated_at = datetime.now(timezone.utc)

        # Audit log creation
        audit_log = IncidentAuditLog(
            incident_id=incident.id,
            actor=actor,
            action="incident_assigned",
            old_value=old_assigned,
            new_value=new_assigned,
            description=f"Incident assigned to analyst '{new_assigned}'.",
            created_at=datetime.now(timezone.utc),
        )
        db.add(audit_log)

        db.commit()
        db.refresh(incident)
        return incident

    @staticmethod
    def update_priority(db: Session, incident_id: int, priority: str, actor: str = "analyst_001") -> SecurityIncident:
        """Update priority level for an incident."""
        incident = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
        if not incident:
            raise ValueError(f"Security incident with ID {incident_id} was not found.")

        target_priority = priority.strip().lower()
        if target_priority not in VALID_PRIORITIES:
            raise ValueError(f"Invalid priority '{target_priority}'. Allowed values: {sorted(list(VALID_PRIORITIES))}.")

        old_priority = incident.priority
        incident.priority = target_priority

        case = db.query(IncidentCase).filter(IncidentCase.incident_id == incident_id).first()
        if case:
            case.priority = target_priority
            case.updated_at = datetime.now(timezone.utc)

        audit_log = IncidentAuditLog(
            incident_id=incident.id,
            actor=actor,
            action="priority_changed",
            old_value=old_priority,
            new_value=target_priority,
            description=f"Incident priority updated from '{old_priority}' to '{target_priority}'.",
            created_at=datetime.now(timezone.utc),
        )
        db.add(audit_log)

        db.commit()
        db.refresh(incident)
        return incident

    @staticmethod
    def add_note(db: Session, incident_id: int, content: str, note_type: str = "analysis", author: str = "analyst_001") -> IncidentNote:
        """Add an analyst investigation note to an incident."""
        incident = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
        if not incident:
            raise ValueError(f"Security incident with ID {incident_id} was not found.")

        clean_content = content.strip()
        if not clean_content:
            raise ValueError("Investigation note content cannot be empty.")

        clean_type = note_type.strip().lower()
        if clean_type not in VALID_NOTE_TYPES:
            clean_type = "general"

        note = IncidentNote(
            incident_id=incident.id,
            author=author,
            note_type=clean_type,
            content=clean_content,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        db.add(note)

        audit_log = IncidentAuditLog(
            incident_id=incident.id,
            actor=author,
            action="note_added",
            old_value=None,
            new_value=clean_type,
            description=f"Investigation note ({clean_type}) added by {author}.",
            created_at=datetime.now(timezone.utc),
        )
        db.add(audit_log)

        db.commit()
        db.refresh(note)
        return note

    @staticmethod
    def record_action(db: Session, incident_id: int, action_type: str, description: str, result: Optional[str] = None, performed_by: str = "analyst_001") -> InvestigationAction:
        """Record a manual investigation action performed by an analyst."""
        incident = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
        if not incident:
            raise ValueError(f"Security incident with ID {incident_id} was not found.")

        clean_desc = description.strip()
        if not clean_desc:
            raise ValueError("Action description cannot be empty.")

        action = InvestigationAction(
            incident_id=incident.id,
            performed_by=performed_by,
            action_type=action_type.strip(),
            description=clean_desc,
            result=result.strip() if result else None,
            created_at=datetime.now(timezone.utc),
        )
        db.add(action)

        audit_log = IncidentAuditLog(
            incident_id=incident.id,
            actor=performed_by,
            action="action_recorded",
            old_value=None,
            new_value=action_type,
            description=f"Investigation action '{action_type}' recorded by {performed_by}.",
            created_at=datetime.now(timezone.utc),
        )
        db.add(audit_log)

        db.commit()
        db.refresh(action)
        return action

    @staticmethod
    def add_evidence(
        db: Session,
        incident_id: int,
        evidence_type: str,
        description: str,
        reference_id: Optional[int] = None,
        importance: str = "supporting",
        added_by: str = "analyst_001",
    ) -> IncidentEvidence:
        """Attach an evidence reference to an incident and validate existence of internal records."""
        incident = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
        if not incident:
            raise ValueError(f"Security incident with ID {incident_id} was not found.")

        ev_type = evidence_type.strip().lower()

        # Validate existence of internal DB reference targets
        if ev_type == "processed_event" and reference_id:
            target_ev = db.query(ProcessedSecurityEvent).filter(ProcessedSecurityEvent.id == reference_id).first()
            if not target_ev:
                raise ValueError(f"Referenced ProcessedSecurityEvent with ID {reference_id} does not exist.")
        elif ev_type == "security_alert" and reference_id:
            target_al = db.query(SecurityAlert).filter(SecurityAlert.id == reference_id).first()
            if not target_al:
                raise ValueError(f"Referenced SecurityAlert with ID {reference_id} does not exist.")
        elif ev_type == "ml_anomaly" and reference_id:
            target_anom = db.query(MLAnomalyResult).filter(MLAnomalyResult.id == reference_id).first()
            if not target_anom:
                raise ValueError(f"Referenced MLAnomalyResult with ID {reference_id} does not exist.")

        clean_imp = importance.strip().lower()
        if clean_imp not in VALID_IMPORTANCE_LEVELS:
            clean_imp = "supporting"

        evidence = IncidentEvidence(
            incident_id=incident.id,
            evidence_type=ev_type,
            reference_id=reference_id,
            description=description.strip(),
            importance=clean_imp,
            added_by=added_by,
            created_at=datetime.now(timezone.utc),
        )
        db.add(evidence)

        audit_log = IncidentAuditLog(
            incident_id=incident.id,
            actor=added_by,
            action="evidence_added",
            old_value=None,
            new_value=f"{ev_type}:{reference_id}",
            description=f"Evidence reference ({ev_type}, {clean_imp}) attached by {added_by}.",
            created_at=datetime.now(timezone.utc),
        )
        db.add(audit_log)

        db.commit()
        db.refresh(evidence)
        return evidence

    @staticmethod
    def get_unified_timeline(db: Session, incident_id: int) -> List[UnifiedTimelineItemResponse]:
        """Assemble a complete unified chronological timeline combining events, alerts, anomalies, notes, actions, and audit changes."""
        incident = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
        if not incident:
            raise ValueError(f"Security incident with ID {incident_id} was not found.")

        items: List[Dict[str, Any]] = []

        # 1. Processed Security Events
        for ev in incident.events:
            ev_time = ev.timestamp or incident.first_seen
            items.append({
                "timestamp": ev_time,
                "type": "processed_event",
                "title": f"Security Event #{ev.id} — {ev.normalized_action or ev.raw_action}",
                "summary": f"Category: {ev.event_category} | User: {ev.username or 'N/A'} | Status: {ev.normalized_status}",
                "reference_id": ev.id,
                "actor_or_source": ev.username or ev.source_ip,
                "details": {"category": ev.event_category, "action": ev.normalized_action, "status": ev.normalized_status},
            })

        # 2. Security Alerts
        for al in incident.alerts:
            al_time = al.first_seen or incident.first_seen
            items.append({
                "timestamp": al_time,
                "type": "security_alert",
                "title": f"Rule Alert [{al.rule_id}] — {al.title}",
                "summary": f"Rule: {al.rule_name} | Severity: {al.severity.upper()}",
                "reference_id": al.id,
                "actor_or_source": al.username or al.source_ip,
                "details": {"rule_id": al.rule_id, "severity": al.severity},
            })

        # 3. ML Anomalies
        for anom in incident.anomalies:
            anom_time = anom.created_at or incident.first_seen
            items.append({
                "timestamp": anom_time,
                "type": "ml_anomaly",
                "title": f"ML Anomaly Score: {anom.anomaly_score:.3f} ({anom.severity.upper()})",
                "summary": f"Prediction: {anom.prediction.upper()} | Model #{anom.model_id}",
                "reference_id": anom.id,
                "actor_or_source": f"Model #{anom.model_id}",
                "details": {"score": anom.anomaly_score, "severity": anom.severity},
            })

        # 4. Analyst Investigation Notes
        for note in incident.notes:
            items.append({
                "timestamp": note.created_at,
                "type": "analyst_note",
                "title": f"Analyst Note ({note.note_type.upper()})",
                "summary": note.content[:150] + ("..." if len(note.content) > 150 else ""),
                "reference_id": note.id,
                "actor_or_source": note.author,
                "details": {"author": note.author, "note_type": note.note_type, "content": note.content},
            })

        # 5. Investigation Actions
        for act in incident.actions:
            items.append({
                "timestamp": act.created_at,
                "type": "investigation_action",
                "title": f"Investigation Action — {act.action_type}",
                "summary": act.description,
                "reference_id": act.id,
                "actor_or_source": act.performed_by,
                "details": {"performed_by": act.performed_by, "action_type": act.action_type, "result": act.result},
            })

        # 6. Audit Log Changes (Status / Priority / Assignment)
        for log in incident.audit_logs:
            if log.action in {"status_changed", "priority_changed", "incident_assigned", "resolution_recorded", "false_positive_recorded"}:
                items.append({
                    "timestamp": log.created_at,
                    "type": "status_change",
                    "title": f"Audit Event — {log.action.replace('_', ' ').title()}",
                    "summary": log.description,
                    "reference_id": log.id,
                    "actor_or_source": log.actor,
                    "details": {"actor": log.actor, "action": log.action, "old": log.old_value, "new": log.new_value},
                })

        # Sort timeline items chronologically by timestamp
        items.sort(key=lambda x: x["timestamp"])

        return [UnifiedTimelineItemResponse(**item) for item in items]
