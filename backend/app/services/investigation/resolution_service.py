from sqlalchemy.orm import Session
from datetime import datetime, timezone
from typing import Optional

from app.models.security_incident import SecurityIncident
from app.models.incident_case import IncidentCase
from app.models.incident_audit_log import IncidentAuditLog

VALID_RESOLUTION_TYPES = {
    "confirmed_incident",
    "false_positive",
    "benign_activity",
    "duplicate",
    "insufficient_evidence",
    "other",
}


class ResolutionService:
    """Service handling incident resolution recording, false-positive classification, and audit logging."""

    @staticmethod
    def resolve_incident(
        db: Session,
        incident_id: int,
        resolution_type: str,
        resolution_summary: str,
        actor: str = "analyst_001",
    ) -> SecurityIncident:
        """Record resolution for an incident and set status to 'resolved' or 'false_positive'."""
        incident = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
        if not incident:
            raise ValueError(f"Security incident with ID {incident_id} was not found.")

        clean_res_type = resolution_type.strip().lower()
        if clean_res_type not in VALID_RESOLUTION_TYPES:
            raise ValueError(
                f"Invalid resolution_type '{clean_res_type}'. Allowed resolution types: {sorted(list(VALID_RESOLUTION_TYPES))}."
            )

        clean_summary = resolution_summary.strip()
        if len(clean_summary) < 5:
            raise ValueError("Resolution summary must be a descriptive explanation (minimum 5 characters).")

        old_status = incident.status
        new_status = "false_positive" if clean_res_type == "false_positive" else "resolved"

        incident.resolution_type = clean_res_type
        incident.resolution_summary = clean_summary
        incident.resolved_at = datetime.now(timezone.utc)
        incident.status = new_status

        case = db.query(IncidentCase).filter(IncidentCase.incident_id == incident_id).first()
        if case:
            case.status = new_status
            case.updated_at = datetime.now(timezone.utc)

        action_name = "false_positive_recorded" if clean_res_type == "false_positive" else "resolution_recorded"
        audit_log = IncidentAuditLog(
            incident_id=incident.id,
            actor=actor,
            action=action_name,
            old_value=old_status,
            new_value=new_status,
            description=f"Incident resolved as '{clean_res_type}' by {actor}. Summary: {clean_summary}",
            created_at=datetime.now(timezone.utc),
        )
        db.add(audit_log)

        db.commit()
        db.refresh(incident)
        return incident
