from sqlalchemy.orm import Session
from datetime import datetime, timezone
from typing import Dict, Any, Optional

from app.models.security_incident import SecurityIncident
from app.models.incident_case import IncidentCase
from app.models.incident_audit_log import IncidentAuditLog


class CaseService:
    """Service handling IncidentCase creation, case number generation, and full investigation view aggregation."""

    @staticmethod
    def create_case_for_incident(
        db: Session,
        incident_id: int,
        opened_by: str = "analyst_001",
        assigned_to: Optional[str] = None,
        priority: Optional[str] = "medium",
        summary: Optional[str] = None,
    ) -> IncidentCase:
        """Create a new IncidentCase for a SecurityIncident. Prevents duplicate cases (1 case per incident)."""
        incident = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
        if not incident:
            raise ValueError(f"Security incident with ID {incident_id} was not found.")

        # Check if case already exists
        existing = db.query(IncidentCase).filter(IncidentCase.incident_id == incident_id).first()
        if existing:
            raise ValueError(f"An investigation case already exists for incident ID {incident_id} ({existing.case_number}).")

        # Generate unique human-readable case number: CASE-2026-000001
        current_year = datetime.now(timezone.utc).year
        total_cases = db.query(IncidentCase).count()
        case_number = f"CASE-{current_year}-{(total_cases + 1):06d}"

        case_summary = summary or f"Investigation case opened for incident INC-{incident.id}: {incident.title}"
        case_priority = priority or incident.priority or "medium"
        assigned = assigned_to or incident.assigned_to or opened_by

        incident_case = IncidentCase(
            incident_id=incident.id,
            case_number=case_number,
            opened_at=datetime.now(timezone.utc),
            opened_by=opened_by,
            assigned_to=assigned,
            priority=case_priority,
            status="open",
            summary=case_summary,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )

        # Sync incident fields if needed
        incident.assigned_to = assigned
        incident.priority = case_priority

        db.add(incident_case)

        # Audit log creation
        audit_log = IncidentAuditLog(
            incident_id=incident.id,
            actor=opened_by,
            action="case_created",
            old_value=None,
            new_value=case_number,
            description=f"Investigation case {case_number} opened by {opened_by}.",
            created_at=datetime.now(timezone.utc),
        )
        db.add(audit_log)

        db.commit()
        db.refresh(incident_case)
        return incident_case

    @staticmethod
    def get_case_by_number(db: Session, case_number: str) -> Optional[IncidentCase]:
        """Query IncidentCase by unique case number."""
        return db.query(IncidentCase).filter(IncidentCase.case_number == case_number.strip()).first()
