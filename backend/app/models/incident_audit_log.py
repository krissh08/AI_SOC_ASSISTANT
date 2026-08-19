from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class IncidentAuditLog(Base):
    """Model providing an immutable audit trail of state changes, assignments, and actions for an incident."""

    __tablename__ = "incident_audit_logs"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    incident_id = Column(Integer, ForeignKey("security_incidents.id", ondelete="CASCADE"), nullable=False, index=True)

    actor = Column(String(100), nullable=False, default="analyst_001")
    action = Column(String(50), nullable=False)  # case_created, assigned, priority_changed, status_changed, note_added, action_recorded, evidence_added, resolution_recorded, false_positive_recorded
    old_value = Column(Text, nullable=True)
    new_value = Column(Text, nullable=True)
    description = Column(Text, nullable=False)

    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    # Relationships
    incident = relationship("SecurityIncident", backref="audit_logs")

    def __repr__(self):
        return (
            f"<IncidentAuditLog(id={self.id}, incident_id={self.incident_id}, actor='{self.actor}', "
            f"action='{self.action}')>"
        )
