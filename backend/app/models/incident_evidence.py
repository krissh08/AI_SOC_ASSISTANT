from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class IncidentEvidence(Base):
    """Model referencing internal or external evidence linked to an incident case."""

    __tablename__ = "incident_evidence"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    incident_id = Column(Integer, ForeignKey("security_incidents.id", ondelete="CASCADE"), nullable=False, index=True)

    evidence_type = Column(String(50), nullable=False)  # processed_event, security_alert, ml_anomaly, log_record, analyst_note, external_reference
    reference_id = Column(Integer, nullable=True)
    description = Column(Text, nullable=False)
    importance = Column(String(20), nullable=False, default="supporting")  # supporting, key, contextual

    added_by = Column(String(100), nullable=False, default="analyst_001")
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    # Relationships
    incident = relationship("SecurityIncident", backref="evidence_references")

    def __repr__(self):
        return (
            f"<IncidentEvidence(id={self.id}, incident_id={self.incident_id}, type='{self.evidence_type}', "
            f"ref_id={self.reference_id}, importance='{self.importance}')>"
        )
