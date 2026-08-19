from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class IncidentCase(Base):
    """Model representing an investigation case opened for a SecurityIncident."""

    __tablename__ = "incident_cases"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    incident_id = Column(Integer, ForeignKey("security_incidents.id", ondelete="CASCADE"), nullable=False, unique=True, index=True)

    case_number = Column(String(50), nullable=False, unique=True, index=True)  # e.g., CASE-2026-000001
    opened_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    opened_by = Column(String(100), nullable=False, default="analyst_001")
    assigned_to = Column(String(100), nullable=True, index=True)

    priority = Column(String(20), nullable=False, default="medium", index=True)  # low, medium, high, urgent
    status = Column(String(30), nullable=False, default="open", index=True)  # open, investigating, pending, contained, resolved, closed
    summary = Column(Text, nullable=False)

    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now)

    # Relationships
    incident = relationship("SecurityIncident", backref="case", uselist=False)

    def __repr__(self):
        return (
            f"<IncidentCase(id={self.id}, number='{self.case_number}', incident_id={self.incident_id}, "
            f"status='{self.status}', assigned='{self.assigned_to}')>"
        )
