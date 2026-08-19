from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class IncidentNote(Base):
    """Model representing an investigation note added by a SOC analyst."""

    __tablename__ = "incident_notes"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    incident_id = Column(Integer, ForeignKey("security_incidents.id", ondelete="CASCADE"), nullable=False, index=True)

    author = Column(String(100), nullable=False, default="analyst_001")
    note_type = Column(String(30), nullable=False, default="analysis")  # observation, analysis, action, decision, general
    content = Column(Text, nullable=False)

    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now)

    # Relationships
    incident = relationship("SecurityIncident", backref="notes")

    def __repr__(self):
        return (
            f"<IncidentNote(id={self.id}, incident_id={self.incident_id}, type='{self.note_type}', "
            f"author='{self.author}')>"
        )
