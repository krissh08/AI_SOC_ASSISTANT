from sqlalchemy import Column, Integer, String, DateTime, JSON, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class InvestigationEvidence(Base):
    """Model representing an evidence item linked to a threat hunting investigation session."""

    __tablename__ = "investigation_evidence"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    investigation_id = Column(Integer, ForeignKey("investigation_sessions.id", ondelete="CASCADE"), nullable=False, index=True)

    evidence_type = Column(String(50), nullable=False, index=True)  # event, alert, incident, indicator, anomaly, timeline
    reference_id = Column(String(100), nullable=False, index=True)
    description = Column(String(500), nullable=True)

    created_by_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    evidence_metadata = Column(JSON, nullable=False, default=dict)

    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    # Relationships
    created_by_user = relationship("User", backref="created_evidence")

    def __repr__(self):
        return f"<InvestigationEvidence(id={self.id}, investigation_id={self.investigation_id}, type='{self.evidence_type}', ref='{self.reference_id}')>"
