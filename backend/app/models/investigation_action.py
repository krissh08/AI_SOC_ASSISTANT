from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class InvestigationAction(Base):
    """Model recording a manual action performed by a SOC analyst during investigation."""

    __tablename__ = "investigation_actions"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    incident_id = Column(Integer, ForeignKey("security_incidents.id", ondelete="CASCADE"), nullable=False, index=True)

    performed_by = Column(String(100), nullable=False, default="analyst_001")
    action_type = Column(String(50), nullable=False)  # reviewed_logs, reviewed_alert, reviewed_ml_result, checked_user_activity, etc.
    description = Column(Text, nullable=False)
    result = Column(Text, nullable=True)

    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    # Relationships
    incident = relationship("SecurityIncident", backref="actions")

    def __repr__(self):
        return (
            f"<InvestigationAction(id={self.id}, incident_id={self.incident_id}, type='{self.action_type}', "
            f"performed_by='{self.performed_by}')>"
        )
