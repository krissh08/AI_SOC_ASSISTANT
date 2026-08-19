from sqlalchemy import Column, Integer, String, Boolean, DateTime, JSON
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class ResponseAction(Base):
    """Model representing an allowlisted, predefined response action definition."""

    __tablename__ = "response_actions"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    name = Column(String(100), nullable=False)
    description = Column(String(500), nullable=True)
    action_type = Column(String(50), nullable=False, unique=True, index=True)  # add_investigation_note, mark_incident_priority, etc.

    risk_level = Column(String(20), nullable=False, default="low", index=True)  # low, medium, high, critical
    enabled = Column(Boolean, nullable=False, default=True, index=True)
    requires_approval = Column(Boolean, nullable=False, default=True)

    configuration = Column(JSON, nullable=False, default=dict)

    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now)

    # Relationships
    plan_items = relationship("ResponsePlanItem", backref="action")

    def __repr__(self):
        return f"<ResponseAction(id={self.id}, type='{self.action_type}', risk='{self.risk_level}', enabled={self.enabled})>"
