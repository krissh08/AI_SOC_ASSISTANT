from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class ResponseAuditLog(Base):
    """Model representing an immutable append-only audit log entry for SOAR response actions."""

    __tablename__ = "response_audit_logs"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    incident_id = Column(Integer, ForeignKey("security_incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    plan_id = Column(Integer, ForeignKey("response_plans.id", ondelete="CASCADE"), nullable=True, index=True)

    actor = Column(String(100), nullable=False)  # analyst_001, llm_engine, system
    action = Column(String(100), nullable=False)  # plan_created, plan_approved, action_completed, etc.
    description = Column(Text, nullable=False)

    old_value = Column(Text, nullable=True)
    new_value = Column(Text, nullable=True)

    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    def __repr__(self):
        return f"<ResponseAuditLog(id={self.id}, incident_id={self.incident_id}, actor='{self.actor}', action='{self.action}')>"
