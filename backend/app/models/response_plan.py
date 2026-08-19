from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class ResponsePlan(Base):
    """Model representing a SOAR response plan containing sequential action items."""

    __tablename__ = "response_plans"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    incident_id = Column(Integer, ForeignKey("security_incidents.id", ondelete="CASCADE"), nullable=False, index=True)

    created_by = Column(String(100), nullable=False, default="analyst_001")
    source = Column(String(30), nullable=False, default="llm", index=True)  # analyst, llm, rule, manual
    status = Column(String(30), nullable=False, default="pending_approval", index=True)
    # Statuses: draft, pending_approval, approved, rejected, executing, completed, partially_completed, failed, cancelled

    reason = Column(Text, nullable=True)

    expires_at = Column(DateTime(timezone=True), nullable=True)

    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    approved_at = Column(DateTime(timezone=True), nullable=True)
    approved_by = Column(String(100), nullable=True)
    executed_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    rejected_at = Column(DateTime(timezone=True), nullable=True)

    # Relationships
    incident = relationship("SecurityIncident", backref="response_plans")
    items = relationship("ResponsePlanItem", backref="plan", cascade="all, delete-orphan", order_by="ResponsePlanItem.sequence")
    executions = relationship("ResponseExecution", backref="plan", cascade="all, delete-orphan")
    audit_logs = relationship("ResponseAuditLog", backref="plan", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<ResponsePlan(id={self.id}, incident_id={self.incident_id}, source='{self.source}', status='{self.status}')>"
