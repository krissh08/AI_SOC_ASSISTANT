from sqlalchemy import Column, Integer, String, Text, DateTime, JSON, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class ResponsePlanItem(Base):
    """Model representing an individual action item within a ResponsePlan."""

    __tablename__ = "response_plan_items"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    plan_id = Column(Integer, ForeignKey("response_plans.id", ondelete="CASCADE"), nullable=False, index=True)
    action_id = Column(Integer, ForeignKey("response_actions.id", ondelete="CASCADE"), nullable=False, index=True)

    sequence = Column(Integer, nullable=False, default=1)
    parameters = Column(JSON, nullable=False, default=dict)
    reason = Column(Text, nullable=False)
    risk_level = Column(String(20), nullable=False, default="low")  # low, medium, high, critical

    status = Column(String(30), nullable=False, default="pending", index=True)  # pending, executing, completed, failed, skipped
    result = Column(JSON, nullable=True, default=dict)

    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    # Relationships
    executions = relationship("ResponseExecution", backref="plan_item", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<ResponsePlanItem(id={self.id}, plan_id={self.plan_id}, sequence={self.sequence}, status='{self.status}')>"
