from sqlalchemy import Column, Integer, String, Text, DateTime, JSON, ForeignKey
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class ResponseExecution(Base):
    """Model tracking execution runs for ResponsePlanItems."""

    __tablename__ = "response_executions"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    plan_id = Column(Integer, ForeignKey("response_plans.id", ondelete="CASCADE"), nullable=False, index=True)
    plan_item_id = Column(Integer, ForeignKey("response_plan_items.id", ondelete="CASCADE"), nullable=False, index=True)

    executor = Column(String(100), nullable=False, default="analyst_001")
    status = Column(String(30), nullable=False, default="pending", index=True)  # pending, running, completed, failed, skipped

    result = Column(JSON, nullable=True, default=dict)
    error = Column(Text, nullable=True)

    started_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    def __repr__(self):
        return f"<ResponseExecution(id={self.id}, plan_item_id={self.plan_item_id}, status='{self.status}')>"
