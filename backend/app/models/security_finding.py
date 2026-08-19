from sqlalchemy import Column, Integer, String, DateTime, JSON, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class SecurityFinding(Base):
    """Model representing a vulnerability or security flaw discovered by automated tests."""

    __tablename__ = "security_findings"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    test_run_id = Column(Integer, ForeignKey("security_test_runs.id", ondelete="CASCADE"), nullable=False, index=True)

    title = Column(String(200), nullable=False)
    severity = Column(String(20), nullable=False, index=True)  # critical, high, medium, low, informational
    category = Column(String(50), nullable=False, index=True)  # auth, rbac, prompt_injection, input_validation, etc.

    description = Column(String(1000), nullable=False)
    endpoint = Column(String(200), nullable=True)
    status = Column(String(30), nullable=False, default="open", index=True)  # open, resolved, accepted, false_positive

    evidence = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    resolved_at = Column(DateTime(timezone=True), nullable=True)

    # Relationships
    test_run = relationship("SecurityTestRun", backref="findings")

    def __repr__(self):
        return f"<SecurityFinding(id={self.id}, title='{self.title}', severity='{self.severity}', status='{self.status}')>"
