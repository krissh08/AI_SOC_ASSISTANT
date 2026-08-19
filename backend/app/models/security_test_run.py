from sqlalchemy import Column, Integer, String, Float, DateTime
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class SecurityTestRun(Base):
    """Model representing an automated security test run execution."""

    __tablename__ = "security_test_runs"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    started_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    environment = Column(String(50), nullable=False, default="test")
    total_tests = Column(Integer, nullable=False, default=0)
    passed_tests = Column(Integer, nullable=False, default=0)
    failed_tests = Column(Integer, nullable=False, default=0)
    skipped_tests = Column(Integer, nullable=False, default=0)
    critical_failures = Column(Integer, nullable=False, default=0)

    score = Column(Float, nullable=False, default=100.0)  # Automated Security Test Score (%)

    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    def __repr__(self):
        return f"<SecurityTestRun(id={self.id}, score={self.score:.1f}%, passed={self.passed_tests}/{self.total_tests})>"
