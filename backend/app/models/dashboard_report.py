from sqlalchemy import Column, Integer, String, DateTime, JSON
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class DashboardReport(Base):
    """Model representing a frozen historical security report snapshot."""

    __tablename__ = "dashboard_reports"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    title = Column(String(200), nullable=False)
    start_time = Column(DateTime(timezone=True), nullable=False)
    end_time = Column(DateTime(timezone=True), nullable=False)
    generated_by = Column(String(100), nullable=False, default="analyst_001")

    report_data = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    def __repr__(self):
        return f"<DashboardReport(id={self.id}, title='{self.title}', generated_by='{self.generated_by}')>"
