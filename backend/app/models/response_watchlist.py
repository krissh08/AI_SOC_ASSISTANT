from sqlalchemy import Column, Integer, String, Text, Boolean, DateTime, ForeignKey
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class ResponseWatchlist(Base):
    """Model representing an internal monitored IOC watchlist record created via SOAR action."""

    __tablename__ = "response_watchlist"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    indicator_type = Column(String(30), nullable=False, index=True)  # ipv4, ipv6, domain, url, sha256, sha1, md5
    indicator_value = Column(String(500), nullable=False, index=True)

    reason = Column(Text, nullable=False)
    created_by = Column(String(100), nullable=False, default="analyst_001")
    incident_id = Column(Integer, ForeignKey("security_incidents.id", ondelete="CASCADE"), nullable=True, index=True)

    active = Column(Boolean, nullable=False, default=True, index=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    def __repr__(self):
        return f"<ResponseWatchlist(id={self.id}, type='{self.indicator_type}', value='{self.indicator_value}', active={self.active})>"
