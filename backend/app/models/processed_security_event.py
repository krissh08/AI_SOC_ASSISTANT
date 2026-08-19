from sqlalchemy import Column, Integer, String, Boolean, DateTime, JSON, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class ProcessedSecurityEvent(Base):
    """Model representing an enriched, feature-extracted, and analysis-ready security event."""

    __tablename__ = "processed_security_events"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    security_log_id = Column(Integer, ForeignKey("security_logs.id", ondelete="CASCADE"), nullable=False, index=True)
    timestamp = Column(DateTime(timezone=True), nullable=True, index=True)
    
    event_category = Column(String(50), nullable=False, default="unknown", index=True)
    event_subcategory = Column(String(50), nullable=True, index=True)
    normalized_action = Column(String(100), nullable=True)
    normalized_status = Column(String(50), nullable=True)

    username = Column(String(150), nullable=True, index=True)
    source_ip = Column(String(45), nullable=True, index=True)
    destination_ip = Column(String(45), nullable=True)
    hostname = Column(String(255), nullable=True)
    device = Column(String(255), nullable=True)
    source = Column(String(100), nullable=True)

    is_duplicate = Column(Boolean, default=False, nullable=False, index=True)
    duplicate_of = Column(Integer, ForeignKey("processed_security_events.id", ondelete="SET NULL"), nullable=True)

    processing_status = Column(String(50), default="processed", nullable=False, index=True)
    processing_errors = Column(JSON, nullable=True, default=list)
    features = Column(JSON, nullable=True, default=dict)

    processed_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    # Relationships
    security_log = relationship("SecurityLog", backref="processed_events")
    original_event = relationship("ProcessedSecurityEvent", remote_side=[id], foreign_keys=[duplicate_of])

    def __repr__(self):
        return (
            f"<ProcessedSecurityEvent(id={self.id}, log_id={self.security_log_id}, "
            f"category='{self.event_category}', action='{self.normalized_action}')>"
        )
