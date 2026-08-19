from sqlalchemy import Column, Integer, String, Text, DateTime, JSON, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class SecurityLog(Base):
    """Model representing an ingested and normalized security event log."""

    __tablename__ = "security_logs"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(DateTime(timezone=True), nullable=True, index=True)
    source = Column(String(100), nullable=True, index=True)
    event_type = Column(String(100), nullable=True, index=True)
    username = Column(String(150), nullable=True, index=True)
    source_ip = Column(String(45), nullable=True, index=True)
    destination_ip = Column(String(45), nullable=True)
    hostname = Column(String(255), nullable=True)
    device = Column(String(255), nullable=True)
    action = Column(String(100), nullable=True)
    status = Column(String(50), nullable=True, index=True)
    message = Column(Text, nullable=True)
    raw_log = Column(Text, nullable=True)
    log_metadata = Column("metadata", JSON, nullable=True, default=dict)
    batch_id = Column(Integer, ForeignKey("ingestion_batches.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    # Relationship to IngestionBatch
    batch = relationship("IngestionBatch", back_populates="logs")

    def __repr__(self):
        return f"<SecurityLog(id={self.id}, event_type='{self.event_type}', username='{self.username}', source_ip='{self.source_ip}')>"
