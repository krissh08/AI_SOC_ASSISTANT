from sqlalchemy import Column, Integer, String, DateTime, JSON
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class IngestionBatch(Base):
    """Model tracking security log upload and bulk ingestion operations."""

    __tablename__ = "ingestion_batches"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    filename = Column(String(255), nullable=True)
    source_type = Column(String(50), nullable=False, default="api_single")
    file_format = Column(String(20), nullable=False, default="json")
    total_records = Column(Integer, nullable=False, default=0)
    successful_records = Column(Integer, nullable=False, default=0)
    failed_records = Column(Integer, nullable=False, default=0)
    status = Column(String(50), nullable=False, default="completed")
    error_summary = Column(JSON, nullable=True, default=list)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    # Relationship to SecurityLog records
    logs = relationship("SecurityLog", back_populates="batch", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<IngestionBatch(id={self.id}, filename='{self.filename}', status='{self.status}')>"
