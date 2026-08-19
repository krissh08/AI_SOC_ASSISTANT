from sqlalchemy import Column, Integer, String, Boolean, DateTime, JSON
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class ThreatIntelSource(Base):
    """Model representing an external threat intelligence provider source (e.g. VirusTotal, OTX, Mock)."""

    __tablename__ = "threat_intel_sources"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    name = Column(String(100), nullable=False, unique=True, index=True)
    provider_type = Column(String(50), nullable=False, index=True)  # mock, virustotal, otx
    base_url = Column(String(500), nullable=True)

    enabled = Column(Boolean, nullable=False, default=True, index=True)
    priority = Column(Integer, nullable=False, default=10)

    configuration = Column(JSON, nullable=False, default=dict)  # Rate limits, public endpoints

    last_sync_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now)

    # Relationships
    observations = relationship("ThreatIntelObservation", backref="source", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<ThreatIntelSource(id={self.id}, name='{self.name}', type='{self.provider_type}', enabled={self.enabled})>"
