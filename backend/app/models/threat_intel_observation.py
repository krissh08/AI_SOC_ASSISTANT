from sqlalchemy import Column, Integer, String, Float, DateTime, JSON, ForeignKey
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class ThreatIntelObservation(Base):
    """Model representing an individual threat intelligence provider observation for a specific indicator."""

    __tablename__ = "threat_intel_observations"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    indicator_id = Column(Integer, ForeignKey("threat_indicators.id", ondelete="CASCADE"), nullable=False, index=True)
    source_id = Column(Integer, ForeignKey("threat_intel_sources.id", ondelete="CASCADE"), nullable=False, index=True)

    external_reference = Column(String(500), nullable=True)  # URL or report ID
    source_confidence = Column(Float, nullable=False, default=0.0)
    source_reputation = Column(String(30), nullable=False, default="unknown", index=True)  # unknown, benign, suspicious, malicious

    raw_metadata = Column(JSON, nullable=False, default=dict)  # Engine counts, categories, tags

    observed_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    def __repr__(self):
        return (
            f"<ThreatIntelObservation(id={self.id}, indicator_id={self.indicator_id}, source_id={self.source_id}, "
            f"source_reputation='{self.source_reputation}')>"
        )
