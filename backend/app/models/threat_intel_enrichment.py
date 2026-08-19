from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class ThreatIntelEnrichment(Base):
    """Model linking a ThreatIndicator and observation match to a SecurityIncident or ProcessedSecurityEvent."""

    __tablename__ = "threat_intel_enrichments"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    incident_id = Column(Integer, ForeignKey("security_incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    processed_event_id = Column(Integer, ForeignKey("processed_security_events.id", ondelete="SET NULL"), nullable=True, index=True)

    indicator_id = Column(Integer, ForeignKey("threat_indicators.id", ondelete="CASCADE"), nullable=False, index=True)
    observation_id = Column(Integer, ForeignKey("threat_intel_observations.id", ondelete="SET NULL"), nullable=True)

    relevance = Column(String(30), nullable=False, default="contextual", index=True)  # contextual, supporting, high, critical
    matched_field = Column(String(100), nullable=False)  # source_ip, destination_ip, hostname, raw_log
    summary = Column(Text, nullable=False)

    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    def __repr__(self):
        return (
            f"<ThreatIntelEnrichment(id={self.id}, incident_id={self.incident_id}, indicator_id={self.indicator_id}, "
            f"relevance='{self.relevance}')>"
        )
