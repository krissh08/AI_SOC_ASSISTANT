from sqlalchemy import Column, Integer, String, Float, DateTime, JSON
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class ThreatIndicator(Base):
    """Model representing a deduplicated Indicator of Compromise (IOC) registered in the threat intelligence repository."""

    __tablename__ = "threat_indicators"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    indicator_type = Column(String(30), nullable=False, index=True)  # ipv4, ipv6, domain, url, sha256, sha1, md5
    indicator_value = Column(String(500), nullable=False)
    normalized_value = Column(String(500), nullable=False, unique=True, index=True)

    first_seen = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    last_seen = Column(DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now)

    source_count = Column(Integer, nullable=False, default=0)
    confidence = Column(Float, nullable=False, default=0.0)  # Aggregated confidence 0.0 to 1.0
    reputation = Column(String(30), nullable=False, default="unknown", index=True)  # unknown, benign, suspicious, malicious
    status = Column(String(30), nullable=False, default="active", index=True)  # active, inactive, expired

    tags = Column(JSON, nullable=False, default=list)  # botnet, C2, malware, phishing
    indicator_metadata = Column("metadata", JSON, nullable=False, default=dict)

    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now)

    # Relationships
    observations = relationship("ThreatIntelObservation", backref="indicator", cascade="all, delete-orphan")
    enrichments = relationship("ThreatIntelEnrichment", backref="indicator", cascade="all, delete-orphan")

    def __repr__(self):
        return (
            f"<ThreatIndicator(id={self.id}, type='{self.indicator_type}', value='{self.normalized_value}', "
            f"reputation='{self.reputation}', status='{self.status}')>"
        )
