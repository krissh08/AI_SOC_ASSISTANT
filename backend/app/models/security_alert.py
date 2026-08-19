from sqlalchemy import Column, Integer, String, Text, Float, DateTime, JSON, ForeignKey, Table
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


# Junction table linking SecurityAlert to ProcessedSecurityEvent
security_alert_events = Table(
    "security_alert_events",
    Base.metadata,
    Column("alert_id", Integer, ForeignKey("security_alerts.id", ondelete="CASCADE"), primary_key=True),
    Column("processed_event_id", Integer, ForeignKey("processed_security_events.id", ondelete="CASCADE"), primary_key=True),
)


class SecurityAlert(Base):
    """Model representing a rule-based security alert generated from processed security events."""

    __tablename__ = "security_alerts"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    rule_id = Column(String(50), nullable=False, index=True)
    rule_name = Column(String(255), nullable=False)
    alert_type = Column(String(100), nullable=False, index=True)
    severity = Column(String(20), nullable=False, index=True)  # low, medium, high, critical
    priority = Column(Integer, nullable=False, default=2)  # 1=critical, 2=high, 3=medium, 4=low
    status = Column(String(30), nullable=False, default="new", index=True)  # new, acknowledged, investigating, resolved, false_positive

    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)

    username = Column(String(150), nullable=True, index=True)
    source_ip = Column(String(45), nullable=True, index=True)
    hostname = Column(String(255), nullable=True)

    first_seen = Column(DateTime(timezone=True), nullable=False)
    last_seen = Column(DateTime(timezone=True), nullable=False)
    event_count = Column(Integer, nullable=False, default=1)
    confidence = Column(Float, nullable=False, default=0.9)

    evidence = Column(JSON, nullable=False, default=dict)
    alert_metadata = Column("metadata", JSON, nullable=True, default=dict)

    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now)

    # Relationships
    events = relationship("ProcessedSecurityEvent", secondary=security_alert_events, backref="alerts")

    def __repr__(self):
        return (
            f"<SecurityAlert(id={self.id}, rule='{self.rule_id}', severity='{self.severity}', "
            f"status='{self.status}', events={self.event_count})>"
        )
