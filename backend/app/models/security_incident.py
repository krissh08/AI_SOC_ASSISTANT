from sqlalchemy import Column, Integer, String, Text, Float, DateTime, JSON, ForeignKey, Table
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


# Junction table linking SecurityIncident to ProcessedSecurityEvent
security_incident_events = Table(
    "security_incident_events",
    Base.metadata,
    Column("incident_id", Integer, ForeignKey("security_incidents.id", ondelete="CASCADE"), primary_key=True),
    Column("processed_event_id", Integer, ForeignKey("processed_security_events.id", ondelete="CASCADE"), primary_key=True),
)

# Junction table linking SecurityIncident to SecurityAlert
security_incident_alerts = Table(
    "security_incident_alerts",
    Base.metadata,
    Column("incident_id", Integer, ForeignKey("security_incidents.id", ondelete="CASCADE"), primary_key=True),
    Column("alert_id", Integer, ForeignKey("security_alerts.id", ondelete="CASCADE"), primary_key=True),
)

# Junction table linking SecurityIncident to MLAnomalyResult
security_incident_anomalies = Table(
    "security_incident_anomalies",
    Base.metadata,
    Column("incident_id", Integer, ForeignKey("security_incidents.id", ondelete="CASCADE"), primary_key=True),
    Column("anomaly_result_id", Integer, ForeignKey("ml_anomaly_results.id", ondelete="CASCADE"), primary_key=True),
)


class SecurityIncident(Base):
    """Model representing a high-level security incident correlated from multiple events, alerts, and ML anomalies."""

    __tablename__ = "security_incidents"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    incident_type = Column(String(100), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)

    severity = Column(String(20), nullable=False, index=True)  # low, medium, high, critical
    priority = Column(String(20), nullable=False, default="medium", index=True)  # low, medium, high, urgent
    status = Column(String(30), nullable=False, default="new", index=True)  # new, acknowledged, investigating, contained, resolved, false_positive
    confidence = Column(Float, nullable=False, default=0.8)  # Deterministic score 0.0 to 1.0

    username = Column(String(150), nullable=True, index=True)
    source_ip = Column(String(45), nullable=True, index=True)
    hostname = Column(String(255), nullable=True)

    assigned_to = Column(String(100), nullable=True, index=True)

    first_seen = Column(DateTime(timezone=True), nullable=False)
    last_seen = Column(DateTime(timezone=True), nullable=False)

    event_count = Column(Integer, nullable=False, default=0)
    alert_count = Column(Integer, nullable=False, default=0)
    anomaly_count = Column(Integer, nullable=False, default=0)

    evidence = Column(JSON, nullable=False, default=dict)
    correlation_rule_id = Column(String(50), nullable=False, index=True)

    resolution_type = Column(String(50), nullable=True)  # confirmed_incident, false_positive, benign_activity, duplicate, insufficient_evidence, other
    resolution_summary = Column(Text, nullable=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)

    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now)

    # Relationships
    events = relationship("ProcessedSecurityEvent", secondary=security_incident_events, backref="incidents")
    alerts = relationship("SecurityAlert", secondary=security_incident_alerts, backref="incidents")
    anomalies = relationship("MLAnomalyResult", secondary=security_incident_anomalies, backref="incidents")

    def __repr__(self):
        return (
            f"<SecurityIncident(id={self.id}, type='{self.incident_type}', severity='{self.severity}', "
            f"status='{self.status}', assigned_to='{self.assigned_to}')>"
        )
