from sqlalchemy import Column, Integer, String, Float, DateTime, JSON, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class MLAnomalyResult(Base):
    """Model representing an unsupervised machine learning anomaly detection result."""

    __tablename__ = "ml_anomaly_results"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    processed_event_id = Column(Integer, ForeignKey("processed_security_events.id", ondelete="CASCADE"), nullable=False, index=True)
    model_id = Column(Integer, ForeignKey("ml_models.id", ondelete="CASCADE"), nullable=False, index=True)

    anomaly_score = Column(Float, nullable=False, index=True)  # Normalized 0.0 (normal) to 1.0 (anomalous)
    prediction = Column(String(20), nullable=False, index=True)  # "normal", "anomalous"
    severity = Column(String(20), nullable=False, index=True)  # "low", "medium", "high", "critical"

    explanation = Column(JSON, nullable=False, default=dict)
    features_used = Column(JSON, nullable=False, default=dict)

    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    # Relationships
    processed_event = relationship("ProcessedSecurityEvent", backref="ml_anomaly_results")
    model = relationship("MLModel", backref="anomaly_results")

    def __repr__(self):
        return (
            f"<MLAnomalyResult(id={self.id}, event_id={self.processed_event_id}, "
            f"score={self.anomaly_score:.3f}, prediction='{self.prediction}', severity='{self.severity}')>"
        )
