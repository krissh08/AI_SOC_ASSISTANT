from sqlalchemy import Column, Integer, String, Float, DateTime, JSON
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class MLModel(Base):
    """Model representing metadata and storage information for trained Machine Learning models."""

    __tablename__ = "ml_models"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    model_name = Column(String(100), nullable=False, default="security_event_anomaly_detector")
    model_type = Column(String(50), nullable=False, default="IsolationForest")
    version = Column(String(30), nullable=False, index=True)  # e.g., "1.0.0"
    status = Column(String(20), nullable=False, default="active", index=True)  # "active", "archived"

    feature_schema = Column(JSON, nullable=False, default=list)
    training_samples = Column(Integer, nullable=False, default=0)
    contamination = Column(Float, nullable=False, default=0.05)
    model_path = Column(String(255), nullable=False)

    metrics = Column(JSON, nullable=True, default=dict)
    trained_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    def __repr__(self):
        return (
            f"<MLModel(id={self.id}, name='{self.model_name}', version='{self.version}', "
            f"type='{self.model_type}', status='{self.status}', samples={self.training_samples})>"
        )
