from sqlalchemy import Column, Integer, String, Float, DateTime, JSON, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class AIAnalysisRecord(Base):
    """Model storing historical records of AI security intelligence analyses."""

    __tablename__ = "ai_analysis_records"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    analysis_type = Column(String(50), nullable=False, index=True)  # triage, incident_intelligence, narrative, risk_explanation, recommendations
    target_type = Column(String(50), nullable=False, index=True)  # alert, incident
    target_id = Column(Integer, nullable=False, index=True)

    model_provider = Column(String(50), nullable=False, default="mock")
    model_name = Column(String(100), nullable=False, default="mock-llm-v1")
    model_version = Column(String(50), nullable=False, default="1.0.0")
    prompt_version = Column(String(50), nullable=False, default="1.0.0")

    result = Column(JSON, nullable=False, default=dict)
    confidence = Column(Float, nullable=False, default=0.85)

    created_by_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)

    # Relationships
    created_by = relationship("User", foreign_keys=[created_by_user_id])
    feedback = relationship("AIAnalysisFeedback", back_populates="analysis", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<AIAnalysisRecord(id={self.id}, type='{self.analysis_type}', target='{self.target_type}:{self.target_id}', confidence={self.confidence})>"
