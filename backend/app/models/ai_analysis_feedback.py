from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class AIAnalysisFeedback(Base):
    """Model capturing analyst ratings and feedback on AI intelligence outputs."""

    __tablename__ = "ai_analysis_feedback"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    analysis_id = Column(Integer, ForeignKey("ai_analysis_records.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)

    rating = Column(String(30), nullable=False, index=True)  # helpful, not_helpful, incorrect
    comment = Column(Text, nullable=True)

    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)

    # Relationships
    analysis = relationship("AIAnalysisRecord", back_populates="feedback")
    user = relationship("User", foreign_keys=[user_id])

    def __repr__(self):
        return f"<AIAnalysisFeedback(id={self.id}, analysis_id={self.analysis_id}, rating='{self.rating}')>"
