from sqlalchemy import Column, Integer, String, DateTime, JSON, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class InvestigationSession(Base):
    """Model representing an analyst threat hunting investigation session."""

    __tablename__ = "investigation_sessions"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    title = Column(String(200), nullable=False, index=True)
    description = Column(String(1000), nullable=True)

    created_by_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    status = Column(String(30), nullable=False, default="active", index=True)  # active, completed, archived

    query_definition = Column(JSON, nullable=False, default=dict)
    notes = Column(JSON, nullable=False, default=list)  # List of dicts: [{"id": 1, "text": "...", "created_at": "...", "user_id": 1}]

    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now)

    # Relationships
    created_by_user = relationship("User", backref="investigation_sessions")
    evidence_items = relationship("InvestigationEvidence", backref="investigation", cascade="all, delete-orphan")

    def __repr__(self):
        return f"<InvestigationSession(id={self.id}, title='{self.title}', status='{self.status}')>"
