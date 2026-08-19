from sqlalchemy import Column, Integer, String, Boolean, DateTime, JSON, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class SavedHunt(Base):
    """Model representing a saved threat hunting query definition."""

    __tablename__ = "saved_hunts"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    name = Column(String(150), nullable=False, index=True)
    description = Column(String(500), nullable=True)

    query_definition = Column(JSON, nullable=False, default=dict)
    created_by_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    is_public = Column(Boolean, nullable=False, default=True)

    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now)

    # Relationships
    created_by_user = relationship("User", backref="saved_hunts")

    def __repr__(self):
        return f"<SavedHunt(id={self.id}, name='{self.name}', created_by={self.created_by_user_id})>"
