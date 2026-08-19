from sqlalchemy import Column, Integer, String, Boolean, DateTime, JSON, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
from app.core.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class AuthenticationAuditLog(Base):
    """Model representing an append-only authentication and authorization security audit log."""

    __tablename__ = "authentication_audit_logs"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)

    event_type = Column(String(50), nullable=False, index=True)  # login_success, login_failure, logout, account_locked, role_changed, etc.
    success = Column(Boolean, nullable=False, default=True, index=True)

    source_ip = Column(String(45), nullable=True)
    user_agent = Column(String(255), nullable=True)
    log_metadata = Column("metadata", JSON, nullable=False, default=dict)

    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    # Relationships
    user = relationship("User", backref="auth_audit_logs")

    def __repr__(self):
        return f"<AuthenticationAuditLog(id={self.id}, event='{self.event_type}', user_id={self.user_id}, success={self.success})>"
