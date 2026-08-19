from sqlalchemy.orm import Session
from sqlalchemy import and_, desc
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple
from app.models.processed_security_event import ProcessedSecurityEvent

# Default duplicate detection window in seconds (5 minutes)
DEFAULT_DUPLICATE_WINDOW_SECONDS = 300


class LogDeduplicationService:
    """Service to detect duplicate security events within a time window."""

    @staticmethod
    def find_duplicate(
        db: Session,
        timestamp: Optional[datetime],
        event_category: str,
        normalized_action: str,
        normalized_status: str,
        username: Optional[str],
        source_ip: Optional[str],
        destination_ip: Optional[str],
        window_seconds: int = DEFAULT_DUPLICATE_WINDOW_SECONDS,
    ) -> Tuple[bool, Optional[int]]:
        """
        Check if an event matching the fingerprint exists within window_seconds.
        Returns: (is_duplicate: bool, original_event_id: Optional[int])
        """
        if not timestamp:
            return False, None

        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)

        window_start = timestamp - timedelta(seconds=window_seconds)

        # Build query matching event identity fingerprint
        query = (
            db.query(ProcessedSecurityEvent)
            .filter(
                and_(
                    ProcessedSecurityEvent.is_duplicate == False,  # Match original event
                    ProcessedSecurityEvent.event_category == event_category,
                    ProcessedSecurityEvent.normalized_action == normalized_action,
                    ProcessedSecurityEvent.normalized_status == normalized_status,
                    ProcessedSecurityEvent.timestamp >= window_start,
                    ProcessedSecurityEvent.timestamp <= timestamp,
                )
            )
        )

        # Match nullable fields if present
        if username:
            query = query.filter(ProcessedSecurityEvent.username == username)
        else:
            query = query.filter(ProcessedSecurityEvent.username.is_(None))

        if source_ip:
            query = query.filter(ProcessedSecurityEvent.source_ip == source_ip)
        else:
            query = query.filter(ProcessedSecurityEvent.source_ip.is_(None))

        if destination_ip:
            query = query.filter(ProcessedSecurityEvent.destination_ip == destination_ip)

        # Order by most recent original event
        original_event = query.order_by(desc(ProcessedSecurityEvent.timestamp)).first()

        if original_event:
            return True, original_event.id

        return False, None
