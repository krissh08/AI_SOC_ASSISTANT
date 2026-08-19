from typing import Dict, Any
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.models.processed_security_event import ProcessedSecurityEvent


class RarityEngine:
    """Engine evaluating statistical rarity score (0.0 - 1.0) for threat hunting indicators."""

    @classmethod
    def calculate_rarity_score(cls, db: Session, event_dict: Dict[str, Any]) -> float:
        """Calculate rarity score based on historical baseline frequency of user+host and user+source_ip pairs."""
        user = event_dict.get("username")
        host = event_dict.get("hostname")
        src_ip = event_dict.get("source_ip")

        if not user:
            return 0.0

        total_user_events = (
            db.query(func.count(ProcessedSecurityEvent.id))
            .filter(ProcessedSecurityEvent.username == user)
            .scalar() or 0
        )

        if total_user_events < 5:
            return 0.85  # Rare new user baseline

        pair_count = 0
        if host:
            pair_count = (
                db.query(func.count(ProcessedSecurityEvent.id))
                .filter(
                    ProcessedSecurityEvent.username == user,
                    ProcessedSecurityEvent.hostname == host,
                )
                .scalar() or 0
            )
        elif src_ip:
            pair_count = (
                db.query(func.count(ProcessedSecurityEvent.id))
                .filter(
                    ProcessedSecurityEvent.username == user,
                    ProcessedSecurityEvent.source_ip == src_ip,
                )
                .scalar() or 0
            )

        freq_ratio = pair_count / float(total_user_events)
        rarity_score = round(1.0 - freq_ratio, 2)
        return max(0.0, min(1.0, rarity_score))
