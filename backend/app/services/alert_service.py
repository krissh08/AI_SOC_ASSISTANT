from sqlalchemy.orm import Session
from sqlalchemy import func, desc, and_
from typing import Dict, Any, Optional, List
from datetime import datetime, timezone

from app.models.security_alert import SecurityAlert

VALID_STATUSES = {"new", "acknowledged", "investigating", "resolved", "false_positive"}


class AlertService:
    """Service to handle security alert querying, status transition lifecycle, and statistics calculation."""

    @staticmethod
    def update_alert_status(db: Session, alert_id: int, new_status: str, comment: Optional[str] = None) -> SecurityAlert:
        """Update an alert's status validation."""
        target_status = new_status.strip().lower()
        if target_status not in VALID_STATUSES:
            raise ValueError(
                f"Invalid status '{new_status}'. Allowed statuses are: {', '.join(sorted(VALID_STATUSES))}"
            )

        alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
        if not alert:
            raise ValueError(f"Security alert with ID {alert_id} was not found.")

        alert.status = target_status
        if comment:
            if not alert.alert_metadata:
                alert.alert_metadata = {}
            alert.alert_metadata.setdefault("status_history", []).append({
                "from": alert.status,
                "to": target_status,
                "comment": comment,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            })

        alert.updated_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(alert)
        return alert

    @staticmethod
    def get_alert_statistics(db: Session) -> Dict[str, Any]:
        """Aggregate alert metrics grouped by status and severity."""
        total_alerts = db.query(SecurityAlert).count()

        status_counts = (
            db.query(SecurityAlert.status, func.count(SecurityAlert.id))
            .group_by(SecurityAlert.status)
            .all()
        )

        status_dict = {
            "new": 0,
            "acknowledged": 0,
            "investigating": 0,
            "resolved": 0,
            "false_positive": 0,
        }
        for st, count in status_counts:
            if st in status_dict:
                status_dict[st] = count

        sev_counts = (
            db.query(SecurityAlert.severity, func.count(SecurityAlert.id))
            .group_by(SecurityAlert.severity)
            .all()
        )

        by_severity = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
        }
        for sev, count in sev_counts:
            if sev in by_severity:
                by_severity[sev] = count

        return {
            "total_alerts": total_alerts,
            "new": status_dict["new"],
            "acknowledged": status_dict["acknowledged"],
            "investigating": status_dict["investigating"],
            "resolved": status_dict["resolved"],
            "false_positive": status_dict["false_positive"],
            "by_severity": by_severity,
        }
