from typing import Dict, Any, List
from sqlalchemy.orm import Session
from sqlalchemy import func, desc
from datetime import datetime

from app.models.security_alert import SecurityAlert


class AlertAnalytics:
    """Service providing alert metrics, top rule breakdowns, and recent alert tables."""

    @staticmethod
    def get_alert_analytics(
        db: Session,
        start_dt: datetime,
        end_dt: datetime,
        global_filters: Dict[str, Any] = None,
    ) -> Dict[str, Any]:
        """Aggregate alert breakdowns by rule, severity, status, and top rules."""
        query = db.query(SecurityAlert).filter(SecurityAlert.created_at >= start_dt).filter(SecurityAlert.created_at <= end_dt)

        if global_filters:
            if global_filters.get("severity"):
                query = query.filter(SecurityAlert.severity == global_filters["severity"].lower())

        alerts = query.all()
        total = len(alerts)

        by_rule: Dict[str, int] = {}
        by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        by_status = {"new": 0, "acknowledged": 0, "investigating": 0, "resolved": 0, "closed": 0, "false_positive": 0}

        for al in alerts:
            rule = al.rule_id or "UNKNOWN_RULE"
            by_rule[rule] = by_rule.get(rule, 0) + 1

            sev = (al.severity or "low").lower()
            if sev in by_severity:
                by_severity[sev] += 1

            st = (al.status or "new").lower()
            by_status[st] = by_status.get(st, 0) + 1

        top_rules = [
            {"rule_id": rule_id, "count": count}
            for rule_id, count in sorted(by_rule.items(), key=lambda x: x[1], reverse=True)[:10]
        ]

        return {
            "total": total,
            "by_rule": by_rule,
            "by_severity": by_severity,
            "by_status": by_status,
            "top_rules": top_rules,
        }

    @staticmethod
    def get_recent_alerts(db: Session, limit: int = 10) -> List[Dict[str, Any]]:
        """Retrieve recent security alerts for the dashboard table view."""
        alerts = (
            db.query(SecurityAlert)
            .order_by(desc(SecurityAlert.created_at))
            .limit(limit)
            .all()
        )
        return [
            {
                "alert_id": al.id,
                "title": al.title or f"Alert [{al.rule_id}]",
                "severity": al.severity,
                "rule_id": al.rule_id,
                "status": al.status,
                "created_at": al.created_at,
            }
            for al in alerts
        ]
