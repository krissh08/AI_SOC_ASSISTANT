from typing import Dict, Any, List
from sqlalchemy.orm import Session
from sqlalchemy import func, desc
from datetime import datetime

from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.security_incident import SecurityIncident


class EventAnalytics:
    """Service providing event metrics, top source IP breakdowns, and top user analytics."""

    @staticmethod
    def get_event_analytics(
        db: Session,
        start_dt: datetime,
        end_dt: datetime,
        global_filters: Dict[str, Any] = None,
    ) -> Dict[str, Any]:
        """Aggregate processed events by category, subcategory, status, and source."""
        query = db.query(ProcessedSecurityEvent).filter(ProcessedSecurityEvent.created_at >= start_dt).filter(ProcessedSecurityEvent.created_at <= end_dt)

        if global_filters:
            if global_filters.get("event_category"):
                query = query.filter(ProcessedSecurityEvent.event_category == global_filters["event_category"].lower())
            if global_filters.get("source"):
                query = query.filter(ProcessedSecurityEvent.source == global_filters["source"])

        events = query.all()
        total_events = len(events)

        by_category: Dict[str, int] = {}
        by_subcategory: Dict[str, int] = {}
        by_status: Dict[str, int] = {}
        by_source: Dict[str, int] = {}

        for ev in events:
            cat = (ev.event_category or "unknown").lower()
            by_category[cat] = by_category.get(cat, 0) + 1

            sub = (ev.event_subcategory or "general").lower()
            by_subcategory[sub] = by_subcategory.get(sub, 0) + 1

            st = (ev.normalized_status or "processed").lower()
            by_status[st] = by_status.get(st, 0) + 1

            src = ev.source or "default"
            by_source[src] = by_source.get(src, 0) + 1

        return {
            "total_events": total_events,
            "by_category": by_category,
            "by_subcategory": by_subcategory,
            "by_status": by_status,
            "by_source": by_source,
        }

    @staticmethod
    def get_top_source_ips(db: Session, start_dt: datetime, end_dt: datetime, limit: int = 10) -> List[Dict[str, Any]]:
        """Return top source IPs by event frequency and associated incident counts."""
        ip_counts = (
            db.query(ProcessedSecurityEvent.source_ip, func.count(ProcessedSecurityEvent.id))
            .filter(ProcessedSecurityEvent.created_at >= start_dt)
            .filter(ProcessedSecurityEvent.created_at <= end_dt)
            .filter(ProcessedSecurityEvent.source_ip.isnot(None))
            .group_by(ProcessedSecurityEvent.source_ip)
            .order_by(desc(func.count(ProcessedSecurityEvent.id)))
            .limit(limit)
            .all()
        )

        results = []
        for ip, cnt in ip_counts:
            inc_cnt = (
                db.query(SecurityIncident)
                .filter(SecurityIncident.source_ip == ip)
                .count()
            )
            results.append({
                "source_ip": ip,
                "event_count": cnt,
                "incident_count": inc_cnt,
            })
        return results

    @staticmethod
    def get_top_users(db: Session, start_dt: datetime, end_dt: datetime, limit: int = 10) -> List[Dict[str, Any]]:
        """Return top usernames by event count, failed login count, and incident count."""
        user_counts = (
            db.query(ProcessedSecurityEvent.username, func.count(ProcessedSecurityEvent.id))
            .filter(ProcessedSecurityEvent.created_at >= start_dt)
            .filter(ProcessedSecurityEvent.created_at <= end_dt)
            .filter(ProcessedSecurityEvent.username.isnot(None))
            .group_by(ProcessedSecurityEvent.username)
            .order_by(desc(func.count(ProcessedSecurityEvent.id)))
            .limit(limit)
            .all()
        )

        results = []
        for user, cnt in user_counts:
            failed_cnt = (
                db.query(ProcessedSecurityEvent)
                .filter(ProcessedSecurityEvent.username == user)
                .filter(ProcessedSecurityEvent.normalized_status == "FAILURE")
                .count()
            )
            inc_cnt = (
                db.query(SecurityIncident)
                .filter(SecurityIncident.username == user)
                .count()
            )
            results.append({
                "username": user,
                "event_count": cnt,
                "failed_login_count": failed_cnt,
                "incident_count": inc_cnt,
            })
        return results
