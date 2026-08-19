from typing import Dict, Any, List
from sqlalchemy.orm import Session
from sqlalchemy import func
from datetime import datetime, timezone, timedelta

from app.models.security_incident import SecurityIncident


class IncidentAnalytics:
    """Service providing aggregated incident metrics and time-series trend analysis."""

    @staticmethod
    def get_incident_analytics(
        db: Session,
        start_dt: datetime,
        end_dt: datetime,
        global_filters: Dict[str, Any] = None,
    ) -> Dict[str, Any]:
        """Aggregate incident breakdowns by severity, status, type, priority, and assignee."""
        query = db.query(SecurityIncident).filter(SecurityIncident.created_at >= start_dt).filter(SecurityIncident.created_at <= end_dt)

        if global_filters:
            if global_filters.get("severity"):
                query = query.filter(SecurityIncident.severity == global_filters["severity"].lower())
            if global_filters.get("incident_status"):
                query = query.filter(SecurityIncident.status == global_filters["incident_status"].lower())
            if global_filters.get("incident_type"):
                query = query.filter(SecurityIncident.incident_type == global_filters["incident_type"].lower())
            if global_filters.get("assigned_to"):
                query = query.filter(SecurityIncident.assigned_to == global_filters["assigned_to"])

        incidents = query.all()
        total = len(incidents)

        by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        by_status = {"new": 0, "open": 0, "acknowledged": 0, "investigating": 0, "contained": 0, "resolved": 0, "closed": 0, "false_positive": 0}
        by_type: Dict[str, int] = {}
        by_priority = {"low": 0, "medium": 0, "high": 0, "urgent": 0}
        by_assignee: Dict[str, int] = {}

        for inc in incidents:
            sev = (inc.severity or "low").lower()
            if sev in by_severity:
                by_severity[sev] += 1

            st = (inc.status or "new").lower()
            by_status[st] = by_status.get(st, 0) + 1

            itype = (inc.incident_type or "unknown").lower()
            by_type[itype] = by_type.get(itype, 0) + 1

            prio = (inc.priority or "medium").lower()
            if prio in by_priority:
                by_priority[prio] += 1

            assignee = inc.assigned_to or "Unassigned"
            by_assignee[assignee] = by_assignee.get(assignee, 0) + 1

        return {
            "total": total,
            "by_severity": by_severity,
            "by_status": by_status,
            "by_type": by_type,
            "by_priority": by_priority,
            "by_assignee": by_assignee,
        }

    @staticmethod
    def get_incident_trend(
        db: Session,
        start_dt: datetime,
        end_dt: datetime,
        severity_filter: str = None,
    ) -> Dict[str, Any]:
        """Generate time-series bucketed trend data adapting to time range."""
        delta = end_dt - start_dt

        if delta <= timedelta(hours=24):
            bucket_unit = "hour"
            step = timedelta(hours=1)
        elif delta <= timedelta(days=7):
            bucket_unit = "day"
            step = timedelta(days=1)
        else:
            bucket_unit = "day"
            step = timedelta(days=1)

        query = db.query(SecurityIncident).filter(SecurityIncident.created_at >= start_dt).filter(SecurityIncident.created_at <= end_dt)
        if severity_filter and severity_filter.lower() != "all":
            query = query.filter(SecurityIncident.severity == severity_filter.lower())

        incidents = query.all()

        # Build chronological bucket points
        buckets: Dict[datetime, Dict[str, int]] = {}
        curr = start_dt
        while curr <= end_dt:
            if bucket_unit == "hour":
                b_key = curr.replace(minute=0, second=0, microsecond=0)
            else:
                b_key = curr.replace(hour=0, minute=0, second=0, microsecond=0)

            if b_key not in buckets:
                buckets[b_key] = {"count": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}
            curr += step

        for inc in incidents:
            dt = inc.created_at
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)

            if bucket_unit == "hour":
                b_key = dt.replace(minute=0, second=0, microsecond=0)
            else:
                b_key = dt.replace(hour=0, minute=0, second=0, microsecond=0)

            if b_key in buckets:
                buckets[b_key]["count"] += 1
                sev = (inc.severity or "low").lower()
                if sev in buckets[b_key]:
                    buckets[b_key][sev] += 1

        trend_points = []
        for b_time in sorted(buckets.keys()):
            b_data = buckets[b_time]
            trend_points.append({
                "timestamp": b_time,
                "count": b_data["count"],
                "critical": b_data["critical"],
                "high": b_data["high"],
                "medium": b_data["medium"],
                "low": b_data["low"],
            })

        return {
            "bucket_unit": bucket_unit,
            "data": trend_points,
        }
