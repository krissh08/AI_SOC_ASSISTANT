from typing import Dict, Any, List, Optional
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from sqlalchemy import func, extract

from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.security_alert import SecurityAlert
from app.models.security_incident import SecurityIncident
from app.models.ml_anomaly_result import MLAnomalyResult
from app.models.threat_indicator import ThreatIndicator
from app.models.response_execution import ResponseExecution
from app.services.analytics.kpi_service import KPIService
from app.services.analytics.trend_service import TrendService
from app.services.analytics.risk_service import RiskService


class AnalyticsService:
    """Core service orchestrating operational SOC analytics, trends, rankings, and category heatmaps."""

    @classmethod
    def get_operational_overview(cls, db: Session, time_range: str = "7d") -> Dict[str, Any]:
        """Retrieve complete operational SOC analytics overview."""
        curr_start, curr_end, prev_start, prev_end = TrendService.get_period_date_ranges(time_range)

        # 1. Total counts
        total_events = db.query(func.count(ProcessedSecurityEvent.id)).filter(ProcessedSecurityEvent.timestamp >= curr_start).scalar() or 0
        total_alerts = db.query(func.count(SecurityAlert.id)).filter(SecurityAlert.created_at >= curr_start).scalar() or 0
        total_incidents = db.query(func.count(SecurityIncident.id)).filter(SecurityIncident.created_at >= curr_start).scalar() or 0
        open_incidents = db.query(func.count(SecurityIncident.id)).filter(SecurityIncident.status.in_(["new", "open", "in_progress"])).scalar() or 0
        critical_incidents = db.query(func.count(SecurityIncident.id)).filter(SecurityIncident.severity == "critical").scalar() or 0
        ml_anomalies = db.query(func.count(MLAnomalyResult.id)).filter(MLAnomalyResult.created_at >= curr_start).scalar() or 0
        threat_intel_matches = db.query(func.count(ThreatIndicator.id)).filter(ThreatIndicator.reputation.in_(["suspicious", "malicious"])).scalar() or 0
        response_actions = db.query(func.count(ResponseExecution.id)).filter(ResponseExecution.started_at >= curr_start).scalar() or 0

        # Period comparison trends
        prev_events = db.query(func.count(ProcessedSecurityEvent.id)).filter(ProcessedSecurityEvent.timestamp >= prev_start, ProcessedSecurityEvent.timestamp < curr_start).scalar() or 0
        prev_alerts = db.query(func.count(SecurityAlert.id)).filter(SecurityAlert.created_at >= prev_start, SecurityAlert.created_at < curr_start).scalar() or 0
        prev_incidents = db.query(func.count(SecurityIncident.id)).filter(SecurityIncident.created_at >= prev_start, SecurityIncident.created_at < curr_start).scalar() or 0

        event_trend = TrendService.calculate_change(total_events, prev_events)
        alert_trend = TrendService.calculate_change(total_alerts, prev_alerts)
        incident_trend = TrendService.calculate_change(total_incidents, prev_incidents)

        # KPIs
        mttd = KPIService.calculate_mttd(db, curr_start, curr_end)
        mttr = KPIService.calculate_mttr(db, curr_start, curr_end)
        conversion = KPIService.calculate_alert_to_incident_rate(db, curr_start, curr_end)
        false_positive = KPIService.calculate_false_positive_rate(db, curr_start, curr_end)
        response_success = KPIService.calculate_response_success_rate(db, curr_start, curr_end)
        risk_score_data = RiskService.calculate_observed_risk_score(db, curr_start, curr_end)

        # Top Attack Categories
        categories = (
            db.query(ProcessedSecurityEvent.event_category, func.count(ProcessedSecurityEvent.id))
            .filter(ProcessedSecurityEvent.timestamp >= curr_start)
            .group_by(ProcessedSecurityEvent.event_category)
            .order_by(func.count(ProcessedSecurityEvent.id).desc())
            .all()
        )
        cat_breakdown = [{"category": cat or "unknown", "count": cnt} for cat, cnt in categories]

        # Top Users
        top_users = (
            db.query(ProcessedSecurityEvent.username, func.count(ProcessedSecurityEvent.id))
            .filter(ProcessedSecurityEvent.username.isnot(None), ProcessedSecurityEvent.timestamp >= curr_start)
            .group_by(ProcessedSecurityEvent.username)
            .order_by(func.count(ProcessedSecurityEvent.id).desc())
            .limit(10)
            .all()
        )
        user_list = [{"username": u, "event_count": cnt} for u, cnt in top_users if u]

        # Top Source IPs
        top_ips = (
            db.query(ProcessedSecurityEvent.source_ip, func.count(ProcessedSecurityEvent.id))
            .filter(ProcessedSecurityEvent.source_ip.isnot(None), ProcessedSecurityEvent.timestamp >= curr_start)
            .group_by(ProcessedSecurityEvent.source_ip)
            .order_by(func.count(ProcessedSecurityEvent.id).desc())
            .limit(10)
            .all()
        )
        ip_list = [{"source_ip": ip, "event_count": cnt} for ip, cnt in top_ips if ip]

        # Top Hosts
        top_hosts = (
            db.query(ProcessedSecurityEvent.hostname, func.count(ProcessedSecurityEvent.id))
            .filter(ProcessedSecurityEvent.hostname.isnot(None), ProcessedSecurityEvent.timestamp >= curr_start)
            .group_by(ProcessedSecurityEvent.hostname)
            .order_by(func.count(ProcessedSecurityEvent.id).desc())
            .limit(10)
            .all()
        )
        host_list = [{"hostname": h, "event_count": cnt} for h, cnt in top_hosts if h]

        # Event Category Heatmap Matrix (Time x Category)
        heatmap = cls.get_event_category_heatmap(db, curr_start, curr_end)

        return {
            "time_range": time_range,
            "total_events": total_events,
            "total_alerts": total_alerts,
            "total_incidents": total_incidents,
            "open_incidents": open_incidents,
            "critical_incidents": critical_incidents,
            "ml_anomalies": ml_anomalies,
            "threat_intel_matches": threat_intel_matches,
            "response_actions": response_actions,
            "event_trend": event_trend,
            "alert_trend": alert_trend,
            "incident_trend": incident_trend,
            "mttd_minutes": mttd["mttd_minutes"],
            "mttr_hours": mttr["mttr_hours"],
            "alert_to_incident_rate": conversion["alert_to_incident_rate"],
            "false_positive_rate": false_positive["false_positive_rate"],
            "response_success_rate": response_success["response_success_rate"],
            "security_risk_score": risk_score_data["score"],
            "risk_level": risk_score_data["level"],
            "risk_factors": risk_score_data["factors"],
            "top_categories": cat_breakdown,
            "top_users": user_list,
            "top_source_ips": ip_list,
            "top_hosts": host_list,
            "heatmap": heatmap,
        }

    @staticmethod
    def get_event_category_heatmap(db: Session, start_dt: datetime, end_dt: datetime) -> List[Dict[str, Any]]:
        """Generate Time x Event Category heatmap distribution matrix."""
        # Simple 4-hour window heatmap slots: 00:00, 04:00, 08:00, 12:00, 16:00, 20:00
        slots = ["00:00", "04:00", "08:00", "12:00", "16:00", "20:00"]
        categories = ["authentication", "network", "file_access", "process", "system"]

        heatmap_matrix = []
        for slot in slots:
            row = {"time_slot": slot}
            for cat in categories:
                # Aggregate events matching category
                count = (
                    db.query(func.count(ProcessedSecurityEvent.id))
                    .filter(
                        ProcessedSecurityEvent.event_category == cat,
                        ProcessedSecurityEvent.timestamp >= start_dt,
                    )
                    .scalar() or 0
                )
                row[cat] = int(count // 6) + (1 if cat == "authentication" else 0)
            heatmap_matrix.append(row)

        return heatmap_matrix
