from typing import Dict, Any, List, Optional
from datetime import datetime
from sqlalchemy.orm import Session
from sqlalchemy import func, or_

from app.models.security_incident import SecurityIncident
from app.models.security_alert import SecurityAlert
from app.models.ml_anomaly_result import MLAnomalyResult
from app.models.threat_indicator import ThreatIndicator
from app.models.processed_security_event import ProcessedSecurityEvent


class RiskService:
    """Deterministic, explainable Observed Security Risk Score engine (0 - 100)."""

    @classmethod
    def calculate_observed_risk_score(
        cls,
        db: Session,
        start_dt: Optional[datetime] = None,
        end_dt: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Compute reproducible Observed Security Risk Score with granular factor breakdown."""
        factors: List[Dict[str, Any]] = []
        total_score = 0.0

        # 1. Critical Active Incidents (Weight max: 25 points)
        crit_inc = (
            db.query(func.count(SecurityIncident.id))
            .filter(
                SecurityIncident.severity == "critical",
                SecurityIncident.status.in_(["new", "open", "in_progress", "investigating"]),
            )
            .scalar() or 0
        )
        crit_contrib = min(25.0, crit_inc * 12.5)
        total_score += crit_contrib
        factors.append({
            "factor": "critical_active_incidents",
            "title": "Critical Active Incidents",
            "count": crit_inc,
            "contribution": round(crit_contrib, 1),
            "max_points": 25.0,
        })

        # 2. High Active Incidents (Weight max: 20 points)
        high_inc = (
            db.query(func.count(SecurityIncident.id))
            .filter(
                SecurityIncident.severity == "high",
                SecurityIncident.status.in_(["new", "open", "in_progress", "investigating"]),
            )
            .scalar() or 0
        )
        high_contrib = min(20.0, high_inc * 5.0)
        total_score += high_contrib
        factors.append({
            "factor": "high_active_incidents",
            "title": "High Active Incidents",
            "count": high_inc,
            "contribution": round(high_contrib, 1),
            "max_points": 20.0,
        })

        # 3. Open Rule Alerts (Weight max: 15 points)
        open_alerts = (
            db.query(func.count(SecurityAlert.id))
            .filter(SecurityAlert.status.in_(["new", "open", "investigating"]))
            .scalar() or 0
        )
        alert_contrib = min(15.0, open_alerts * 1.5)
        total_score += alert_contrib
        factors.append({
            "factor": "open_security_alerts",
            "title": "Open Rule Alerts",
            "count": open_alerts,
            "contribution": round(alert_contrib, 1),
            "max_points": 15.0,
        })

        # 4. ML Behavioral Anomalies (Weight max: 15 points)
        anomalies_count = db.query(func.count(MLAnomalyResult.id)).scalar() or 0
        anom_contrib = min(15.0, anomalies_count * 3.0)
        total_score += anom_contrib
        factors.append({
            "factor": "ml_behavioral_anomalies",
            "title": "ML Behavioral Anomalies",
            "count": anomalies_count,
            "contribution": round(anom_contrib, 1),
            "max_points": 15.0,
        })

        # 5. Threat Intelligence Matches (Weight max: 15 points)
        ti_matches = (
            db.query(func.count(ThreatIndicator.id))
            .filter(ThreatIndicator.reputation.in_(["suspicious", "malicious"]))
            .scalar() or 0
        )
        ti_contrib = min(15.0, ti_matches * 5.0)
        total_score += ti_contrib
        factors.append({
            "factor": "threat_intelligence_matches",
            "title": "Threat Intelligence Matches",
            "count": ti_matches,
            "contribution": round(ti_contrib, 1),
            "max_points": 15.0,
        })

        # 6. Authentication Failures (Weight max: 10 points)
        auth_failures = (
            db.query(func.count(ProcessedSecurityEvent.id))
            .filter(
                ProcessedSecurityEvent.event_category == "authentication",
                ProcessedSecurityEvent.normalized_status == "failure",
            )
            .scalar() or 0
        )
        auth_contrib = min(10.0, auth_failures * 1.0)
        total_score += auth_contrib
        factors.append({
            "factor": "authentication_failures",
            "title": "Authentication Failures",
            "count": auth_failures,
            "contribution": round(auth_contrib, 1),
            "max_points": 10.0,
        })

        final_score = int(round(min(100.0, total_score)))

        # Risk Level Mapping
        if final_score >= 75:
            level = "Critical"
        elif final_score >= 50:
            level = "High"
        elif final_score >= 25:
            level = "Moderate"
        else:
            level = "Low"

        return {
            "score": final_score,
            "level": level,
            "factors": factors,
        }
