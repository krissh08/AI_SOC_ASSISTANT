from typing import List
from datetime import timedelta, datetime, timezone
from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.security_alert import SecurityAlert
from app.models.ml_anomaly_result import MLAnomalyResult
from app.services.correlation.base_rule import BaseCorrelationRule, CorrelationResult


class UnusualAdminActivityRule(BaseCorrelationRule):
    """
    CORR_ADMIN_001: Unusual Admin Account Activity
    Correlates administrative user actions, ML anomalies, and sensitive operations outside business hours within 15 minutes.
    Correlation Key: username, source_ip
    """

    correlation_rule_id = "CORR_ADMIN_001"
    name = "Unusual Admin Account Activity"
    incident_type = "suspicious_access"
    severity = "high"
    trigger_sequence = "Privileged User + ML Anomaly + Off-Hours Sensitive Operation (within 15m)"
    window_minutes = 15
    description = "Correlates administrative privileges, ML behavioral anomalies, and sensitive system operations occurring outside normal business hours."

    def evaluate(
        self,
        events: List[ProcessedSecurityEvent],
        alerts: List[SecurityAlert],
        anomalies: List[MLAnomalyResult],
    ) -> List[CorrelationResult]:
        results: List[CorrelationResult] = []

        admin_alerts = [a for a in alerts if a.rule_id == "ADMIN_ACTIVITY_001"]

        # Admin / Privileged events outside business hours
        off_hours_admin_evs = [
            e for e in events
            if ((e.features or {}).get("is_privileged_username") is True or e.username in {"admin", "root", "system"})
            and ((e.features or {}).get("is_business_hours") is False or (e.timestamp and (e.timestamp.hour < 7 or e.timestamp.hour > 19)))
        ]

        for ev in off_hours_admin_evs:
            user = ev.username or "admin"
            ev_time = ev.timestamp or datetime.now(timezone.utc)
            win_start = ev_time - timedelta(minutes=self.window_minutes)
            win_end = ev_time + timedelta(minutes=self.window_minutes)

            # Check matching ML anomalies
            matching_anomalies = []
            for anom in anomalies:
                anom_ev = anom.processed_event
                if anom_ev and (anom_ev.username == user or anom_ev.source_ip == ev.source_ip):
                    anom_time = anom_ev.timestamp or datetime.now(timezone.utc)
                    if anom_time >= win_start and anom_time <= win_end:
                        matching_anomalies.append(anom)

            # Check matching admin alerts
            matching_alerts = [
                a for a in admin_alerts
                if (a.username == user or a.source_ip == ev.source_ip)
                and a.first_seen >= win_start and a.first_seen <= win_end
            ]

            if matching_anomalies or matching_alerts:
                rel_ev_ids = [ev.id] + [a.processed_event_id for a in matching_anomalies if a.processed_event_id]
                rel_alert_ids = [a.id for a in matching_alerts]
                rel_anom_ids = [a.id for a in matching_anomalies]

                result = CorrelationResult(
                    correlation_rule_id=self.correlation_rule_id,
                    name=self.name,
                    incident_type=self.incident_type,
                    severity=self.severity,
                    title=f"Unusual Off-Hours Admin Activity for '{user}'",
                    description=(
                        f"Unusual administrative activity detected outside standard business hours. Account '{user}' "
                        f"executed sensitive operation '{ev.normalized_action}' alongside {len(matching_anomalies)} ML anomaly signal(s) "
                        f"and {len(matching_alerts)} administrative alert(s)."
                    ),
                    confidence=0.90,
                    username=user,
                    source_ip=ev.source_ip,
                    hostname=ev.hostname,
                    first_seen=win_start,
                    last_seen=win_end,
                    event_ids=list(set(rel_ev_ids)),
                    alert_ids=rel_alert_ids,
                    anomaly_ids=rel_anom_ids,
                    evidence={
                        "username": user,
                        "action": ev.normalized_action,
                        "off_hours": True,
                        "ml_anomalies_count": len(matching_anomalies),
                        "admin_alerts_count": len(matching_alerts),
                        "time_window_minutes": self.window_minutes,
                    },
                )
                results.append(result)
                break

        return results
