from typing import List, Dict
from datetime import timedelta, datetime, timezone
from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.security_alert import SecurityAlert
from app.models.ml_anomaly_result import MLAnomalyResult
from app.services.correlation.base_rule import BaseCorrelationRule, CorrelationResult


class PrivilegeFileActivityRule(BaseCorrelationRule):
    """
    CORR_PRIV_002: Privilege Change Followed By High File Activity
    Correlates a privilege change or escalation followed by high file access/download activity within 10 minutes.
    Correlation Keys: username, source_ip
    """

    correlation_rule_id = "CORR_PRIV_002"
    name = "Privilege Change Followed By High File Activity"
    incident_type = "suspicious_file_activity"
    severity = "high"
    trigger_sequence = "Privilege Change -> High File Activity / Downloads (within 10m)"
    window_minutes = 10
    description = "Correlates privilege grant or escalation events with subsequent high-volume file access or download operations."

    def evaluate(
        self,
        events: List[ProcessedSecurityEvent],
        alerts: List[SecurityAlert],
        anomalies: List[MLAnomalyResult],
    ) -> List[CorrelationResult]:
        results: List[CorrelationResult] = []

        file_alerts = [a for a in alerts if a.rule_id == "FILE_ACCESS_001"]
        priv_events = [
            e for e in events
            if e.event_category == "authorization"
            or e.normalized_action in {"privilege_grant", "grant_role", "permission_change"}
            or (e.features or {}).get("is_privileged_action") is True
        ]

        file_events = [
            e for e in events
            if e.event_category == "file_access" or (e.features or {}).get("is_file_operation") is True
        ]

        for priv_ev in priv_events:
            user = priv_ev.username
            priv_time = priv_ev.timestamp or datetime.now(timezone.utc)
            win_end = priv_time + timedelta(minutes=self.window_minutes)

            # Match file events after privilege change
            matching_files = [
                e for e in file_events
                if (e.username == user or e.source_ip == priv_ev.source_ip)
                and (e.timestamp or datetime.now(timezone.utc)) >= priv_time
                and (e.timestamp or datetime.now(timezone.utc)) <= win_end
            ]

            # Match file alerts
            matching_file_alerts = [
                a for a in file_alerts
                if (a.username == user or a.source_ip == priv_ev.source_ip)
                and a.first_seen >= priv_time
                and a.first_seen <= win_end
            ]

            if len(matching_files) >= 5 or len(matching_file_alerts) > 0:
                rel_ev_ids = [priv_ev.id] + [e.id for e in matching_files]
                rel_alert_ids = [a.id for a in matching_file_alerts]

                last_time = max(
                    [priv_time] +
                    [e.timestamp for e in matching_files if e.timestamp] +
                    [a.last_seen for a in matching_file_alerts]
                )

                result = CorrelationResult(
                    correlation_rule_id=self.correlation_rule_id,
                    name=self.name,
                    incident_type=self.incident_type,
                    severity=self.severity,
                    title=f"High File Activity Following Privilege Change for '{user or 'unknown'}'",
                    description=(
                        f"Unusually high file activity detected following a privilege change. User '{user}' "
                        f"executed action '{priv_ev.normalized_action}' and subsequently performed {len(matching_files)} file operation(s) "
                        f"within {self.window_minutes} minutes."
                    ),
                    confidence=0.85,
                    username=user,
                    source_ip=priv_ev.source_ip,
                    hostname=priv_ev.hostname,
                    first_seen=priv_time,
                    last_seen=last_time,
                    event_ids=rel_ev_ids,
                    alert_ids=rel_alert_ids,
                    anomaly_ids=[],
                    evidence={
                        "username": user,
                        "privilege_event_id": priv_ev.id,
                        "file_operations_count": len(matching_files),
                        "file_alerts_count": len(matching_file_alerts),
                        "time_window_minutes": self.window_minutes,
                    },
                )
                results.append(result)
                break

        return results
