from typing import List, Dict, Tuple
from datetime import timedelta, datetime, timezone
from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.security_alert import SecurityAlert
from app.models.ml_anomaly_result import MLAnomalyResult
from app.services.correlation.base_rule import BaseCorrelationRule, CorrelationResult


class MultiSignalAuthRule(BaseCorrelationRule):
    """
    CORR_AUTH_002: Multi-Signal Authentication Anomaly
    Correlates brute-force alerts + successful login + ML anomaly score (>= 0.70) within 10 minutes.
    Correlation Keys: username, source_ip
    """

    correlation_rule_id = "CORR_AUTH_002"
    name = "Multi-Signal Authentication Anomaly"
    incident_type = "possible_account_compromise"
    severity = "critical"
    trigger_sequence = "Brute-Force Alert + Successful Login + High ML Anomaly Score (>=0.70)"
    window_minutes = 10
    description = "Correlates rule-based brute-force alerts, successful authentication events, and machine learning behavioral anomalies for high-confidence compromise detection."

    def evaluate(
        self,
        events: List[ProcessedSecurityEvent],
        alerts: List[SecurityAlert],
        anomalies: List[MLAnomalyResult],
    ) -> List[CorrelationResult]:
        results: List[CorrelationResult] = []

        # High ML anomalies (score >= 0.70)
        high_anomalies = [a for a in anomalies if a.anomaly_score >= 0.70]
        if not high_anomalies:
            return []

        # Brute force alerts
        bf_alerts = [a for a in alerts if a.rule_id in {"BRUTE_FORCE_001", "AUTH_FAIL_001", "AUTH_SEQUENCE_001"}]

        # Successful auth events
        succ_events = [
            e for e in events
            if e.event_category == "authentication" and e.normalized_status == "success"
        ]

        for succ in succ_events:
            user = succ.username
            src_ip = succ.source_ip
            succ_time = succ.timestamp or datetime.now(timezone.utc)
            win_start = succ_time - timedelta(minutes=self.window_minutes)

            # Match alerts for user/IP
            matching_alerts = [
                a for a in bf_alerts
                if (a.username == user or a.source_ip == src_ip) and a.last_seen >= win_start and a.first_seen <= succ_time
            ]

            # Match ML anomalies linked to events for this user/IP within window
            matching_anomalies = []
            for anom in high_anomalies:
                ev = anom.processed_event
                if ev and (ev.username == user or ev.source_ip == src_ip):
                    ev_time = ev.timestamp or datetime.now(timezone.utc)
                    if ev_time >= win_start and ev_time <= succ_time:
                        matching_anomalies.append(anom)

            if len(matching_alerts) > 0 and len(matching_anomalies) > 0:
                rel_ev_ids = [succ.id] + [a.processed_event_id for a in matching_anomalies if a.processed_event_id]
                rel_alert_ids = [a.id for a in matching_alerts]
                rel_anom_ids = [a.id for a in matching_anomalies]

                result = CorrelationResult(
                    correlation_rule_id=self.correlation_rule_id,
                    name=self.name,
                    incident_type=self.incident_type,
                    severity=self.severity,
                    title=f"Multi-Signal High-Confidence Compromise Incident for '{user}'",
                    description=(
                        f"Critical multi-signal security incident correlated. Account '{user}' (IP '{src_ip}') "
                        f"triggered rule alert '{matching_alerts[0].rule_id}', an ML anomaly score of "
                        f"{matching_anomalies[0].anomaly_score:.2f}, and a successful login within {self.window_minutes} minutes."
                    ),
                    confidence=0.95,  # High confidence due to multi-signal convergence
                    username=user,
                    source_ip=src_ip,
                    hostname=succ.hostname,
                    first_seen=min(matching_alerts[0].first_seen, succ_time),
                    last_seen=max(matching_alerts[0].last_seen, succ_time),
                    event_ids=list(set(rel_ev_ids)),
                    alert_ids=rel_alert_ids,
                    anomaly_ids=rel_anom_ids,
                    evidence={
                        "rule_alerts": [a.rule_id for a in matching_alerts],
                        "max_ml_anomaly_score": max(a.anomaly_score for a in matching_anomalies),
                        "successful_login_event_id": succ.id,
                        "signals_combined": 3,
                    },
                )
                results.append(result)
                break

        return results
