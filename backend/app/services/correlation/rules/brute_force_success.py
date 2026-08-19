from typing import List, Dict, Tuple
from datetime import timedelta, datetime, timezone
from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.security_alert import SecurityAlert
from app.models.ml_anomaly_result import MLAnomalyResult
from app.services.correlation.base_rule import BaseCorrelationRule, CorrelationResult

AUTH_WINDOW_MINUTES = 10


class BruteForceSuccessRule(BaseCorrelationRule):
    """
    CORR_AUTH_001: Brute Force Followed By Successful Login
    Correlates multiple failed login attempts or brute-force alerts followed by a successful login within 10 minutes.
    Correlation Keys: username, source_ip
    """

    correlation_rule_id = "CORR_AUTH_001"
    name = "Brute Force Followed By Successful Login"
    incident_type = "possible_account_compromise"
    severity = "high"
    trigger_sequence = "Brute-force failed logins (5+) -> Successful login (within 10m)"
    window_minutes = AUTH_WINDOW_MINUTES
    description = "Correlates repeated failed login attempts or brute-force alerts followed by a successful authentication event."

    def evaluate(
        self,
        events: List[ProcessedSecurityEvent],
        alerts: List[SecurityAlert],
        anomalies: List[MLAnomalyResult],
    ) -> List[CorrelationResult]:
        results: List[CorrelationResult] = []

        # Find brute force alerts
        bf_alerts = [a for a in alerts if a.rule_id in {"BRUTE_FORCE_001", "AUTH_FAIL_001"}]

        # Group auth events by (username, source_ip)
        auth_events = [e for e in events if e.event_category == "authentication" or (e.features or {}).get("is_authentication_event")]
        grouped_events: Dict[Tuple[str, str], List[ProcessedSecurityEvent]] = {}

        for ev in auth_events:
            key = (ev.username or "unknown_user", ev.source_ip or "unknown_ip")
            grouped_events.setdefault(key, []).append(ev)

        for (user, src_ip), ev_list in grouped_events.items():
            ev_list.sort(key=lambda x: x.timestamp or datetime.now(timezone.utc))

            # Find success events
            success_evs = [e for e in ev_list if e.normalized_status == "success"]
            for succ in success_evs:
                succ_time = succ.timestamp or datetime.now(timezone.utc)
                win_start = succ_time - timedelta(minutes=self.window_minutes)

                # Prior failed logins within window
                prior_fails = [
                    e for e in ev_list
                    if e.normalized_status == "failure" and (e.timestamp or datetime.now(timezone.utc)) >= win_start and (e.timestamp or datetime.now(timezone.utc)) <= succ_time
                ]

                # Matching alerts for this user/IP within window
                matching_alerts = [
                    a for a in bf_alerts
                    if (a.username == user or a.source_ip == src_ip) and a.last_seen >= win_start and a.first_seen <= succ_time
                ]

                if len(prior_fails) >= 5 or len(matching_alerts) > 0:
                    related_ev_ids = [e.id for e in prior_fails] + [succ.id]
                    related_alert_ids = [a.id for a in matching_alerts]
                    first_time = prior_fails[0].timestamp if prior_fails else (matching_alerts[0].first_seen if matching_alerts else succ_time)

                    result = CorrelationResult(
                        correlation_rule_id=self.correlation_rule_id,
                        name=self.name,
                        incident_type=self.incident_type,
                        severity=self.severity,
                        title=f"Possible Account Compromise for User '{user}'",
                        description=(
                            f"Activity is consistent with possible account compromise. Account '{user}' experienced "
                            f"{len(prior_fails)} failed login attempt(s) and {len(matching_alerts)} alert(s) "
                            f"followed by a successful login from IP '{src_ip}' within a {self.window_minutes}-minute window."
                        ),
                        confidence=0.85,
                        username=user,
                        source_ip=src_ip,
                        hostname=succ.hostname,
                        first_seen=first_time,
                        last_seen=succ_time,
                        event_ids=related_ev_ids,
                        alert_ids=related_alert_ids,
                        anomaly_ids=[],
                        evidence={
                            "correlation_key": f"{user} @ {src_ip}",
                            "failed_login_count": len(prior_fails),
                            "alert_count": len(matching_alerts),
                            "successful_login_event_id": succ.id,
                            "time_window_minutes": self.window_minutes,
                        },
                    )
                    results.append(result)
                    break

        return results
