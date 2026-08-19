from typing import List, Dict
from datetime import timedelta, datetime, timezone
from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.security_alert import SecurityAlert
from app.models.ml_anomaly_result import MLAnomalyResult
from app.services.correlation.base_rule import BaseCorrelationRule, CorrelationResult

PRIVILEGE_WINDOW_MINUTES = 15


class PrivilegeEscalationRule(BaseCorrelationRule):
    """
    CORR_PRIV_001: Authentication Followed By Privilege Escalation
    Correlates a successful login followed by a privilege escalation event or alert within 15 minutes.
    Correlation Key: username
    """

    correlation_rule_id = "CORR_PRIV_001"
    name = "Authentication Followed By Privilege Escalation"
    incident_type = "possible_privilege_escalation"
    severity = "high"
    trigger_sequence = "Login Success -> Privilege Grant / Escalation (within 15m)"
    window_minutes = PRIVILEGE_WINDOW_MINUTES
    description = "Correlates authentication success immediately followed by role assignments, permission changes, or privilege escalation alerts."

    def evaluate(
        self,
        events: List[ProcessedSecurityEvent],
        alerts: List[SecurityAlert],
        anomalies: List[MLAnomalyResult],
    ) -> List[CorrelationResult]:
        results: List[CorrelationResult] = []

        priv_alerts = [a for a in alerts if a.rule_id == "PRIV_ESC_001"]
        priv_events = [
            e for e in events
            if e.event_category == "authorization"
            or e.normalized_action in {"privilege_grant", "grant_role", "permission_change"}
            or (e.features or {}).get("is_privileged_action") is True
        ]

        # Group login events by username
        logins_by_user: Dict[str, List[ProcessedSecurityEvent]] = {}
        for ev in events:
            if ev.event_category == "authentication" and ev.normalized_status == "success" and ev.username:
                logins_by_user.setdefault(ev.username, []).append(ev)

        for user, user_logins in logins_by_user.items():
            user_logins.sort(key=lambda x: x.timestamp or datetime.now(timezone.utc))

            for login_ev in user_logins:
                login_time = login_ev.timestamp or datetime.now(timezone.utc)
                win_end = login_time + timedelta(minutes=self.window_minutes)

                # Find privilege events after login
                matching_priv_evs = [
                    e for e in priv_events
                    if e.username == user and (e.timestamp or datetime.now(timezone.utc)) >= login_time and (e.timestamp or datetime.now(timezone.utc)) <= win_end
                ]

                # Find privilege alerts after login
                matching_priv_alerts = [
                    a for a in priv_alerts
                    if a.username == user and a.first_seen >= login_time and a.first_seen <= win_end
                ]

                if matching_priv_evs or matching_priv_alerts:
                    rel_ev_ids = [login_ev.id] + [e.id for e in matching_priv_evs]
                    rel_alert_ids = [a.id for a in matching_priv_alerts]

                    last_time = max(
                        [login_time] +
                        [e.timestamp for e in matching_priv_evs if e.timestamp] +
                        [a.last_seen for a in matching_priv_alerts]
                    )

                    result = CorrelationResult(
                        correlation_rule_id=self.correlation_rule_id,
                        name=self.name,
                        incident_type=self.incident_type,
                        severity=self.severity,
                        title=f"Authentication Followed By Privilege Escalation for '{user}'",
                        description=(
                            f"Potential unauthorized privilege escalation detected. Account '{user}' logged in successfully "
                            f"and subsequently executed privilege grant/escalation actions within {self.window_minutes} minutes."
                        ),
                        confidence=0.88,
                        username=user,
                        source_ip=login_ev.source_ip,
                        hostname=login_ev.hostname,
                        first_seen=login_time,
                        last_seen=last_time,
                        event_ids=rel_ev_ids,
                        alert_ids=rel_alert_ids,
                        anomaly_ids=[],
                        evidence={
                            "username": user,
                            "login_event_id": login_ev.id,
                            "privilege_events_count": len(matching_priv_evs),
                            "privilege_alerts_count": len(matching_priv_alerts),
                            "time_window_minutes": self.window_minutes,
                        },
                    )
                    results.append(result)
                    break

        return results
