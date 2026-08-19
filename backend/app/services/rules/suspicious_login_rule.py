from typing import List, Dict, Tuple
from datetime import timedelta, datetime, timezone
from app.models.processed_security_event import ProcessedSecurityEvent
from app.services.rules.base_rule import BaseDetectionRule, DetectionResult

DEFAULT_FAIL_THRESHOLD = 3
DEFAULT_WINDOW_MINUTES = 10


class SuspiciousLoginRule(BaseDetectionRule):
    """
    AUTH_SEQUENCE_001: Successful Login After Multiple Failures
    Detects 3 or more failed authentication events followed by a successful login for the same user and source IP within 10 minutes.
    """

    rule_id = "AUTH_SEQUENCE_001"
    rule_name = "Successful Login After Multiple Failures"
    alert_type = "authentication_attack"
    severity = "high"
    priority = 2
    description = "Detects a successful authentication event immediately following repeated failed login attempts from the same source IP."
    threshold_summary = f"{DEFAULT_FAIL_THRESHOLD}+ failures followed by success within {DEFAULT_WINDOW_MINUTES} minutes"

    def __init__(self, fail_threshold: int = DEFAULT_FAIL_THRESHOLD, window_minutes: int = DEFAULT_WINDOW_MINUTES):
        self.fail_threshold = fail_threshold
        self.window_minutes = window_minutes

    def evaluate(self, events: List[ProcessedSecurityEvent]) -> List[DetectionResult]:
        results: List[DetectionResult] = []

        # Filter for authentication events
        auth_events = [
            ev for ev in events
            if ev.event_category == "authentication" or (ev.features or {}).get("is_authentication_event") is True
        ]

        # Group by (username, source_ip)
        grouped: Dict[Tuple[str, str], List[ProcessedSecurityEvent]] = {}
        for ev in auth_events:
            key = (ev.username or "unknown_user", ev.source_ip or "unknown_ip")
            grouped.setdefault(key, []).append(ev)

        for (user, src_ip), group_events in grouped.items():
            group_events.sort(key=lambda x: x.timestamp or datetime.now(timezone.utc))

            # Look for success events
            for i, ev in enumerate(group_events):
                if ev.normalized_status == "success":
                    success_time = ev.timestamp or datetime.now(timezone.utc)
                    window_start = success_time - timedelta(minutes=self.window_minutes)

                    # Count failures preceding this success within window
                    prior_failures = [
                        e for e in group_events[:i]
                        if e.normalized_status == "failure" and (e.timestamp or datetime.now(timezone.utc)) >= window_start
                    ]

                    if len(prior_failures) >= self.fail_threshold:
                        all_evs = prior_failures + [ev]
                        ev_ids = [e.id for e in all_evs]
                        first_ev = prior_failures[0]

                        result = DetectionResult(
                            rule_id=self.rule_id,
                            rule_name=self.rule_name,
                            alert_type=self.alert_type,
                            severity=self.severity,
                            priority=self.priority,
                            title=f"Successful Login After Multiple Failures for '{user}'",
                            description=(
                                f"Activity is consistent with a possible credential attack. User '{user}' logged in successfully "
                                f"from IP '{src_ip}' after {len(prior_failures)} consecutive authentication failures within {self.window_minutes} minutes."
                            ),
                            username=first_ev.username,
                            source_ip=first_ev.source_ip,
                            hostname=first_ev.hostname,
                            first_seen=first_ev.timestamp or datetime.now(timezone.utc),
                            last_seen=ev.timestamp or datetime.now(timezone.utc),
                            event_count=len(all_evs),
                            confidence=0.90,
                            evidence={
                                "failed_attempt_count": len(prior_failures),
                                "successful_login_event_id": ev.id,
                                "username": user,
                                "source_ip": src_ip,
                                "time_window_minutes": self.window_minutes,
                                "related_event_ids": ev_ids,
                            },
                            event_ids=ev_ids,
                        )
                        results.append(result)
                        break  # Found detection for this user/IP

        return results
