from typing import List, Dict, Tuple
from datetime import timedelta, datetime, timezone
from app.models.processed_security_event import ProcessedSecurityEvent
from app.services.rules.base_rule import BaseDetectionRule, DetectionResult

# Default configurable thresholds
DEFAULT_THRESHOLD = 5
DEFAULT_WINDOW_MINUTES = 5


class BruteForceRule(BaseDetectionRule):
    """
    BRUTE_FORCE_001: Multiple Failed Login Attempts
    Detects 5 or more failed authentication events for the same username and source IP within a 5-minute window.
    """

    rule_id = "BRUTE_FORCE_001"
    rule_name = "Multiple Failed Login Attempts"
    alert_type = "authentication_attack"
    severity = "high"
    priority = 2
    description = "Detects repeated failed authentication attempts from a single source IP targeting a user account."
    threshold_summary = f"{DEFAULT_THRESHOLD}+ failed login attempts within {DEFAULT_WINDOW_MINUTES} minutes"

    def __init__(self, threshold: int = DEFAULT_THRESHOLD, window_minutes: int = DEFAULT_WINDOW_MINUTES):
        self.threshold = threshold
        self.window_minutes = window_minutes

    def evaluate(self, events: List[ProcessedSecurityEvent]) -> List[DetectionResult]:
        results: List[DetectionResult] = []

        # Filter for failed login/authentication events
        failed_logins: List[ProcessedSecurityEvent] = []
        for ev in events:
            features = ev.features or {}
            is_failed = ev.normalized_status == "failure" or features.get("is_failed_event") is True
            is_login = ev.event_category == "authentication" or features.get("is_login_event") is True

            if is_failed and is_login and (ev.username or ev.source_ip):
                failed_logins.append(ev)

        # Group by (username, source_ip)
        grouped: Dict[Tuple[str, str], List[ProcessedSecurityEvent]] = {}
        for ev in failed_logins:
            key = (ev.username or "unknown_user", ev.source_ip or "unknown_ip")
            grouped.setdefault(key, []).append(ev)

        # Check time window for each group
        for (user, src_ip), group_events in grouped.items():
            group_events.sort(key=lambda x: x.timestamp or datetime.now(timezone.utc))

            # Sliding window check
            n = len(group_events)
            if n < self.threshold:
                continue

            for i in range(n):
                window_start = group_events[i].timestamp or datetime.now(timezone.utc)
                window_end_time = window_start + timedelta(minutes=self.window_minutes)

                window_evs = [
                    e for e in group_events[i:]
                    if (e.timestamp or datetime.now(timezone.utc)) <= window_end_time
                ]

                if len(window_evs) >= self.threshold:
                    first_ev = window_evs[0]
                    last_ev = window_evs[-1]
                    ev_ids = [e.id for e in window_evs]

                    result = DetectionResult(
                        rule_id=self.rule_id,
                        rule_name=self.rule_name,
                        alert_type=self.alert_type,
                        severity=self.severity,
                        priority=self.priority,
                        title=f"Possible Brute-Force Activity on Account '{user}'",
                        description=(
                            f"Multiple failed login attempts ({len(window_evs)}) were detected for user '{user}' "
                            f"from IP address '{src_ip}' within a {self.window_minutes}-minute window."
                        ),
                        username=first_ev.username,
                        source_ip=first_ev.source_ip,
                        hostname=first_ev.hostname,
                        first_seen=first_ev.timestamp or datetime.now(timezone.utc),
                        last_seen=last_ev.timestamp or datetime.now(timezone.utc),
                        event_count=len(window_evs),
                        confidence=0.95,
                        evidence={
                            "failed_attempts": len(window_evs),
                            "username": user,
                            "source_ip": src_ip,
                            "time_window_minutes": self.window_minutes,
                            "threshold": self.threshold,
                            "related_event_ids": ev_ids,
                        },
                        event_ids=ev_ids,
                    )
                    results.append(result)
                    break  # Found detection window for this group

        return results
