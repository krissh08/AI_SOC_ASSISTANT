from typing import List, Dict
from datetime import timedelta, datetime, timezone
from app.models.processed_security_event import ProcessedSecurityEvent
from app.services.rules.base_rule import BaseDetectionRule, DetectionResult

DEFAULT_FAIL_THRESHOLD = 10
DEFAULT_WINDOW_MINUTES = 10


class ExcessiveFailureRule(BaseDetectionRule):
    """
    AUTH_FAIL_001: Excessive Authentication Failures
    Detects 10 or more failed authentication events originating from a single source IP across accounts within 10 minutes.
    """

    rule_id = "AUTH_FAIL_001"
    rule_name = "Excessive Authentication Failures"
    alert_type = "authentication_attack"
    severity = "high"
    priority = 2
    description = "Detects high volume authentication failures originating from a single source IP address targeting multiple user accounts."
    threshold_summary = f"{DEFAULT_FAIL_THRESHOLD}+ authentication failures from single IP within {DEFAULT_WINDOW_MINUTES} minutes"

    def __init__(self, threshold: int = DEFAULT_FAIL_THRESHOLD, window_minutes: int = DEFAULT_WINDOW_MINUTES):
        self.threshold = threshold
        self.window_minutes = window_minutes

    def evaluate(self, events: List[ProcessedSecurityEvent]) -> List[DetectionResult]:
        results: List[DetectionResult] = []

        # Filter failed authentication events
        failed_auth = [
            ev for ev in events
            if ev.source_ip
            and (ev.normalized_status == "failure" or (ev.features or {}).get("is_failed_event") is True)
            and (ev.event_category == "authentication" or (ev.features or {}).get("is_authentication_event") is True)
        ]

        # Group primarily by source_ip
        grouped_by_ip: Dict[str, List[ProcessedSecurityEvent]] = {}
        for ev in failed_auth:
            grouped_by_ip.setdefault(ev.source_ip, []).append(ev)

        for src_ip, ip_events in grouped_by_ip.items():
            ip_events.sort(key=lambda x: x.timestamp or datetime.now(timezone.utc))

            n = len(ip_events)
            if n < self.threshold:
                continue

            for i in range(n):
                window_start = ip_events[i].timestamp or datetime.now(timezone.utc)
                window_end_time = window_start + timedelta(minutes=self.window_minutes)

                window_evs = [
                    e for e in ip_events[i:]
                    if (e.timestamp or datetime.now(timezone.utc)) <= window_end_time
                ]

                if len(window_evs) >= self.threshold:
                    affected_users = {e.username for e in window_evs if e.username}
                    ev_ids = [e.id for e in window_evs]
                    first_ev = window_evs[0]
                    last_ev = window_evs[-1]

                    result = DetectionResult(
                        rule_id=self.rule_id,
                        rule_name=self.rule_name,
                        alert_type=self.alert_type,
                        severity=self.severity,
                        priority=self.priority,
                        title=f"Excessive Authentication Failures from IP '{src_ip}'",
                        description=(
                            f"Activity is consistent with possible password spraying or automated scanning. Source IP '{src_ip}' "
                            f"generated {len(window_evs)} failed authentication attempts across {len(affected_users)} account(s) within {self.window_minutes} minutes."
                        ),
                        username=list(affected_users)[0] if affected_users else None,
                        source_ip=src_ip,
                        hostname=first_ev.hostname,
                        first_seen=first_ev.timestamp or datetime.now(timezone.utc),
                        last_seen=last_ev.timestamp or datetime.now(timezone.utc),
                        event_count=len(window_evs),
                        confidence=0.90,
                        evidence={
                            "source_ip": src_ip,
                            "affected_user_count": len(affected_users),
                            "affected_users": list(affected_users)[:10],
                            "failed_event_count": len(window_evs),
                            "time_window_minutes": self.window_minutes,
                            "threshold": self.threshold,
                            "related_event_ids": ev_ids,
                        },
                        event_ids=ev_ids,
                    )
                    results.append(result)
                    break

        return results
