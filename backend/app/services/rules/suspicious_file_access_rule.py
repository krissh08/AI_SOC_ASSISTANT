from typing import List, Dict, Tuple
from datetime import timedelta, datetime, timezone
from app.models.processed_security_event import ProcessedSecurityEvent
from app.services.rules.base_rule import BaseDetectionRule, DetectionResult

DEFAULT_FILE_THRESHOLD = 50
DEFAULT_WINDOW_MINUTES = 5


class SuspiciousFileAccessRule(BaseDetectionRule):
    """
    FILE_ACCESS_001: Excessive File Operations
    Detects 50 or more file access operations (reads, downloads, writes, deletes) by the same user or source IP within 5 minutes.
    """

    rule_id = "FILE_ACCESS_001"
    rule_name = "Excessive File Operations"
    alert_type = "file_activity"
    severity = "medium"
    priority = 3
    description = "Detects unusually high volume of file access, download, or modification operations performed within a short time window."
    threshold_summary = f"{DEFAULT_FILE_THRESHOLD}+ file operations within {DEFAULT_WINDOW_MINUTES} minutes"

    def __init__(self, threshold: int = DEFAULT_FILE_THRESHOLD, window_minutes: int = DEFAULT_WINDOW_MINUTES):
        self.threshold = threshold
        self.window_minutes = window_minutes

    def evaluate(self, events: List[ProcessedSecurityEvent]) -> List[DetectionResult]:
        results: List[DetectionResult] = []

        # Filter file access events
        file_events = [
            ev for ev in events
            if ev.event_category == "file_access" or (ev.features or {}).get("is_file_operation") is True
        ]

        # Group by (username, source_ip)
        grouped: Dict[Tuple[str, str], List[ProcessedSecurityEvent]] = {}
        for ev in file_events:
            key = (ev.username or "unknown_user", ev.source_ip or "unknown_ip")
            grouped.setdefault(key, []).append(ev)

        for (user, src_ip), group_events in grouped.items():
            group_events.sort(key=lambda x: x.timestamp or datetime.now(timezone.utc))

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
                    ev_ids = [e.id for e in window_evs]
                    first_ev = window_evs[0]
                    last_ev = window_evs[-1]

                    result = DetectionResult(
                        rule_id=self.rule_id,
                        rule_name=self.rule_name,
                        alert_type=self.alert_type,
                        severity=self.severity,
                        priority=self.priority,
                        title=f"Excessive File Activity by '{user}'",
                        description=(
                            f"Unusually high file activity detected. User '{user}' (IP '{src_ip}') performed "
                            f"{len(window_evs)} file operations within a {self.window_minutes}-minute window."
                        ),
                        username=first_ev.username,
                        source_ip=first_ev.source_ip,
                        hostname=first_ev.hostname,
                        first_seen=first_ev.timestamp or datetime.now(timezone.utc),
                        last_seen=last_ev.timestamp or datetime.now(timezone.utc),
                        event_count=len(window_evs),
                        confidence=0.85,
                        evidence={
                            "username": user,
                            "source_ip": src_ip,
                            "file_operation_count": len(window_evs),
                            "time_window_minutes": self.window_minutes,
                            "threshold": self.threshold,
                            "related_event_ids": ev_ids,
                        },
                        event_ids=ev_ids,
                    )
                    results.append(result)
                    break

        return results
