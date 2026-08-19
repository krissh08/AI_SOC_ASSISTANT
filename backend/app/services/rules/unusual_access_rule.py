from typing import List
from datetime import datetime, timezone
from app.models.processed_security_event import ProcessedSecurityEvent
from app.services.rules.base_rule import BaseDetectionRule, DetectionResult

SENSITIVE_ACTIONS = {
    "privilege_grant",
    "privilege_revoke",
    "permission_change",
    "file_download",
    "file_delete",
    "admin_login",
    "configuration_change",
    "create_user",
    "delete_user",
}


class UnusualAccessRule(BaseDetectionRule):
    """
    ACCESS_TIME_001: Access Outside Business Hours
    Detects security-sensitive operations (privilege changes, file downloads/deletes, admin logins) occurring outside defined business hours.
    """

    rule_id = "ACCESS_TIME_001"
    rule_name = "Access Outside Business Hours"
    alert_type = "suspicious_access"
    severity = "medium"
    priority = 3
    description = "Detects security-sensitive actions performed outside standard business hours (09:00-18:00 Mon-Fri)."
    threshold_summary = "Sensitive security operation executed outside business hours (09:00-18:00)"

    def evaluate(self, events: List[ProcessedSecurityEvent]) -> List[DetectionResult]:
        results: List[DetectionResult] = []

        for ev in events:
            features = ev.features or {}
            is_bus_hours = features.get("is_business_hours", True)
            is_weekend = features.get("is_weekend", False)
            action = ev.normalized_action or ""

            # Check if action is sensitive
            is_sensitive = (
                action in SENSITIVE_ACTIONS
                or ev.event_category in {"authorization", "configuration"}
                or (ev.event_category == "file_access" and action in {"download", "delete"})
                or (features.get("is_privileged_username") and action == "login")
            )

            if is_sensitive and (not is_bus_hours or is_weekend):
                event_time = ev.timestamp or datetime.now(timezone.utc)
                hour = features.get("hour", event_time.hour)
                day_name = features.get("day_of_week", event_time.strftime("%A"))

                result = DetectionResult(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    alert_type=self.alert_type,
                    severity=self.severity,
                    priority=self.priority,
                    title=f"Sensitive Action Outside Business Hours by '{ev.username or 'unknown'}'",
                    description=(
                        f"Unusual access time detected. Sensitive action '{action}' was performed by '{ev.username or 'unknown'}' "
                        f"on {day_name} at {hour:02d}:00 UTC (outside standard 09:00-18:00 business hours)."
                    ),
                    username=ev.username,
                    source_ip=ev.source_ip,
                    hostname=ev.hostname,
                    first_seen=event_time,
                    last_seen=event_time,
                    event_count=1,
                    confidence=0.80,
                    evidence={
                        "username": ev.username,
                        "action": action,
                        "hour": hour,
                        "day_of_week": day_name,
                        "is_weekend": is_weekend,
                        "is_business_hours": is_bus_hours,
                        "event_id": ev.id,
                    },
                    event_ids=[ev.id],
                )
                results.append(result)

        return results
