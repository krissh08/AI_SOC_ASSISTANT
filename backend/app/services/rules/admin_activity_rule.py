from typing import List
from datetime import datetime, timezone
from app.models.processed_security_event import ProcessedSecurityEvent
from app.services.rules.base_rule import BaseDetectionRule, DetectionResult

ADMIN_SENSITIVE_ACTIONS = {
    "privilege_grant",
    "privilege_revoke",
    "permission_change",
    "configuration_change",
    "login",
    "create_user",
    "delete_user",
    "policy_change",
}


class AdminActivityRule(BaseDetectionRule):
    """
    ADMIN_ACTIVITY_001: Suspicious Admin Account Activity
    Detects security-sensitive actions or configuration changes executed by privileged accounts outside business hours.
    """

    rule_id = "ADMIN_ACTIVITY_001"
    rule_name = "Suspicious Admin Account Activity"
    alert_type = "admin_activity"
    severity = "high"
    priority = 2
    description = "Detects privileged accounts (e.g. root, admin, administrator) performing sensitive configuration or privilege changes outside business hours."
    threshold_summary = "Privileged account sensitive operation executed outside business hours"

    def evaluate(self, events: List[ProcessedSecurityEvent]) -> List[DetectionResult]:
        results: List[DetectionResult] = []

        for ev in events:
            features = ev.features or {}
            is_priv_user = features.get("is_privileged_username", False)
            is_bus_hours = features.get("is_business_hours", True)
            is_weekend = features.get("is_weekend", False)
            action = ev.normalized_action or ""

            is_admin_sensitive = (
                action in ADMIN_SENSITIVE_ACTIONS
                or ev.event_category in {"authorization", "configuration", "account_management"}
                or features.get("is_privileged_action") is True
            )

            if is_priv_user and is_admin_sensitive and (not is_bus_hours or is_weekend):
                event_time = ev.timestamp or datetime.now(timezone.utc)
                hour = features.get("hour", event_time.hour)
                day_name = features.get("day_of_week", event_time.strftime("%A"))

                result = DetectionResult(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    alert_type=self.alert_type,
                    severity=self.severity,
                    priority=self.priority,
                    title=f"Privileged Admin Activity Outside Business Hours by '{ev.username}'",
                    description=(
                        f"Unusual administrative activity detected. Privileged account '{ev.username}' executed action '{action}' "
                        f"on {day_name} at {hour:02d}:00 UTC (outside standard 09:00-18:00 business hours)."
                    ),
                    username=ev.username,
                    source_ip=ev.source_ip,
                    hostname=ev.hostname,
                    first_seen=event_time,
                    last_seen=event_time,
                    event_count=1,
                    confidence=0.88,
                    evidence={
                        "username": ev.username,
                        "action": action,
                        "hour": hour,
                        "day_of_week": day_name,
                        "is_weekend": is_weekend,
                        "is_business_hours": is_bus_hours,
                        "is_privileged_username": True,
                        "event_id": ev.id,
                    },
                    event_ids=[ev.id],
                )
                results.append(result)

        return results
