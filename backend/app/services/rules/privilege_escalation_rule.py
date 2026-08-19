from typing import List
from datetime import datetime, timezone
from app.models.processed_security_event import ProcessedSecurityEvent
from app.services.rules.base_rule import BaseDetectionRule, DetectionResult


class PrivilegeEscalationRule(BaseDetectionRule):
    """
    PRIV_ESC_001: Suspicious Privilege Escalation
    Detects privilege grants or permission modifications performed by non-privileged accounts.
    """

    rule_id = "PRIV_ESC_001"
    rule_name = "Suspicious Privilege Escalation"
    alert_type = "privilege_escalation"
    severity = "high"
    priority = 2
    description = "Detects privilege grants, role assignments, or permission changes performed by non-privileged accounts."
    threshold_summary = "Privilege change action performed by non-privileged account"

    def evaluate(self, events: List[ProcessedSecurityEvent]) -> List[DetectionResult]:
        results: List[DetectionResult] = []

        for ev in events:
            features = ev.features or {}
            is_priv_user = features.get("is_privileged_username", False)
            is_priv_action = (
                ev.event_category == "authorization"
                or ev.normalized_action in {"privilege_grant", "privilege_revoke", "grant_role", "permission_change"}
                or features.get("is_privileged_action") is True
            )

            # Alert if non-privileged user executes privilege grant/modification
            if is_priv_action and not is_priv_user:
                event_time = ev.timestamp or datetime.now(timezone.utc)
                result = DetectionResult(
                    rule_id=self.rule_id,
                    rule_name=self.rule_name,
                    alert_type=self.alert_type,
                    severity=self.severity,
                    priority=self.priority,
                    title=f"Potential Unauthorized Privilege Change by '{ev.username or 'unknown'}'",
                    description=(
                        f"Potential unauthorized privilege change detected. Non-privileged user '{ev.username}' "
                        f"executed action '{ev.normalized_action}' on host '{ev.hostname or 'N/A'}'."
                    ),
                    username=ev.username,
                    source_ip=ev.source_ip,
                    hostname=ev.hostname,
                    first_seen=event_time,
                    last_seen=event_time,
                    event_count=1,
                    confidence=0.85,
                    evidence={
                        "username": ev.username,
                        "action": ev.normalized_action,
                        "hostname": ev.hostname,
                        "timestamp": event_time.isoformat(),
                        "event_id": ev.id,
                    },
                    event_ids=[ev.id],
                )
                results.append(result)

        return results
