from typing import List, Dict, Optional
from app.services.rules.base_rule import BaseDetectionRule
from app.services.rules.brute_force_rule import BruteForceRule
from app.services.rules.suspicious_login_rule import SuspiciousLoginRule
from app.services.rules.privilege_escalation_rule import PrivilegeEscalationRule
from app.services.rules.unusual_access_rule import UnusualAccessRule
from app.services.rules.excessive_failure_rule import ExcessiveFailureRule
from app.services.rules.suspicious_file_access_rule import SuspiciousFileAccessRule
from app.services.rules.admin_activity_rule import AdminActivityRule


class RuleRegistry:
    """Registry managing pluggable detection rule instances."""

    def __init__(self):
        self._rules: Dict[str, BaseDetectionRule] = {}
        self._register_default_rules()

    def _register_default_rules(self):
        """Register the 7 core deterministic detection rules."""
        default_rules = [
            BruteForceRule(),
            SuspiciousLoginRule(),
            PrivilegeEscalationRule(),
            UnusualAccessRule(),
            ExcessiveFailureRule(),
            SuspiciousFileAccessRule(),
            AdminActivityRule(),
        ]
        for rule in default_rules:
            self.register_rule(rule)

    def register_rule(self, rule: BaseDetectionRule):
        """Register a new detection rule instance."""
        self._rules[rule.rule_id] = rule

    def get_rule(self, rule_id: str) -> Optional[BaseDetectionRule]:
        """Retrieve rule instance by rule_id."""
        return self._rules.get(rule_id)

    def get_all_rules(self) -> List[BaseDetectionRule]:
        """Get all registered detection rules ordered by priority."""
        rules = list(self._rules.values())
        rules.sort(key=lambda r: r.priority)
        return rules

    def get_enabled_rules(self) -> List[BaseDetectionRule]:
        """Get enabled detection rules."""
        return [r for r in self.get_all_rules() if r.enabled]


# Global singleton instance
rule_registry = RuleRegistry()
