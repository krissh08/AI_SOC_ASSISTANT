from typing import Dict, List, Optional
from app.services.correlation.base_rule import BaseCorrelationRule
from app.services.correlation.rules.brute_force_success import BruteForceSuccessRule
from app.services.correlation.rules.multi_signal_auth import MultiSignalAuthRule
from app.services.correlation.rules.privilege_escalation import PrivilegeEscalationRule
from app.services.correlation.rules.privilege_file_activity import PrivilegeFileActivityRule
from app.services.correlation.rules.multi_stage_activity import MultiStageActivityRule
from app.services.correlation.rules.unusual_admin_activity import UnusualAdminActivityRule


class CorrelationRegistry:
    """Registry managing pluggable security event correlation rules."""

    def __init__(self):
        self._rules: Dict[str, BaseCorrelationRule] = {}
        self._register_default_rules()

    def _register_default_rules(self):
        """Register default correlation rules."""
        self.register(BruteForceSuccessRule())
        self.register(MultiSignalAuthRule())
        self.register(PrivilegeEscalationRule())
        self.register(PrivilegeFileActivityRule())
        self.register(MultiStageActivityRule())
        self.register(UnusualAdminActivityRule())

    def register(self, rule: BaseCorrelationRule):
        """Register a new correlation rule instance."""
        self._rules[rule.correlation_rule_id] = rule

    def get_rule(self, rule_id: str) -> Optional[BaseCorrelationRule]:
        """Retrieve correlation rule by ID."""
        return self._rules.get(rule_id)

    def list_rules(self) -> List[BaseCorrelationRule]:
        """Return list of all registered correlation rules."""
        return list(self._rules.values())


# Singleton instance
correlation_registry = CorrelationRegistry()
