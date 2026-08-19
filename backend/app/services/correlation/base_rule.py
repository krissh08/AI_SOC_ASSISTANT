from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional
from datetime import datetime
from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.security_alert import SecurityAlert
from app.models.ml_anomaly_result import MLAnomalyResult


@dataclass
class CorrelationResult:
    """Structure representing a correlated security incident result."""

    correlation_rule_id: str
    name: str
    incident_type: str
    severity: str  # low, medium, high, critical
    title: str
    description: str
    confidence: float
    username: Optional[str]
    source_ip: Optional[str]
    hostname: Optional[str]
    first_seen: datetime
    last_seen: datetime
    event_ids: List[int] = field(default_factory=list)
    alert_ids: List[int] = field(default_factory=list)
    anomaly_ids: List[int] = field(default_factory=list)
    evidence: Dict[str, Any] = field(default_factory=dict)


class BaseCorrelationRule(ABC):
    """Abstract base class for pluggable, deterministic security event correlation rules."""

    correlation_rule_id: str = "CORR_000"
    name: str = "Base Correlation Rule"
    description: str = "Base correlation rule interface"
    incident_type: str = "multi_stage_security_event"
    severity: str = "high"
    trigger_sequence: str = "Evidence aggregation"
    window_minutes: int = 15
    enabled: bool = True

    @abstractmethod
    def evaluate(
        self,
        events: List[ProcessedSecurityEvent],
        alerts: List[SecurityAlert],
        anomalies: List[MLAnomalyResult],
    ) -> List[CorrelationResult]:
        """
        Evaluate events, alerts, and anomalies across time windows and correlation keys.
        Returns a list of CorrelationResult objects.
        """
        pass

    def get_info(self) -> Dict[str, Any]:
        """Return metadata dictionary for this correlation rule."""
        return {
            "rule_id": self.correlation_rule_id,
            "name": self.name,
            "description": self.description,
            "incident_type": self.incident_type,
            "severity": self.severity,
            "trigger_sequence": self.trigger_sequence,
            "window_minutes": self.window_minutes,
            "enabled": self.enabled,
        }
