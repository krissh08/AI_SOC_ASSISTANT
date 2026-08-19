from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional
from datetime import datetime
from app.models.processed_security_event import ProcessedSecurityEvent


@dataclass
class DetectionResult:
    """Structure representing a successful detection produced by a rule."""

    rule_id: str
    rule_name: str
    alert_type: str
    severity: str  # low, medium, high, critical
    priority: int  # 1=critical, 2=high, 3=medium, 4=low
    title: str
    description: str
    username: Optional[str]
    source_ip: Optional[str]
    hostname: Optional[str]
    first_seen: datetime
    last_seen: datetime
    event_count: int
    confidence: float
    evidence: Dict[str, Any]
    event_ids: List[int] = field(default_factory=list)


class BaseDetectionRule(ABC):
    """Abstract base class for pluggable, deterministic threat detection rules."""

    rule_id: str = "BASE_000"
    rule_name: str = "Base Detection Rule"
    alert_type: str = "general"
    severity: str = "medium"
    priority: int = 3
    description: str = "Base detection rule interface"
    enabled: bool = True

    @abstractmethod
    def evaluate(self, events: List[ProcessedSecurityEvent]) -> List[DetectionResult]:
        """
        Evaluate events against rule conditions.
        Returns a list of DetectionResult objects if conditions are met, or empty list if no detection.
        """
        pass

    def get_info(self) -> Dict[str, Any]:
        """Return rule metadata dictionary."""
        return {
            "rule_id": self.rule_id,
            "name": self.rule_name,
            "alert_type": self.alert_type,
            "severity": self.severity,
            "priority": self.priority,
            "description": self.description,
            "enabled": self.enabled,
            "threshold_summary": getattr(self, "threshold_summary", "Deterministic rule evaluation"),
        }
