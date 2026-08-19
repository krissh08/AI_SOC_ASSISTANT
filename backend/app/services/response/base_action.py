from abc import ABC, abstractmethod
from typing import Dict, Any, Tuple, Optional
from sqlalchemy.orm import Session


class BaseResponseAction(ABC):
    """Abstract base class interface for allowlisted SOAR response action implementations."""

    @property
    @abstractmethod
    def action_type(self) -> str:
        """Return unique action_type identifier string."""
        pass

    @property
    @abstractmethod
    def risk_level(self) -> str:
        """Return risk level string (low, medium, high, critical)."""
        pass

    @abstractmethod
    def validate(self, parameters: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
        """Validate input parameters prior to approval or execution.

        Returns:
            Tuple of (is_valid, error_message).
        """
        pass

    @abstractmethod
    def preview(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Generate human-readable preview of state changes prior to approval.

        Returns:
            Dict containing parameter summary and target state changes.
        """
        pass

    @abstractmethod
    def execute(self, db: Session, incident_id: int, parameters: Dict[str, Any], actor: str = "analyst_001") -> Dict[str, Any]:
        """Execute safe backend action implementation against application database.

        Returns:
            Dict containing execution result metadata.
        """
        pass
