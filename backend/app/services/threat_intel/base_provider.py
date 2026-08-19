from abc import ABC, abstractmethod
from typing import Dict, Any


class BaseThreatIntelProvider(ABC):
    """Abstract base class interface for threat intelligence provider implementations."""

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Return provider source name string (e.g. 'mock', 'virustotal', 'otx')."""
        pass

    @property
    @abstractmethod
    def provider_type(self) -> str:
        """Return provider type identifier."""
        pass

    @abstractmethod
    def lookup_indicator(self, indicator_type: str, indicator_value: str) -> Dict[str, Any]:
        """Perform external lookup for a normalized indicator value.

        Args:
            indicator_type: ipv4, ipv6, domain, url, sha256, sha1, md5.
            indicator_value: Normalized indicator string.

        Returns:
            Dict containing:
                "source_reputation": "unknown" | "benign" | "suspicious" | "malicious",
                "source_confidence": float (0.0 to 1.0),
                "external_reference": Optional[str],
                "raw_metadata": Dict[str, Any]
        """
        pass
