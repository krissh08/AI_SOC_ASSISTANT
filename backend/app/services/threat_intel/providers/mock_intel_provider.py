import hashlib
from typing import Dict, Any
from app.services.threat_intel.base_provider import BaseThreatIntelProvider


class MockThreatIntelProvider(BaseThreatIntelProvider):
    """Mock Threat Intelligence Provider for testing, verification, and offline development."""

    @property
    def provider_name(self) -> str:
        return "MockThreatIntel"

    @property
    def provider_type(self) -> str:
        return "mock"

    def lookup_indicator(self, indicator_type: str, indicator_value: str) -> Dict[str, Any]:
        """Generate deterministic reputation observation based on indicator string content."""
        clean_val = indicator_value.strip().lower()

        # Deterministic reputation matching rules
        if any(kw in clean_val for kw in ["malicious", "bad", "45.33.32.", "185.220.101.", "e99a18c428338a730422bda6e07d0f8ce31b39a992370d3714510b1447b59623"]):
            rep = "malicious"
            conf = 0.90
            tags = ["botnet", "C2", "known_malicious"]
            positives = 42
        elif any(kw in clean_val for kw in ["suspicious", "warn", "tor_exit"]):
            rep = "suspicious"
            conf = 0.70
            tags = ["scanner", "anonymizer"]
            positives = 12
        elif any(kw in clean_val for kw in ["8.8.8.8", "1.1.1.1", "google.com", "microsoft.com", "benign"]):
            rep = "benign"
            conf = 0.95
            tags = ["public_dns", "trusted"]
            positives = 0
        else:
            # Deterministic hash fallback
            h = hashlib.sha256(clean_val.encode("utf-8")).hexdigest()
            last_digit = int(h[-1], 16)
            if last_digit > 12:
                rep = "malicious"
                conf = 0.85
                tags = ["threat_actor"]
                positives = 28
            elif last_digit > 8:
                rep = "suspicious"
                conf = 0.65
                tags = ["untrusted_host"]
                positives = 7
            elif last_digit > 2:
                rep = "benign"
                conf = 0.80
                tags = ["clean"]
                positives = 0
            else:
                rep = "unknown"
                conf = 0.0
                tags = []
                positives = 0

        ref_url = f"https://mock-intel.local/indicator/{indicator_type}/{indicator_value}"
        return {
            "source_reputation": rep,
            "source_confidence": conf,
            "external_reference": ref_url,
            "raw_metadata": {
                "provider": "MockThreatIntel",
                "positives": positives,
                "total_engines": 70,
                "tags": tags,
                "indicator_type": indicator_type,
            },
        }
