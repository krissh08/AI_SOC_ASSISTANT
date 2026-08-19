from app.core.config import settings
from app.services.threat_intel.base_provider import BaseThreatIntelProvider
from app.services.threat_intel.providers.mock_intel_provider import MockThreatIntelProvider
from app.services.threat_intel.providers.virustotal_provider import VirusTotalProvider


def get_threat_intel_provider(provider_type: str = None) -> BaseThreatIntelProvider:
    """Factory function returning configured threat intelligence provider instance.

    Args:
        provider_type: Optional override ('mock', 'virustotal'). Defaults to settings.THREAT_INTEL_PROVIDER.
    """
    selected = (provider_type or settings.THREAT_INTEL_PROVIDER or "mock").strip().lower()

    if selected == "virustotal":
        return VirusTotalProvider()
    elif selected == "mock":
        return MockThreatIntelProvider()
    else:
        return MockThreatIntelProvider()
