import httpx
from typing import Dict, Any, Optional
from app.services.threat_intel.base_provider import BaseThreatIntelProvider
from app.core.config import settings


class VirusTotalProvider(BaseThreatIntelProvider):
    """VirusTotal API Threat Intelligence Provider with HTTP 429 rate limiting and score normalization."""

    def __init__(self, api_key: Optional[str] = None, timeout_seconds: Optional[int] = None):
        self._api_key = api_key or settings.THREAT_INTEL_API_KEY
        self._timeout = timeout_seconds or settings.THREAT_INTEL_TIMEOUT_SECONDS or 10
        self._base_url = "https://www.virustotal.com/api/v3"

    @property
    def provider_name(self) -> str:
        return "VirusTotal"

    @property
    def provider_type(self) -> str:
        return "virustotal"

    def lookup_indicator(self, indicator_type: str, indicator_value: str) -> Dict[str, Any]:
        """Query VirusTotal API v3 for an indicator."""
        if not self._api_key:
            return {
                "source_reputation": "unknown",
                "source_confidence": 0.0,
                "external_reference": None,
                "raw_metadata": {"error": "VirusTotal API key is missing. Set THREAT_INTEL_API_KEY."},
            }

        headers = {
            "x-apikey": self._api_key,
            "Accept": "application/json",
        }

        # Build endpoint path
        val = indicator_value.strip()
        if indicator_type in {"ipv4", "ipv6"}:
            endpoint = f"{self._base_url}/ip_addresses/{val}"
        elif indicator_type == "domain":
            endpoint = f"{self._base_url}/domains/{val}"
        elif indicator_type in {"sha256", "sha1", "md5"}:
            endpoint = f"{self._base_url}/files/{val}"
        elif indicator_type == "url":
            # VT requires URL ID (base64 without padding)
            import base64
            url_id = base64.urlsafe_b64encode(val.encode("utf-8")).decode("utf-8").strip("=")
            endpoint = f"{self._base_url}/urls/{url_id}"
        else:
            return {
                "source_reputation": "unknown",
                "source_confidence": 0.0,
                "external_reference": None,
                "raw_metadata": {"error": f"Unsupported indicator type '{indicator_type}'"},
            }

        try:
            with httpx.Client(timeout=self._timeout) as client:
                resp = client.get(endpoint, headers=headers)

                if resp.status_code == 429:
                    # Rate limited by VirusTotal API
                    retry_after = resp.headers.get("Retry-After", "60")
                    return {
                        "source_reputation": "unknown",
                        "source_confidence": 0.0,
                        "external_reference": None,
                        "raw_metadata": {
                            "error": "VirusTotal API 429 Rate Limit Exceeded",
                            "retry_after": retry_after,
                            "rate_limited": True,
                        },
                    }

                if resp.status_code == 404:
                    return {
                        "source_reputation": "unknown",
                        "source_confidence": 0.0,
                        "external_reference": f"https://www.virustotal.com/gui/search/{val}",
                        "raw_metadata": {"status": "not_found", "positives": 0},
                    }

                resp.raise_for_status()
                data = resp.json().get("data", {})
                stats = data.get("attributes", {}).get("last_analysis_stats", {})

                malicious_cnt = stats.get("malicious", 0)
                suspicious_cnt = stats.get("suspicious", 0)
                harmless_cnt = stats.get("harmless", 0)
                total_cnt = sum(stats.values()) or 1

                # Normalize VirusTotal score
                if malicious_cnt >= 5:
                    rep = "malicious"
                    conf = min(0.95, 0.60 + (malicious_cnt / 50.0))
                elif malicious_cnt >= 1 or suspicious_cnt >= 2:
                    rep = "suspicious"
                    conf = 0.70
                elif harmless_cnt > 0 and malicious_cnt == 0:
                    rep = "benign"
                    conf = 0.90
                else:
                    rep = "unknown"
                    conf = 0.0

                ref_url = f"https://www.virustotal.com/gui/search/{val}"
                return {
                    "source_reputation": rep,
                    "source_confidence": round(conf, 2),
                    "external_reference": ref_url,
                    "raw_metadata": {
                        "malicious": malicious_cnt,
                        "suspicious": suspicious_cnt,
                        "harmless": harmless_cnt,
                        "total_engines": total_cnt,
                    },
                }

        except Exception as err:
            return {
                "source_reputation": "unknown",
                "source_confidence": 0.0,
                "external_reference": None,
                "raw_metadata": {"error": f"VirusTotal API request failed: {str(err)}"},
            }
