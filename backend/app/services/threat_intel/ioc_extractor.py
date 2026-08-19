import ipaddress
import re
from urllib.parse import urlparse
from typing import List, Dict, Any, Tuple, Optional

# Regular expressions for IOC detection
DOMAIN_REGEX = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)
MD5_REGEX = re.compile(r"^[a-fA-F0-9]{32}$")
SHA1_REGEX = re.compile(r"^[a-fA-F0-9]{40}$")
SHA256_REGEX = re.compile(r"^[a-fA-F0-9]{64}$")
URL_REGEX = re.compile(r"^https?://[^\s/$.?#].[^\s]*$", re.IGNORECASE)

INTERNAL_DOMAIN_SUFFIXES = {".local", ".lan", ".internal", ".home", ".corp", ".arpa"}


class IOCExtractor:
    """Service handling extraction, validation, privacy filtering, and normalization of IOCs (IPv4, IPv6, Domain, URL, MD5, SHA1, SHA256)."""

    @staticmethod
    def is_private_ip(ip_str: str) -> bool:
        """Check if an IP address string is private, loopback, link-local, or reserved using ipaddress library."""
        clean_ip = ip_str.strip()
        try:
            ip_obj = ipaddress.ip_address(clean_ip)
            return (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_reserved
                or ip_obj.is_multicast
            )
        except ValueError:
            return False

    @staticmethod
    def validate_and_normalize_ip(ip_str: str) -> Tuple[Optional[str], Optional[str], bool]:
        """Validate and classify IP address string.

        Returns:
            Tuple of (indicator_type, normalized_value, is_private).
        """
        clean_ip = ip_str.strip()
        try:
            ip_obj = ipaddress.ip_address(clean_ip)
            ip_type = "ipv4" if ip_obj.version == 4 else "ipv6"
            is_priv = (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_reserved
                or ip_obj.is_multicast
            )
            return ip_type, str(ip_obj), is_priv
        except ValueError:
            return None, None, False

    @staticmethod
    def validate_and_normalize_domain(domain_str: str) -> Tuple[Optional[str], bool]:
        """Validate and normalize domain name string.

        Returns:
            Tuple of (normalized_domain, is_internal).
        """
        clean_domain = domain_str.strip().lower().rstrip(".")
        # Strip protocol if present
        if "://" in clean_domain:
            clean_domain = clean_domain.split("://")[-1].split("/")[0]

        # Strip port if present
        if ":" in clean_domain and not clean_domain.startswith("["):
            clean_domain = clean_domain.split(":")[0]

        if not DOMAIN_REGEX.match(clean_domain):
            return None, False

        # Reject internal hostnames
        is_internal = any(clean_domain.endswith(suffix) for suffix in INTERNAL_DOMAIN_SUFFIXES)
        return clean_domain, is_internal

    @staticmethod
    def sanitize_and_normalize_url(url_str: str) -> Optional[str]:
        """Normalize URL and remove embedded user:password credentials before lookup."""
        clean_url = url_str.strip()
        if not URL_REGEX.match(clean_url):
            return None

        try:
            parsed = urlparse(clean_url)
            # Remove username and password credentials if present
            hostname = parsed.hostname
            if not hostname:
                return None

            port_part = f":{parsed.port}" if parsed.port else ""
            netloc = f"{hostname}{port_part}"
            sanitized = parsed._replace(netloc=netloc).geturl()
            return sanitized
        except Exception:
            return None

    @staticmethod
    def validate_and_normalize_hash(hash_str: str) -> Tuple[Optional[str], Optional[str]]:
        """Validate and normalize hash string.

        Returns:
            Tuple of (hash_type, normalized_lowercase_hash).
        """
        clean_hash = hash_str.strip().lower()

        if SHA256_REGEX.match(clean_hash):
            return "sha256", clean_hash
        elif SHA1_REGEX.match(clean_hash):
            return "sha1", clean_hash
        elif MD5_REGEX.match(clean_hash):
            return "md5", clean_hash
        return None, None

    @classmethod
    def extract_iocs_from_event(cls, event_dict: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Extract all valid IOCs from a ProcessedSecurityEvent dictionary.

        Returns:
            List of IOC dicts: [{"type": "ipv4", "value": "203.0.113.10", "is_private": False, "field": "source_ip"}, ...]
        """
        iocs: List[Dict[str, Any]] = []
        seen_values = set()

        # 1. Source IP
        src_ip = event_dict.get("source_ip")
        if src_ip:
            ip_type, norm_ip, is_priv = cls.validate_and_normalize_ip(str(src_ip))
            if norm_ip and norm_ip not in seen_values:
                seen_values.add(norm_ip)
                iocs.append({
                    "type": ip_type,
                    "value": norm_ip,
                    "is_private": is_priv,
                    "field": "source_ip",
                })

        # 2. Destination IP
        dst_ip = event_dict.get("destination_ip")
        if dst_ip:
            ip_type, norm_ip, is_priv = cls.validate_and_normalize_ip(str(dst_ip))
            if norm_ip and norm_ip not in seen_values:
                seen_values.add(norm_ip)
                iocs.append({
                    "type": ip_type,
                    "value": norm_ip,
                    "is_private": is_priv,
                    "field": "destination_ip",
                })

        # 3. Hostname / Domain
        host = event_dict.get("hostname")
        if host:
            norm_domain, is_int = cls.validate_and_normalize_domain(str(host))
            if norm_domain and norm_domain not in seen_values:
                seen_values.add(norm_domain)
                iocs.append({
                    "type": "domain",
                    "value": norm_domain,
                    "is_private": is_int,
                    "field": "hostname",
                })

        # 4. Raw log parsing for URLs, Hashes, and external IPs
        raw_log = str(event_dict.get("raw_log") or "")
        if raw_log:
            # Match URLs
            urls = URL_REGEX.findall(raw_log)
            for u in urls:
                sanitized_url = cls.sanitize_and_normalize_url(u)
                if sanitized_url and sanitized_url not in seen_values:
                    seen_values.add(sanitized_url)
                    iocs.append({
                        "type": "url",
                        "value": sanitized_url,
                        "is_private": False,
                        "field": "raw_log",
                    })

            # Match Hashes
            tokens = re.split(r"[\s,;='\"()\\[\]{}]+", raw_log)
            for token in tokens:
                h_type, norm_hash = cls.validate_and_normalize_hash(token)
                if norm_hash and norm_hash not in seen_values:
                    seen_values.add(norm_hash)
                    iocs.append({
                        "type": h_type,
                        "value": norm_hash,
                        "is_private": False,
                        "field": "raw_log",
                    })

        return iocs
