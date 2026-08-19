import ipaddress
from datetime import datetime, timezone
from typing import Dict, Any, Optional

# Privileged account list
PRIVILEGED_USERNAMES = {
    "root", "admin", "administrator", "system", "admin_root",
    "security_admin", "admin_svc", "domain_admin", "superuser"
}


class LogFeatureService:
    """Service to extract structured features from security events for downstream analysis."""

    @staticmethod
    def extract_features(
        timestamp: Optional[datetime],
        source_ip: Optional[str],
        destination_ip: Optional[str],
        username: Optional[str],
        hostname: Optional[str],
        device: Optional[str],
        event_category: str,
        event_subcategory: Optional[str],
        normalized_action: str,
        normalized_status: str,
    ) -> Dict[str, Any]:
        """Extract all feature groups into a unified dictionary."""
        features: Dict[str, Any] = {}

        # 1. IP Features
        features.update(LogFeatureService.extract_ip_features("source_ip", source_ip))
        features.update(LogFeatureService.extract_ip_features("destination_ip", destination_ip))

        # 2. Time Features
        features.update(LogFeatureService.extract_time_features(timestamp))

        # 3. User Features
        user_clean = (username or "").strip().lower()
        is_priv_user = user_clean in PRIVILEGED_USERNAMES
        features["username_present"] = bool(username and username.strip() != "")
        features["is_privileged_username"] = is_priv_user

        # 4. Host & Device Features
        features["hostname_present"] = bool(hostname and hostname.strip() != "")
        features["device_present"] = bool(device and device.strip() != "")

        # 5. Security Boolean Features
        is_auth = event_category == "authentication"
        is_failed = normalized_status == "failure"
        is_login = is_auth and (event_subcategory in {"login", "login_success", "login_failure"} or normalized_action == "login")
        is_file = event_category == "file_access"
        is_net = event_category == "network"
        is_priv_action = (
            event_category == "authorization"
            or is_priv_user
            or normalized_action in {"privilege_grant", "privilege_revoke", "grant_role", "create_user"}
        )

        features["is_authentication_event"] = is_auth
        features["is_login_event"] = is_login
        features["is_failed_event"] = is_failed
        features["is_privileged_action"] = is_priv_action
        features["is_file_operation"] = is_file
        features["is_network_event"] = is_net

        return features

    @staticmethod
    def extract_ip_features(prefix: str, ip_str: Optional[str]) -> Dict[str, Any]:
        """Classify IP address version and type (private, public, loopback, multicast, reserved)."""
        if not ip_str or ip_str.strip() == "":
            return {
                f"{prefix}_version": None,
                f"{prefix}_type": "none",
            }

        clean_ip = ip_str.strip()
        try:
            ip_obj = ipaddress.ip_address(clean_ip)
            version = ip_obj.version

            if ip_obj.is_loopback:
                ip_type = "loopback"
            elif ip_obj.is_multicast:
                ip_type = "multicast"
            elif ip_obj.is_global:
                ip_type = "public"
            elif ip_obj.is_private:
                ip_type = "private"
            elif ip_obj.is_reserved:
                ip_type = "reserved"
            else:
                ip_type = "other"

            return {
                f"{prefix}_version": version,
                f"{prefix}_type": ip_type,
            }
        except ValueError:
            return {
                f"{prefix}_version": None,
                f"{prefix}_type": "invalid",
            }

    @staticmethod
    def extract_time_features(timestamp: Optional[datetime]) -> Dict[str, Any]:
        """Extract time components and business-hours flags."""
        dt = timestamp or datetime.now(timezone.utc)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)

        hour = dt.hour
        day_name = dt.strftime("%A")
        is_weekend = dt.weekday() >= 5  # 5 = Saturday, 6 = Sunday

        # Business hours defined as 09:00 - 18:00 on weekdays (Mon-Fri)
        is_business = (not is_weekend) and (9 <= hour < 18)

        return {
            "hour": hour,
            "day_of_week": day_name,
            "is_weekend": is_weekend,
            "is_business_hours": is_business,
        }
