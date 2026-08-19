from typing import Dict, Any
from datetime import datetime, timezone
from dateutil import parser as date_parser

# Field Alias Mappings
FIELD_ALIASES = {
    "timestamp": ["timestamp", "time", "date", "datetime", "event_time", "@timestamp", "time_stamp"],
    "username": ["username", "user", "account", "user_id", "src_user", "account_name", "usr", "principal"],
    "source_ip": ["source_ip", "src_ip", "ip", "client_ip", "src", "remote_ip", "sourceip", "srcip", "caller_ip"],
    "destination_ip": ["destination_ip", "dest_ip", "dst_ip", "destinationip", "destip", "dst", "target_ip"],
    "event_type": ["event_type", "event", "evt", "event_name", "action_type", "type", "category", "event_id"],
    "action": ["action", "operation", "activity", "verb", "method"],
    "status": ["status", "result", "outcome", "state", "status_code"],
    "hostname": ["hostname", "host", "computer_name", "server", "system", "host_name"],
    "device": ["device", "log_device", "agent", "app", "application"],
    "source": ["source", "log_source", "service", "syslog_tag", "provider"],
    "message": ["message", "msg", "description", "details", "log_message", "detail"],
}


class LogNormalizer:
    """Service to normalize heterogeneous raw log dictionaries into standardized SecurityLog attributes."""

    @staticmethod
    def normalize_dict(raw_data: Dict[str, Any]) -> Dict[str, Any]:
        """Normalize a dictionary of security event fields."""
        normalized: Dict[str, Any] = {
            "timestamp": None,
            "source": None,
            "event_type": None,
            "username": None,
            "source_ip": None,
            "destination_ip": None,
            "hostname": None,
            "device": None,
            "action": None,
            "status": None,
            "message": None,
            "raw_log": None,
            "metadata": {},
        }

        # Track which input keys were matched to avoid duplicating them in metadata
        used_keys = set()

        # Lowercase map of raw keys for case-insensitive search
        lower_raw = {str(k).lower(): (k, v) for k, v in raw_data.items()}

        # 1. Match fields by alias lists
        for target_field, aliases in FIELD_ALIASES.items():
            for alias in aliases:
                alias_lower = alias.lower()
                if alias_lower in lower_raw:
                    orig_key, val = lower_raw[alias_lower]
                    if val is not None and str(val).strip() != "":
                        normalized[target_field] = val
                        used_keys.add(orig_key)
                    break

        # 2. Parse and normalize timestamp if present
        if normalized["timestamp"] is not None:
            normalized["timestamp"] = LogNormalizer.parse_timestamp(normalized["timestamp"])
        else:
            normalized["timestamp"] = datetime.now(timezone.utc)

        # 3. Normalize status values (e.g. true/false, 200/401, success/failed)
        if normalized["status"] is not None:
            normalized["status"] = LogNormalizer.normalize_status(normalized["status"])

        # 4. Store remaining unmapped key-value pairs into metadata
        extra_metadata = {}
        for k, v in raw_data.items():
            if k not in used_keys and k.lower() not in {"raw_log"}:
                extra_metadata[k] = v
        normalized["metadata"] = extra_metadata

        # 5. Populate raw_log if provided or dump JSON string fallback
        if "raw_log" in raw_data and raw_data["raw_log"]:
            normalized["raw_log"] = str(raw_data["raw_log"])

        return normalized

    @staticmethod
    def parse_timestamp(ts_val: Any) -> datetime:
        """Attempt ISO 8601 or flexible string/numeric parsing for timestamp."""
        if isinstance(ts_val, datetime):
            if ts_val.tzinfo is None:
                return ts_val.replace(tzinfo=timezone.utc)
            return ts_val

        if isinstance(ts_val, (int, float)):
            # Epoch timestamp handling (seconds vs milliseconds)
            if ts_val > 1e11:
                ts_val = ts_val / 1000.0
            return datetime.fromtimestamp(ts_val, tz=timezone.utc)

        ts_str = str(ts_val).strip()
        try:
            parsed = date_parser.parse(ts_str)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed
        except Exception:
            return datetime.now(timezone.utc)

    @staticmethod
    def normalize_status(val: Any) -> str:
        """Standardize status strings into common lower-case values (success, failed, pending, error)."""
        val_str = str(val).strip().lower()
        if val_str in {"success", "successful", "ok", "true", "200", "allowed", "allow", "0"}:
            return "success"
        if val_str in {"failed", "failure", "fail", "false", "denied", "deny", "error", "401", "403"}:
            return "failed"
        return val_str
