import pandas as pd
import numpy as np
from datetime import timedelta, datetime, timezone
from typing import List, Dict, Any, Tuple
from app.models.processed_security_event import ProcessedSecurityEvent

# List of standardized feature column names
FEATURE_COLUMNS = [
    "hour",
    "is_weekend",
    "is_business_hours",
    "is_login_event",
    "is_failed_event",
    "is_privileged_action",
    "is_file_operation",
    "is_network_event",
    "is_authentication_event",
    "is_privileged_username",
    "username_present",
    "hostname_present",
    "device_present",
    "source_ip_version",
    "destination_ip_version",
    "failed_logins_by_user_5m",
    "failed_logins_by_ip_5m",
    "events_by_user_5m",
    "events_by_ip_5m",
    "unique_ips_for_user_1h",
]


class FeatureBuilder:
    """Builder class that extracts numerical/binary features and behavioral aggregates from ProcessedSecurityEvent records."""

    @staticmethod
    def get_feature_schema() -> List[str]:
        """Return schema list of feature column names."""
        return list(FEATURE_COLUMNS)

    @staticmethod
    def extract_event_features(
        ev: ProcessedSecurityEvent,
        all_events: List[ProcessedSecurityEvent],
    ) -> Dict[str, float]:
        """Extract feature vector dictionary for a single ProcessedSecurityEvent using context from all_events."""
        feat = ev.features or {}

        # 1. Core Base Features
        base_features: Dict[str, float] = {
            "hour": float(feat.get("hour", (ev.timestamp or datetime.now(timezone.utc)).hour)),
            "is_weekend": 1.0 if feat.get("is_weekend") else 0.0,
            "is_business_hours": 1.0 if feat.get("is_business_hours") else 0.0,
            "is_login_event": 1.0 if feat.get("is_login_event") else 0.0,
            "is_failed_event": 1.0 if feat.get("is_failed_event") else 0.0,
            "is_privileged_action": 1.0 if feat.get("is_privileged_action") else 0.0,
            "is_file_operation": 1.0 if feat.get("is_file_operation") else 0.0,
            "is_network_event": 1.0 if feat.get("is_network_event") else 0.0,
            "is_authentication_event": 1.0 if feat.get("is_authentication_event") else 0.0,
            "is_privileged_username": 1.0 if feat.get("is_privileged_username") else 0.0,
            "username_present": 1.0 if feat.get("username_present") else 0.0,
            "hostname_present": 1.0 if feat.get("hostname_present") else 0.0,
            "device_present": 1.0 if feat.get("device_present") else 0.0,
            "source_ip_version": float(feat.get("source_ip_version") or 0.0),
            "destination_ip_version": float(feat.get("destination_ip_version") or 0.0),
        }

        # 2. Behavioral Window Aggregates
        ev_time = ev.timestamp or datetime.now(timezone.utc)
        if ev_time.tzinfo is None:
            ev_time = ev_time.replace(tzinfo=timezone.utc)

        win_5m = ev_time - timedelta(minutes=5)
        win_1h = ev_time - timedelta(hours=1)

        user = ev.username
        src_ip = ev.source_ip

        failed_logins_user_5m = 0
        failed_logins_ip_5m = 0
        events_user_5m = 0
        events_ip_5m = 0
        user_ips_1h = set()

        for e in all_events:
            e_time = e.timestamp or datetime.now(timezone.utc)
            if e_time.tzinfo is None:
                e_time = e_time.replace(tzinfo=timezone.utc)

            # Skip future events relative to ev
            if e_time > ev_time:
                continue

            e_feat = e.features or {}
            is_fail = e.normalized_status == "failure" or e_feat.get("is_failed_event") is True

            # 5-minute window checks
            if e_time >= win_5m:
                if user and e.username == user:
                    events_user_5m += 1
                    if is_fail:
                        failed_logins_user_5m += 1

                if src_ip and e.source_ip == src_ip:
                    events_ip_5m += 1
                    if is_fail:
                        failed_logins_ip_5m += 1

            # 1-hour window check for unique IPs per user
            if e_time >= win_1h and user and e.username == user and e.source_ip:
                user_ips_1h.add(e.source_ip)

        base_features["failed_logins_by_user_5m"] = float(failed_logins_user_5m)
        base_features["failed_logins_by_ip_5m"] = float(failed_logins_ip_5m)
        base_features["events_by_user_5m"] = float(events_user_5m)
        base_features["events_by_ip_5m"] = float(events_ip_5m)
        base_features["unique_ips_for_user_1h"] = float(len(user_ips_1h))

        return base_features

    @staticmethod
    def build_feature_matrix(
        events: List[ProcessedSecurityEvent],
    ) -> Tuple[pd.DataFrame, List[int]]:
        """
        Build feature matrix pandas DataFrame and list of event IDs.
        Returns: (df: pd.DataFrame, event_ids: List[int])
        """
        records: List[Dict[str, float]] = []
        event_ids: List[int] = []

        for ev in events:
            feat_dict = FeatureBuilder.extract_event_features(ev, events)
            records.append(feat_dict)
            event_ids.append(ev.id)

        df = pd.DataFrame(records, columns=FEATURE_COLUMNS)
        df.fillna(0.0, inplace=True)
        return df, event_ids
