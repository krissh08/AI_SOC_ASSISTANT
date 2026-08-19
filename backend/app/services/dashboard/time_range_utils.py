from datetime import datetime, timezone, timedelta
from typing import Tuple, Optional


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def parse_time_range(
    time_range: str = "last_24_hours",
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
) -> Tuple[datetime, datetime]:
    """Parse time range preset or custom timestamps into explicit UTC (start_dt, end_dt) tuple.

    Preset options:
    - 'last_1_hour'
    - 'last_6_hours'
    - 'last_24_hours'
    - 'last_7_days'
    - 'last_30_days'
    - 'custom'

    Raises:
        ValueError if custom timestamps are invalid or start_time > end_time.
    """
    now = utc_now()
    preset = (time_range or "last_24_hours").strip().lower()

    if preset == "last_1_hour":
        return now - timedelta(hours=1), now
    elif preset == "last_6_hours":
        return now - timedelta(hours=6), now
    elif preset == "last_24_hours":
        return now - timedelta(hours=24), now
    elif preset == "last_7_days":
        return now - timedelta(days=7), now
    elif preset == "last_30_days":
        return now - timedelta(days=30), now
    elif preset == "custom":
        if not start_time or not end_time:
            raise ValueError("Custom time range requires both 'start_time' and 'end_time' parameters.")

        # Ensure UTC timezone awareness
        st = start_time if start_time.tzinfo else start_time.replace(tzinfo=timezone.utc)
        et = end_time if end_time.tzinfo else end_time.replace(tzinfo=timezone.utc)

        if st > et:
            raise ValueError(f"start_time ({st.isoformat()}) must be less than or equal to end_time ({et.isoformat()}).")

        # Cap max range to 1 year for performance safety
        if et - st > timedelta(days=365):
            raise ValueError("Custom time range cannot exceed 365 days.")

        return st, et
    else:
        # Default fallback
        return now - timedelta(hours=24), now
