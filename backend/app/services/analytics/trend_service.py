from typing import Dict, Any, Tuple
from datetime import datetime, timezone, timedelta


class TrendService:
    """Service evaluating time period ranges and percentage trend changes."""

    @staticmethod
    def get_period_date_ranges(time_range: str = "7d") -> Tuple[datetime, datetime, datetime, datetime]:
        """Compute current period (start, end) and equal previous period (prev_start, prev_end)."""
        now = datetime.now(timezone.utc)
        tr = (time_range or "7d").lower().strip()

        if tr == "24h":
            delta = timedelta(hours=24)
        elif tr == "30d":
            delta = timedelta(days=30)
        elif tr == "90d":
            delta = timedelta(days=90)
        else:  # Default 7d
            delta = timedelta(days=7)

        current_end = now
        current_start = now - delta

        previous_end = current_start
        previous_start = current_start - delta

        return current_start, current_end, previous_start, previous_end

    @staticmethod
    def calculate_change(current_val: float, previous_val: float) -> Dict[str, Any]:
        """Calculate percentage change between current and previous values."""
        curr = float(current_val)
        prev = float(previous_val)

        if prev == 0.0:
            if curr == 0.0:
                return {"change_percent": 0.0, "direction": "same", "formatted": "0.0%"}
            return {"change_percent": 100.0, "direction": "up", "formatted": "+100.0%"}

        pct = round(((curr - prev) / prev) * 100.0, 1)
        direction = "up" if pct > 0 else ("down" if pct < 0 else "same")
        sign = "+" if pct > 0 else ""
        formatted = f"{sign}{pct}%"

        return {
            "change_percent": pct,
            "direction": direction,
            "formatted": formatted,
        }
