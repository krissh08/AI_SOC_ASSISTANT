from typing import Dict, Any
from sqlalchemy.orm import Session
from datetime import datetime

from app.models.response_plan import ResponsePlan
from app.models.response_plan_item import ResponsePlanItem


class ResponseAnalytics:
    """Service providing SOAR response plan and action execution success rate metrics."""

    @staticmethod
    def get_response_analytics(db: Session, start_dt: datetime, end_dt: datetime) -> Dict[str, Any]:
        """Aggregate response plans by status and calculate action success rate."""
        plans = (
            db.query(ResponsePlan)
            .filter(ResponsePlan.created_at >= start_dt)
            .filter(ResponsePlan.created_at <= end_dt)
            .all()
        )
        total_plans = len(plans)

        st_counts = {
            "pending_approval": 0,
            "approved": 0,
            "completed": 0,
            "failed": 0,
            "rejected": 0,
            "cancelled": 0,
        }

        for p in plans:
            st = (p.status or "pending_approval").lower()
            if st in st_counts:
                st_counts[st] += 1

        # Action items success rate calculation
        items = (
            db.query(ResponsePlanItem)
            .filter(ResponsePlanItem.created_at >= start_dt)
            .filter(ResponsePlanItem.created_at <= end_dt)
            .filter(ResponsePlanItem.status.in_(["completed", "failed"]))
            .all()
        )

        completed_items = sum(1 for i in items if i.status == "completed")
        total_executed = len(items)

        if total_executed > 0:
            success_rate = round((completed_items / total_executed) * 100.0, 2)
        else:
            success_rate = 100.0 if st_counts["completed"] > 0 else 0.0

        return {
            "total_response_plans": total_plans,
            "pending_approval": st_counts["pending_approval"],
            "approved": st_counts["approved"],
            "completed": st_counts["completed"],
            "failed": st_counts["failed"],
            "rejected": st_counts["rejected"],
            "cancelled": st_counts["cancelled"],
            "action_success_rate": success_rate,
        }
