from sqlalchemy.orm import Session
from datetime import datetime, timezone
from typing import Dict, Any, List, Tuple

from app.core.config import settings
from app.models.response_plan import ResponsePlan
from app.models.response_plan_item import ResponsePlanItem
from app.models.response_execution import ResponseExecution
from app.models.response_audit_log import ResponseAuditLog
from app.models.security_incident import SecurityIncident
from app.services.response.action_registry import get_action_handler


def utc_now():
    return datetime.now(timezone.utc)


def ensure_utc(dt: datetime) -> datetime:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class ResponseExecutor:
    """Service handling sequential, idempotent, state-revalidated execution of approved ResponsePlans."""

    @staticmethod
    def log_audit(
        db: Session,
        incident_id: int,
        plan_id: int,
        actor: str,
        action: str,
        description: str,
        old_value: str = None,
        new_value: str = None,
    ) -> ResponseAuditLog:
        """Create append-only ResponseAuditLog entry."""
        audit = ResponseAuditLog(
            incident_id=incident_id,
            plan_id=plan_id,
            actor=actor,
            action=action,
            description=description,
            old_value=old_value,
            new_value=new_value,
            created_at=utc_now(),
        )
        db.add(audit)
        db.commit()
        return audit

    @classmethod
    def execute_plan(cls, db: Session, plan_id: int, executor_actor: str = "analyst_001") -> ResponsePlan:
        """Execute an approved ResponsePlan sequentially.

        Returns:
            Updated ResponsePlan instance.

        Raises:
            ValueError on workflow violation, expiration, or state revalidation failure.
        """
        plan = db.query(ResponsePlan).filter(ResponsePlan.id == plan_id).first()
        if not plan:
            raise ValueError(f"Response plan with ID {plan_id} was not found.")

        # 1. State Workflow Check
        if plan.status != "approved":
            raise ValueError(f"Cannot execute plan #{plan_id} with status '{plan.status}'. Status must be 'approved'.")

        # 2. Expiration Check
        now = utc_now()
        exp_at = ensure_utc(plan.expires_at)
        if exp_at and now > exp_at:
            plan.status = "cancelled"
            db.commit()
            cls.log_audit(db, plan.incident_id, plan.id, executor_actor, "plan_expired", "Plan expired prior to execution.")
            raise ValueError(f"Response plan #{plan_id} expired at {plan.expires_at.isoformat()} and cannot be executed.")

        # 3. Incident State Revalidation
        incident = db.query(SecurityIncident).filter(SecurityIncident.id == plan.incident_id).first()
        if not incident:
            raise ValueError(f"Target incident #{plan.incident_id} for plan #{plan_id} was not found.")

        plan.status = "executing"
        plan.executed_at = now
        db.commit()

        cls.log_audit(db, plan.incident_id, plan.id, executor_actor, "execution_started", f"Started execution of response plan #{plan_id}.")

        # 4. Sequenced Execution Loop
        items = sorted(plan.items, key=lambda x: x.sequence)
        stop_on_failure = settings.SOAR_STOP_ON_FAILURE if hasattr(settings, "SOAR_STOP_ON_FAILURE") else True

        completed_cnt = 0
        failed_cnt = 0

        for item in items:
            # Idempotency Check: skip already completed items
            if item.status == "completed":
                completed_cnt += 1
                continue

            item_start = utc_now()
            item.status = "executing"
            db.commit()

            try:
                # Retrieve action handler from registry
                action_def = item.action
                handler = get_action_handler(action_def.action_type)

                # Re-validate parameters
                is_val, err_msg = handler.validate(item.parameters)
                if not is_val:
                    raise ValueError(f"Parameter revalidation failed: {err_msg}")

                # Execute backend action
                exec_result = handler.execute(db, plan.incident_id, item.parameters, actor=executor_actor)

                # Mark item completed
                item.status = "completed"
                item.result = exec_result
                item.completed_at = utc_now()
                completed_cnt += 1

                # Record execution record & audit
                execution_rec = ResponseExecution(
                    plan_id=plan.id,
                    plan_item_id=item.id,
                    executor=executor_actor,
                    status="completed",
                    result=exec_result,
                    started_at=item_start,
                    completed_at=utc_now(),
                )
                db.add(execution_rec)
                db.commit()

                cls.log_audit(
                    db,
                    plan.incident_id,
                    plan.id,
                    executor_actor,
                    "action_completed",
                    f"Completed action '{action_def.action_type}' (Seq #{item.sequence}).",
                )

            except Exception as err:
                failed_cnt += 1
                item.status = "failed"
                item.result = {"error": str(err)}
                item.completed_at = utc_now()

                execution_rec = ResponseExecution(
                    plan_id=plan.id,
                    plan_item_id=item.id,
                    executor=executor_actor,
                    status="failed",
                    error=str(err),
                    started_at=item_start,
                    completed_at=utc_now(),
                )
                db.add(execution_rec)
                db.commit()

                cls.log_audit(
                    db,
                    plan.incident_id,
                    plan.id,
                    executor_actor,
                    "action_failed",
                    f"Action '{item.action.action_type}' failed: {str(err)}",
                )

                if stop_on_failure and item.risk_level in {"high", "critical"}:
                    # Halt further execution on high/critical failure
                    break

        # 5. Final Plan Status Determination
        if failed_cnt == 0:
            plan.status = "completed"
        elif completed_cnt > 0:
            plan.status = "partially_completed"
        else:
            plan.status = "failed"

        plan.completed_at = utc_now()
        db.commit()

        cls.log_audit(
            db,
            plan.incident_id,
            plan.id,
            executor_actor,
            "plan_finished",
            f"Finished plan execution with status '{plan.status}' ({completed_cnt} completed, {failed_cnt} failed).",
        )

        return plan
