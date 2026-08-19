import json
import re
from sqlalchemy.orm import Session
from sqlalchemy import desc
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional, Tuple

from app.core.config import settings
from app.models.response_action import ResponseAction
from app.models.response_plan import ResponsePlan
from app.models.response_plan_item import ResponsePlanItem
from app.models.response_audit_log import ResponseAuditLog
from app.models.security_incident import SecurityIncident

from app.services.response.action_registry import ACTION_REGISTRY, get_action_handler
from app.services.response.prompts import SOC_RESPONSE_SYSTEM_PROMPT, RESPONSE_PROMPT_VERSION
from app.services.response.recommendation_validator import RecommendationValidator
from app.services.response.executor import ResponseExecutor, utc_now
from app.services.llm.context_builder import ContextBuilder
from app.services.llm.safety import PromptSafetyLayer
from app.services.llm.provider import get_llm_provider
from app.services.llm.response_parser import ResponseParser


def ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class ResponseService:
    """Core SOAR Orchestration Service handling action seeding, recommendation generation, plan approval, and execution."""

    @staticmethod
    def seed_default_actions(db: Session) -> List[ResponseAction]:
        """Ensure initial 6 allowlisted ResponseAction definitions exist in the database."""
        default_defs = [
            {"type": "add_investigation_note", "name": "Add Investigation Note", "desc": "Add note to incident timeline", "risk": "low"},
            {"type": "mark_incident_priority", "name": "Mark Incident Priority", "desc": "Update incident priority tier", "risk": "medium"},
            {"type": "change_incident_status", "name": "Change Incident Status", "desc": "Update incident lifecycle status", "risk": "medium"},
            {"type": "create_response_task", "name": "Create Response Task", "desc": "Create investigation case / task", "risk": "low"},
            {"type": "add_ioc_to_watchlist", "name": "Add IOC to Watchlist", "desc": "Add indicator to internal monitoring watchlist", "risk": "low"},
            {"type": "request_manual_review", "name": "Request Manual Review", "desc": "Request manual review by SOC analyst", "risk": "low"},
        ]

        seeded = []
        for d in default_defs:
            act = db.query(ResponseAction).filter(ResponseAction.action_type == d["type"]).first()
            if not act:
                act = ResponseAction(
                    name=d["name"],
                    description=d["desc"],
                    action_type=d["type"],
                    risk_level=d["risk"],
                    enabled=True,
                    requires_approval=True,
                    configuration={},
                    created_at=utc_now(),
                    updated_at=utc_now(),
                )
                db.add(act)
                seeded.append(act)
        db.commit()
        return seeded

    @classmethod
    def generate_recommendation(
        cls,
        db: Session,
        incident_id: int,
        creator_actor: str = "analyst_001",
    ) -> ResponsePlan:
        """Generate AI response plan recommendation for an incident."""
        cls.seed_default_actions(db)

        incident = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
        if not incident:
            raise ValueError(f"Security incident with ID {incident_id} was not found.")

        # 1. Build Evidence Context
        evidence_context = ContextBuilder.build_evidence_context(db, incident.id)
        evidence_prompt = PromptSafetyLayer.wrap_untrusted_context(evidence_context)

        # 2. Invoke LLM Provider
        llm_provider = get_llm_provider()
        raw_completion = llm_provider.generate_completion(
            prompt=evidence_prompt,
            system_instruction=SOC_RESPONSE_SYSTEM_PROMPT,
        )

        # 3. Parse JSON & Validate Recommendations
        clean_text = raw_completion.strip()
        if "```" in clean_text:
            match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", clean_text, re.DOTALL)
            if match:
                clean_text = match.group(1)
            else:
                clean_text = clean_text.replace("```json", "").replace("```", "").strip()

        try:
            dict_data = json.loads(clean_text)
        except Exception as err:
            raise ValueError(f"Failed to parse LLM response JSON: {str(err)}")

        valid_items, rejections = RecommendationValidator.validate_recommendation_dict(dict_data)

        # 4. Create ResponsePlan Record
        exp_hours = settings.SOAR_AUTO_EXPIRATION_HOURS if hasattr(settings, "SOAR_AUTO_EXPIRATION_HOURS") else 24
        plan = ResponsePlan(
            incident_id=incident.id,
            created_by=creator_actor,
            source="llm",
            status="pending_approval",
            reason=dict_data.get("reason") or f"AI SOAR Response Plan recommendation ({RESPONSE_PROMPT_VERSION}).",
            expires_at=utc_now() + timedelta(hours=exp_hours),
            created_at=utc_now(),
        )
        db.add(plan)
        db.commit()
        db.refresh(plan)

        # 5. Create Plan Items
        for item_data in valid_items:
            act_type = item_data["action_type"]
            act_def = db.query(ResponseAction).filter(ResponseAction.action_type == act_type).first()
            if not act_def:
                continue

            plan_item = ResponsePlanItem(
                plan_id=plan.id,
                action_id=act_def.id,
                sequence=item_data["sequence"],
                parameters=item_data["parameters"],
                reason=item_data["reason"],
                risk_level=act_def.risk_level,
                status="pending",
                created_at=utc_now(),
            )
            db.add(plan_item)

        db.commit()
        db.refresh(plan)

        # Audit log
        ResponseExecutor.log_audit(
            db,
            incident.id,
            plan.id,
            creator_actor,
            "plan_created",
            f"Generated AI response plan #{plan.id} with {len(plan.items)} recommended actions.",
        )

        return plan

    @classmethod
    def create_manual_plan(
        cls,
        db: Session,
        incident_id: int,
        items_data: List[Dict[str, Any]],
        reason: Optional[str] = None,
        creator_actor: str = "analyst_001",
    ) -> ResponsePlan:
        """Create analyst-authored manual ResponsePlan."""
        cls.seed_default_actions(db)

        incident = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
        if not incident:
            raise ValueError(f"Security incident with ID {incident_id} was not found.")

        if not items_data or len(items_data) == 0:
            raise ValueError("Response plan must contain at least 1 action item.")

        exp_hours = settings.SOAR_AUTO_EXPIRATION_HOURS if hasattr(settings, "SOAR_AUTO_EXPIRATION_HOURS") else 24
        plan = ResponsePlan(
            incident_id=incident.id,
            created_by=creator_actor,
            source="manual",
            status="pending_approval",
            reason=reason or "Manual response plan created by analyst.",
            expires_at=utc_now() + timedelta(hours=exp_hours),
            created_at=utc_now(),
        )
        db.add(plan)
        db.commit()
        db.refresh(plan)

        for idx, item_in in enumerate(items_data):
            act_type = (item_in.get("action_type") or "").strip().lower()
            handler = get_action_handler(act_type)

            params = item_in.get("parameters") or {}
            is_val, err_msg = handler.validate(params)
            if not is_val:
                raise ValueError(f"Action '{act_type}' failed parameter validation: {err_msg}")

            act_def = db.query(ResponseAction).filter(ResponseAction.action_type == act_type).first()

            plan_item = ResponsePlanItem(
                plan_id=plan.id,
                action_id=act_def.id,
                sequence=item_in.get("sequence") or (idx + 1),
                parameters=params,
                reason=item_in.get("reason") or f"Manual action '{act_type}'",
                risk_level=act_def.risk_level,
                status="pending",
                created_at=utc_now(),
            )
            db.add(plan_item)

        db.commit()
        db.refresh(plan)

        ResponseExecutor.log_audit(
            db,
            incident.id,
            plan.id,
            creator_actor,
            "plan_created",
            f"Created manual response plan #{plan.id} with {len(plan.items)} actions.",
        )

        return plan

    @staticmethod
    def approve_plan(db: Session, plan_id: int, approver_actor: str = "analyst_001", comment: Optional[str] = None) -> ResponsePlan:
        """Approve a pending ResponsePlan."""
        plan = db.query(ResponsePlan).filter(ResponsePlan.id == plan_id).first()
        if not plan:
            raise ValueError(f"Response plan with ID {plan_id} was not found.")

        if plan.status != "pending_approval":
            raise ValueError(f"Cannot approve plan #{plan_id} with status '{plan.status}'. Must be 'pending_approval'.")

        now = utc_now()
        exp_at = ensure_utc(plan.expires_at)
        if exp_at and now > exp_at:
            plan.status = "cancelled"
            db.commit()
            raise ValueError(f"Response plan #{plan_id} expired and cannot be approved.")

        plan.status = "approved"
        plan.approved_at = now
        plan.approved_by = approver_actor
        db.commit()
        db.refresh(plan)

        ResponseExecutor.log_audit(
            db,
            plan.incident_id,
            plan.id,
            approver_actor,
            "plan_approved",
            f"Approved response plan #{plan.id}. Comment: {comment or 'No comment'}",
            old_value="pending_approval",
            new_value="approved",
        )

        return plan

    @staticmethod
    def reject_plan(db: Session, plan_id: int, rejector_actor: str = "analyst_001", reason: str = "Rejected by analyst") -> ResponsePlan:
        """Reject a pending ResponsePlan."""
        plan = db.query(ResponsePlan).filter(ResponsePlan.id == plan_id).first()
        if not plan:
            raise ValueError(f"Response plan with ID {plan_id} was not found.")

        if plan.status not in {"pending_approval", "draft"}:
            raise ValueError(f"Cannot reject plan #{plan_id} with status '{plan.status}'.")

        old_st = plan.status
        plan.status = "rejected"
        plan.rejected_at = utc_now()
        db.commit()
        db.refresh(plan)

        ResponseExecutor.log_audit(
            db,
            plan.incident_id,
            plan.id,
            rejector_actor,
            "plan_rejected",
            f"Rejected response plan #{plan.id}. Reason: {reason}",
            old_value=old_st,
            new_value="rejected",
        )

        return plan

    @staticmethod
    def execute_plan(db: Session, plan_id: int, executor_actor: str = "analyst_001") -> ResponsePlan:
        """Execute an approved ResponsePlan using ResponseExecutor."""
        return ResponseExecutor.execute_plan(db, plan_id, executor_actor=executor_actor)
