from typing import Dict, Any, Tuple, Optional, Type
from sqlalchemy.orm import Session
from datetime import datetime, timezone

from app.services.response.base_action import BaseResponseAction
from app.models.security_incident import SecurityIncident
from app.models.response_watchlist import ResponseWatchlist
from app.services.correlation.incident_service import IncidentService
from app.services.investigation.investigation_service import InvestigationService
from app.services.investigation.case_service import CaseService


def utc_now():
    return datetime.now(timezone.utc)


class AddInvestigationNoteAction(BaseResponseAction):
    @property
    def action_type(self) -> str:
        return "add_investigation_note"

    @property
    def risk_level(self) -> str:
        return "low"

    def validate(self, parameters: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
        content = parameters.get("content")
        if not content or not isinstance(content, str) or len(content.strip()) == 0:
            return False, "Parameter 'content' must be a non-empty string."
        return True, None

    def preview(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "action": "Add Investigation Note",
            "target": "Security Incident Notes",
            "summary": f"Add note: '{parameters.get('content')}'",
            "risk_level": "low",
        }

    def execute(self, db: Session, incident_id: int, parameters: Dict[str, Any], actor: str = "analyst_001") -> Dict[str, Any]:
        content = parameters["content"]
        note_type = parameters.get("note_type", "analysis")
        note = InvestigationService.add_note(db, incident_id, content, note_type, author=actor)
        return {"note_id": note.id, "added_by": actor, "content": note.content}


class MarkIncidentPriorityAction(BaseResponseAction):
    @property
    def action_type(self) -> str:
        return "mark_incident_priority"

    @property
    def risk_level(self) -> str:
        return "medium"

    def validate(self, parameters: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
        prio = (parameters.get("priority") or "").lower()
        if prio not in {"low", "medium", "high", "urgent"}:
            return False, "Parameter 'priority' must be one of: low, medium, high, urgent."
        return True, None

    def preview(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "action": "Mark Incident Priority",
            "target": "Incident Priority",
            "summary": f"Change priority to '{parameters.get('priority')}'",
            "risk_level": "medium",
        }

    def execute(self, db: Session, incident_id: int, parameters: Dict[str, Any], actor: str = "analyst_001") -> Dict[str, Any]:
        prio = parameters["priority"].lower()
        inc = InvestigationService.update_priority(db, incident_id, prio, actor=actor)
        return {"incident_id": inc.id, "new_priority": inc.priority}


class ChangeIncidentStatusAction(BaseResponseAction):
    @property
    def action_type(self) -> str:
        return "change_incident_status"

    @property
    def risk_level(self) -> str:
        return "medium"

    def validate(self, parameters: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
        st = (parameters.get("status") or "").lower()
        if st not in {"new", "open", "acknowledged", "investigating", "contained", "resolved"}:
            return False, "Parameter 'status' must be a valid incident status string."
        return True, None

    def preview(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "action": "Change Incident Status",
            "target": "Incident Status Lifecycle",
            "summary": f"Change status to '{parameters.get('status')}'",
            "risk_level": "medium",
        }

    def execute(self, db: Session, incident_id: int, parameters: Dict[str, Any], actor: str = "analyst_001") -> Dict[str, Any]:
        st = parameters["status"].lower()
        comment = parameters.get("comment", "Status updated via SOAR Response Action.")
        inc = IncidentService.update_incident_status(db, incident_id, st, comment=comment)
        return {"incident_id": inc.id, "new_status": inc.status}


class CreateResponseTaskAction(BaseResponseAction):
    @property
    def action_type(self) -> str:
        return "create_response_task"

    @property
    def risk_level(self) -> str:
        return "low"

    def validate(self, parameters: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
        title = parameters.get("title")
        if not title or not isinstance(title, str):
            return False, "Parameter 'title' is required for task creation."
        return True, None

    def preview(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "action": "Create Response Task / Case",
            "target": "Investigation Cases",
            "summary": f"Create task: '{parameters.get('title')}'",
            "risk_level": "low",
        }

    def execute(self, db: Session, incident_id: int, parameters: Dict[str, Any], actor: str = "analyst_001") -> Dict[str, Any]:
        inc_case = CaseService.create_case_for_incident(
            db,
            incident_id=incident_id,
            title=parameters.get("title"),
            description=parameters.get("description"),
            lead_analyst=actor,
        )
        return {"case_number": inc_case.case_number, "case_id": inc_case.id, "status": inc_case.status}


class AddIOCToWatchlistAction(BaseResponseAction):
    @property
    def action_type(self) -> str:
        return "add_ioc_to_watchlist"

    @property
    def risk_level(self) -> str:
        return "low"

    def validate(self, parameters: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
        i_type = parameters.get("indicator_type")
        i_val = parameters.get("indicator_value")
        if not i_type or not i_val:
            return False, "Parameters 'indicator_type' and 'indicator_value' are required."
        return True, None

    def preview(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "action": "Add IOC to Watchlist",
            "target": "Response Watchlist Table",
            "summary": f"Add {parameters.get('indicator_type')} '{parameters.get('indicator_value')}' to internal monitoring watchlist",
            "risk_level": "low",
        }

    def execute(self, db: Session, incident_id: int, parameters: Dict[str, Any], actor: str = "analyst_001") -> Dict[str, Any]:
        i_type = parameters["indicator_type"].lower()
        i_val = parameters["indicator_value"].strip()
        reason = parameters.get("reason", "Added via SOAR response action.")

        # Check existing active watchlist entry
        existing = (
            db.query(ResponseWatchlist)
            .filter(ResponseWatchlist.indicator_type == i_type)
            .filter(ResponseWatchlist.indicator_value == i_val)
            .filter(ResponseWatchlist.active == True)
            .first()
        )
        if existing:
            return {"watchlist_id": existing.id, "status": "already_active", "message": "Indicator is already active on watchlist."}

        item = ResponseWatchlist(
            indicator_type=i_type,
            indicator_value=i_val,
            reason=reason,
            created_by=actor,
            incident_id=incident_id,
            active=True,
            created_at=utc_now(),
        )
        db.add(item)
        db.commit()
        db.refresh(item)
        return {"watchlist_id": item.id, "status": "added", "indicator_value": item.indicator_value}


class RequestManualReviewAction(BaseResponseAction):
    @property
    def action_type(self) -> str:
        return "request_manual_review"

    @property
    def risk_level(self) -> str:
        return "low"

    def validate(self, parameters: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
        return True, None

    def preview(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "action": "Request Analyst Manual Review",
            "target": "Analyst Workflow Queue",
            "summary": f"Flag incident for manual analyst review ({parameters.get('reason', 'Review requested')})",
            "risk_level": "low",
        }

    def execute(self, db: Session, incident_id: int, parameters: Dict[str, Any], actor: str = "analyst_001") -> Dict[str, Any]:
        reason = parameters.get("reason", "Manual review requested by SOAR recommendation.")
        note = InvestigationService.add_note(db, incident_id, f"[MANUAL REVIEW REQUESTED]: {reason}", "observation", author=actor)
        return {"review_requested": True, "note_id": note.id}


# Registry Mapping
ACTION_REGISTRY: Dict[str, BaseResponseAction] = {
    "add_investigation_note": AddInvestigationNoteAction(),
    "mark_incident_priority": MarkIncidentPriorityAction(),
    "change_incident_status": ChangeIncidentStatusAction(),
    "create_response_task": CreateResponseTaskAction(),
    "add_ioc_to_watchlist": AddIOCToWatchlistAction(),
    "request_manual_review": RequestManualReviewAction(),
}


def get_action_handler(action_type: str) -> BaseResponseAction:
    """Factory retrieving registered action handler instance.

    Raises:
        ValueError if action_type is not in the predefined allowlist.
    """
    clean_type = (action_type or "").strip().lower()
    if clean_type not in ACTION_REGISTRY:
        raise ValueError(
            f"Action type '{action_type}' is NOT in the predefined allowlist. "
            f"Allowed action types: {sorted(list(ACTION_REGISTRY.keys()))}."
        )
    return ACTION_REGISTRY[clean_type]
