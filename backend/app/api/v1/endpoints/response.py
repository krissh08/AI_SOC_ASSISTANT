from fastapi import APIRouter, Depends, HTTPException, Body, status
from sqlalchemy.orm import Session
from typing import List, Optional

from app.core.database import get_db
from app.models.response_plan import ResponsePlan
from app.models.response_audit_log import ResponseAuditLog
from app.schemas.response_soar import (
    ResponsePlanCreate,
    ResponsePlanResponse,
    PlanApproveRequest,
    PlanRejectRequest,
    ResponseAuditLogResponse,
)
from app.services.response.response_service import ResponseService

router = APIRouter()


@router.post("/incidents/{incident_id}/recommend", response_model=ResponsePlanResponse, status_code=status.HTTP_201_CREATED)
def recommend_response_plan(
    incident_id: int,
    db: Session = Depends(get_db),
):
    """Generate an AI response plan recommendation for an incident."""
    try:
        plan = ResponseService.generate_recommendation(db, incident_id, creator_actor="analyst_001")
        return plan
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))
    except Exception as err:
        raise HTTPException(status_code=500, detail=f"Recommendation generation failed: {str(err)}")


@router.post("/plans", response_model=ResponsePlanResponse, status_code=status.HTTP_201_CREATED)
def create_response_plan(
    payload: ResponsePlanCreate,
    db: Session = Depends(get_db),
):
    """Create a manual response plan authored by an analyst."""
    try:
        items_dict = [item.model_dump() for item in payload.items]
        plan = ResponseService.create_manual_plan(
            db,
            incident_id=payload.incident_id,
            items_data=items_dict,
            reason=payload.reason,
            creator_actor="analyst_001",
        )
        return plan
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))
    except Exception as err:
        raise HTTPException(status_code=500, detail=f"Response plan creation failed: {str(err)}")


@router.get("/plans/{plan_id}", response_model=ResponsePlanResponse)
def get_response_plan_by_id(
    plan_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve details for a single ResponsePlan by ID."""
    plan = db.query(ResponsePlan).filter(ResponsePlan.id == plan_id).first()
    if not plan:
        raise HTTPException(status_code=404, detail=f"Response plan with ID {plan_id} was not found.")
    return plan


@router.post("/plans/{plan_id}/approve", response_model=ResponsePlanResponse)
def approve_response_plan(
    plan_id: int,
    payload: Optional[PlanApproveRequest] = Body(None),
    db: Session = Depends(get_db),
):
    """Approve a pending ResponsePlan."""
    req = payload or PlanApproveRequest()
    try:
        plan = ResponseService.approve_plan(db, plan_id, approver_actor="analyst_001", comment=req.comment)
        return plan
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.post("/plans/{plan_id}/reject", response_model=ResponsePlanResponse)
def reject_response_plan(
    plan_id: int,
    payload: PlanRejectRequest,
    db: Session = Depends(get_db),
):
    """Reject a pending ResponsePlan."""
    try:
        plan = ResponseService.reject_plan(db, plan_id, rejector_actor="analyst_001", reason=payload.reason)
        return plan
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.post("/plans/{plan_id}/execute", response_model=ResponsePlanResponse)
def execute_response_plan(
    plan_id: int,
    db: Session = Depends(get_db),
):
    """Execute an approved ResponsePlan sequentially using ResponseExecutor."""
    try:
        plan = ResponseService.execute_plan(db, plan_id, executor_actor="analyst_001")
        return plan
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))
    except Exception as err:
        raise HTTPException(status_code=500, detail=f"Plan execution failed: {str(err)}")


@router.get("/plans/{plan_id}/audit", response_model=List[ResponseAuditLogResponse])
def get_plan_audit_logs(
    plan_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve append-only audit trail logs for a ResponsePlan."""
    plan = db.query(ResponsePlan).filter(ResponsePlan.id == plan_id).first()
    if not plan:
        raise HTTPException(status_code=404, detail=f"Response plan with ID {plan_id} was not found.")

    return (
        db.query(ResponseAuditLog)
        .filter(ResponseAuditLog.plan_id == plan_id)
        .order_by(ResponseAuditLog.created_at.asc())
        .all()
    )
