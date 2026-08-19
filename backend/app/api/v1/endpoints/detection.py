from fastapi import APIRouter, Depends, HTTPException, Query, Body, status
from sqlalchemy.orm import Session
from typing import List, Optional

from app.core.database import get_db
from app.schemas.security_alert import (
    RuleInfoResponse,
    DetectionRunRequest,
    DetectionRunResponse,
)
from app.services.rule_registry import rule_registry
from app.services.detection_engine import DetectionEngine

router = APIRouter()


@router.get("/rules", response_model=List[RuleInfoResponse])
def list_detection_rules():
    """List all registered detection rules and their configuration status."""
    rules = rule_registry.get_all_rules()
    return [RuleInfoResponse(**rule.get_info()) for rule in rules]


@router.post("/run", response_model=DetectionRunResponse, status_code=status.HTTP_200_OK)
def run_all_detection_rules(
    payload: Optional[DetectionRunRequest] = Body(None),
    db: Session = Depends(get_db),
):
    """Execute all enabled detection rules against processed security events."""
    req = payload or DetectionRunRequest()
    result = DetectionEngine.run_detection(
        db,
        start_time=req.start_time,
        end_time=req.end_time,
        limit=req.limit or 1000,
    )
    return DetectionRunResponse(**result)


@router.post("/rules/{rule_id}/run", response_model=DetectionRunResponse, status_code=status.HTTP_200_OK)
def run_single_detection_rule(
    rule_id: str,
    payload: Optional[DetectionRunRequest] = Body(None),
    db: Session = Depends(get_db),
):
    """Execute a single specific detection rule by ID."""
    rule = rule_registry.get_rule(rule_id)
    if not rule:
        raise HTTPException(
            status_code=404,
            detail=f"Detection rule '{rule_id}' was not found in registry.",
        )

    req = payload or DetectionRunRequest()
    result = DetectionEngine.run_detection(
        db,
        rule_id=rule_id,
        start_time=req.start_time,
        end_time=req.end_time,
        limit=req.limit or 1000,
    )
    return DetectionRunResponse(**result)
