from fastapi import APIRouter, Depends, HTTPException, Body, status
from sqlalchemy.orm import Session
from typing import List, Optional

from app.core.database import get_db
from app.schemas.security_incident import (
    CorrelationRunRequest,
    CorrelationRunResponse,
    CorrelationRuleInfoResponse,
)
from app.services.correlation.correlation_engine import CorrelationEngine
from app.services.correlation.correlation_registry import correlation_registry

router = APIRouter()


@router.post("/run", response_model=CorrelationRunResponse, status_code=status.HTTP_200_OK)
def run_correlation_engine(
    payload: Optional[CorrelationRunRequest] = Body(None),
    db: Session = Depends(get_db),
):
    """Execute all enabled security event correlation rules."""
    req = payload or CorrelationRunRequest()
    res = CorrelationEngine.run_correlation(
        db,
        start_time=req.start_time,
        end_time=req.end_time,
        limit=req.limit or 1000,
    )
    return CorrelationRunResponse(**res)


@router.post("/rules/{rule_id}/run", response_model=CorrelationRunResponse, status_code=status.HTTP_200_OK)
def run_single_correlation_rule(
    rule_id: str,
    payload: Optional[CorrelationRunRequest] = Body(None),
    db: Session = Depends(get_db),
):
    """Execute a single correlation rule by rule_id (e.g. CORR_AUTH_001)."""
    rule = correlation_registry.get_rule(rule_id.strip())
    if not rule:
        raise HTTPException(
            status_code=404,
            detail=f"Correlation rule '{rule_id}' was not found in registry.",
        )

    req = payload or CorrelationRunRequest()
    res = CorrelationEngine.run_correlation(
        db,
        start_time=req.start_time,
        end_time=req.end_time,
        limit=req.limit or 1000,
        target_rule_id=rule_id.strip(),
    )
    return CorrelationRunResponse(**res)


@router.get("/rules", response_model=List[CorrelationRuleInfoResponse])
def list_correlation_rules():
    """List metadata for all registered correlation rules."""
    rules = correlation_registry.list_rules()
    return [CorrelationRuleInfoResponse(**rule.get_info()) for rule in rules]
