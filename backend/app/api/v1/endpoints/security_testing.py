from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from typing import List, Optional

from app.core.database import get_db
from app.models.user import User
from app.schemas.security_testing import (
    SecurityTestRunResponse,
    SecurityFindingResponse,
    SecurityRunRequest,
)
from app.services.security_testing.testing_service import SecurityTestingService
from app.api.v1.dependencies import require_permission

router = APIRouter()


@router.post("/run", response_model=SecurityTestRunResponse, status_code=status.HTTP_201_CREATED)
def run_security_test_suite(
    payload: SecurityRunRequest,
    current_user: User = Depends(require_permission("system.manage")),
    db: Session = Depends(get_db),
):
    """Execute automated security check suite and return test run results (requires 'system.manage')."""
    try:
        test_run = SecurityTestingService.run_security_test_suite(db, environment=payload.environment)
        return test_run
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.get("/runs", response_model=List[SecurityTestRunResponse])
def list_security_test_runs(
    limit: int = Query(50, ge=1, le=200),
    current_user: User = Depends(require_permission("system.manage")),
    db: Session = Depends(get_db),
):
    """Retrieve historical security test run executions (requires 'system.manage')."""
    return SecurityTestingService.list_test_runs(db, limit)


@router.get("/runs/{run_id}", response_model=SecurityTestRunResponse)
def get_security_test_run_by_id(
    run_id: int,
    current_user: User = Depends(require_permission("system.manage")),
    db: Session = Depends(get_db),
):
    """Retrieve details for a single security test run by ID (requires 'system.manage')."""
    run = SecurityTestingService.get_test_run_by_id(db, run_id)
    if not run:
        raise HTTPException(status_code=404, detail=f"Security test run with ID {run_id} was not found.")
    return run


@router.get("/findings", response_model=List[SecurityFindingResponse])
def list_security_findings(
    status_filter: Optional[str] = Query(None, alias="status"),
    severity_filter: Optional[str] = Query(None, alias="severity"),
    limit: int = Query(100, ge=1, le=500),
    current_user: User = Depends(require_permission("system.manage")),
    db: Session = Depends(get_db),
):
    """Retrieve discovered security findings (requires 'system.manage')."""
    return SecurityTestingService.list_findings(db, status=status_filter, severity=severity_filter, limit=limit)
