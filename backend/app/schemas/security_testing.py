from pydantic import BaseModel, Field, ConfigDict
from typing import Optional, List, Dict, Any
from datetime import datetime


class SecurityFindingResponse(BaseModel):
    """API response schema for a security vulnerability finding."""

    id: int
    test_run_id: int
    title: str
    severity: str
    category: str
    description: str
    endpoint: Optional[str] = None
    status: str
    evidence: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    resolved_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


class SecurityTestRunResponse(BaseModel):
    """API response schema for an automated security test run execution."""

    id: int
    started_at: datetime
    completed_at: Optional[datetime] = None
    environment: str
    total_tests: int
    passed_tests: int
    failed_tests: int
    skipped_tests: int
    critical_failures: int
    score: float
    created_at: datetime
    findings: List[SecurityFindingResponse] = Field(default_factory=list)

    model_config = ConfigDict(from_attributes=True)


class SecurityRunRequest(BaseModel):
    """Payload to trigger an automated security test scan."""

    environment: str = Field("test", description="Scan execution environment ('test' or 'staging')")
