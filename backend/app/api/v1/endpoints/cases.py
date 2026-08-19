from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.incident_case import IncidentCase
from app.schemas.incident_management import CaseDetailViewResponse
from app.schemas.security_incident import SecurityIncidentDetailResponse
from app.services.correlation.incident_service import IncidentService
from app.services.investigation.investigation_service import InvestigationService

router = APIRouter()


@router.get("/{case_number}", response_model=CaseDetailViewResponse)
def get_case_by_number(
    case_number: str,
    db: Session = Depends(get_db),
):
    """Retrieve full investigation workspace view by unique case number (e.g., CASE-2026-000001)."""
    case = db.query(IncidentCase).filter(IncidentCase.case_number == case_number.strip()).first()
    if not case:
        raise HTTPException(
            status_code=404,
            detail=f"Investigation case '{case_number}' was not found.",
        )

    # Fetch linked incident details
    inc_detail = IncidentService.get_incident_detail(db, case.incident_id)
    inc = inc_detail["incident"]
    unified_timeline = InvestigationService.get_unified_timeline(db, case.incident_id)

    incident_response = SecurityIncidentDetailResponse(
        id=inc.id,
        incident_type=inc.incident_type,
        title=inc.title,
        description=inc.description,
        severity=inc.severity,
        status=inc.status,
        confidence=inc.confidence,
        username=inc.username,
        source_ip=inc.source_ip,
        hostname=inc.hostname,
        first_seen=inc.first_seen,
        last_seen=inc.last_seen,
        event_count=inc.event_count,
        alert_count=inc.alert_count,
        anomaly_count=inc.anomaly_count,
        evidence=inc.evidence,
        correlation_rule_id=inc.correlation_rule_id,
        created_at=inc.created_at,
        updated_at=inc.updated_at,
        events=inc_detail["events"],
        alerts=inc_detail["alerts"],
        anomalies=inc_detail["anomalies"],
        timeline=inc_detail["timeline"],
    )

    return CaseDetailViewResponse(
        case=case,
        incident=incident_response,
        notes=inc.notes,
        actions=inc.actions,
        evidence=inc.evidence_references,
        audit_logs=inc.audit_logs,
        unified_timeline=unified_timeline,
    )
