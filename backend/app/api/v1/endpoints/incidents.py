from fastapi import APIRouter, Depends, HTTPException, Query, Body, status
from sqlalchemy.orm import Session
from sqlalchemy import desc
from typing import List, Optional

from app.core.database import get_db
from app.models.security_incident import SecurityIncident
from app.models.incident_case import IncidentCase
from app.schemas.security_incident import (
    SecurityIncidentResponse,
    SecurityIncidentDetailResponse,
    PaginatedIncidentResponse,
    IncidentStatusUpdate,
    IncidentStatisticsResponse,
)
from app.schemas.incident_management import (
    IncidentAssignmentUpdate,
    IncidentPriorityUpdate,
    IncidentNoteCreate,
    IncidentNoteResponse,
    InvestigationActionCreate,
    InvestigationActionResponse,
    IncidentEvidenceCreate,
    IncidentEvidenceResponse,
    IncidentCaseCreate,
    IncidentCaseResponse,
    IncidentResolutionUpdate,
    IncidentSummaryResponse,
    UnifiedTimelineItemResponse,
    CaseDetailViewResponse,
)
from app.models.rag_analysis import RAGAnalysis
from app.models.response_plan import ResponsePlan
from app.schemas.llm_analysis import LLMAnalysisResponse
from app.schemas.rag_knowledge import RAGAnalysisResponse
from app.schemas.response_soar import ResponsePlanResponse
from app.services.correlation.incident_service import IncidentService
from app.services.investigation.case_service import CaseService
from app.services.investigation.investigation_service import InvestigationService
from app.services.investigation.resolution_service import ResolutionService
from app.services.llm.analysis_service import LLMAnalysisService

router = APIRouter()


@router.get("/statistics", response_model=IncidentStatisticsResponse)
def get_incident_statistics(
    db: Session = Depends(get_db),
):
    """Retrieve aggregate statistics for security incidents by status and severity."""
    stats = IncidentService.get_statistics(db)
    return IncidentStatisticsResponse(**stats)


@router.get("", response_model=PaginatedIncidentResponse)
def get_incidents(
    page: int = Query(1, ge=1, description="Page number (1-indexed)"),
    page_size: int = Query(25, ge=1, le=500, description="Items per page"),
    incident_type: Optional[str] = Query(None, description="Filter by incident_type"),
    severity: Optional[str] = Query(None, description="Filter by severity: low, medium, high, critical"),
    priority: Optional[str] = Query(None, description="Filter by priority: low, medium, high, urgent"),
    status: Optional[str] = Query(None, description="Filter by status"),
    username: Optional[str] = Query(None, description="Filter by username"),
    source_ip: Optional[str] = Query(None, description="Filter by source IP"),
    assigned_to: Optional[str] = Query(None, description="Filter by assigned analyst"),
    correlation_rule_id: Optional[str] = Query(None, description="Filter by correlation rule ID"),
    db: Session = Depends(get_db),
):
    """Query paginated security incidents with filters."""
    query = db.query(SecurityIncident)

    if incident_type:
        query = query.filter(SecurityIncident.incident_type == incident_type.strip())
    if severity:
        query = query.filter(SecurityIncident.severity == severity.strip().lower())
    if priority:
        query = query.filter(SecurityIncident.priority == priority.strip().lower())
    if status:
        query = query.filter(SecurityIncident.status == status.strip().lower())
    if username:
        query = query.filter(SecurityIncident.username.ilike(f"%{username.strip()}%"))
    if source_ip:
        query = query.filter(SecurityIncident.source_ip == source_ip.strip())
    if assigned_to:
        query = query.filter(SecurityIncident.assigned_to == assigned_to.strip())
    if correlation_rule_id:
        query = query.filter(SecurityIncident.correlation_rule_id == correlation_rule_id.strip())

    total = query.count()
    total_pages = (total + page_size - 1) // page_size if total > 0 else 1

    offset = (page - 1) * page_size
    incidents = (
        query.order_by(desc(SecurityIncident.last_seen), desc(SecurityIncident.id))
        .offset(offset)
        .limit(page_size)
        .all()
    )

    return PaginatedIncidentResponse(
        items=incidents,
        page=page,
        page_size=page_size,
        total=total,
        total_pages=total_pages,
    )


@router.get("/{incident_id}", response_model=SecurityIncidentDetailResponse)
def get_incident_by_id(
    incident_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve detailed security incident record by ID including linked evidence and chronological timeline."""
    try:
        detail = IncidentService.get_incident_detail(db, incident_id)
        inc = detail["incident"]
        return SecurityIncidentDetailResponse(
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
            events=detail["events"],
            alerts=detail["alerts"],
            anomalies=detail["anomalies"],
            timeline=detail["timeline"],
        )
    except ValueError as err:
        raise HTTPException(
            status_code=404,
            detail=str(err),
        )


@router.post("/{incident_id}/case", response_model=IncidentCaseResponse, status_code=status.HTTP_201_CREATED)
def open_incident_case(
    incident_id: int,
    payload: Optional[IncidentCaseCreate] = Body(None),
    db: Session = Depends(get_db),
):
    """Open an investigation case for a SecurityIncident with unique CASE-2026-XXXXXX number."""
    req = payload or IncidentCaseCreate()
    try:
        case = CaseService.create_case_for_incident(
            db,
            incident_id,
            opened_by=req.opened_by or "analyst_001",
            assigned_to=req.assigned_to,
            priority=req.priority,
            summary=req.summary,
        )
        return case
    except ValueError as err:
        error_msg = str(err)
        status_code = 409 if "already exists" in error_msg else 400
        raise HTTPException(status_code=status_code, detail=error_msg)


@router.patch("/{incident_id}/assignment", response_model=SecurityIncidentResponse)
def update_incident_assignment(
    incident_id: int,
    payload: IncidentAssignmentUpdate = Body(...),
    db: Session = Depends(get_db),
):
    """Assign or re-assign an incident to a SOC analyst."""
    try:
        updated = InvestigationService.update_assignment(db, incident_id, payload.assigned_to)
        return updated
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.patch("/{incident_id}/priority", response_model=SecurityIncidentResponse)
def update_incident_priority(
    incident_id: int,
    payload: IncidentPriorityUpdate = Body(...),
    db: Session = Depends(get_db),
):
    """Update priority level (low, medium, high, urgent) for an incident."""
    try:
        updated = InvestigationService.update_priority(db, incident_id, payload.priority)
        return updated
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.post("/{incident_id}/notes", response_model=IncidentNoteResponse, status_code=status.HTTP_201_CREATED)
def add_incident_note(
    incident_id: int,
    payload: IncidentNoteCreate = Body(...),
    db: Session = Depends(get_db),
):
    """Add an analyst investigation note to an incident."""
    try:
        note = InvestigationService.add_note(
            db, incident_id, payload.content, payload.note_type, payload.author or "analyst_001"
        )
        return note
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.get("/{incident_id}/notes", response_model=List[IncidentNoteResponse])
def get_incident_notes(
    incident_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve all investigation notes for an incident ordered chronologically."""
    inc = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail=f"Security incident with ID {incident_id} was not found.")
    return inc.notes


@router.post("/{incident_id}/actions", response_model=InvestigationActionResponse, status_code=status.HTTP_201_CREATED)
def record_investigation_action(
    incident_id: int,
    payload: InvestigationActionCreate = Body(...),
    db: Session = Depends(get_db),
):
    """Record a manual investigation action performed by a SOC analyst."""
    try:
        action = InvestigationService.record_action(
            db,
            incident_id,
            payload.action_type,
            payload.description,
            payload.result,
            payload.performed_by or "analyst_001",
        )
        return action
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.get("/{incident_id}/actions", response_model=List[InvestigationActionResponse])
def get_investigation_actions(
    incident_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve all investigation actions for an incident ordered chronologically."""
    inc = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail=f"Security incident with ID {incident_id} was not found.")
    return inc.actions


@router.post("/{incident_id}/evidence", response_model=IncidentEvidenceResponse, status_code=status.HTTP_201_CREATED)
def add_incident_evidence(
    incident_id: int,
    payload: IncidentEvidenceCreate = Body(...),
    db: Session = Depends(get_db),
):
    """Attach an evidence reference to an incident (validates internal target reference IDs)."""
    try:
        evidence = InvestigationService.add_evidence(
            db,
            incident_id,
            payload.evidence_type,
            payload.description,
            payload.reference_id,
            payload.importance,
            payload.added_by or "analyst_001",
        )
        return evidence
    except ValueError as err:
        error_msg = str(err)
        status_code = 404 if "does not exist" in error_msg else 400
        raise HTTPException(status_code=status_code, detail=error_msg)


@router.get("/{incident_id}/evidence", response_model=List[IncidentEvidenceResponse])
def get_incident_evidence(
    incident_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve attached evidence references for an incident."""
    inc = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail=f"Security incident with ID {incident_id} was not found.")
    return inc.evidence_references


@router.get("/{incident_id}/timeline", response_model=List[UnifiedTimelineItemResponse])
def get_unified_incident_timeline(
    incident_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve a complete unified chronological timeline combining events, alerts, anomalies, notes, actions, and status updates."""
    try:
        timeline = InvestigationService.get_unified_timeline(db, incident_id)
        return timeline
    except ValueError as err:
        raise HTTPException(status_code=404, detail=str(err))


@router.patch("/{incident_id}/resolution", response_model=SecurityIncidentResponse)
def resolve_incident(
    incident_id: int,
    payload: IncidentResolutionUpdate = Body(...),
    db: Session = Depends(get_db),
):
    """Record incident resolution or mark as false positive with summary explanation."""
    try:
        resolved = ResolutionService.resolve_incident(
            db,
            incident_id,
            payload.resolution_type,
            payload.resolution_summary,
        )
        return resolved
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err))


@router.get("/{incident_id}/summary", response_model=IncidentSummaryResponse)
def get_incident_summary(
    incident_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve executive summary metadata view for an incident."""
    inc = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail=f"Security incident with ID {incident_id} was not found.")

    case = db.query(IncidentCase).filter(IncidentCase.incident_id == incident_id).first()

    return IncidentSummaryResponse(
        incident_id=inc.id,
        case_number=case.case_number if case else None,
        title=inc.title,
        severity=inc.severity,
        priority=inc.priority or "medium",
        status=inc.status,
        confidence=inc.confidence,
        assigned_to=inc.assigned_to,
        event_count=inc.event_count,
        alert_count=inc.alert_count,
        anomaly_count=inc.anomaly_count,
        note_count=len(inc.notes),
        evidence_count=len(inc.evidence_references),
        first_seen=inc.first_seen,
        last_seen=inc.last_seen,
    )


@router.get("/{incident_id}/analyses", response_model=List[LLMAnalysisResponse])
def get_incident_analyses_history(
    incident_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve historical LLM security analyses generated for an incident."""
    inc = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail=f"Security incident with ID {incident_id} was not found.")
    return LLMAnalysisService.list_analyses_for_incident(db, incident_id)


@router.get("/{incident_id}/rag-analyses", response_model=List[RAGAnalysisResponse])
def get_incident_rag_analyses_history(
    incident_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve historical RAG security analyses generated for an incident."""
    inc = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail=f"Security incident with ID {incident_id} was not found.")
    return (
        db.query(RAGAnalysis)
        .filter(RAGAnalysis.incident_id == incident_id)
        .order_by(desc(RAGAnalysis.created_at))
        .all()
    )


@router.get("/{incident_id}/response-plans", response_model=List[ResponsePlanResponse])
def get_incident_response_plans_history(
    incident_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve historical response plans generated or created for an incident."""
    inc = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail=f"Security incident with ID {incident_id} was not found.")
    return (
        db.query(ResponsePlan)
        .filter(ResponsePlan.incident_id == incident_id)
        .order_by(desc(ResponsePlan.created_at))
        .all()
    )


@router.patch("/{incident_id}/status", response_model=SecurityIncidentResponse)
def update_incident_status(
    incident_id: int,
    payload: IncidentStatusUpdate = Body(...),
    db: Session = Depends(get_db),
):
    """Update incident status lifecycle stage (new -> acknowledged -> investigating -> contained -> resolved / false_positive)."""
    try:
        updated = IncidentService.update_incident_status(
            db, incident_id, payload.status, payload.comment
        )
        return updated
    except ValueError as err:
        raise HTTPException(
            status_code=400,
            detail=str(err),
        )
