from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session
from typing import List, Optional, Dict, Any

from app.core.database import get_db
from app.models.user import User
from app.api.v1.dependencies import require_permission
from app.schemas.threat_hunting import (
    HuntQueryRequest,
    HuntQueryResponse,
    EntityInvestigationResponse,
    TimelineItemResponse,
    SavedHuntCreate,
    SavedHuntResponse,
    InvestigationSessionCreate,
    InvestigationSessionResponse,
    InvestigationNoteCreate,
    InvestigationEvidenceCreate,
    InvestigationEvidenceResponse,
    ExportHuntRequest,
    HuntAIAnalysisRequest,
)
from app.services.threat_hunting.query_engine import QueryEngine
from app.services.threat_hunting.entity_search import EntitySearchEngine
from app.services.threat_hunting.timeline_service import TimelineService
from app.services.threat_hunting.hunting_service import HuntingService
from app.services.threat_hunting.ai_hunt_analyzer import AIHuntAnalyzer

router = APIRouter()


@router.post("/query", response_model=HuntQueryResponse)
def execute_hunt_query(
    payload: HuntQueryRequest,
    current_user: User = Depends(require_permission("threat_hunting.execute")),
    db: Session = Depends(get_db),
):
    """Execute parameterized threat hunt event search."""
    events, total, exec_time = QueryEngine.execute_hunt_query(db, payload.model_dump())
    return HuntQueryResponse(
        events=events,
        total=total,
        query_execution_time_ms=exec_time,
    )


@router.get("/entities", response_model=EntityInvestigationResponse)
def investigate_entity(
    type: str = Query(..., description="Entity type: ip, username, hostname, indicator"),
    value: str = Query(..., description="Entity value to investigate"),
    current_user: User = Depends(require_permission("threat_hunting.execute")),
    db: Session = Depends(get_db),
):
    """Perform deep entity investigation and pivot summary."""
    return EntitySearchEngine.investigate_entity(db, entity_type=type, entity_value=value)


@router.get("/timeline")
def get_investigation_timeline(
    entity: Optional[str] = Query(None, description="Filter timeline by entity value"),
    username: Optional[str] = Query(None),
    source_ip: Optional[str] = Query(None),
    limit: int = Query(150, ge=1, le=500),
    current_user: User = Depends(require_permission("threat_hunting.execute")),
    db: Session = Depends(get_db),
):
    """Retrieve chronological investigation timeline."""
    params = {"entity": entity, "username": username, "source_ip": source_ip, "limit": limit}
    return TimelineService.build_investigation_timeline(db, params)


# -------------------------------------------------------------
# Saved Hunts Endpoints
# -------------------------------------------------------------
@router.post("/saved", response_model=SavedHuntResponse, status_code=status.HTTP_201_CREATED)
def create_saved_hunt(
    payload: SavedHuntCreate,
    current_user: User = Depends(require_permission("threat_hunting.save")),
    db: Session = Depends(get_db),
):
    """Save a threat hunt query definition."""
    return HuntingService.create_saved_hunt(
        db,
        name=payload.name,
        query_definition=payload.query_definition,
        description=payload.description,
        is_public=payload.is_public,
        actor=current_user,
    )


@router.get("/saved", response_model=List[SavedHuntResponse])
def list_saved_hunts(
    limit: int = Query(100, ge=1, le=200),
    current_user: User = Depends(require_permission("threat_hunting.read")),
    db: Session = Depends(get_db),
):
    """List saved hunt queries."""
    return HuntingService.list_saved_hunts(db, actor=current_user, limit=limit)


@router.delete("/saved/{hunt_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_saved_hunt(
    hunt_id: int,
    current_user: User = Depends(require_permission("threat_hunting.save")),
    db: Session = Depends(get_db),
):
    """Delete a saved hunt query."""
    hunt = HuntingService.get_saved_hunt(db, hunt_id)
    if not hunt:
        raise HTTPException(status_code=404, detail=f"Saved hunt #{hunt_id} not found.")

    if current_user.role.name != "admin" and hunt.created_by_user_id != current_user.id:
        raise HTTPException(status_code=403, detail="You do not have permission to delete this saved hunt.")

    HuntingService.delete_saved_hunt(db, hunt)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# -------------------------------------------------------------
# Investigation Sessions Endpoints
# -------------------------------------------------------------
@router.post("/investigations", response_model=InvestigationSessionResponse, status_code=status.HTTP_201_CREATED)
def create_investigation_session(
    payload: InvestigationSessionCreate,
    current_user: User = Depends(require_permission("threat_hunting.read")),
    db: Session = Depends(get_db),
):
    """Create a new threat hunting investigation session."""
    return HuntingService.create_investigation_session(
        db,
        title=payload.title,
        query_definition=payload.query_definition,
        description=payload.description,
        actor=current_user,
    )


@router.get("/investigations", response_model=List[InvestigationSessionResponse])
def list_investigation_sessions(
    limit: int = Query(100, ge=1, le=200),
    current_user: User = Depends(require_permission("threat_hunting.read")),
    db: Session = Depends(get_db),
):
    """List threat hunting investigation sessions."""
    return HuntingService.list_investigations(db, actor=current_user, limit=limit)


@router.get("/investigations/{session_id}", response_model=InvestigationSessionResponse)
def get_investigation_session(
    session_id: int,
    current_user: User = Depends(require_permission("threat_hunting.read")),
    db: Session = Depends(get_db),
):
    """Retrieve investigation session details with linked evidence."""
    session = HuntingService.get_investigation(db, session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Investigation session #{session_id} not found.")

    if current_user.role.name != "admin" and session.created_by_user_id != current_user.id:
        raise HTTPException(status_code=403, detail="Access denied to this investigation session.")

    return session


@router.post("/investigations/{session_id}/notes", response_model=InvestigationSessionResponse)
def add_investigation_note(
    session_id: int,
    payload: InvestigationNoteCreate,
    current_user: User = Depends(require_permission("threat_hunting.read")),
    db: Session = Depends(get_db),
):
    """Add note to investigation session."""
    session = HuntingService.get_investigation(db, session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Investigation session #{session_id} not found.")

    if current_user.role.name != "admin" and session.created_by_user_id != current_user.id:
        raise HTTPException(status_code=403, detail="Access denied to this investigation session.")

    return HuntingService.add_investigation_note(db, session, note_text=payload.text, actor=current_user)


@router.post("/investigations/{session_id}/evidence", response_model=InvestigationEvidenceResponse, status_code=status.HTTP_201_CREATED)
def add_investigation_evidence(
    session_id: int,
    payload: InvestigationEvidenceCreate,
    current_user: User = Depends(require_permission("threat_hunting.read")),
    db: Session = Depends(get_db),
):
    """Link evidence item to investigation session."""
    session = HuntingService.get_investigation(db, session_id)
    if not session:
        raise HTTPException(status_code=404, detail=f"Investigation session #{session_id} not found.")

    if current_user.role.name != "admin" and session.created_by_user_id != current_user.id:
        raise HTTPException(status_code=403, detail="Access denied to this investigation session.")

    return HuntingService.add_investigation_evidence(
        db,
        session_id=session_id,
        evidence_type=payload.evidence_type,
        reference_id=payload.reference_id,
        description=payload.description,
        metadata=payload.metadata,
        actor=current_user,
    )


# -------------------------------------------------------------
# Export & AI Analysis Endpoints
# -------------------------------------------------------------
@router.post("/export")
def export_hunt_results(
    payload: ExportHuntRequest,
    current_user: User = Depends(require_permission("threat_hunting.export")),
):
    """Export threat hunt search results to CSV or JSON format string."""
    exported_text = HuntingService.export_hunt_results(payload.events, export_format=payload.format)
    media_type = "text/csv" if payload.format.lower() == "csv" else "application/json"
    filename = f"hunt_results_export.{payload.format.lower()}"
    return Response(
        content=exported_text,
        media_type=media_type,
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@router.post("/ai-analyze")
def analyze_hunt_with_ai(
    payload: HuntAIAnalysisRequest,
    current_user: User = Depends(require_permission("llm.analyze")),
    db: Session = Depends(get_db),
):
    """Perform AI-assisted threat hunt analysis with prompt-injection defense and evidence ID validation."""
    return AIHuntAnalyzer.analyze_hunt_results(db, search_results=payload.events, analyst_notes=payload.notes)
