from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from typing import Optional, List, Dict, Any

from app.core.database import get_db
from app.models.user import User
from app.models.ai_analysis_record import AIAnalysisRecord
from app.models.ai_analysis_feedback import AIAnalysisFeedback
from app.api.v1.dependencies import require_permission
from app.schemas.ai_intelligence import (
    AlertTriageResponse,
    IncidentIntelligenceResponse,
    AttackNarrativeResponse,
    RiskExplanationResponse,
    RecommendationResponse,
    AIFeedbackRequest,
    AIFeedbackResponse,
    AIAnalysisRecordResponse,
)
from app.services.ai_intelligence.triage_service import TriageService
from app.services.ai_intelligence.incident_intelligence import IncidentIntelligenceService
from app.services.ai_intelligence.attack_narrative import AttackNarrativeService
from app.services.ai_intelligence.risk_explanation import RiskExplanationService
from app.services.ai_intelligence.recommendation_service import RecommendationService

router = APIRouter()


@router.post("/triage/alert/{alert_id}", response_model=AlertTriageResponse)
def triage_alert(
    alert_id: int,
    current_user: User = Depends(require_permission("ai_intelligence.analyze")),
    db: Session = Depends(get_db),
):
    """Perform automated AI triage on a SecurityAlert."""
    return TriageService.triage_alert(db, alert_id=alert_id, user_id=current_user.id)


@router.post("/intelligence/incident/{incident_id}", response_model=IncidentIntelligenceResponse)
def analyze_incident_intelligence(
    incident_id: int,
    current_user: User = Depends(require_permission("ai_intelligence.analyze")),
    db: Session = Depends(get_db),
):
    """Generate executive/technical summaries and MITRE ATT&CK stage classification for an incident."""
    return IncidentIntelligenceService.analyze_incident(db, incident_id=incident_id, user_id=current_user.id)


@router.post("/narrative/incident/{incident_id}", response_model=AttackNarrativeResponse)
def generate_attack_narrative(
    incident_id: int,
    current_user: User = Depends(require_permission("ai_intelligence.analyze")),
    db: Session = Depends(get_db),
):
    """Generate evidence-grounded chronological attack narrative for an incident."""
    return AttackNarrativeService.build_narrative(db, incident_id=incident_id, user_id=current_user.id)


@router.get("/risk/explanation/{incident_id}", response_model=RiskExplanationResponse)
def explain_incident_risk(
    incident_id: int,
    current_user: User = Depends(require_permission("ai_intelligence.read")),
    db: Session = Depends(get_db),
):
    """Explain Observed Security Risk Score factor contributions for an incident."""
    return RiskExplanationService.explain_risk(db, incident_id=incident_id, user_id=current_user.id)


@router.post("/recommendations/incident/{incident_id}", response_model=RecommendationResponse)
def generate_incident_recommendations(
    incident_id: int,
    current_user: User = Depends(require_permission("ai_intelligence.analyze")),
    db: Session = Depends(get_db),
):
    """Generate structured SOAR recommendations with mandatory human analyst approval."""
    return RecommendationService.generate_recommendations(db, incident_id=incident_id, user_id=current_user.id)


@router.post("/feedback", response_model=AIFeedbackResponse)
def submit_ai_feedback(
    payload: AIFeedbackRequest,
    current_user: User = Depends(require_permission("ai_intelligence.feedback")),
    db: Session = Depends(get_db),
):
    """Submit analyst rating (helpful, not_helpful, incorrect) and feedback on AI analysis."""
    record = db.query(AIAnalysisRecord).filter(AIAnalysisRecord.id == payload.analysis_id).first()
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"AIAnalysisRecord #{payload.analysis_id} not found.")

    rating_clean = payload.rating.lower().strip()
    if rating_clean not in {"helpful", "not_helpful", "incorrect"}:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Rating must be one of: helpful, not_helpful, incorrect.")

    feedback = AIAnalysisFeedback(
        analysis_id=record.id,
        user_id=current_user.id,
        rating=rating_clean,
        comment=payload.comment,
    )
    db.add(feedback)
    db.commit()
    db.refresh(feedback)
    return feedback


@router.get("/history", response_model=List[AIAnalysisRecordResponse])
def get_ai_analysis_history(
    limit: int = Query(50, ge=1, le=200),
    current_user: User = Depends(require_permission("ai_intelligence.history")),
    db: Session = Depends(get_db),
):
    """Retrieve historical AI security intelligence analysis records."""
    records = db.query(AIAnalysisRecord).order_by(AIAnalysisRecord.created_at.desc()).limit(limit).all()
    return records
