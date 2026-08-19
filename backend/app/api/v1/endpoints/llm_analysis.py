from fastapi import APIRouter, Depends, HTTPException, Body, status
from sqlalchemy.orm import Session
from typing import List, Optional

from app.core.database import get_db
from app.schemas.llm_analysis import (
    LLMAnalyzeRequest,
    LLMAnalysisResponse,
)
from app.services.llm.analysis_service import LLMAnalysisService

router = APIRouter()


@router.post("/incidents/{incident_id}/analyze", response_model=LLMAnalysisResponse, status_code=status.HTTP_200_OK)
def run_incident_llm_analysis(
    incident_id: int,
    payload: Optional[LLMAnalyzeRequest] = Body(None),
    db: Session = Depends(get_db),
):
    """Trigger LLM-powered AI security analysis for a SecurityIncident."""
    req = payload or LLMAnalyzeRequest()
    try:
        analysis = LLMAnalysisService.run_analysis(
            db,
            incident_id,
            analysis_type=req.analysis_type or "security_analysis",
        )
        return analysis
    except ValueError as err:
        raise HTTPException(status_code=404, detail=str(err))
    except Exception as err:
        raise HTTPException(status_code=500, detail=f"LLM analysis failed: {str(err)}")


@router.get("/analyses/{analysis_id}", response_model=LLMAnalysisResponse)
def get_llm_analysis_by_id(
    analysis_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve an LLMAnalysis record by analysis ID."""
    analysis = LLMAnalysisService.get_analysis_by_id(db, analysis_id)
    if not analysis:
        raise HTTPException(
            status_code=404,
            detail=f"LLM analysis record with ID {analysis_id} was not found.",
        )
    return analysis
