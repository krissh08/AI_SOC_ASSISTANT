from fastapi import APIRouter, Depends, HTTPException, Body, status
from sqlalchemy.orm import Session
from typing import List, Optional

from app.core.database import get_db
from app.schemas.rag_knowledge import (
    RAGAnalyzeRequest,
    RAGAnalysisResponse,
    SearchResultChunk,
)
from app.models.rag_analysis import RAGAnalysis
from app.services.rag.rag_service import RAGService
from app.services.rag.retriever import Retriever

router = APIRouter()


@router.post("/incidents/{incident_id}/retrieve", response_model=List[SearchResultChunk])
def retrieve_incident_knowledge(
    incident_id: int,
    top_k: int = 5,
    db: Session = Depends(get_db),
):
    """Perform incident-aware vector similarity search over KnowledgeChunks for an incident."""
    try:
        query_str = RAGService.build_incident_query(db, incident_id)
        results = Retriever.search_chunks(db, query=query_str, top_k=top_k)
        return [SearchResultChunk(**r) for r in results]
    except ValueError as err:
        raise HTTPException(status_code=404, detail=str(err))


@router.post("/incidents/{incident_id}/analyze", response_model=RAGAnalysisResponse, status_code=status.HTTP_200_OK)
def run_incident_rag_analysis(
    incident_id: int,
    payload: Optional[RAGAnalyzeRequest] = Body(None),
    db: Session = Depends(get_db),
):
    """Trigger Retrieval-Augmented Generation (RAG) security analysis for an incident."""
    req = payload or RAGAnalyzeRequest()
    try:
        analysis = RAGService.run_rag_analysis(
            db,
            incident_id,
            custom_query=req.query,
            top_k=req.top_k or 5,
        )
        return analysis
    except ValueError as err:
        raise HTTPException(status_code=404, detail=str(err))
    except Exception as err:
        raise HTTPException(status_code=500, detail=f"RAG analysis failed: {str(err)}")


@router.get("/analyses/{analysis_id}", response_model=RAGAnalysisResponse)
def get_rag_analysis_by_id(
    analysis_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve RAGAnalysis record by analysis ID."""
    analysis = db.query(RAGAnalysis).filter(RAGAnalysis.id == analysis_id).first()
    if not analysis:
        raise HTTPException(
            status_code=404,
            detail=f"RAG analysis record with ID {analysis_id} was not found.",
        )
    return analysis
