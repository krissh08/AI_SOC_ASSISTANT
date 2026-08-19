from fastapi import APIRouter, Depends, HTTPException, Query, Body, status
from sqlalchemy.orm import Session
from sqlalchemy import desc
from typing import List, Optional
from datetime import datetime

from app.core.database import get_db
from app.models.ml_model import MLModel
from app.models.ml_anomaly_result import MLAnomalyResult
from app.schemas.ml_detection import (
    MLModelResponse,
    MLAnomalyResultResponse,
    MLAnomalyResultDetailResponse,
    PaginatedMLResultResponse,
    MLTrainRequest,
    MLTrainResponse,
    MLDetectRequest,
    MLDetectResponse,
    MLStatisticsResponse,
)
from app.services.ml.model_training import ModelTrainingService
from app.services.ml.inference import MLInferenceService
from app.services.ml.model_registry import MLModelRegistry

router = APIRouter()


@router.post("/train", response_model=MLTrainResponse, status_code=status.HTTP_200_OK)
def train_ml_model(
    payload: Optional[MLTrainRequest] = Body(None),
    db: Session = Depends(get_db),
):
    """Train a new Isolation Forest unsupervised anomaly detection model."""
    req = payload or MLTrainRequest()
    result = ModelTrainingService.train_model(
        db,
        n_estimators=req.n_estimators,
        contamination=req.contamination,
        random_state=req.random_state,
        min_samples=req.min_samples,
        force_retrain=req.force_retrain,
    )
    if not result["success"]:
        raise HTTPException(
            status_code=400,
            detail=result["message"],
        )

    model_resp = MLModelResponse.model_validate(result["model"]) if result["model"] else None
    return MLTrainResponse(
        success=True,
        message=result["message"],
        model=model_resp,
    )


@router.post("/detect", response_model=MLDetectResponse, status_code=status.HTTP_200_OK)
def run_ml_detection(
    payload: Optional[MLDetectRequest] = Body(None),
    db: Session = Depends(get_db),
):
    """Execute batch Isolation Forest anomaly detection on processed security events."""
    req = payload or MLDetectRequest()
    try:
        res = MLInferenceService.run_batch_inference(
            db, limit=req.limit or 1000, reanalyze=req.reanalyze
        )
        return MLDetectResponse(**res)
    except ValueError as err:
        raise HTTPException(
            status_code=400,
            detail=str(err),
        )


@router.post("/detect/{processed_event_id}", response_model=MLAnomalyResultResponse, status_code=status.HTTP_200_OK)
def run_single_event_ml_detection(
    processed_event_id: int,
    db: Session = Depends(get_db),
):
    """Run active ML model inference on a single ProcessedSecurityEvent by ID."""
    try:
        result = MLInferenceService.run_single_inference(db, processed_event_id)
        return result
    except ValueError as err:
        raise HTTPException(
            status_code=400,
            detail=str(err),
        )


@router.get("/statistics", response_model=MLStatisticsResponse)
def get_ml_statistics(
    db: Session = Depends(get_db),
):
    """Retrieve aggregate statistics for ML anomaly detection."""
    stats = MLInferenceService.get_statistics(db)
    return MLStatisticsResponse(**stats)


@router.get("/models/active", response_model=MLModelResponse)
def get_active_model_info(
    db: Session = Depends(get_db),
):
    """Retrieve metadata for the currently active MLModel."""
    active_model = MLModelRegistry.get_active_model_metadata(db)
    if not active_model:
        raise HTTPException(
            status_code=404,
            detail="No active ML model found in database. Train a model first.",
        )
    return active_model


@router.get("/models", response_model=List[MLModelResponse])
def list_ml_models(
    db: Session = Depends(get_db),
):
    """List metadata for all trained ML models."""
    models = db.query(MLModel).order_by(desc(MLModel.id)).all()
    return models


@router.get("/results", response_model=PaginatedMLResultResponse)
def get_ml_results(
    page: int = Query(1, ge=1, description="Page number (1-indexed)"),
    page_size: int = Query(25, ge=1, le=500, description="Items per page"),
    prediction: Optional[str] = Query(None, description="Filter by prediction: normal, anomalous"),
    severity: Optional[str] = Query(None, description="Filter by severity: low, medium, high, critical"),
    min_score: Optional[float] = Query(None, ge=0.0, le=1.0, description="Filter minimum anomaly score"),
    model_id: Optional[int] = Query(None, description="Filter by model ID"),
    db: Session = Depends(get_db),
):
    """Query paginated ML anomaly detection results with filters."""
    query = db.query(MLAnomalyResult)

    if prediction:
        query = query.filter(MLAnomalyResult.prediction == prediction.strip().lower())
    if severity:
        query = query.filter(MLAnomalyResult.severity == severity.strip().lower())
    if min_score is not None:
        query = query.filter(MLAnomalyResult.anomaly_score >= min_score)
    if model_id:
        query = query.filter(MLAnomalyResult.model_id == model_id)

    total = query.count()
    total_pages = (total + page_size - 1) // page_size if total > 0 else 1

    offset = (page - 1) * page_size
    results = (
        query.order_by(desc(MLAnomalyResult.anomaly_score), desc(MLAnomalyResult.id))
        .offset(offset)
        .limit(page_size)
        .all()
    )

    return PaginatedMLResultResponse(
        items=results,
        page=page,
        page_size=page_size,
        total=total,
        total_pages=total_pages,
    )


@router.get("/results/{result_id}", response_model=MLAnomalyResultDetailResponse)
def get_ml_result_by_id(
    result_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve a single complete MLAnomalyResult record by ID including linked ProcessedSecurityEvent."""
    result = db.query(MLAnomalyResult).filter(MLAnomalyResult.id == result_id).first()
    if not result:
        raise HTTPException(
            status_code=404,
            detail=f"ML anomaly result with ID {result_id} was not found.",
        )
    return result
