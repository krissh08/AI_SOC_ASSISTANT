from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from sqlalchemy import desc
from typing import List

from app.core.database import get_db
from app.models.ingestion_batch import IngestionBatch
from app.schemas.ingestion_batch import IngestionBatchResponse

router = APIRouter()


@router.get("/batches", response_model=List[IngestionBatchResponse])
def get_ingestion_batches(
    limit: int = Query(50, ge=1, le=200, description="Max batches to return"),
    db: Session = Depends(get_db),
):
    """Retrieve history of ingestion upload batches."""
    batches = (
        db.query(IngestionBatch)
        .order_by(desc(IngestionBatch.created_at))
        .limit(limit)
        .all()
    )
    return batches


@router.get("/batches/{batch_id}", response_model=IngestionBatchResponse)
def get_ingestion_batch_by_id(
    batch_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve detailed metadata for a specific ingestion batch."""
    batch = db.query(IngestionBatch).filter(IngestionBatch.id == batch_id).first()
    if not batch:
        raise HTTPException(
            status_code=404,
            detail=f"Ingestion batch with ID {batch_id} was not found.",
        )
    return batch
