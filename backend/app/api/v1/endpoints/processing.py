from fastapi import APIRouter, Depends, HTTPException, Query, Body, status
from sqlalchemy.orm import Session
from sqlalchemy import desc
from typing import Optional
from datetime import datetime

from app.core.database import get_db
from app.models.security_log import SecurityLog
from app.models.processed_security_event import ProcessedSecurityEvent
from app.schemas.processed_security_event import (
    ProcessedSecurityEventResponse,
    PaginatedProcessedEventResponse,
    ProcessingRequest,
    ProcessingSummaryResponse,
    ProcessingStatisticsResponse,
)
from app.services.log_processing import LogProcessingService

router = APIRouter()


@router.post("/logs/bulk", response_model=ProcessingSummaryResponse, status_code=status.HTTP_200_OK)
def process_bulk_logs(
    payload: Optional[ProcessingRequest] = Body(None),
    db: Session = Depends(get_db),
):
    """Process multiple unprocessed SecurityLogs in bulk."""
    req = payload or ProcessingRequest()
    summary = LogProcessingService.process_bulk_logs(
        db,
        limit=req.limit or 100,
        batch_id=req.batch_id,
        force_reprocess=req.force_reprocess,
    )
    return ProcessingSummaryResponse(**summary)


@router.post("/logs/{log_id}", response_model=ProcessedSecurityEventResponse, status_code=status.HTTP_200_OK)
def process_single_log(
    log_id: int,
    force_reprocess: bool = Query(False, description="Whether to reprocess an already processed log"),
    db: Session = Depends(get_db),
):
    """Process a single stored SecurityLog into a ProcessedSecurityEvent."""
    security_log = db.query(SecurityLog).filter(SecurityLog.id == log_id).first()
    if not security_log:
        raise HTTPException(
            status_code=404,
            detail=f"Security log with ID {log_id} was not found.",
        )

    processed_event = LogProcessingService.process_single_log(
        db, security_log, force_reprocess=force_reprocess
    )
    return processed_event


@router.post("/batches/{batch_id}", response_model=ProcessingSummaryResponse, status_code=status.HTTP_200_OK)
def process_batch(
    batch_id: int,
    limit: int = Query(500, ge=1, le=2000, description="Max logs in batch to process"),
    force_reprocess: bool = Query(False, description="Whether to force reprocessing"),
    db: Session = Depends(get_db),
):
    """Process all valid security logs belonging to a specific ingestion batch."""
    summary = LogProcessingService.process_bulk_logs(
        db,
        limit=limit,
        batch_id=batch_id,
        force_reprocess=force_reprocess,
    )
    return ProcessingSummaryResponse(**summary)


@router.get("/statistics", response_model=ProcessingStatisticsResponse)
def get_processing_statistics(
    db: Session = Depends(get_db),
):
    """Retrieve aggregate processing statistics and taxonomy category breakdown."""
    stats = LogProcessingService.get_processing_statistics(db)
    return ProcessingStatisticsResponse(**stats)


@router.get("/events", response_model=PaginatedProcessedEventResponse)
def get_processed_events(
    page: int = Query(1, ge=1, description="Page number (1-indexed)"),
    page_size: int = Query(50, ge=1, le=500, description="Items per page"),
    event_category: Optional[str] = Query(None, description="Filter by event category"),
    event_subcategory: Optional[str] = Query(None, description="Filter by event subcategory"),
    processing_status: Optional[str] = Query(None, description="Filter by processing status"),
    username: Optional[str] = Query(None, description="Filter by username"),
    source_ip: Optional[str] = Query(None, description="Filter by source IP"),
    start_time: Optional[datetime] = Query(None, description="Filter start timestamp"),
    end_time: Optional[datetime] = Query(None, description="Filter end timestamp"),
    is_duplicate: Optional[bool] = Query(None, description="Filter duplicate events"),
    db: Session = Depends(get_db),
):
    """Query paginated processed security events with filters."""
    query = db.query(ProcessedSecurityEvent)

    if event_category:
        query = query.filter(ProcessedSecurityEvent.event_category == event_category.strip().lower())
    if event_subcategory:
        query = query.filter(ProcessedSecurityEvent.event_subcategory == event_subcategory.strip().lower())
    if processing_status:
        query = query.filter(ProcessedSecurityEvent.processing_status == processing_status.strip().lower())
    if username:
        query = query.filter(ProcessedSecurityEvent.username.ilike(f"%{username.strip()}%"))
    if source_ip:
        query = query.filter(ProcessedSecurityEvent.source_ip == source_ip.strip())
    if start_time:
        query = query.filter(ProcessedSecurityEvent.timestamp >= start_time)
    if end_time:
        query = query.filter(ProcessedSecurityEvent.timestamp <= end_time)
    if is_duplicate is not None:
        query = query.filter(ProcessedSecurityEvent.is_duplicate == is_duplicate)

    total = query.count()
    total_pages = (total + page_size - 1) // page_size if total > 0 else 1

    offset = (page - 1) * page_size
    events = (
        query.order_by(desc(ProcessedSecurityEvent.timestamp), desc(ProcessedSecurityEvent.id))
        .offset(offset)
        .limit(page_size)
        .all()
    )

    return PaginatedProcessedEventResponse(
        items=events,
        page=page,
        page_size=page_size,
        total=total,
        total_pages=total_pages,
    )


@router.get("/events/{event_id}", response_model=ProcessedSecurityEventResponse)
def get_processed_event_by_id(
    event_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve a single complete ProcessedSecurityEvent by ID."""
    event = db.query(ProcessedSecurityEvent).filter(ProcessedSecurityEvent.id == event_id).first()
    if not event:
        raise HTTPException(
            status_code=404,
            detail=f"Processed security event with ID {event_id} was not found.",
        )
    return event
