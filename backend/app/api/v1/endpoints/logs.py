from fastapi import APIRouter, Depends, HTTPException, Query, UploadFile, File, status
from sqlalchemy.orm import Session
from sqlalchemy import desc, asc
from typing import Optional
from datetime import datetime

from app.core.database import get_db
from app.models.security_log import SecurityLog
from app.schemas.security_log import (
    SecurityLogResponse,
    PaginatedLogResponse,
    BulkLogCreate,
    BulkLogResponse,
)
from app.schemas.ingestion_batch import FileUploadResponse
from app.services.log_ingestion import LogIngestionService
from app.utils.file_security import validate_file_security, sanitize_filename

router = APIRouter()


@router.post("", response_model=dict, status_code=status.HTTP_201_CREATED)
@router.post("/", response_model=dict, status_code=status.HTTP_201_CREATED)
def ingest_single_log(
    payload: dict,
    db: Session = Depends(get_db),
):
    """Ingest a single JSON security log."""
    if not payload:
        raise HTTPException(status_code=400, detail="Log payload cannot be empty.")

    try:
        created_log = LogIngestionService.ingest_single(db, payload)
        return {
            "success": True,
            "message": "Log ingested successfully",
            "log_id": created_log.id,
        }
    except ValueError as val_err:
        raise HTTPException(status_code=422, detail=f"Log validation error: {str(val_err)}")
    except Exception as err:
        raise HTTPException(status_code=500, detail=f"Failed to ingest log: {str(err)}")


@router.post("/bulk", response_model=BulkLogResponse, status_code=status.HTTP_200_OK)
def ingest_bulk_logs(
    payload: BulkLogCreate,
    db: Session = Depends(get_db),
):
    """Ingest multiple JSON security logs in a single batch request."""
    if not payload.logs:
        return BulkLogResponse(
            success=True,
            total_records=0,
            successful_records=0,
            failed_records=0,
            errors=[],
        )

    valid_logs, errors = LogIngestionService.ingest_bulk(db, payload.logs)
    success_flag = len(errors) == 0

    return BulkLogResponse(
        success=success_flag,
        total_records=len(payload.logs),
        successful_records=len(valid_logs),
        failed_records=len(errors),
        errors=errors,
    )


@router.post("/upload", response_model=FileUploadResponse, status_code=status.HTTP_200_OK)
async def upload_log_file(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    """Upload a CSV, JSON, or TXT security log file."""
    if not file.filename:
        raise HTTPException(status_code=400, detail="No file selected for upload.")

    # Read file content
    contents = await file.read()
    file_size = len(contents)

    # Security validation
    is_valid, error_msg, detected_format = validate_file_security(file.filename, file_size)
    if not is_valid:
        raise HTTPException(status_code=400, detail=error_msg)

    # Decode text content safely
    try:
        text_content = contents.decode("utf-8-sig")
    except UnicodeDecodeError:
        try:
            text_content = contents.decode("latin-1")
        except Exception:
            raise HTTPException(
                status_code=400,
                detail="Unable to decode file content. File must be valid UTF-8 or Latin-1 text.",
            )

    clean_filename = sanitize_filename(file.filename)

    try:
        batch = LogIngestionService.ingest_file(
            db=db,
            filename=clean_filename,
            content=text_content,
            file_format=detected_format,
        )

        return FileUploadResponse(
            success=batch.status in {"completed", "completed_with_errors"},
            batch_id=batch.id,
            filename=batch.filename,
            file_format=batch.file_format,
            total_records=batch.total_records,
            successful_records=batch.successful_records,
            failed_records=batch.failed_records,
            status=batch.status,
            error_summary=batch.error_summary,
        )
    except ValueError as val_err:
        raise HTTPException(status_code=400, detail=f"File parsing error: {str(val_err)}")
    except Exception as err:
        raise HTTPException(status_code=500, detail=f"File ingestion failed: {str(err)}")


@router.get("", response_model=PaginatedLogResponse)
@router.get("/", response_model=PaginatedLogResponse)
def get_logs(
    page: int = Query(1, ge=1, description="Page number (1-indexed)"),
    page_size: int = Query(50, ge=1, le=500, description="Items per page"),
    event_type: Optional[str] = Query(None, description="Filter by event type"),
    username: Optional[str] = Query(None, description="Filter by username"),
    source_ip: Optional[str] = Query(None, description="Filter by source IP"),
    status_filter: Optional[str] = Query(None, alias="status", description="Filter by status"),
    source: Optional[str] = Query(None, description="Filter by log source"),
    start_time: Optional[datetime] = Query(None, description="Filter start timestamp"),
    end_time: Optional[datetime] = Query(None, description="Filter end timestamp"),
    db: Session = Depends(get_db),
):
    """Retrieve ingested security logs with filtering and pagination."""
    query = db.query(SecurityLog)

    # Apply database filters
    if event_type:
        query = query.filter(SecurityLog.event_type.ilike(f"%{event_type.strip()}%"))
    if username:
        query = query.filter(SecurityLog.username.ilike(f"%{username.strip()}%"))
    if source_ip:
        query = query.filter(SecurityLog.source_ip == source_ip.strip())
    if status_filter:
        query = query.filter(SecurityLog.status == status_filter.strip().lower())
    if source:
        query = query.filter(SecurityLog.source.ilike(f"%{source.strip()}%"))
    if start_time:
        query = query.filter(SecurityLog.timestamp >= start_time)
    if end_time:
        query = query.filter(SecurityLog.timestamp <= end_time)

    # Total record count for matching query
    total = query.count()
    total_pages = (total + page_size - 1) // page_size if total > 0 else 1

    # Apply pagination and sorting (most recent logs first)
    offset = (page - 1) * page_size
    logs = query.order_by(desc(SecurityLog.timestamp), desc(SecurityLog.id)).offset(offset).limit(page_size).all()

    return PaginatedLogResponse(
        items=logs,
        page=page,
        page_size=page_size,
        total=total,
        total_pages=total_pages,
    )


@router.get("/{log_id}", response_model=SecurityLogResponse)
def get_log_by_id(
    log_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve a single complete security log by ID."""
    log = db.query(SecurityLog).filter(SecurityLog.id == log_id).first()
    if not log:
        raise HTTPException(
            status_code=404,
            detail=f"Security log with ID {log_id} was not found.",
        )
    return log
