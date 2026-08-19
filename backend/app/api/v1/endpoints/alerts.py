from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from sqlalchemy import desc
from typing import Optional
from datetime import datetime

from app.core.database import get_db
from app.models.security_alert import SecurityAlert
from app.schemas.security_alert import (
    SecurityAlertResponse,
    SecurityAlertDetailResponse,
    PaginatedAlertResponse,
    AlertStatusUpdate,
    AlertStatisticsResponse,
)
from app.services.alert_service import AlertService

router = APIRouter()


@router.get("/statistics", response_model=AlertStatisticsResponse)
def get_alert_statistics(
    db: Session = Depends(get_db),
):
    """Retrieve aggregate security alert statistics by status and severity."""
    stats = AlertService.get_alert_statistics(db)
    return AlertStatisticsResponse(**stats)


@router.get("", response_model=PaginatedAlertResponse)
def get_alerts(
    page: int = Query(1, ge=1, description="Page number (1-indexed)"),
    page_size: int = Query(25, ge=1, le=500, description="Items per page"),
    severity: Optional[str] = Query(None, description="Filter by severity: low, medium, high, critical"),
    status_filter: Optional[str] = Query(None, alias="status", description="Filter by status: new, acknowledged, investigating, resolved, false_positive"),
    rule_id: Optional[str] = Query(None, description="Filter by rule ID"),
    alert_type: Optional[str] = Query(None, description="Filter by alert type"),
    username: Optional[str] = Query(None, description="Filter by username"),
    source_ip: Optional[str] = Query(None, description="Filter by source IP"),
    start_time: Optional[datetime] = Query(None, description="Filter first_seen after timestamp"),
    end_time: Optional[datetime] = Query(None, description="Filter last_seen before timestamp"),
    db: Session = Depends(get_db),
):
    """Query paginated security alerts with multi-field filters."""
    query = db.query(SecurityAlert)

    if severity:
        query = query.filter(SecurityAlert.severity == severity.strip().lower())
    if status_filter:
        query = query.filter(SecurityAlert.status == status_filter.strip().lower())
    if rule_id:
        query = query.filter(SecurityAlert.rule_id == rule_id.strip())
    if alert_type:
        query = query.filter(SecurityAlert.alert_type == alert_type.strip().lower())
    if username:
        query = query.filter(SecurityAlert.username.ilike(f"%{username.strip()}%"))
    if source_ip:
        query = query.filter(SecurityAlert.source_ip == source_ip.strip())
    if start_time:
        query = query.filter(SecurityAlert.last_seen >= start_time)
    if end_time:
        query = query.filter(SecurityAlert.first_seen <= end_time)

    total = query.count()
    total_pages = (total + page_size - 1) // page_size if total > 0 else 1

    offset = (page - 1) * page_size
    alerts = (
        query.order_by(SecurityAlert.priority.asc(), desc(SecurityAlert.last_seen), desc(SecurityAlert.id))
        .offset(offset)
        .limit(page_size)
        .all()
    )

    return PaginatedAlertResponse(
        items=alerts,
        page=page,
        page_size=page_size,
        total=total,
        total_pages=total_pages,
    )


@router.get("/{alert_id}", response_model=SecurityAlertDetailResponse)
def get_alert_by_id(
    alert_id: int,
    db: Session = Depends(get_db),
):
    """Retrieve a single complete SecurityAlert by ID including linked ProcessedSecurityEvents."""
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(
            status_code=404,
            detail=f"Security alert with ID {alert_id} was not found.",
        )
    return alert


@router.patch("/{alert_id}/status", response_model=SecurityAlertResponse)
def update_alert_status(
    alert_id: int,
    payload: AlertStatusUpdate,
    db: Session = Depends(get_db),
):
    """Update alert lifecycle status (new -> acknowledged -> investigating -> resolved / false_positive)."""
    try:
        updated_alert = AlertService.update_alert_status(
            db, alert_id=alert_id, new_status=payload.status, comment=payload.comment
        )
        return updated_alert
    except ValueError as err:
        raise HTTPException(
            status_code=400,
            detail=str(err),
        )
