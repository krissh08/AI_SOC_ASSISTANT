from pydantic import BaseModel, Field, ConfigDict
from typing import Optional, Dict, Any, List
from datetime import datetime


class ProcessedSecurityEventResponse(BaseModel):
    """Output schema for a ProcessedSecurityEvent record."""

    id: int
    security_log_id: int
    timestamp: Optional[datetime] = None
    event_category: str
    event_subcategory: Optional[str] = None
    normalized_action: Optional[str] = None
    normalized_status: Optional[str] = None
    username: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    hostname: Optional[str] = None
    device: Optional[str] = None
    source: Optional[str] = None
    is_duplicate: bool
    duplicate_of: Optional[int] = None
    processing_status: str
    processing_errors: Optional[List[Dict[str, Any]]] = Field(default_factory=list)
    features: Optional[Dict[str, Any]] = Field(default_factory=dict)
    processed_at: datetime
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class PaginatedProcessedEventResponse(BaseModel):
    """Paginated processed events query response."""

    items: List[ProcessedSecurityEventResponse]
    page: int
    page_size: int
    total: int
    total_pages: int


class ProcessingRequest(BaseModel):
    """Request payload for processing operations."""

    limit: Optional[int] = Field(100, ge=1, le=1000, description="Max unprocessed logs to process")
    batch_id: Optional[int] = Field(None, description="Optional ingestion batch ID filter")
    force_reprocess: bool = Field(False, description="Whether to reprocess already processed logs")


class ProcessingSummaryResponse(BaseModel):
    """Summary metrics of a log processing operation."""

    success: bool
    total_records: int
    processed_records: int
    failed_records: int
    duplicate_records: int
    errors: Optional[List[Dict[str, Any]]] = Field(default_factory=list)


class ProcessingStatisticsResponse(BaseModel):
    """Aggregated processing statistics and taxonomy distribution."""

    total_logs: int
    processed_events: int
    failed_events: int
    duplicates: int
    categories: Dict[str, int]
