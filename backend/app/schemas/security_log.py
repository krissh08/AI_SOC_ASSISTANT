from pydantic import BaseModel, Field, field_validator, ConfigDict
from typing import Optional, Dict, Any, List
from datetime import datetime
import ipaddress


class SecurityLogCreate(BaseModel):
    """Schema for creating a normalized security log entry."""

    timestamp: Optional[datetime] = None
    source: Optional[str] = Field(None, max_length=100)
    event_type: Optional[str] = Field(None, max_length=100)
    username: Optional[str] = Field(None, max_length=150)
    source_ip: Optional[str] = Field(None, max_length=45)
    destination_ip: Optional[str] = Field(None, max_length=45)
    hostname: Optional[str] = Field(None, max_length=255)
    device: Optional[str] = Field(None, max_length=255)
    action: Optional[str] = Field(None, max_length=100)
    status: Optional[str] = Field(None, max_length=50)
    message: Optional[str] = None
    raw_log: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = Field(default_factory=dict)

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def validate_ip_address(cls, v: Optional[str]) -> Optional[str]:
        """Validate IPv4 or IPv6 address string if supplied."""
        if v is None or v.strip() == "":
            return None
        v_clean = v.strip()
        try:
            ipaddress.ip_address(v_clean)
            return v_clean
        except ValueError:
            raise ValueError(f"Invalid IP address format: '{v}'")


class SecurityLogResponse(BaseModel):
    """Schema for presenting an ingested security log."""

    id: int
    timestamp: Optional[datetime] = None
    source: Optional[str] = None
    event_type: Optional[str] = None
    username: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    hostname: Optional[str] = None
    device: Optional[str] = None
    action: Optional[str] = None
    status: Optional[str] = None
    message: Optional[str] = None
    raw_log: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = Field(default_factory=dict, alias="log_metadata")
    batch_id: Optional[int] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True, populate_by_name=True)


class PaginatedLogResponse(BaseModel):
    """Paginated security log search/retrieval response."""

    items: List[SecurityLogResponse]
    page: int
    page_size: int
    total: int
    total_pages: int


class BulkLogCreate(BaseModel):
    """Schema for bulk JSON log ingestion endpoint."""

    logs: List[Dict[str, Any]]


class BulkLogResponse(BaseModel):
    """Schema for bulk JSON ingestion results."""

    success: bool
    total_records: int
    successful_records: int
    failed_records: int
    errors: Optional[List[Dict[str, Any]]] = Field(default_factory=list)
