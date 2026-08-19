from pydantic import BaseModel, ConfigDict
from typing import Optional, List, Dict, Any
from datetime import datetime


class IngestionBatchResponse(BaseModel):
    """Response schema for an IngestionBatch record."""

    id: int
    filename: Optional[str] = None
    source_type: str
    file_format: str
    total_records: int
    successful_records: int
    failed_records: int
    status: str
    error_summary: Optional[List[Dict[str, Any]]] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class FileUploadResponse(BaseModel):
    """Response schema returned after uploading a security log file."""

    success: bool
    batch_id: int
    filename: str
    file_format: str
    total_records: int
    successful_records: int
    failed_records: int
    status: str
    error_summary: Optional[List[Dict[str, Any]]] = None
