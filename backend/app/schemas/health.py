from pydantic import BaseModel
from typing import Optional


class HealthResponse(BaseModel):
    """Health check response schema."""

    status: str
    service: str
    version: Optional[str] = None
    database: Optional[str] = "configured"


class RootResponse(BaseModel):
    """Root endpoint response schema."""

    message: str
    service: str
    version: str
    docs_url: str
