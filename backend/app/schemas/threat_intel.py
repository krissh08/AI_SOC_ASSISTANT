from pydantic import BaseModel, Field, ConfigDict
from typing import Optional, List, Dict, Any
from datetime import datetime


class IndicatorLookupRequest(BaseModel):
    """Payload to perform a single IOC lookup."""

    indicator_type: str = Field(..., description="ipv4, ipv6, domain, url, sha256, sha1, md5")
    indicator_value: str = Field(..., min_length=1, description="Indicator value string")


class ThreatIntelObservationResponse(BaseModel):
    """API response schema for a provider observation."""

    id: int
    indicator_id: int
    source_id: int
    source_name: Optional[str] = Field(None, description="Provider source name (e.g. VirusTotal, Mock)")
    external_reference: Optional[str] = None
    source_confidence: float
    source_reputation: str
    raw_metadata: Dict[str, Any] = Field(default_factory=dict)
    observed_at: datetime
    expires_at: Optional[datetime] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ThreatIndicatorResponse(BaseModel):
    """API response schema for a ThreatIndicator record."""

    id: int
    indicator_type: str
    indicator_value: str
    normalized_value: str
    first_seen: datetime
    last_seen: datetime
    source_count: int
    confidence: float
    reputation: str
    status: str
    tags: List[str] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)
    observations: List[ThreatIntelObservationResponse] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class IndicatorLookupResponse(BaseModel):
    """Response payload for single indicator lookup endpoint."""

    indicator: ThreatIndicatorResponse
    is_private_or_internal: bool = Field(False, description="True if indicator was recognized as private IP/internal domain and skipped external API lookups")
    is_cached: bool = Field(False, description="True if observation was served from database cache")
    message: str


class ThreatIntelEnrichmentResponse(BaseModel):
    """API response schema for an incident ThreatIntelEnrichment link."""

    id: int
    incident_id: int
    processed_event_id: Optional[int] = None
    indicator_id: int
    indicator_value: Optional[str] = None
    indicator_type: Optional[str] = None
    reputation: Optional[str] = None
    relevance: str
    matched_field: str
    summary: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class IncidentEnrichmentRequest(BaseModel):
    """Request payload to trigger threat intelligence enrichment for an incident."""

    force_refresh: Optional[bool] = Field(False, description="Bypass cache and force external lookups")


class IncidentEnrichmentResponse(BaseModel):
    """Response payload for incident threat intelligence enrichment."""

    success: bool = True
    incident_id: int
    indicators_extracted: int
    indicators_looked_up: int
    cached_results: int
    threat_matches: int
    enrichments: List[ThreatIntelEnrichmentResponse] = Field(default_factory=list)


class ThreatIntelStatisticsResponse(BaseModel):
    """API response schema for threat intelligence aggregate statistics."""

    total_indicators: int
    active_indicators: int
    malicious: int
    suspicious: int
    unknown: int
    benign: int
    enriched_incidents: int
