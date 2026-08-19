from pydantic import BaseModel, Field, ConfigDict
from typing import Optional, Dict, Any, List
from datetime import datetime
from app.schemas.processed_security_event import ProcessedSecurityEventResponse


class MLModelResponse(BaseModel):
    """API response schema for an MLModel record."""

    id: int
    model_name: str
    model_type: str
    version: str
    status: str
    feature_schema: List[str]
    training_samples: int
    contamination: float
    model_path: str
    metrics: Optional[Dict[str, Any]] = Field(default_factory=dict)
    trained_at: datetime
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class MLAnomalyResultResponse(BaseModel):
    """API response schema for an MLAnomalyResult record."""

    id: int
    processed_event_id: int
    model_id: int
    anomaly_score: float
    prediction: str
    severity: str
    explanation: Dict[str, Any]
    features_used: Dict[str, Any]
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class MLAnomalyResultDetailResponse(MLAnomalyResultResponse):
    """Detailed response schema for ML anomaly result including linked ProcessedSecurityEvent."""

    processed_event: Optional[ProcessedSecurityEventResponse] = None


class PaginatedMLResultResponse(BaseModel):
    """Paginated anomaly results response."""

    items: List[MLAnomalyResultResponse]
    page: int
    page_size: int
    total: int
    total_pages: int


class MLTrainRequest(BaseModel):
    """Payload to configure ML model training."""

    n_estimators: int = Field(200, ge=10, le=1000, description="Number of trees in Isolation Forest")
    contamination: float = Field(0.05, ge=0.001, le=0.5, description="Expected proportion of outliers")
    random_state: int = Field(42, description="Seed for reproducibility")
    min_samples: int = Field(50, ge=10, le=10000, description="Minimum required training samples")
    force_retrain: bool = Field(False, description="Whether to train even if an active model exists")


class MLTrainResponse(BaseModel):
    """Response returned after ML model training completes."""

    success: bool
    message: str
    model: Optional[MLModelResponse] = None


class MLDetectRequest(BaseModel):
    """Payload to configure ML detection inference."""

    limit: int = Field(1000, ge=1, le=10000, description="Max processed events to analyze")
    reanalyze: bool = Field(False, description="Whether to re-evaluate events already analyzed by ML")


class MLDetectResponse(BaseModel):
    """Response returned after ML batch detection execution."""

    success: bool
    model_version: str
    events_analyzed: int
    anomalous_events: int
    normal_events: int


class MLStatisticsResponse(BaseModel):
    """Aggregated statistics for ML anomaly detection."""

    active_model: Optional[str] = None
    total_results: int
    normal: int
    anomalous: int
    by_severity: Dict[str, int]
