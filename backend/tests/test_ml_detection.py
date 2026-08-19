from datetime import datetime, timezone, timedelta
from fastapi.testclient import TestClient

from app.main import app
from app.models.processed_security_event import ProcessedSecurityEvent
from app.services.ml.feature_builder import FeatureBuilder, FEATURE_COLUMNS
from app.services.ml.model_training import ModelTrainingService
from app.services.ml.inference import MLInferenceService
from app.services.ml.anomaly_detector import AnomalyDetector

client = TestClient(app)


def test_feature_builder_schema_and_aggregates(db_session):
    """Test FeatureBuilder feature extraction and windowed behavioral aggregates."""
    now = datetime.now(timezone.utc)
    events = []

    # Add 3 failed events for user 'ml_user' in last 3 minutes
    for i in range(3):
        ev = ProcessedSecurityEvent(
            security_log_id=i + 1,
            timestamp=now - timedelta(minutes=i),
            event_category="authentication",
            normalized_status="failure",
            username="ml_user",
            source_ip="192.168.1.50",
            processing_status="processed",
            features={"is_failed_event": True, "is_login_event": True, "hour": 14, "is_business_hours": True},
        )
        db_session.add(ev)
        events.append(ev)
    db_session.commit()

    target_ev = events[0]
    feat_dict = FeatureBuilder.extract_event_features(target_ev, events)

    # Check schema consistency
    for col in FEATURE_COLUMNS:
        assert col in feat_dict

    # Check aggregate calculations
    assert feat_dict["failed_logins_by_user_5m"] == 3.0
    assert feat_dict["failed_logins_by_ip_5m"] == 3.0
    assert feat_dict["events_by_user_5m"] == 3.0
    assert feat_dict["unique_ips_for_user_1h"] == 1.0


def test_score_normalization_and_severity_mapping():
    """Test AnomalyDetector score normalization in range [0.0, 1.0] and severity mapping."""
    assert AnomalyDetector.map_score_to_severity(0.30) == "low"
    assert AnomalyDetector.map_score_to_severity(0.55) == "medium"
    assert AnomalyDetector.map_score_to_severity(0.75) == "high"
    assert AnomalyDetector.map_score_to_severity(0.95) == "critical"


def test_model_training_insufficient_samples_error(db_session):
    """Test training fails gracefully when sample count is less than min_samples."""
    res = ModelTrainingService.train_model(db_session, min_samples=100, force_retrain=True)
    assert res["success"] is False
    assert "Insufficient training data" in res["message"]


def test_model_training_and_serialization(db_session):
    """Test successful model training, joblib serialization, and database versioning."""
    now = datetime.now(timezone.utc)
    events = []

    # Insert 15 processed events
    for i in range(15):
        ev = ProcessedSecurityEvent(
            security_log_id=i + 50,
            timestamp=now - timedelta(minutes=i * 2),
            event_category="authentication" if i % 2 == 0 else "network",
            normalized_status="failure" if i < 3 else "success",
            username=f"user_{i}",
            source_ip=f"10.0.0.{i+1}",
            processing_status="processed",
            features={"hour": 10, "is_business_hours": True},
        )
        db_session.add(ev)
        events.append(ev)
    db_session.commit()

    # Train model with min_samples=10
    train_res = ModelTrainingService.train_model(
        db_session, n_estimators=10, min_samples=10, force_retrain=True
    )
    assert train_res["success"] is True
    model_rec = train_res["model"]
    assert model_rec.status == "active"
    assert model_rec.training_samples == 15
    assert model_rec.version.startswith("1.0.")


def test_ml_inference_batch_and_single(db_session):
    """Test batch and single-event ML inference APIs."""
    now = datetime.now(timezone.utc)
    events = []

    for i in range(12):
        ev = ProcessedSecurityEvent(
            security_log_id=i + 200,
            timestamp=now - timedelta(minutes=i),
            event_category="file_access",
            normalized_action="download",
            normalized_status="success",
            username="inference_user",
            source_ip="192.168.2.10",
            processing_status="processed",
            features={"hour": 15, "is_business_hours": True},
        )
        db_session.add(ev)
        events.append(ev)
    db_session.commit()

    # Train active model first
    ModelTrainingService.train_model(db_session, n_estimators=10, min_samples=10, force_retrain=True)

    # 1. Run batch inference
    batch_res = client.post("/api/ml/detect", json={"limit": 50})
    assert batch_res.status_code == 200
    data = batch_res.json()
    assert data["success"] is True
    assert data["events_analyzed"] >= 12

    # 2. Run single event inference
    target_event_id = events[0].id
    single_res = client.post(f"/api/ml/detect/{target_event_id}")
    assert single_res.status_code == 200
    result_data = single_res.json()
    assert result_data["processed_event_id"] == target_event_id
    assert 0.0 <= result_data["anomaly_score"] <= 1.0
    assert result_data["prediction"] in {"normal", "anomalous"}


def test_ml_models_and_statistics_apis(db_session):
    """Test GET /api/ml/models, GET /api/ml/models/active, and GET /api/ml/statistics."""
    now = datetime.now(timezone.utc)
    for i in range(10):
        ev = ProcessedSecurityEvent(
            security_log_id=i + 300,
            timestamp=now,
            event_category="system",
            processing_status="processed",
        )
        db_session.add(ev)
    db_session.commit()

    ModelTrainingService.train_model(db_session, min_samples=5, force_retrain=True)

    # GET /api/ml/models
    res_models = client.get("/api/ml/models")
    assert res_models.status_code == 200
    assert len(res_models.json()) >= 1

    # GET /api/ml/models/active
    res_active = client.get("/api/ml/models/active")
    assert res_active.status_code == 200
    assert res_active.json()["status"] == "active"

    # GET /api/ml/statistics
    res_stats = client.get("/api/ml/statistics")
    assert res_stats.status_code == 200
    stats_data = res_stats.json()
    assert "active_model" in stats_data
    assert "total_results" in stats_data
