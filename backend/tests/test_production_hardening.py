import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.core.config import settings
from app.core.production_checks import validate_production_configuration
from app.services.metrics.metrics_service import metrics_collector

client = TestClient(app)


def test_production_configuration_validation():
    """Test production safety guardrail checks."""
    # 1. Non-production mode should pass without error
    settings.APP_ENV = "development"
    settings.DEBUG = True
    validate_production_configuration()  # Must not raise

    # 2. Production mode with DEBUG=True must raise ValueError
    settings.APP_ENV = "production"
    settings.DEBUG = True
    with pytest.raises(ValueError, match="DEBUG mode cannot be enabled"):
        validate_production_configuration()

    # 3. Production mode with default JWT_SECRET_KEY must raise ValueError
    settings.DEBUG = False
    settings.JWT_SECRET_KEY = "soc-assistant-super-secret-jwt-key-2026-change-in-prod"
    with pytest.raises(ValueError, match="Insecure or default JWT_SECRET_KEY"):
        validate_production_configuration()

    # 4. Production mode with wildcard CORS must raise ValueError
    settings.JWT_SECRET_KEY = "a_very_secure_high_entropy_production_jwt_secret_key_2026_x123"
    settings.CORS_ALLOWED_ORIGINS = "*"
    with pytest.raises(ValueError, match=r"Wildcard '\*' CORS origins are forbidden"):
        validate_production_configuration()

    # 5. Valid production settings must pass
    settings.CORS_ALLOWED_ORIGINS = "https://soc.company.com"
    validate_production_configuration()

    # Reset back to development
    settings.APP_ENV = "development"
    settings.DEBUG = False


def test_health_liveness_readiness_probes():
    """Test Liveness and Readiness health endpoints."""
    # 1. Liveness Probe
    res_live = client.get("/api/health/live")
    assert res_live.status_code == 200
    assert res_live.json()["status"] == "healthy"
    assert res_live.json()["process"] == "running"

    # 2. Readiness Probe
    res_ready = client.get("/api/health/ready")
    assert res_ready.status_code == 200
    assert res_ready.json()["status"] == "ready"
    assert res_ready.json()["database"] == "healthy"


def test_prometheus_metrics_endpoint():
    """Test Prometheus metrics exposition endpoint."""
    res_metrics = client.get("/metrics")
    assert res_metrics.status_code == 200
    assert "http_requests_total" in res_metrics.text
    assert "soc_logs_ingested_total" in res_metrics.text
