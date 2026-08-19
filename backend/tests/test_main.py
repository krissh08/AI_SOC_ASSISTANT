from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_read_root():
    """Test 1: GET / returns HTTP 200 OK and expected root payload."""
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert "service" in data
    assert data["service"] == "AI SOC Assistant"
    assert "message" in data


def test_read_health():
    """Test 2: GET /health returns HTTP 200 OK and valid health status JSON."""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["service"] == "AI SOC Assistant"


def test_api_v1_health():
    """Test router-prefixed GET /api/v1/health returns HTTP 200 OK."""
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["service"] == "AI SOC Assistant"
