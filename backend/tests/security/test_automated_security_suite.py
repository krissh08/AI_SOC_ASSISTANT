import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.services.security_testing.testing_service import SecurityTestingService
from app.services.auth.auth_service import AuthService

client = TestClient(app)


def test_automated_security_scanner_service(db_session):
    """Test automated security test suite execution and production guardrail."""
    # 1. Execute Security Scan
    test_run = SecurityTestingService.run_security_test_suite(db_session, environment="test")

    assert test_run.id is not None
    assert test_run.total_tests > 0
    if test_run.score < 90.0:
        print("\nFailed checks:", [(f.title, f.description) for f in test_run.findings])
    assert test_run.score >= 80.0
    assert test_run.critical_failures == 0

    # 2. Verify Production Environment Guardrail Abort
    with pytest.raises(ValueError, match="cannot execute against production environment"):
        SecurityTestingService.run_security_test_suite(db_session, environment="production")


def test_security_testing_rest_apis(db_session, admin_user, viewer_user):
    """Test Security Testing REST API endpoints and authorization checks."""
    admin_token = AuthService.create_user_token(admin_user)
    viewer_token = AuthService.create_user_token(viewer_user)

    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    viewer_headers = {"Authorization": f"Bearer {viewer_token}"}

    # 1. Viewer trying to run scan -> 403 Forbidden
    res_forbidden = client.post("/api/security-tests/run", json={"environment": "test"}, headers=viewer_headers)
    assert res_forbidden.status_code == 403

    # 2. Admin running scan -> 201 Created
    res_run = client.post("/api/security-tests/run", json={"environment": "test"}, headers=admin_headers)
    assert res_run.status_code == 201
    run_id = res_run.json()["id"]
    assert res_run.json()["score"] >= 90.0

    # 3. Admin listing runs -> 200 OK
    res_runs = client.get("/api/security-tests/runs", headers=admin_headers)
    assert res_runs.status_code == 200
    assert len(res_runs.json()) >= 1

    # 4. Admin fetching run by ID -> 200 OK
    res_single = client.get(f"/api/security-tests/runs/{run_id}", headers=admin_headers)
    assert res_single.status_code == 200
    assert res_single.json()["id"] == run_id

    # 5. Admin listing findings -> 200 OK
    res_findings = client.get("/api/security-tests/findings", headers=admin_headers)
    assert res_findings.status_code == 200
