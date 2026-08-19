import sys
import os
from fastapi.testclient import TestClient

# Add backend directory to sys.path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
from app.main import app


def run_deployment_smoke_test():
    """Execute deployment smoke test verifying key system endpoints and health status."""
    print("==========================================================")
    print("  AI SOC ASSISTANT — DEPLOYMENT SMOKE TEST SUITE")
    print("==========================================================")

    client = TestClient(app)
    passed_checks = 0
    total_checks = 0

    def assert_smoke(name: str, condition: bool, details: str = ""):
        nonlocal passed_checks, total_checks
        total_checks += 1
        if condition:
            passed_checks += 1
            print(f"  [PASS] {name}")
        else:
            print(f"  [FAIL] {name}: {details}")

    # 1. Health Overview Endpoint
    res_health = client.get("/api/health")
    assert_smoke(
        "Health Overview Endpoint (/api/health)",
        res_health.status_code == 200 and res_health.json().get("version") == "1.0.0",
        f"Status {res_health.status_code}",
    )

    # 2. Liveness Probe Endpoint
    res_live = client.get("/api/health/live")
    assert_smoke(
        "Liveness Probe Endpoint (/api/health/live)",
        res_live.status_code == 200 and res_live.json().get("status") == "healthy",
        f"Status {res_live.status_code}",
    )

    # 3. Readiness Probe Endpoint
    res_ready = client.get("/api/health/ready")
    assert_smoke(
        "Readiness Probe Endpoint (/api/health/ready)",
        res_ready.status_code == 200 and res_ready.json().get("status") == "ready",
        f"Status {res_ready.status_code}",
    )

    # 4. Prometheus Metrics Endpoint
    res_metrics = client.get("/metrics")
    assert_smoke(
        "Prometheus Metrics Exposition Endpoint (/metrics)",
        res_metrics.status_code == 200 and "http_requests_total" in res_metrics.text,
        f"Status {res_metrics.status_code}",
    )

    # 5. Root Identity Endpoint
    res_root = client.get("/")
    assert_smoke(
        "Root Identity Endpoint (/)",
        res_root.status_code == 200 and "AI SOC Assistant" in res_root.json().get("service", ""),
        f"Status {res_root.status_code}",
    )

    print("----------------------------------------------------------")
    print(f"Smoke Test Results: {passed_checks}/{total_checks} checks passed.")
    print("==========================================================")

    if passed_checks != total_checks:
        sys.exit(1)


if __name__ == "__main__":
    run_deployment_smoke_test()
