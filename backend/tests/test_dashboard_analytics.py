import pytest
from datetime import datetime, timezone, timedelta
from fastapi.testclient import TestClient

from app.main import app
from app.models.security_log import SecurityLog
from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.security_alert import SecurityAlert
from app.models.security_incident import SecurityIncident
from app.models.response_plan import ResponsePlan
from app.models.dashboard_report import DashboardReport

from app.services.dashboard.time_range_utils import parse_time_range
from app.services.dashboard.metrics_calculator import MetricsCalculator
from app.services.dashboard.report_service import ReportService
from app.services.dashboard.dashboard_service import DashboardService

client = TestClient(app)


def test_time_range_parsing():
    """Test parsing time range presets and custom timestamps."""
    start1, end1 = parse_time_range("last_24_hours")
    assert (end1 - start1).total_seconds() >= 86390

    start2, end2 = parse_time_range("last_1_hour")
    assert (end2 - start2).total_seconds() >= 3590

    # Custom range validation
    now = datetime.now(timezone.utc)
    st_custom = now - timedelta(days=2)
    st, et = parse_time_range("custom", start_time=st_custom, end_time=now)
    assert st == st_custom
    assert et == now

    # Custom range start_time > end_time raises ValueError
    with pytest.raises(ValueError):
        parse_time_range("custom", start_time=now, end_time=now - timedelta(hours=1))


def test_metrics_calculator_and_safety(db_session):
    """Test MTTD, MTTR, False Positive Rate calculations and zero-division handling."""
    now = datetime.now(timezone.utc)
    start_dt = now - timedelta(hours=12)
    end_dt = now + timedelta(hours=12)

    # 1. Division by zero handling for False Positive Rate with 0 resolved incidents
    fp_rate_empty = MetricsCalculator.calculate_false_positive_rate(db_session, start_dt, end_dt)
    assert fp_rate_empty == 0.0

    # 2. Synthetic Incident & Event for MTTD & MTTR calculation
    s_log = SecurityLog(raw_log="Event log", source="firewall", created_at=start_dt)
    db_session.add(s_log)
    db_session.commit()

    ev = ProcessedSecurityEvent(
        security_log_id=s_log.id,
        source_ip="185.220.101.5",
        timestamp=start_dt,
        created_at=start_dt,
    )
    db_session.add(ev)
    db_session.commit()

    inc = SecurityIncident(
        incident_type="suspicious_activity",
        title="Test Metrics Incident",
        description="Testing metrics calculation",
        severity="high",
        status="resolved",
        resolution_type="false_positive",
        confidence=0.9,
        correlation_rule_id="CORR_001",
        first_seen=start_dt,
        last_seen=start_dt + timedelta(minutes=5),
        events=[ev],
        created_at=start_dt + timedelta(minutes=5),
        updated_at=now,
    )
    db_session.add(inc)
    db_session.commit()

    # Verify MTTD calculation (> 0 seconds)
    mttd = MetricsCalculator.calculate_mttd(db_session, start_dt, end_dt)
    assert mttd is not None
    assert mttd >= 290.0

    # Verify False Positive Rate (1 resolved, 1 false positive = 100%)
    fp_rate = MetricsCalculator.calculate_false_positive_rate(db_session, start_dt, end_dt)
    assert fp_rate == 100.0


def test_report_snapshot_immutability(db_session):
    """Test creating historical report snapshot and verifying snapshot JSON immutability."""
    now = datetime.now(timezone.utc)
    start_dt = now - timedelta(hours=24)
    end_dt = now

    inc = SecurityIncident(
        incident_type="test_snapshot",
        title="Snapshot Test Incident",
        description="Testing report immutability",
        severity="medium",
        status="new",
        confidence=0.8,
        correlation_rule_id="CORR_001",
        first_seen=now,
        last_seen=now,
        created_at=now,
        updated_at=now,
    )
    db_session.add(inc)
    db_session.commit()

    # 1. Create Report Snapshot
    snapshot = ReportService.create_report_snapshot(
        db_session,
        title="Frozen Historical Report",
        time_range="last_24_hours",
        generated_by="analyst_test",
    )
    snapshot_id = snapshot.id
    initial_total_incidents = snapshot.report_data["summary_metrics"]["total_incidents"]

    # 2. Add another live incident to DB
    inc2 = SecurityIncident(
        incident_type="test_snapshot_2",
        title="Second Incident After Snapshot",
        description="Should not affect frozen snapshot",
        severity="low",
        status="new",
        confidence=0.5,
        correlation_rule_id="CORR_002",
        first_seen=now,
        last_seen=now,
        created_at=now,
        updated_at=now,
    )
    db_session.add(inc2)
    db_session.commit()

    # 3. Retrieve historical snapshot and verify data payload remains unchanged
    retrieved_snapshot = ReportService.get_report_by_id(db_session, snapshot_id)
    assert retrieved_snapshot is not None
    assert retrieved_snapshot.report_data["summary_metrics"]["total_incidents"] == initial_total_incidents


def test_module_12_rest_apis(db_session):
    """Test Module 12 Dashboard & Reporting REST API endpoints."""
    # 1. GET /api/dashboard/summary
    res_sum = client.get("/api/dashboard/summary?time_range=last_24_hours")
    assert res_sum.status_code == 200
    assert "total_events" in res_sum.json()

    # 2. GET /api/dashboard/incidents
    res_inc = client.get("/api/dashboard/incidents")
    assert res_inc.status_code == 200
    assert "by_severity" in res_inc.json()

    # 3. GET /api/dashboard/incidents/trend
    res_trend = client.get("/api/dashboard/incidents/trend")
    assert res_trend.status_code == 200
    assert "data" in res_trend.json()

    # 4. GET /api/dashboard/alerts
    res_alerts = client.get("/api/dashboard/alerts")
    assert res_alerts.status_code == 200

    # 5. GET /api/dashboard/events
    res_events = client.get("/api/dashboard/events")
    assert res_events.status_code == 200

    # 6. GET /api/dashboard/ml
    res_ml = client.get("/api/dashboard/ml")
    assert res_ml.status_code == 200

    # 7. GET /api/dashboard/threat-intelligence
    res_ti = client.get("/api/dashboard/threat-intelligence")
    assert res_ti.status_code == 200

    # 8. GET /api/dashboard/response
    res_resp = client.get("/api/dashboard/response")
    assert res_resp.status_code == 200

    # 9. GET /api/dashboard/health
    res_health = client.get("/api/dashboard/health")
    assert res_health.status_code == 200
    assert res_health.json()["database"] == "healthy"

    # 10. GET /api/dashboard/recent-incidents
    res_rec_inc = client.get("/api/dashboard/recent-incidents")
    assert res_rec_inc.status_code == 200

    # 11. GET /api/dashboard/recent-alerts
    res_rec_al = client.get("/api/dashboard/recent-alerts")
    assert res_rec_al.status_code == 200

    # 12. GET /api/dashboard/top-source-ips
    res_top_ips = client.get("/api/dashboard/top-source-ips")
    assert res_top_ips.status_code == 200

    # 13. GET /api/dashboard/top-users
    res_top_users = client.get("/api/dashboard/top-users")
    assert res_top_users.status_code == 200

    # 14. GET /api/dashboard/top-indicators
    res_top_inds = client.get("/api/dashboard/top-indicators")
    assert res_top_inds.status_code == 200

    # 15. GET /api/dashboard/report
    res_rpt = client.get("/api/dashboard/report")
    assert res_rpt.status_code == 200
    assert "summary_metrics" in res_rpt.json()

    # 16. POST /api/dashboard/report/snapshot
    res_snap = client.post("/api/dashboard/report/snapshot", json={"title": "Test Snapshot", "time_range": "last_24_hours"})
    assert res_snap.status_code == 201
    snap_id = res_snap.json()["id"]

    # 17. GET /api/dashboard/reports
    res_rpts = client.get("/api/dashboard/reports")
    assert res_rpts.status_code == 200
    assert len(res_rpts.json()) >= 1

    # 18. GET /api/dashboard/reports/{id}
    res_single_snap = client.get(f"/api/dashboard/reports/{snap_id}")
    assert res_single_snap.status_code == 200
    assert res_single_snap.json()["title"] == "Test Snapshot"
