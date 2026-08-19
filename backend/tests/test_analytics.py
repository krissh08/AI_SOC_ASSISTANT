import pytest
from datetime import datetime, timezone, timedelta
from fastapi.testclient import TestClient

from app.main import app
from app.models.user import User
from app.models.role import Role
from app.models.security_log import SecurityLog
from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.security_alert import SecurityAlert
from app.models.security_incident import SecurityIncident
from app.core.security import hash_password, create_access_token
from app.services.auth.rbac_initializer import seed_rbac_permissions
from app.services.analytics.kpi_service import KPIService
from app.services.analytics.risk_service import RiskService
from app.services.analytics.trend_service import TrendService
from app.services.analytics.executive_service import ExecutiveService

client = TestClient(app)


def create_test_user_with_role(db_session, username, role_name):
    """Helper creating user with specific role and returning user and Bearer headers."""
    seed_rbac_permissions(db_session)
    role = db_session.query(Role).filter(Role.name == role_name).first()
    user = User(
        username=username,
        email=f"{username}@soc.local",
        password_hash=hash_password("SuperPassword123!"),
        role_id=role.id,
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    token = create_access_token({"sub": user.username, "user_id": user.id})
    headers = {"Authorization": f"Bearer {token}"}
    return user, headers


@pytest.fixture
def seed_analytics_data(db_session):
    """Seed test data for analytics tests."""
    log = SecurityLog(source="syslog", raw_log="Failed password for root from 192.168.1.50")
    db_session.add(log)
    db_session.commit()
    db_session.refresh(log)

    now = datetime.now(timezone.utc)
    event = ProcessedSecurityEvent(
        security_log_id=log.id,
        event_category="authentication",
        event_subcategory="login",
        normalized_action="login",
        normalized_status="failure",
        username="root",
        source_ip="192.168.1.50",
        hostname="WS-CRITICAL",
        features={"severity": "high", "is_failed_event": True},
        timestamp=now - timedelta(hours=2),
    )
    db_session.add(event)
    db_session.commit()
    db_session.refresh(event)

    alert = SecurityAlert(
        title="Repeated Failed Login Attempts",
        description="Multiple failed logins from 192.168.1.50",
        alert_type="detection",
        severity="high",
        status="open",
        source_ip="192.168.1.50",
        username="root",
        rule_id="RULE-001",
        rule_name="Brute Force Detection",
        first_seen=now - timedelta(hours=2),
        last_seen=now - timedelta(hours=2),
        created_at=now - timedelta(hours=1, minutes=58),
    )
    db_session.add(alert)
    db_session.commit()
    db_session.refresh(alert)

    incident = SecurityIncident(
        incident_type="brute_force",
        correlation_rule_id="CORR-001",
        title="Brute Force Attack on WS-CRITICAL",
        description="Correlated brute force activity",
        severity="critical",
        status="in_progress",
        first_seen=now - timedelta(hours=2),
        last_seen=now - timedelta(hours=1),
        created_at=now - timedelta(hours=1),
    )
    db_session.add(incident)
    db_session.commit()
    db_session.refresh(incident)

    return {"event": event, "alert": alert, "incident": incident}


def test_kpi_service_calculations(db_session, seed_analytics_data):
    """Test KPIService MTTD, MTTR, false positive, and conversion calculations."""
    mttd = KPIService.calculate_mttd(db_session)
    assert mttd["count"] >= 1
    assert mttd["mttd_minutes"] >= 0.0

    mttr = KPIService.calculate_mttr(db_session)
    assert "mttr_hours" in mttr

    fp = KPIService.calculate_false_positive_rate(db_session)
    assert "false_positive_rate" in fp

    conv = KPIService.calculate_alert_to_incident_rate(db_session)
    assert conv["alert_to_incident_rate"] >= 0.0


def test_deterministic_risk_score(db_session, seed_analytics_data):
    """Test RiskService deterministic Observed Security Risk Score calculation."""
    risk1 = RiskService.calculate_observed_risk_score(db_session)
    risk2 = RiskService.calculate_observed_risk_score(db_session)

    assert risk1["score"] == risk2["score"]
    assert risk1["level"] in ["Low", "Moderate", "High", "Critical"]
    assert len(risk1["factors"]) > 0
    assert risk1["score"] > 0  # Should be elevated due to critical incident and auth failure


def test_trend_service_period_change():
    """Test TrendService percentage change calculator."""
    res1 = TrendService.calculate_change(120, 100)
    assert res1["change_percent"] == 20.0
    assert res1["direction"] == "up"

    res2 = TrendService.calculate_change(80, 100)
    assert res2["change_percent"] == -20.0
    assert res2["direction"] == "down"

    res3 = TrendService.calculate_change(0, 0)
    assert res3["change_percent"] == 0.0
    assert res3["direction"] == "same"


def test_analytics_api_overview(db_session, seed_analytics_data):
    """Test GET /api/v1/analytics/overview REST endpoint."""
    _, headers = create_test_user_with_role(db_session, "analyst_a", "analyst")
    response = client.get("/api/v1/analytics/overview?time_range=7d", headers=headers)
    assert response.status_code == 200
    payload = response.json()
    assert payload["total_events"] >= 1
    assert payload["total_alerts"] >= 1
    assert payload["open_incidents"] >= 1
    assert "security_risk_score" in payload
    assert "heatmap" in payload


def test_executive_rbac_access_control(db_session):
    """Test RBAC restrictions on executive intelligence endpoints."""
    _, headers_viewer = create_test_user_with_role(db_session, "viewer_exec", "viewer")
    _, headers_analyst = create_test_user_with_role(db_session, "analyst_exec", "analyst")
    _, headers_senior = create_test_user_with_role(db_session, "senior_exec", "senior_analyst")

    # Viewer gets 403 Forbidden on executive overview
    res_v = client.get("/api/v1/analytics/executive", headers=headers_viewer)
    assert res_v.status_code == 403

    # Analyst gets 403 Forbidden on executive overview
    res_a = client.get("/api/v1/analytics/executive", headers=headers_analyst)
    assert res_a.status_code == 403

    # Senior Analyst gets 200 OK
    res_s = client.get("/api/v1/analytics/executive", headers=headers_senior)
    assert res_s.status_code == 200
    data = res_s.json()
    assert "security_risk_score" in data
    assert "top_risks" in data


def test_executive_ai_summary(db_session, seed_analytics_data):
    """Test POST /api/v1/analytics/executive/summary AI briefing generator."""
    _, headers = create_test_user_with_role(db_session, "senior_ai", "senior_analyst")
    response = client.post("/api/v1/analytics/executive/summary", json={"time_range": "7d"}, headers=headers)
    assert response.status_code == 200
    data = response.json()
    assert "executive_summary" in data
    assert "positive_signals" in data
    assert "priority_actions" in data
    assert data["confidence"] > 0.0


def test_executive_report_export(db_session, seed_analytics_data):
    """Test GET /api/v1/analytics/executive/export JSON and text report exports."""
    _, headers = create_test_user_with_role(db_session, "admin_export", "admin")

    res_json = client.get("/api/v1/analytics/executive/export?format=json", headers=headers)
    assert res_json.status_code == 200
    assert "application/json" in res_json.headers["content-type"]

    res_text = client.get("/api/v1/analytics/executive/export?format=text", headers=headers)
    assert res_text.status_code == 200
    assert "text/plain" in res_text.headers["content-type"]
    assert "Executive Security Intelligence Report" in res_text.text
