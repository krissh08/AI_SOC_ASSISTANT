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
from app.models.ai_analysis_record import AIAnalysisRecord
from app.core.security import hash_password, create_access_token
from app.services.auth.rbac_initializer import seed_rbac_permissions
from app.services.ai_intelligence.recommendation_service import RecommendationService
from app.services.ai_intelligence.evidence_service import EvidenceService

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
def seed_ai_data(db_session):
    """Seed test data for AI intelligence tests."""
    log = SecurityLog(source="syslog", raw_log="Failed password for admin from 203.0.113.10")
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
        username="admin",
        source_ip="203.0.113.10",
        hostname="WS-SRV-01",
        features={"severity": "high", "is_failed_event": True},
        timestamp=now - timedelta(minutes=30),
    )
    db_session.add(event)
    db_session.commit()
    db_session.refresh(event)

    alert = SecurityAlert(
        title="Brute Force Login Attempt",
        description="Multiple failed logins from 203.0.113.10",
        alert_type="detection",
        severity="high",
        status="open",
        source_ip="203.0.113.10",
        username="admin",
        rule_id="RULE-002",
        rule_name="Brute Force Detection",
        first_seen=now - timedelta(minutes=30),
        last_seen=now - timedelta(minutes=30),
        created_at=now - timedelta(minutes=28),
    )
    db_session.add(alert)
    db_session.commit()
    db_session.refresh(alert)

    incident = SecurityIncident(
        incident_type="brute_force",
        correlation_rule_id="CORR-002",
        title="Brute Force Attack on WS-SRV-01",
        description="Correlated brute force activity from 203.0.113.10",
        severity="critical",
        status="in_progress",
        first_seen=now - timedelta(minutes=30),
        last_seen=now - timedelta(minutes=15),
        created_at=now - timedelta(minutes=15),
    )
    db_session.add(incident)
    db_session.commit()
    db_session.refresh(incident)

    return {"log": log, "event": event, "alert": alert, "incident": incident}


def test_ai_alert_triage(db_session, seed_ai_data):
    """Test POST /api/v1/ai/triage/alert/{alert_id} endpoint."""
    _, headers = create_test_user_with_role(db_session, "analyst_triage", "analyst")
    alert_id = seed_ai_data["alert"].id

    res = client.post(f"/api/v1/ai/triage/alert/{alert_id}", headers=headers)
    assert res.status_code == 200
    data = res.json()

    assert data["alert_id"] == alert_id
    assert data["classification"] in ["benign", "suspicious", "likely_malicious", "unknown"]
    assert data["ai_priority"] in ["low", "medium", "high", "critical"]
    assert 0.0 <= data["confidence"] <= 1.0
    assert len(data["reasoning_factors"]) > 0


def test_ai_incident_intelligence(db_session, seed_ai_data):
    """Test POST /api/v1/ai/intelligence/incident/{incident_id} endpoint."""
    _, headers = create_test_user_with_role(db_session, "analyst_intel", "analyst")
    inc_id = seed_ai_data["incident"].id

    res = client.post(f"/api/v1/ai/intelligence/incident/{inc_id}", headers=headers)
    assert res.status_code == 200
    data = res.json()

    assert data["incident_id"] == inc_id
    assert "executive_summary" in data
    assert "technical_summary" in data
    assert data["attack_stage"] in [
        "reconnaissance", "initial_access", "execution", "persistence",
        "privilege_escalation", "defense_evasion", "credential_access",
        "discovery", "lateral_movement", "collection", "command_and_control",
        "exfiltration", "impact", "unknown"
    ]


def test_ai_attack_narrative(db_session, seed_ai_data):
    """Test POST /api/v1/ai/narrative/incident/{incident_id} endpoint."""
    _, headers = create_test_user_with_role(db_session, "analyst_narrative", "analyst")
    inc_id = seed_ai_data["incident"].id

    res = client.post(f"/api/v1/ai/narrative/incident/{inc_id}", headers=headers)
    assert res.status_code == 200
    data = res.json()

    assert data["incident_id"] == inc_id
    assert "narrative" in data
    assert isinstance(data["timeline"], list)


def test_ai_risk_explanation(db_session, seed_ai_data):
    """Test GET /api/v1/ai/risk/explanation/{incident_id} endpoint."""
    _, headers = create_test_user_with_role(db_session, "analyst_risk", "analyst")
    inc_id = seed_ai_data["incident"].id

    res = client.get(f"/api/v1/ai/risk/explanation/{inc_id}", headers=headers)
    assert res.status_code == 200
    data = res.json()

    assert data["incident_id"] == inc_id
    assert "score" in data
    assert "explanation" in data


def test_ai_recommendations_action_safety(db_session, seed_ai_data):
    """Test POST /api/v1/ai/recommendations/incident/{incident_id} action safety & mandatory approval."""
    _, headers = create_test_user_with_role(db_session, "analyst_rec", "analyst")
    inc_id = seed_ai_data["incident"].id

    res = client.post(f"/api/v1/ai/recommendations/incident/{inc_id}", headers=headers)
    assert res.status_code == 200
    data = res.json()

    assert data["incident_id"] == inc_id
    for rec in data["recommendations"]:
        assert rec["requires_approval"] is True
        assert rec["action_type"] not in RecommendationService.DANGEROUS_ACTIONS


def test_target_entity_verification():
    """Test EvidenceService.validate_target_entities context verification."""
    ctx = {
        "events": [{"source_ip": "203.0.113.10", "username": "admin", "hostname": "WS-01"}],
        "alerts": [{"source_ip": "192.168.1.5"}],
    }

    assert EvidenceService.validate_target_entities("203.0.113.10", ctx) is True
    assert EvidenceService.validate_target_entities("admin", ctx) is True
    assert EvidenceService.validate_target_entities("192.168.1.5", ctx) is True
    assert EvidenceService.validate_target_entities("10.99.99.99", ctx) is False  # Non-existent target


def test_ai_feedback_and_history(db_session, seed_ai_data):
    """Test POST /api/v1/ai/feedback and GET /api/v1/ai/history endpoints."""
    user_analyst, headers_analyst = create_test_user_with_role(db_session, "analyst_fb", "analyst")
    user_senior, headers_senior = create_test_user_with_role(db_session, "senior_hist", "senior_analyst")

    # 1. Trigger triage to create AIAnalysisRecord
    alert_id = seed_ai_data["alert"].id
    triage_res = client.post(f"/api/v1/ai/triage/alert/{alert_id}", headers=headers_analyst)
    analysis_id = triage_res.json()["analysis_id"]

    # 2. Submit Feedback as analyst
    fb_res = client.post(
        "/api/v1/ai/feedback",
        json={"analysis_id": analysis_id, "rating": "helpful", "comment": "Accurate triage classification."},
        headers=headers_analyst,
    )
    assert fb_res.status_code == 200
    assert fb_res.json()["rating"] == "helpful"

    # 3. Viewer gets 403 on history
    _, headers_viewer = create_test_user_with_role(db_session, "viewer_hist", "viewer")
    assert client.get("/api/v1/ai/history", headers=headers_viewer).status_code == 403

    # 4. Senior Analyst gets 200 on history
    hist_res = client.get("/api/v1/ai/history", headers=headers_senior)
    assert hist_res.status_code == 200
    assert len(hist_res.json()) >= 1
