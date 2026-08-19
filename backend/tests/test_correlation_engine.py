from datetime import datetime, timezone, timedelta
from fastapi.testclient import TestClient

from app.main import app
from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.security_alert import SecurityAlert
from app.models.ml_anomaly_result import MLAnomalyResult
from app.models.security_incident import SecurityIncident
from app.services.correlation.correlation_engine import CorrelationEngine
from app.services.correlation.incident_service import IncidentService

client = TestClient(app)


def test_corr_auth_001_brute_force_success(db_session):
    """Test CORR_AUTH_001: 5 failed logins followed by successful login within window."""
    now = datetime.now(timezone.utc)
    user = "victim_user"
    src_ip = "192.168.1.100"

    # Add 5 failed login events
    events = []
    for i in range(5):
        ev = ProcessedSecurityEvent(
            security_log_id=i + 500,
            timestamp=now - timedelta(minutes=8 - i),
            event_category="authentication",
            normalized_status="failure",
            username=user,
            source_ip=src_ip,
            processing_status="processed",
        )
        db_session.add(ev)
        events.append(ev)

    # Add 1 successful login event
    succ_ev = ProcessedSecurityEvent(
        security_log_id=506,
        timestamp=now - timedelta(minutes=1),
        event_category="authentication",
        normalized_status="success",
        username=user,
        source_ip=src_ip,
        processing_status="processed",
    )
    db_session.add(succ_ev)
    db_session.commit()

    # Execute correlation engine
    res = CorrelationEngine.run_correlation(db_session, target_rule_id="CORR_AUTH_001")
    assert res["success"] is True
    assert res["incidents_created"] >= 1

    # Verify incident
    inc = db_session.query(SecurityIncident).filter(SecurityIncident.correlation_rule_id == "CORR_AUTH_001").first()
    assert inc is not None
    assert inc.incident_type == "possible_account_compromise"
    assert inc.severity == "high"
    assert inc.username == user
    assert inc.confidence >= 0.80


def test_corr_auth_002_multi_signal_account_compromise(db_session):
    """Test CORR_AUTH_002: Brute force alert + successful login + ML anomaly (>=0.70)."""
    now = datetime.now(timezone.utc)
    user = "multi_signal_user"
    src_ip = "10.0.0.55"

    # 1. Add Processed Event
    succ_ev = ProcessedSecurityEvent(
        security_log_id=601,
        timestamp=now - timedelta(minutes=2),
        event_category="authentication",
        normalized_status="success",
        username=user,
        source_ip=src_ip,
        processing_status="processed",
    )
    db_session.add(succ_ev)
    db_session.commit()
    db_session.refresh(succ_ev)

    # 2. Add SecurityAlert
    alert = SecurityAlert(
        rule_id="BRUTE_FORCE_001",
        rule_name="Brute Force Detection",
        alert_type="brute_force",
        severity="high",
        status="new",
        title=f"Brute Force for {user}",
        description="Multiple failed logins detected",
        username=user,
        source_ip=src_ip,
        event_count=5,
        first_seen=now - timedelta(minutes=5),
        last_seen=now - timedelta(minutes=3),
    )
    db_session.add(alert)

    # 3. Add MLAnomalyResult
    anomaly = MLAnomalyResult(
        processed_event_id=succ_ev.id,
        model_id=1,
        anomaly_score=0.88,
        prediction="anomalous",
        severity="high",
        explanation={"observed_characteristics": ["High anomaly"]},
        created_at=now - timedelta(minutes=2),
    )
    db_session.add(anomaly)
    db_session.commit()

    # Run correlation
    res = CorrelationEngine.run_correlation(db_session, target_rule_id="CORR_AUTH_002")
    assert res["success"] is True

    inc = db_session.query(SecurityIncident).filter(SecurityIncident.correlation_rule_id == "CORR_AUTH_002").first()
    assert inc is not None
    assert inc.incident_type == "possible_account_compromise"
    assert inc.severity == "critical"
    assert inc.confidence >= 0.90


def test_corr_priv_001_privilege_escalation(db_session):
    """Test CORR_PRIV_001: Login success followed by privilege escalation within window."""
    now = datetime.now(timezone.utc)
    user = "priv_user"

    login_ev = ProcessedSecurityEvent(
        security_log_id=701,
        timestamp=now - timedelta(minutes=10),
        event_category="authentication",
        normalized_status="success",
        username=user,
        processing_status="processed",
    )
    priv_ev = ProcessedSecurityEvent(
        security_log_id=702,
        timestamp=now - timedelta(minutes=2),
        event_category="authorization",
        normalized_action="privilege_grant",
        normalized_status="success",
        username=user,
        processing_status="processed",
        features={"is_privileged_action": True},
    )
    db_session.add(login_ev)
    db_session.add(priv_ev)
    db_session.commit()

    res = CorrelationEngine.run_correlation(db_session, target_rule_id="CORR_PRIV_001")
    assert res["success"] is True

    inc = db_session.query(SecurityIncident).filter(SecurityIncident.correlation_rule_id == "CORR_PRIV_001").first()
    assert inc is not None
    assert inc.incident_type == "possible_privilege_escalation"
    assert inc.severity == "high"


def test_corr_multi_001_multi_stage_sequence(db_session):
    """Test CORR_MULTI_001: Multi-stage sequence (Auth fail -> Login success -> Privilege change -> File activity)."""
    now = datetime.now(timezone.utc)
    user = "multi_stage_user"

    # Stage 1: Auth fail
    e1 = ProcessedSecurityEvent(
        security_log_id=801, timestamp=now - timedelta(minutes=25),
        event_category="authentication", normalized_status="failure", username=user, processing_status="processed"
    )
    # Stage 2: Login success
    e2 = ProcessedSecurityEvent(
        security_log_id=802, timestamp=now - timedelta(minutes=20),
        event_category="authentication", normalized_status="success", username=user, processing_status="processed"
    )
    # Stage 3: Privilege grant
    e3 = ProcessedSecurityEvent(
        security_log_id=803, timestamp=now - timedelta(minutes=15),
        event_category="authorization", normalized_action="grant_role", username=user, processing_status="processed", features={"is_privileged_action": True}
    )
    # Stage 4: File access
    e4 = ProcessedSecurityEvent(
        security_log_id=804, timestamp=now - timedelta(minutes=5),
        event_category="file_access", normalized_action="download", username=user, processing_status="processed", features={"is_file_operation": True}
    )

    db_session.add_all([e1, e2, e3, e4])
    db_session.commit()

    res = CorrelationEngine.run_correlation(db_session, target_rule_id="CORR_MULTI_001")
    assert res["success"] is True

    inc = db_session.query(SecurityIncident).filter(SecurityIncident.correlation_rule_id == "CORR_MULTI_001").first()
    assert inc is not None
    assert inc.incident_type == "multi_stage_security_event"
    assert inc.severity == "critical"
    assert inc.confidence >= 0.95


def test_negative_unrelated_normal_events(db_session):
    """Test negative case: Normal events do not generate security incidents."""
    now = datetime.now(timezone.utc)
    normal_ev = ProcessedSecurityEvent(
        security_log_id=901,
        timestamp=now,
        event_category="system",
        normalized_action="status_check",
        normalized_status="success",
        username="normal_user",
        processing_status="processed",
    )
    db_session.add(normal_ev)
    db_session.commit()

    res = CorrelationEngine.run_correlation(db_session)
    assert res["success"] is True
    # Verify no new incidents generated for normal_user
    inc = db_session.query(SecurityIncident).filter(SecurityIncident.username == "normal_user").first()
    assert inc is None


def test_incident_deduplication_on_second_run(db_session):
    """Test running correlation twice updates existing incident without duplicate explosion."""
    now = datetime.now(timezone.utc)
    user = "dedup_user"

    for i in range(5):
        ev = ProcessedSecurityEvent(
            security_log_id=1000 + i,
            timestamp=now - timedelta(minutes=5 - i),
            event_category="authentication",
            normalized_status="failure",
            username=user,
            processing_status="processed",
        )
        db_session.add(ev)
    succ_ev = ProcessedSecurityEvent(
        security_log_id=1005,
        timestamp=now,
        event_category="authentication",
        normalized_status="success",
        username=user,
        processing_status="processed",
    )
    db_session.add(succ_ev)
    db_session.commit()

    # First correlation run
    res1 = CorrelationEngine.run_correlation(db_session, target_rule_id="CORR_AUTH_001")
    inc_count1 = db_session.query(SecurityIncident).filter(SecurityIncident.username == user).count()
    assert inc_count1 == 1

    # Second correlation run
    res2 = CorrelationEngine.run_correlation(db_session, target_rule_id="CORR_AUTH_001")
    inc_count2 = db_session.query(SecurityIncident).filter(SecurityIncident.username == user).count()
    assert inc_count2 == 1  # No duplicate created!
    assert res2["incidents_updated"] >= 1


def test_incident_apis_and_status_transitions(db_session):
    """Test GET /api/incidents, GET /api/incidents/{id}, PATCH /api/incidents/{id}/status, GET /api/incidents/statistics."""
    now = datetime.now(timezone.utc)
    inc = SecurityIncident(
        incident_type="possible_account_compromise",
        title="Test Compromise Incident",
        description="Test description",
        severity="high",
        status="new",
        confidence=0.85,
        username="api_user",
        source_ip="192.168.1.200",
        first_seen=now - timedelta(minutes=10),
        last_seen=now,
        event_count=5,
        alert_count=1,
        anomaly_count=0,
        evidence={"test": True},
        correlation_rule_id="CORR_AUTH_001",
        created_at=now,
        updated_at=now,
    )
    db_session.add(inc)
    db_session.commit()
    db_session.refresh(inc)

    # 1. GET /api/incidents
    res_list = client.get("/api/incidents")
    assert res_list.status_code == 200
    assert res_list.json()["total"] >= 1

    # 2. GET /api/incidents/{id}
    res_detail = client.get(f"/api/incidents/{inc.id}")
    assert res_detail.status_code == 200
    data_detail = res_detail.json()
    assert data_detail["id"] == inc.id
    assert "timeline" in data_detail

    # 3. PATCH /api/incidents/{id}/status
    res_patch = client.patch(
        f"/api/incidents/{inc.id}/status",
        json={"status": "acknowledged", "comment": "Investigating incident"},
    )
    assert res_patch.status_code == 200
    assert res_patch.json()["status"] == "acknowledged"

    # 4. GET /api/incidents/statistics
    res_stats = client.get("/api/incidents/statistics")
    assert res_stats.status_code == 200
    assert res_stats.json()["total_incidents"] >= 1
