from datetime import datetime, timezone, timedelta
from fastapi.testclient import TestClient

from app.main import app
from app.models.processed_security_event import ProcessedSecurityEvent
from app.services.detection_engine import DetectionEngine
from app.services.rule_registry import rule_registry
from app.services.rules.brute_force_rule import BruteForceRule

client = TestClient(app)


def test_brute_force_rule_trigger_and_boundary(db_session):
    """
    Test BRUTE_FORCE_001 rule:
    5 failed logins within 5 minutes -> 1 alert generated.
    4 failed logins -> 0 alerts generated.
    """
    rule = BruteForceRule(threshold=5, window_minutes=5)
    now = datetime.now(timezone.utc)

    # 1. Below threshold: 4 failed events
    events_below = []
    for i in range(4):
        ev = ProcessedSecurityEvent(
            security_log_id=i + 1,
            timestamp=now + timedelta(seconds=i * 30),
            event_category="authentication",
            event_subcategory="login_failure",
            normalized_action="login",
            normalized_status="failure",
            username="test_user",
            source_ip="192.168.1.10",
            processing_status="processed",
            features={"is_failed_event": True, "is_login_event": True},
        )
        db_session.add(ev)
        events_below.append(ev)
    db_session.commit()

    results_below = rule.evaluate(events_below)
    assert len(results_below) == 0

    # 2. Add 5th failed event -> meets threshold 5
    ev_5 = ProcessedSecurityEvent(
        security_log_id=5,
        timestamp=now + timedelta(seconds=120),
        event_category="authentication",
        event_subcategory="login_failure",
        normalized_action="login",
        normalized_status="failure",
        username="test_user",
        source_ip="192.168.1.10",
        processing_status="processed",
        features={"is_failed_event": True, "is_login_event": True},
    )
    db_session.add(ev_5)
    db_session.commit()

    all_events = events_below + [ev_5]
    results_triggered = rule.evaluate(all_events)
    assert len(results_triggered) == 1
    assert results_triggered[0].rule_id == "BRUTE_FORCE_001"
    assert results_triggered[0].severity == "high"
    assert results_triggered[0].event_count == 5


def test_suspicious_login_sequence_rule(db_session):
    """Test AUTH_SEQUENCE_001 rule: 3 failed logins followed by a success."""
    now = datetime.now(timezone.utc)
    events = []

    # 3 failures
    for i in range(3):
        ev = ProcessedSecurityEvent(
            security_log_id=i + 10,
            timestamp=now + timedelta(minutes=i),
            event_category="authentication",
            normalized_status="failure",
            username="seq_user",
            source_ip="10.0.0.5",
            processing_status="processed",
            features={"is_authentication_event": True},
        )
        db_session.add(ev)
        events.append(ev)

    # 1 success
    ev_succ = ProcessedSecurityEvent(
        security_log_id=14,
        timestamp=now + timedelta(minutes=4),
        event_category="authentication",
        normalized_status="success",
        username="seq_user",
        source_ip="10.0.0.5",
        processing_status="processed",
        features={"is_authentication_event": True},
    )
    db_session.add(ev_succ)
    events.append(ev_succ)
    db_session.commit()

    rule = rule_registry.get_rule("AUTH_SEQUENCE_001")
    results = rule.evaluate(events)
    assert len(results) == 1
    assert results[0].rule_id == "AUTH_SEQUENCE_001"
    assert "credential attack" in results[0].description.lower()


def test_privilege_escalation_rule(db_session):
    """Test PRIV_ESC_001 rule: Non-privileged user performing privilege grant."""
    ev = ProcessedSecurityEvent(
        security_log_id=20,
        timestamp=datetime.now(timezone.utc),
        event_category="authorization",
        normalized_action="privilege_grant",
        normalized_status="success",
        username="john_doe",
        source_ip="192.168.1.50",
        processing_status="processed",
        features={"is_privileged_username": False, "is_privileged_action": True},
    )
    db_session.add(ev)
    db_session.commit()

    rule = rule_registry.get_rule("PRIV_ESC_001")
    results = rule.evaluate([ev])
    assert len(results) == 1
    assert results[0].rule_id == "PRIV_ESC_001"
    assert results[0].severity == "high"


def test_unusual_access_time_rule(db_session):
    """Test ACCESS_TIME_001 rule: Sensitive action outside business hours."""
    ev = ProcessedSecurityEvent(
        security_log_id=30,
        timestamp=datetime.now(timezone.utc),
        event_category="file_access",
        normalized_action="file_download",
        normalized_status="success",
        username="night_worker",
        source_ip="192.168.1.88",
        processing_status="processed",
        features={"is_business_hours": False, "is_weekend": False, "hour": 3, "day_of_week": "Tuesday"},
    )
    db_session.add(ev)
    db_session.commit()

    rule = rule_registry.get_rule("ACCESS_TIME_001")
    results = rule.evaluate([ev])
    assert len(results) == 1
    assert results[0].rule_id == "ACCESS_TIME_001"


def test_alert_deduplication_engine(db_session):
    """Test that running detection twice on identical events updates existing alert instead of creating duplicate explosions."""
    now = datetime.now(timezone.utc)
    events = []

    for i in range(5):
        ev = ProcessedSecurityEvent(
            security_log_id=100 + i,
            timestamp=now + timedelta(seconds=i * 20),
            event_category="authentication",
            normalized_status="failure",
            username="dedup_user",
            source_ip="172.16.0.4",
            processing_status="processed",
            features={"is_failed_event": True, "is_login_event": True},
        )
        db_session.add(ev)
        events.append(ev)
    db_session.commit()

    # 1. Run detection first time -> 1 alert created
    run1 = DetectionEngine.run_detection(db_session, events=events, rule_id="BRUTE_FORCE_001")
    assert run1["alerts_created"] == 1
    assert run1["alerts_updated"] == 0

    # 2. Run detection second time -> 0 alerts created, 1 alert updated
    run2 = DetectionEngine.run_detection(db_session, events=events, rule_id="BRUTE_FORCE_001")
    assert run2["alerts_created"] == 0
    assert run2["alerts_updated"] == 1


def test_alert_status_lifecycle_and_api(db_session):
    """Test alert query, status transitions, and invalid status validation via API."""
    # First create an alert
    now = datetime.now(timezone.utc)
    events = []
    for i in range(5):
        ev = ProcessedSecurityEvent(
            security_log_id=200 + i,
            timestamp=now + timedelta(seconds=i * 20),
            event_category="authentication",
            normalized_status="failure",
            username="lifecycle_user",
            source_ip="172.16.0.99",
            processing_status="processed",
            features={"is_failed_event": True, "is_login_event": True},
        )
        db_session.add(ev)
        events.append(ev)
    db_session.commit()

    DetectionEngine.run_detection(db_session, events=events, rule_id="BRUTE_FORCE_001")

    # Query GET /api/alerts
    res_list = client.get("/api/alerts")
    assert res_list.status_code == 200
    alerts_data = res_list.json()
    assert alerts_data["total"] >= 1
    alert_id = alerts_data["items"][0]["id"]

    # PATCH /api/alerts/{id}/status -> acknowledged
    res_ack = client.patch(f"/api/alerts/{alert_id}/status", json={"status": "acknowledged"})
    assert res_ack.status_code == 200
    assert res_ack.json()["status"] == "acknowledged"

    # PATCH /api/alerts/{id}/status -> resolved
    res_res = client.patch(f"/api/alerts/{alert_id}/status", json={"status": "resolved"})
    assert res_res.status_code == 200
    assert res_res.json()["status"] == "resolved"

    # PATCH with invalid status -> 400
    res_invalid = client.patch(f"/api/alerts/{alert_id}/status", json={"status": "invalid_status"})
    assert res_invalid.status_code == 400
    assert "Invalid status" in res_invalid.json()["detail"]


def test_detection_rules_and_statistics_apis():
    """Test GET /api/detection/rules and GET /api/alerts/statistics endpoints."""
    res_rules = client.get("/api/detection/rules")
    assert res_rules.status_code == 200
    rules_data = res_rules.json()
    assert len(rules_data) >= 7

    res_stats = client.get("/api/alerts/statistics")
    assert res_stats.status_code == 200
    stats_data = res_stats.json()
    assert "total_alerts" in stats_data
    assert "by_severity" in stats_data
