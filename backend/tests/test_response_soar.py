import pytest
from datetime import datetime, timezone, timedelta
from fastapi.testclient import TestClient

from app.main import app
from app.models.security_log import SecurityLog
from app.models.security_incident import SecurityIncident
from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.response_action import ResponseAction
from app.models.response_plan import ResponsePlan
from app.models.response_watchlist import ResponseWatchlist
from app.services.response.action_registry import ACTION_REGISTRY, get_action_handler
from app.services.response.recommendation_validator import RecommendationValidator
from app.services.response.response_service import ResponseService
from app.services.response.executor import ResponseExecutor

client = TestClient(app)


def test_action_registry_allowlist_enforcement():
    """Test action registry allowlist enforcement and parameter validation."""
    # 1. Allowed actions exist in registry
    assert "add_investigation_note" in ACTION_REGISTRY
    assert "mark_incident_priority" in ACTION_REGISTRY
    assert "change_incident_status" in ACTION_REGISTRY
    assert "create_response_task" in ACTION_REGISTRY
    assert "add_ioc_to_watchlist" in ACTION_REGISTRY
    assert "request_manual_review" in ACTION_REGISTRY

    # 2. Unknown or unallowed action raises ValueError
    with pytest.raises(ValueError) as exc:
        get_action_handler("execute_shell_command")
    assert "not in the predefined allowlist" in str(exc.value).lower()

    with pytest.raises(ValueError):
        get_action_handler("disable_account")

    # 3. Parameter validation
    note_handler = get_action_handler("add_investigation_note")
    val_ok, _ = note_handler.validate({"content": "Valid note content"})
    assert val_ok is True

    val_bad, msg = note_handler.validate({"content": ""})
    assert val_bad is False
    assert "content" in msg.lower()


def test_command_injection_payload_rejection():
    """Test recommendation validator rejects forbidden shell/SQL/script payloads."""
    payload_bad = {
        "reason": "Test plan",
        "recommended_actions": [
            {
                "action_type": "add_investigation_note",
                "parameters": {"content": "Normal note; rm -rf /etc"},
                "reason": "Malicious payload attempt",
            }
        ],
    }

    with pytest.raises(ValueError) as exc:
        RecommendationValidator.validate_recommendation_dict(payload_bad)
    assert "forbidden" in str(exc.value).lower() or "violation" in str(exc.value).lower()


def test_response_plan_workflow_and_execution(db_session):
    """Test response plan creation, approval, state enforcement, and execution."""
    now = datetime.now(timezone.utc)
    s_log = SecurityLog(raw_log="Suspicious event", source="firewall", created_at=now)
    db_session.add(s_log)
    db_session.commit()

    ev = ProcessedSecurityEvent(
        security_log_id=s_log.id,
        source_ip="185.220.101.5",
        timestamp=now,
        event_category="network",
        created_at=now,
    )
    db_session.add(ev)
    db_session.commit()

    inc = SecurityIncident(
        incident_type="suspicious_network",
        title="Test SOAR Incident",
        description="SOAR workflow test",
        severity="high",
        status="new",
        confidence=0.85,
        source_ip="185.220.101.5",
        first_seen=now,
        last_seen=now,
        correlation_rule_id="CORR_001",
        events=[ev],
        created_at=now,
        updated_at=now,
    )
    db_session.add(inc)
    db_session.commit()

    # 1. Create Manual Response Plan
    plan = ResponseService.create_manual_plan(
        db_session,
        incident_id=inc.id,
        items_data=[
            {
                "action_type": "add_investigation_note",
                "parameters": {"content": "Initial SOAR note"},
                "reason": "Documenting incident state",
                "sequence": 1,
            },
            {
                "action_type": "add_ioc_to_watchlist",
                "parameters": {"indicator_type": "ipv4", "indicator_value": "185.220.101.5", "reason": "C2 IP"},
                "reason": "Add to watchlist",
                "sequence": 2,
            },
        ],
        reason="Analyst test response plan",
    )
    assert plan.id is not None
    assert plan.status == "pending_approval"
    assert len(plan.items) == 2

    # 2. Verify Execution of Pending Plan is REJECTED
    with pytest.raises(ValueError) as exc:
        ResponseExecutor.execute_plan(db_session, plan.id)
    assert "must be 'approved'" in str(exc.value)

    # 3. Approve Plan
    app_plan = ResponseService.approve_plan(db_session, plan.id, approver_actor="lead_analyst")
    assert app_plan.status == "approved"
    assert app_plan.approved_by == "lead_analyst"

    # 4. Execute Approved Plan
    exec_plan = ResponseService.execute_plan(db_session, plan.id)
    assert exec_plan.status == "completed"

    # 5. Verify Watchlist Table Entry Created
    w_entry = db_session.query(ResponseWatchlist).filter(ResponseWatchlist.indicator_value == "185.220.101.5").first()
    assert w_entry is not None
    assert w_entry.active is True


def test_plan_expiration_handling(db_session):
    """Test that expired response plans are cancelled and cannot be executed."""
    now = datetime.now(timezone.utc)
    inc = SecurityIncident(
        incident_type="test",
        title="Expired Plan Incident",
        description="Testing expiration handling",
        severity="medium",
        status="new",
        confidence=0.5,
        correlation_rule_id="CORR_001",
        first_seen=now,
        last_seen=now,
        created_at=now,
        updated_at=now,
    )
    db_session.add(inc)
    db_session.commit()

    plan = ResponseService.create_manual_plan(
        db_session,
        incident_id=inc.id,
        items_data=[{"action_type": "request_manual_review", "parameters": {"reason": "Review"}, "reason": "Review request"}],
    )
    # Set expires_at to 1 hour in the past
    plan.expires_at = now - timedelta(hours=1)
    db_session.commit()

    # Attempting to approve expired plan raises error
    with pytest.raises(ValueError) as exc:
        ResponseService.approve_plan(db_session, plan.id)
    assert "expired" in str(exc.value).lower()


def test_module_11_rest_apis(db_session):
    """Test Module 11 Response SOAR REST API endpoints."""
    now = datetime.now(timezone.utc)
    inc = SecurityIncident(
        incident_type="test_api",
        title="REST API Test Incident",
        description="Testing REST APIs",
        severity="high",
        status="new",
        confidence=0.9,
        correlation_rule_id="CORR_001",
        first_seen=now,
        last_seen=now,
        created_at=now,
        updated_at=now,
    )
    db_session.add(inc)
    db_session.commit()

    # 1. POST /api/response/incidents/{id}/recommend
    res_rec = client.post(f"/api/response/incidents/{inc.id}/recommend")
    assert res_rec.status_code == 201
    plan_id = res_rec.json()["id"]

    # 2. GET /api/incidents/{id}/response-plans
    res_plans = client.get(f"/api/incidents/{inc.id}/response-plans")
    assert res_plans.status_code == 200
    assert len(res_plans.json()) >= 1

    # 3. POST /api/response/plans/{id}/approve
    res_app = client.post(f"/api/response/plans/{plan_id}/approve", json={"comment": "Approved for testing"})
    assert res_app.status_code == 200
    assert res_app.json()["status"] == "approved"

    # 4. POST /api/response/plans/{id}/execute
    res_exec = client.post(f"/api/response/plans/{plan_id}/execute")
    assert res_exec.status_code == 200
    assert res_exec.json()["status"] == "completed"

    # 5. GET /api/response/plans/{id}/audit
    res_audit = client.get(f"/api/response/plans/{plan_id}/audit")
    assert res_audit.status_code == 200
    assert len(res_audit.json()) >= 1
