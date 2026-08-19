from datetime import datetime, timezone, timedelta
from fastapi.testclient import TestClient

from app.main import app
from app.models.security_incident import SecurityIncident
from app.models.processed_security_event import ProcessedSecurityEvent
from app.services.investigation.case_service import CaseService
from app.services.investigation.investigation_service import InvestigationService
from app.services.investigation.resolution_service import ResolutionService

client = TestClient(app)


def test_case_creation_and_duplicate_prevention(db_session):
    """Test case creation with unique CASE-2026-XXXXXX numbers and 1 case per incident enforcement."""
    now = datetime.now(timezone.utc)
    inc = SecurityIncident(
        incident_type="possible_account_compromise",
        title="Account Compromise Incident",
        description="Brute force followed by login success",
        severity="high",
        status="new",
        confidence=0.85,
        username="case_user",
        first_seen=now - timedelta(minutes=10),
        last_seen=now,
        correlation_rule_id="CORR_AUTH_001",
        created_at=now,
        updated_at=now,
    )
    db_session.add(inc)
    db_session.commit()

    # 1. Create case
    case = CaseService.create_case_for_incident(db_session, inc.id, opened_by="analyst_001")
    assert case is not None
    assert case.case_number.startswith("CASE-")
    assert case.incident_id == inc.id

    # 2. Duplicate case creation should fail
    try:
        CaseService.create_case_for_incident(db_session, inc.id, opened_by="analyst_002")
        assert False, "Should have raised ValueError for duplicate case"
    except ValueError as err:
        assert "already exists" in str(err)


def test_assignment_priority_and_notes(db_session):
    """Test assignment, priority validation, notes addition, and audit log generation."""
    now = datetime.now(timezone.utc)
    inc = SecurityIncident(
        incident_type="suspicious_file_activity",
        title="Suspicious File Activity Incident",
        description="Privilege change followed by high file operations",
        severity="medium",
        status="new",
        confidence=0.80,
        first_seen=now,
        last_seen=now,
        correlation_rule_id="CORR_PRIV_002",
        created_at=now,
        updated_at=now,
    )
    db_session.add(inc)
    db_session.commit()

    # 1. Update Assignment
    updated_inc = InvestigationService.update_assignment(db_session, inc.id, "analyst_002", actor="lead_analyst")
    assert updated_inc.assigned_to == "analyst_002"

    # 2. Update Priority
    updated_prio = InvestigationService.update_priority(db_session, inc.id, "urgent", actor="lead_analyst")
    assert updated_prio.priority == "urgent"

    # 3. Add Note
    note = InvestigationService.add_note(db_session, inc.id, "User activity matches backup routine.", note_type="analysis", author="analyst_002")
    assert note.content == "User activity matches backup routine."
    assert note.note_type == "analysis"

    # 4. Check Audit Log records
    audit_actions = [log.action for log in inc.audit_logs]
    assert "incident_assigned" in audit_actions
    assert "priority_changed" in audit_actions
    assert "note_added" in audit_actions


def test_evidence_validation_and_actions(db_session):
    """Test evidence target reference ID validation and recording investigation actions."""
    now = datetime.now(timezone.utc)
    ev = ProcessedSecurityEvent(
        security_log_id=1200,
        timestamp=now,
        event_category="authentication",
        normalized_status="failure",
        processing_status="processed",
    )
    inc = SecurityIncident(
        incident_type="possible_brute_force",
        title="Brute Force Incident",
        description="Repeated failed logins",
        severity="medium",
        status="new",
        confidence=0.75,
        first_seen=now,
        last_seen=now,
        correlation_rule_id="CORR_AUTH_001",
        created_at=now,
        updated_at=now,
    )
    db_session.add(ev)
    db_session.add(inc)
    db_session.commit()

    # 1. Record Action
    act = InvestigationService.record_action(db_session, inc.id, "reviewed_logs", "Reviewed 5 authentication logs", result="Consistent with scan")
    assert act.action_type == "reviewed_logs"

    # 2. Add Valid Evidence Reference
    ev_ref = InvestigationService.add_evidence(db_session, inc.id, "processed_event", "Linked failed login event", reference_id=ev.id, importance="key")
    assert ev_ref.reference_id == ev.id

    # 3. Add Invalid Evidence Reference ID should raise ValueError
    try:
        InvestigationService.add_evidence(db_session, inc.id, "processed_event", "Invalid reference", reference_id=99999)
        assert False, "Should raise ValueError for nonexistent reference"
    except ValueError as err:
        assert "does not exist" in str(err)


def test_resolution_and_false_positive_workflow(db_session):
    """Test resolution submission and false positive workflow."""
    now = datetime.now(timezone.utc)
    inc = SecurityIncident(
        incident_type="suspicious_access",
        title="Admin Activity Incident",
        description="Off-hours admin action",
        severity="high",
        status="investigating",
        confidence=0.85,
        first_seen=now,
        last_seen=now,
        correlation_rule_id="CORR_ADMIN_001",
        created_at=now,
        updated_at=now,
    )
    db_session.add(inc)
    db_session.commit()

    # Submit false positive resolution
    resolved = ResolutionService.resolve_incident(
        db_session,
        inc.id,
        resolution_type="false_positive",
        resolution_summary="Activity was confirmed as scheduled IT maintenance window.",
        actor="analyst_001",
    )
    assert resolved.status == "false_positive"
    assert resolved.resolution_type == "false_positive"
    assert resolved.resolved_at is not None


def test_module_7_rest_apis(db_session):
    """Test Module 7 REST API endpoints."""
    now = datetime.now(timezone.utc)
    inc = SecurityIncident(
        incident_type="multi_stage_security_event",
        title="Multi-Stage Attack Incident",
        description="Complex attack sequence",
        severity="critical",
        status="new",
        confidence=0.95,
        first_seen=now - timedelta(minutes=20),
        last_seen=now,
        correlation_rule_id="CORR_MULTI_001",
        created_at=now,
        updated_at=now,
    )
    db_session.add(inc)
    db_session.commit()

    # 1. POST /api/incidents/{id}/case
    res_case = client.post(f"/api/incidents/{inc.id}/case")
    assert res_case.status_code == 201
    case_data = res_case.json()
    case_num = case_data["case_number"]

    # 2. GET /api/cases/{case_number}
    res_case_view = client.get(f"/api/cases/{case_num}")
    assert res_case_view.status_code == 200
    assert res_case_view.json()["case"]["case_number"] == case_num

    # 3. PATCH /api/incidents/{id}/assignment
    res_assign = client.patch(f"/api/incidents/{inc.id}/assignment", json={"assigned_to": "analyst_003"})
    assert res_assign.status_code == 200
    assert res_assign.json()["assigned_to"] == "analyst_003"

    # 4. POST /api/incidents/{id}/notes
    res_note = client.post(f"/api/incidents/{inc.id}/notes", json={"content": "Beginning forensic investigation", "note_type": "analysis"})
    assert res_note.status_code == 201

    # 5. GET /api/incidents/{id}/timeline
    res_timeline = client.get(f"/api/incidents/{inc.id}/timeline")
    assert res_timeline.status_code == 200
    assert len(res_timeline.json()) >= 1

    # 6. GET /api/incidents/{id}/summary
    res_sum = client.get(f"/api/incidents/{inc.id}/summary")
    assert res_sum.status_code == 200
    assert res_sum.json()["case_number"] == case_num
