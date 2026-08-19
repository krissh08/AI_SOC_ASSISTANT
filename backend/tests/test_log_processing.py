from datetime import datetime, timezone, timedelta
from fastapi.testclient import TestClient

from app.main import app
from app.services.log_enrichment import LogEnrichmentService
from app.services.log_features import LogFeatureService

client = TestClient(app)


def test_data_cleaning_and_status_normalization():
    """Test data cleaning helper methods in LogEnrichmentService."""
    assert LogEnrichmentService.clean_string("  Rahul  ") == "Rahul"
    assert LogEnrichmentService.clean_string("   ") is None
    assert LogEnrichmentService.clean_string(None) is None

    assert LogEnrichmentService.clean_status("successful") == "success"
    assert LogEnrichmentService.clean_status("ALLOWED") == "success"
    assert LogEnrichmentService.clean_status("denied") == "failure"
    assert LogEnrichmentService.clean_status("ERROR") == "failure"
    assert LogEnrichmentService.clean_status("pending") == "pending"


def test_event_categorization_taxonomy():
    """Test categorization rules for all required taxonomy categories."""
    cat1, sub1 = LogEnrichmentService.categorize_event("login", "login", "User login ok", "auth", "success")
    assert cat1 == "authentication"
    assert sub1 in {"login", "login_success"}

    cat2, sub2 = LogEnrichmentService.categorize_event("privilege_grant", "grant_role", "Assigned admin role", "iam", "success")
    assert cat2 == "authorization"

    cat3, sub3 = LogEnrichmentService.categorize_event("network_connection", "connect", "Outbound TLS on port 443", "fw", "success")
    assert cat3 == "network"

    cat4, sub4 = LogEnrichmentService.categorize_event("file_access", "read", "Downloaded report.pdf", "fileserver", "success")
    assert cat4 == "file_access"

    cat5, sub5 = LogEnrichmentService.categorize_event("process_started", "exec", "Spawned cmd.exe", "agent", "success")
    assert cat5 == "process"

    cat6, sub6 = LogEnrichmentService.categorize_event("user_created", "create_user", "Created user account", "ad", "success")
    assert cat6 == "account_management"

    cat7, sub7 = LogEnrichmentService.categorize_event("syslog", "audit", "Audit log check", "syslog", "success")
    assert cat7 == "system"

    cat8, sub8 = LogEnrichmentService.categorize_event("unknown_event", "custom_verb", "Strange log message", "custom", "success")
    assert cat8 == "unknown"


def test_action_normalization():
    """Test action string normalization to clean keywords."""
    assert LogEnrichmentService.normalize_action("User Login", None, None) == "login"
    assert LogEnrichmentService.normalize_action("Password Changed", None, None) == "password_change"
    assert LogEnrichmentService.normalize_action("DOWNLOAD", None, None) == "download"


def test_ip_feature_extraction():
    """Test IP address classification (version, private, public, loopback)."""
    ip_priv = LogFeatureService.extract_ip_features("src", "192.168.1.20")
    assert ip_priv["src_version"] == 4
    assert ip_priv["src_type"] == "private"

    ip_pub = LogFeatureService.extract_ip_features("dst", "8.8.8.8")
    assert ip_pub["dst_version"] == 4
    assert ip_pub["dst_type"] == "public"

    ip_loop = LogFeatureService.extract_ip_features("src", "127.0.0.1")
    assert ip_loop["src_type"] == "loopback"

    ip_v6 = LogFeatureService.extract_ip_features("src", "::1")
    assert ip_v6["src_version"] == 6
    assert ip_v6["src_type"] == "loopback"


def test_time_feature_extraction():
    """Test business hours and weekend calculation from timestamp."""
    # Tuesday 14:30 (Business hours)
    dt_business = datetime(2026, 8, 11, 14, 30, tzinfo=timezone.utc)
    t_feat1 = LogFeatureService.extract_time_features(dt_business)
    assert t_feat1["hour"] == 14
    assert t_feat1["is_weekend"] is False
    assert t_feat1["is_business_hours"] is True

    # Tuesday 03:15 (Off business hours)
    dt_night = datetime(2026, 8, 11, 3, 15, tzinfo=timezone.utc)
    t_feat2 = LogFeatureService.extract_time_features(dt_night)
    assert t_feat2["is_business_hours"] is False

    # Saturday 12:00 (Weekend)
    dt_weekend = datetime(2026, 8, 15, 12, 0, tzinfo=timezone.utc)
    t_feat3 = LogFeatureService.extract_time_features(dt_weekend)
    assert t_feat3["is_weekend"] is True
    assert t_feat3["is_business_hours"] is False


def test_privileged_username_detection():
    """Test extraction of privileged username feature."""
    feat1 = LogFeatureService.extract_features(
        timestamp=datetime.now(timezone.utc),
        source_ip="192.168.1.1",
        destination_ip=None,
        username="root",
        hostname="server1",
        device=None,
        event_category="authentication",
        event_subcategory="login",
        normalized_action="login",
        normalized_status="success",
    )
    assert feat1["username_present"] is True
    assert feat1["is_privileged_username"] is True

    feat2 = LogFeatureService.extract_features(
        timestamp=datetime.now(timezone.utc),
        source_ip="192.168.1.1",
        destination_ip=None,
        username="rahul",
        hostname="server1",
        device=None,
        event_category="authentication",
        event_subcategory="login",
        normalized_action="login",
        normalized_status="success",
    )
    assert feat2["is_privileged_username"] is False


def test_single_log_processing_api():
    """Test POST /api/processing/logs/{log_id}."""
    # Ingest a security log first
    ingest_res = client.post(
        "/api/logs",
        json={
            "timestamp": "2026-08-11T14:00:00Z",
            "source": "auth_service",
            "event_type": "login",
            "username": "process_user",
            "source_ip": "192.168.1.100",
            "status": "failed",
            "message": "Invalid password attempt",
        },
    )
    assert ingest_res.status_code == 201
    log_id = ingest_res.json()["log_id"]

    # Process the log
    proc_res = client.post(f"/api/processing/logs/{log_id}")
    assert proc_res.status_code == 200
    event_data = proc_res.json()
    assert event_data["security_log_id"] == log_id
    assert event_data["event_category"] == "authentication"
    assert event_data["normalized_status"] == "failure"
    assert event_data["username"] == "process_user"
    assert "features" in event_data
    assert event_data["features"]["is_failed_event"] is True
    assert event_data["features"]["is_login_event"] is True


def test_duplicate_detection_logic():
    """Test duplicate detection for identical events within 5-minute time window."""
    now_str = "2026-08-11T15:00:00Z"
    payload = {
        "timestamp": now_str,
        "source": "auth_service",
        "event_type": "login",
        "username": "dup_test_user",
        "source_ip": "192.168.1.55",
        "status": "failed",
    }

    # Ingest two identical logs
    res1 = client.post("/api/logs", json=payload)
    log_id_1 = res1.json()["log_id"]

    res2 = client.post("/api/logs", json=payload)
    log_id_2 = res2.json()["log_id"]

    # Process first log -> should be original (not duplicate)
    p_res1 = client.post(f"/api/processing/logs/{log_id_1}")
    event1 = p_res1.json()
    assert event1["is_duplicate"] is False
    assert event1["duplicate_of"] is None

    # Process second log -> should be detected as duplicate of event 1
    p_res2 = client.post(f"/api/processing/logs/{log_id_2}")
    event2 = p_res2.json()
    assert event2["is_duplicate"] is True
    assert event2["duplicate_of"] == event1["id"]


def test_bulk_processing_api():
    """Test POST /api/processing/logs/bulk."""
    # Ingest multiple logs
    client.post("/api/logs", json={"username": "bulk_u1", "event_type": "file_access", "source_ip": "10.0.0.1"})
    client.post("/api/logs", json={"username": "bulk_u2", "event_type": "network_connection", "source_ip": "10.0.0.2"})

    bulk_res = client.post("/api/processing/logs/bulk", json={"limit": 50})
    assert bulk_res.status_code == 200, f"Detail: {bulk_res.json()}"
    data = bulk_res.json()
    assert data["success"] is True
    assert data["processed_records"] >= 2


def test_get_processed_events_and_statistics():
    """Test GET /api/processing/events and GET /api/processing/statistics."""
    # Query events list
    res_events = client.get("/api/processing/events?page=1&page_size=10")
    assert res_events.status_code == 200
    events_data = res_events.json()
    assert "items" in events_data
    assert "total" in events_data

    # Query statistics
    res_stats = client.get("/api/processing/statistics")
    assert res_stats.status_code == 200
    stats_data = res_stats.json()
    assert "total_logs" in stats_data
    assert "processed_events" in stats_data
    assert "categories" in stats_data
    assert "authentication" in stats_data["categories"]


def test_get_processed_event_by_id():
    """Test GET /api/processing/events/{event_id}."""
    # Process a log to guarantee an event exists
    ingest_res = client.post("/api/logs", json={"username": "single_ev_user", "event_type": "login"})
    log_id = ingest_res.json()["log_id"]
    proc_res = client.post(f"/api/processing/logs/{log_id}")
    event_id = proc_res.json()["id"]

    get_res = client.get(f"/api/processing/events/{event_id}")
    assert get_res.status_code == 200
    data = get_res.json()
    assert data["id"] == event_id
    assert data["username"] == "single_ev_user"


def test_get_nonexistent_processed_event_returns_404():
    """Test GET /api/processing/events/{event_id} with invalid ID returns 404."""
    res = client.get("/api/processing/events/999999")
    assert res.status_code == 404
    assert "was not found" in res.json()["detail"]
