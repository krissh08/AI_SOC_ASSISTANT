import io
import pytest
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_single_json_log_ingestion():
    """Test POST /api/logs with a single valid JSON log."""
    payload = {
        "timestamp": "2026-08-09T10:32:14Z",
        "source": "authentication_server",
        "event_type": "login",
        "username": "rahul",
        "source_ip": "192.168.1.20",
        "hostname": "server01",
        "action": "login",
        "status": "failed",
        "message": "Invalid password",
        "metadata": {"attempt_count": 3},
    }

    response = client.post("/api/logs", json=payload)
    assert response.status_code == 201
    data = response.json()
    assert data["success"] is True
    assert "log_id" in data
    log_id = data["log_id"]

    # Verify log retrieval by ID: GET /api/logs/{id}
    get_res = client.get(f"/api/logs/{log_id}")
    assert get_res.status_code == 200
    log_data = get_res.json()
    assert log_data["id"] == log_id
    assert log_data["username"] == "rahul"
    assert log_data["source_ip"] == "192.168.1.20"
    assert log_data["event_type"] == "login"
    assert log_data["status"] == "failed"


def test_single_json_log_invalid_ip():
    """Test POST /api/logs with an invalid IP address format."""
    payload = {
        "timestamp": "2026-08-09T10:32:14Z",
        "username": "rahul",
        "source_ip": "999.999.999.999",  # Invalid IP
    }

    response = client.post("/api/logs", json=payload)
    assert response.status_code == 422
    assert "Invalid IP address format" in response.json()["detail"]


def test_bulk_json_ingestion():
    """Test POST /api/logs/bulk with valid and invalid records."""
    payload = {
        "logs": [
            {
                "timestamp": "2026-08-09T10:30:00Z",
                "event_type": "login",
                "username": "rahul",
                "source_ip": "192.168.1.20",
                "status": "failed",
            },
            {
                "timestamp": "2026-08-09T10:31:00Z",
                "event_type": "login",
                "username": "rahul",
                "source_ip": "192.168.1.20",
                "status": "success",
            },
            {
                "timestamp": "2026-08-09T10:32:00Z",
                "username": "bad_user",
                "source_ip": "invalid-ip-string",  # Will fail validation
            },
        ]
    }

    response = client.post("/api/logs/bulk", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["total_records"] == 3
    assert data["successful_records"] == 2
    assert data["failed_records"] == 1
    assert len(data["errors"]) == 1


def test_empty_bulk_ingestion():
    """Test POST /api/logs/bulk with an empty log list."""
    response = client.post("/api/logs/bulk", json={"logs": []})
    assert response.status_code == 200
    data = response.json()
    assert data["total_records"] == 0
    assert data["successful_records"] == 0


def test_csv_file_upload_ingestion():
    """Test POST /api/logs/upload with CSV content."""
    csv_content = (
        "timestamp,username,source_ip,event_type,status,message\n"
        "2026-08-09T12:00:00Z,test_user_csv,10.0.0.15,login,success,Login OK\n"
        "2026-08-09T12:05:00Z,test_user_csv,10.0.0.15,logout,success,Logout OK\n"
    )
    files = {"file": ("test_logs.csv", io.BytesIO(csv_content.encode("utf-8")), "text/csv")}

    response = client.post("/api/logs/upload", files=files)
    assert response.status_code == 200
    data = response.json()
    assert data["success"] is True
    assert data["file_format"] == "csv"
    assert data["total_records"] == 2
    assert data["successful_records"] == 2
    assert data["failed_records"] == 0
    assert data["status"] == "completed"


def test_json_file_upload_ingestion():
    """Test POST /api/logs/upload with JSON array file."""
    json_content = (
        '[\n'
        '  {"timestamp": "2026-08-09T13:00:00Z", "event_type": "file_access", "username": "priya", "source_ip": "192.168.1.55"},\n'
        '  {"timestamp": "2026-08-09T13:05:00Z", "event_type": "privilege_change", "username": "priya", "source_ip": "192.168.1.55"}\n'
        ']'
    )
    files = {"file": ("security_logs.json", io.BytesIO(json_content.encode("utf-8")), "application/json")}

    response = client.post("/api/logs/upload", files=files)
    assert response.status_code == 200
    data = response.json()
    assert data["success"] is True
    assert data["file_format"] == "json"
    assert data["total_records"] == 2
    assert data["successful_records"] == 2


def test_text_file_upload_ingestion():
    """Test POST /api/logs/upload with plain text log lines."""
    txt_content = (
        "2026-08-09 10:30:12 Failed login for user rahul from 192.168.1.20\n"
        "2026-08-09 10:31:05 Successful login for user rahul from 192.168.1.20\n"
    )
    files = {"file": ("security.txt", io.BytesIO(txt_content.encode("utf-8")), "text/plain")}

    response = client.post("/api/logs/upload", files=files)
    assert response.status_code == 200
    data = response.json()
    assert data["success"] is True
    assert data["file_format"] == "txt"
    assert data["total_records"] == 2
    assert data["successful_records"] == 2


def test_file_security_forbidden_extension():
    """Test uploading forbidden executable file extension (.exe)."""
    files = {"file": ("malicious.exe", io.BytesIO(b"binary data"), "application/octet-stream")}
    response = client.post("/api/logs/upload", files=files)
    assert response.status_code == 400
    assert "forbidden" in response.json()["detail"].lower()


def test_file_security_empty_file():
    """Test uploading an empty file."""
    files = {"file": ("empty.csv", io.BytesIO(b""), "text/csv")}
    response = client.post("/api/logs/upload", files=files)
    assert response.status_code == 400
    assert "empty" in response.json()["detail"].lower()


def test_log_filtering_and_pagination():
    """Test GET /api/logs with filtering parameters and pagination."""
    # Seed specific test log records
    client.post("/api/logs", json={"username": "filter_user_1", "event_type": "special_event", "status": "failed", "source_ip": "10.99.0.1"})
    client.post("/api/logs", json={"username": "filter_user_2", "event_type": "special_event", "status": "success", "source_ip": "10.99.0.2"})

    # Query with event_type filter
    res1 = client.get("/api/logs?event_type=special_event")
    assert res1.status_code == 200
    data1 = res1.json()
    assert data1["total"] >= 2

    # Query with username filter
    res2 = client.get("/api/logs?username=filter_user_1")
    assert res2.status_code == 200
    data2 = res2.json()
    assert data2["total"] == 1
    assert data2["items"][0]["username"] == "filter_user_1"

    # Query with status filter
    res3 = client.get("/api/logs?event_type=special_event&status=failed")
    assert res3.status_code == 200
    data3 = res3.json()
    assert data3["total"] == 1
    assert data3["items"][0]["status"] == "failed"

    # Test pagination parameters
    res_page = client.get("/api/logs?page=1&page_size=1")
    assert res_page.status_code == 200
    data_page = res_page.json()
    assert data_page["page"] == 1
    assert data_page["page_size"] == 1
    assert len(data_page["items"]) == 1


def test_ingestion_batches_api():
    """Test GET /api/ingestion/batches and GET /api/ingestion/batches/{batch_id}."""
    # Perform a file upload first to generate a batch record
    csv_content = "timestamp,username,source_ip\n2026-08-09T10:00:00Z,batch_test_user,10.0.0.1\n"
    upload_res = client.post(
        "/api/logs/upload",
        files={"file": ("batch_test.csv", io.BytesIO(csv_content.encode("utf-8")), "text/csv")},
    )
    assert upload_res.status_code == 200
    created_batch_id = upload_res.json()["batch_id"]

    res_list = client.get("/api/ingestion/batches")
    assert res_list.status_code == 200
    batches = res_list.json()
    assert isinstance(batches, list)
    assert len(batches) > 0

    res_detail = client.get(f"/api/ingestion/batches/{created_batch_id}")
    assert res_detail.status_code == 200
    detail = res_detail.json()
    assert detail["id"] == created_batch_id


def test_get_nonexistent_log_returns_404():
    """Test GET /api/logs/{log_id} with non-existent ID returns 404."""
    res = client.get("/api/logs/9999999")
    assert res.status_code == 404
    assert "was not found" in res.json()["detail"]
