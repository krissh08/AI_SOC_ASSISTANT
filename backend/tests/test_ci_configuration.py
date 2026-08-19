import os
import pytest
from fastapi.testclient import TestClient
from alembic.config import Config
from alembic.script import ScriptDirectory

from app.main import app
from app.core.config import settings

client = TestClient(app)


def test_version_file_resolution():
    """Verify APP_VERSION resolves from single source of truth VERSION file."""
    version_file_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "VERSION"))
    assert os.path.exists(version_file_path)

    with open(version_file_path, "r", encoding="utf-8") as f:
        expected_ver = f.read().strip()

    assert settings.APP_VERSION == expected_ver
    assert settings.APP_VERSION == "1.0.0"


def test_version_api_endpoint():
    """Test GET /api/version and /version REST API endpoints."""
    # 1. Router version endpoint
    res_api = client.get("/api/v1/health/version")
    assert res_api.status_code == 200
    assert res_api.json()["version"] == "1.0.0"
    assert res_api.json()["service"] == "AI SOC Assistant"

    # 2. Root alias version endpoint
    res_root = client.get("/version")
    assert res_root.status_code == 200
    assert res_root.json()["version"] == "1.0.0"


def test_alembic_migration_head_consistency():
    """Verify Alembic migration script history has a single head revision."""
    alembic_ini_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "alembic.ini"))
    assert os.path.exists(alembic_ini_path)

    config = Config(alembic_ini_path)
    script_dir = ScriptDirectory.from_config(config)

    heads = script_dir.get_heads()
    assert len(heads) == 1, f"Expected 1 Alembic head revision, found {len(heads)}: {heads}"
    assert heads[0] == "20260811_015"


def test_release_metadata_consistency():
    """Verify Root API endpoint includes version metadata."""
    res = client.get("/")
    assert res.status_code == 200
    assert res.json()["version"] == "1.0.0"
