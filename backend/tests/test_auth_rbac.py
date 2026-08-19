import pytest
from datetime import datetime, timezone, timedelta
from fastapi.testclient import TestClient

from app.main import app
from app.models.user import User
from app.models.role import Role, Permission
from app.models.auth_audit_log import AuthenticationAuditLog

from app.core.security import hash_password, verify_password, validate_password_policy, create_access_token, decode_access_token
from app.services.auth.rbac_initializer import seed_rbac_permissions
from app.services.auth.auth_service import AuthService

client = TestClient(app)


def test_password_security_and_policy():
    """Test password hashing, verification, and length validation."""
    plain_pwd = "SuperSecretPassword123!"
    hashed = hash_password(plain_pwd)

    assert hashed != plain_pwd
    assert verify_password(plain_pwd, hashed) is True
    assert verify_password("WrongPassword123!", hashed) is False

    # Short password policy check
    with pytest.raises(ValueError, match="at least 12 characters"):
        validate_password_policy("short")


def test_rbac_seeding_and_role_matrix(db_session):
    """Test RBAC seeding and role-permission matrices."""
    seed_rbac_permissions(db_session)

    roles = {r.name: r for r in db_session.query(Role).all()}
    assert "admin" in roles
    assert "senior_analyst" in roles
    assert "analyst" in roles
    assert "viewer" in roles

    viewer_perms = {p.name for p in roles["viewer"].permissions}
    analyst_perms = {p.name for p in roles["analyst"].permissions}
    senior_perms = {p.name for p in roles["senior_analyst"].permissions}
    admin_perms = {p.name for p in roles["admin"].permissions}

    # Verify Viewer cannot execute response actions
    assert "response.execute" not in viewer_perms
    assert "users.manage" not in viewer_perms
    assert "dashboard.read" in viewer_perms

    # Verify Analyst can investigate but not execute response actions
    assert "incidents.investigate" in analyst_perms
    assert "response.execute" not in analyst_perms

    # Verify Senior Analyst can execute response actions
    assert "response.execute" in senior_perms
    assert "users.manage" not in senior_perms

    # Verify Admin has all permissions
    assert "users.manage" in admin_perms
    assert "response.execute" in admin_perms


def test_account_lockout_mechanism(db_session):
    """Test failed login attempt counter and temporary account lockout."""
    seed_rbac_permissions(db_session)

    user = AuthService.register_user(
        db=db_session,
        username="lockout_user",
        email="lockout@example.com",
        password="ValidPassword123!",
        role_name="viewer",
    )

    # Fail login 5 times
    for i in range(5):
        try:
            AuthService.authenticate_user(db_session, "lockout_user", "WrongPassword123!")
        except ValueError:
            pass

    # 6th attempt should raise Account Locked error
    with pytest.raises(ValueError, match="temporarily locked"):
        AuthService.authenticate_user(db_session, "lockout_user", "ValidPassword123!")


def test_last_admin_protection(db_session):
    """Test preventing demotion or deactivation of the final active administrator account."""
    seed_rbac_permissions(db_session)

    admin_user = AuthService.register_user(
        db=db_session,
        username="only_admin",
        email="only_admin@example.com",
        password="AdminPassword123!",
        role_name="admin",
    )

    # Attempting to demote the only admin to viewer must fail
    with pytest.raises(ValueError, match="Cannot demote the final active administrator account"):
        AuthService.update_user_role(db_session, admin_user, "viewer", actor=admin_user)

    # Attempting to deactivate the only admin must fail
    with pytest.raises(ValueError, match="Cannot deactivate the final active administrator account"):
        AuthService.update_user_status(db_session, admin_user, False, actor=admin_user)


def test_auth_rest_apis_and_jwt(db_session):
    """Test Authentication and RBAC REST API endpoints."""
    seed_rbac_permissions(db_session)

    # 1. Register User
    reg_payload = {
        "username": "api_user",
        "email": "api_user@example.com",
        "password": "ApiPassword123!",
        "full_name": "API User",
    }
    res_reg = client.post("/api/auth/register", json=reg_payload)
    assert res_reg.status_code == 201
    assert res_reg.json()["role"]["name"] == "viewer"

    # 2. Login User
    login_payload = {
        "username_or_email": "api_user",
        "password": "ApiPassword123!",
    }
    res_login = client.post("/api/auth/login", json=login_payload)
    assert res_login.status_code == 200
    token = res_login.json()["access_token"]
    assert token is not None

    headers = {"Authorization": f"Bearer {token}"}

    # 3. GET /api/auth/me
    res_me = client.get("/api/auth/me", headers=headers)
    assert res_me.status_code == 200
    assert res_me.json()["username"] == "api_user"

    # 4. Viewer trying to access Admin Users endpoint -> 403 Forbidden
    res_users = client.get("/api/users", headers=headers)
    assert res_users.status_code == 403

    # 5. Create Admin User & Login
    admin_user = AuthService.register_user(
        db=db_session,
        username="admin_api_user",
        email="admin_api@example.com",
        password="AdminPassword123!",
        role_name="admin",
    )
    admin_token = AuthService.create_user_token(admin_user)
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    # 6. Admin accessing /api/users -> 200 OK
    res_admin_users = client.get("/api/users", headers=admin_headers)
    assert res_admin_users.status_code == 200
    assert len(res_admin_users.json()) >= 2
