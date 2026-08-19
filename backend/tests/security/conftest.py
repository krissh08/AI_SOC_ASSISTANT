import pytest
from app.models.user import User
from app.models.role import Role
from app.services.auth.rbac_initializer import seed_rbac_permissions
from app.services.auth.auth_service import AuthService


@pytest.fixture
def viewer_user(db_session):
    seed_rbac_permissions(db_session)
    return AuthService.register_user(
        db=db_session,
        username="fixture_viewer",
        email="viewer@fixture.local",
        password="ViewerPassword123!",
        role_name="viewer",
    )


@pytest.fixture
def analyst_user(db_session):
    seed_rbac_permissions(db_session)
    return AuthService.register_user(
        db=db_session,
        username="fixture_analyst",
        email="analyst@fixture.local",
        password="AnalystPassword123!",
        role_name="analyst",
    )


@pytest.fixture
def senior_analyst_user(db_session):
    seed_rbac_permissions(db_session)
    return AuthService.register_user(
        db=db_session,
        username="fixture_senior",
        email="senior@fixture.local",
        password="SeniorPassword123!",
        role_name="senior_analyst",
    )


@pytest.fixture
def admin_user(db_session):
    seed_rbac_permissions(db_session)
    return AuthService.register_user(
        db=db_session,
        username="fixture_admin",
        email="admin@fixture.local",
        password="AdminPassword123!",
        role_name="admin",
    )
