import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from fastapi.testclient import TestClient

from app.main import app as fastapi_app
from app.core.database import Base, get_db
import app.models  # Register models for metadata creation

# In-memory SQLite database for test suite isolation
TEST_SQLALCHEMY_DATABASE_URL = "sqlite:///:memory:"

test_engine = create_engine(
    TEST_SQLALCHEMY_DATABASE_URL,
    connect_args={"check_same_thread": False},
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)


@pytest.fixture(scope="session", autouse=True)
def setup_test_db():
    """Create all tables in memory before testing starts and drop after completion."""
    Base.metadata.create_all(bind=test_engine)
    yield
    Base.metadata.drop_all(bind=test_engine)


@pytest.fixture(autouse=True)
def db_session_override():
    """Override get_db FastAPI dependency for isolated test transactions."""
    connection = test_engine.connect()
    transaction = connection.begin()
    session = TestingSessionLocal(bind=connection)

    # Use get_db dependency override on FastAPI instance
    fastapi_app.dependency_overrides[get_db] = lambda: session

    yield session

    session.close()
    transaction.rollback()
    connection.close()


@pytest.fixture
def db_session(db_session_override):
    """Alias fixture for active test DB session."""
    return db_session_override


@pytest.fixture
def client():
    """FastAPI TestClient fixture."""
    return TestClient(fastapi_app)
