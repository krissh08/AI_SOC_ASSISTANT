import os
from typing import Optional
from pydantic_settings import BaseSettings, SettingsConfigDict


def get_version() -> str:
    """Read version string from root VERSION file or fallback to '1.0.0'."""
    version_file_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "VERSION"))
    if os.path.exists(version_file_path):
        try:
            with open(version_file_path, "r", encoding="utf-8") as f:
                ver = f.read().strip()
                if ver:
                    return ver
        except Exception:
            pass
    return "1.0.0"


def get_default_db_url() -> str:
    """Resolve absolute database file path to prevent working-directory mismatches."""
    backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    db_path = os.path.join(backend_dir, "soc_assistant.db").replace("\\", "/")
    return f"sqlite:///{db_path}"


class Settings(BaseSettings):
    """Application Settings including Database, LLM Provider, RAG Embedding, Threat Intel, and SOAR configuration."""

    PROJECT_NAME: str = "AI SOC Assistant"
    API_V1_STR: str = "/api/v1"

    # Environment & Deployment (Module 15 & 16)
    APP_ENV: str = "development"  # "development", "test", "production"
    DEBUG: bool = False
    APP_VERSION: str = get_version()
    LOG_LEVEL: str = "INFO"
    METRICS_ENABLED: bool = True

    # Database
    DATABASE_URL: str = get_default_db_url()
    DB_POOL_SIZE: int = 10
    DB_MAX_OVERFLOW: int = 20

    # LLM Settings (Module 8)
    LLM_PROVIDER: str = "mock"  # "mock", "openai", "gemini", "ollama"
    LLM_API_KEY: Optional[str] = ""
    LLM_MODEL: str = "gpt-4o-mini"
    LLM_BASE_URL: str = "https://api.openai.com/v1"
    LLM_TIMEOUT_SECONDS: int = 60
    LLM_MAX_TOKENS: int = 2000
    LLM_MAX_EVENTS: int = 50
    LLM_MAX_CONTEXT_CHARS: int = 15000

    # RAG & Embedding Settings (Module 9)
    EMBEDDING_PROVIDER: str = "mock"  # "mock", "openai", "sentence_transformers"
    EMBEDDING_MODEL: str = "text-embedding-3-small"
    EMBEDDING_API_KEY: Optional[str] = ""
    EMBEDDING_DIMENSION: int = 384
    RAG_TOP_K: int = 5
    RAG_MIN_SIMILARITY: float = 0.50
    RAG_CHUNK_SIZE: int = 800
    RAG_CHUNK_OVERLAP: int = 100
    RAG_MAX_CONTEXT_CHARS: int = 12000

    # Threat Intelligence Settings (Module 10)
    THREAT_INTEL_ENABLED: bool = True
    THREAT_INTEL_PROVIDER: str = "mock"  # "mock", "virustotal", "otx"
    THREAT_INTEL_API_KEY: Optional[str] = ""
    THREAT_INTEL_TIMEOUT_SECONDS: int = 10
    THREAT_INTEL_CACHE_TTL_SECONDS: int = 3600
    THREAT_INTEL_MAX_LOOKUPS_PER_REQUEST: int = 50

    # Response & SOAR Settings (Module 11)
    SOAR_ENABLED: bool = True
    SOAR_AUTO_EXPIRATION_HOURS: int = 24
    SOAR_STOP_ON_FAILURE: bool = True

    # Auth & Security Settings (Module 13)
    JWT_SECRET_KEY: str = "soc-assistant-super-secret-jwt-key-2026-change-in-prod"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 120
    AUTH_MAX_FAILED_LOGIN_ATTEMPTS: int = 5
    AUTH_LOCKOUT_MINUTES: int = 15
    PASSWORD_MIN_LENGTH: int = 12
    CORS_ALLOWED_ORIGINS: str = "http://localhost:5173,http://localhost:3000,http://127.0.0.1:5173"

    # Security Testing Settings (Module 14)
    SECURITY_TESTING_ENABLED: bool = True
    SECURITY_TEST_ENVIRONMENT: str = "test"

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")


settings = Settings()
