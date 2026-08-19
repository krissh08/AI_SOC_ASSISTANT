from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from sqlalchemy import text
import logging

from app.core.database import get_db
from app.core.config import settings

router = APIRouter()
logger = logging.getLogger(__name__)


@router.get("", summary="System Health Overview")
@router.get("/", summary="System Health Overview")
def get_health_overview(db: Session = Depends(get_db)):
    """Return overall platform health status and version information."""
    db_healthy = True
    try:
        db.execute(text("SELECT 1"))
    except Exception as err:
        logger.error(f"Database health check failed: {err}")
        db_healthy = False

    return {
        "status": "healthy" if db_healthy else "degraded",
        "service": settings.PROJECT_NAME,
        "version": settings.APP_VERSION,
        "environment": settings.APP_ENV,
        "database": "healthy" if db_healthy else "unhealthy",
        "llm_provider": settings.LLM_PROVIDER,
        "threat_intel_enabled": settings.THREAT_INTEL_ENABLED,
        "soar_enabled": settings.SOAR_ENABLED,
    }


@router.get("/live", summary="Liveness Probe")
def get_liveness_probe():
    """Liveness probe verifying application process is functioning."""
    return {"status": "healthy", "process": "running"}


@router.get("/ready", summary="Readiness Probe")
def get_readiness_probe(db: Session = Depends(get_db)):
    """Readiness probe checking database connectivity and core dependency readiness."""
    db_healthy = True
    try:
        db.execute(text("SELECT 1"))
    except Exception as err:
        logger.error(f"Readiness probe DB ping failed: {err}")
        db_healthy = False

    if not db_healthy:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"status": "unready", "reason": "Database connection unavailable"},
        )

    return {
        "status": "ready",
        "database": "healthy",
        "llm": "available" if settings.LLM_PROVIDER.lower() in {"mock", "openai", "gemini", "ollama"} else "degraded",
        "threat_intel": "available" if settings.THREAT_INTEL_ENABLED else "disabled",
    }


@router.get("/version", summary="Release Version Information")
def get_application_version():
    """Return single source of truth release version metadata."""
    return {
        "version": settings.APP_VERSION,
        "service": settings.PROJECT_NAME,
        "environment": settings.APP_ENV,
    }
