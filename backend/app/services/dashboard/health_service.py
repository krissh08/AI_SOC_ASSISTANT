from typing import Dict
from sqlalchemy.orm import Session
from sqlalchemy import text
from app.core.config import settings


class HealthService:
    """Service performing non-destructive health checks across SOC Assistant backend services."""

    @staticmethod
    def check_soc_health(db: Session) -> Dict[str, str]:
        """Perform non-destructive component health check and return status dictionary."""
        db_status = "healthy"
        try:
            db.execute(text("SELECT 1"))
        except Exception:
            db_status = "unhealthy"

        llm_status = "available" if settings.LLM_PROVIDER in {"mock", "openai", "gemini"} else "disabled"
        ti_status = "available" if settings.THREAT_INTEL_ENABLED else "disabled"
        soar_status = "healthy" if settings.SOAR_ENABLED else "disabled"

        return {
            "database": db_status,
            "log_ingestion": db_status,
            "processing": db_status,
            "detection": db_status,
            "ml": db_status,
            "llm": llm_status,
            "rag": db_status,
            "threat_intelligence": ti_status,
            "response_engine": soar_status,
        }
