from app.core.config import settings


def validate_production_configuration() -> None:
    """Validate startup baseline security requirements when APP_ENV == 'production'.

    Raises:
        ValueError if unsafe configuration settings are detected.
    """
    env = (settings.APP_ENV or "").strip().lower()
    if env != "production":
        return

    # 1. DEBUG must be False in production
    if settings.DEBUG:
        raise ValueError(
            "CRITICAL SECURITY CONFIGURATION ERROR: DEBUG mode cannot be enabled when APP_ENV=production."
        )

    # 2. JWT_SECRET_KEY must not use default or insecure fallback
    default_secret = "soc-assistant-super-secret-jwt-key-2026-change-in-prod"
    if not settings.JWT_SECRET_KEY or settings.JWT_SECRET_KEY.strip() == default_secret or len(settings.JWT_SECRET_KEY) < 32:
        raise ValueError(
            "CRITICAL SECURITY CONFIGURATION ERROR: Insecure or default JWT_SECRET_KEY detected in production environment. Configure a high-entropy JWT secret key."
        )

    # 3. CORS_ALLOWED_ORIGINS must not contain wildcard '*'
    cors = (settings.CORS_ALLOWED_ORIGINS or "").strip()
    if "*" in cors:
        raise ValueError(
            "CRITICAL SECURITY CONFIGURATION ERROR: Wildcard '*' CORS origins are forbidden in production environment."
        )

    # 4. Mandatory Provider API keys if non-mock provider selected
    if settings.LLM_PROVIDER.lower() != "mock" and not settings.LLM_API_KEY:
        raise ValueError(
            f"CRITICAL CONFIGURATION ERROR: LLM_PROVIDER is set to '{settings.LLM_PROVIDER}' but LLM_API_KEY is missing."
        )

    if settings.THREAT_INTEL_ENABLED and settings.THREAT_INTEL_PROVIDER.lower() != "mock" and not settings.THREAT_INTEL_API_KEY:
        raise ValueError(
            f"CRITICAL CONFIGURATION ERROR: THREAT_INTEL_PROVIDER is set to '{settings.THREAT_INTEL_PROVIDER}' but THREAT_INTEL_API_KEY is missing."
        )
