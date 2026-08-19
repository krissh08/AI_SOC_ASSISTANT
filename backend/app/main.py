import time
import uuid
import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse

from app.core.config import settings
from app.core.logging import setup_logging
from app.core.production_checks import validate_production_configuration
from app.services.metrics.metrics_service import metrics_collector
from app.api.v1.router import api_router

from app.core.database import engine, SessionLocal, Base
from app.services.auth.rbac_initializer import seed_rbac_permissions
from app.models.user import User
from app.models.role import Role
from app.core.security import hash_password

# Initialize structured logging
logger = setup_logging(settings.LOG_LEVEL)


def auto_seed_database_and_roles():
    """Ensure database tables, permissions, roles, and default users exist on app startup."""
    db = SessionLocal()
    try:
        Base.metadata.create_all(bind=engine)
        seed_rbac_permissions(db)

        admin_role = db.query(Role).filter(Role.name == "admin").first()
        analyst_role = db.query(Role).filter(Role.name == "analyst").first()

        if admin_role:
            admin_user = db.query(User).filter(User.username == "admin").first()
            if not admin_user:
                admin_user = User(
                    username="admin",
                    email="admin@soc.local",
                    password_hash=hash_password("Admin123!"),
                    role_id=admin_role.id,
                    is_active=True,
                )
                db.add(admin_user)

        if analyst_role:
            analyst_user = db.query(User).filter(User.username == "analyst").first()
            if not analyst_user:
                analyst_user = User(
                    username="analyst",
                    email="analyst@soc.local",
                    password_hash=hash_password("Analyst123!"),
                    role_id=analyst_role.id,
                    is_active=True,
                )
                db.add(analyst_user)

        db.commit()
    except Exception as err:
        logger.warning(f"Auto-seeding database warning: {err}")
    finally:
        db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifecycle context manager for startup validation and shutdown cleanup."""
    # Startup validation
    logger.info(f"Starting {settings.PROJECT_NAME} v{settings.APP_VERSION} (Env: {settings.APP_ENV})")
    validate_production_configuration()
    auto_seed_database_and_roles()

    yield

    # Shutdown cleanup
    logger.info(f"Shutting down {settings.PROJECT_NAME} gracefully...")


app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.APP_VERSION,
    description="Backend Service Engine for AI SOC Assistant",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# Parse CORS Origins
raw_cors = settings.CORS_ALLOWED_ORIGINS or ""
origins = [o.strip() for o in raw_cors.split(",") if o.strip()]
if not origins:
    origins = ["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:3000"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_security_and_tracing_headers(request: Request, call_next):
    """Middleware for Request ID correlation, security headers, and operational metric recording."""
    req_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex
    request.state.request_id = req_id

    start_time = time.time()
    response = await call_next(request)
    duration_sec = time.time() - start_time
    duration_ms = round(duration_sec * 1000, 2)

    # Attach response headers
    response.headers["X-Request-ID"] = req_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

    # Record Prometheus Operational Metric
    path = request.url.path
    metrics_collector.record_http_request(
        method=request.method,
        endpoint=path,
        status_code=response.status_code,
        duration_sec=duration_sec,
    )

    logger.info(
        f"HTTP {request.method} {path} -> {response.status_code} ({duration_ms}ms)",
        extra={
            "request_id": req_id,
            "endpoint": path,
            "method": request.method,
            "status_code": response.status_code,
            "duration_ms": duration_ms,
        },
    )

    return response


# Global Metrics Endpoint
@app.get("/metrics", response_class=PlainTextResponse, tags=["Observability"])
def get_prometheus_metrics():
    """Prometheus operational metrics exposition endpoint."""
    if not settings.METRICS_ENABLED:
        return PlainTextResponse("# Metrics collection is disabled.\n", status_code=status.HTTP_404_NOT_FOUND)
    return metrics_collector.generate_prometheus_metrics()


# Global Root & Health Endpoints
@app.get("/", tags=["Root"])
def root():
    """Root endpoint returning service identity."""
    return {
        "message": f"Welcome to {settings.PROJECT_NAME} API",
        "service": settings.PROJECT_NAME,
        "version": settings.APP_VERSION,
        "environment": settings.APP_ENV,
        "docs_url": "/docs",
    }


@app.get("/health", tags=["Health"])
def health_alias():
    """Root level health check endpoint alias."""
    return {
        "status": "healthy",
        "service": settings.PROJECT_NAME,
        "version": settings.APP_VERSION,
        "database": "configured",
    }


@app.get("/version", tags=["Root"])
def version_root_alias():
    """Root level version endpoint alias."""
    return {
        "version": settings.APP_VERSION,
        "service": settings.PROJECT_NAME,
        "environment": settings.APP_ENV,
    }


# Mount Routers under both /api/v1 and /api for route aliases
app.include_router(api_router, prefix=settings.API_V1_STR)
app.include_router(api_router, prefix="/api")


# Global Exception Handlers
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    """Centralized exception handler returning consistent JSON error structure without leaking stack traces."""
    req_id = getattr(request.state, "request_id", "unknown")
    logger.error(f"Unhandled exception on {request.url.path}: {exc}", exc_info=True, extra={"request_id": req_id})

    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": "Internal Server Error",
            "message": "An unexpected error occurred. Please contact SOC Platform Administrator.",
            "request_id": req_id,
        },
    )
