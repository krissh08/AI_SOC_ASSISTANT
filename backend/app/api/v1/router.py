from fastapi import APIRouter
from app.api.v1.endpoints import (
    health,
    logs,
    ingestion,
    processing,
    detection,
    alerts,
    ml_detection,
    correlation,
    incidents,
    cases,
    llm_analysis,
    knowledge,
    rag_analysis,
    threat_intel,
    response,
    dashboard,
    auth,
    users,
    roles,
    security_testing,
    threat_hunting,
    analytics,
    ai_intelligence,
    system_status,
)

api_router = APIRouter()
api_router.include_router(health.router, prefix="/health", tags=["Health"])
api_router.include_router(system_status.router, prefix="/system", tags=["System Status"])
api_router.include_router(auth.router, prefix="/auth", tags=["Authentication & Session"])
api_router.include_router(users.router, prefix="/users", tags=["User Account Management"])
api_router.include_router(roles.router, prefix="/roles", tags=["Roles & RBAC Permissions"])
api_router.include_router(security_testing.router, prefix="/security-tests", tags=["Automated Security Testing"])
api_router.include_router(threat_hunting.router, prefix="/threat-hunting", tags=["Threat Hunting Workspace"])
api_router.include_router(analytics.router, prefix="/analytics", tags=["Advanced SOC Analytics & Executive Intelligence"])
api_router.include_router(ai_intelligence.router, prefix="/ai", tags=["Advanced AI Security Intelligence & Automated Assistance"])
api_router.include_router(logs.router, prefix="/logs", tags=["Security Logs Ingestion"])
api_router.include_router(ingestion.router, prefix="/ingestion", tags=["Ingestion Batches"])
api_router.include_router(processing.router, prefix="/processing", tags=["Log Processing & Events"])
api_router.include_router(detection.router, prefix="/detection", tags=["Threat Detection Engine"])
api_router.include_router(alerts.router, prefix="/alerts", tags=["Security Alerts Management"])
api_router.include_router(ml_detection.router, prefix="/ml", tags=["ML Anomaly Detection"])
api_router.include_router(correlation.router, prefix="/correlation", tags=["Event Correlation Engine"])
api_router.include_router(incidents.router, prefix="/incidents", tags=["Security Incidents Management"])
api_router.include_router(cases.router, prefix="/cases", tags=["Investigation Cases"])
api_router.include_router(llm_analysis.router, prefix="/llm", tags=["LLM Security Analysis"])
api_router.include_router(knowledge.router, prefix="/knowledge", tags=["Knowledge Base Management"])
api_router.include_router(rag_analysis.router, prefix="/rag", tags=["RAG Security Analysis"])
api_router.include_router(threat_intel.router, prefix="/threat-intel", tags=["Threat Intelligence Engine"])
api_router.include_router(response.router, prefix="/response", tags=["AI-Assisted Incident Response & SOAR"])
api_router.include_router(dashboard.router, prefix="/dashboard", tags=["SOC Dashboard & Analytics"])
