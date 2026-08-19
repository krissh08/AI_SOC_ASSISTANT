"""
Database Models Package.
All SQLAlchemy models register under Base.
"""

from app.core.database import Base
from app.models.ingestion_batch import IngestionBatch
from app.models.security_log import SecurityLog
from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.security_alert import SecurityAlert, security_alert_events
from app.models.ml_model import MLModel
from app.models.ml_anomaly_result import MLAnomalyResult
from app.models.security_incident import (
    SecurityIncident,
    security_incident_events,
    security_incident_alerts,
    security_incident_anomalies,
)
from app.models.incident_case import IncidentCase
from app.models.incident_note import IncidentNote
from app.models.investigation_action import InvestigationAction
from app.models.incident_evidence import IncidentEvidence
from app.models.incident_audit_log import IncidentAuditLog
from app.models.llm_analysis import LLMAnalysis
from app.models.knowledge_document import KnowledgeDocument
from app.models.knowledge_chunk import KnowledgeChunk
from app.models.rag_analysis import RAGAnalysis
from app.models.threat_intel_source import ThreatIntelSource
from app.models.threat_indicator import ThreatIndicator
from app.models.threat_intel_observation import ThreatIntelObservation
from app.models.threat_intel_enrichment import ThreatIntelEnrichment
from app.models.response_action import ResponseAction
from app.models.response_plan import ResponsePlan
from app.models.response_plan_item import ResponsePlanItem
from app.models.response_execution import ResponseExecution
from app.models.response_audit_log import ResponseAuditLog
from app.models.response_watchlist import ResponseWatchlist
from app.models.dashboard_report import DashboardReport
from app.models.role import Role, Permission, role_permissions
from app.models.user import User
from app.models.auth_audit_log import AuthenticationAuditLog
from app.models.security_test_run import SecurityTestRun
from app.models.security_finding import SecurityFinding
from app.models.saved_hunt import SavedHunt
from app.models.investigation_session import InvestigationSession
from app.models.investigation_evidence import InvestigationEvidence
from app.models.ai_analysis_record import AIAnalysisRecord
from app.models.ai_analysis_feedback import AIAnalysisFeedback

__all__ = [
    "Base",
    "IngestionBatch",
    "SecurityLog",
    "ProcessedSecurityEvent",
    "SecurityAlert",
    "security_alert_events",
    "MLModel",
    "MLAnomalyResult",
    "SecurityIncident",
    "security_incident_events",
    "security_incident_alerts",
    "security_incident_anomalies",
    "IncidentCase",
    "IncidentNote",
    "InvestigationAction",
    "IncidentEvidence",
    "IncidentAuditLog",
    "LLMAnalysis",
    "KnowledgeDocument",
    "KnowledgeChunk",
    "RAGAnalysis",
    "ThreatIntelSource",
    "ThreatIndicator",
    "ThreatIntelObservation",
    "ThreatIntelEnrichment",
    "ResponseAction",
    "ResponsePlan",
    "ResponsePlanItem",
    "ResponseExecution",
    "ResponseAuditLog",
    "ResponseWatchlist",
    "DashboardReport",
    "Role",
    "Permission",
    "role_permissions",
    "User",
    "AuthenticationAuditLog",
    "SecurityTestRun",
    "SecurityFinding",
    "SavedHunt",
    "InvestigationSession",
    "InvestigationEvidence",
    "AIAnalysisRecord",
    "AIAnalysisFeedback",
]
