import os
import sys

# Add backend directory to Python path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend")))

from sqlalchemy.orm import Session
from app.core.database import SessionLocal
from app.models.security_log import SecurityLog
from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.security_alert import SecurityAlert
from app.models.security_incident import SecurityIncident
from app.models.ml_anomaly_result import MLAnomalyResult
from app.models.response_plan import ResponsePlan
from app.models.response_plan_item import ResponsePlanItem
from app.models.response_execution import ResponseExecution
from app.models.response_audit_log import ResponseAuditLog
from app.models.ai_analysis_record import AIAnalysisRecord
from app.models.ai_analysis_feedback import AIAnalysisFeedback


def reset_demo_data():
    """Safely reset demo and test records from local database without affecting production configuration."""
    print("=" * 65)
    print("  AI SOC ASSISTANT — DEMO DATA RESET TOOL")
    print("=" * 65)

    db: Session = SessionLocal()
    try:
        # Delete demo artifacts in safe cascade order
        deleted_feedback = db.query(AIAnalysisFeedback).delete()
        deleted_ai_records = db.query(AIAnalysisRecord).delete()
        deleted_audit = db.query(ResponseAuditLog).delete()
        deleted_executions = db.query(ResponseExecution).delete()
        deleted_plan_items = db.query(ResponsePlanItem).delete()
        deleted_plans = db.query(ResponsePlan).delete()
        deleted_incidents = db.query(SecurityIncident).delete()
        deleted_anomalies = db.query(MLAnomalyResult).delete()
        deleted_alerts = db.query(SecurityAlert).delete()
        deleted_events = db.query(ProcessedSecurityEvent).delete()
        deleted_logs = db.query(SecurityLog).delete()

        db.commit()

        print(f"  [SUCCESS] Purged Demo Data:")
        print(f"    - Logs: {deleted_logs}")
        print(f"    - Events: {deleted_events}")
        print(f"    - Alerts: {deleted_alerts}")
        print(f"    - Incidents: {deleted_incidents}")
        print(f"    - AI Records: {deleted_ai_records}")
        print(f"    - Audit Logs: {deleted_audit}")
        print("=" * 65)
        print("  DEMO DATA RESET COMPLETE")
        print("=" * 65)

    finally:
        db.close()


if __name__ == "__main__":
    reset_demo_data()
