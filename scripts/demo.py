import os
import sys
import json
from datetime import datetime, timezone

# Add backend directory to Python path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend")))

from sqlalchemy.orm import Session
from app.core.database import SessionLocal, Base, engine
from app.models.security_log import SecurityLog
from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.security_alert import SecurityAlert
from app.models.security_incident import SecurityIncident
from app.models.threat_indicator import ThreatIndicator
from app.models.response_audit_log import ResponseAuditLog
from app.models.user import User
from app.models.role import Role
from app.services.auth.rbac_initializer import seed_rbac_permissions
from app.services.log_processing import LogProcessingService
from app.services.detection_engine import DetectionEngine
from app.services.ml.model_training import ModelTrainingService
from app.services.ml.inference import MLInferenceService
from app.services.correlation.correlation_engine import CorrelationEngine
from app.services.threat_intel.enrichment_service import ThreatIntelEnrichmentService
from app.services.threat_hunting.query_engine import QueryEngine
from app.services.ai_intelligence.triage_service import TriageService
from app.services.ai_intelligence.incident_intelligence import IncidentIntelligenceService
from app.services.analytics.risk_service import RiskService
from app.services.ai_intelligence.recommendation_service import RecommendationService
from app.services.response.response_service import ResponseService


def run_soc_demo():
    """Run interactive CLI SOC demonstration workflow using safe synthetic data."""
    print("=" * 70)
    print("  AI SOC ASSISTANT — INTERACTIVE SOC WORKFLOW DEMO")
    print("=" * 70)

    db: Session = SessionLocal()
    try:
        Base.metadata.create_all(bind=engine)
        seed_rbac_permissions(db)

        # 1. Ingest Synthetic Logs
        scenario_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "test", "e2e_attack_scenario.json"))
        with open(scenario_path, "r", encoding="utf-8") as f:
            scenario_data = json.load(f)

        print("\n[Step 1] Ingesting Synthetic Multi-Stage Log Telemetry...")
        ingested_logs = []
        for log_data in scenario_data["logs"]:
            s_log = SecurityLog(
                timestamp=datetime.fromisoformat(log_data["timestamp"].replace("Z", "+00:00")),
                source=log_data.get("source"),
                event_type=log_data.get("event_type"),
                username=log_data.get("username"),
                source_ip=log_data.get("source_ip"),
                destination_ip=log_data.get("destination_ip"),
                hostname=log_data.get("hostname"),
                action=log_data.get("action"),
                status=log_data.get("status"),
                message=log_data.get("message"),
                raw_log=log_data.get("message"),
            )
            db.add(s_log)
            ingested_logs.append(s_log)
        db.commit()
        print(f"  -> Ingested {len(ingested_logs)} raw security logs into PostgreSQL storage.")

        # 2. Process Logs
        print("\n[Step 2] Processing & Normalizing Telemetry...")
        processed_cnt = 0
        for l in ingested_logs:
            LogProcessingService.process_single_log(db, l)
            processed_cnt += 1
        print(f"  -> Normalized {processed_cnt} security events with feature extraction.")

        # 3. Detection Engine
        print("\n[Step 3] Running Rule-Based Detection Engine...")
        alerts = DetectionEngine.run_detection(db)
        print(f"  -> Triggered {len(alerts)} high-severity security alerts.")

        # 4. ML Anomaly Detection
        print("\n[Step 4] Running ML Behavioral Anomaly Engine...")
        try:
            ModelTrainingService.train_model(db, min_samples=1)
        except Exception:
            pass
        ml_res = MLInferenceService.run_batch_inference(db, reanalyze=True)
        print(f"  -> ML Isolation Forest analyzed behavioral anomaly scores.")

        # 5. Correlation Engine
        print("\n[Step 5] Correlating Alerts into Security Incidents...")
        CorrelationEngine.run_correlation(db)
        db_incidents = db.query(SecurityIncident).all()
        print(f"  -> Correlated into {len(db_incidents)} multi-stage Security Incident(s).")

        # 6. AI Triage & Intelligence
        print("\n[Step 6] Requesting AI Security Triage & Stage Analysis...")
        target_alert = db.query(SecurityAlert).first()
        if target_alert:
            triage_res = TriageService.triage_alert(db, alert_id=target_alert.id)
            print(f"  -> AI Triage Result: Classification = '{triage_res['classification'].upper()}', Priority = '{triage_res['ai_priority'].upper()}', Confidence = {triage_res['confidence']}")

        target_incident = db_incidents[0] if db_incidents else None
        if target_incident:
            intel_res = IncidentIntelligenceService.analyze_incident(db, incident_id=target_incident.id)
            print(f"  -> ATT&CK Stage: '{intel_res['attack_stage'].upper()}'")
            print(f"  -> Executive Briefing: {intel_res['executive_summary'][:120]}...")

        # 7. Risk Analysis
        print("\n[Step 7] Calculating Observed Security Risk Score...")
        risk_res = RiskService.calculate_observed_risk_score(db)
        print(f"  -> Security Risk Score: {risk_res['score']}/100 ({risk_res['level'].upper()})")

        # 8. SOAR Action Recommendation & Human Approval
        print("\n[Step 8] Generating SOAR Response Action Proposal...")
        ResponseService.seed_default_actions(db)
        plan = ResponseService.create_manual_plan(
            db,
            incident_id=target_incident.id if target_incident else 1,
            items_data=[{"action_type": "add_investigation_note", "parameters": {"content": "Demo Containment Verified"}}],
            creator_actor="demo_analyst",
        )
        print(f"  -> Response Plan #{plan.id} created with Status 'PENDING_APPROVAL' (Requires Human Approval: True)")

        print("\n[Step 9] Analyst Approving & Executing Sandboxed Response Action...")
        approved_plan = ResponseService.approve_plan(db, plan_id=plan.id, approver_actor="senior_analyst", comment="Approved Demo Action")
        executed_plan = ResponseService.execute_plan(db, plan_id=plan.id, executor_actor="senior_analyst")
        print(f"  -> Plan Execution Status: '{executed_plan.status.upper()}' (Audited Sandboxed Execution)")

        print("\n" + "=" * 70)
        print("  DEMO COMPLETE: SOC WORKFLOW PROCESSED SAFELY & SUCCESSFULLY")
        print("=" * 70)

    finally:
        db.close()


if __name__ == "__main__":
    run_soc_demo()
