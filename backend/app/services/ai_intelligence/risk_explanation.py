from typing import Dict, Any, Optional
from sqlalchemy.orm import Session
from fastapi import HTTPException, status

from app.models.security_incident import SecurityIncident
from app.models.ai_analysis_record import AIAnalysisRecord
from app.services.analytics.risk_service import RiskService
from app.services.ai_intelligence.evidence_service import EvidenceService


class RiskExplanationService:
    """Service providing explainable risk analysis based on Module 18 Observed Security Risk Score."""

    @classmethod
    def explain_risk(cls, db: Session, incident_id: int, user_id: Optional[int] = None) -> Dict[str, Any]:
        """Explain the Observed Security Risk Score factors associated with an incident."""
        incident = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
        if not incident:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"SecurityIncident #{incident_id} not found.")

        # Compute Module 18 Observed Security Risk Score
        risk_data = RiskService.calculate_observed_risk_score(db)

        explanation = (
            f"Incident #{incident.id} ('{incident.title}') contributes to the platform's "
            f"Observed Security Risk Score of {risk_data['score']}/100 ({risk_data['level']}). "
            f"Primary risk drivers include active '{incident.severity}' severity incidents and correlated alert volume."
        )

        risk_reduction_steps = [
            "Resolve or contain active critical/high severity incidents.",
            "Enforce IP blocking on suspicious threat intelligence indicator matches.",
            "Verify user multi-factor authentication for failed login bursts.",
        ]

        result_payload = {
            "incident_id": incident.id,
            "score": risk_data["score"],
            "level": risk_data["level"],
            "explanation": EvidenceService.sanitize_ai_text(explanation),
            "contributing_factors": risk_data["factors"],
            "risk_reduction_steps": risk_reduction_steps,
        }

        # Store AI Analysis Record
        record = AIAnalysisRecord(
            analysis_type="risk_explanation",
            target_type="incident",
            target_id=incident.id,
            model_provider="mock",
            model_name="mock-llm-v1",
            result=result_payload,
            confidence=0.92,
            created_by_user_id=user_id,
        )
        db.add(record)
        db.commit()
        db.refresh(record)

        result_payload["analysis_id"] = record.id
        return result_payload
