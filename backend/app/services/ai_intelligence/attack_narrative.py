from typing import Dict, Any, Optional, List
from sqlalchemy.orm import Session
from fastapi import HTTPException, status

from app.models.security_incident import SecurityIncident
from app.models.ai_analysis_record import AIAnalysisRecord
from app.services.llm.safety import PromptSafetyLayer
from app.services.llm.provider import get_llm_provider
from app.services.llm.response_parser import ResponseParser
from app.services.ai_intelligence.evidence_service import EvidenceService


class AttackNarrativeService:
    """Service building evidence-grounded attack narratives and chronological timeline sequences."""

    @classmethod
    def build_narrative(cls, db: Session, incident_id: int, user_id: Optional[int] = None) -> Dict[str, Any]:
        """Generate chronological attack narrative grounded in verified event evidence."""
        incident = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
        if not incident:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"SecurityIncident #{incident_id} not found.")

        # Gather Timeline Items
        timeline_items: List[Dict[str, Any]] = []

        for ev in (incident.events or []):
            timeline_items.append({
                "timestamp": ev.timestamp.isoformat() if ev.timestamp else incident.created_at.isoformat(),
                "event": f"Log Event ({ev.event_category}/{ev.normalized_action}): {ev.username or 'N/A'} from {ev.source_ip or 'N/A'}",
                "evidence_ids": [f"event-{ev.id}"],
            })

        for al in (incident.alerts or []):
            timeline_items.append({
                "timestamp": al.created_at.isoformat() if al.created_at else incident.created_at.isoformat(),
                "event": f"Security Alert: '{al.title}' (Rule: {al.rule_name})",
                "evidence_ids": [f"alert-{al.id}"],
            })

        if not timeline_items:
            timeline_items.append({
                "timestamp": incident.created_at.isoformat(),
                "event": f"Incident Created: '{incident.title}'",
                "evidence_ids": [f"incident-{incident.id}"],
            })

        # Sort Chronologically
        timeline_items.sort(key=lambda x: x["timestamp"])

        narrative_text = (
            f"Initial activity detected for Incident #{incident.id} ('{incident.title}'). "
            f"The attack sequence progressed through {len(timeline_items)} correlated telemetry checkpoint(s), "
            f"culminating in an active '{incident.severity}' severity incident."
        )

        result_payload = {
            "incident_id": incident.id,
            "narrative": EvidenceService.sanitize_ai_text(narrative_text),
            "timeline": timeline_items,
            "confidence": 0.88,
        }

        # Store AI Analysis Record in DB
        record = AIAnalysisRecord(
            analysis_type="narrative",
            target_type="incident",
            target_id=incident.id,
            model_provider="mock",
            model_name="mock-llm-v1",
            result=result_payload,
            confidence=0.88,
            created_by_user_id=user_id,
        )
        db.add(record)
        db.commit()
        db.refresh(record)

        result_payload["analysis_id"] = record.id
        return result_payload
