from typing import Dict, Any, Optional
from sqlalchemy.orm import Session
from fastapi import HTTPException, status

from app.models.security_alert import SecurityAlert
from app.models.ai_analysis_record import AIAnalysisRecord
from app.services.llm.safety import PromptSafetyLayer
from app.services.llm.provider import get_llm_provider
from app.services.llm.response_parser import ResponseParser
from app.services.ai_intelligence.evidence_service import EvidenceService


class TriageService:
    """Automated AI Alert Triage service providing evidence-grounded risk classification."""

    VALID_CLASSIFICATIONS = {"benign", "suspicious", "likely_malicious", "unknown"}
    VALID_PRIORITIES = {"low", "medium", "high", "critical"}

    @classmethod
    def triage_alert(cls, db: Session, alert_id: int, user_id: Optional[int] = None) -> Dict[str, Any]:
        """Perform AI triage on a SecurityAlert, returning classification, AI priority, confidence, and reasoning."""
        alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
        if not alert:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"SecurityAlert #{alert_id} not found.")

        # Build Context Package
        events_list = []
        for ev in (alert.events or []):
            events_list.append({
                "id": ev.id,
                "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
                "event_category": ev.event_category,
                "normalized_action": ev.normalized_action,
                "normalized_status": ev.normalized_status,
                "username": ev.username,
                "source_ip": ev.source_ip,
                "hostname": ev.hostname,
            })

        context_dict = {
            "alert": {
                "id": alert.id,
                "rule_id": alert.rule_id,
                "rule_name": alert.rule_name,
                "severity": alert.severity,
                "status": alert.status,
                "title": alert.title,
                "description": alert.description,
                "source_ip": alert.source_ip,
                "username": alert.username,
                "hostname": alert.hostname,
                "first_seen": alert.first_seen.isoformat() if alert.first_seen else None,
            },
            "events": events_list,
        }

        # Prompt Safety Isolation
        wrapped_prompt = PromptSafetyLayer.wrap_untrusted_context(context_dict)
        provider = get_llm_provider("mock")
        system_prompt = "You are a Tier-2 SOC Alert Triage Specialist. Analyze the security alert and return structured JSON."

        raw_llm_output = provider.generate_completion(prompt=wrapped_prompt, system_instruction=system_prompt)
        _, parsed_dict = ResponseParser.parse_and_validate_response(raw_llm_output, context_dict)

        # Enforce Controlled Taxonomy & Validation
        raw_class = (parsed_dict.get("classification") or "suspicious").lower().strip()
        classification = raw_class if raw_class in cls.VALID_CLASSIFICATIONS else "suspicious"

        raw_pri = (parsed_dict.get("ai_priority") or alert.severity or "high").lower().strip()
        ai_priority = raw_pri if raw_pri in cls.VALID_PRIORITIES else "high"

        # Model confidence (bounded 0.0 to 1.0)
        raw_conf = parsed_dict.get("confidence")
        try:
            confidence = max(0.0, min(1.0, float(raw_conf if raw_conf is not None else 0.88)))
        except (ValueError, TypeError):
            confidence = 0.85

        summary = EvidenceService.sanitize_ai_text(
            parsed_dict.get("executive_summary") or f"Alert '{alert.title}' triaged as {classification} with {ai_priority} priority."
        )

        reasoning_factors = [
            f"Alert triggered rule '{alert.rule_name}' ({alert.severity} severity).",
            f"Associated source IP: {alert.source_ip or 'N/A'}, user: {alert.username or 'N/A'}.",
            f"Event status: {alert.status}.",
        ]

        recommended_next_steps = [
            "Verify source IP reputation against threat intelligence feeds.",
            "Inspect recent authentication events for account anomaly.",
            "Contact user to verify legitimate activity.",
        ]

        # Validated Evidence References
        valid_event_ids = [ev["id"] for ev in events_list]
        key_evidence = [
            {
                "type": "alert",
                "id": alert.id,
                "reason": f"Rule '{alert.rule_name}' alert generated.",
            }
        ]
        if valid_event_ids:
            key_evidence.append({
                "type": "event",
                "id": valid_event_ids[0],
                "reason": f"Correlated event log associated with alert.",
            })

        result_payload = {
            "alert_id": alert.id,
            "classification": classification,
            "ai_priority": ai_priority,
            "existing_priority": alert.severity,
            "confidence": confidence,
            "summary": summary,
            "key_evidence": key_evidence,
            "reasoning_factors": reasoning_factors,
            "recommended_next_steps": recommended_next_steps,
        }

        # Store AI Analysis Record in DB
        record = AIAnalysisRecord(
            analysis_type="triage",
            target_type="alert",
            target_id=alert.id,
            model_provider=provider.provider_name,
            model_name=provider.model_name,
            result=result_payload,
            confidence=confidence,
            created_by_user_id=user_id,
        )
        db.add(record)
        db.commit()
        db.refresh(record)

        result_payload["analysis_id"] = record.id
        return result_payload
