from typing import Dict, Any, Optional, List
from sqlalchemy.orm import Session
from fastapi import HTTPException, status

from app.models.security_incident import SecurityIncident
from app.models.ai_analysis_record import AIAnalysisRecord
from app.services.llm.safety import PromptSafetyLayer
from app.services.llm.provider import get_llm_provider
from app.services.llm.response_parser import ResponseParser
from app.services.ai_intelligence.evidence_service import EvidenceService


class IncidentIntelligenceService:
    """Incident Intelligence service generating executive/technical summaries and ATT&CK stage classification."""

    VALID_ATTACK_STAGES = {
        "reconnaissance", "initial_access", "execution", "persistence",
        "privilege_escalation", "defense_evasion", "credential_access",
        "discovery", "lateral_movement", "collection", "command_and_control",
        "exfiltration", "impact", "unknown"
    }

    @classmethod
    def analyze_incident(cls, db: Session, incident_id: int, user_id: Optional[int] = None) -> Dict[str, Any]:
        """Perform deep AI analysis on a SecurityIncident."""
        incident = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
        if not incident:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"SecurityIncident #{incident_id} not found.")

        # Build Context Package
        events_list = [
            {"id": ev.id, "username": ev.username, "source_ip": ev.source_ip, "hostname": ev.hostname, "action": ev.normalized_action}
            for ev in (incident.events or [])
        ]
        alerts_list = [
            {"id": al.id, "title": al.title, "severity": al.severity, "rule_name": al.rule_name}
            for al in (incident.alerts or [])
        ]

        context_dict = {
            "incident": {
                "id": incident.id,
                "title": incident.title,
                "type": incident.incident_type,
                "severity": incident.severity,
                "status": incident.status,
                "description": incident.description,
            },
            "alerts": alerts_list,
            "events": events_list,
        }

        # Prompt Safety Isolation
        wrapped_prompt = PromptSafetyLayer.wrap_untrusted_context(context_dict)
        provider = get_llm_provider("mock")
        system_prompt = "You are a Senior SOC Incident Commander. Analyze the security incident and return structured JSON."

        raw_llm_output = provider.generate_completion(prompt=wrapped_prompt, system_instruction=system_prompt)
        _, parsed_dict = ResponseParser.parse_and_validate_response(raw_llm_output, context_dict)

        # ATT&CK Stage Classification
        raw_stage = (parsed_dict.get("attack_stage") or "credential_access").lower().strip()
        attack_stage = raw_stage if raw_stage in cls.VALID_ATTACK_STAGES else "credential_access"

        exec_summary = EvidenceService.sanitize_ai_text(
            parsed_dict.get("executive_summary") or f"Incident #{incident.id} ({incident.title}) classified as {incident.severity} severity stage '{attack_stage}'."
        )

        tech_summary = EvidenceService.sanitize_ai_text(
            f"Correlated {len(alerts_list)} alert(s) and {len(events_list)} event(s) indicating suspicious {incident.incident_type} pattern."
        )

        affected_entities = {
            "users": list({ev["username"] for ev in events_list if ev.get("username")}),
            "ips": list({ev["source_ip"] for ev in events_list if ev.get("source_ip")}),
            "hosts": list({ev["hostname"] for ev in events_list if ev.get("hostname")}),
        }

        key_evidence = [
            {"type": "incident", "id": incident.id, "reason": f"Incident '{incident.title}' created."}
        ]
        if alerts_list:
            key_evidence.append({"type": "alert", "id": alerts_list[0]["id"], "reason": f"Rule '{alerts_list[0]['rule_name']}' alert."})

        recommended_actions = [
            "Contain affected host asset if additional suspicious lateral movement is observed.",
            "Enforce immediate password reset for impacted user account.",
            "Verify perimeter firewall blocks for external threat source IP.",
        ]

        result_payload = {
            "incident_id": incident.id,
            "executive_summary": exec_summary,
            "technical_summary": tech_summary,
            "attack_stage": attack_stage,
            "affected_entities": affected_entities,
            "key_evidence": key_evidence,
            "risk_assessment": f"Severity: {incident.severity}. Active incident requires analyst review.",
            "recommended_actions": recommended_actions,
            "confidence": 0.90,
        }

        # Save AI Analysis Record in DB
        record = AIAnalysisRecord(
            analysis_type="incident_intelligence",
            target_type="incident",
            target_id=incident.id,
            model_provider=provider.provider_name,
            model_name=provider.model_name,
            result=result_payload,
            confidence=0.90,
            created_by_user_id=user_id,
        )
        db.add(record)
        db.commit()
        db.refresh(record)

        result_payload["analysis_id"] = record.id
        return result_payload
