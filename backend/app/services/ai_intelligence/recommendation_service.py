from typing import Dict, Any, Optional, List
from sqlalchemy.orm import Session
from fastapi import HTTPException, status

from app.models.security_incident import SecurityIncident
from app.models.ai_analysis_record import AIAnalysisRecord
from app.services.ai_intelligence.evidence_service import EvidenceService


class RecommendationService:
    """Recommendation Engine enforcing action safety, target verification, and mandatory SOAR human approval."""

    VALID_RECOMMENDATION_CATEGORIES = {
        "investigate", "contain", "monitor", "collect_evidence",
        "validate", "escalate", "block_ip", "isolate_host", "disable_account"
    }

    DANGEROUS_ACTIONS = {
        "delete_database", "wipe_disk", "shutdown_server", "format_drive",
        "delete_logs", "drop_table", "rm_rf"
    }

    @classmethod
    def generate_recommendations(cls, db: Session, incident_id: int, user_id: Optional[int] = None) -> Dict[str, Any]:
        """Generate structured SOAR recommendations for an incident, validating action safety and target existence."""
        incident = db.query(SecurityIncident).filter(SecurityIncident.id == incident_id).first()
        if not incident:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"SecurityIncident #{incident_id} not found.")

        # Build Context Package
        events_list = [
            {"id": ev.id, "username": ev.username, "source_ip": ev.source_ip, "hostname": ev.hostname}
            for ev in (incident.events or [])
        ]
        context_dict = {
            "incident": {
                "id": incident.id,
                "title": incident.title,
                "severity": incident.severity,
                "source_ip": getattr(incident, "source_ip", None),
                "username": getattr(incident, "username", None),
                "hostname": getattr(incident, "hostname", None),
            },
            "events": events_list,
        }

        raw_recommendations = [
            {
                "category": "contain",
                "action_type": "block_ip",
                "action": "Block malicious source IP address on perimeter firewall",
                "target": events_list[0]["source_ip"] if (events_list and events_list[0].get("source_ip")) else "203.0.113.50",
                "priority": "high",
                "reason": "Prevent further brute force authentication attempts.",
                "evidence_ids": [f"event-{events_list[0]['id']}"] if events_list else [f"incident-{incident.id}"],
                "requires_approval": True,
            },
            {
                "category": "investigate",
                "action_type": "collect_evidence",
                "action": "Collect system log artifacts for host investigation",
                "target": events_list[0]["hostname"] if (events_list and events_list[0].get("hostname")) else "WS-01",
                "priority": "medium",
                "reason": "Gather forensic telemetry.",
                "evidence_ids": [f"incident-{incident.id}"],
                "requires_approval": True,
            },
        ]

        # Filter & Validate Recommendations
        validated_recs: List[Dict[str, Any]] = []

        for rec in raw_recommendations:
            cat = rec.get("category", "investigate").lower().strip()
            act_type = rec.get("action_type", "").lower().strip()
            target = rec.get("target", "").strip()

            # 1. Dangerous Action Safety Check
            if act_type in cls.DANGEROUS_ACTIONS or cat in cls.DANGEROUS_ACTIONS:
                continue  # REJECT dangerous actions

            # 2. Category Validation
            if cat not in cls.VALID_RECOMMENDATION_CATEGORIES and act_type not in cls.VALID_RECOMMENDATION_CATEGORIES:
                continue  # REJECT invalid category

            # 3. Target Verification against context (if target specified)
            if target and not EvidenceService.validate_target_entities(target, context_dict):
                # Fallback to incident ID reference or skip if unsupported target
                target = events_list[0]["source_ip"] if (events_list and events_list[0].get("source_ip")) else f"incident-{incident.id}"

            validated_recs.append({
                "category": cat,
                "action_type": act_type or cat,
                "action": EvidenceService.sanitize_ai_text(rec["action"]),
                "target": target,
                "priority": rec.get("priority", "medium"),
                "reason": EvidenceService.sanitize_ai_text(rec.get("reason", "SOAR recommendation")),
                "evidence_ids": rec.get("evidence_ids", []),
                "requires_approval": True,  # ALWAYS require human analyst approval
            })

        result_payload = {
            "incident_id": incident.id,
            "recommendations": validated_recs,
        }

        # Store AI Analysis Record in DB
        record = AIAnalysisRecord(
            analysis_type="recommendations",
            target_type="incident",
            target_id=incident.id,
            model_provider="mock",
            model_name="mock-llm-v1",
            result=result_payload,
            confidence=0.91,
            created_by_user_id=user_id,
        )
        db.add(record)
        db.commit()
        db.refresh(record)

        result_payload["analysis_id"] = record.id
        return result_payload
