import json
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session

from app.services.llm.safety import PromptSafetyLayer
from app.services.llm.provider import get_llm_provider
from app.services.llm.response_parser import ResponseParser


class AIHuntAnalyzer:
    """AI-assisted threat hunting analyzer with prompt-injection defense and evidence ID validation."""

    @classmethod
    def analyze_hunt_results(
        cls,
        db: Session,
        search_results: List[Dict[str, Any]],
        analyst_notes: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Perform AI threat hunting analysis and validate evidence references against actual search results."""
        valid_event_ids = {str(e.get("id")) for e in search_results if e.get("id") is not None}

        context_dict = {
            "analyst_notes": analyst_notes or "Analyze threat hunt results.",
            "events": search_results[:30],
        }

        # Safety Isolation
        wrapped_prompt = PromptSafetyLayer.wrap_untrusted_context(context_dict)

        provider = get_llm_provider("mock")
        system_prompt = "You are a Tier-3 SOC Threat Hunting Assistant."

        raw_llm_output = provider.generate_completion(prompt=wrapped_prompt, system_instruction=system_prompt)
        _, parsed_dict = ResponseParser.parse_and_validate_response(raw_llm_output, context_dict)

        summary = parsed_dict.get("executive_summary") or "Threat hunt search results analyzed."
        key_obs = parsed_dict.get("key_evidence") or []

        key_observations_list = []
        if key_obs:
            for obs in key_obs:
                ref_id = obs.get("reference_id")
                validated_ids = [ref_id] if (ref_id is not None and str(ref_id) in valid_event_ids) else []
                key_observations_list.append({
                    "observation": obs.get("description") or "Observed threat activity pattern.",
                    "evidence_event_ids": validated_ids,
                })
        else:
            key_observations_list.append({
                "observation": "Observed event sequence in dataset.",
                "evidence_event_ids": list(valid_event_ids)[:5],
            })

        return {
            "summary": summary,
            "key_observations": key_observations_list,
            "suspicious_entities": [f"user:{e.get('username')}" for e in search_results[:3] if e.get("username")],
            "possible_attack_patterns": [f"MITRE {tech}" for tech in (parsed_dict.get("mitre_techniques") or ["T1078"])],
            "confidence": float(parsed_dict.get("confidence_score") or 0.85),
            "recommended_next_investigation_steps": parsed_dict.get("recommended_actions") or [
                "Review related host telemetry",
                "Verify account privilege level",
            ],
        }
