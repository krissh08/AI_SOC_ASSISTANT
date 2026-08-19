import json
import re
from typing import Dict, Any, Set, Tuple
from app.schemas.llm_analysis import StructuredLLMResponse


class ResponseParser:
    """Parser and Evidence Grounding Validator for LLM structured responses."""

    @staticmethod
    def parse_and_validate_response(
        raw_response: str,
        context_package: Dict[str, Any],
    ) -> Tuple[StructuredLLMResponse, Dict[str, Any]]:
        """Parse raw LLM JSON string, validate schema with Pydantic, and verify evidence reference IDs against context.

        Args:
            raw_response: Raw text returned by LLM provider.
            context_package: Evidence package supplied to LLM.

        Returns:
            Tuple of (StructuredLLMResponse Pydantic object, Dict representation with grounded references).
        """
        # 1. Clean JSON string (strip Markdown ```json fencing if present)
        clean_text = raw_response.strip()
        if "```" in clean_text:
            match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", clean_text, re.DOTALL)
            if match:
                clean_text = match.group(1)
            else:
                clean_text = clean_text.replace("```json", "").replace("```", "").strip()

        # 2. Parse JSON
        try:
            data = json.loads(clean_text)
        except Exception as err:
            raise ValueError(f"Failed to parse LLM response as JSON: {str(err)}. Raw output snippet: '{clean_text[:200]}'")

        # 3. Pydantic Schema Validation
        try:
            validated = StructuredLLMResponse(**data)
        except Exception as err:
            raise ValueError(f"LLM response failed Pydantic schema validation: {str(err)}")

        # 4. Extract valid reference IDs present in the context package
        valid_event_ids: Set[int] = {ev["id"] for ev in context_package.get("events", []) if "id" in ev}
        valid_alert_ids: Set[int] = {al["alert_id"] for al in context_package.get("alerts", []) if "alert_id" in al}
        valid_anomaly_ids: Set[int] = {an["result_id"] for an in context_package.get("anomalies", []) if "result_id" in an}
        valid_note_ids: Set[int] = {n["id"] for n in context_package.get("investigation", {}).get("notes", []) if "id" in n}

        dict_data = validated.model_dump()

        # 5. Grounding Validation: filter hallucinated reference IDs
        for seq_item in dict_data.get("attack_sequence", []):
            ref_id = seq_item.get("reference_id")
            ev_type = seq_item.get("evidence_type", "").lower()
            if ref_id is not None:
                if (ev_type == "processed_event" and ref_id not in valid_event_ids) or \
                   (ev_type == "security_alert" and ref_id not in valid_alert_ids) or \
                   (ev_type == "ml_anomaly" and ref_id not in valid_anomaly_ids) or \
                   (ev_type == "analyst_note" and ref_id not in valid_note_ids):
                    # Hallucinated ID detected — clear reference_id to prevent false links
                    seq_item["reference_id"] = None

        for ev_item in dict_data.get("key_evidence", []):
            ref_id = ev_item.get("reference_id")
            ev_type = ev_item.get("evidence_type", "").lower()
            if ref_id is not None:
                if (ev_type == "processed_event" and ref_id not in valid_event_ids) or \
                   (ev_type == "security_alert" and ref_id not in valid_alert_ids) or \
                   (ev_type == "ml_anomaly" and ref_id not in valid_anomaly_ids) or \
                   (ev_type == "analyst_note" and ref_id not in valid_note_ids):
                    # Hallucinated ID detected — clear reference_id
                    ev_item["reference_id"] = None

        # Re-instantiate validated schema with grounded references
        grounded_validated = StructuredLLMResponse(**dict_data)
        return grounded_validated, dict_data
