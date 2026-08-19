import re
from typing import Dict, Any, List, Tuple
from app.services.response.action_registry import ACTION_REGISTRY, get_action_handler

EXECUTIVE_PAYLOAD_PATTERNS = [
    re.compile(r"\b(rm\s+-rf|sudo|chmod|chown|powershell|cmd\.exe|bash\s+-c|sh\s+-c)\b", re.I),
    re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|GRANT|REVOKE)\s+.*\bFROM\b", re.I),
    re.compile(r"\b(iptables|ufw|netsh|route\s+add|useradd|usermod|net\s+user)\b", re.I),
    re.compile(r"\b(eval\(|exec\(|import\s+os|import\s+subprocess|__import__)\b", re.I),
]


class RecommendationValidator:
    """Validator validating LLM response recommendation payloads against predefined allowlist and safety rules."""

    @staticmethod
    def contains_forbidden_payload(obj: Any) -> bool:
        """Inspect data recursively for forbidden command injection strings."""
        if isinstance(obj, str):
            for pattern in EXECUTIVE_PAYLOAD_PATTERNS:
                if pattern.search(obj):
                    return True
        elif isinstance(obj, dict):
            for v in obj.values():
                if RecommendationValidator.contains_forbidden_payload(v):
                    return True
        elif isinstance(obj, list):
            for item in obj:
                if RecommendationValidator.contains_forbidden_payload(item):
                    return True
        return False

    @classmethod
    def validate_recommendation_dict(cls, data: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], List[str]]:
        """Validate LLM output dict.

        Returns:
            Tuple of (valid_action_items, list_of_rejection_reasons).

        Raises:
            ValueError if payload contains forbidden command execution strings or has 0 valid items.
        """
        if cls.contains_forbidden_payload(data):
            raise ValueError("Security Violation: LLM output contained forbidden shell, SQL, or executable script payload.")

        actions = data.get("recommended_actions")
        if not isinstance(actions, list) or len(actions) == 0:
            raise ValueError("LLM response contained no recommended actions.")

        if len(actions) > 10:
            actions = actions[:10]

        valid_items: List[Dict[str, Any]] = []
        rejections: List[str] = []

        for idx, act in enumerate(actions):
            if not isinstance(act, dict):
                rejections.append(f"Item #{idx+1} is not a valid JSON object.")
                continue

            act_type = (act.get("action_type") or "").strip().lower()
            if act_type not in ACTION_REGISTRY:
                rejections.append(f"Rejected unknown/unallowed action_type '{act_type}' at item #{idx+1}.")
                continue

            params = act.get("parameters") or {}
            reason = act.get("reason") or "LLM recommended action."

            # Validate parameters with action handler
            handler = get_action_handler(act_type)
            is_val, err_msg = handler.validate(params)
            if not is_val:
                rejections.append(f"Action '{act_type}' failed parameter validation: {err_msg}")
                continue

            valid_items.append({
                "action_type": act_type,
                "parameters": params,
                "reason": reason,
                "risk_level": handler.risk_level,
                "sequence": idx + 1,
            })

        if not valid_items and rejections:
            raise ValueError(f"All recommended actions were rejected: {'; '.join(rejections)}")

        return valid_items, rejections
