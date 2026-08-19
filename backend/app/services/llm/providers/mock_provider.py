import json
import re
from typing import Dict, Any
from app.services.llm.base_provider import BaseLLMProvider


class MockLLMProvider(BaseLLMProvider):
    """Mock LLM Provider returning realistic, evidence-grounded structured JSON responses for testing and offline development."""

    def __init__(self, model_name: str = "mock-soc-v1"):
        self._model_name = model_name

    @property
    def provider_name(self) -> str:
        return "mock"

    @property
    def model_name(self) -> str:
        return self._model_name

    def generate_completion(self, prompt: str, system_instruction: str) -> str:
        """Parse untrusted evidence context payload from prompt and generate grounded mock JSON analysis."""

        # Attempt to locate event_id, alert_id, anomaly_id, username, source_ip from prompt
        event_ids = [int(m) for m in re.findall(r'"id"\s*:\s*(\d+)', prompt)]
        alert_ids = [int(m) for m in re.findall(r'"alert_id"\s*:\s*(\d+)', prompt)]
        rule_ids = re.findall(r'"rule_id"\s*:\s*"([^"]+)"', prompt)

        username_match = re.search(r'"username"\s*:\s*"([^"]+)"', prompt)
        user = username_match.group(1) if username_match else "observed_user"

        ip_match = re.search(r'"source_ip"\s*:\s*"([^"]+)"', prompt)
        ip = ip_match.group(1) if ip_match else "192.168.1.100"

        # Check if this is a Module 11 Response Recommendation request
        if "recommended_actions" in system_instruction or "SOC_RESPONSE" in system_instruction:
            mock_response_data = {
                "reason": f"Observed suspicious activity sequence for user '{user}' from IP {ip}. Recommend immediate containment and analyst review.",
                "recommended_actions": [
                    {
                        "action_type": "request_manual_review",
                        "parameters": {
                            "reason": f"Suspicious authentication sequence from IP {ip} requires analyst review."
                        },
                        "reason": f"Verify whether login from {ip} is authorized.",
                        "risk_level": "low",
                    },
                    {
                        "action_type": "add_ioc_to_watchlist",
                        "parameters": {
                            "indicator_type": "ipv4",
                            "indicator_value": ip,
                            "reason": "Suspicious source IP associated with incident",
                        },
                        "reason": f"Add source IP {ip} to internal watchlist.",
                        "risk_level": "low",
                    },
                    {
                        "action_type": "change_incident_status",
                        "parameters": {
                            "status": "acknowledged",
                            "comment": "Status updated to acknowledged based on AI recommendation.",
                        },
                        "reason": "Transition incident lifecycle to acknowledged.",
                        "risk_level": "medium",
                    },
                ],
            }
            return json.dumps(mock_response_data, indent=2)

        # Module 8 / 9 Security Analysis Response Fallback
        attack_seq = []
        key_ev = []

        if alert_ids:
            rule_name = rule_ids[0] if rule_ids else "BRUTE_FORCE_001"
            attack_seq.append({
                "timestamp": "2026-08-11T18:25:00Z",
                "event": f"Triggered security alert [{rule_name}] for repeated failed login attempts from IP {ip}",
                "evidence_type": "security_alert",
                "reference_id": alert_ids[0],
            })
            key_ev.append({
                "claim": f"Repeated authentication failures detected for account '{user}' from IP {ip}.",
                "evidence_type": "security_alert",
                "reference_id": alert_ids[0],
            })

        if event_ids:
            ev_id = event_ids[0]
            attack_seq.append({
                "timestamp": "2026-08-11T18:30:00Z",
                "event": f"Successful authentication event for user '{user}' following failure sequence",
                "evidence_type": "processed_event",
                "reference_id": ev_id,
            })
            key_ev.append({
                "claim": f"Account '{user}' successfully logged in following the failed login sequence.",
                "evidence_type": "processed_event",
                "reference_id": ev_id,
            })

            if len(event_ids) > 1:
                ev_id_2 = event_ids[1]
                attack_seq.append({
                    "timestamp": "2026-08-11T18:32:00Z",
                    "event": f"Privilege change or sensitive file access recorded for '{user}'",
                    "evidence_type": "processed_event",
                    "reference_id": ev_id_2,
                })
                key_ev.append({
                    "claim": f"Privilege escalation or sensitive file operation performed by account '{user}'.",
                    "evidence_type": "processed_event",
                    "reference_id": ev_id_2,
                })

        mock_data = {
            "summary": f"Observed sequence involving account '{user}' from source IP {ip}. Multiple failed authentication attempts were followed by a successful login.",
            "incident_assessment": f"The activity sequence for account '{user}' is consistent with possible credential brute-force leading to account compromise. High priority investigation required.",
            "attack_sequence": attack_seq if attack_seq else [
                {
                    "timestamp": "2026-08-11T18:25:00Z",
                    "event": "Observed initial security signal activity",
                    "evidence_type": "processed_event",
                    "reference_id": event_ids[0] if event_ids else None
                }
            ],
            "key_evidence": key_ev if key_ev else [
                {
                    "claim": f"Security activity recorded for user '{user}'.",
                    "evidence_type": "processed_event",
                    "reference_id": event_ids[0] if event_ids else None
                }
            ],
            "uncertainties": [
                "Available telemetry does not confirm whether source IP is a known VPN or proxy for this user.",
                "Endpoint host logs are required to verify post-login process creation."
            ],
            "recommended_investigation": [
                f"Verify whether source IP {ip} is an expected location for user '{user}'.",
                f"Check authentication history for user '{user}' over the past 30 days.",
                "Review active sessions and revoke active tokens if unauthorized access is confirmed."
            ],
            "model_assessment_confidence": 0.88
        }

        return json.dumps(mock_data, indent=2)
