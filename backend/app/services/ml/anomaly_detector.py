import numpy as np
import pandas as pd
from typing import Dict, Any, List, Tuple
from sklearn.ensemble import IsolationForest

# Configurable defaults
DEFAULT_N_ESTIMATORS = 200
DEFAULT_CONTAMINATION = 0.05
DEFAULT_RANDOM_STATE = 42


class AnomalyDetector:
    """Wrapper around scikit-learn IsolationForest providing fit, score normalization, severity mapping, and feature explanations."""

    def __init__(
        self,
        n_estimators: int = DEFAULT_N_ESTIMATORS,
        contamination: float = DEFAULT_CONTAMINATION,
        random_state: int = DEFAULT_RANDOM_STATE,
    ):
        self.n_estimators = n_estimators
        self.contamination = contamination
        self.random_state = random_state
        self.model = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            random_state=self.random_state,
            n_jobs=-1,
        )

    def fit(self, X: np.ndarray):
        """Fit Isolation Forest model on feature matrix X."""
        self.model.fit(X)

    def predict_anomaly(self, X: np.ndarray) -> Tuple[np.ndarray, np.ndarray, List[str]]:
        """
        Run inference on feature matrix X.
        Returns: (scores: np.ndarray, predictions: np.ndarray, severities: List[str])
        - scores: float array in [0.0, 1.0] (0.0=normal, 1.0=highly anomalous)
        - predictions: str array ("normal" or "anomalous")
        - severities: list of strings ("low", "medium", "high", "critical")
        """
        # decision_function returns positive for normal, negative for anomalous
        raw_decision_scores = self.model.decision_function(X)

        # Normalize decision score: score = clip(0.5 - raw_decision_scores, 0.0, 1.0)
        normalized_scores = np.clip(0.5 - raw_decision_scores, 0.0, 1.0)

        predictions: List[str] = []
        severities: List[str] = []

        for score in normalized_scores:
            sev = AnomalyDetector.map_score_to_severity(score)
            pred = "anomalous" if score >= 0.5 else "normal"
            severities.append(sev)
            predictions.append(pred)

        return normalized_scores, np.array(predictions), severities

    @staticmethod
    def map_score_to_severity(score: float) -> str:
        """Map normalized anomaly score (0.0 to 1.0) to severity category."""
        if score >= 0.90:
            return "critical"
        if score >= 0.70:
            return "high"
        if score >= 0.50:
            return "medium"
        return "low"

    @staticmethod
    def generate_explanation(feat_dict: Dict[str, float], score: float, prediction: str) -> Dict[str, Any]:
        """
        Generate a deterministic explanation payload highlighting notable observed characteristics.
        """
        characteristics: List[str] = []

        if feat_dict.get("is_business_hours") == 0.0:
            characteristics.append("Activity occurred outside standard business hours.")

        if feat_dict.get("is_failed_event") == 1.0:
            characteristics.append("Authentication failure recorded.")

        if feat_dict.get("failed_logins_by_user_5m", 0.0) >= 3.0:
            characteristics.append(
                f"Elevated failed login count for user in 5m window ({int(feat_dict['failed_logins_by_user_5m'])} failures)."
            )

        if feat_dict.get("failed_logins_by_ip_5m", 0.0) >= 3.0:
            characteristics.append(
                f"Elevated failed login count for source IP in 5m window ({int(feat_dict['failed_logins_by_ip_5m'])} failures)."
            )

        if feat_dict.get("events_by_user_5m", 0.0) >= 10.0:
            characteristics.append(
                f"Unusually high event rate for user in 5m window ({int(feat_dict['events_by_user_5m'])} events)."
            )

        if feat_dict.get("is_privileged_action") == 1.0 and feat_dict.get("is_privileged_username") == 0.0:
            characteristics.append("Privilege escalation action executed by non-privileged account.")

        if feat_dict.get("unique_ips_for_user_1h", 0.0) >= 2.0:
            characteristics.append(
                f"Multiple distinct source IPs observed for user within 1 hour ({int(feat_dict['unique_ips_for_user_1h'])} IPs)."
            )

        if not characteristics:
            characteristics.append("Behavioral characteristics differ from learned baseline feature distribution.")

        return {
            "prediction": prediction,
            "anomaly_score": round(float(score), 4),
            "observed_characteristics": characteristics,
            "notable_features": {
                k: v for k, v in feat_dict.items() if v > 0
            },
        }
