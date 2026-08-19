from typing import Dict, Any
from sqlalchemy.orm import Session
from sqlalchemy import func
from datetime import datetime

from app.models.ml_anomaly_result import MLAnomalyResult


class MLAnalytics:
    """Service providing ML anomaly detection analytics metrics."""

    @staticmethod
    def get_ml_analytics(db: Session, start_dt: datetime, end_dt: datetime) -> Dict[str, Any]:
        """Aggregate ML predictions, anomaly counts, average score, and high anomaly counts."""
        results = (
            db.query(MLAnomalyResult)
            .filter(MLAnomalyResult.created_at >= start_dt)
            .filter(MLAnomalyResult.created_at <= end_dt)
            .all()
        )
        total_predictions = len(results)

        anomalies = 0
        normal = 0
        high_anomaly_count = 0
        total_score = 0.0

        cat_counts: Dict[str, int] = {}

        for res in results:
            total_score += res.anomaly_score
            is_anom = (res.prediction == "anomalous")
            if is_anom:
                anomalies += 1
                if res.severity in {"high", "critical"} or res.anomaly_score >= 0.75:
                    high_anomaly_count += 1
            else:
                normal += 1

            cat = (res.processed_event.event_category if res.processed_event else "unknown")
            if is_anom:
                cat_counts[cat] = cat_counts.get(cat, 0) + 1

        avg_score = round(total_score / total_predictions, 4) if total_predictions > 0 else 0.0

        top_cats = [
            {"category": cat, "count": cnt}
            for cat, cnt in sorted(cat_counts.items(), key=lambda x: x[1], reverse=True)[:5]
        ]

        return {
            "total_predictions": total_predictions,
            "anomalies": anomalies,
            "normal": normal,
            "high_anomaly_count": high_anomaly_count,
            "average_anomaly_score": avg_score,
            "top_anomaly_categories": top_cats,
        }
