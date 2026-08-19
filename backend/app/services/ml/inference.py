from sqlalchemy.orm import Session
from sqlalchemy import func, desc
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone

from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.ml_model import MLModel
from app.models.ml_anomaly_result import MLAnomalyResult
from app.services.ml.feature_builder import FeatureBuilder, FEATURE_COLUMNS
from app.services.ml.preprocessing import PreprocessingService
from app.services.ml.model_registry import MLModelRegistry
from app.services.ml.anomaly_detector import AnomalyDetector


class MLInferenceService:
    """Service executing batch and single-event anomaly detection inference using active joblib models."""

    @staticmethod
    def run_batch_inference(
        db: Session,
        limit: int = 1000,
        reanalyze: bool = False,
    ) -> Dict[str, Any]:
        """Run ML anomaly detection inference on processed security events."""
        model_record, detector = MLModelRegistry.load_active_model(db)
        if not model_record or not detector:
            raise ValueError("No active ML model is available. Train a model first using POST /api/ml/train.")

        # Query events
        query = db.query(ProcessedSecurityEvent).filter(
            ProcessedSecurityEvent.processing_status == "processed"
        )

        if not reanalyze:
            analyzed_subquery = db.query(MLAnomalyResult.processed_event_id).filter(
                MLAnomalyResult.model_id == model_record.id
            )
            query = query.filter(ProcessedSecurityEvent.id.not_in(analyzed_subquery))

        events_to_analyze = query.order_by(desc(ProcessedSecurityEvent.timestamp)).limit(limit).all()
        events_count = len(events_to_analyze)

        if events_count == 0:
            return {
                "success": True,
                "model_version": model_record.version,
                "events_analyzed": 0,
                "anomalous_events": 0,
                "normal_events": 0,
            }

        # Build features using FeatureBuilder
        all_events = db.query(ProcessedSecurityEvent).filter(
            ProcessedSecurityEvent.processing_status == "processed"
        ).all()

        records = [FeatureBuilder.extract_event_features(ev, all_events) for ev in events_to_analyze]
        df = pd.DataFrame(records, columns=FEATURE_COLUMNS).fillna(0.0)
        X = PreprocessingService.prepare_feature_matrix(df, expected_schema=FEATURE_COLUMNS)

        # Run prediction
        scores, predictions, severities = detector.predict_anomaly(X)

        anomalous_count = 0
        normal_count = 0

        for i, ev in enumerate(events_to_analyze):
            score = float(scores[i])
            pred = str(predictions[i])
            sev = str(severities[i])
            feat_dict = records[i]

            explanation = AnomalyDetector.generate_explanation(feat_dict, score, pred)

            if pred == "anomalous":
                anomalous_count += 1
            else:
                normal_count += 1

            # Persist or update MLAnomalyResult
            existing = (
                db.query(MLAnomalyResult)
                .filter(
                    MLAnomalyResult.processed_event_id == ev.id,
                    MLAnomalyResult.model_id == model_record.id,
                )
                .first()
            )

            if existing:
                existing.anomaly_score = score
                existing.prediction = pred
                existing.severity = sev
                existing.explanation = explanation
                existing.features_used = feat_dict
            else:
                result_record = MLAnomalyResult(
                    processed_event_id=ev.id,
                    model_id=model_record.id,
                    anomaly_score=score,
                    prediction=pred,
                    severity=sev,
                    explanation=explanation,
                    features_used=feat_dict,
                    created_at=datetime.now(timezone.utc),
                )
                db.add(result_record)

        db.commit()

        return {
            "success": True,
            "model_version": model_record.version,
            "events_analyzed": events_count,
            "anomalous_events": anomalous_count,
            "normal_events": normal_count,
        }

    @staticmethod
    def run_single_inference(db: Session, event_id: int) -> MLAnomalyResult:
        """Run ML anomaly detection on a single ProcessedSecurityEvent by ID."""
        model_record, detector = MLModelRegistry.load_active_model(db)
        if not model_record or not detector:
            raise ValueError("No active ML model is available. Train a model first using POST /api/ml/train.")

        ev = db.query(ProcessedSecurityEvent).filter(ProcessedSecurityEvent.id == event_id).first()
        if not ev:
            raise ValueError(f"Processed security event with ID {event_id} was not found.")

        all_events = db.query(ProcessedSecurityEvent).filter(
            ProcessedSecurityEvent.processing_status == "processed"
        ).all()

        feat_dict = FeatureBuilder.extract_event_features(ev, all_events)
        df = pd.DataFrame([feat_dict], columns=FEATURE_COLUMNS).fillna(0.0)
        X = PreprocessingService.prepare_feature_matrix(df, expected_schema=FEATURE_COLUMNS)

        scores, predictions, severities = detector.predict_anomaly(X)
        score = float(scores[0])
        pred = str(predictions[0])
        sev = str(severities[0])

        explanation = AnomalyDetector.generate_explanation(feat_dict, score, pred)

        existing = (
            db.query(MLAnomalyResult)
            .filter(
                MLAnomalyResult.processed_event_id == ev.id,
                MLAnomalyResult.model_id == model_record.id,
            )
            .first()
        )

        if existing:
            result_record = existing
            result_record.anomaly_score = score
            result_record.prediction = pred
            result_record.severity = sev
            result_record.explanation = explanation
            result_record.features_used = feat_dict
        else:
            result_record = MLAnomalyResult(
                processed_event_id=ev.id,
                model_id=model_record.id,
                anomaly_score=score,
                prediction=pred,
                severity=sev,
                explanation=explanation,
                features_used=feat_dict,
                created_at=datetime.now(timezone.utc),
            )
            db.add(result_record)

        db.commit()
        db.refresh(result_record)
        return result_record

    @staticmethod
    def get_statistics(db: Session) -> Dict[str, Any]:
        """Aggregate ML anomaly detection statistics."""
        active_model = MLModelRegistry.get_active_model_metadata(db)
        active_version = active_model.version if active_model else None

        total_results = db.query(MLAnomalyResult).count()
        normal_count = db.query(MLAnomalyResult).filter(MLAnomalyResult.prediction == "normal").count()
        anomalous_count = db.query(MLAnomalyResult).filter(MLAnomalyResult.prediction == "anomalous").count()

        sev_counts = (
            db.query(MLAnomalyResult.severity, func.count(MLAnomalyResult.id))
            .group_by(MLAnomalyResult.severity)
            .all()
        )

        by_severity = {"low": 0, "medium": 0, "high": 0, "critical": 0}
        for sev, count in sev_counts:
            if sev in by_severity:
                by_severity[sev] = count

        return {
            "active_model": active_version,
            "total_results": total_results,
            "normal": normal_count,
            "anomalous": anomalous_count,
            "by_severity": by_severity,
        }


import pandas as pd
