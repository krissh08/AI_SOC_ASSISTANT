import os
import joblib
from sqlalchemy.orm import Session
from datetime import datetime, timezone
from typing import Dict, Any, Optional

from app.models.processed_security_event import ProcessedSecurityEvent
from app.models.ml_model import MLModel
from app.services.ml.feature_builder import FeatureBuilder, FEATURE_COLUMNS
from app.services.ml.preprocessing import PreprocessingService
from app.services.ml.anomaly_detector import AnomalyDetector
from app.services.ml.model_registry import MLModelRegistry

DEFAULT_MIN_SAMPLES = 50


class ModelTrainingService:
    """Service handling dataset validation, Isolation Forest fitting, artifact serialization, and model versioning."""

    @staticmethod
    def train_model(
        db: Session,
        n_estimators: int = 200,
        contamination: float = 0.05,
        random_state: int = 42,
        min_samples: int = DEFAULT_MIN_SAMPLES,
        force_retrain: bool = False,
    ) -> Dict[str, Any]:
        """Train a new Isolation Forest model on stored ProcessedSecurityEvent records."""

        # 1. Fetch eligible processed events
        events = (
            db.query(ProcessedSecurityEvent)
            .filter(ProcessedSecurityEvent.processing_status == "processed")
            .order_by(ProcessedSecurityEvent.timestamp.desc())
            .all()
        )

        total_samples = len(events)
        if total_samples < min_samples:
            return {
                "success": False,
                "message": f"Insufficient training data. Found {total_samples} usable samples, but minimum required is {min_samples}.",
                "model": None,
            }

        # 2. Build feature matrix
        df, event_ids = FeatureBuilder.build_feature_matrix(events)
        X = PreprocessingService.prepare_feature_matrix(df, expected_schema=FEATURE_COLUMNS)

        # 3. Fit AnomalyDetector
        detector = AnomalyDetector(
            n_estimators=n_estimators,
            contamination=contamination,
            random_state=random_state,
        )
        detector.fit(X)

        # 4. Evaluate scores on training set for metrics
        scores, predictions, severities = detector.predict_anomaly(X)
        anomalous_count = int((predictions == "anomalous").sum())

        metrics = {
            "training_samples": total_samples,
            "feature_count": len(FEATURE_COLUMNS),
            "estimated_contamination": contamination,
            "anomalies_predicted_in_training": anomalous_count,
            "mean_anomaly_score": float(scores.mean()),
            "max_anomaly_score": float(scores.max()),
            "min_anomaly_score": float(scores.min()),
        }

        # 5. Versioning & Model Path
        storage_dir = MLModelRegistry.get_model_storage_dir()
        existing_models_count = db.query(MLModel).count()
        new_version = f"1.0.{existing_models_count}"
        file_name = f"model_v{new_version}.joblib"
        model_path = os.path.join(storage_dir, file_name)

        # 6. Save serialized joblib artifact
        joblib.dump(detector, model_path)

        # 7. Archive previous active models
        db.query(MLModel).filter(MLModel.status == "active").update({"status": "archived"})

        # 8. Create new active MLModel record in DB
        ml_model_record = MLModel(
            model_name="security_event_anomaly_detector",
            model_type="IsolationForest",
            version=new_version,
            status="active",
            feature_schema=FEATURE_COLUMNS,
            training_samples=total_samples,
            contamination=contamination,
            model_path=model_path,
            metrics=metrics,
            trained_at=datetime.now(timezone.utc),
            created_at=datetime.now(timezone.utc),
        )

        db.add(ml_model_record)
        db.commit()
        db.refresh(ml_model_record)

        return {
            "success": True,
            "message": f"Successfully trained model version {new_version} on {total_samples} samples.",
            "model": ml_model_record,
        }
