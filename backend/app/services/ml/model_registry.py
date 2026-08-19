import os
import joblib
from sqlalchemy.orm import Session
from typing import Optional, Tuple
from app.models.ml_model import MLModel
from app.services.ml.anomaly_detector import AnomalyDetector

# Directory path for model storage
MODEL_STORAGE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "models"))


class MLModelRegistry:
    """Registry handling model storage directory management, DB queries, and joblib artifact loading."""

    @staticmethod
    def get_model_storage_dir() -> str:
        """Ensure model storage directory exists and return absolute path."""
        os.makedirs(MODEL_STORAGE_DIR, exist_ok=True)
        return MODEL_STORAGE_DIR

    @staticmethod
    def get_active_model_metadata(db: Session) -> Optional[MLModel]:
        """Query active MLModel record from database."""
        return db.query(MLModel).filter(MLModel.status == "active").order_by(MLModel.id.desc()).first()

    @staticmethod
    def load_active_model(db: Session) -> Tuple[Optional[MLModel], Optional[AnomalyDetector]]:
        """
        Retrieve active model metadata and deserialize model artifact from disk.
        Returns: (model_record: Optional[MLModel], detector: Optional[AnomalyDetector])
        """
        model_record = MLModelRegistry.get_active_model_metadata(db)
        if not model_record or not os.path.exists(model_record.model_path):
            return model_record, None

        try:
            detector = joblib.load(model_record.model_path)
            return model_record, detector
        except Exception:
            return model_record, None
