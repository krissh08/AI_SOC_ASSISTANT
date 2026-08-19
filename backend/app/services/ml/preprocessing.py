import pandas as pd
import numpy as np
from typing import List, Tuple
from app.services.ml.feature_builder import FEATURE_COLUMNS


class PreprocessingService:
    """Preprocessing service to ensure clean, consistent numerical matrices for Isolation Forest."""

    @staticmethod
    def prepare_feature_matrix(df: pd.DataFrame, expected_schema: List[str] = FEATURE_COLUMNS) -> np.ndarray:
        """
        Ensure DataFrame matches expected feature schema, fills NaN/nulls with 0.0, and returns 2D float64 NumPy array.
        """
        # Reindex to enforce expected column order and handle missing columns
        aligned_df = df.reindex(columns=expected_schema, fill_value=0.0)

        # Fill nulls / NaNs
        aligned_df = aligned_df.fillna(0.0)

        # Convert all to float64 numpy array
        matrix = aligned_df.to_numpy(dtype=np.float64)
        return matrix
