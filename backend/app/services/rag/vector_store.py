import numpy as np
from typing import List, Dict, Any, Tuple
from app.core.config import settings


class VectorStore:
    """Vector store utility providing vector dimension validation and NumPy cosine similarity calculation."""

    @staticmethod
    def validate_dimension(vec: List[float], expected_dim: int = None) -> List[float]:
        """Validate vector dimension matching configured EMBEDDING_DIMENSION."""
        target_dim = expected_dim or settings.EMBEDDING_DIMENSION or 384
        if not isinstance(vec, list) or len(vec) != target_dim:
            raise ValueError(
                f"Vector dimension mismatch. Expected {target_dim} float dimensions, received {len(vec) if isinstance(vec, list) else type(vec)}."
            )
        return vec

    @staticmethod
    def cosine_similarity(v1: List[float], v2: List[float]) -> float:
        """Calculate cosine similarity float value between two vectors (-1.0 to 1.0)."""
        u = np.array(v1, dtype=np.float32)
        v = np.array(v2, dtype=np.float32)

        norm_u = np.linalg.norm(u)
        norm_v = np.linalg.norm(v)

        if norm_u == 0.0 or norm_v == 0.0:
            return 0.0

        sim = float(np.dot(u, v) / (norm_u * norm_v))
        return round(sim, 4)
