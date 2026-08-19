import hashlib
import math
from typing import List
from app.services.rag.base_embedding_provider import BaseEmbeddingProvider
from app.core.config import settings


class MockEmbeddingProvider(BaseEmbeddingProvider):
    """Mock Embedding Provider generating deterministic 384-dimensional normalized vectors for testing and offline development."""

    def __init__(self, dimension: int = None):
        self._dim = dimension or settings.EMBEDDING_DIMENSION or 384

    @property
    def provider_name(self) -> str:
        return "mock"

    @property
    def dimension(self) -> int:
        return self._dim

    def get_embedding(self, text: str) -> List[float]:
        """Generate deterministic normalized float vector for text input."""
        clean_text = (text or "").strip().lower()

        # Generate base pseudo-random values seeded by string hash
        vec = []
        for i in range(self._dim):
            seed_str = f"{clean_text}:{i}"
            h = hashlib.sha256(seed_str.encode("utf-8")).hexdigest()
            val = (int(h[:8], 16) / 0xFFFFFFFF) - 0.5
            vec.append(val)

        # Keyword boost: boost specific dimensions based on security keywords to simulate semantic closeness
        keywords = ["authentication", "login", "brute", "privilege", "admin", "file", "mitre", "nist", "attack", "t1078", "t1110"]
        for idx, kw in enumerate(keywords):
            if kw in clean_text:
                for k in range(10):
                    dim_idx = (idx * 10 + k) % self._dim
                    vec[dim_idx] += 0.8

        # Normalize vector to unit length
        norm = math.sqrt(sum(v * v for v in vec))
        if norm > 0:
            vec = [v / norm for v in vec]

        return vec
