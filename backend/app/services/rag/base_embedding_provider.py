from abc import ABC, abstractmethod
from typing import List


class BaseEmbeddingProvider(ABC):
    """Abstract base class interface for embedding provider implementations."""

    @abstractmethod
    def get_embedding(self, text: str) -> List[float]:
        """Generate a dense vector embedding for input text string.

        Args:
            text: Input text chunk or query string.

        Returns:
            List of floats matching configured EMBEDDING_DIMENSION.
        """
        pass

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Return human-readable provider name (e.g. 'mock', 'openai', 'sentence_transformers')."""
        pass

    @property
    @abstractmethod
    def dimension(self) -> int:
        """Return vector dimension length (e.g. 384)."""
        pass
