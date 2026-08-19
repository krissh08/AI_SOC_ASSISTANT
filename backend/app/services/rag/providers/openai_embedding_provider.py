import httpx
from typing import List, Optional
from app.services.rag.base_embedding_provider import BaseEmbeddingProvider
from app.core.config import settings


class OpenAIEmbeddingProvider(BaseEmbeddingProvider):
    """OpenAI HTTP client embedding provider using text-embedding-3-small via httpx."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        model_name: Optional[str] = None,
        dimension: Optional[int] = None,
    ):
        self._api_key = api_key or settings.EMBEDDING_API_KEY or settings.LLM_API_KEY
        self._model_name = model_name or settings.EMBEDDING_MODEL or "text-embedding-3-small"
        self._dimension = dimension or settings.EMBEDDING_DIMENSION or 384
        self._base_url = (settings.LLM_BASE_URL or "https://api.openai.com/v1").rstrip("/")

    @property
    def provider_name(self) -> str:
        return "openai"

    @property
    def dimension(self) -> int:
        return self._dimension

    def get_embedding(self, text: str) -> List[float]:
        """Make HTTP request to OpenAI Embeddings API endpoint."""
        if not self._api_key:
            raise ValueError("OpenAI API key is missing. Set EMBEDDING_API_KEY or LLM_API_KEY.")

        url = f"{self._base_url}/embeddings"
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }

        payload = {
            "model": self._model_name,
            "input": text,
        }

        try:
            with httpx.Client(timeout=30.0) as client:
                response = client.post(url, headers=headers, json=payload)
                response.raise_for_status()
                data = response.json()
                embedding = data["data"][0]["embedding"]
                if len(embedding) != self._dimension:
                    # Truncate or validate dimension
                    embedding = embedding[: self._dimension]
                return embedding
        except Exception as err:
            raise RuntimeError(f"OpenAI Embedding API call failed: {str(err)}")
