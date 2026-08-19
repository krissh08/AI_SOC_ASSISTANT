from app.core.config import settings
from app.services.rag.base_embedding_provider import BaseEmbeddingProvider
from app.services.rag.providers.mock_embedding_provider import MockEmbeddingProvider
from app.services.rag.providers.openai_embedding_provider import OpenAIEmbeddingProvider


def get_embedding_provider(provider_type: str = None) -> BaseEmbeddingProvider:
    """Factory function returning configured embedding provider instance.

    Args:
        provider_type: Optional provider override ('mock', 'openai'). Defaults to settings.EMBEDDING_PROVIDER.
    """
    selected = (provider_type or settings.EMBEDDING_PROVIDER or "mock").strip().lower()

    if selected == "openai":
        return OpenAIEmbeddingProvider()
    elif selected == "mock":
        return MockEmbeddingProvider()
    else:
        return MockEmbeddingProvider()
