from app.core.config import settings
from app.services.llm.base_provider import BaseLLMProvider
from app.services.llm.providers.mock_provider import MockLLMProvider
from app.services.llm.providers.openai_provider import OpenAILLMProvider


def get_llm_provider(provider_type: str = None) -> BaseLLMProvider:
    """Factory function returning configured LLM provider instance.

    Args:
        provider_type: Optional provider string override ('mock', 'openai', 'gemini'). Defaults to settings.LLM_PROVIDER.
    """
    selected = (provider_type or settings.LLM_PROVIDER or "mock").strip().lower()

    if selected == "openai":
        return OpenAILLMProvider()
    elif selected == "mock":
        return MockLLMProvider()
    else:
        # Default fallback to mock provider for safety
        return MockLLMProvider(model_name=f"mock-{selected}")
