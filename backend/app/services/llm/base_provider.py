from abc import ABC, abstractmethod
from typing import Dict, Any, Optional


class BaseLLMProvider(ABC):
    """Abstract base class interface for LLM provider implementations."""

    @abstractmethod
    def generate_completion(self, prompt: str, system_instruction: str) -> str:
        """Generate text completion from LLM provider given user prompt and system instructions.

        Args:
            prompt: User evidence context payload string.
            system_instruction: System prompt specifying assistant role, rules, and JSON output format.

        Returns:
            Raw string response from LLM provider (expected to contain JSON).
        """
        pass

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Return human-readable provider name (e.g. 'mock', 'openai', 'gemini')."""
        pass

    @property
    @abstractmethod
    def model_name(self) -> str:
        """Return configured model identifier (e.g. 'gpt-4o-mini', 'mock-soc-v1')."""
        pass
