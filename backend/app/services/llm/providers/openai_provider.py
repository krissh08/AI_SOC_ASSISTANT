import httpx
from typing import Dict, Any, Optional
from app.services.llm.base_provider import BaseLLMProvider
from app.core.config import settings


class OpenAILLMProvider(BaseLLMProvider):
    """OpenAI-compatible HTTP client LLM provider using httpx."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        model_name: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout: Optional[int] = None,
    ):
        self._api_key = api_key or settings.LLM_API_KEY
        self._model_name = model_name or settings.LLM_MODEL
        self._base_url = (base_url or settings.LLM_BASE_URL).rstrip("/")
        self._timeout = timeout or settings.LLM_TIMEOUT_SECONDS

    @property
    def provider_name(self) -> str:
        return "openai"

    @property
    def model_name(self) -> str:
        return self._model_name

    def generate_completion(self, prompt: str, system_instruction: str) -> str:
        """Make HTTP POST request to OpenAI-compatible Chat Completions API endpoint."""
        if not self._api_key:
            raise ValueError("OpenAI API key is missing. Set LLM_API_KEY in environment configuration.")

        url = f"{self._base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }

        payload = {
            "model": self._model_name,
            "messages": [
                {"role": "system", "content": system_instruction},
                {"role": "user", "content": prompt},
            ],
            "response_format": {"type": "json_object"},
            "max_tokens": settings.LLM_MAX_TOKENS,
            "temperature": 0.2,
        }

        try:
            with httpx.Client(timeout=float(self._timeout)) as client:
                response = client.post(url, headers=headers, json=payload)
                response.raise_for_status()
                data = response.json()
                choices = data.get("choices", [])
                if not choices:
                    raise ValueError("Empty choices list returned from LLM provider API.")
                return choices[0]["message"]["content"]
        except httpx.HTTPStatusError as err:
            status_code = err.response.status_code
            raise RuntimeError(f"LLM Provider API HTTP Error {status_code}: {err.response.text}")
        except Exception as err:
            raise RuntimeError(f"LLM Provider request failed: {str(err)}")
