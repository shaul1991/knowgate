from __future__ import annotations

import httpx

from knowgate.domain.models import ChatRequest, ChatResponse

GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"


class GeminiEmbeddingAdapter:
    """Port 5A 구현체: Google Gemini Embedding API (순수 임베딩 호출만 담당)."""

    def __init__(
        self,
        api_key: str,
        embed_model: str = "gemini-embedding-001",
        embed_dim: int = 768,
        timeout: float = 30.0,
    ) -> None:
        if not api_key:
            raise ValueError("GEMINI_API_KEY is required for GeminiEmbeddingAdapter")
        self.api_key = api_key
        self._model_id = embed_model
        self._dim = embed_dim
        self.timeout = timeout

    @property
    def model_id(self) -> str:
        return self._model_id

    @property
    def dimension(self) -> int:
        return self._dim

    def embed(self, text: str) -> list[float]:
        url = f"{GEMINI_BASE_URL}/models/{self._model_id}:embedContent"
        headers = {"x-goog-api-key": self.api_key, "Content-Type": "application/json"}
        payload = {
            "model": f"models/{self._model_id}",
            "content": {"parts": [{"text": text}]},
            "outputDimensionality": self._dim,
        }
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
        return data["embedding"]["values"]


class GeminiChatAdapter:
    """Port 5C 구현체: Google Gemini Chat API (중앙 ChatRequest를 받아 순수 HTTP 호출만 담당)."""

    def __init__(
        self,
        api_key: str,
        chat_model: str = "gemini-2.5-flash",
        timeout: float = 30.0,
    ) -> None:
        if not api_key:
            raise ValueError("GEMINI_API_KEY is required for GeminiChatAdapter")
        self.api_key = api_key
        self._model_id = chat_model
        self.timeout = timeout

    @property
    def provider(self) -> str:
        return "gemini"

    @property
    def model_id(self) -> str:
        return self._model_id

    def complete(self, request: ChatRequest) -> ChatResponse:
        url = f"{GEMINI_BASE_URL}/models/{self._model_id}:generateContent"
        headers = {"x-goog-api-key": self.api_key, "Content-Type": "application/json"}
        payload = {
            "system_instruction": {"parts": [{"text": request.system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": request.user_prompt}]}],
            "generationConfig": {"temperature": request.temperature},
        }
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()

        text = data["candidates"][0]["content"]["parts"][0]["text"].strip()
        usage = data.get("usageMetadata", {})
        in_tok = float(usage.get("promptTokenCount", 0))
        out_tok = float(usage.get("candidatesTokenCount", 0))
        cost_usd = round((in_tok * 0.15 + out_tok * 0.60) / 1_000_000, 6)
        return ChatResponse(
            text=text,
            provider=self.provider,
            model_id=self._model_id,
            input_tokens=in_tok,
            output_tokens=out_tok,
            cost_usd=cost_usd,
        )
