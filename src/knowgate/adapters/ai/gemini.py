from __future__ import annotations

import math

import httpx

from knowgate.adapters.ai.failure import require_text
from knowgate.adapters.ai.usage import Recorder, track
from knowgate.domain.models import ChatRequest, ChatResponse

GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"

# taskType 사용 시 임베딩 공간 식별자 접미사 (taskType 없는 기존 벡터와 섞이지 않도록 가드가 구분)
RETRIEVAL_TASK_SUFFIX = "+retrieval-task"


class GeminiEmbeddingAdapter:
    """Port 5A 구현체: Google Gemini Embedding API (순수 임베딩 호출만 담당)."""

    def __init__(
        self,
        api_key: str,
        embed_model: str = "gemini-embedding-001",
        embed_dim: int = 768,
        timeout: float = 30.0,
        task_types: bool = True,
        recorder: Recorder | None = None,
    ) -> None:
        self.recorder = recorder
        if not api_key:
            raise ValueError("GEMINI_API_KEY is required for GeminiEmbeddingAdapter")
        self.api_key = api_key
        self._model_id = embed_model
        self._dim = embed_dim
        self.timeout = timeout
        # 검색 최적화 taskType: 질의 RETRIEVAL_QUERY, 문서 RETRIEVAL_DOCUMENT
        self._task_types = task_types

    @property
    def model_id(self) -> str:
        """임베딩 공간 식별자. taskType 사용 여부가 다르면 다른 공간으로 본다."""
        return f"{self._model_id}{RETRIEVAL_TASK_SUFFIX}" if self._task_types else self._model_id

    @property
    def dimension(self) -> int:
        return self._dim

    def embed(self, text: str) -> list[float]:
        """방향을 지정하지 않은 호출. taskType 사용 시 문서 임베딩과 같은 공간을 쓴다."""
        return self._embed(text, "RETRIEVAL_DOCUMENT" if self._task_types else None)

    def embed_query(self, text: str) -> list[float]:
        return self._embed(text, "RETRIEVAL_QUERY" if self._task_types else None)

    def embed_document(self, text: str) -> list[float]:
        return self._embed(text, "RETRIEVAL_DOCUMENT" if self._task_types else None)

    def _embed(self, text: str, task_type: str | None) -> list[float]:
        url = f"{GEMINI_BASE_URL}/models/{self._model_id}:embedContent"
        headers = {"x-goog-api-key": self.api_key, "Content-Type": "application/json"}
        payload: dict = {
            "model": f"models/{self._model_id}",
            "content": {"parts": [{"text": text}]},
            "outputDimensionality": self._dim,
        }
        if task_type:
            payload["taskType"] = task_type
        with track(self.recorder, "gemini", self._model_id, "embed") as call, httpx.Client(timeout=self.timeout) as client:
            resp = client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
            call.read(data)
            values = data["embedding"]["values"]
            # 잘못된 벡터를 통과시키면 검색에서는 '자료 없음'이 되고, 저장 오류에는 공급자 원문이 실린다.
            valid = isinstance(values, list) and len(values) == self._dim and all(type(v) in (int, float) for v in values)
            # 길이가 이 범위를 벗어나면 pgvector가 유사도를 제대로 계산하지 못한다. 영벡터와 NaN도 여기서 걸린다.
            if not valid or not 1e-3 < math.hypot(*values) < 1e15:
                raise ValueError("Invalid embedding vector")
            return values


class GeminiChatAdapter:
    """Port 5C 구현체: Google Gemini Chat API (중앙 ChatRequest를 받아 순수 HTTP 호출만 담당)."""

    def __init__(
        self,
        api_key: str,
        chat_model: str = "gemini-3.8-flash",
        timeout: float = 30.0,
        recorder: Recorder | None = None,
        rates: tuple[float, float] | None = None,
    ) -> None:
        self.recorder = recorder
        self.rates = rates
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
        with track(self.recorder, self.provider, self._model_id, "chat") as call, httpx.Client(timeout=self.timeout) as client:
            resp = client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
            call.read(data)
            text = require_text(data["candidates"][0]["content"]["parts"][0]["text"])
        in_tok = float(call.input_tokens or 0)
        out_tok = float(call.output_tokens or 0)
        return ChatResponse(
            text=text,
            provider=self.provider,
            model_id=self._model_id,
            input_tokens=in_tok,
            output_tokens=out_tok,
            cost_usd=float(call.estimate(self.rates) or 0),
        )
