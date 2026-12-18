from __future__ import annotations

import httpx

from knowgate.adapters.ai.failure import require_text
from knowgate.adapters.ai.usage import Recorder, track
from knowgate.domain.models import ChatRequest, ChatResponse


class OpenAICompatibleChatAdapter:
    """Port 5C 구현체: OpenAI · OpenRouter · vLLM · Ollama 등 OpenAI 호환 엔드포인트 공용 어댑터."""

    def __init__(
        self,
        api_key: str,
        model: str = "gpt-4o-mini",
        base_url: str = "https://api.openai.com/v1",
        timeout: float = 30.0,
        recorder: Recorder | None = None,
        rates: tuple[float, float] | None = None,
    ) -> None:
        self.recorder = recorder
        self.rates = rates
        self.api_key = api_key
        self._model_id = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    @property
    def provider(self) -> str:
        return "openai_compat"

    @property
    def model_id(self) -> str:
        return self._model_id

    def complete(self, request: ChatRequest) -> ChatResponse:
        url = f"{self.base_url}/chat/completions"
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        payload = {
            "model": self._model_id,
            "temperature": request.temperature,
            "messages": [
                {"role": "system", "content": request.system_prompt},
                {"role": "user", "content": request.user_prompt},
            ],
        }
        with track(self.recorder, self.provider, self._model_id, "chat") as call, httpx.Client(timeout=self.timeout) as client:
            resp = client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
            call.read(data)
            text = require_text(data["choices"][0]["message"]["content"])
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
