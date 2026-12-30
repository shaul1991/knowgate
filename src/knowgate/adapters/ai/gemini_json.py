"""Gemini as a paid model that answers with one JSON object and has a known highest cost.

An error says whether the call can have cost anything: PaidCallNotStartedError if the request was never sent,
GeminiJsonError if it may have been. Nothing is tried twice, because the first attempt may have been charged.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from decimal import Decimal

import httpx

from knowgate.adapters.ai.failure import classify
from knowgate.adapters.ai.gemini import GEMINI_BASE_URL
from knowgate.adapters.ai.usage import Recorder, track
from knowgate.domain.budget import (
    EstimateUnknownError,
    PaidCallNotStartedError,
    PaidJsonRequest,
    PaidJsonResponse,
    max_cost_krw,
)
from knowgate.domain.secret_text import contains_secret

Number = float | int | Decimal


class GeminiJsonError(Exception):
    """The call failed after the request may have been sent. Holds no text of the provider."""


def _positive(value: object) -> Decimal:
    number = Decimal(str(value)) if type(value) in (int, float, Decimal) else Decimal(0)
    if not number.is_finite() or number <= 0:
        raise EstimateUnknownError("the price of the model or the exchange rate is not set")
    return number


def _body(request: PaidJsonRequest) -> bytes:
    return json.dumps({
        "system_instruction": {"parts": [{"text": request.system_prompt}]},
        "contents": [{"role": "user", "parts": [{"text": request.user_prompt}]}],
        "generationConfig": {
            "temperature": request.temperature,
            "maxOutputTokens": request.max_output_tokens,
            "responseMimeType": "application/json",
            "responseSchema": request.response_schema,
        },
    }, ensure_ascii=False, allow_nan=False).encode()


def _used_tokens(answer: dict) -> tuple[int, int] | None:
    """Input and output tokens. Models that do not reason leave out thoughtsTokenCount."""
    usage = answer.get("usageMetadata")
    if not isinstance(usage, dict):
        return None
    counts = (usage.get("promptTokenCount"), usage.get("candidatesTokenCount"), usage.get("thoughtsTokenCount", 0))
    if not all(type(count) is int and count >= 0 for count in counts):
        return None
    return counts[0], counts[1] + counts[2]


class GeminiJsonAdapter:
    def __init__(
        self, *, api_key: str, model: str = "gemini-3.8-flash", usage_rates: Mapping[str, tuple[Number, Number]],
        krw_per_usd: Number | None, timeout: float = 30.0, recorder: Recorder | None = None,
        transport: httpx.BaseTransport | None = None, base_url: str = GEMINI_BASE_URL,
    ) -> None:
        self._api_key, self._model, self._usage_rates, self._krw_per_usd = api_key, model, usage_rates, krw_per_usd
        self._timeout, self._recorder, self._transport, self._base_url = timeout, recorder, transport, base_url

    @property
    def model_id(self) -> str:
        return self._model

    def estimate_max_cost_krw(self, request: PaidJsonRequest) -> Decimal:
        # A token is at least one byte of the text. The API counts reasoning tokens in maxOutputTokens.
        return self._cost(len(_body(request)), request.max_output_tokens)

    def generate_json(self, request: PaidJsonRequest) -> PaidJsonResponse:
        with httpx.Client(timeout=self._timeout, transport=self._transport) as client:
            http_request = self._checked_request(client, request)
            try:
                with track(self._recorder, "gemini", self._model, "chat") as call:
                    response = client.send(http_request)
                    response.raise_for_status()
                    answer = response.json()
                    call.read(answer)
                    parts = answer["candidates"][0]["content"]["parts"]
                    payload = json.loads("".join(part["text"] for part in parts if not part.get("thought")))
                    used = _used_tokens(answer)
                    return PaidJsonResponse(
                        payload=payload, model_id=self._model, input_tokens=used and used[0],
                        output_tokens=used and used[1], actual_cost_krw=used and self._cost(*used))
            except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout):
                raise PaidCallNotStartedError("no connection to the provider") from None
            except Exception as exc:  # noqa: BLE001 - any of them leaves the cost unknown
                # Not chained: these errors carry the API key in their request, or the text of the provider.
                reason, status = classify(exc)
                raise GeminiJsonError(f"the call failed: {reason}, HTTP status {status}") from None

    def _cost(self, input_tokens: int, output_tokens: int) -> Decimal:
        rates = self._usage_rates.get(f"gemini/{self._model}") or (None, None)
        return max_cost_krw(
            input_tokens, output_tokens, (_positive(rates[0]), _positive(rates[1])), _positive(self._krw_per_usd))

    def _checked_request(self, client: httpx.Client, request: PaidJsonRequest) -> httpx.Request:
        if not re.fullmatch(r"[!-~]+", self._api_key):  # anything else cannot stand in a header
            raise PaidCallNotStartedError("the API key is missing or malformed")
        if any(contains_secret(text) for text in (
                request.system_prompt, request.user_prompt, json.dumps(request.response_schema, ensure_ascii=False))):
            raise PaidCallNotStartedError("the request contains a secret")
        try:
            self.estimate_max_cost_krw(request)
            return client.build_request(
                "POST", f"{self._base_url}/models/{self._model}:generateContent", content=_body(request),
                headers={"x-goog-api-key": self._api_key, "Content-Type": "application/json"})
        except EstimateUnknownError as exc:
            raise PaidCallNotStartedError(str(exc)) from None
        except (TypeError, ValueError, httpx.InvalidURL):
            raise PaidCallNotStartedError("the request cannot be built") from None
