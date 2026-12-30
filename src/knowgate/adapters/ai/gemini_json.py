"""Gemini as a paid model that answers with one JSON object and has a known highest cost.

An error says whether the call can have cost anything: PaidCallNotStartedError if the request was never sent,
GeminiJsonError if it may have been. Nothing is tried twice, because the first attempt may have been charged.
"""

from __future__ import annotations

import json
import math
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
_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")  # one segment of the URL path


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


def _validated(request: PaidJsonRequest) -> tuple[PaidJsonRequest, bytes]:
    """The request and its body, validated again because model_copy() and model_construct() skip validation."""
    try:
        request = PaidJsonRequest.model_validate(request)
        return request, _body(request)
    except (TypeError, ValueError, RecursionError):  # not chained: it can hold the text of the request
        raise EstimateUnknownError("the request is not valid") from None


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
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._api_key, self._model, self._usage_rates, self._krw_per_usd = api_key, model, usage_rates, krw_per_usd
        self._timeout, self._recorder, self._transport = timeout, recorder, transport

    @property
    def model_id(self) -> str:
        return self._model

    def estimate_max_cost_krw(self, request: PaidJsonRequest) -> Decimal:
        if not isinstance(self._model, str) or ".." in self._model or not _MODEL.fullmatch(self._model):
            raise EstimateUnknownError("the model name is not valid")
        request, body = _validated(request)
        # A token is at least one byte of the text. The API counts reasoning tokens in maxOutputTokens.
        return self._cost(len(body), request.max_output_tokens)

    def generate_json(self, request: PaidJsonRequest) -> PaidJsonResponse:
        body = self._checked_body(request)
        with httpx.Client(timeout=self._timeout, transport=self._transport) as client:
            try:
                with track(self._recorder, "gemini", self._model, "chat") as call:
                    response = client.post(
                        f"{GEMINI_BASE_URL}/models/{self._model}:generateContent", content=body,
                        headers={"x-goog-api-key": self._api_key, "Content-Type": "application/json"})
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
        rates = self._usage_rates.get(f"gemini/{self._model}")
        if not isinstance(rates, (tuple, list)) or len(rates) != 2:
            raise EstimateUnknownError("the price of the model is not set")
        return max_cost_krw(
            input_tokens, output_tokens, (_positive(rates[0]), _positive(rates[1])), _positive(self._krw_per_usd))

    def _checked_body(self, request: PaidJsonRequest) -> bytes:
        """What is sent, after every check that can be made without the network."""
        if not isinstance(self._api_key, str) or not re.fullmatch(r"[!-~]+", self._api_key):
            raise PaidCallNotStartedError("the API key is missing or cannot stand in a header")
        if type(self._timeout) not in (int, float) or not math.isfinite(self._timeout) or self._timeout <= 0:
            raise PaidCallNotStartedError("the timeout is not a number of seconds above zero")
        try:
            self.estimate_max_cost_krw(request)
            request, body = _validated(request)
        except EstimateUnknownError as exc:
            raise PaidCallNotStartedError(str(exc)) from None
        if any(contains_secret(text) for text in (
                request.system_prompt, request.user_prompt, json.dumps(request.response_schema, ensure_ascii=False))):
            raise PaidCallNotStartedError("the request contains a secret")
        return body
