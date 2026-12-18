"""공급자 응답에서 숫자만 추출한다. 프롬프트와 응답 본문은 기록기로 넘기지 않는다."""
from __future__ import annotations

import logging
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

from knowgate.adapters.ai.failure import classify, mark

logger = logging.getLogger(__name__)


def _count(value: Any) -> int | None:
    return value if type(value) is int and 0 <= value < 2**53 else None


@dataclass
class ModelCall:
    provider: str
    model: str
    operation: str
    input_tokens: int | None = None
    output_tokens: int | None = None
    total_tokens: int | None = None
    failed: bool = False
    reason: str = ""
    http_status: int | None = None

    def estimate(self, rates: tuple[float, float] | None) -> Decimal | None:
        if not rates or self.input_tokens is None or self.output_tokens is None:
            return None
        return (Decimal(str(rates[0])) * self.input_tokens + Decimal(str(rates[1])) * self.output_tokens) / 1_000_000

    def read(self, response: Any) -> None:
        if not isinstance(response, dict):
            return
        usage = response.get("usageMetadata") or response.get("usage")
        if not isinstance(usage, dict):
            return
        self.input_tokens = _count(usage.get("promptTokenCount", usage.get("prompt_tokens", usage.get("input_tokens"))))
        self.output_tokens = _count(usage.get("candidatesTokenCount", usage.get("completion_tokens", usage.get("output_tokens"))))
        # Gemini의 별도 사고 토큰도 출력에 포함한다. OpenAI completion_tokens에는 이미 포함된다.
        thoughts = _count(usage.get("thoughtsTokenCount"))
        if thoughts is not None:
            self.output_tokens = (self.output_tokens or 0) + thoughts
        self.total_tokens = _count(usage.get("totalTokenCount", usage.get("total_tokens")))
        if self.operation == "embed" and self.input_tokens is not None:
            self.output_tokens = 0
        if self.total_tokens is None and self.input_tokens is not None and self.output_tokens is not None:
            self.total_tokens = self.input_tokens + self.output_tokens


Recorder = Callable[[ModelCall], None]


@contextmanager
def track(record: Recorder | None, provider: str, model: str, operation: str) -> Iterator[ModelCall]:
    call = ModelCall(provider, model, operation)
    try:
        yield call
    except Exception as exc:
        call.failed = True
        call.reason, call.http_status = classify(exc)
        mark(exc, operation)
        raise
    finally:
        if record is not None:
            try:
                record(call)
            except Exception:
                # DB 오류에는 접속 정보 등이 들어갈 수 있다. 모델 응답에는 영향을 주지 않는다.
                logger.warning("Model usage recording failed")
