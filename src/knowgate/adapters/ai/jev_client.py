from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Any

import httpx

from knowgate.adapters.ai.usage import Recorder, track

DEFAULT_JEV_API_URL = "https://api.typesafe.ai/v1/systemone"
MAX_STATE_CHARS = 2000

_SECRET_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{16,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bATATT3x[A-Za-z0-9_=-]{10,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._-]{16,}\b", re.IGNORECASE),
    re.compile(r"-----BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE KEY-----"),
)


@dataclass(frozen=True)
class JevAnswer:
    choice: str | None
    confidence: float | None
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class JevDecisionResult:
    ok: bool
    answers: dict[str, JevAnswer] = field(default_factory=dict)
    reason: str = "ok"  # ok | no_api_key | empty_input | blocked_secret | request_error | invalid_response


def _contains_secret(text: str) -> bool:
    return any(pat.search(text) for pat in _SECRET_PATTERNS)


def _parse_confidence(raw_conf: Any) -> float | None:
    """bool, NaN, Inf, 범위 밖 값, 과대 정수(OverflowError)를 안전하게 거부."""
    if isinstance(raw_conf, bool) or not isinstance(raw_conf, (int, float)):
        return None
    try:
        val = float(raw_conf)
    except (OverflowError, ValueError):
        return None
    if not math.isfinite(val) or val < 0.0 or val > 1.0:
        return None
    return val


class JevSystemOneClient:
    """순수 TypeSafe Jev System One API 클라이언트 (커스텀 분류 프리셋·OMP 비의존).

    호출자가 정의한 `state`와 `questions`를 그대로 TypeSafe Jev API로 전송하고,
    검증된 `answers` 맵(`choice`, `confidence`)을 반환한다.

    보안·안정성 불변식:
    - 시크릿 패턴이 포함된 `state`는 외부 API를 호출하지 않고 `blocked_secret`으로 차단
    - `state`는 최대 `MAX_STATE_CHARS`(2000자)로 절단 전송
    - 네트워크 오류·타임아웃·비정상 JSON·비정상 confidence(bool/NaN/Inf/overflow)에도 예외를 전파하지 않음
    """

    def __init__(
        self,
        api_key: str,
        api_url: str = DEFAULT_JEV_API_URL,
        model: str = "jev-latest",
        timeout: float = 5.0,
        recorder: Recorder | None = None,
    ) -> None:
        self.recorder = recorder
        self.api_key = api_key.strip()
        self.api_url = api_url
        self.model = model
        self.timeout = timeout

    @property
    def is_configured(self) -> bool:
        return bool(self.api_key)

    def decide(self, state: str, questions: dict[str, Any]) -> JevDecisionResult:
        if not self.api_key:
            return JevDecisionResult(ok=False, reason="no_api_key")

        clean_state = (state or "").strip()
        if not clean_state or not isinstance(questions, dict) or not questions:
            return JevDecisionResult(ok=False, reason="empty_input")

        if _contains_secret(clean_state):
            return JevDecisionResult(ok=False, reason="blocked_secret")

        payload = {
            "model": self.model,
            "state": clean_state[:MAX_STATE_CHARS],
            "questions": questions,
        }
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        try:
            with track(self.recorder, "jev", self.model, "classify") as call, httpx.Client(timeout=self.timeout) as client:
                resp = client.post(self.api_url, headers=headers, json=payload)
                resp.raise_for_status()
                data = resp.json()
                call.read(data)
                if not isinstance(data, dict) or not isinstance(data.get("answers"), dict):
                    call.failed = True
                    return JevDecisionResult(ok=False, reason="invalid_response")
        except Exception:
            return JevDecisionResult(ok=False, reason="request_error")

        parsed: dict[str, JevAnswer] = {}
        for q_key, raw_ans in data["answers"].items():
            if not isinstance(q_key, str) or not isinstance(raw_ans, dict):
                continue
            raw_choice = raw_ans.get("choice")
            choice = raw_choice if isinstance(raw_choice, str) and raw_choice.strip() else None
            confidence = _parse_confidence(raw_ans.get("confidence"))
            parsed[q_key] = JevAnswer(choice=choice, confidence=confidence, raw=dict(raw_ans))

        return JevDecisionResult(ok=True, answers=parsed, reason="ok")
