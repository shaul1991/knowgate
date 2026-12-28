"""공급자 응답을 고정된 사유와 숫자로만 변환한다."""
from __future__ import annotations

import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

REASONS = {
    "monthly_cap": "월 지출 한도 도달 · AI Studio에서 지출과 한도를 확인하세요.",
    "rate_limit": "요청량 또는 할당량 제한 · 공급자 한도와 재시도 시점을 확인하세요.",
    "auth": "인증 또는 권한 오류 · 키와 모델 접근 권한을 확인하세요.",
    "upstream": "공급자 서버 오류 · 공급자 상태를 확인하세요.",
    "timeout": "응답 시간 초과 · 연결과 지연 시간을 확인하세요.",
    "network": "네트워크 오류 · 공급자 연결을 확인하세요.",
    "request": "요청 거절 · 모델과 요청 설정을 확인하세요.",
    "unknown": "호출 또는 응답 처리 실패 · 서비스 로그를 확인하세요.",
}
OPERATIONS = {"embed": "임베딩 · 검색과 색인", "chat": "답변 생성", "rerank": "검색 결과 재정렬"}
_EFFECTS = {
    "embed": "검색이나 지식 저장을 하지 못했습니다. 자료가 없다는 뜻이 아닙니다.",
    "chat": "답변을 만들지 못했습니다. 자료가 없다는 뜻이 아닙니다.",
    "rerank": "기본 순위로 대신 처리해 답변이나 근거 부족 판단이 덜 정확할 수 있습니다.",
}
_collected: ContextVar[list[dict[str, Any]] | None] = ContextVar("ai_failures", default=None)


def _is_httpx(exc: Exception, name: str) -> bool:
    """isinstance(exc, httpx.<name>). 코어는 httpx를 불러올 수 없어, 이미 불러온 모듈에서 클래스를 꺼낸다."""
    cls = getattr(sys.modules.get("httpx"), name, None)
    return isinstance(cls, type) and isinstance(exc, cls)


def classify(exc: Exception) -> tuple[str, int | None]:
    if _is_httpx(exc, "HTTPStatusError"):
        code = exc.response.status_code  # type: ignore[attr-defined]
        if code in (400, 403, 429):
            try:
                error = exc.response.json()["error"]  # type: ignore[attr-defined]
                message = str(error.get("message", "")).lower()
                details = error.get("details")
                reasons = [i.get("reason") for i in details if isinstance(i, dict)] if isinstance(details, list) else []
                if any(r in ("API_KEY_INVALID", "API_KEY_EXPIRED", "API_KEY_SERVICE_BLOCKED") for r in reasons):
                    return "auth", code
                if code == 400 and ("api key not valid" in message or "api key expired" in message):
                    return "auth", code
                if code == 429 and ("monthly spending cap" in message or "monthly spend cap" in message):
                    return "monthly_cap", code
            except Exception:
                # 본문이 없거나 지원하지 않는 형식이어도 원래 HTTP 오류는 유지한다.
                pass
        if code in (402, 429):  # 402: 잔액·크레딧 소진
            return "rate_limit", code
        if code == 408:
            return "timeout", code
        if code in (401, 403):
            return "auth", code
        return ("upstream" if code >= 500 else "request"), code
    if _is_httpx(exc, "TimeoutException") or isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)):
        return "timeout", None
    if _is_httpx(exc, "RequestError"):
        return "network", None
    return "unknown", None


def require_text(raw: str) -> str:
    """근거가 부족하면 모델은 정해진 표식을 쓴다. 빈 답은 기권이 아니라 생성 실패다."""
    text = raw.strip()
    if not text:
        raise ValueError("Empty completion")
    return text


def mark(exc: Exception, operation: str) -> None:
    """호출 지점을 예외에 남긴다. 대체 처리로 예외가 사라지는 경우를 위해 수집 중이면 함께 모은다."""
    exc.ai_operation = operation  # type: ignore[attr-defined]
    failure = describe(exc)
    collected = _collected.get()
    if failure is not None and collected is not None and failure not in collected:
        collected.append(failure)


def describe(exc: Exception) -> dict[str, Any] | None:
    """AI 호출에서 난 예외만 고정 문구로 바꾼다. 예외 원문에는 키·URL·본문이 있을 수 있어 쓰지 않는다."""
    operation = getattr(exc, "ai_operation", None)
    if operation not in OPERATIONS:
        return None
    reason, code = classify(exc)
    return {
        "operation": operation,
        "reason": reason,
        "http_status": code,
        "message": f"{OPERATIONS[operation]} 실패: {REASONS[reason]} {_EFFECTS[operation]}",
    }


@contextmanager
def collect() -> Iterator[list[dict[str, Any]]]:
    failures: list[dict[str, Any]] = []
    token = _collected.set(failures)
    try:
        yield failures
    finally:
        _collected.reset(token)
