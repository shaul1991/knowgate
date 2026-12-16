"""공급자 응답을 고정된 사유와 숫자로만 변환한다."""
from __future__ import annotations

import httpx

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


def classify(exc: Exception) -> tuple[str, int | None]:
    if isinstance(exc, httpx.HTTPStatusError):
        code = exc.response.status_code
        if code in (400, 403, 429):
            try:
                error = exc.response.json()["error"]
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
        if code == 429:
            return "rate_limit", code
        if code in (401, 403):
            return "auth", code
        return ("upstream" if code >= 500 else "request"), code
    if isinstance(exc, (httpx.TimeoutException, TimeoutError)):
        return "timeout", None
    if isinstance(exc, httpx.RequestError):
        return "network", None
    return "unknown", None
