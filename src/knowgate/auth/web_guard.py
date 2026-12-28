"""브라우저 화면·API가 함께 쓰는 요청 가드: 보안 헤더, 교차 출처(CSRF) 거부, 본문 크기 제한, 세션 확인.

auth.web은 같은 객체를 기존 이름(_secure 등)으로 다시 내보낸다. 다른 블럭은 이 모듈의 공개 이름을 쓴다.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

from fastapi import Request
from fastapi.responses import JSONResponse, Response

from knowgate.auth.service import EmailAuthService, ManageSession

CONTENT_SECURITY_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
    "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    # 토큰이 오가는 화면·응답은 브라우저·프록시에 저장하지 않는다
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
}
# 로그인 요청 본문 상한(이메일·코드만 담는다). 넘으면 형식 오류와 같게 처리한다.
MAX_BODY_BYTES = 4096
# 브라우저가 붙이는 Sec-Fetch-Site 중 허용하는 값(같은 출처의 화면, 또는 사용자가 직접 연 요청)
ALLOWED_FETCH_SITES = frozenset({"same-origin", "none"})
INVALID_BODY = object()


def secure(response: Response) -> Response:
    for key, value in SECURITY_HEADERS.items():
        response.headers[key] = value
    return response


def json_error(status_code: int, detail: str, headers: dict[str, str] | None = None) -> Response:
    return secure(JSONResponse(status_code=status_code, content={"detail": detail}, headers=headers))


def origin_of(url: str) -> str | None:
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return None
    if not parts.scheme or not parts.netloc:
        return None
    return f"{parts.scheme}://{parts.netloc}".lower()


BROWSER_SESSION_COOKIE = "__Host-knowgate-session"
BROWSER_REQUEST_HEADER = "x-knowgate-browser"


def browser_request(request: Request) -> bool:
    return request.headers.get(BROWSER_REQUEST_HEADER) == "1"


def cross_site_rejection(request: Request, allowed_origin: str | None) -> Response | None:
    """다른 사이트에서 보낸 요청이면 403 응답을 돌려준다(CSRF 방어, FastAPI 기본 동작에 기대지 않는다).

    - Content-Type은 application/json만(단순 폼·text/plain 요청은 사전 확인 없이 다른 사이트에서 보낼 수 있다)
    - Sec-Fetch-Site가 cross-site·same-site면 거부
    - Origin이 있으면 KNOWGATE_PUBLIC_BASE_URL의 출처나 요청 Host와 같아야 한다
    Origin·Sec-Fetch-Site를 보내지 않는 CLI 클라이언트는 그대로 통과한다.
    """
    if BROWSER_SESSION_COOKIE in request.cookies and not request.headers.get("authorization") and not browser_request(request):
        return json_error(403, "browser request header required")
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/json":
        return json_error(415, "content type must be application/json")
    fetch_site = request.headers.get("sec-fetch-site")
    if fetch_site is not None and fetch_site.strip().lower() not in ALLOWED_FETCH_SITES:
        return json_error(403, "cross-site request rejected")
    origin = request.headers.get("origin")
    if origin is None:
        return None
    normalized = origin_of(origin)
    if normalized is not None:
        if allowed_origin and normalized == allowed_origin:
            return None
        host = (request.headers.get("host") or "").strip().lower()
        if host and urlsplit(normalized).netloc == host:
            return None
    return json_error(403, "cross-site request rejected")


async def read_json_object(request: Request, *, max_bytes: int = MAX_BODY_BYTES) -> dict[str, Any] | object:
    """본문을 max_bytes까지만 읽어 JSON 객체로 해석한다. 아니면 INVALID_BODY."""
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > max_bytes:
            return INVALID_BODY
        chunks.append(chunk)
    try:
        payload = json.loads(b"".join(chunks))
    except (ValueError, UnicodeDecodeError):
        return INVALID_BODY
    return payload if isinstance(payload, dict) else INVALID_BODY


def bearer(request: Request) -> str | None:
    value = request.headers.get("authorization") or ""
    return value[len("Bearer "):].strip() if value.startswith("Bearer ") else None


def resolve_web_session(service: EmailAuthService, request: Request) -> ManageSession | None:
    if "authorization" in request.headers:
        return service.resolve_manage_session(bearer(request))
    return service.resolve_browser_session(request.cookies.get(BROWSER_SESSION_COOKIE))
