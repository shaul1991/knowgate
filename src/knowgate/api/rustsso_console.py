"""RustSSO 로그인으로 여는 읽기 전용 콘솔. 기본값은 꺼짐이고, 꺼져 있으면 라우트가 하나도 없다.

불변식
- 이 어댑터의 설정이 틀리면 이 라우트만 빠진다. 기동과 기존 로그인, `/status`, `/approvals`, `/inbox/`는 그대로다.
- 콜백의 제공자는 브라우저에 묶인 흐름 쿠키로만 고른다. 쿠키가 없으면 기존 OIDC 콜백이 요청을 그대로 받는다.
- 흐름은 코드를 교환하기 전에 소비하고, 흐름 쿠키는 어떤 결과에서든 지운다.
- 콘솔 세션이 여는 것은 `/console/status`와 `/console/status/api`뿐이다. Cloudflare Access 신원을 흉내 내지 않는다.
- 세션은 요청마다 스위치, 신원 표(테넌트·사용자·버전), 로컬 계정 상태, `status.read` 권한을 다시 확인한다.
- 응답과 로그에는 고정 문구와 사유 코드만 나간다.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import logging
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qs

from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.routing import APIRoute

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.auth.policy import is_allowed_email, normalize_email
from knowgate.auth.rustsso_oidc import (
    CALLBACK_PATH,
    FLOW_TTL_SECONDS,
    MAX_TOKEN_LENGTH,
    RustSsoAuthError,
    RustSsoConfigError,
    RustSsoOidcClient,
    RustSsoSubjectBinding,
    load_console_config,
)
from knowgate.auth.rustsso_store import SESSION_ABSOLUTE_SECONDS, PostgresRustSsoStore
from knowgate.auth.service import EmailAuthService
from knowgate.auth.web import SECURITY_HEADERS
from knowgate.config import Settings
from knowgate.status import StatusService

logger = logging.getLogger("knowgate.api.rustsso_console")

LOGIN_PATH = "/auth/oidc/rustsso/login"
LOGOUT_PATH = "/auth/oidc/rustsso/logout"
BACKCHANNEL_PATH = "/auth/oidc/backchannel-logout"
STATUS_PATH = "/console/status"
STATUS_API_PATH = "/console/status/api"
FLOW_COOKIE = "__Host-kg-rsso-flow"
SESSION_COOKIE = "__Host-kg-rsso-session"
STATUS_PERMISSION = "status.read"

_COOKIE_FLAGS: dict[str, Any] = {"path": "/", "secure": True, "httponly": True, "samesite": "lax"}
# issuer가 답하지 못한 것이지 요청이 틀린 것이 아니다. 백채널 로그아웃에서는 issuer가 다시 보낼 수 있어야 한다.
_UNAVAILABLE = frozenset({"issuer_unavailable", "discovery_mismatch", "invalid_jwks"})
_VISIBLE_INTEGRATIONS = frozenset({"jira_task_hub", "memory_write"})

# no-referrer 문서에서 폼을 그대로 보내면 브라우저가 `Origin: null`을 싣는다. 같은 출처 검사를 통과하도록 fetch로 보낸다.
_SCRIPT = """
document.querySelector("form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const note = document.querySelector("#result");
  try {
    const response = await fetch(event.target.action, {method: "POST", body: new URLSearchParams(new FormData(event.target))});
    if (!response.ok) throw new Error();
    const link = document.createElement("a");
    link.href = (await response.json()).provider_logout_url;
    link.textContent = "RustSSO에서도 로그아웃";
    document.querySelector("main").replaceChildren("로그아웃했습니다. ", link);
  } catch { note.textContent = "로그아웃하지 못했습니다. 새로고침한 뒤 다시 시도하세요."; }
});
"""
_STYLE = "body{font:16px/1.6 system-ui;margin:2rem auto;max-width:44rem;padding:0 1rem}td,th{padding:.2rem 1rem .2rem 0;text-align:left}"


def _csp_hash(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode() + "'"


_PAGE_CSP = (
    f"default-src 'none'; script-src {_csp_hash(_SCRIPT)}; style-src {_csp_hash(_STYLE)}; connect-src 'self'; "
    "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
)


def _secure(response: Response) -> Response:
    response.headers.update(SECURITY_HEADERS)
    if isinstance(response, HTMLResponse):
        response.headers["Content-Security-Policy"] = _PAGE_CSP
    return response


def _json(status_code: int, content: dict[str, Any]) -> Response:
    return _secure(JSONResponse(content, status_code))


def _page(status_code: int, body: str) -> Response:
    return _secure(HTMLResponse(
        '<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
        f"<title>KnowGate Console</title><style>{_STYLE}</style></head><body><main><h1>KnowGate Console</h1>{body}</main></body></html>",
        status_code,
    ))


def _csrf_token(session_id: str) -> str:
    """세션 쿠키에서 만든 값. HttpOnly 쿠키를 모르면 만들 수 없고, 이 값으로 쿠키를 되찾을 수도 없다."""
    return hmac.new(session_id.encode(), b"knowgate-rustsso-logout", hashlib.sha256).hexdigest()


async def _form_value(request: Request, name: str, limit: int) -> str | None:
    """urlencoded 본문에서 한 번만 나온 필드의 값. 형식이 다르거나 limit을 넘거나 필드가 겹치면 None이다."""
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/x-www-form-urlencoded":
        return None
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > limit:
            return None
    try:
        values = parse_qs(body.decode("ascii"), max_num_fields=8).get(name, [])
    except ValueError:
        return None
    return values[0] if len(values) == 1 else None


def _project_status(data: dict[str, Any]) -> dict[str, Any]:
    """상태 점검에서 콘솔에 보일 필드만 고른다. 테넌트, 작업, 규칙, 도구, 문서 통계, 승인함, 오류 문구는 뺀다."""

    def checks(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [{key: item[key] for key in ("id", "name", "status")} for item in items]

    return {
        "overall": data["overall"],
        "checked_at": data["checked_at"],
        "database": {key: data["database"].get(key) for key in ("status", "forced_rls")},
        "ai_components": checks(data["ai_components"]),
        "integrations": checks([item for item in data["integrations"] if item["id"] in _VISIBLE_INTEGRATIONS]),
    }


def _status_body(status: dict[str, Any], csrf_token: str) -> str:
    rows = [("Overall", status["overall"]), ("Database", status["database"]["status"])]
    rows += [(item["name"], item["status"]) for item in status["ai_components"] + status["integrations"]]
    table = "".join(f"<tr><th>{html.escape(name)}</th><td>{html.escape(state)}</td></tr>" for name, state in rows)
    return (
        f"<p>확인 시각: {html.escape(status['checked_at'])}</p><table>{table}</table>"
        f'<form method="post" action="{LOGOUT_PATH}"><input type="hidden" name="csrf_token" value="{csrf_token}">'
        f'<button>로그아웃</button></form><p id="result" role="status"></p><script>{_SCRIPT}</script>'
    )


def mount_rustsso_console(app: FastAPI, cfg: Settings, repo: object) -> None:
    """켜져 있고 설정이 맞을 때만 라우트를 등록한다. 어떤 설정 문제에도 예외를 올리지 않는다."""
    if not cfg.knowgate_rustsso_console_enabled:
        return
    status_service = getattr(app.state, "status_service", None)
    if status_service is None or not isinstance(repo, PostgresKnowledgeRepository):
        logger.warning("RustSSO console is disabled: it needs the configured status page and PostgreSQL storage")
        return
    try:
        base_url = cfg.knowgate_public_base_url.strip().rstrip("/")
        config = load_console_config(
            enabled=True,
            issuer=cfg.knowgate_rustsso_issuer,
            client_id=cfg.knowgate_rustsso_client_id,
            public_base_url=base_url,
            subject_map_json=cfg.knowgate_rustsso_subject_map_json,
        )
        if config is None:  # 사유는 load_console_config가 이미 남겼다
            return
        if any(binding.tenant_id != cfg.knowgate_default_tenant for binding in config.bindings):
            raise RustSsoConfigError("binding tenant_id must be the default tenant")
        client, store = RustSsoOidcClient(config), PostgresRustSsoStore(repo)
    except Exception as exc:  # noqa: BLE001 - 이 어댑터의 문제로 기존 로그인까지 멈추지 않는다
        reason = str(exc) if isinstance(exc, RustSsoConfigError) else type(exc).__name__
        logger.warning("RustSSO console is disabled: %s", reason)
        return
    app.state.rustsso_client = client
    _register(app, cfg, client, store, status_service, getattr(app.state, "auth_service", None))


def _register(
    app: FastAPI,
    cfg: Settings,
    client: RustSsoOidcClient,
    store: PostgresRustSsoStore,
    status_service: StatusService,
    auth_service: EmailAuthService | None,
) -> None:
    config, tenant_id = client.config, cfg.knowgate_default_tenant
    origin = config.public_base_url.lower().removesuffix(":443")

    def require_enabled() -> None:
        if not cfg.knowgate_rustsso_console_enabled:
            raise HTTPException(404, "Not Found")

    def account_enabled(binding: RustSsoSubjectBinding) -> bool:
        """정적 토큰과 같은 검사: 로컬 사용자가 관리 대상 이메일이면 퇴사·차단 상태를 확인한다."""
        email = normalize_email(binding.user_id)
        if auth_service is None or email is None or not is_allowed_email(email, auth_service.policy.allowed_domains):
            return True
        return not auth_service.store.employee_access(tenant_id, email).disabled

    def read_status(request: Request) -> tuple[int, dict[str, Any]]:
        """(HTTP 상태, 본문). 200일 때만 본문이 상태 정보이고, 아니면 고정 문구다."""
        require_enabled()
        try:
            session = store.validate_and_touch_session(
                tenant_id, request.cookies.get(SESSION_COOKIE), binding_for=config.binding_for
            )
            binding = config.binding_for(session.issuer, session.subject) if session else None
            if binding is None or not account_enabled(binding):
                return 401, {"detail": "Sign-in required"}
            if STATUS_PERMISSION not in binding.permissions:
                return 403, {"detail": "Forbidden"}
            return 200, _project_status(status_service.collect(live=False))
        except Exception as exc:  # noqa: BLE001 - DB 오류의 원문을 내보내지 않는다
            logger.warning("RustSSO console status failed: %s", type(exc).__name__)
            return 503, {"detail": "Temporarily unavailable"}

    @app.get(STATUS_API_PATH, include_in_schema=False)
    def console_status_api(request: Request) -> Response:
        return _json(*read_status(request))

    @app.get(STATUS_PATH, include_in_schema=False)
    def console_status(request: Request) -> Response:
        code, data = read_status(request)
        if code == 200:
            return _page(200, _status_body(data, _csrf_token(request.cookies[SESSION_COOKIE])))
        if code == 401:
            return _page(401, f'<p>로그인이 필요합니다.</p><p><a href="{LOGIN_PATH}">RustSSO로 로그인</a></p>')
        return _page(code, f"<p>{data['detail']}</p>")

    @app.get(LOGIN_PATH, include_in_schema=False)
    def login(request: Request) -> Response:
        require_enabled()
        wanted = request.query_params.getlist("next")
        if len(wanted) > 1:
            return _json(400, {"detail": "Invalid next path"})
        try:
            flow, authorize_url = client.begin_login(wanted[0] if wanted else None)
            handle = store.create_flow(tenant_id, flow)
        except RustSsoAuthError as exc:
            logger.warning("RustSSO console sign-in did not start: %s", exc.reason)
            if exc.reason == "invalid_next_path":
                return _json(400, {"detail": "Invalid next path"})
            return _json(503, {"detail": "Temporarily unavailable"})
        except Exception as exc:  # noqa: BLE001
            logger.warning("RustSSO console sign-in did not start: %s", type(exc).__name__)
            return _json(503, {"detail": "Temporarily unavailable"})
        response = _secure(RedirectResponse(authorize_url, 302))
        response.set_cookie(
            FLOW_COOKIE, f"{handle.flow_id}.{handle.browser_binding}", max_age=FLOW_TTL_SECONDS, **_COOKIE_FLAGS
        )
        return response

    def finish_login(request: Request, flow_cookie: str) -> Response:
        params = request.query_params.multi_items()
        states = [value for name, value in params if name == "state"]
        flow_id, _, browser_binding = flow_cookie.partition(".")
        try:
            # 소비가 먼저 커밋된다. 뒤의 어떤 실패도 같은 흐름을 되살리지 못한다.
            flow = store.consume_flow_atomically(
                tenant_id,
                flow_id=flow_id,
                browser_binding=browser_binding,
                state=states[0] if len(states) == 1 else None,
            )
            if flow is None:
                raise RustSsoAuthError("invalid_flow")
            result = client.complete_login(flow, params)
            if not account_enabled(result.binding):
                raise RustSsoAuthError("account_disabled")
            # 이 브라우저의 이전 세션은 다른 신원의 것일 수 있다. 같은 신원의 세션은 아래에서 함께 교체된다.
            store.revoke_session(tenant_id, request.cookies.get(SESSION_COOKIE))
            session_id = store.create_session_and_rotate(result)
        except RustSsoAuthError as exc:
            logger.warning("RustSSO console sign-in refused: %s", exc.reason)
            code = 503 if exc.reason in _UNAVAILABLE else 403 if exc.reason in ("unmapped_subject", "account_disabled") else 400
            return PlainTextResponse(f"Sign-in failed. Start again at {STATUS_PATH}", code)
        except Exception as exc:  # noqa: BLE001
            logger.warning("RustSSO console sign-in failed: %s", type(exc).__name__)
            return PlainTextResponse(f"Sign-in failed. Start again at {STATUS_PATH}", 503)
        logger.info("RustSSO console sign-in completed (refresh_outstanding=%s)", result.refresh_outstanding)
        response = RedirectResponse(result.next_path, 302)
        response.set_cookie(SESSION_COOKIE, session_id, max_age=SESSION_ABSOLUTE_SECONDS, **_COOKIE_FLAGS)
        return response

    # 콜백 처리기는 하나만 둔다. 이미 등록된 기존 OIDC 라우트는 떼어 내고 그 처리기를 그대로 부른다.
    legacy = next((r for r in app.router.routes if isinstance(r, APIRoute) and r.path == CALLBACK_PATH), None)
    legacy_handler: Callable[[Request], Any] | None = None
    if legacy is not None:
        app.router.routes.remove(legacy)
        legacy_handler = legacy.get_route_handler()

    @app.get(CALLBACK_PATH, include_in_schema=False)
    async def callback(request: Request) -> Response:
        flow_cookie = request.cookies.get(FLOW_COOKIE)
        if flow_cookie is None or not cfg.knowgate_rustsso_console_enabled:
            if legacy_handler is None:
                raise HTTPException(404, "Not Found")
            return await legacy_handler(request)
        response = _secure(await run_in_threadpool(finish_login, request, flow_cookie))
        response.delete_cookie(FLOW_COOKIE, **_COOKIE_FLAGS)
        return response

    @app.post(LOGOUT_PATH, include_in_schema=False)
    async def logout(request: Request) -> Response:
        require_enabled()
        session_id = request.cookies.get(SESSION_COOKIE, "")
        token = await _form_value(request, "csrf_token", 1024)
        same_origin = request.headers.getlist("origin") == [origin]
        if not same_origin or not session_id or not hmac.compare_digest((token or "").encode(), _csrf_token(session_id).encode()):
            return _json(403, {"detail": "Forbidden"})
        try:
            await run_in_threadpool(store.revoke_session, tenant_id, session_id)
        except Exception as exc:  # noqa: BLE001 - 세션이 살아 있으므로 쿠키를 남겨 다시 시도할 수 있게 한다
            logger.warning("RustSSO console logout failed: %s", type(exc).__name__)
            return _json(503, {"detail": "Temporarily unavailable"})
        # issuer는 부르지 않는다. 그쪽 로그아웃은 사용자가 링크를 열어 직접 확인한다.
        response = _json(200, {"signed_out": True, "provider_logout_url": f"{config.issuer}/oauth2/logout"})
        response.delete_cookie(SESSION_COOKIE, **_COOKIE_FLAGS)
        return response

    @app.post(BACKCHANNEL_PATH, include_in_schema=False)
    async def backchannel_logout(request: Request) -> Response:
        require_enabled()
        token = await _form_value(request, "logout_token", MAX_TOKEN_LENGTH + 1024)
        try:
            revoked = await run_in_threadpool(
                store.apply_backchannel_logout,
                tenant_id,
                lambda consume_jti: client.validate_logout_token(token, consume_jti=consume_jti),
            )
        except RustSsoAuthError as exc:
            logger.warning("RustSSO back-channel logout refused: %s", exc.reason)
            if exc.reason in _UNAVAILABLE:
                return _json(503, {"error": "temporarily_unavailable"})
            return _json(400, {"error": "invalid_request"})
        except Exception as exc:  # noqa: BLE001 - jti 기록도 되돌아갔으므로 issuer가 다시 보낼 수 있다
            logger.warning("RustSSO back-channel logout failed: %s", type(exc).__name__)
            return _json(503, {"error": "temporarily_unavailable"})
        logger.info("RustSSO back-channel logout revoked %d session(s)", revoked)
        return _json(200, {})
