"""이메일 인증 로그인 HTTP 경로(인증 불필요). KNOWGATE_AUTH_EMAIL_ENABLED=true일 때만 등록한다.

- GET /login, /login.js, /login.css: 외부 리소스 없는 자체 완결 화면(인라인 스크립트·스타일 없음, 엄격한 CSP)
- POST /auth/login/request {email}: 항상 202 {"status":"sent_if_allowed"} (IP별 한도 초과만 429)
- POST /auth/login/verify {email, code}: 성공 200 {token, expires_at, email}, 실패 400 {"detail":"invalid or expired code"},
  IP별·인스턴스 전체 검증 실패 상한 초과는 429

두 POST 경로는 본문을 직접 해석한다. 본문이 JSON이 아니거나 값이 틀려도 request는 202, verify는 400으로 같고
(입력값을 되돌려 보내는 422가 없다) 모든 응답에 보안 헤더가 붙는다. 다른 사이트에서 보낸 요청(CSRF)은
Content-Type(application/json만), Sec-Fetch-Site, Origin으로 거른다.

경로는 모두 상대 주소로 서로를 참조하므로 리버스 프록시 접두어(root_path) 아래에서도 동작한다.
"""

from __future__ import annotations

import html
import json
from typing import Any
from urllib.parse import urlsplit

from fastapi import BackgroundTasks, FastAPI, Request
from fastapi.responses import JSONResponse, Response
from starlette.concurrency import run_in_threadpool

from knowgate.auth.service import INVALID_CODE_MESSAGE, EmailAuthService, InvalidLoginCode, RateLimited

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
SENT_IF_ALLOWED = {"status": "sent_if_allowed"}
MCP_SERVER_NAME = "knowgate"
CODEX_TOKEN_ENV = "KNOWGATE_TOKEN"
# 로그인 요청 본문 상한(이메일·코드만 담는다). 넘으면 형식 오류와 같게 처리한다.
MAX_BODY_BYTES = 4096
# 브라우저가 붙이는 Sec-Fetch-Site 중 허용하는 값(같은 출처의 화면, 또는 사용자가 직접 연 요청)
_ALLOWED_FETCH_SITES = frozenset({"same-origin", "none"})
_INVALID_BODY = object()


def _client_ip(request: Request) -> str | None:
    # 리버스 프록시 뒤에서는 uvicorn --proxy-headers(FORWARDED_ALLOW_IPS)로 실제 클라이언트 주소가 들어온다
    return request.client.host if request.client else None


def _secure(response: Response) -> Response:
    for key, value in SECURITY_HEADERS.items():
        response.headers[key] = value
    return response


def _json_error(status_code: int, detail: str, headers: dict[str, str] | None = None) -> Response:
    return _secure(JSONResponse(status_code=status_code, content={"detail": detail}, headers=headers))


def _origin_of(url: str) -> str | None:
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return None
    if not parts.scheme or not parts.netloc:
        return None
    return f"{parts.scheme}://{parts.netloc}".lower()


def _cross_site_rejection(request: Request, allowed_origin: str | None) -> Response | None:
    """다른 사이트에서 보낸 요청이면 403 응답을 돌려준다(CSRF 방어, FastAPI 기본 동작에 기대지 않는다).

    - Content-Type은 application/json만(단순 폼·text/plain 요청은 사전 확인 없이 다른 사이트에서 보낼 수 있다)
    - Sec-Fetch-Site가 cross-site·same-site면 거부
    - Origin이 있으면 KNOWGATE_PUBLIC_BASE_URL의 출처나 요청 Host와 같아야 한다
    Origin·Sec-Fetch-Site를 보내지 않는 CLI 클라이언트는 그대로 통과한다.
    """
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/json":
        return _json_error(415, "content type must be application/json")
    fetch_site = request.headers.get("sec-fetch-site")
    if fetch_site is not None and fetch_site.strip().lower() not in _ALLOWED_FETCH_SITES:
        return _json_error(403, "cross-site request rejected")
    origin = request.headers.get("origin")
    if origin is None:
        return None
    normalized = _origin_of(origin)
    if normalized is not None:
        if allowed_origin and normalized == allowed_origin:
            return None
        host = (request.headers.get("host") or "").strip().lower()
        if host and urlsplit(normalized).netloc == host:
            return None
    return _json_error(403, "cross-site request rejected")


async def _read_json_object(request: Request) -> dict[str, Any] | object:
    """본문을 MAX_BODY_BYTES까지만 읽어 JSON 객체로 해석한다. 아니면 _INVALID_BODY."""
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > MAX_BODY_BYTES:
            return _INVALID_BODY
        chunks.append(chunk)
    try:
        payload = json.loads(b"".join(chunks))
    except (ValueError, UnicodeDecodeError):
        return _INVALID_BODY
    return payload if isinstance(payload, dict) else _INVALID_BODY


def _field(payload: dict[str, Any] | object, name: str) -> str | None:
    if not isinstance(payload, dict):
        return None
    value = payload.get(name)
    return value if isinstance(value, str) else None


def render_login_html(*, public_base_url: str, code_ttl_minutes: int, token_ttl_days: int) -> str:
    base = html.escape(public_base_url.rstrip("/"), quote=True)
    return f"""<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>KnowGate 로그인</title>
<link rel="stylesheet" href="login.css">
<script src="login.js" defer></script>
</head>
<body>
<main id="app" data-base-url="{base}" data-mcp-name="{MCP_SERVER_NAME}" data-codex-env="{CODEX_TOKEN_ENV}">
  <h1>KnowGate 로그인</h1>
  <p class="lead">팀 이메일로 인증하면 MCP 클라이언트에서 쓸 개인 API 토큰을 발급합니다.</p>

  <section id="step-email">
    <form id="form-email" novalidate>
      <label for="email">이메일</label>
      <input id="email" name="email" type="email" autocomplete="email" required maxlength="254"
             placeholder="name@example.com">
      <button type="submit">인증 코드 받기</button>
    </form>
  </section>

  <section id="step-code" hidden>
    <p class="notice">허용된 주소라면 인증 코드를 보냈습니다. 메일함을 확인하세요.
      코드는 {code_ttl_minutes}분 동안 한 번만 쓸 수 있습니다.</p>
    <form id="form-code" novalidate>
      <label for="code">인증 코드 6자리</label>
      <input id="code" name="code" inputmode="numeric" autocomplete="one-time-code" required
             maxlength="12" pattern="[0-9 ]{{6,12}}">
      <button type="submit">토큰 발급</button>
    </form>
    <button type="button" id="restart" class="link">다른 이메일로 다시 받기</button>
  </section>

  <section id="step-token" hidden>
    <p class="notice strong">토큰은 지금 한 번만 표시됩니다. 이 화면을 닫기 전에 안전한 곳에 복사하세요.</p>
    <dl class="meta">
      <dt>이메일</dt><dd id="token-email"></dd>
      <dt>만료</dt><dd id="token-expires"></dd>
    </dl>
    <div class="block">
      <div class="block-head"><span>개인 API 토큰</span><button type="button" class="copy" data-copy="token-value">복사</button></div>
      <pre id="token-value"></pre>
    </div>

    <h2>MCP 클라이언트 연결</h2>
    <p>원격 MCP 주소: <code id="mcp-url"></code></p>
    <div class="block">
      <div class="block-head"><span>Claude Code</span><button type="button" class="copy" data-copy="cmd-claude">복사</button></div>
      <pre id="cmd-claude"></pre>
    </div>
    <div class="block">
      <div class="block-head"><span>Codex</span><button type="button" class="copy" data-copy="cmd-codex">복사</button></div>
      <pre id="cmd-codex"></pre>
      <p class="hint">Codex는 토큰을 환경변수({CODEX_TOKEN_ENV})에서 읽습니다. 셸 시작 파일 등에 같은 변수를 설정해 두세요.</p>
    </div>
    <div class="block">
      <div class="block-head"><span>agy</span><button type="button" class="copy" data-copy="cmd-agy">복사</button></div>
      <pre id="cmd-agy"></pre>
    </div>
    <p class="warning">주의: 위 명령을 실행하면 토큰이 각 도구의 설정 파일이나 셸 기록에 평문으로 저장될 수 있습니다.
      다른 사람과 함께 쓰는 컴퓨터에서는 쓰지 말고, 토큰이 노출됐다고 생각되면 관리자에게 회수를 요청한 뒤 다시 발급받으세요.
      토큰은 기본 {token_ttl_days}일 뒤 만료되며, 만료되면 이 화면에서 다시 발급받습니다.</p>
  </section>

  <p id="message" class="message" role="status" aria-live="polite"></p>
</main>
</body>
</html>
"""


LOGIN_CSS = """:root { color-scheme: light dark; --fg: #1d1d1f; --bg: #f7f7f8; --card: #fff; --muted: #5f6368;
  --line: #d9d9de; --accent: #2457d6; --warn-bg: #fff6e0; --warn-fg: #6b4b00; --err: #b3261e; }
@media (prefers-color-scheme: dark) { :root { --fg: #e8e8ea; --bg: #141416; --card: #1d1d20; --muted: #a0a0a8;
  --line: #34343a; --accent: #7aa2ff; --warn-bg: #3a2f12; --warn-fg: #f3d488; --err: #ff8a80; } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--fg);
  font: 15px/1.6 -apple-system, BlinkMacSystemFont, "Segoe UI", "Noto Sans KR", sans-serif; }
main { max-width: 720px; margin: 40px auto; padding: 28px 24px; background: var(--card);
  border: 1px solid var(--line); border-radius: 12px; }
h1 { font-size: 22px; margin: 0 0 4px; }
h2 { font-size: 17px; margin: 28px 0 8px; }
.lead, .hint { color: var(--muted); }
.block .hint { margin: 0; padding: 0 12px 10px; }
label { display: block; font-weight: 600; margin: 16px 0 6px; }
input { width: 100%; padding: 10px 12px; font-size: 16px; border: 1px solid var(--line); border-radius: 8px;
  background: transparent; color: inherit; }
button { margin-top: 12px; padding: 10px 16px; font-size: 15px; border: 0; border-radius: 8px;
  background: var(--accent); color: #fff; cursor: pointer; }
button[disabled] { opacity: .6; cursor: progress; }
button.link { background: none; color: var(--accent); padding: 4px 0; }
button.copy { margin: 0; padding: 4px 10px; font-size: 13px; }
.notice { padding: 10px 12px; border-radius: 8px; background: var(--bg); }
.notice.strong { font-weight: 600; }
.warning { padding: 12px; border-radius: 8px; background: var(--warn-bg); color: var(--warn-fg); }
.message { min-height: 1.6em; color: var(--err); }
.meta { display: grid; grid-template-columns: max-content 1fr; gap: 4px 12px; }
.meta dt { color: var(--muted); }
.meta dd { margin: 0; }
.block { margin: 12px 0; border: 1px solid var(--line); border-radius: 8px; overflow: hidden; }
.block-head { display: flex; justify-content: space-between; align-items: center; padding: 6px 10px;
  border-bottom: 1px solid var(--line); font-weight: 600; }
pre { margin: 0; padding: 10px 12px; white-space: pre-wrap; word-break: break-all;
  font: 13px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; word-break: break-all; }
"""


LOGIN_JS = r"""(function () {
  "use strict";
  var app = document.getElementById("app");
  var message = document.getElementById("message");
  var stepEmail = document.getElementById("step-email");
  var stepCode = document.getElementById("step-code");
  var stepToken = document.getElementById("step-token");
  var emailInput = document.getElementById("email");
  var codeInput = document.getElementById("code");
  var currentEmail = "";

  function show(step) {
    [stepEmail, stepCode, stepToken].forEach(function (el) { el.hidden = el !== step; });
  }
  function say(text) { message.textContent = text || ""; }
  function setBusy(form, busy) {
    Array.prototype.forEach.call(form.querySelectorAll("button, input"), function (el) { el.disabled = busy; });
  }
  function post(path, body) {
    return fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Accept": "application/json" },
      body: JSON.stringify(body),
      credentials: "same-origin",
      cache: "no-store"
    });
  }
  function baseUrl() {
    var configured = (app.getAttribute("data-base-url") || "").replace(/\/+$/, "");
    if (configured) { return configured; }
    var here = window.location.href.split(/[?#]/)[0];
    return here.replace(/\/login\/?$/, "");
  }

  document.getElementById("form-email").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var email = emailInput.value.trim();
    if (!emailInput.checkValidity() || !email) { say("이메일 주소를 확인하세요."); return; }
    var form = ev.currentTarget;
    setBusy(form, true); say("");
    post("auth/login/request", { email: email }).then(function (res) {
      if (res.status === 429) { say("요청이 너무 많습니다. 잠시 후 다시 시도하세요."); return; }
      if (res.status !== 202) { say("요청을 처리하지 못했습니다. 잠시 후 다시 시도하세요."); return; }
      currentEmail = email;
      codeInput.value = "";
      show(stepCode);
      codeInput.focus();
    }).catch(function () {
      say("서버에 연결하지 못했습니다.");
    }).then(function () { setBusy(form, false); });
  });

  document.getElementById("form-code").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var code = codeInput.value.replace(/\s+/g, "");
    if (!/^[0-9]{6}$/.test(code)) { say("6자리 숫자 코드를 입력하세요."); return; }
    var form = ev.currentTarget;
    setBusy(form, true); say("");
    post("auth/login/verify", { email: currentEmail, code: code }).then(function (res) {
      if (res.status === 429) {
        say("시도가 너무 많습니다. 잠시 후 다시 시도하세요.");
        return null;
      }
      if (res.status !== 200) {
        say("코드가 올바르지 않거나 만료되었습니다. 다시 확인하거나 새 코드를 받으세요.");
        return null;
      }
      return res.json();
    }).then(function (data) {
      if (data && data.token) { showToken(data); }
    }).catch(function () {
      say("서버에 연결하지 못했습니다.");
    }).then(function () { setBusy(form, false); });
  });

  document.getElementById("restart").addEventListener("click", function () {
    currentEmail = ""; say(""); show(stepEmail); emailInput.focus();
  });

  function showToken(data) {
    var token = data.token;
    var mcpUrl = baseUrl() + "/mcp";
    var name = app.getAttribute("data-mcp-name") || "knowgate";
    var envName = app.getAttribute("data-codex-env") || "KNOWGATE_TOKEN";
    var header = "Authorization: Bearer " + token;
    document.getElementById("token-email").textContent = data.email || currentEmail;
    var expires = new Date(data.expires_at);
    document.getElementById("token-expires").textContent =
      isNaN(expires.getTime()) ? String(data.expires_at) : expires.toLocaleString();
    document.getElementById("token-value").textContent = token;
    document.getElementById("mcp-url").textContent = mcpUrl;
    document.getElementById("cmd-claude").textContent =
      "claude mcp add --transport http " + name + " " + mcpUrl + ' --header "' + header + '"';
    document.getElementById("cmd-codex").textContent =
      "export " + envName + '="' + token + '"\n' +
      "codex mcp add " + name + " --url " + mcpUrl + " --bearer-token-env-var " + envName;
    document.getElementById("cmd-agy").textContent =
      'agy mcp add --type http --header "' + header + '" ' + name + " " + mcpUrl;
    codeInput.value = "";
    say("");
    show(stepToken);
  }

  Array.prototype.forEach.call(document.querySelectorAll("button.copy"), function (btn) {
    btn.addEventListener("click", function () {
      var target = document.getElementById(btn.getAttribute("data-copy"));
      if (!target || !navigator.clipboard) { say("복사하지 못했습니다. 직접 선택해 복사하세요."); return; }
      navigator.clipboard.writeText(target.textContent).then(function () {
        var original = btn.textContent;
        btn.textContent = "복사됨";
        setTimeout(function () { btn.textContent = original; }, 1500);
      }, function () { say("복사하지 못했습니다. 직접 선택해 복사하세요."); });
    });
  });
})();
"""


def register_email_auth_routes(
    app: FastAPI,
    service: EmailAuthService,
    *,
    public_base_url: str,
) -> None:
    code_ttl_minutes = max(1, int(service.policy.code_ttl.total_seconds() // 60))
    token_ttl_days = max(1, service.policy.token_ttl.days)
    login_html = render_login_html(
        public_base_url=public_base_url.strip(),
        code_ttl_minutes=code_ttl_minutes,
        token_ttl_days=token_ttl_days,
    )

    @app.get("/login", include_in_schema=False)
    def login_page() -> Response:
        return _secure(Response(content=login_html, media_type="text/html; charset=utf-8"))

    @app.get("/login.js", include_in_schema=False)
    def login_script() -> Response:
        return _secure(Response(content=LOGIN_JS, media_type="text/javascript; charset=utf-8"))

    @app.get("/login.css", include_in_schema=False)
    def login_style() -> Response:
        return _secure(Response(content=LOGIN_CSS, media_type="text/css; charset=utf-8"))

    allowed_origin = _origin_of(public_base_url) if public_base_url.strip() else None

    @app.post("/auth/login/request", status_code=202)
    async def login_request(request: Request) -> Response:
        rejected = _cross_site_rejection(request, allowed_origin)
        if rejected is not None:
            return rejected
        # 본문이 틀려도 형식 오류 이메일과 같게 처리한다(IP 한도는 똑같이 센다)
        email = _field(await _read_json_object(request), "email")
        background = BackgroundTasks()
        try:
            # 응답 전에는 IP 한도 기록만 하고, 허용된 이메일의 코드 저장·발송은 응답 뒤에 한다(응답 시간으로 허용 여부를 알 수 없게)
            await run_in_threadpool(service.request_code, email, _client_ip(request), defer=background.add_task)
        except RateLimited as exc:
            return _json_error(429, "too many requests", {"Retry-After": str(exc.retry_after_seconds)})
        return _secure(JSONResponse(status_code=202, content=SENT_IF_ALLOWED, background=background))

    @app.post("/auth/login/verify")
    async def login_verify(request: Request) -> Response:
        rejected = _cross_site_rejection(request, allowed_origin)
        if rejected is not None:
            return rejected
        payload = await _read_json_object(request)
        try:
            issued = await run_in_threadpool(
                service.verify, _field(payload, "email"), _field(payload, "code"), _client_ip(request)
            )
        except InvalidLoginCode:
            return _json_error(400, INVALID_CODE_MESSAGE)
        except RateLimited as exc:
            return _json_error(429, "too many requests", {"Retry-After": str(exc.retry_after_seconds)})
        content: dict[str, Any] = {
            "token": issued.token,
            "expires_at": issued.expires_at.isoformat(),
            "email": issued.email,
        }
        return _secure(JSONResponse(status_code=200, content=content))
