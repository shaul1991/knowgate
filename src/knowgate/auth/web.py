"""이메일 인증 로그인 HTTP 경로(인증 불필요). KNOWGATE_AUTH_EMAIL_ENABLED=true일 때만 등록한다.

- GET /login, /login.js, /login.css: 외부 리소스 없는 자체 완결 화면(인라인 스크립트·스타일 없음, 엄격한 CSP)
- POST /auth/login/request {email}: 항상 202 {"status":"sent_if_allowed"} (IP별 한도 초과만 429)
- POST /auth/login/verify {email, code, purpose?}: 성공 200 {token, token_id, expires_at, email, session, session_expires_at},
  purpose="manage"면 토큰 없이 200 {email, session, session_expires_at}. 실패 400 {"detail":"invalid or expired code"},
  IP별·인스턴스 전체 검증 실패 상한 초과는 429
- POST /auth/tokens/list, POST /auth/tokens/revoke {id | all:true}: 본인 토큰 관리. Authorization: Bearer <관리 세션>
  (이메일 인증 직후 받는 짧은 서명 값, MCP·API에는 쓸 수 없음). 세션이 없거나 만료면 401.

두 POST 경로는 본문을 직접 해석한다. 본문이 JSON이 아니거나 값이 틀려도 request는 202, verify는 400으로 같고
(입력값을 되돌려 보내는 422가 없다) 모든 응답에 보안 헤더가 붙는다. 다른 사이트에서 보낸 요청(CSRF)은
Content-Type(application/json만), Sec-Fetch-Site, Origin으로 거른다.

경로는 모두 상대 주소로 서로를 참조하므로 리버스 프록시 접두어(root_path) 아래에서도 동작한다.
"""

from __future__ import annotations

import html
import json
from collections.abc import Callable
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from fastapi import BackgroundTasks, FastAPI, Request
from fastapi.responses import JSONResponse, Response
from starlette.concurrency import run_in_threadpool

from uuid import UUID

from knowgate.auth.service import INVALID_CODE_MESSAGE, EmailAuthService, InvalidLoginCode, ManageSession, RateLimited
from knowgate.auth.store import ApiTokenRecord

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


BROWSER_SESSION_COOKIE = "__Host-knowgate-session"
BROWSER_REQUEST_HEADER = "x-knowgate-browser"


def _browser_request(request: Request) -> bool:
    return request.headers.get(BROWSER_REQUEST_HEADER) == "1"


def _cross_site_rejection(request: Request, allowed_origin: str | None) -> Response | None:
    """다른 사이트에서 보낸 요청이면 403 응답을 돌려준다(CSRF 방어, FastAPI 기본 동작에 기대지 않는다).

    - Content-Type은 application/json만(단순 폼·text/plain 요청은 사전 확인 없이 다른 사이트에서 보낼 수 있다)
    - Sec-Fetch-Site가 cross-site·same-site면 거부
    - Origin이 있으면 KNOWGATE_PUBLIC_BASE_URL의 출처나 요청 Host와 같아야 한다
    Origin·Sec-Fetch-Site를 보내지 않는 CLI 클라이언트는 그대로 통과한다.
    """
    if BROWSER_SESSION_COOKIE in request.cookies and not request.headers.get("authorization") and not _browser_request(request):
        return _json_error(403, "browser request header required")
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


async def _read_json_object(request: Request, *, max_bytes: int = MAX_BODY_BYTES) -> dict[str, Any] | object:
    """본문을 max_bytes까지만 읽어 JSON 객체로 해석한다. 아니면 _INVALID_BODY."""
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > max_bytes:
            return _INVALID_BODY
        chunks.append(chunk)
    try:
        payload = json.loads(b"".join(chunks))
    except (ValueError, UnicodeDecodeError):
        return _INVALID_BODY
    return payload if isinstance(payload, dict) else _INVALID_BODY


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _token_view(record: ApiTokenRecord, now: datetime) -> dict[str, Any]:
    """관리 화면에 보여 줄 토큰 정보(해시·역할·tenant는 내보내지 않는다)."""
    return {
        "id": str(record.id),
        "label": record.label,
        "status": record.status(now),
        "created_at": _iso(record.created_at),
        "expires_at": _iso(record.expires_at),
        "last_used_at": _iso(record.last_used_at),
        "revoked_at": _iso(record.revoked_at),
    }


def _bearer(request: Request) -> str | None:
    value = request.headers.get("authorization") or ""
    return value[len("Bearer "):].strip() if value.startswith("Bearer ") else None


def resolve_web_session(service: EmailAuthService, request: Request) -> ManageSession | None:
    if "authorization" in request.headers:
        return service.resolve_manage_session(_bearer(request))
    return service.resolve_browser_session(request.cookies.get(BROWSER_SESSION_COOKIE))


def _field(payload: dict[str, Any] | object, name: str) -> str | None:
    if not isinstance(payload, dict):
        return None
    value = payload.get(name)
    return value if isinstance(value, str) else None


def render_login_html(
    *,
    public_base_url: str,
    mcp_server_name: str,
    code_ttl_minutes: int,
    token_ttl_days: int,
    oidc_provider_name: str | None = None,
) -> str:
    base = html.escape(public_base_url.rstrip("/"), quote=True)
    name = html.escape(mcp_server_name, quote=True)
    sso_block = ""
    if oidc_provider_name and oidc_provider_name.strip():
        esc_provider = html.escape(oidc_provider_name.strip())
        sso_block = (
            '\n    <div class="sso-box">'
            f'\n      <p class="hint">또는 조직 SSO로 로그인</p>'
            '\n      <div class="actions">'
            f'\n        <a class="btn-link" href="auth/oidc/login">{esc_provider} 로그인 (SSO)</a>'
            f'\n        <a class="btn-link secondary" href="auth/oidc/login?purpose=token">{esc_provider}로 새 MCP 토큰 발급</a>'
            '\n      </div>'
            '\n    </div>'
        )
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
<main id="app" data-base-url="{base}" data-mcp-name="{name}" data-codex-env="{CODEX_TOKEN_ENV}">
  <h1>KnowGate 로그인</h1>
  <p class="lead">팀 이메일로 인증하면 MCP 클라이언트에서 쓸 개인 API 토큰을 발급하거나, 내 토큰을 확인·회수할 수 있습니다.</p>

  <section id="step-email">
    <form id="form-email" novalidate>
      <label for="email">이메일</label>
      <input id="email" name="email" type="email" autocomplete="email" required maxlength="254"
             placeholder="name@example.com">
      <button type="submit">인증 코드 받기</button>
    </form>{sso_block}
  </section>

  <section id="step-code" hidden>
    <p class="notice">허용된 주소라면 인증 코드를 보냈습니다. 메일함을 확인하세요.
      코드는 {code_ttl_minutes}분 동안 한 번만 쓸 수 있습니다.</p>
    <form id="form-code" novalidate>
      <label for="code">인증 코드 6자리</label>
      <input id="code" name="code" inputmode="numeric" autocomplete="one-time-code" required
             maxlength="12" pattern="[0-9 ]{{6,12}}">
      <div class="actions">
        <button type="submit" id="btn-issue">새 토큰 발급</button>
        <button type="button" id="btn-manage" class="secondary">토큰 관리만 (발급 안 함)</button>
      </div>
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
      <div class="block-head"><span>1. 토큰을 셸 변수로 받기</span><button type="button" class="copy" data-copy="cmd-read">복사</button></div>
      <pre id="cmd-read"></pre>
      <p class="hint">실행한 뒤 토큰을 붙여넣고 Enter를 누릅니다. 화면과 셸 기록에 토큰이 남지 않습니다.
        아래 명령은 이 변수를 씁니다.</p>
    </div>
    <div class="block">
      <div class="block-head"><span>2. Claude Code</span><button type="button" class="copy" data-copy="cmd-claude">복사</button></div>
      <pre id="cmd-claude"></pre>
      <p class="hint">이미 같은 이름으로 등록돼 있으면 먼저 <code id="cmd-claude-remove"></code>로 지웁니다.</p>
    </div>
    <div class="block">
      <div class="block-head"><span>2. Codex</span><button type="button" class="copy" data-copy="cmd-codex">복사</button></div>
      <pre id="cmd-codex"></pre>
      <p class="hint">Codex는 실행할 때마다 환경변수({CODEX_TOKEN_ENV})에서 토큰을 읽습니다. Codex를 여는 셸에 이 변수가 있어야 합니다.</p>
    </div>
    <div class="block">
      <div class="block-head"><span>2. agy</span><button type="button" class="copy" data-copy="cmd-agy">복사</button></div>
      <pre id="cmd-agy"></pre>
    </div>
    <p class="warning">주의: 등록하면 토큰이 각 도구의 설정 파일에 평문으로 저장될 수 있습니다(Codex 제외).
      다른 사람과 함께 쓰는 컴퓨터에서는 쓰지 마세요. 토큰이 노출됐다고 생각되면 아래 '내 토큰'에서 회수하고 새로 발급받으세요.
      토큰은 기본 {token_ttl_days}일 뒤 만료되며, 만료되면 이 화면에서 다시 발급받습니다.</p>
  </section>

  <section id="step-manage" hidden>
    <h2>내 토큰</h2>
    <p class="hint">이메일 <strong id="manage-email"></strong>로 발급된 토큰입니다. 토큰 원문은 서버에 저장하지 않아 다시 볼 수 없습니다.
      로그인은 <span id="manage-expires"></span>에 만료됩니다.</p>
    <div class="table-wrap">
      <table>
        <thead><tr><th>상태</th><th>메모</th><th>발급</th><th>만료</th><th>마지막 사용</th><th></th></tr></thead>
        <tbody id="tokens-body"></tbody>
      </table>
    </div>
    <p id="tokens-empty" class="hint" hidden>발급된 토큰이 없습니다.</p>
    <div class="actions">
      <button type="button" id="revoke-all" class="danger">사용 중인 토큰 모두 회수</button>
      <button type="button" id="refresh" class="link">새로 고침</button>
      <button type="button" id="reauth-token" class="secondary">새 MCP 토큰 발급</button>
      <button type="button" id="logout" class="secondary">로그아웃</button>
    </div>
  </section>

  <p id="message" class="message" role="status" aria-live="polite"></p>
</main>
</body>
</html>
"""


LOGIN_CSS = """:root { color-scheme: light dark; --fg: #1d1d1f; --bg: #f7f7f8; --card: #fff; --muted: #5f6368;
  --line: #d9d9de; --accent: #2457d6; --warn-bg: #fff6e0; --warn-fg: #6b4b00; --err: #b3261e; --ok: #1e7a3c; }
@media (prefers-color-scheme: dark) { :root { --fg: #e8e8ea; --bg: #141416; --card: #1d1d20; --muted: #a0a0a8;
  --line: #34343a; --accent: #7aa2ff; --warn-bg: #3a2f12; --warn-fg: #f3d488; --err: #ff8a80; --ok: #7bd88f; } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--fg);
  font: 15px/1.6 -apple-system, BlinkMacSystemFont, "Segoe UI", "Noto Sans KR", sans-serif; }
main { max-width: 760px; margin: 40px auto; padding: 28px 24px; background: var(--card);
  border: 1px solid var(--line); border-radius: 12px; }
@media (max-width: 600px) { main { margin: 0; border-radius: 0; border-width: 0 0 1px; padding: 20px 16px; } }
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
button.secondary { background: transparent; color: var(--accent); border: 1px solid var(--accent); }
button.danger { background: var(--err); }
button.small { margin: 0; padding: 4px 10px; font-size: 13px; }
button.link { background: none; color: var(--accent); padding: 4px 0; }
button.copy { margin: 0; padding: 4px 10px; font-size: 13px; }
.actions { display: flex; flex-wrap: wrap; gap: 8px 12px; align-items: center; }
.sso-box { margin-top: 20px; padding-top: 16px; border-top: 1px solid var(--line); }
a.btn-link { display: inline-block; padding: 10px 16px; font-size: 15px; border-radius: 8px;
  background: var(--accent); color: #fff; text-decoration: none; }
a.btn-link.secondary { background: transparent; color: var(--accent); border: 1px solid var(--accent); }
.notice { padding: 10px 12px; border-radius: 8px; background: var(--bg); }
.notice.strong { font-weight: 600; }
.warning { padding: 12px; border-radius: 8px; background: var(--warn-bg); color: var(--warn-fg); }
.message { min-height: 1.6em; color: var(--err); }
.message.ok { color: var(--ok); }
.meta { display: grid; grid-template-columns: max-content 1fr; gap: 4px 12px; }
.meta dt { color: var(--muted); }
.meta dd { margin: 0; }
.block { margin: 12px 0; border: 1px solid var(--line); border-radius: 8px; overflow: hidden; }
.block-head { display: flex; justify-content: space-between; align-items: center; padding: 6px 10px;
  border-bottom: 1px solid var(--line); font-weight: 600; }
pre { margin: 0; padding: 10px 12px; white-space: pre-wrap; word-break: break-all;
  font: 13px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; word-break: break-all; }
.table-wrap { overflow-x: auto; border: 1px solid var(--line); border-radius: 8px; }
table { width: 100%; border-collapse: collapse; font-size: 14px; }
th, td { padding: 8px 10px; text-align: left; border-bottom: 1px solid var(--line); white-space: nowrap; }
tbody tr:last-child td { border-bottom: 0; }
th { color: var(--muted); font-weight: 600; }
tr.inactive td { color: var(--muted); }
.badge { display: inline-block; padding: 0 8px; border-radius: 999px; font-size: 12px; border: 1px solid currentColor; }
.badge.active { color: var(--ok); }
.badge.current { color: var(--accent); margin-left: 6px; }
"""


LOGIN_JS = r"""(function () {
  "use strict";
  var app = document.getElementById("app");
  var message = document.getElementById("message");
  var stepEmail = document.getElementById("step-email");
  var stepCode = document.getElementById("step-code");
  var stepToken = document.getElementById("step-token");
  var stepManage = document.getElementById("step-manage");
  var emailInput = document.getElementById("email");
  var codeInput = document.getElementById("code");
  var formCode = document.getElementById("form-code");
  var currentEmail = "";
  var loggedIn = false;
  var expiryTimer;
  var sessionVersion = 0;
  var currentTokenId = "";
  var STATUS = { active: "사용 중", expired: "만료", revoked: "회수됨" };

  function show(steps) {
    [stepEmail, stepCode, stepToken, stepManage].forEach(function (el) { el.hidden = steps.indexOf(el) < 0; });
  }
  function say(text, ok) { message.textContent = text || ""; message.className = ok ? "message ok" : "message"; }
  function setBusy(root, busy) {
    Array.prototype.forEach.call(root.querySelectorAll("button, input"), function (el) { el.disabled = busy; });
  }
  function post(path, body) {
    var headers = { "Content-Type": "application/json", "Accept": "application/json", "X-KnowGate-Browser": "1" };
    return fetch(path, {
      method: "POST", headers: headers, body: JSON.stringify(body || {}),
      credentials: "same-origin", cache: "no-store"
    });
  }
  function baseUrl() {
    var configured = (app.getAttribute("data-base-url") || "").replace(/\/+$/, "");
    if (configured) { return configured; }
    var here = window.location.href.split(/[?#]/)[0];
    return here.replace(/\/login\/?$/, "");
  }
  function fmt(value) {
    if (!value) { return "-"; }
    var d = new Date(value);
    return isNaN(d.getTime()) ? String(value) : d.toLocaleString();
  }
  function cell(row, text) {
    var td = document.createElement("td");
    td.textContent = text;
    row.appendChild(td);
    return td;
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
      show([stepCode]);
      codeInput.focus();
    }).catch(function () {
      say("서버에 연결하지 못했습니다.");
    }).then(function () { setBusy(form, false); });
  });

  function verify(purpose) {
    var code = codeInput.value.replace(/\s+/g, "");
    if (!/^[0-9]{6}$/.test(code)) { say("6자리 숫자 코드를 입력하세요."); return; }
    setBusy(formCode, true); say("");
    post("auth/login/verify", { email: currentEmail, code: code, purpose: purpose, browser: true }).then(function (res) {
      if (res.status === 429) { say("시도가 너무 많습니다. 잠시 후 다시 시도하세요."); return null; }
      if (res.status !== 200) {
        say("코드가 올바르지 않거나 만료되었습니다. 다시 확인하거나 새 코드를 받으세요.");
        return null;
      }
      return res.json();
    }).then(function (data) {
      if (!data) { return; }
      codeInput.value = "";
      useSession(data);
      if (data.token) {
        currentTokenId = data.token_id || "";
        showToken(data);
        show([stepToken, stepManage]);
      } else {
        currentTokenId = "";
        show([stepManage]);
      }
      loadTokens();
    }).catch(function () {
      say("서버에 연결하지 못했습니다.");
    }).then(function () { setBusy(formCode, false); });
  }
  formCode.addEventListener("submit", function (ev) { ev.preventDefault(); verify("token"); });
  document.getElementById("btn-manage").addEventListener("click", function () { verify("manage"); });

  document.getElementById("restart").addEventListener("click", function () {
    currentEmail = ""; say(""); show([stepEmail]); emailInput.focus();
  });

  function showToken(data) {
    var token = data.token;
    var mcpUrl = baseUrl() + "/mcp";
    var name = app.getAttribute("data-mcp-name") || "knowgate";
    var envName = app.getAttribute("data-codex-env") || "KNOWGATE_TOKEN";
    var header = "Authorization: Bearer $" + envName;
    document.getElementById("token-email").textContent = data.email || currentEmail;
    document.getElementById("token-expires").textContent = fmt(data.expires_at);
    document.getElementById("token-value").textContent = token;
    document.getElementById("mcp-url").textContent = mcpUrl;
    document.getElementById("cmd-read").textContent = "read -rs " + envName + " && export " + envName;
    document.getElementById("cmd-claude").textContent =
      "claude mcp add --transport http -s user " + name + " " + mcpUrl + ' --header "' + header + '"';
    document.getElementById("cmd-claude-remove").textContent = "claude mcp remove " + name + " -s user";
    document.getElementById("cmd-codex").textContent =
      "codex mcp add " + name + " --url " + mcpUrl + " --bearer-token-env-var " + envName;
    document.getElementById("cmd-agy").textContent =
      'agy mcp add --type http --header "' + header + '" ' + name + " " + mcpUrl;
  }

  function useSession(data) {
    loggedIn = true;
    sessionVersion += 1;
    currentEmail = data.email;
    setBusy(stepManage, false);
    document.getElementById("manage-email").textContent = data.email;
    document.getElementById("manage-expires").textContent = fmt(data.session_expires_at);
    clearTimeout(expiryTimer);
    expiryTimer = setTimeout(sessionExpired, data.session_remaining_ms);
  }
  function sessionExpired() {
    loggedIn = false;
    sessionVersion += 1;
    clearTimeout(expiryTimer);
    clearDisplayedToken();
    show([stepEmail]);
    say("로그인이 만료됐습니다. 이메일 인증을 다시 하세요.");
  }

  function loadTokens() {
    if (!loggedIn) { return; }
    var version = sessionVersion;
    post("auth/tokens/list", {}).then(function (res) {
      if (res.status === 401) { sessionExpired(); return null; }
      if (res.status !== 200) { say("토큰 목록을 불러오지 못했습니다."); return null; }
      return res.json();
    }).then(function (data) {
      if (data && version === sessionVersion) { renderTokens(data.tokens || []); }
    }).catch(function () { say("서버에 연결하지 못했습니다."); });
  }

  function renderTokens(tokens) {
    var body = document.getElementById("tokens-body");
    while (body.firstChild) { body.removeChild(body.firstChild); }
    document.getElementById("tokens-empty").hidden = tokens.length > 0;
    var activeCount = 0;
    tokens.forEach(function (t) {
      var row = document.createElement("tr");
      if (t.status !== "active") { row.className = "inactive"; } else { activeCount += 1; }
      var statusCell = cell(row, "");
      var badge = document.createElement("span");
      badge.className = "badge " + t.status;
      badge.textContent = STATUS[t.status] || t.status;
      statusCell.appendChild(badge);
      if (t.id === currentTokenId) {
        var cur = document.createElement("span");
        cur.className = "badge current";
        cur.textContent = "방금 발급";
        statusCell.appendChild(cur);
      }
      cell(row, t.label || "-");
      cell(row, fmt(t.created_at));
      cell(row, fmt(t.expires_at));
      cell(row, fmt(t.last_used_at));
      var action = cell(row, "");
      if (t.status === "active") {
        var btn = document.createElement("button");
        btn.type = "button";
        btn.className = "small danger";
        btn.textContent = "회수";
        btn.addEventListener("click", function () { revoke({ id: t.id }, t.id === currentTokenId); });
        action.appendChild(btn);
      }
      body.appendChild(row);
    });
    document.getElementById("revoke-all").disabled = activeCount === 0;
  }

  function revoke(body, includesCurrent) {
    var text = body.all
      ? "사용 중인 토큰을 모두 회수합니다. 이 토큰들로 연결된 MCP 클라이언트가 바로 끊깁니다. 계속할까요?"
      : "이 토큰을 회수합니다. 이 토큰으로 연결된 MCP 클라이언트가 바로 끊깁니다. 계속할까요?";
    if (includesCurrent) { text += "\n(방금 발급한 토큰도 회수됩니다.)"; }
    if (!window.confirm(text)) { return; }
    setBusy(stepManage, true); say("");
    post("auth/tokens/revoke", body).then(function (res) {
      if (res.status === 401) { sessionExpired(); return null; }
      if (res.status !== 200) { say("회수하지 못했습니다. 잠시 후 다시 시도하세요."); return null; }
      return res.json();
    }).then(function (data) {
      if (data) { say("토큰 " + data.revoked + "개를 회수했습니다.", true); loadTokens(); }
    }).catch(function () {
      say("서버에 연결하지 못했습니다.");
    }).then(function () { if (loggedIn) { setBusy(stepManage, false); } });
  }

  document.getElementById("revoke-all").addEventListener("click", function () {
    revoke({ all: true }, currentTokenId !== "");
  });
  document.getElementById("refresh").addEventListener("click", function () { say(""); loadTokens(); });

  document.getElementById("reauth-token").addEventListener("click", function () {
    emailInput.value = currentEmail;
    show([stepEmail]);
    say("새 토큰을 발급하려면 이메일 인증을 진행하세요.");
    emailInput.focus();
  });
  function clearDisplayedToken() {
    currentTokenId = "";
    document.getElementById("token-value").textContent = "";
    ["cmd-read", "cmd-claude", "cmd-claude-remove", "cmd-codex", "cmd-agy"].forEach(function (id) {
      document.getElementById(id).textContent = "";
    });
    document.getElementById("tokens-body").replaceChildren();
  }
  document.getElementById("logout").addEventListener("click", function () {
    setBusy(stepManage, true);
    post("auth/browser/logout", {}).then(function (res) {
      if (!res.ok) { throw new Error("logout"); }
      loggedIn = false;
      sessionVersion += 1;
      currentEmail = "";
      emailInput.value = "";
      clearTimeout(expiryTimer);
      clearDisplayedToken();
      show([stepEmail]);
      say("로그아웃했습니다.", true);
    }).catch(function () {
      say("로그아웃하지 못했습니다. 다시 시도하세요.");
    }).then(function () { setBusy(stepManage, false); });
  });

  fetch("auth/browser/session", {credentials: "same-origin", cache: "no-store"}).then(function (res) {
    return res.ok ? res.json() : null;
  }).then(function (data) {
    if (!data || !data.authenticated || sessionVersion) { return; }
    useSession(data);
    show([stepManage]);
    loadTokens();
  }).catch(function () { /* 이메일 로그인 화면을 유지한다. */ });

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
    mcp_server_name: str,
    register_verified: Callable[[str, datetime], bool] | None = None,
    oidc_provider_name: str | None = None,
) -> None:
    code_ttl_minutes = max(1, int(service.policy.code_ttl.total_seconds() // 60))
    token_ttl_days = max(1, service.policy.token_ttl.days)
    login_html = render_login_html(
        public_base_url=public_base_url.strip(),
        mcp_server_name=mcp_server_name,
        code_ttl_minutes=code_ttl_minutes,
        token_ttl_days=token_ttl_days,
        oidc_provider_name=oidc_provider_name,
    )

    @app.get("/login", include_in_schema=False)
    def login_page() -> Response:
        page = login_html
        if getattr(app.state, "approval_inbox", False):
            page = page.replace("</h1>", '</h1><nav><a href="/inbox/">승인함 열기</a></nav>', 1)
        return _secure(Response(content=page, media_type="text/html; charset=utf-8"))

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
        email, code, ip = _field(payload, "email"), _field(payload, "code"), _client_ip(request)
        manage_only = _field(payload, "purpose") == "manage"
        browser = isinstance(payload, dict) and payload.get("browser") is True
        if browser and not _browser_request(request):
            return _json_error(403, "browser request header required")
        try:
            if manage_only:
                managed = await run_in_threadpool(service.verify_for_management, email, code, ip)
            else:
                issued = await run_in_threadpool(service.verify, email, code, ip)
        except InvalidLoginCode:
            return _json_error(400, INVALID_CODE_MESSAGE)
        except RateLimited as exc:
            return _json_error(429, "too many requests", {"Retry-After": str(exc.retry_after_seconds)})
        content: dict[str, Any]
        if manage_only:
            content = {"email": managed.email}
        else:
            # 토큰을 받은 화면에서 바로 본인 토큰도 관리할 수 있게 관리 세션을 함께 준다
            managed = service.open_manage_session(
                issued.email, now=issued.record.created_at, authenticated_at=issued.record.created_at,
            )
            content = {
                "token": issued.token,
                "token_id": str(issued.record.id),
                "expires_at": issued.expires_at.isoformat(),
                "email": issued.email,
            }
        if register_verified is not None:
            registered = await run_in_threadpool(register_verified, managed.email, managed.authenticated_at)
            if not registered:
                return _json_error(400, INVALID_CODE_MESSAGE)
        if not browser:
            content["session"] = managed.session
            content["session_expires_at"] = managed.expires_at.isoformat()
            return _secure(JSONResponse(content=content))

        browser_session = await run_in_threadpool(
            service.open_browser_session, managed, request.cookies.get(BROWSER_SESSION_COOKIE),
        )
        if browser_session is None:
            return _json_error(400, INVALID_CODE_MESSAGE)
        remaining = max(0, int((browser_session.expires_at - service.now()).total_seconds() * 1000))
        content["session_expires_at"] = browser_session.expires_at.isoformat()
        content["session_remaining_ms"] = remaining
        response = _secure(JSONResponse(content=content))
        response.set_cookie(
            BROWSER_SESSION_COOKIE, browser_session.session,
            max_age=remaining // 1000,
            path="/", secure=True, httponly=True, samesite="lax",
        )
        return response

    @app.get("/auth/browser/session", include_in_schema=False)
    def browser_status(request: Request) -> Response:
        managed = service.resolve_browser_session(request.cookies.get(BROWSER_SESSION_COOKIE))
        if managed is None:
            return _secure(JSONResponse({"authenticated": False}))
        return _secure(JSONResponse({
            "authenticated": True, "email": managed.email, "session_expires_at": managed.expires_at.isoformat(),
            "session_remaining_ms": max(0, int((managed.expires_at - service.now()).total_seconds() * 1000)),
        }))

    @app.post("/auth/browser/logout", include_in_schema=False)
    async def browser_logout(request: Request) -> Response:
        rejected = _cross_site_rejection(request, allowed_origin)
        if rejected is not None:
            return rejected
        if not _browser_request(request):
            return _json_error(403, "browser request header required")
        await run_in_threadpool(service.revoke_browser_session, request.cookies.get(BROWSER_SESSION_COOKIE))
        response = _secure(JSONResponse({"authenticated": False}))
        response.delete_cookie(BROWSER_SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
        return response

    def _manage_session(request: Request) -> ManageSession | None:
        return resolve_web_session(service, request)

    _SESSION_REQUIRED = {"WWW-Authenticate": 'Bearer realm="knowgate-manage"'}

    @app.post("/auth/tokens/list")
    async def tokens_list(request: Request) -> Response:
        rejected = _cross_site_rejection(request, allowed_origin)
        if rejected is not None:
            return rejected
        managed = await run_in_threadpool(_manage_session, request)
        if managed is None:
            return _json_error(401, "management session required", _SESSION_REQUIRED)
        rows = await run_in_threadpool(service.list_own_tokens, managed)
        now = service.now()
        content = {"email": managed.email, "tokens": [_token_view(t, now) for t in rows]}
        return _secure(JSONResponse(status_code=200, content=content))

    @app.post("/auth/tokens/revoke")
    async def tokens_revoke(request: Request) -> Response:
        rejected = _cross_site_rejection(request, allowed_origin)
        if rejected is not None:
            return rejected
        managed = await run_in_threadpool(_manage_session, request)
        if managed is None:
            return _json_error(401, "management session required", _SESSION_REQUIRED)
        payload = await _read_json_object(request)
        # 대상은 정확히 하나: {"id": "<UUID>"} 또는 {"all": true}. 둘 다 있거나 다른 키가 섞이면 400(전체 회수로 넘어가지 않는다)
        if not isinstance(payload, dict) or set(payload) not in ({"id"}, {"all"}):
            return _json_error(400, "token id or all=true required")
        if "all" in payload:
            if payload["all"] is not True:
                return _json_error(400, "token id or all=true required")
            count = await run_in_threadpool(service.revoke_all_own_tokens, managed)
            return _secure(JSONResponse(status_code=200, content={"revoked": count}))
        raw_id = _field(payload, "id")
        try:
            token_id = UUID(raw_id) if raw_id else None
        except ValueError:
            token_id = None
        if token_id is None:
            return _json_error(400, "token id or all=true required")
        count = await run_in_threadpool(service.revoke_own_token, managed, token_id)
        # 다른 사람 토큰·없는 토큰도 같은 200 {"revoked": 0}(존재 여부를 드러내지 않는다)
        return _secure(JSONResponse(status_code=200, content={"revoked": count}))
