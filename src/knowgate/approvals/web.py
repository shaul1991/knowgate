"""FastAPI routes and mobile HTML approval view for /approvals."""

from __future__ import annotations

import html
import json
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qsl
from uuid import UUID

from fastapi import FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from knowgate.approvals.models import (
    MAX_WAIT_SECONDS,
    VALID_DECISIONS,
    VALID_STATUSES,
    ApprovalCreateRequest,
    ApprovalDecideRequest,
    ApprovalDeviceRegisterRequest,
    ApprovalNoticeRequest,
    ApprovalRecord,
)
from knowgate.approvals.service import ApprovalRelayService, DecisionForbidden
from knowgate.approvals.store import (
    ApprovalConflictError,
    ApprovalExpiredError,
    ApprovalInvalidTokenError,
    ApprovalNotFoundError,
)

IdentityResolver = Callable[[str | None, str, str, str], tuple[str, list[str], str, Any]]
CallerAuthorizer = Callable[[str | None, str, list[str], str], None]

APPROVAL_CSP = (
    "default-src 'none'; style-src 'self'; img-src 'none'; script-src 'none'; "
    "connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
APPROVAL_SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": APPROVAL_CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
}

_MAX_DECIDE_BODY_BYTES = 8192
_ALLOWED_FORM_FETCH_SITES = frozenset({"same-origin", "none"})

APPROVAL_CSS = """
:root {
  color-scheme: light dark;
  --bg: #f8fafc;
  --card: #ffffff;
  --border: #e2e8f0;
  --text: #0f172a;
  --muted: #475569;
  --primary: #0f172a;
  --primary-text: #ffffff;
  --accent: #1d4ed8;
  --danger-bg: #fef2f2;
  --danger-text: #b91c1c;
  --danger-border: #fca5a5;
  --ok-bg: #ecfdf5;
  --ok-text: #065f46;
  --warn-bg: #fffbeb;
  --warn-text: #92400e;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0f172a;
    --card: #1e293b;
    --border: #334155;
    --text: #f8fafc;
    --muted: #94a3b8;
    --primary: #f8fafc;
    --primary-text: #0f172a;
    --accent: #3b82f6;
    --danger-bg: #450a0a;
    --danger-text: #fecaca;
    --danger-border: #991b1b;
    --ok-bg: #064e3b;
    --ok-text: #a7f3d0;
    --warn-bg: #451a03;
    --warn-text: #fde68a;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 20px 16px;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  line-height: 1.5;
}
.card {
  max-width: 480px;
  margin: 0 auto;
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 16px;
  padding: 24px 20px;
  box-shadow: 0 4px 20px rgba(15, 23, 42, 0.08);
}
h1 { margin: 0 0 8px; font-size: 20px; font-weight: 700; }
.subtitle { margin: 0 0 18px; font-size: 14px; color: var(--muted); }
.badge {
  display: inline-block;
  padding: 4px 10px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 600;
  margin-bottom: 14px;
}
.badge-pending { background: var(--warn-bg); color: var(--warn-text); }
.badge-approved { background: var(--ok-bg); color: var(--ok-text); }
.badge-denied { background: var(--danger-bg); color: var(--danger-text); }
dl {
  margin: 0 0 20px;
  display: grid;
  grid-template-columns: 96px 1fr;
  gap: 8px 12px;
  font-size: 14px;
}
dt { color: var(--muted); font-weight: 500; }
dd { margin: 0; font-weight: 600; word-break: break-word; }
.actions {
  display: flex;
  flex-direction: column;
  gap: 12px;
  margin-top: 20px;
}
button {
  width: 100%;
  min-height: 52px;
  padding: 12px 16px;
  border-radius: 12px;
  font-size: 16px;
  font-weight: 700;
  cursor: pointer;
  border: 1px solid transparent;
}
button.once { background: var(--primary); color: var(--primary-text); }
button.tenm { background: var(--accent); color: #ffffff; }
button.deny {
  background: var(--danger-bg);
  color: var(--danger-text);
  border-color: var(--danger-border);
}
.note { margin: 16px 0 0; font-size: 12px; color: var(--muted); }
"""

_STATUS_LABELS: dict[str, tuple[str, str]] = {
    "pending": ("승인 대기 중", "badge-pending"),
    "approved_once": ("1회 허용됨", "badge-approved"),
    "approved_10m": ("10분 허용됨", "badge-approved"),
    "denied": ("거부됨", "badge-denied"),
    "expired": ("만료됨", "badge-denied"),
    "auto_notified": ("자동 정책 알림", "badge-approved"),
}


def _apply_security_headers(response: Response) -> Response:
    for key, value in APPROVAL_SECURITY_HEADERS.items():
        response.headers[key] = value
    return response


def _wants_json(request: Request) -> bool:
    accept = (request.headers.get("accept") or "").lower()
    content_type = (request.headers.get("content-type") or "").lower()
    return "application/json" in accept or "application/json" in content_type


def _render_html_shell(*, title: str, body_html: str, status_code: int = 200) -> HTMLResponse:
    safe_title = html.escape(title, quote=True)
    doc = (
        "<!doctype html>"
        "<html lang=\"ko\"><head>"
        "<meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        f"<title>{safe_title}</title>"
        "<link rel=\"stylesheet\" href=\"/approvals/approval.css\">"
        "</head><body>"
        f"<main class=\"card\">{body_html}</main>"
        "</body></html>"
    )
    return _apply_security_headers(HTMLResponse(content=doc, status_code=status_code))


def _render_metadata_dl(record: ApprovalRecord) -> str:
    rows = [
        ("항목", record.item_name),
        ("대상", record.target),
        ("요청자", record.requester),
        ("방식", record.mode),
        ("사유", record.reason or "(미입력)"),
        ("만료(UTC)", record.expires_at.isoformat()),
    ]
    if record.decided_at is not None:
        rows.append(("결정(UTC)", record.decided_at.isoformat()))
    if record.decided_by_channel:
        rows.append(("채널", record.decided_by_channel))
    parts = ["<dl>"]
    for label, val in rows:
        parts.append(f"<dt>{html.escape(label, quote=True)}</dt><dd>{html.escape(val, quote=True)}</dd>")
    parts.append("</dl>")
    return "".join(parts)


def _render_approval_page(
    record: ApprovalRecord,
    *,
    raw_token: str,
    effective_status: str,
) -> HTMLResponse:
    label, badge_cls = _STATUS_LABELS.get(effective_status, (effective_status, "badge-denied"))
    safe_id = html.escape(str(record.id), quote=True)
    safe_token = html.escape(raw_token, quote=True)
    meta_html = _render_metadata_dl(record)

    if effective_status == "pending":
        body = (
            f"<span class=\"badge {badge_cls}\">{html.escape(label, quote=True)}</span>"
            "<h1>자격 증명 사용 승인 요청</h1>"
            "<p class=\"subtitle\">비밀번호·토큰은 서버에 전달되지 않습니다. 요청 메타데이터를 확인하고 선택하세요.</p>"
            f"{meta_html}"
            f"<form method=\"post\" action=\"/approvals/{safe_id}/decide\" class=\"actions\">"
            f"<input type=\"hidden\" name=\"token\" value=\"{safe_token}\">"
            "<button type=\"submit\" name=\"decision\" value=\"approved_once\" class=\"once\">1회 허용</button>"
            "<button type=\"submit\" name=\"decision\" value=\"approved_10m\" class=\"tenm\">10분 허용</button>"
            "<button type=\"submit\" name=\"decision\" value=\"denied\" class=\"deny\">거부</button>"
            "</form>"
            "<p class=\"note\">이 페이지를 여는 것만으로는 승인되지 않으며, 버튼을 눌러 POST로 확정해야 합니다.</p>"
        )
    else:
        body = (
            f"<span class=\"badge {badge_cls}\">{html.escape(label, quote=True)}</span>"
            "<h1>처리 완료된 요청</h1>"
            "<p class=\"subtitle\">이미 결정되었거나 만료된 요청입니다. 추가 동작은 수행할 수 없습니다.</p>"
            f"{meta_html}"
        )
    return _render_html_shell(title="KnowGate Approval", body_html=body, status_code=200)


def _render_decision_result_page(
    *,
    title: str,
    heading: str,
    message: str,
    badge_label: str,
    badge_cls: str,
    record: ApprovalRecord | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    meta_html = _render_metadata_dl(record) if record is not None else ""
    body = (
        f"<span class=\"badge {badge_cls}\">{html.escape(badge_label, quote=True)}</span>"
        f"<h1>{html.escape(heading, quote=True)}</h1>"
        f"<p class=\"subtitle\">{html.escape(message, quote=True)}</p>"
        f"{meta_html}"
    )
    return _render_html_shell(title=title, body_html=body, status_code=status_code)


def register_approval_routes(
    app: FastAPI,
    service: ApprovalRelayService,
    *,
    resolve_identity: IdentityResolver,
    authorize_caller: CallerAuthorizer | None = None,
    owner_auth: Callable[[str | None], tuple[str, str]],
    demo_user_default: str,
    demo_roles_default: str,
    demo_tenant_default: str,
) -> None:
    """Register /approvals endpoints on the FastAPI application."""

    def _resolve_and_authorize(
        authorization: str | None,
        x_demo_user: str,
        x_demo_roles: str,
        x_demo_tenant: str,
    ) -> tuple[str, str]:
        user_id, roles, tenant_id, _membership = resolve_identity(
            authorization, x_demo_user, x_demo_roles, x_demo_tenant
        )
        if authorize_caller is not None:
            authorize_caller(authorization, user_id, roles, tenant_id)
        return user_id, tenant_id

    @app.get("/approvals/approval.css", include_in_schema=False)
    def approval_css() -> Response:
        resp = Response(content=APPROVAL_CSS, media_type="text/css; charset=utf-8")
        for key, value in APPROVAL_SECURITY_HEADERS.items():
            resp.headers[key] = value
        resp.headers["Cache-Control"] = "public, max-age=3600"
        return resp

    @app.get("/approvals/requester")
    def check_requester(
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default=demo_user_default),
        x_demo_roles: str = Header(default=demo_roles_default),
        x_demo_tenant: str = Header(default=demo_tenant_default),
    ) -> dict[str, bool]:
        _resolve_and_authorize(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        return {"authenticated": True}

    @app.post("/approvals", status_code=201)
    async def create_approval_endpoint(
        req: ApprovalCreateRequest,
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default=demo_user_default),
        x_demo_roles: str = Header(default=demo_roles_default),
        x_demo_tenant: str = Header(default=demo_tenant_default),
    ) -> dict[str, Any]:
        user_id, tenant_id = await run_in_threadpool(
            _resolve_and_authorize, authorization, x_demo_user, x_demo_roles, x_demo_tenant
        )
        record, results = await run_in_threadpool(
            service.create_approval, tenant_id=tenant_id, user_id=user_id, req=req
        )
        payload = record.to_public_dict(now=service.now())
        payload["notifications"] = [r.to_dict() for r in results]
        return payload

    @app.post("/approvals/notice", status_code=201)
    async def create_approval_notice_endpoint(
        req: ApprovalNoticeRequest,
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default=demo_user_default),
        x_demo_roles: str = Header(default=demo_roles_default),
        x_demo_tenant: str = Header(default=demo_tenant_default),
    ) -> dict[str, Any]:
        user_id, tenant_id = await run_in_threadpool(
            _resolve_and_authorize, authorization, x_demo_user, x_demo_roles, x_demo_tenant
        )
        record, results = await run_in_threadpool(
            service.create_notice, tenant_id=tenant_id, user_id=user_id, req=req
        )
        payload = record.to_public_dict(now=service.now())
        payload["notifications"] = [r.to_dict() for r in results]
        return payload

    @app.get("/approvals")
    async def list_approvals_endpoint(
        status: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default=demo_user_default),
        x_demo_roles: str = Header(default=demo_roles_default),
        x_demo_tenant: str = Header(default=demo_tenant_default),
    ) -> dict[str, Any]:
        user_id, tenant_id = await run_in_threadpool(
            owner_auth, authorization
        )
        status_filter = status.strip().lower() if isinstance(status, str) and status.strip() else None
        if status_filter is not None and status_filter not in VALID_STATUSES:
            raise HTTPException(
                status_code=400,
                detail=f"Invalid status filter. Allowed: {', '.join(sorted(VALID_STATUSES))}",
            )
        records = await run_in_threadpool(
            service.list_approvals,
            tenant_id=tenant_id,
            user_id=user_id,
            status=status_filter,  # type: ignore[arg-type]
            limit=limit,
        )
        now = service.now()
        return {
            "items": [
                {**r.to_public_dict(now=now), "allow_10m": not bool(service.inbox_url)}
                for r in records
            ],
            "count": len(records),
        }

    @app.post("/approvals/devices", status_code=201)
    async def register_approval_device_endpoint(
        req: ApprovalDeviceRegisterRequest,
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default=demo_user_default),
        x_demo_roles: str = Header(default=demo_roles_default),
        x_demo_tenant: str = Header(default=demo_tenant_default),
    ) -> dict[str, Any]:
        user_id, tenant_id = await run_in_threadpool(
            owner_auth, authorization
        )
        device = await run_in_threadpool(
            service.register_device, tenant_id=tenant_id, user_id=user_id, req=req
        )
        return device.to_public_dict()

    @app.get("/approvals/devices")
    async def list_approval_devices_endpoint(
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default=demo_user_default),
        x_demo_roles: str = Header(default=demo_roles_default),
        x_demo_tenant: str = Header(default=demo_tenant_default),
    ) -> dict[str, Any]:
        user_id, tenant_id = await run_in_threadpool(
            owner_auth, authorization
        )
        devices = await run_in_threadpool(service.list_devices, tenant_id=tenant_id, user_id=user_id)
        return {"devices": [d.to_public_dict() for d in devices], "count": len(devices)}

    @app.delete("/approvals/devices/{device_id}")
    async def delete_approval_device_endpoint(
        device_id: UUID,
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default=demo_user_default),
        x_demo_roles: str = Header(default=demo_roles_default),
        x_demo_tenant: str = Header(default=demo_tenant_default),
    ) -> dict[str, Any]:
        user_id, tenant_id = await run_in_threadpool(
            owner_auth, authorization
        )
        deleted = await run_in_threadpool(
            service.delete_device, tenant_id=tenant_id, user_id=user_id, device_id=device_id
        )
        if not deleted:
            raise HTTPException(status_code=404, detail="Device not found")
        return {"deleted": True, "id": str(device_id)}

    @app.get("/approvals/{approval_id}/wait")
    async def wait_approval_endpoint(
        approval_id: UUID,
        timeout: int = Query(default=30, ge=1, le=MAX_WAIT_SECONDS),
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default=demo_user_default),
        x_demo_roles: str = Header(default=demo_roles_default),
        x_demo_tenant: str = Header(default=demo_tenant_default),
    ) -> dict[str, Any]:
        user_id, tenant_id = await run_in_threadpool(
            _resolve_and_authorize, authorization, x_demo_user, x_demo_roles, x_demo_tenant
        )
        try:
            record = await service.wait_for_decision(
                tenant_id=tenant_id,
                user_id=user_id,
                approval_id=approval_id,
                timeout_seconds=timeout,
            )
        except ApprovalNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Approval request not found") from exc
        return record.to_public_dict(now=service.now())

    @app.get("/approvals/{approval_id}", response_class=HTMLResponse)
    async def view_approval_page_endpoint(
        approval_id: UUID,
        token: str = Query(default=""),
    ) -> Response:
        """Read-only mobile approval page. GET MUST NEVER mutate approval state."""
        if service.inbox_url:
            raise HTTPException(403, "Use the approval inbox")
        cleaned_token = token.strip()
        if not cleaned_token:
            return _render_decision_result_page(
                title="Invalid Approval Link",
                heading="유효하지 않은 링크",
                message="승인 토큰이 누락되었거나 올바르지 않습니다.",
                badge_label="접근 거부",
                badge_cls="badge-denied",
                status_code=403,
            )
        record = await run_in_threadpool(
            service.inspect_for_token, approval_id=approval_id, raw_token=cleaned_token
        )
        if record is None:
            return _render_decision_result_page(
                title="Invalid Approval Link",
                heading="유효하지 않은 링크",
                message="승인 토큰이 올바르지 않거나 찾을 수 없습니다.",
                badge_label="접근 거부",
                badge_cls="badge-denied",
                status_code=403,
            )
        effective = record.effective_status(service.now())
        return _render_approval_page(record, raw_token=cleaned_token, effective_status=effective)

    @app.post("/approvals/{approval_id}/decide")
    async def decide_approval_endpoint(
        approval_id: UUID,
        request: Request,
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default=demo_user_default),
        x_demo_roles: str = Header(default=demo_roles_default),
        x_demo_tenant: str = Header(default=demo_tenant_default),
    ) -> Response:
        raw_body = await request.body()
        if len(raw_body) > _MAX_DECIDE_BODY_BYTES:
            return _apply_security_headers(
                JSONResponse(status_code=413, content={"detail": "Request body too large"})
            )

        content_type = (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
        is_json_mode = content_type == "application/json"

        if is_json_mode:
            # Bearer-authenticated JSON decision (Phase 2 Expo app / API).
            user_id, tenant_id = await run_in_threadpool(
                owner_auth, authorization
            )
            try:
                parsed_json = json.loads(raw_body.decode("utf-8") if raw_body else "{}")
                req_model = ApprovalDecideRequest.model_validate(parsed_json)
            except (UnicodeDecodeError, json.JSONDecodeError, ValidationError) as exc:
                return _apply_security_headers(
                    JSONResponse(status_code=422, content={"detail": "Invalid decision payload"})
                )
            try:
                updated = await run_in_threadpool(
                    service.decide_by_owner,
                    tenant_id=tenant_id,
                    user_id=user_id,
                    approval_id=approval_id,
                    decision=req_model.decision,
                    channel=req_model.channel or "api",
                )
            except DecisionForbidden as exc:
                raise HTTPException(403, str(exc)) from exc
            except ApprovalNotFoundError:
                return _apply_security_headers(
                    JSONResponse(status_code=404, content={"detail": "Approval request not found"})
                )
            except ApprovalExpiredError as exc:
                return _apply_security_headers(
                    JSONResponse(
                        status_code=410,
                        content={"detail": "Approval request expired", "approval": exc.record.to_public_dict()},
                    )
                )
            except ApprovalConflictError as exc:
                return _apply_security_headers(
                    JSONResponse(
                        status_code=409,
                        content={"detail": "Approval request already decided", "approval": exc.record.to_public_dict()},
                    )
                )
            return _apply_security_headers(JSONResponse(status_code=200, content=updated.to_public_dict()))

        if service.inbox_url:
            raise HTTPException(403, "Use the approval inbox")
        if content_type in ("application/x-www-form-urlencoded", "multipart/form-data"):
            fetch_site = request.headers.get("sec-fetch-site")
            if fetch_site is not None and fetch_site.strip().lower() not in _ALLOWED_FORM_FETCH_SITES:
                return _apply_security_headers(
                    JSONResponse(status_code=403, content={"detail": "Cross-site form POST rejected"})
                )
            if content_type == "application/x-www-form-urlencoded":
                try:
                    pairs = dict(parse_qsl(raw_body.decode("utf-8"), keep_blank_values=True))
                except UnicodeDecodeError:
                    pairs = {}
                form_token = str(pairs.get("token") or "").strip()
                form_decision = str(pairs.get("decision") or "").strip()
            else:
                form = await request.form()
                form_token = str(form.get("token") or "").strip()
                form_decision = str(form.get("decision") or "").strip()

            if form_decision not in VALID_DECISIONS:
                if _wants_json(request):
                    return _apply_security_headers(
                        JSONResponse(status_code=400, content={"detail": "Invalid decision value"})
                    )
                return _render_decision_result_page(
                    title="Invalid Decision",
                    heading="잘못된 요청",
                    message="허용되지 않은 결정 값입니다.",
                    badge_label="오류",
                    badge_cls="badge-denied",
                    status_code=400,
                )

            try:
                updated = await run_in_threadpool(
                    service.decide_by_token,
                    approval_id=approval_id,
                    raw_token=form_token,
                    decision=form_decision,  # type: ignore[arg-type]
                )
            except ApprovalInvalidTokenError:
                if _wants_json(request):
                    return _apply_security_headers(
                        JSONResponse(status_code=403, content={"detail": "Invalid approval action token"})
                    )
                return _render_decision_result_page(
                    title="Forbidden",
                    heading="토큰 검증 실패",
                    message="일회용 승인 토큰이 올바르지 않습니다.",
                    badge_label="거부됨",
                    badge_cls="badge-denied",
                    status_code=403,
                )
            except ApprovalExpiredError as exc:
                if _wants_json(request):
                    return _apply_security_headers(
                        JSONResponse(
                            status_code=410,
                            content={"detail": "Approval request expired", "approval": exc.record.to_public_dict()},
                        )
                    )
                return _render_decision_result_page(
                    title="Expired",
                    heading="만료된 승인 요청",
                    message="유효 시간(TTL)이 지나 요청이 자동 만료되었습니다.",
                    badge_label="만료됨",
                    badge_cls="badge-denied",
                    record=exc.record,
                    status_code=410,
                )
            except ApprovalConflictError as exc:
                if _wants_json(request):
                    return _apply_security_headers(
                        JSONResponse(
                            status_code=409,
                            content={"detail": "Approval request already decided", "approval": exc.record.to_public_dict()},
                        )
                    )
                return _render_decision_result_page(
                    title="Already Decided",
                    heading="이미 처리된 요청",
                    message="일회용 토큰이 이미 사용되어 재처리할 수 없습니다.",
                    badge_label="중복 요청",
                    badge_cls="badge-denied",
                    record=exc.record,
                    status_code=409,
                )

            if _wants_json(request):
                return _apply_security_headers(JSONResponse(status_code=200, content=updated.to_public_dict()))
            label, badge_cls = _STATUS_LABELS.get(updated.status, (updated.status, "badge-approved"))
            return _render_decision_result_page(
                title="Decision Recorded",
                heading="결정이 반영되었습니다",
                message="로컬 브로커에 결과가 전달되었습니다. 이 창을 닫아도 됩니다.",
                badge_label=label,
                badge_cls=badge_cls,
                record=updated,
                status_code=200,
            )

        return _apply_security_headers(
            JSONResponse(
                status_code=401,
                content={"detail": "Bearer JSON or form token required"},
                headers={"WWW-Authenticate": 'Bearer realm="knowgate"'},
            )
        )
