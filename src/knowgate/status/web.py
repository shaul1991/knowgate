from __future__ import annotations

from pathlib import Path
from uuid import UUID

from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from knowgate.status.cf_access import CloudflareAccessVerifier, VerifiedAccessIdentity
from knowgate.status.rules import OperatingRulesStore, normalize_rule_tags
from knowgate.status.service import StatusService
from knowgate.status.usage import WINDOWS, UsageStore

_TEMPLATE_PATH = Path(__file__).resolve().parent / "status_page.html"

_SECURITY_HEADERS = {
    "Cache-Control": "no-store, max-age=0",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
        "connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'"
    ),
}


class OperatingRuleCreateBody(BaseModel):
    title: str = Field(..., min_length=1, max_length=160)
    description: str = Field(default="", max_length=800)
    category: str = Field(default="workflow", max_length=32)
    target: str = Field(default="all", max_length=32)
    enabled: bool = True
    priority: int = Field(default=100, ge=1, le=999)
    rule_key: str | None = Field(default=None, max_length=64)
    tags: list[str] | str = Field(default_factory=list)
    match_mode: str = Field(default="any", max_length=16)


class OperatingRulePatchBody(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=160)
    description: str | None = Field(default=None, max_length=800)
    category: str | None = Field(default=None, max_length=32)
    target: str | None = Field(default=None, max_length=32)
    enabled: bool | None = None
    priority: int | None = Field(default=None, ge=1, le=999)
    tags: list[str] | str | None = None
    match_mode: str | None = Field(default=None, max_length=16)


def register_status_routes(
    app: FastAPI,
    status_service: StatusService,
    *,
    verifier: CloudflareAccessVerifier,
    usage_store: UsageStore,
    rules_store: OperatingRulesStore | None = None,
) -> None:
    """옵트인 /status HTML 대시보드, /status/api 및 /status/api/rules CRUD 엔드포인트를 등록한다."""

    tenant_id = status_service.cfg.knowgate_default_tenant

    def _authenticate(request: Request) -> VerifiedAccessIdentity:
        raw_jwt = request.headers.get("cf-access-jwt-assertion") or request.cookies.get("CF_Authorization")
        try:
            identity, _ = verifier.verify_token(raw_jwt)
            return identity
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail="Access key verification temporarily unavailable") from exc

    @app.get("/status", response_class=HTMLResponse)
    async def status_page(request: Request) -> HTMLResponse:
        await run_in_threadpool(_authenticate, request)
        html = _TEMPLATE_PATH.read_text(encoding="utf-8")
        return HTMLResponse(content=html, headers=_SECURITY_HEADERS)

    @app.get("/status/api")
    async def status_api(request: Request) -> JSONResponse:
        identity = await run_in_threadpool(_authenticate, request)
        raw_live = (request.query_params.get("live") or "false").strip().lower()
        live = raw_live in ("1", "true", "yes")
        data = await run_in_threadpool(status_service.collect, live=live)
        payload = {**data, "viewer": {"email": identity.email, "issuer": identity.issuer}}
        return JSONResponse(content=payload, headers=_SECURITY_HEADERS)

    @app.get("/status/api/usage")
    async def status_usage(request: Request, window: str = "24h") -> JSONResponse:
        await run_in_threadpool(_authenticate, request)
        if window not in WINDOWS:
            raise HTTPException(status_code=400, detail="window must be 24h, 7d or 30d")
        try:
            data = await run_in_threadpool(usage_store.summary, tenant_id, window)
        except Exception as exc:
            raise HTTPException(status_code=503, detail="Usage temporarily unavailable") from exc
        return JSONResponse(content=data, headers=_SECURITY_HEADERS)

    if rules_store is not None:

        @app.get("/status/api/rules")
        async def list_status_rules(request: Request) -> JSONResponse:
            await run_in_threadpool(_authenticate, request)
            enabled_only = (request.query_params.get("enabled_only") or "false").strip().lower() in (
                "1",
                "true",
                "yes",
            )
            raw_tags = (request.query_params.get("tags") or "").strip()
            raw_target = (request.query_params.get("target") or "").strip() or None
            include_global = (request.query_params.get("include_global") or "true").strip().lower() not in (
                "0",
                "false",
                "no",
            )
            all_items = await run_in_threadpool(rules_store.list_rules, tenant_id, enabled_only=False)
            available_tags = sorted({t for r in all_items for t in r.tags})
            summary = await run_in_threadpool(rules_store.summary, tenant_id)
            if raw_tags:
                try:
                    matched = await run_in_threadpool(
                        rules_store.match_rules,
                        tenant_id,
                        context_tags=raw_tags,
                        target=raw_target,
                        include_global=include_global,
                    )
                    applied_tags = normalize_rule_tags(raw_tags)
                except ValueError as exc:
                    raise HTTPException(status_code=400, detail=str(exc)) from exc
                return JSONResponse(
                    content={
                        "rules": matched,
                        "summary": summary,
                        "available_tags": available_tags,
                        "applied_tags": applied_tags,
                    },
                    headers=_SECURITY_HEADERS,
                )
            items = [r for r in all_items if (not enabled_only or r.enabled)]
            return JSONResponse(
                content={
                    "rules": [r.to_dict() for r in items],
                    "summary": summary,
                    "available_tags": available_tags,
                    "applied_tags": [],
                },
                headers=_SECURITY_HEADERS,
            )

        @app.post("/status/api/rules", status_code=201)
        async def create_status_rule(request: Request, body: OperatingRuleCreateBody) -> JSONResponse:
            await run_in_threadpool(_authenticate, request)
            try:
                created = await run_in_threadpool(
                    rules_store.create_rule,
                    tenant_id=tenant_id,
                    title=body.title,
                    description=body.description,
                    category=body.category,
                    target=body.target,
                    enabled=body.enabled,
                    priority=body.priority,
                    rule_key=body.rule_key,
                    tags=body.tags,
                    match_mode=body.match_mode,
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            return JSONResponse(content={"rule": created.to_dict()}, status_code=201, headers=_SECURITY_HEADERS)

        @app.patch("/status/api/rules/{rule_id}")
        async def patch_status_rule(request: Request, rule_id: str, body: OperatingRulePatchBody) -> JSONResponse:
            await run_in_threadpool(_authenticate, request)
            try:
                rid = UUID(rule_id)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="Invalid rule_id") from exc
            try:
                updated = await run_in_threadpool(
                    rules_store.update_rule,
                    tenant_id=tenant_id,
                    rule_id=rid,
                    title=body.title,
                    description=body.description,
                    category=body.category,
                    target=body.target,
                    enabled=body.enabled,
                    priority=body.priority,
                    tags=body.tags,
                    match_mode=body.match_mode,
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            if updated is None:
                raise HTTPException(status_code=404, detail="Rule not found")
            return JSONResponse(content={"rule": updated.to_dict()}, headers=_SECURITY_HEADERS)

        @app.delete("/status/api/rules/{rule_id}")
        async def delete_status_rule(request: Request, rule_id: str) -> JSONResponse:
            await run_in_threadpool(_authenticate, request)
            try:
                rid = UUID(rule_id)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="Invalid rule_id") from exc
            deleted = await run_in_threadpool(rules_store.delete_rule, tenant_id=tenant_id, rule_id=rid)
            if not deleted:
                raise HTTPException(status_code=404, detail="Rule not found")
            return JSONResponse(content={"deleted": True, "id": str(rid)}, headers=_SECURITY_HEADERS)
