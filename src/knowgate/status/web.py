from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
from pathlib import Path
from uuid import UUID

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, TypeAdapter

from knowgate.domain.claude_usage import DailyUsage
from knowgate.domain.run_usage import MinimalUsage, RunBatch, RunUsage
from knowgate.status.cf_access import CloudflareAccessVerifier, VerifiedAccessIdentity
from knowgate.status.claude_usage import DAYS, ClaudeUsageStore
from knowgate.status.execution import ExecutionCounts
from knowgate.status.instructions import register_instruction_routes
from knowgate.status.orchestration import (
    CACHE_MODES,
    DIMENSIONS,
    DuplicateConflict,
    OrchestrationStore,
    UsageLimit,
)
from knowgate.status.learned import RuleConflict
from knowgate.status.rules import (
    OperatingRulesStore,
    matches_skill_kind,
    normalize_rule_tags,
    summarize_skill_taxonomy,
    validate_skill_kind_filter,
)
from knowgate.status.service import StatusService
from knowgate.status.skill_catalog import SkillCatalogStore, validate_catalog_filter_kind
from knowgate.status.weekly import register_weekly
from knowgate.status.usage import WINDOWS, UsageStore

logger = logging.getLogger(__name__)
_TEMPLATE_PATH = Path(__file__).resolve().parent / "status_page.html"
_DIST_DIR = Path(__file__).resolve().parent / "dist"
_DIST_INDEX_PATH = _DIST_DIR / "index.html"
_DIST_ASSETS_DIR = _DIST_DIR / "assets"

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

_SPA_SECURITY_HEADERS = {
    "Cache-Control": "no-store, max-age=0",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'self'; script-src 'self'; "
        "connect-src 'self'; img-src 'self' data:; font-src 'self'; "
        "base-uri 'none'; frame-ancestors 'none'"
    ),
}

_ASSET_SECURITY_HEADERS = {
    "Cache-Control": "private, max-age=31536000, immutable",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}

_ASSET_MEDIA_TYPES = {
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".woff2": "font/woff2",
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


class OperatingRuleRestoreBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    change_id: int = Field(strict=True, gt=0, le=2**63 - 1, description="변경 직전으로 되돌릴 이력 번호")
    expected_updated_at: AwareDatetime | None = Field(description="현재 수정 시각. 최신 삭제의 복원에만 null 사용")


class OperatingRulePatchBody(BaseModel):
    expected_updated_at: AwareDatetime | None = None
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
    skill_catalog_store: SkillCatalogStore | None = None,
) -> None:
    """옵트인 /status HTML 대시보드, /status/api 및 /status/api/rules CRUD 엔드포인트를 등록한다."""

    tenant_id = status_service.cfg.knowgate_default_tenant
    # The host sets this before the routes are registered. The route and its marker in the page exist only with it.
    execution_cycle = getattr(app.state, "execution_cycle", None)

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

    instruction_status = register_instruction_routes(
        app, status_service.cfg, status_service.repo, _authenticate, _SECURITY_HEADERS,
    )

    weekly_owner = register_weekly(app, status_service, _authenticate, _SECURITY_HEADERS)

    def _render_html(template_path: Path, headers: dict[str, str], weekly: bool = False) -> HTMLResponse:
        html = template_path.read_text(encoding="utf-8")
        if getattr(app.state, "approval_inbox", False):
            html = html.replace('data-console="react"', 'data-console="react" data-inbox="on"')
        if execution_cycle is not None:
            html = html.replace('data-console="react"', 'data-console="react" data-execution="on"')
        if hasattr(app.state, "orchestration_store"):
            html = html.replace('data-orchestration="off"', 'data-orchestration="on"')
        if weekly:
            html = html.replace('data-weekly="off"', 'data-weekly="on"')
        if instruction_status:
            html = html.replace('data-instructions="off"', 'data-instructions="on"')
        return HTMLResponse(content=html, headers=headers)

    @app.get("/status", response_class=HTMLResponse)
    async def status_page(request: Request) -> HTMLResponse:
        identity = await run_in_threadpool(_authenticate, request)
        if _DIST_INDEX_PATH.is_file():
            return await run_in_threadpool(_render_html, _DIST_INDEX_PATH, _SPA_SECURITY_HEADERS,
                                           bool(weekly_owner and identity.email.lower() == weekly_owner))
        return await run_in_threadpool(_render_html, _TEMPLATE_PATH, _SECURITY_HEADERS)

    @app.get("/status/legacy", response_class=HTMLResponse)
    async def status_legacy_page(request: Request) -> HTMLResponse:
        await run_in_threadpool(_authenticate, request)
        return await run_in_threadpool(_render_html, _TEMPLATE_PATH, _SECURITY_HEADERS)

    @app.get("/status/assets/{asset_path:path}")
    async def status_asset(request: Request, asset_path: str) -> FileResponse:
        await run_in_threadpool(_authenticate, request)
        if not asset_path or asset_path.startswith("/") or ".." in asset_path.split("/"):
            raise HTTPException(status_code=404, detail="Asset not found")
        assets_root = _DIST_ASSETS_DIR.resolve()
        if not assets_root.is_dir():
            raise HTTPException(status_code=404, detail="Asset not found")
        candidate = (assets_root / asset_path).resolve()
        if not candidate.is_relative_to(assets_root) or not candidate.is_file():
            raise HTTPException(status_code=404, detail="Asset not found")
        media_type = _ASSET_MEDIA_TYPES.get(candidate.suffix.lower())
        if media_type is None:
            raise HTTPException(status_code=404, detail="Asset not found")
        return FileResponse(path=candidate, media_type=media_type, headers=_ASSET_SECURITY_HEADERS)

    @app.get("/status/api")
    async def status_api(request: Request) -> JSONResponse:
        identity = await run_in_threadpool(_authenticate, request)
        raw_live = (request.query_params.get("live") or "false").strip().lower()
        live = raw_live in ("1", "true", "yes")
        raw_oversight = (request.query_params.get("oversight") or "").strip().lower() or None
        if raw_oversight is not None and raw_oversight not in ("hitl", "hotl", "hootl"):
            raise HTTPException(status_code=400, detail="oversight must be hitl, hotl, or hootl")
        data = await run_in_threadpool(status_service.collect, live=live)
        if usage_store.incidents:
            data = dict(data)  # 캐시된 원본은 변경하지 않는다.
            try:
                state = await run_in_threadpool(usage_store.incidents.snapshot)
            except Exception:
                state = {"unavailable": True, "items": []}
            data["incidents"] = state
            if data["overall"] == "ok" and (state.get("unavailable") or any(
                item["status"] == "fail" for item in state["items"]
            )):
                data["overall"] = "degraded"
        if raw_oversight is not None:
            data = dict(data)
            activity = dict(data.get("activity") or {})
            activity["task_sessions"] = [
                s for s in activity.get("task_sessions", []) if s.get("oversight") == raw_oversight
            ]
            data["activity"] = activity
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

    if execution_cycle is not None:

        @app.get("/status/api/execution", include_in_schema=False)
        async def status_execution(request: Request) -> JSONResponse:
            """Counts for the default tenant only. No name, reason or decision from the ledger is returned."""
            try:
                await run_in_threadpool(_authenticate, request)
            except HTTPException as exc:
                raise HTTPException(exc.status_code, exc.detail, headers=_SECURITY_HEADERS) from exc
            if request.query_params:  # no tenant or user can be selected; refuse rather than ignore the attempt
                raise HTTPException(400, "This endpoint takes no parameters", headers=_SECURITY_HEADERS)
            try:
                counts = await run_in_threadpool(execution_cycle.counts, tenant_id)
                if type(counts) is not ExecutionCounts:
                    raise TypeError("counts() must return ExecutionCounts")
            except Exception as exc:  # noqa: BLE001 - a database error can quote its arguments
                logger.warning("Execution counts are unavailable: %s", type(exc).__name__)
                raise HTTPException(503, "Execution status temporarily unavailable", headers=_SECURITY_HEADERS) from None
            return JSONResponse(counts.to_dict(), headers=_SECURITY_HEADERS)

    devices = status_service.cfg.knowgate_orchestration_devices
    reserved = set()
    if devices:
        tokens = json.loads(status_service.cfg.knowgate_api_tokens.strip() or "{}")
        if isinstance(tokens, dict):
            reserved = {hashlib.sha256(k.encode()).hexdigest() for k in tokens}
    if (
        devices
        and status_service.cfg.knowgate_auth_mode.strip().lower() != "demo"
        and all(
            re.fullmatch(r"[a-z][a-z0-9-]{0,31}", name) and re.fullmatch(r"[0-9a-f]{64}", digest)
            for name, digest in devices.items()
        )
        and len(set(devices.values())) == len(devices)
        and reserved.isdisjoint(devices.values())
    ):
        run_store = OrchestrationStore(status_service.cfg, status_service.repo)
        app.state.orchestration_store = run_store

        async def writer_body(request: Request) -> tuple[str, bytearray]:
            """본문을 읽기 전에 기기 전용 Bearer 키를 확인하고, 기기명과 크기를 제한한 JSON 본문을 돌려준다."""
            auth = request.headers.get("authorization", "")
            device = None
            if re.fullmatch(r"Bearer kgu_[A-Za-z0-9_-]{43,90}", auth):
                digest = hashlib.sha256(auth[7:].encode()).hexdigest()
                for name, expected in devices.items():
                    if hmac.compare_digest(digest, expected):
                        device = name
            if not device:
                raise HTTPException(401, "Usage writer token required")
            if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
                raise HTTPException(415, "Expected JSON")
            body = bytearray()
            async for part in request.stream():
                if len(body) + len(part) > 131072:
                    raise HTTPException(413, "Batch too large")
                body.extend(part)
            return device, body

        intake = TypeAdapter(RunBatch | MinimalUsage)
        minimal_schema = MinimalUsage.model_json_schema()
        minimal_schema["properties"]["tokens"] = minimal_schema.pop("$defs")["TokenCounts"]
        nonce_pattern = r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"

        @app.post(
            "/api/v1/orchestration",
            responses={
                401: {"description": "기기 전용 키 필요"},
                409: {"description": "같은 실행 또는 단계의 시도와 값이 다름"},
                413: {"description": "요청 크기 초과"},
                415: {"description": "JSON 형식 필요"},
                422: {"description": "잘못된 측정값 또는 수집 기간 초과"},
                503: {"description": "저장 불가"},
            },
            openapi_extra={
                "parameters": [
                    {
                        "in": "header",
                        "name": "Idempotency-Key",
                        "required": False,
                        "description": "최소 항목 한 건을 전송할 때만 필수인 재전송용 무작위 UUIDv4",
                        "schema": {"type": "string", "pattern": nonce_pattern},
                    }
                ],
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "oneOf": [
                                    {
                                        "type": "object",
                                        "additionalProperties": False,
                                        "required": ["events"],
                                        "properties": {
                                            "events": {
                                                "type": "array",
                                                "minItems": 1,
                                                "maxItems": 100,
                                                "items": RunUsage.model_json_schema(),
                                            }
                                        },
                                    },
                                    minimal_schema,
                                ]
                            },
                        }
                    },
                },
            },
        )
        async def ingest_runs(request: Request) -> JSONResponse:
            """기기별 전용 Bearer 키로 실행 수치만 수집한다. 본문 파싱 전에 인증한다."""
            device, body = await writer_body(request)
            try:
                batch = intake.validate_json(body)
                if isinstance(batch, MinimalUsage):
                    nonces = request.headers.getlist("idempotency-key")
                    if len(nonces) != 1 or not re.fullmatch(nonce_pattern, nonces[0]):
                        raise ValueError("invalid nonce")
                    size = 1
                    inserted = await run_in_threadpool(run_store.ingest_minimal, tenant_id, nonces[0], batch)
                else:
                    size = len(batch.events)
                    inserted = await run_in_threadpool(run_store.ingest, tenant_id, device, batch.events)
            except ValueError:
                raise HTTPException(422, "Invalid usage batch or timestamp") from None
            except DuplicateConflict:
                raise HTTPException(409, "Conflicting usage record") from None
            except Exception:  # noqa: BLE001 - DB 오류에 포함된 인자도 반환하지 않는다.
                raise HTTPException(503, "Usage storage unavailable") from None
            return JSONResponse(
                {"inserted": inserted, "duplicates": size - inserted}, headers=_SECURITY_HEADERS
            )

        @app.get("/status/api/orchestration")
        async def run_summary(
            request: Request,
            window: str = "24h",
            group: str = "task_key",
            task: str | None = None,
            offset: str = "0",
            cache: str | None = None,
        ) -> JSONResponse:
            """기간별 실행을 조회한다. cache를 지정하면 원본과 함께 selected에 토큰과 환산 비용을 제공한다.

            all은 캐시 포함, exclude_read는 읽기 제외, exclude는 읽기와 쓰기 제외다.
            """
            await run_in_threadpool(_authenticate, request)
            if (
                window not in WINDOWS
                or group not in DIMENSIONS
                or (cache is not None and cache not in CACHE_MODES)
                or len(request.query_params.getlist("cache")) > 1
                or not re.fullmatch(r"[0-9]{1,5}", offset)
                or (task is not None and not re.fullmatch(r"HUB-[1-9][0-9]{0,11}", task))
            ):
                raise HTTPException(400, "Invalid usage filter")
            try:
                data = await run_in_threadpool(
                    run_store.summary, tenant_id, window, task, group, int(offset), cache
                )
            except UsageLimit:
                raise HTTPException(413, "Narrow the window or select a task") from None
            except Exception:  # noqa: BLE001 - 상세 정보 노출 방지
                raise HTTPException(503, "Usage temporarily unavailable") from None
            return JSONResponse(data, headers=_SECURITY_HEADERS)

        claude_store = ClaudeUsageStore(status_service.repo)

        @app.post("/api/v1/claude-usage")
        async def ingest_claude_day(request: Request) -> JSONResponse:
            """기기의 Claude 하루 합계를 새 값으로 바꾼다. 저장된 값보다 작으면 그대로 두고 stored=false."""
            device, body = await writer_body(request)
            try:
                day = DailyUsage.model_validate_json(body)
                stored = await run_in_threadpool(claude_store.replace, tenant_id, device, day)
            except ValueError:
                raise HTTPException(422, "Invalid daily usage") from None
            except Exception:  # noqa: BLE001 - DB 오류에 포함된 인자도 반환하지 않는다.
                raise HTTPException(503, "Usage storage unavailable") from None
            return JSONResponse({"stored": stored}, headers=_SECURITY_HEADERS)

        @app.get("/status/api/claude-usage")
        async def claude_summary(request: Request, days: str = "7") -> JSONResponse:
            await run_in_threadpool(_authenticate, request)
            if days not in DAYS:
                raise HTTPException(400, "days must be 1, 7 or 30")
            try:
                data = await run_in_threadpool(claude_store.summary, tenant_id, DAYS[days])
            except Exception:  # noqa: BLE001 - 상세 정보 노출 방지
                raise HTTPException(503, "Usage temporarily unavailable") from None
            return JSONResponse(data, headers=_SECURITY_HEADERS)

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
            raw_skill_kind = request.query_params.get("skill_kind")
            try:
                skill_kind = validate_skill_kind_filter(raw_skill_kind)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            include_global = (request.query_params.get("include_global") or "true").strip().lower() not in (
                "0",
                "false",
                "no",
            )
            all_items = await run_in_threadpool(rules_store.list_rules, tenant_id, enabled_only=False)
            available_tags = sorted({t for r in all_items for t in r.tags})
            summary = await run_in_threadpool(rules_store.summary, tenant_id)
            skill_taxonomy = summarize_skill_taxonomy(all_items)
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
                if skill_kind != "all":
                    matched = [r for r in matched if matches_skill_kind(r, skill_kind)]
                return JSONResponse(
                    content={
                        "rules": matched,
                        "summary": summary,
                        "skill_taxonomy": skill_taxonomy,
                        "available_tags": available_tags,
                        "applied_tags": applied_tags,
                    },
                    headers=_SECURITY_HEADERS,
                )
            items = [
                r
                for r in all_items
                if (not enabled_only or r.enabled) and matches_skill_kind(r, skill_kind)
            ]
            return JSONResponse(
                content={
                    "rules": [r.to_dict() for r in items],
                    "summary": summary,
                    "skill_taxonomy": skill_taxonomy,
                    "available_tags": available_tags,
                    "applied_tags": [],
                },
                headers=_SECURITY_HEADERS,
            )

        @app.get("/status/api/rules/history")
        async def list_rule_history(
            request: Request, rule_id: UUID | None = None,
            before: int | None = Query(None, gt=0, le=2**63 - 1), limit: int = Query(20, ge=1, le=50),
        ) -> JSONResponse:
            await run_in_threadpool(_authenticate, request)
            entries = await run_in_threadpool(
                rules_store.history, tenant_id, rule_id=rule_id, before=before, limit=limit + 1,
            )
            cursor = entries[limit - 1]["id"] if len(entries) > limit else None
            return JSONResponse(content={"changes": entries[:limit], "next_before": cursor}, headers=_SECURITY_HEADERS)

        @app.post("/status/api/rules/{rule_id}/restore", responses={
            404: {"description": "해당 규칙의 기록이 없음"},
            409: {"description": "버전 충돌 또는 복원할 수 없는 기록"},
        })
        async def restore_status_rule(request: Request, rule_id: UUID, body: OperatingRuleRestoreBody) -> JSONResponse:
            """선택한 변경 직전의 값을 새 버전으로 기록합니다."""
            await run_in_threadpool(_authenticate, request)
            try:
                restored = await run_in_threadpool(
                    rules_store.restore_rule, tenant_id=tenant_id, rule_id=rule_id,
                    change_id=body.change_id, expected_updated_at=body.expected_updated_at,
                )
            except RuleConflict as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            if not restored:
                raise HTTPException(status_code=404, detail="Rule history entry not found")
            return JSONResponse(content={"rule": restored.to_dict()}, headers=_SECURITY_HEADERS)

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
                    expected_updated_at=body.expected_updated_at,
                    title=body.title,
                    description=body.description,
                    category=body.category,
                    target=body.target,
                    enabled=body.enabled,
                    priority=body.priority,
                    tags=body.tags,
                    match_mode=body.match_mode,
                )
            except RuleConflict as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc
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

    if skill_catalog_store is not None:

        @app.get("/status/api/skills")
        async def list_status_skills(request: Request) -> JSONResponse:
            await run_in_threadpool(_authenticate, request)
            try:
                kind = validate_catalog_filter_kind(request.query_params.get("kind"))
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            items = await run_in_threadpool(skill_catalog_store.list_catalog, tenant_id, kind=kind)
            summary = await run_in_threadpool(skill_catalog_store.summary, tenant_id)
            return JSONResponse(
                content={
                    "skills": [item.to_dict() for item in items],
                    "summary": summary,
                },
                headers=_SECURITY_HEADERS,
            )
