"""개인 전역 지침의 관측값만 수집한다. 서버에서 기기 작업을 요청할 수 없다."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, model_validator

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.status.cf_access import VerifiedAccessIdentity

if TYPE_CHECKING:
    from knowgate.config import Settings

DEVICE = r"^[a-z][a-z0-9-]{0,31}$"


class Observation(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    device: str = Field(pattern=DEVICE)
    state: Literal["current", "pending", "held", "offline", "error"]
    pending: int = Field(ge=0, le=32)
    applied: int = Field(ge=0, le=32)


class Snapshot(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    observed_ms: int = Field(gt=0, le=2**53 - 1)
    source: str | None = Field(pattern=r"^[0-9a-f]{12}$")
    devices: list[Observation] = Field(min_length=1, max_length=32)

    @model_validator(mode="after")
    def consistent(self) -> Snapshot:
        if len({item.device for item in self.devices}) != len(self.devices):
            raise ValueError("duplicate device")
        for item in self.devices:
            if (item.state == "pending") != bool(item.pending):
                raise ValueError("invalid pending count")
            if item.applied and item.state != "current":
                raise ValueError("invalid change count")
            if self.source is None and item.state in {"current", "pending"}:
                raise ValueError("missing source")
        return self


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate key")
    return dict(pairs)


def _writers(cfg: Settings) -> tuple[dict[str, str], set[str]] | None:
    if not (cfg.knowgate_ai_rules_enabled and cfg.knowgate_jev_profile == "personal"
            and cfg.knowgate_status_page_enabled and cfg.knowgate_auth_mode == "token"):
        return None
    try:
        devices = json.loads(cfg.knowgate_ai_rules_devices, object_pairs_hook=_unique_pairs)
        tokens = json.loads(cfg.knowgate_api_tokens.strip() or "{}")
    except (ValueError, RecursionError):
        return None
    if not isinstance(tokens, dict) or not isinstance(devices, dict) or not 1 <= len(devices) <= 32:
        return None
    reserved = {hashlib.sha256(k.encode()).hexdigest() for k in tokens}
    reserved.update(cfg.knowgate_orchestration_devices.values())
    for name, digest in devices.items():
        if (not re.fullmatch(DEVICE, name) or not isinstance(digest, str)
                or not re.fullmatch("[0-9a-f]{64}", digest) or digest in reserved):
            return None
        reserved.add(digest)
    raw = cfg.knowgate_ai_rules_publishers.strip()
    publishers = {name.strip() for name in raw.split(",")} if raw else set()
    if not publishers.issubset(devices):
        return None
    return devices, publishers


class InstructionStore:
    def __init__(self, repo: PostgresKnowledgeRepository, tenant: str) -> None:
        self.repo, self.tenant = repo, tenant

    def save(self, reporter: str, snapshot: Snapshot) -> int:
        # 같은 관측의 재전송이나 뒤늦게 도착한 응답으로 최신 상태와 수신 시각을 덮지 않는다.
        written = 0
        with self.repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (self.tenant,))
            for item in sorted(snapshot.devices, key=lambda row: row.device):
                cur.execute(
                    """INSERT INTO public.ai_rule_observations AS old
                           (tenant_id, device, reporter, observed_ms, source, state, pending, last_applied, applied_at)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, CASE WHEN %s > 0 THEN statement_timestamp() END)
                       ON CONFLICT (tenant_id, device) DO UPDATE
                       SET reporter = EXCLUDED.reporter, observed_ms = EXCLUDED.observed_ms,
                           received_at = EXCLUDED.received_at, source = EXCLUDED.source,
                           state = EXCLUDED.state, pending = EXCLUDED.pending,
                           last_applied = CASE WHEN EXCLUDED.last_applied > 0
                                               THEN EXCLUDED.last_applied ELSE old.last_applied END,
                           applied_at = COALESCE(EXCLUDED.applied_at, old.applied_at)
                       WHERE old.observed_ms < EXCLUDED.observed_ms""",
                    (self.tenant, item.device, reporter, snapshot.observed_ms, snapshot.source, item.state,
                     item.pending, item.applied, item.applied),
                )
                written += cur.rowcount
        return written

    def read(self, names: list[str], publishers: set[str]) -> dict[str, Any]:
        with self.repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (self.tenant,))
            cur.execute(
                """SELECT device, reporter, source, state, pending, received_at, observed_ms,
                          last_applied, applied_at,
                          applied_at >= statement_timestamp() - interval '2 hours' AS recent,
                          received_at < statement_timestamp() - interval '2 hours' AS stale
                   FROM public.ai_rule_observations WHERE tenant_id = %s AND device = ANY(%s)
                   ORDER BY observed_ms DESC""",
                (self.tenant, names),
            )
            rows = {r["device"]: r for r in cur.fetchall() if r["reporter"] in names
                    and (r["reporter"] == r["device"] or r["reporter"] in publishers)}
        # 일반 기기의 보고는 다른 기기의 비교 기준이 되지 않는다.
        reference = next((r for r in rows.values()
                          if r["reporter"] in publishers and r["source"] and not r["stale"]), None)
        devices = []
        for name in names:
            row = rows.get(name)
            if not row:
                devices.append({"device": name, "state": "unknown"})
                continue
            state = row["state"]
            if row["stale"]:
                state = "stale"
            elif (reference and reference["observed_ms"] >= row["observed_ms"]
                  and reference["source"] != row["source"] and state in {"current", "pending"}):
                state = "unknown"
            devices.append({
                "device": name, "state": state, "checked_at": row["received_at"].isoformat(),
                "pending": row["pending"] if state == "pending" else 0,
                "last_applied": row["last_applied"], "recent": bool(row["recent"]) and state == "current",
                "applied_at": row["applied_at"].isoformat() if row["applied_at"] else None,
            })
        return {"devices": devices}


def register_instruction_routes(
    app: FastAPI,
    cfg: Settings,
    repo: object,
    authenticate: Callable[[Request], VerifiedAccessIdentity],
    headers: dict[str, str],
) -> bool:
    settings = _writers(cfg)
    if settings is None or not isinstance(repo, PostgresKnowledgeRepository):
        return False
    devices, publishers = settings
    store = InstructionStore(repo, cfg.knowgate_default_tenant)
    schema = Snapshot.model_json_schema()
    schema["properties"]["devices"]["items"] = schema.pop("$defs")["Observation"]

    @app.post(
        "/api/v1/ai-rules",
        responses={401: {"description": "전용 보고 키 필요"}, 403: {"description": "보고 범위 초과"},
                   413: {"description": "4 KiB 초과"}, 415: {"description": "JSON 필요"},
                   422: {"description": "잘못된 상태, 개수 또는 시각"}, 503: {"description": "저장 불가"}},
        openapi_extra={"requestBody": {"required": True, "content": {"application/json": {"schema": schema}}}},
    )
    async def report_instructions(request: Request) -> JSONResponse:
        """전용 Bearer 키로 기기별 전역 지침 상태를 보고한다. observed_ms는 비교 시점의 Unix 밀리초다."""
        auth = request.headers.getlist("authorization")
        if len(auth) != 1 or not re.fullmatch("Bearer kgr_[0-9a-f]{64}", auth[0]):
            raise HTTPException(401, "Instruction writer required")
        digest = hashlib.sha256(auth[0][7:].encode()).hexdigest()
        reporter = next((d for d in devices if hmac.compare_digest(digest, devices[d])), None)
        if not reporter:
            raise HTTPException(401, "Instruction writer required")
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            raise HTTPException(415, "Expected JSON")
        body = bytearray()
        async for part in request.stream():
            if len(body) + len(part) > 4096:
                raise HTTPException(413, "Report too large")
            body.extend(part)
        try:
            snapshot = Snapshot.model_validate(json.loads(body, object_pairs_hook=_unique_pairs))
            if not -600_000 <= snapshot.observed_ms - time.time_ns() // 1_000_000 <= 60_000:
                raise ValueError("report time")
        except (ValueError, RecursionError):
            raise HTTPException(422, "Invalid instruction report") from None
        allowed = devices if reporter in publishers else {reporter}
        if any(row.device not in allowed for row in snapshot.devices):
            raise HTTPException(403, "Device not allowed")
        try:
            updated = await run_in_threadpool(store.save, reporter, snapshot)
        except Exception:  # noqa: BLE001 - 저장소 오류에 포함된 연결 정보와 입력값을 숨긴다.
            raise HTTPException(503, "Instruction storage unavailable") from None
        return JSONResponse({"updated": updated}, headers=headers)

    @app.get("/status/api/ai-rules")
    async def instruction_status(request: Request) -> JSONResponse:
        """마지막으로 확인한 기기별 전역 지침 상태와 변경 시각을 조회한다."""
        await run_in_threadpool(authenticate, request)
        try:
            data = await run_in_threadpool(store.read, list(devices), publishers)
        except Exception:  # noqa: BLE001 - 내부 조회 오류를 응답에 싣지 않는다.
            raise HTTPException(503, "Instruction status unavailable") from None
        return JSONResponse(data, headers=headers)

    return True
