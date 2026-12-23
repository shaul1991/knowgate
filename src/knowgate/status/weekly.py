"""Private, immutable Sunday reports. Writers are source-bound. Owners confirm separately."""

import hashlib
import hmac
import json
import re
from datetime import date, datetime, timedelta, timezone

from fastapi import HTTPException, Request, Response
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.status.cf_access import parse_allowed_emails

KST = timezone(timedelta(hours=9))
WEEK = timedelta(days=7)
SOURCES = {"personal": "개인", "family": "가족", "work": "업무"}
MANUAL = {"personal", "family"}
FIELDS = {
    "evaluation": ("improved", "stable", "regressed", "unmeasured"),
    "improvement": ("verified", "restored", "unchanged", "unmeasured"),
    "monthly": ("verified", "unchanged", "unmeasured", "not_due"),
    "execution": ("completed", "skipped", "failed"),
}


def schema(personal: bool):
    properties = {"week": {"type": "string", "example": "2020-W53"}}
    for field, values in FIELDS.items():
        if (field != "execution") == personal:
            properties[field] = {"type": "string", "enum": list(values)}
    return {
        "type": "object",
        "properties": properties,
        "required": list(properties),
        "additionalProperties": False,
    }


def latest(now: datetime) -> date:
    local = now.astimezone(KST)
    monday = local.date() - timedelta(days=local.weekday())
    return monday if local.weekday() == 6 and local.hour >= 23 else monday - WEEK


def unique_fields(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError
    return dict(pairs)


def parse_report(source, raw, now):
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
    keys = set(FIELDS) - {"execution"} if source == "personal" else {"execution"}
    if not isinstance(data, dict) or data.keys() != keys | {"week"}:
        raise ValueError
    week = data.pop("week")
    if not isinstance(week, str) or not re.fullmatch(r"[0-9]{4}-W[0-9]{2}", week):
        raise ValueError
    monday = date.fromisocalendar(int(week[:4]), int(week[-2:]), 1)
    if not date(2000, 1, 1) <= monday <= latest(now):
        raise ValueError
    if any(value not in FIELDS[key] for key, value in data.items()):
        raise ValueError
    return monday, data


def save(repo, tenant, source, monday, data, owner_confirmed=False):
    with repo._connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant,))
        key = (tenant, monday, source)
        cur.execute(
            """INSERT INTO public.weekly_reports
               (tenant_id,monday,source,evaluation,improvement,monthly,execution,owner_confirmed)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING""",
            (*key, data.get("evaluation"), data.get("improvement"), data.get("monthly"), data.get("execution"),
             owner_confirmed),
        )
        if cur.rowcount:
            return 201
        cur.execute("SELECT * FROM public.weekly_reports WHERE tenant_id=%s AND monday=%s AND source=%s", key)
        row = cur.fetchone()
        if not row or row["owner_confirmed"] != owner_confirmed:
            return 409
        return 204 if all(row[k] == v for k, v in data.items()) else 409


def aggregate(repo, tenant, writers, aliases):
    with repo._connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant,))
        cur.execute(
            "SELECT * FROM public.weekly_reports WHERE tenant_id=%s AND (owner_confirmed OR source = ANY(%s))",
            (tenant, list(writers)),
        )
        records = {(row["monday"], row["source"]): row for row in cur.fetchall()}
    now = datetime.now(KST)
    monday = latest(now)
    first = min((day for day, _ in records), default=monday)
    manual_sources = MANUAL - writers.keys()
    weeks = []
    while monday >= first:
        bots = []
        for source, label in SOURCES.items():
            row = records.get((monday, source))
            result = {k: row[k] for k in FIELDS if row and row[k]}
            bots.append(
                {
                    "label": aliases.get(source, label),
                    "confirm_source": source if not weeks and not row and source in manual_sources else None,
                    "owner_confirmed": bool(row and row["owner_confirmed"]),
                    "state": "received" if row else "missing" if source in writers or source in MANUAL else "pending",
                    "received": row["received_at"].astimezone(KST).isoformat(timespec="seconds") if row else None,
                    "result": result,
                }
            )
        weeks.append(
            {
                "week": monday.strftime("%G-W%V"),
                "start": monday.isoformat(),
                "end": (monday + timedelta(days=6)).isoformat(),
                "bots": bots,
                "submitted": sum(bot["state"] == "received" for bot in bots),
            }
        )
        monday -= WEEK
    return {"as_of": now.isoformat(timespec="seconds"), "weeks": weeks}


def register_weekly(app, service, authenticate, headers):
    cfg, repo = service.cfg, service.repo
    tenant = cfg.knowgate_weekly_tenant
    owner = cfg.knowgate_weekly_owner.strip().lower()
    writers = cfg.knowgate_weekly_writers
    aliases = cfg.knowgate_weekly_aliases
    if not (
        owner
        and tenant
        and tenant == cfg.knowgate_default_tenant
        and cfg.knowgate_jev_profile == "personal"
        and cfg.knowgate_auth_mode == "token"
        and isinstance(repo, PostgresKnowledgeRepository)
    ):
        return None
    reserved = set(cfg.knowgate_orchestration_devices.values())
    reserved.update(hashlib.sha256(k.encode()).hexdigest() for k in json.loads(cfg.knowgate_api_tokens or "{}"))
    names = [aliases.get(k, v).strip() for k, v in SOURCES.items()]
    if (
        len(set(names)) != len(names)
        or owner not in parse_allowed_emails(cfg.knowgate_status_allowed_emails)
        or not writers.keys() <= SOURCES.keys()
        or not aliases.keys() <= SOURCES.keys()
        or any(not re.fullmatch(r"[가-힣A-Za-z0-9 _-]{1,20}", v) or not v.strip() for v in aliases.values())
        or len(set(writers.values())) != len(writers)
        or reserved.intersection(writers.values())
        or any(not re.fullmatch("[a-f0-9]{64}", v) for v in writers.values())
    ):
        return None

    @app.post(
        "/api/v1/weekly-reports",
        status_code=201,
        response_class=Response,
        responses={
            204: {"description": "Already accepted"},
            409: {"description": "Conflict"},
            401: {"description": "Writer required"},
            422: {"description": "Invalid report"},
        },
        openapi_extra={
            "requestBody": {
                "required": True,
                "content": {"application/json": {"schema": {"oneOf": [schema(True), schema(False)]}}},
            }
        },
    )
    async def submit(request: Request):
        auth = request.headers.getlist("authorization")
        if len(auth) != 1 or not re.fullmatch(r"Bearer kgw_[A-Za-z0-9_-]{43}", auth[0]):
            raise HTTPException(401)
        digest = hashlib.sha256(auth[0][7:].encode()).hexdigest()
        source = next((k for k, v in writers.items() if hmac.compare_digest(v, digest)), None)
        if not source:
            raise HTTPException(401)
        return await receive(request, source, False)

    @app.post("/status/api/weekly-reports/{source}", status_code=201, response_class=Response,
              openapi_extra={"requestBody": {"required": True, "content": {
                  "application/json": {"schema": {"oneOf": [schema(True), schema(False)]}}
              }}})
    async def confirm(request: Request, source: str):
        """Owner confirmation for the latest eligible personal or family report only."""
        if authenticate(request).email.lower() != owner:
            raise HTTPException(403)
        if (request.headers.get("sec-fetch-site") != "same-origin"
                or request.headers.get("x-weekly-confirm") != "1"):
            raise HTTPException(403)
        if source not in MANUAL or source in writers:
            raise HTTPException(403)
        return await receive(request, source, True)

    async def receive(request, source, confirmed):
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            raise HTTPException(415)
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > 512:
                raise HTTPException(413)
            body.extend(chunk)
        try:
            now = datetime.now(KST)
            monday, data = parse_report(source, body, now)
            if confirmed and monday != latest(now):
                raise ValueError
        except (ValueError, OverflowError):
            raise HTTPException(422, "Invalid weekly report") from None
        try:
            status = await run_in_threadpool(save, repo, tenant, source, monday, data, confirmed)
        except Exception:
            raise HTTPException(503) from None
        return Response(status_code=status, headers=headers)

    @app.get("/status/api/weekly-reports")
    def view(request: Request):
        if authenticate(request).email.lower() != owner:
            raise HTTPException(403)
        try:
            return JSONResponse(aggregate(repo, tenant, writers, aliases), headers=headers)
        except Exception:
            raise HTTPException(503) from None

    return owner
