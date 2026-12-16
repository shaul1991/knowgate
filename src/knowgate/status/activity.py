from __future__ import annotations

import logging
import re
import threading
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol

from knowgate.adapters.ai.jev_client import _contains_secret
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository

logger = logging.getLogger(__name__)

_CLIENT_LABEL_RE = re.compile(r"[^A-Za-z0-9._:@/-]+")
_DSN_SECRET_RE = re.compile(r"(?<![A-Za-z0-9+.-])[a-z][a-z0-9+.-]{1,20}://[^/\s:@]{0,64}:[^/\s@]{1,128}@", re.IGNORECASE)
_BEARER_SECRET_RE = re.compile(
    r"(?:authorization\s*[:=]\s*)?(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}",
    re.IGNORECASE,
)
_SECRET_KV_RE = re.compile(
    r"""(?:(?<![A-Za-z0-9_.-])["']?[A-Za-z0-9_.-]{0,32}(?:key|token|password|passwd|pwd|secret|credential)[A-Za-z0-9_.-]{0,24}["']?"""
    r"""|(?:비밀번호|패스워드|암호|시크릿|토큰|인증키|액세스키))"""
    r"""\s{0,8}[:=]\s{0,8}(?:"[^"\n]{1,256}"|'[^'\n]{1,256}'|[^\s,&;\]}]{1,256})""",
    re.IGNORECASE,
)
_ASCII_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9_-])("
    r"kg_[A-Za-z0-9_-]{20,}"
    r"|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}"
    r"|[srp]k_(?:live|test)_[A-Za-z0-9]{12,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|glpat-[A-Za-z0-9_-]{16,}"
    r"|AIza[0-9A-Za-z_-]{20,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}"
    r"|ATATT3x[A-Za-z0-9_-]{20,}"
    r"|xox[baprs]-[A-Za-z0-9-]{16,}"
    r"|(?:npm|hf|dop_v1|sg)_[A-Za-z0-9_-]{16,}"
    r"|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r")"
)
_IP_RE = re.compile(r"^[0-9a-fA-F:.]{2,64}$")
_RETENTION_DAYS = 30
_MAX_INMEM_EVENTS = 2000
_MAX_SCAN_CHARS = 2048


def _has_any_secret(text: str) -> bool:
    sample = text[:_MAX_SCAN_CHARS]
    return bool(
        _contains_secret(sample)
        or _ASCII_SECRET_RE.search(sample)
        or _DSN_SECRET_RE.search(sample)
        or _BEARER_SECRET_RE.search(sample)
        or _SECRET_KV_RE.search(sample)
    )


def sanitize_client_label(raw: str | None) -> str:
    """X-KnowGate-Client 등 짧은 식별자를 정규화하고 시크릿 패턴이 감지되면 마스킹한다."""
    if not raw:
        return ""
    raw_str = str(raw).strip()
    if _has_any_secret(raw_str):
        return "redacted"
    cleaned = _CLIENT_LABEL_RE.sub("", raw_str)[:64]
    if _has_any_secret(cleaned):
        return "redacted"
    return cleaned


def sanitize_summary(raw: str | None, *, max_len: int = 100) -> str:
    """로그/대시보드 요약 문자열에서 시크릿과 제어 문자를 제거한다."""
    if not raw:
        return ""
    text = " ".join(str(raw).split())
    if _has_any_secret(text):
        return "(redacted)"
    return text[:max_len]


def extract_client_ip(headers: Mapping[str, str], direct_host: str | None = None) -> str:
    """Cloudflare/프록시 헤더 우선으로 관측용 클라이언트 IP를 추출한다(인증 판단에는 미사용)."""
    for candidate in (
        headers.get("cf-connecting-ip"),
        (headers.get("x-forwarded-for") or "").split(",")[0],
        direct_host,
    ):
        val = (candidate or "").strip()
        if val and _IP_RE.fullmatch(val):
            return val
    return ""


def parse_mcp_payload_metadata(payload: Mapping[str, Any]) -> tuple[str, str, str, str, str, str]:
    """JSON-RPC 요청에서 (method, tool_name, workspace_id, client_name, client_version, summary)를 안전 추출한다."""
    method = str(payload.get("method") or "").strip()[:64]
    params = payload.get("params") if isinstance(payload.get("params"), Mapping) else {}
    tool_name = ""
    workspace_id = ""
    client_name = ""
    client_version = ""
    summary = ""

    if method == "initialize":
        ci = params.get("clientInfo") if isinstance(params.get("clientInfo"), Mapping) else {}
        client_name = sanitize_summary(str(ci.get("name") or ""), max_len=64)
        client_version = sanitize_summary(str(ci.get("version") or ""), max_len=32)
        proto = sanitize_summary(str(params.get("protocolVersion") or ""), max_len=24)
        summary = f"proto={proto}" if proto else "initialize"
    elif method == "tools/call":
        tool_name = sanitize_summary(str(params.get("name") or ""), max_len=64)
        args = params.get("arguments") if isinstance(params.get("arguments"), Mapping) else {}
        ws_val = args.get("workspace_id")
        if isinstance(ws_val, str) and ws_val.strip():
            workspace_id = sanitize_client_label(ws_val)[:40]
        if tool_name == "ask_knowgate":
            summary = sanitize_summary(str(args.get("query") or ""), max_len=90)
        elif tool_name in ("claim_task", "handoff_task", "complete_task", "get_task_context"):
            tk = sanitize_client_label(str(args.get("task_key") or ""))
            dev = sanitize_client_label(str(args.get("device") or ""))
            ag = sanitize_client_label(str(args.get("agent") or ""))
            who = "/".join(p for p in (dev, ag) if p)
            summary = f"{tk} ({who})" if (tk and who) else (tk or who)
        elif tool_name == "create_task":
            summary = sanitize_summary(str(args.get("title") or ""), max_len=90)
        elif tool_name == "save_memory":
            # 본문(content)은 민감/장문일 수 있으므로 제목과 유형만 기록
            title = sanitize_summary(str(args.get("title") or ""), max_len=64)
            mtype = sanitize_client_label(str(args.get("memory_type") or ""))
            summary = f"[{mtype}] {title}" if (mtype and title) else (title or mtype)
        elif tool_name == "list_tasks":
            area = sanitize_client_label(str(args.get("area") or ""))
            summary = f"area={area}" if area else "all"
        elif tool_name == "get_operating_rules":
            raw_t = args.get("tags")
            if isinstance(raw_t, list):
                t_str = ",".join(str(x).strip() for x in raw_t if str(x).strip())
            else:
                t_str = str(raw_t or "").strip()
            summary = sanitize_summary(f"tags={t_str}" if t_str else "global", max_len=90)
    elif method == "tools/list":
        summary = "list tools"

    return method, tool_name, workspace_id, client_name, client_version, summary


def extract_protocol_version(payload: Mapping[str, Any], header_value: str | None = None) -> str:
    """initialize params 또는 MCP-Protocol-Version 헤더에서 프로토콜 버전을 안전 추출한다."""
    params = payload.get("params") if isinstance(payload.get("params"), Mapping) else {}
    raw = params.get("protocolVersion") if isinstance(params, Mapping) else None
    if isinstance(raw, str) and raw.strip():
        return sanitize_client_label(raw)[:24]
    if isinstance(header_value, str) and header_value.strip():
        return sanitize_client_label(header_value)[:24]
    return ""


@dataclass(frozen=True)
class McpActivityEvent:
    tenant_id: str
    user_id: str
    mcp_method: str
    client_label: str = ""
    client_name: str = ""
    client_version: str = ""
    protocol_version: str = ""
    server_commit: str = ""
    tools_hash: str = ""
    tool_name: str = ""
    workspace_id: str = ""
    status: str = "ok"
    latency_ms: float | None = None
    client_ip: str = ""
    user_agent: str = ""
    summary: str = ""
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class McpActivityStore(Protocol):
    def record(self, event: McpActivityEvent) -> None: ...

    def summarize_clients(self, tenant_id: str, *, days: int = 7, limit: int = 30) -> list[dict[str, Any]]: ...

    def recent_events(self, tenant_id: str, *, limit: int = 20) -> list[dict[str, Any]]: ...


def _effective_client_id(client_label: str, client_name: str, user_agent: str) -> tuple[str, bool]:
    safe_label = sanitize_client_label(client_label)
    if safe_label:
        return safe_label, True
    safe_name = sanitize_summary(client_name, max_len=64)
    if safe_name:
        return f"unlabeled:{safe_name}", False
    safe_ua = sanitize_summary(user_agent, max_len=160)
    ua_short = safe_ua.split(" ")[0].strip()[:40]
    if ua_short:
        return f"unlabeled:{ua_short}", False
    return "unlabeled:unknown", False


def _sanitize_event(event: McpActivityEvent) -> McpActivityEvent:
    return McpActivityEvent(
        tenant_id=event.tenant_id,
        user_id=event.user_id[:64],
        mcp_method=event.mcp_method[:64],
        client_label=sanitize_client_label(event.client_label),
        client_name=sanitize_summary(event.client_name, max_len=64),
        client_version=sanitize_summary(event.client_version, max_len=32),
        protocol_version=sanitize_client_label(event.protocol_version)[:24],
        server_commit=sanitize_client_label(event.server_commit)[:40],
        tools_hash=sanitize_client_label(event.tools_hash)[:24],
        tool_name=sanitize_summary(event.tool_name, max_len=64),
        workspace_id=sanitize_client_label(event.workspace_id)[:40],
        status=event.status[:16],
        latency_ms=round(event.latency_ms, 1) if event.latency_ms is not None else None,
        client_ip=event.client_ip[:64],
        user_agent=sanitize_summary(event.user_agent, max_len=160),
        summary=sanitize_summary(event.summary, max_len=120),
        created_at=event.created_at,
    )


class InMemoryMcpActivityStore:
    """로컬/테스트용 스레드 안전 인메모리 MCP 활동 저장소."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._events: list[McpActivityEvent] = []

    def record(self, event: McpActivityEvent) -> None:
        clean = _sanitize_event(event)
        with self._lock:
            self._events.append(clean)
            if len(self._events) > _MAX_INMEM_EVENTS:
                self._events = self._events[-_MAX_INMEM_EVENTS:]

    def summarize_clients(self, tenant_id: str, *, days: int = 7, limit: int = 30) -> list[dict[str, Any]]:
        now = datetime.now(timezone.utc)
        cutoff_nd = now - timedelta(days=days)
        cutoff_24h = now - timedelta(hours=24)
        with self._lock:
            items = [e for e in self._events if e.tenant_id == tenant_id]

        buckets: dict[str, dict[str, Any]] = {}
        for idx, ev in enumerate(items):
            ts = ev.created_at if ev.created_at.tzinfo is not None else ev.created_at.replace(tzinfo=timezone.utc)
            if ts < cutoff_nd:
                continue
            cid, labeled = _effective_client_id(ev.client_label, ev.client_name, ev.user_agent)
            key = (ts, idx)
            b = buckets.get(cid)
            if b is None:
                b = {
                    "client_id": cid,
                    "labeled": labeled,
                    "client_name": "",
                    "client_version": "",
                    "protocol_version": "",
                    "last_schema_commit": "",
                    "last_schema_hash": "",
                    "last_schema_at": None,
                    "last_server_commit": "",
                    "calls_24h": 0,
                    "calls_7d": 0,
                    "errors_24h": 0,
                    "last_method": ev.mcp_method,
                    "last_tool": ev.tool_name or ev.mcp_method,
                    "last_ip": ev.client_ip,
                    "last_seen_at": ts,
                    "_last_key": key,
                    "_id_key": None,
                    "_proto_key": None,
                    "_schema_key": None,
                }
                buckets[cid] = b
            b["calls_7d"] += 1
            if ts >= cutoff_24h:
                b["calls_24h"] += 1
                if ev.status != "ok":
                    b["errors_24h"] += 1
            if (ev.client_name or ev.client_version) and (b["_id_key"] is None or key >= b["_id_key"]):
                b["_id_key"] = key
                if ev.client_name:
                    b["client_name"] = ev.client_name
                if ev.client_version:
                    b["client_version"] = ev.client_version
            if ev.protocol_version and (b["_proto_key"] is None or key >= b["_proto_key"]):
                b["_proto_key"] = key
                b["protocol_version"] = ev.protocol_version
            if ev.mcp_method in ("initialize", "tools/list") and (b["_schema_key"] is None or key >= b["_schema_key"]):
                b["_schema_key"] = key
                b["last_schema_commit"] = ev.server_commit
                b["last_schema_hash"] = ev.tools_hash
                b["last_schema_at"] = ts
            if key >= b["_last_key"]:
                b["_last_key"] = key
                b["last_seen_at"] = ts
                b["last_method"] = ev.mcp_method
                b["last_tool"] = ev.tool_name or ev.mcp_method
                if ev.client_ip:
                    b["last_ip"] = ev.client_ip
                if ev.server_commit:
                    b["last_server_commit"] = ev.server_commit

        ordered = sorted(buckets.values(), key=lambda x: x["last_seen_at"], reverse=True)[:limit]
        return [
            {
                "client_id": row["client_id"],
                "labeled": row["labeled"],
                "client_name": row["client_name"],
                "client_version": row["client_version"],
                "protocol_version": row["protocol_version"],
                "last_schema_commit": row["last_schema_commit"],
                "last_schema_hash": row["last_schema_hash"],
                "last_schema_at": row["last_schema_at"].isoformat() if row["last_schema_at"] is not None else None,
                "last_server_commit": row["last_server_commit"],
                "calls_24h": row["calls_24h"],
                "calls_7d": row["calls_7d"],
                "errors_24h": row["errors_24h"],
                "last_method": row["last_method"],
                "last_tool": row["last_tool"],
                "last_ip": row["last_ip"],
                "last_seen_at": row["last_seen_at"].isoformat(),
            }
            for row in ordered
        ]

    def recent_events(self, tenant_id: str, *, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            items = [e for e in self._events if e.tenant_id == tenant_id]
        items.sort(
            key=lambda e: e.created_at if e.created_at.tzinfo is not None else e.created_at.replace(tzinfo=timezone.utc),
            reverse=True,
        )
        out: list[dict[str, Any]] = []
        for ev in items[:limit]:
            cid, labeled = _effective_client_id(ev.client_label, ev.client_name, ev.user_agent)
            ts = ev.created_at if ev.created_at.tzinfo is not None else ev.created_at.replace(tzinfo=timezone.utc)
            out.append(
                {
                    "created_at": ts.isoformat(),
                    "client_id": cid,
                    "labeled": labeled,
                    "client_name": ev.client_name,
                    "mcp_method": ev.mcp_method,
                    "tool_name": ev.tool_name,
                    "workspace_id": ev.workspace_id,
                    "status": ev.status,
                    "latency_ms": round(ev.latency_ms, 1) if ev.latency_ms is not None else None,
                    "client_ip": ev.client_ip,
                    "summary": ev.summary,
                }
            )
        return out


class PostgresMcpActivityStore:
    """Forced RLS(app.tenant_id) 기반 PostgreSQL MCP 활동 로그 저장소."""

    def __init__(self, repo: PostgresKnowledgeRepository) -> None:
        self.repo = repo
        self._lock = threading.Lock()
        self._writes = 0

    @contextmanager
    def _cursor(self, tenant_id: str) -> Iterator[Any]:
        with self.repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            yield cur

    def record(self, event: McpActivityEvent) -> None:
        clean = _sanitize_event(event)
        with self._lock:
            self._writes += 1
            should_prune = (self._writes % 100) == 1
        with self._cursor(clean.tenant_id) as cur:
            cur.execute(
                """
                INSERT INTO public.mcp_activity_log (
                    tenant_id, user_id, client_label, client_name, client_version,
                    protocol_version, server_commit, tools_hash,
                    mcp_method, tool_name, workspace_id, status, latency_ms,
                    client_ip, user_agent, summary, created_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    clean.tenant_id,
                    clean.user_id,
                    clean.client_label,
                    clean.client_name,
                    clean.client_version,
                    clean.protocol_version,
                    clean.server_commit,
                    clean.tools_hash,
                    clean.mcp_method,
                    clean.tool_name,
                    clean.workspace_id,
                    clean.status,
                    clean.latency_ms,
                    clean.client_ip,
                    clean.user_agent,
                    clean.summary,
                    clean.created_at,
                ),
            )
            if should_prune:
                cur.execute(
                    """
                    DELETE FROM public.mcp_activity_log
                    WHERE tenant_id = %s AND created_at < now() - (%s || ' days')::interval
                    """,
                    (clean.tenant_id, _RETENTION_DAYS),
                )

    def summarize_clients(self, tenant_id: str, *, days: int = 7, limit: int = 30) -> list[dict[str, Any]]:
        with self._cursor(tenant_id) as cur:
            cur.execute(
                """
                WITH scoped AS (
                    SELECT
                        id,
                        CASE
                            WHEN client_label <> '' THEN client_label
                            WHEN client_name <> '' THEN 'unlabeled:' || client_name
                            WHEN user_agent <> '' THEN 'unlabeled:' || left(split_part(user_agent, ' ', 1), 40)
                            ELSE 'unlabeled:unknown'
                        END AS client_id,
                        (client_label <> '') AS labeled,
                        client_name,
                        client_version,
                        protocol_version,
                        server_commit,
                        tools_hash,
                        mcp_method,
                        tool_name,
                        status,
                        client_ip,
                        created_at
                    FROM public.mcp_activity_log
                    WHERE tenant_id = %s
                      AND created_at >= now() - (%s || ' days')::interval
                ),
                latest AS (
                    SELECT DISTINCT ON (client_id)
                        client_id,
                        mcp_method AS last_method,
                        CASE WHEN tool_name <> '' THEN tool_name ELSE mcp_method END AS last_tool,
                        client_ip AS last_ip,
                        server_commit AS last_server_commit
                    FROM scoped
                    ORDER BY client_id, created_at DESC, id DESC
                ),
                latest_identity AS (
                    SELECT DISTINCT ON (client_id)
                        client_id,
                        client_name,
                        client_version
                    FROM scoped
                    WHERE client_name <> '' OR client_version <> ''
                    ORDER BY client_id, created_at DESC, id DESC
                ),
                latest_proto AS (
                    SELECT DISTINCT ON (client_id)
                        client_id,
                        protocol_version
                    FROM scoped
                    WHERE protocol_version <> ''
                    ORDER BY client_id, created_at DESC, id DESC
                ),
                latest_schema AS (
                    SELECT DISTINCT ON (client_id)
                        client_id,
                        server_commit AS last_schema_commit,
                        tools_hash AS last_schema_hash,
                        created_at AS last_schema_at
                    FROM scoped
                    WHERE mcp_method IN ('initialize', 'tools/list')
                    ORDER BY client_id, created_at DESC, id DESC
                )
                SELECT
                    s.client_id,
                    bool_or(s.labeled) AS labeled,
                    COALESCE(li.client_name, '') AS client_name,
                    COALESCE(li.client_version, '') AS client_version,
                    COALESCE(lp.protocol_version, '') AS protocol_version,
                    COALESCE(ls.last_schema_commit, '') AS last_schema_commit,
                    COALESCE(ls.last_schema_hash, '') AS last_schema_hash,
                    ls.last_schema_at,
                    COALESCE(l.last_server_commit, '') AS last_server_commit,
                    count(*) FILTER (WHERE s.created_at >= now() - interval '24 hours') AS calls_24h,
                    count(*) AS calls_7d,
                    count(*) FILTER (WHERE s.created_at >= now() - interval '24 hours' AND s.status <> 'ok') AS errors_24h,
                    l.last_method,
                    l.last_tool,
                    COALESCE(l.last_ip, '') AS last_ip,
                    max(s.created_at) AS last_seen_at
                FROM scoped s
                JOIN latest l ON l.client_id = s.client_id
                LEFT JOIN latest_identity li ON li.client_id = s.client_id
                LEFT JOIN latest_proto lp ON lp.client_id = s.client_id
                LEFT JOIN latest_schema ls ON ls.client_id = s.client_id
                GROUP BY
                    s.client_id, l.last_method, l.last_tool, l.last_ip, l.last_server_commit,
                    li.client_name, li.client_version, lp.protocol_version,
                    ls.last_schema_commit, ls.last_schema_hash, ls.last_schema_at
                ORDER BY last_seen_at DESC
                LIMIT %s
                """,
                (tenant_id, days, limit),
            )
            rows = cur.fetchall()
        return [
            {
                "client_id": str(r["client_id"]),
                "labeled": bool(r["labeled"]),
                "client_name": str(r.get("client_name") or ""),
                "client_version": str(r.get("client_version") or ""),
                "protocol_version": str(r.get("protocol_version") or ""),
                "last_schema_commit": str(r.get("last_schema_commit") or ""),
                "last_schema_hash": str(r.get("last_schema_hash") or ""),
                "last_schema_at": r["last_schema_at"].isoformat() if r.get("last_schema_at") else None,
                "last_server_commit": str(r.get("last_server_commit") or ""),
                "calls_24h": int(r.get("calls_24h") or 0),
                "calls_7d": int(r.get("calls_7d") or 0),
                "errors_24h": int(r.get("errors_24h") or 0),
                "last_method": str(r.get("last_method") or ""),
                "last_tool": str(r.get("last_tool") or ""),
                "last_ip": str(r.get("last_ip") or ""),
                "last_seen_at": r["last_seen_at"].isoformat() if r.get("last_seen_at") else None,
            }
            for r in rows
        ]

    def recent_events(self, tenant_id: str, *, limit: int = 20) -> list[dict[str, Any]]:
        with self._cursor(tenant_id) as cur:
            cur.execute(
                """
                SELECT created_at, client_label, client_name, user_agent,
                       mcp_method, tool_name, workspace_id, status,
                       latency_ms, client_ip, summary
                FROM public.mcp_activity_log
                WHERE tenant_id = %s
                ORDER BY created_at DESC, id DESC
                LIMIT %s
                """,
                (tenant_id, limit),
            )
            rows = cur.fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            cid, labeled = _effective_client_id(
                str(r.get("client_label") or ""),
                str(r.get("client_name") or ""),
                str(r.get("user_agent") or ""),
            )
            out.append(
                {
                    "created_at": r["created_at"].isoformat() if r.get("created_at") else None,
                    "client_id": cid,
                    "labeled": labeled,
                    "client_name": str(r.get("client_name") or ""),
                    "mcp_method": str(r.get("mcp_method") or ""),
                    "tool_name": str(r.get("tool_name") or ""),
                    "workspace_id": str(r.get("workspace_id") or ""),
                    "status": str(r.get("status") or "ok"),
                    "latency_ms": float(r["latency_ms"]) if r.get("latency_ms") is not None else None,
                    "client_ip": str(r.get("client_ip") or ""),
                    "summary": str(r.get("summary") or ""),
                }
            )
        return out
