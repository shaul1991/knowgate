"""개인 서버용 Gemini 장애 관측. 원본 예외나 요청 컨텍스트를 전송하지 않는다."""
from __future__ import annotations

import json
import logging
import re
import threading
from contextlib import closing
import uuid
from datetime import datetime, timezone
from http.client import HTTPSConnection
from queue import Full, Queue
from typing import Any

from knowgate.adapters.ai.failure import REASONS
from knowgate.adapters.ai.usage import ModelCall
from knowgate.config import Settings

logger = logging.getLogger(__name__)
OPERATIONS = {"embed": "임베딩 · 검색과 색인", "chat": "답변 생성", "rerank": "검색 결과 재정렬"}
# 고정 SaaS 호스트만 지원한다. 사용자 제공 URL로 직접 요청하거나 리디렉션하지 않는다.
_DSN = re.compile(r"https://([a-f0-9]{32})@(o[0-9]+\.ingest(?:\.(?:us|de))?\.sentry\.io)/([0-9]+)")
_HOOK = re.compile(r"https://discord\.com(/api/webhooks/[0-9]{15,22}/[A-Za-z0-9_-]{40,160})")


def _post(host: str, path: str, body: bytes, content_type: str) -> None:
    # HTTP 클라이언트 접근 로그에 webhook 경로가 남지 않도록 한다.
    with closing(HTTPSConnection(host, timeout=3)) as conn:
        conn.request("POST", path, body, {"Content-Type": content_type, "User-Agent": "KnowGate/1.0"})
        if not 200 <= conn.getresponse().status < 300:
            raise RuntimeError("Delivery rejected")



def transition(old: dict | None, call: ModelCall, now: datetime) -> tuple[dict | None, bool]:
    active = old is not None and not old["recovered_at"]
    if not call.failed:
        if active:
            return {**old, "recovered_at": now}, True
        return None, False
    reason = call.reason if call.reason in REASONS else "unknown"
    if active and old["reason"] == reason and old["http_status"] == call.http_status:
        return {**old, "last_failed_at": now, "failures": old["failures"] + 1}, False
    return dict(operation=call.operation, reason=reason, http_status=call.http_status,
                started_at=now, last_failed_at=now, recovered_at=None, failures=1), True


class Incidents:
    def __init__(self, cfg: Settings, pg: Any) -> None:
        self.tenant = cfg.knowgate_default_tenant
        self.pg = pg
        self.dsn = _DSN.fullmatch(cfg.knowgate_sentry_dsn.get_secret_value().strip())
        self.hook = _HOOK.fullmatch(cfg.knowgate_discord_webhook.get_secret_value().strip())
        self.lock = threading.Lock()
        self.transitions = {name: threading.Lock() for name in OPERATIONS}
        self.local: dict[str, dict] = {}
        self.queue: Queue[dict] = Queue(maxsize=32)
        self.running = False

    def observe(self, tenant: str, call: ModelCall) -> None:
        if tenant != self.tenant or call.provider != "gemini" or call.operation not in OPERATIONS:
            return
        with self.transitions[call.operation]:
            self._record(tenant, call)

    def _record(self, tenant: str, call: ModelCall) -> None:
        if self.pg is None:
            with self.lock:
                row, notify = transition(self.local.get(call.operation), call, datetime.now(timezone.utc))
                if row:
                    self.local[call.operation] = row
        else:
            with self.pg._connect() as conn, conn.cursor() as cur:
                cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant,))
                # CLI 동기화와 API 워커가 동시에 최초 장애를 통지하지 않도록 직렬화한다.
                cur.execute("SET LOCAL lock_timeout = '500ms'")
                cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                            ("incident:" + tenant + ":" + call.operation,))
                cur.execute("SELECT * FROM public.provider_incidents WHERE tenant_id=%s AND operation=%s",
                            (tenant, call.operation))
                row, notify = transition(cur.fetchone(), call, datetime.now(timezone.utc))
                if row:
                    cur.execute("""
                        INSERT INTO public.provider_incidents
                          (tenant_id, operation, reason, http_status, failures, started_at, last_failed_at, recovered_at)
                        VALUES (%(tenant)s, %(operation)s, %(reason)s, %(http_status)s, %(failures)s,
                                %(started_at)s, %(last_failed_at)s, %(recovered_at)s)
                        ON CONFLICT (tenant_id, operation) DO UPDATE SET
                          reason=excluded.reason, http_status=excluded.http_status, failures=excluded.failures,
                          started_at=excluded.started_at, last_failed_at=excluded.last_failed_at,
                          recovered_at=excluded.recovered_at
                    """, dict(row, tenant=tenant))
        if notify and row and (self.dsn or self.hook):
            self._enqueue(dict(row, model=call.model))

    def _enqueue(self, row: dict) -> None:
        with self.lock:
            try:
                self.queue.put_nowait(row)
            except Full:
                logger.warning("Provider alert queue full")
                return
            if not self.running:
                # 짧게 실행되는 동기화 CLI도 종료 전에 전송을 마친다.
                worker = threading.Thread(target=self._drain, daemon=False)
                worker.start()
                self.running = True

    def _drain(self) -> None:
        while True:
            with self.lock:
                if self.queue.empty():
                    self.running = False
                    return
                row = self.queue.get_nowait()
            try:
                self.deliver(row)
            except Exception:
                logger.warning("Provider notification failed")
            finally:
                self.queue.task_done()

    def deliver(self, row: dict, *, test: bool = False) -> dict[str, bool]:
        op = row["operation"]
        reason = row["reason"]
        recovered = bool(row["recovered_at"])
        state = "복구" if recovered else "장애"
        code = row["http_status"]
        model = row.get("model", "gemini")
        if not re.fullmatch(r"gemini-(?:embedding-[0-9]{1,4}|[0-9](?:[.][0-9])?-(?:flash|pro)(?:-lite)?)", model):
            model = "gemini"
        if reason not in REASONS or (code is not None and (type(code) is not int or not 100 <= code <= 599)):
            return {}
        title = f"KnowGate · Gemini {OPERATIONS[op]} {state}"
        if test:
            title = "[연동 테스트 · 실제 장애 아님] " + title
        detail = f"HTTP {code} · " if code else ""
        detail += REASONS[reason] if not recovered else f"호출 성공 · 직전 실패 {row['failures']}회"
        stamp = (row["recovered_at"] or row["last_failed_at"]).isoformat(timespec="seconds")
        results = {}
        if self.dsn and not recovered:
            key, host, project = self.dsn.groups()
            event_id = uuid.uuid4().hex
            event = {"event_id": event_id, "timestamp": stamp, "platform": "python", "level": "error",
                     "environment": "test" if test else "production",
                     "fingerprint": ["test" if test else "gemini", op, reason],
                     "tags": {"provider": "gemini", "model": model, "operation": op, "reason": reason, "http": str(code or 0)},
                     "exception": {"values": [{"type": "GeminiProviderError", "value": title + " · " + detail}]}}
            body = b"\n".join(json.dumps(part).encode() for part in (
                {"event_id": event_id, "dsn": self.dsn[0]}, {"type": "event"}, event)) + b"\n"
            try:
                _post(host, f"/api/{project}/envelope/", body, "application/x-sentry-envelope")
                results["sentry"] = True
            except Exception:
                logger.warning("Sentry delivery failed")
                results["sentry"] = False
        if self.hook:
            content = f"**{title}**\n{stamp} · {model} · {detail}"
            body = json.dumps({"content": content, "allowed_mentions": {"parse": []}}).encode()
            try:
                _post("discord.com", self.hook[1] + "?wait=true", body, "application/json")
                results["discord"] = True
            except Exception:
                logger.warning("Discord delivery failed")
                results["discord"] = False
        return results

    def snapshot(self) -> dict:
        if self.pg is None:
            with self.lock:
                rows = list(self.local.values())
        else:
            with self.pg._connect() as conn, conn.cursor() as cur:
                cur.execute("SELECT set_config('app.tenant_id', %s, true)", (self.tenant,))
                cur.execute("SELECT * FROM public.provider_incidents WHERE tenant_id=%s", (self.tenant,))
                rows = cur.fetchall()
        items = []
        for row in sorted(rows, key=lambda r: (bool(r["recovered_at"]), -r["last_failed_at"].timestamp())):
            items.append({
                "name": OPERATIONS[row["operation"]], "status": "ok" if row["recovered_at"] else "fail",
                "detail": REASONS.get(row["reason"], REASONS["unknown"]),
                "http_status": row["http_status"], "failures": row["failures"],
                **{k: row[k].isoformat() if row[k] else None for k in ("started_at", "last_failed_at", "recovered_at")},
            })
        return {"items": items, "sentry": bool(self.dsn), "discord": bool(self.hook)}
