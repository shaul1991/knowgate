"""테넌트별 모델 사용량. 미제공 수치와 실제 0을 구분한다."""
from __future__ import annotations

import logging
import threading
from collections import deque
from contextvars import ContextVar
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

from knowgate.adapters.ai.usage import ModelCall
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.status.activity import sanitize_summary
from knowgate.status.incidents import Incidents

if TYPE_CHECKING:
    from knowgate.config import Settings

WINDOWS = {"24h": 24, "7d": 168, "30d": 720}
_METRICS = ("input_tokens", "output_tokens", "total_tokens", "cost_usd")


def _merge(dest: dict[str, Any], row: dict[str, Any]) -> None:
    for key in ("calls", "failures", "measured_calls", "priced_calls"):
        dest[key] = dest.get(key, 0) + int(row[key])
    for key in _METRICS:
        dest.setdefault(key, None)
        if row[key] is not None:
            dest[key] = (dest[key] or 0) + row[key]


def _public(row: dict[str, Any]) -> dict[str, Any]:
    return {k: float(v) if k == "cost_usd" and v is not None else v for k, v in row.items()}


class UsageStore:
    def __init__(self, cfg: Settings, repo: object) -> None:
        self.tenant = ContextVar("usage_tenant", default=cfg.knowgate_default_tenant)
        self._rates = cfg.knowgate_usage_rates
        self._pg = repo if isinstance(repo, PostgresKnowledgeRepository) else None
        self._lock = threading.Lock()
        self._events: deque[tuple[datetime, str, dict[str, Any]]] = deque(maxlen=10000)
        self._writes = 0
        self.incidents = Incidents(cfg, self._pg) if cfg.knowgate_incidents_enabled and cfg.knowgate_status_page_enabled else None

    def record(self, call: ModelCall) -> None:
        tenant = self.tenant.get()
        if self.incidents:
            try:
                self.incidents.observe(tenant, call)
            except Exception:
                logging.getLogger(__name__).warning("Provider incident recording failed")
        rates = self._rates.get(f"{call.provider}/{call.model}")
        cost = call.estimate(rates)
        row = {
            "provider": call.provider, "model": sanitize_summary(call.model, max_len=200) or "unknown",
            "operation": call.operation, "input_tokens": call.input_tokens, "output_tokens": call.output_tokens,
            "total_tokens": call.total_tokens, "cost_usd": cost, "calls": 1, "failures": int(call.failed),
            "measured_calls": int(call.total_tokens is not None), "priced_calls": int(cost is not None),
        }
        if self._pg is None:
            with self._lock:
                self._events.append((datetime.now(timezone.utc), tenant, row))
            return
        with self._lock:
            self._writes += 1
            prune = self._writes % 100 == 1
        with self._pg._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant,))
            cur.execute(
                """INSERT INTO public.llm_token_usage
                   (tenant_id, provider, model, operation, failed, input_tokens, output_tokens, total_tokens, cost_usd)
                   VALUES (%(tenant)s, %(provider)s, %(model)s, %(operation)s, %(failed)s,
                           %(input_tokens)s, %(output_tokens)s, %(total_tokens)s, %(cost_usd)s)""",
                dict(row, tenant=tenant, failed=call.failed),
            )
            if prune:
                cur.execute(
                    "DELETE FROM public.llm_token_usage WHERE tenant_id = %s AND created_at < now() - interval '30 days'",
                    (tenant,),
                )

    def _rows(self, tenant: str, hours: int) -> list[dict[str, Any]]:
        if self._pg is None:
            start = datetime.now(timezone.utc) - timedelta(hours=hours)
            with self._lock:
                return [r for ts, t, r in self._events if t == tenant and ts >= start]
        with self._pg._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant,))
            cur.execute(
                """SELECT provider, model, operation, count(*) AS calls,
                          count(*) FILTER (WHERE failed) AS failures,
                          count(total_tokens) AS measured_calls, count(cost_usd) AS priced_calls,
                          sum(input_tokens)::bigint AS input_tokens, sum(output_tokens)::bigint AS output_tokens,
                          sum(total_tokens)::bigint AS total_tokens, sum(cost_usd) AS cost_usd
                   FROM public.llm_token_usage
                   WHERE tenant_id = %s AND created_at >= now() - %s * interval '1 hour'
                   GROUP BY provider, model, operation""",
                (tenant, hours),
            )
            return cur.fetchall()

    def summary(self, tenant: str, window: str) -> dict[str, Any]:
        totals: dict[str, Any] = dict(calls=0, failures=0, measured_calls=0, priced_calls=0,
                                      input_tokens=None, output_tokens=None, total_tokens=None, cost_usd=None)
        models: dict[tuple[str, str], dict[str, Any]] = {}
        for row in self._rows(tenant, WINDOWS[window]):
            key = row["provider"], row["model"]
            model = models.setdefault(key, dict(provider=key[0], model=key[1], operations={},
                                                rate_configured="/".join(key) in self._rates))
            op = model["operations"].setdefault(row["operation"], {})
            for group in (op, model, totals):
                _merge(group, row)
        for model in models.values():
            model["operations"] = {k: _public(v) for k, v in sorted(model["operations"].items())}
        ranked = sorted(models.values(), key=lambda m: (-(m["total_tokens"] or 0), -m["calls"], m["provider"], m["model"]))
        return {"window": window, "totals": _public(totals), "models": [_public(m) for m in ranked],
                "storage": "postgres" if self._pg else "memory"}
