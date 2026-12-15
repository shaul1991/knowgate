"""작업별 실행 측정값 저장 및 집계. 공급자 청구와 구독 한도는 추정하지 않는다."""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from threading import Lock
from typing import Any

from psycopg.types.json import Jsonb

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.config import Settings
from knowgate.domain.run_usage import RunUsage
from knowgate.status.usage import WINDOWS

DIMENSIONS = ("task_key", "model", "role", "effort", "device", "source")
MAX_ROWS = 20000
Row = dict[str, Any]


class DuplicateConflict(Exception):
    pass


class UsageLimit(Exception):
    pass


def _price(event: RunUsage, cfg: Settings) -> Decimal | None:
    if event.reported_cost_usd is not None:
        return Decimal(str(event.reported_cost_usd)).quantize(Decimal("0.000000000001"))
    rates = cfg.knowgate_orchestration_rates.get(f"{event.source}/{event.model}")
    if not rates or event.model == "unknown" or event.input_tokens is None or event.output_tokens is None:
        return None
    if event.cached_tokens is None or event.cache_write_tokens is None:
        return None
    plain = event.input_tokens - event.cached_tokens - event.cache_write_tokens
    counts = (plain, event.cached_tokens, event.cache_write_tokens, event.output_tokens)
    return sum(Decimal(str(rate)) * n for rate, n in zip(rates, counts, strict=True)) / 1_000_000


def _sum(rows: list[Row], key: str) -> Any:
    values = [r[key] for r in rows if r[key] is not None]
    return sum(values) if values else None


def _last_attempts(rows: list[Row]) -> set[str]:
    # 모델·기기 등이 바뀐 단계도 조회 범위 전체에서 한 번만 판정한다.
    final: dict[tuple[str, str], Row] = {}
    for row in rows:
        key = (row["task_key"], row["step_id"])
        if key not in final or final[key]["attempt"] < row["attempt"]:
            final[key] = row
    return {r["event_id"] for r in final.values()}


def _metrics(rows: list[Row], last: set[str]) -> Row:
    final = [r for r in rows if r["event_id"] in last]
    retries = [r for r in rows if r["attempt"] > 1]
    known = [r for r in rows if r["result"] != "unknown"]
    resolved = [r for r in final if r["result"] != "unknown"]
    by_task: dict[str, list[Row]] = defaultdict(list)
    ids = {(r["task_key"], r["event_id"]) for r in rows}
    for row in final:
        by_task[row["task_key"]].append(row)
    # 필터 밖의 상위 실행이나 미확정 단계가 있으면 완료율의 분모에서 제외한다.
    finished = [
        steps
        for key, steps in by_task.items()
        if all(
            r["result"] != "unknown" and (not r["parent_id"] or (key, r["parent_id"]) in ids) for r in steps
        )
    ]
    inputs = _sum(rows, "input_tokens")
    cache_rows = [r for r in rows if r["cached_tokens"] is not None and r["input_tokens"] is not None]
    cache_inputs = _sum(cache_rows, "input_tokens")
    cost = _sum(rows, "cost_usd")
    retry_cost = _sum(retries, "cost_usd")
    return {
        "runs": len(rows),
        "known": len(known),
        "success": sum(r["result"] == "success" for r in known),
        "tasks": len(by_task),
        "task_known": len(finished),
        "task_success": sum(all(r["result"] == "success" for r in steps) for steps in finished),
        "failed": sum(r["result"] == "failed" for r in known),
        "interrupted": sum(r["result"] == "interrupted" for r in known),
        "steps": len(final),
        "final_known": len(resolved),
        "final_success": sum(r["result"] == "success" for r in resolved),
        "retries": len(retries),
        "retry_tokens": _sum(retries, "total_tokens"),
        "retry_measured": sum(r["total_tokens"] is not None for r in retries),
        "retry_priced": sum(r["cost_usd"] is not None for r in retries),
        "retry_cost_usd": float(retry_cost) if retry_cost is not None else None,
        "input_tokens": inputs,
        "output_tokens": _sum(rows, "output_tokens"),
        "reasoning_tokens": _sum(rows, "reasoning_tokens"),
        "cached_tokens": _sum(rows, "cached_tokens"),
        "cache_write_tokens": _sum(rows, "cache_write_tokens"),
        "cache_ratio": _sum(cache_rows, "cached_tokens") / cache_inputs if cache_inputs else None,
        "cache_known": len(cache_rows),
        "measured": sum(r["total_tokens"] is not None for r in rows),
        "total_tokens": _sum(rows, "total_tokens"),
        "priced": sum(r["cost_usd"] is not None for r in rows),
        "cost_usd": float(cost) if cost is not None else None,
        "duration_ms": sum(r["duration_ms"] for r in rows),
        "elapsed_ms": round(
            (max(r["end"] for r in rows) - min(r["start"] for r in rows)).total_seconds() * 1000
        )
        if rows
        else None,
    }


class OrchestrationStore:
    def __init__(self, cfg: Settings, repo: object) -> None:
        self.cfg = cfg
        self.pg = repo if isinstance(repo, PostgresKnowledgeRepository) else None
        self.lock = Lock()
        self.memory: dict[tuple[str, str], tuple[str, RunUsage, Decimal | None]] = {}

    def ingest(self, tenant: str, device: str, events: list[RunUsage]) -> int:
        now = datetime.now(UTC)
        cutoff = now - timedelta(days=30)
        if any(e.ended_at < cutoff or e.ended_at > now + timedelta(minutes=2) for e in events):
            raise ValueError("outside retention")
        events = sorted(events, key=lambda e: (e.task_key, e.step_id, e.attempt, e.event_id))
        if self.pg is None:
            with self.lock:
                new = {k: v for k, v in self.memory.items() if v[1].ended_at >= cutoff}
                steps = {
                    (t, e.task_key, e.step_id, e.attempt): e.event_id for (t, _), (_, e, _) in new.items()
                }
                old_size = len(new)
                for e in events:
                    key = (tenant, e.event_id)
                    step = (tenant, e.task_key, e.step_id, e.attempt)
                    if steps.setdefault(step, e.event_id) != e.event_id or (
                        key in new and new[key][:2] != (device, e)
                    ):
                        raise DuplicateConflict
                    new.setdefault(key, (device, e, _price(e, self.cfg)))
                if len(new) > MAX_ROWS:
                    raise UsageLimit
                self.memory = new
                return len(new) - old_size

        inserted = 0
        with self.pg._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant,))
            cur.execute(
                "DELETE FROM public.orchestration_usage WHERE tenant_id=%s AND ended_at < %s",
                (tenant, cutoff),
            )
            for e in events:
                payload = e.model_dump(mode="json")
                cur.execute(
                    """INSERT INTO public.orchestration_usage
                       (tenant_id, event_id, task_key, device, ended_at, metrics, cost_usd)
                       VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING""",
                    (tenant, e.event_id, e.task_key, device, e.ended_at, Jsonb(payload), _price(e, self.cfg)),
                )
                if cur.rowcount:
                    inserted += 1
                else:
                    cur.execute(
                        """SELECT 1 FROM public.orchestration_usage
                           WHERE tenant_id=%s AND event_id=%s AND device=%s AND metrics=%s""",
                        (tenant, e.event_id, device, Jsonb(payload)),
                    )
                    if cur.fetchone() is None:
                        raise DuplicateConflict
        return inserted

    def _read(self, tenant: str, window: str, task: str | None) -> list[tuple[str, RunUsage, Decimal | None]]:
        cutoff = datetime.now(UTC) - timedelta(hours=WINDOWS[window])
        if self.pg is None:
            with self.lock:
                return [
                    v
                    for (t, _), v in self.memory.items()
                    if t == tenant and v[1].ended_at >= cutoff and (task is None or v[1].task_key == task)
                ]
        with self.pg._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant,))
            cur.execute(
                """SELECT device, metrics, cost_usd FROM public.orchestration_usage
                   WHERE tenant_id=%s AND ended_at >= %s AND (%s::text IS NULL OR task_key=%s) LIMIT %s""",
                (tenant, cutoff, task, task, MAX_ROWS + 1),
            )
            raw = cur.fetchall()
        if len(raw) > MAX_ROWS:
            raise UsageLimit
        return [(r["device"], RunUsage.model_validate(r["metrics"]), r["cost_usd"]) for r in raw]

    def summary(self, tenant: str, window: str, task: str | None, group: str, offset: int = 0) -> Row:
        rows = []
        groups: dict[str, list[Row]] = defaultdict(list)
        for device, event, cost in self._read(tenant, window, task):
            row = event.model_dump(mode="json")
            row.update(
                device=device,
                start=event.started_at,
                end=event.ended_at,
                cost_usd=cost,
                duration_ms=round((event.ended_at - event.started_at).total_seconds() * 1000),
                total_tokens=event.input_tokens + event.output_tokens
                if event.input_tokens is not None and event.output_tokens is not None
                else None,
            )
            rows.append(row)
            groups[row[group]].append(row)
        rows.sort(key=lambda r: (r["end"], r["event_id"]), reverse=True)
        last = _last_attempts(rows)
        summary = [{"label": label, **_metrics(items, last)} for label, items in groups.items()]
        summary.sort(key=lambda g: (-(g["total_tokens"] or 0), -g["runs"], g["label"]))
        details = []
        for row in rows[offset : offset + 50]:
            public = {k: v for k, v in row.items() if k not in {"start", "end", "reported_cost_usd"}}
            public["cost_usd"] = float(row["cost_usd"]) if row["cost_usd"] is not None else None
            details.append(public)
        return {
            "window": window,
            "task": task,
            "group": group,
            "totals": _metrics(rows, last),
            "groups": summary,
            "offset": offset,
            "events": details,
            "storage": "postgres" if self.pg else "memory",
        }
