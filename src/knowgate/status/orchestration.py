"""작업별 실행 측정값 저장 및 집계. 공급자 청구와 구독 한도는 추정하지 않는다."""

from __future__ import annotations

import hashlib
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from threading import Lock
from typing import TYPE_CHECKING, Any

from psycopg.types.json import Jsonb

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain.run_usage import MinimalUsage, RunUsage, TokenCounts
from knowgate.status.usage import WINDOWS

if TYPE_CHECKING:
    from knowgate.config import Settings

DIMENSIONS = ("task_key", "model", "role", "effort", "device", "source")
CACHE_MODES = ("all", "exclude_read", "exclude")
MAX_ROWS = 20000
Row = dict[str, Any]
Rates = tuple[float, float, float, float]


class DuplicateConflict(Exception):
    pass


class UsageLimit(Exception):
    pass


@dataclass(frozen=True)
class _Received:
    """수신 시각은 보존 및 목록 정렬에만 사용한다."""

    measurement: MinimalUsage
    event_id: str
    ended_at: datetime

    @property
    def task_key(self) -> str:
        return self.measurement.task_key

    @property
    def step_id(self) -> str:
        return self.event_id

    attempt = 1


Entry = RunUsage | _Received


def _payload(event: Entry) -> Row:
    if isinstance(event, _Received):
        return event.measurement.model_dump(mode="json", exclude_none=True)
    return event.model_dump(mode="json")


def _price(event: Entry, cfg: Settings) -> Decimal | None:
    if isinstance(event, _Received):
        return None
    if event.reported_cost_usd is not None:
        return Decimal(str(event.reported_cost_usd)).quantize(Decimal("0.000000000001"))
    rates = cfg.knowgate_orchestration_rates.get(f"{event.source}/{event.model}")
    if not rates or event.model == "unknown" or event.input_tokens is None or event.output_tokens is None:
        return None
    return _estimate(MinimalUsage.from_run(event).tokens, rates, "all")


def _estimate(tokens: TokenCounts, rates: Rates | None, cache: str) -> Decimal | None:
    """저장 비용을 비례 배분하지 않고, 남긴 항목별 단가만 적용한다."""
    if rates is None or tokens.cached is None or tokens.cache_write is None:
        return None
    plain = tokens.input - tokens.cached - tokens.cache_write
    counts = (
        plain,
        tokens.cached if cache == "all" else 0,
        tokens.cache_write if cache != "exclude" else 0,
        tokens.output,
    )
    return sum(Decimal(str(rate)) * n for rate, n in zip(rates, counts, strict=True)) / 1_000_000


def _model_rates(cfg: Settings) -> dict[str, Rates]:
    """도구가 없는 최소 기록에는 동일 모델의 모든 단가가 일치할 때만 적용한다."""
    candidates: dict[str, set[Rates]] = defaultdict(set)
    for name, rates in cfg.knowgate_orchestration_rates.items():
        source, _, model = name.partition("/")
        if source and model and model != "unknown":
            candidates[model].add(rates)
    return {model: next(iter(options)) for model, options in candidates.items() if len(options) == 1}


def _select(tokens: TokenCounts | None, rates: Rates | None, cache: str) -> Row:
    # 제외할 세부값이 없으면 실행 전체를 해당 합계에서 빼 입력+출력과 총계가 항상 맞게 한다.
    if (
        tokens is None
        or (cache != "all" and tokens.cached is None)
        or (cache == "exclude" and tokens.cache_write is None)
    ):
        return dict.fromkeys(
            ("input_tokens", "output_tokens", "total_tokens", "reasoning_tokens", "cost_usd")
        )
    inputs = tokens.input
    if cache != "all" and tokens.cached is not None:
        inputs -= tokens.cached
    if cache == "exclude" and tokens.cache_write is not None:
        inputs -= tokens.cache_write
    return {
        "input_tokens": inputs,
        "output_tokens": tokens.output,
        "reasoning_tokens": tokens.reasoning,
        "total_tokens": inputs + tokens.output,
        "cost_usd": _estimate(tokens, rates, cache),
    }


def _selected_totals(items: list[Row]) -> Row:
    cost = _sum(items, "cost_usd")
    return {
        "input_tokens": _sum(items, "input_tokens"),
        "output_tokens": _sum(items, "output_tokens"),
        "reasoning_tokens": _sum(items, "reasoning_tokens"),
        "total_tokens": _sum(items, "total_tokens"),
        "measured": sum(r["total_tokens"] is not None for r in items),
        "cost_usd": float(cost) if cost is not None else None,
        "priced": sum(r["cost_usd"] is not None for r in items),
    }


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


def _metrics(rows: list[Row], last: set[str], cache: str | None) -> Row:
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
    result = {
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
    if cache is not None:
        selected = _selected_totals([r["selected"] for r in rows])
        retry = _selected_totals([r["selected"] for r in retries])
        selected.update(
            retry_tokens=retry["total_tokens"],
            retry_measured=retry["measured"],
            retry_cost_usd=retry["cost_usd"],
            retry_priced=retry["priced"],
        )
        result["selected"] = selected
    return result


def _minimal_summary(items: list[MinimalUsage], cache: str | None, rates: dict[str, Rates]) -> Row:
    # 측정하지 않은 실행 시각·역할·결과를 유추하지 않는다.
    groups: dict[tuple[str, str, str], list[TokenCounts]] = defaultdict(list)
    selected: list[Row] = []
    total = 0
    for item in items:
        groups[(item.task_key, item.model, item.effort)].append(item.tokens)
        total += item.tokens.input + item.tokens.output
    summary = []
    for (task, model, effort), group in groups.items():
        counts = [item.model_dump() for item in group]
        tokens = {
            field: sum(c[field] for c in counts) if all(c[field] is not None for c in counts) else None
            for field in counts[0]
        }
        row = {"task_key": task, "model": model, "effort": effort, "tokens": tokens, "runs": len(counts)}
        if cache is not None:
            values = [_select(item, rates.get(model), cache) for item in group]
            row["selected"] = _selected_totals(values)
            selected.extend(values)
        summary.append(row)
    summary.sort(
        key=lambda row: (
            _sort_tokens(row, row["tokens"]["input"] + row["tokens"]["output"]),
            row["task_key"],
            row["model"],
            row["effort"],
        )
    )
    result = {
        "runs": len(items),
        "tasks": len({item.task_key for item in items}),
        "total_tokens": total,
        "groups": summary,
    }
    if cache is not None:
        result["selected"] = _selected_totals(selected)
    return result


def _sort_tokens(row: Row, original: int) -> int:
    if "selected" not in row:
        return -original
    value = row["selected"]["total_tokens"]
    return -value if value is not None else 1  # 측정한 0 다음에 미측정 항목을 둔다.


class OrchestrationStore:
    def __init__(self, cfg: Settings, repo: object) -> None:
        self.cfg = cfg
        self.pg = repo if isinstance(repo, PostgresKnowledgeRepository) else None
        self.lock = Lock()
        self.memory: dict[tuple[str, str], tuple[str, Entry, Decimal | None]] = {}

    def ingest(self, tenant: str, device: str, events: list[RunUsage]) -> int:
        now = datetime.now(UTC)
        cutoff = now - timedelta(days=30)
        if any(e.ended_at < cutoff or e.ended_at > now + timedelta(minutes=2) for e in events):
            raise ValueError("outside retention")
        return self._store(tenant, device, list(events), cutoff)

    def ingest_minimal(self, tenant: str, nonce: str, measurement: MinimalUsage) -> int:
        now = datetime.now(UTC)
        event_id = hashlib.sha256(("minimal-v1:" + nonce).encode()).hexdigest()
        return self._store(tenant, "", [_Received(measurement, event_id, now)], now - timedelta(days=30))

    def _store(self, tenant: str, device: str, events: list[Entry], cutoff: datetime) -> int:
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
                        key in new and (new[key][0] != device or _payload(new[key][1]) != _payload(e))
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
                payload = _payload(e)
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

    def _read(self, tenant: str, window: str, task: str | None) -> list[tuple[str, Entry, Decimal | None]]:
        now = datetime.now(UTC)
        cutoff = now - timedelta(hours=WINDOWS[window])
        retained = now - timedelta(days=30)
        if self.pg is None:
            with self.lock:
                return [
                    v
                    for (t, _), v in self.memory.items()
                    if t == tenant
                    and (task is None or v[1].task_key == task)
                    and v[1].ended_at >= (retained if isinstance(v[1], _Received) else cutoff)
                ]
        with self.pg._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant,))
            cur.execute(
                """SELECT device, metrics, cost_usd, event_id, ended_at FROM public.orchestration_usage
                   WHERE tenant_id=%s AND ended_at >= %s AND (ended_at >= %s OR metrics ? 'tokens')
                   AND (%s::text IS NULL OR task_key=%s) LIMIT %s""",
                (tenant, retained, cutoff, task, task, MAX_ROWS + 1),
            )
            raw = cur.fetchall()
        if len(raw) > MAX_ROWS:
            raise UsageLimit
        result: list[tuple[str, Entry, Decimal | None]] = []
        for r in raw:
            metrics = r["metrics"]
            if "tokens" in metrics:
                item = _Received(MinimalUsage.model_validate(metrics), r["event_id"], r["ended_at"])
                result.append(("", item, None))
            else:
                result.append((r["device"], RunUsage.model_validate(metrics), r["cost_usd"]))
        return result

    def summary(
        self,
        tenant: str,
        window: str,
        task: str | None,
        group: str,
        offset: int = 0,
        cache: str | None = None,
    ) -> Row:
        if cache is not None and cache not in CACHE_MODES:
            raise ValueError("invalid cache filter")
        rows = []
        minimal = []
        groups: dict[str, list[Row]] = defaultdict(list)
        for device, event, cost in self._read(tenant, window, task):
            if isinstance(event, _Received):
                minimal.append(event.measurement)
                continue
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
            if cache is not None:
                rates = self.cfg.knowgate_orchestration_rates.get(f"{event.source}/{event.model}")
                tokens = MinimalUsage.from_run(event).tokens if row["total_tokens"] is not None else None
                row["selected"] = _select(tokens, rates if event.model != "unknown" else None, cache)
            rows.append(row)
            groups[row[group]].append(row)
        rows.sort(key=lambda r: (r["end"], r["event_id"]), reverse=True)
        last = _last_attempts(rows)
        summary = [{"label": label, **_metrics(items, last, cache)} for label, items in groups.items()]
        summary.sort(key=lambda g: (_sort_tokens(g, g["total_tokens"] or 0), -g["runs"], g["label"]))
        details = []
        for row in rows[offset : offset + 50]:
            public = {k: v for k, v in row.items() if k not in {"start", "end", "reported_cost_usd"}}
            public["cost_usd"] = float(row["cost_usd"]) if row["cost_usd"] is not None else None
            if cache is not None:
                estimate = row["selected"]["cost_usd"]
                public["selected"] = {
                    **row["selected"],
                    "cost_usd": float(estimate) if estimate is not None else None,
                }
            details.append(public)
        return {
            "window": window,
            "task": task,
            "group": group,
            **({"cache": cache} if cache is not None else {}),
            "totals": _metrics(rows, last, cache),
            "minimal": _minimal_summary(minimal, cache, _model_rates(self.cfg) if cache is not None else {}),
            "groups": summary,
            "offset": offset,
            "events": details,
            "storage": "postgres" if self.pg else "memory",
        }
