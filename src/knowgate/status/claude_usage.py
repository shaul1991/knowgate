"""Claude 계정별 일별 합계 저장과 조회. 작업별 실행 원장과 섞지 않는다."""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, date, datetime, timedelta, timezone
from threading import Lock
from typing import Any

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain.claude_usage import UNIDENTIFIED, DailyUsage

KST = timezone(timedelta(hours=9))
DAYS = {"1": 1, "7": 7, "30": 30}
KEYS = ("account", "model", "agent")
COUNTS = ("responses", "input_tokens", "cached_tokens", "cache_write_tokens", "output_tokens")


class ClaudeUsageStore:
    def __init__(self, repo: object) -> None:
        self.pg = repo if isinstance(repo, PostgresKnowledgeRepository) else None
        self.lock = Lock()
        self.memory: dict[tuple[str, str, date], tuple[DailyUsage, datetime]] = {}

    def replace(self, tenant: str, device: str, day: DailyUsage) -> bool:
        """하루치를 통째로 바꾼다. 기기의 원본이 지워져 저장된 값보다 작아졌으면 그대로 두고 False."""
        now = datetime.now(UTC)
        if not timedelta(0) <= (now + timedelta(minutes=2)).astimezone(KST).date() - day.date <= timedelta(days=31):
            raise ValueError("outside retention")
        if self.pg is None:
            with self.lock:
                old = self.memory.get((tenant, device, day.date))
                if old and _shrinks(old[0].size, day.size):
                    return False
                self.memory[(tenant, device, day.date)] = (day, now)
                return True
        where = (tenant, device, day.date)
        with self.pg._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant,))
            # 같은 날짜를 동시에 보내면 하나씩 비교하고 바꾼다.
            cur.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(concat_ws('/', 'claude_daily_usage', %s::text, %s::text, %s::text), 0))",
                where,
            )
            cur.execute(
                """SELECT coalesce(sum(responses), 0)::bigint AS responses,
                          coalesce(sum(output_tokens), 0)::bigint AS output_tokens,
                          coalesce(sum(responses) FILTER (WHERE account <> %s), 0)::bigint AS identified
                   FROM public.claude_daily_usage WHERE tenant_id=%s AND device=%s AND usage_date=%s""",
                (UNIDENTIFIED, *where),
            )
            row = cur.fetchone()
            if row and _shrinks((row["responses"], row["output_tokens"], row["identified"]), day.size):
                return False
            cur.execute(
                "DELETE FROM public.claude_daily_usage WHERE tenant_id=%s AND device=%s AND usage_date=%s", where
            )
            cur.executemany(
                """INSERT INTO public.claude_daily_usage
                   (tenant_id, device, usage_date, account, model, agent,
                    responses, input_tokens, cached_tokens, cache_write_tokens, output_tokens)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                [(*where, *(getattr(r, k) for k in KEYS + COUNTS)) for r in day.rows],
            )
        return True

    def summary(self, tenant: str, days: int) -> dict[str, Any]:
        """기기를 합친 날짜·계정·모델별 합계와 마지막 수집 시각."""
        since = datetime.now(KST).date() - timedelta(days=days - 1)
        if self.pg is None:
            with self.lock:
                mine = [(day, at) for (t, _, _), (day, at) in self.memory.items() if t == tenant]
            groups: dict[tuple[date, str, str, str], dict[str, int]] = defaultdict(lambda: dict.fromkeys(COUNTS, 0))
            for day, _ in mine:
                for r in day.rows if day.date >= since else ():
                    group = groups[(day.date, r.account, r.model, r.agent)]
                    for k in COUNTS:
                        group[k] += getattr(r, k)
            rows: list[dict[str, Any]] = [
                {"date": key[0], **dict(zip(KEYS, key[1:], strict=True)), **counts} for key, counts in groups.items()
            ]
            last = max((at for _, at in mine), default=None)
        else:
            with self.pg._connect() as conn, conn.cursor() as cur:
                cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant,))
                cur.execute(
                    """SELECT usage_date AS date, account, model, agent, sum(responses)::bigint AS responses,
                              sum(input_tokens)::bigint AS input_tokens, sum(cached_tokens)::bigint AS cached_tokens,
                              sum(cache_write_tokens)::bigint AS cache_write_tokens,
                              sum(output_tokens)::bigint AS output_tokens
                       FROM public.claude_daily_usage WHERE tenant_id=%s AND usage_date >= %s
                       GROUP BY usage_date, account, model, agent""",
                    (tenant, since),
                )
                rows = cur.fetchall()
                cur.execute(
                    "SELECT max(received_at) AS last FROM public.claude_daily_usage WHERE tenant_id=%s", (tenant,)
                )
                found = cur.fetchone()
                last = found["last"] if found else None
        rows.sort(key=lambda r: (-r["date"].toordinal(), r["account"], r["model"], r["agent"]))
        return {
            "days": days,
            "last_received_at": last.isoformat() if last else None,
            "rows": [{**r, "date": r["date"].isoformat()} for r in rows],
            "storage": "postgres" if self.pg else "memory",
        }


def _shrinks(old: tuple[int, int, int], new: tuple[int, int, int]) -> bool:
    return any(n < o for o, n in zip(old, new, strict=True))
