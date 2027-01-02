"""HUB-797 (1). Exact breaker states across long histories, bounded reads and a separate display limit."""

# ruff: noqa: F811 - pytest fixtures
from __future__ import annotations

import tracemalloc
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from healing_pg import pg  # noqa: F401
from test_hub778_pr6_healing_history_contract import (
    BACKFILL,
    COLUMNS,
    DAY,
    QUARANTINE,
    box,  # noqa: F401
    closed,  # noqa: F401
)


def _streak(box: SimpleNamespace, size: int) -> datetime:
    """Both ends of the history have an unfinished attempt. Each middle row is a distinct failure."""
    at = box.pg.admin.execute("SELECT now() - interval '2 days' AS at").fetchone()["at"]
    box.pg.admin.execute(
        f"""INSERT INTO public.healing_events ({COLUMNS})
            SELECT %(tenant)s, gen_random_uuid(), gen_random_uuid(), gen_random_uuid(),
                   CASE WHEN n IN (1, %(size)s) THEN 'started' ELSE 'failed' END,
                   %(action)s, 'long', 'some_reason', 'loop', NULL, %(at)s - (%(size)s - n) * interval '1 second'
            FROM generate_series(1, %(size)s) n""",
        {"tenant": box.tenant, "action": BACKFILL, "size": size, "at": at})
    return at


@pytest.mark.parametrize("size", [10_000, 10_001])
def test_pg_summary_keeps_both_ends_of_one_long_failure_streak(box: SimpleNamespace, size: int) -> None:
    last = _streak(box, size)
    found = box.summary()
    assert (found["status"], found["errors"]) == ("attention", [])
    ledger = found["ledger"]
    assert datetime.fromisoformat(ledger["last_event_at"]) == last
    assert (ledger["open"], ledger["waiting"], ledger["retry_allowed"], ledger["truncated"]) == (1, 0, 0, False)
    assert ledger["targets"] == [{
        "action_kind": BACKFILL, "target_key": "long", "state": "open", "consecutive_failures": size,
        "unfinished_attempts": 2, "retry_after": None,
    }]


@pytest.mark.parametrize("pairs", [3, 5001])
def test_pg_old_open_breaker_survives_complete_successes_until_owner_reset(box: SimpleNamespace, pairs: int) -> None:
    for kind in ("failed", "started", "failed"):
        box.put(kind, "old", 30 * DAY)
    # Paired attempts on three UTC days. None of their starts is another failure.
    box.pg.admin.execute(
        f"""INSERT INTO public.healing_events ({COLUMNS})
            SELECT %s, gen_random_uuid(), md5('run-' || n)::uuid, md5(n::text)::uuid, kind, %s, 'old', 'some_reason',
                   'loop', NULL, now() - (1 + n %% 3) * interval '1 day'
            FROM generate_series(1, %s) n CROSS JOIN unnest(ARRAY['started', 'healed']) kind""",
        (box.tenant, BACKFILL, pairs))
    ledger = box.summary()["ledger"]
    assert ledger["chronic_actions"] == [BACKFILL]
    assert [(t["state"], t["consecutive_failures"], t["unfinished_attempts"]) for t in ledger["targets"]] == [
        ("open", 3, 1)]
    box.put("breaker_reset", "old", timedelta(hours=6))
    after = box.summary()["ledger"]
    assert (after["open"], after["targets"], after["chronic_actions"]) == (0, [], [BACKFILL])


@pytest.mark.parametrize("others", [98, 99])
def test_pg_counts_include_every_target_even_when_only_100_are_shown(box: SimpleNamespace, others: int) -> None:
    for _ in range(3):
        box.put("failed", "shared", 5 * DAY)
    # Same key, different action. A failure tied with a reset counts after it.
    at = box.pg.admin.execute("SELECT now() - interval '10 minutes' AS at").fetchone()["at"]
    box.put("failed", "shared", at=at, action=QUARANTINE)
    box.put("breaker_reset", "shared", at=at, action=QUARANTINE)
    box.put("started", "shared", at=at, action=QUARANTINE)
    box.pg.admin.execute(
        f"""INSERT INTO public.healing_events ({COLUMNS})
            SELECT %s, gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), 'failed', %s,
                   'doc-' || lpad(n::text, 2, '0'), 'some_reason', 'loop', NULL, now() - interval '2 days'
            FROM generate_series(1, %s) n""", (box.tenant, BACKFILL, others))
    ledger = box.summary()["ledger"]
    assert (ledger["open"], ledger["waiting"], ledger["retry_allowed"]) == (1, 1, others)
    assert ledger["truncated"] is (others > 98)
    opened, waiting, *rest = ledger["targets"]
    assert (opened["action_kind"], opened["target_key"], opened["state"]) == (BACKFILL, "shared", "open")
    assert (waiting["action_kind"], waiting["target_key"], waiting["state"]) == (QUARANTINE, "shared", "waiting")
    assert (waiting["consecutive_failures"], waiting["unfinished_attempts"]) == (2, 1)
    assert datetime.fromisoformat(waiting["retry_after"]) == at + timedelta(hours=4)
    assert [t["target_key"] for t in rest] == [f"doc-{n:02d}" for n in range(1, 99)]
    assert all(t["state"] == "retry_allowed" for t in rest)


def test_pg_many_events_for_one_target_do_not_require_loading_every_row(box: SimpleNamespace) -> None:
    _streak(box, 30_000)
    history = box.history(max_events=2)
    # Same Python memory ceiling as the PR 6 test of targets that never failed.
    tracemalloc.start()
    try:
        seen = history.overview(box.tenant)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert [(t.breaker.consecutive_failures, t.unfinished_attempts) for t in seen.failed_targets] == [(30_000, 2)]
    assert peak < 20_000_000


def test_pg_explicit_limit_still_refuses_a_partial_set_of_failed_targets(box: SimpleNamespace) -> None:
    history = box.history(max_events=2)
    box.put("failed", "shared")
    box.put("started", "shared", action=QUARANTINE)
    assert len(history.overview(box.tenant).failed_targets) == 2
    box.put("failed", "third")
    with pytest.raises((RuntimeError, ValueError)):
        history.overview(box.tenant)
