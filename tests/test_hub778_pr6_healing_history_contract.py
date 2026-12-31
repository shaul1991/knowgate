"""HUB-778 PR 6 failing contract tests, part 2: what the API reads from PostgreSQL, and what it leaves alone.

Written before the implementation. What they freeze:

    class PostgresHealingHistory:                                              knowgate.healing.history
        def __init__(self, repo, *, statement_timeout=timedelta(seconds=5), max_events=10_000)
        def overview(self, tenant_id) -> HealingOverview
        def events(self, tenant_id, *, limit, before: tuple[datetime, UUID] | None = None) -> tuple[HealingEvent, ...]
    HealingOverview(evaluated_at, last_event_at, failed_targets, chronic_actions)      FailedTarget(breaker, unfinished_attempts)

1. It takes no advisory lock and writes nothing: a run that starts meanwhile gets its lock, and a run that is going on does
   not stop the API.
2. `failed_targets` are exactly the breakers of compute_circuit_breaker_states with failures. The database leaves out the
   targets that never failed, so the memory does not grow with the history. What is still too much is an error and never cut.
3. `WHERE tenant_id` as well as row security, READ ONLY, and a limit on every statement that does not stay on the connection.
4. What cannot be read is an error of the whole answer: a table that is missing or locked, and one row that is not valid.

The PostgreSQL tests need the live PG env of tests/hub_pg.py.
"""

# ruff: noqa: F811 - the fixtures
from __future__ import annotations

import random
import threading
import time
import tracemalloc
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from healing_api import (
    EVENTS,
    LEDGER_KEYS,
    SUMMARY,
    SUMMARY_LIMITS,
    close_all,
    host,
    module,
    own_log,
)
from healing_pg import pg, rows  # noqa: F401 - pg is a fixture
from psycopg.conninfo import make_conninfo

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain import healing as h
from knowgate.domain.healing_policy import compute_circuit_breaker_states
from knowgate.healing.ledger import PostgresHealingLedger
from knowgate.improve import budget as b

QUARANTINE = h.HealingActionKind.QUARANTINE_STALE_RESERVATION
BACKFILL = h.HealingActionKind.BACKFILL_LEDGER_DOCUMENTS
DAY, HOUR = timedelta(days=1), timedelta(hours=1)
CANARY = "canary-of-a-row"
SECRET = "sk" + "-proj-" + "hub778canary0123456789abcdef"  # assembled, so that this file holds no secret
COLUMNS = "tenant_id, event_id, run_id, attempt_id, event_kind, action_kind, target_key, reason_code, actor, note, occurred_at"


@pytest.fixture(autouse=True)
def closed() -> Iterator[None]:
    yield
    close_all()


@pytest.fixture
def box(pg: SimpleNamespace) -> SimpleNamespace:
    tenant = f"hub778-pr6-{uuid4().hex[:12]}"

    def put(kind: str, target: str = "doc-1", age: timedelta = HOUR, *, at: Any = None, attempt: UUID | None = None,
            owner: str = tenant, action: str = BACKFILL, event_id: UUID | None = None, note: str | None = None) -> UUID:
        attempt = attempt or uuid4()
        reset = kind == "breaker_reset"
        pg.admin.execute(
            f"""INSERT INTO public.healing_events ({COLUMNS})
                VALUES (%s, %s, gen_random_uuid(), %s, %s, %s, %s, 'some_reason', %s, %s,
                    coalesce(%s::timestamptz, clock_timestamp() - %s))""",
            (owner, event_id or uuid4(), attempt, kind, action, target, "owner" if reset else "loop",
             (note or "checked") if reset else None, at, age))
        return attempt

    def reservation(status: str = "pending", age: timedelta = 2 * HOUR, owner: str = tenant) -> str:
        with b.PostgresBudgetStore(pg.repo).transaction(owner) as ledger:
            at = ledger.now() - age
            row = b.BudgetReservation(
                tenant_id=owner, caller_path="gemini_generate", model_id="gemini-x", max_estimated_krw=Decimal(100),
                is_automatic=False, approval_id="a1", request_id=uuid4().hex, reservation_id=uuid4().hex,
                month_key=b.kst_month_key(at), reserved_at=at, status=b.ReservationStatus(status))
            ledger.save(row)
        return row.reservation_id

    def summary(code: int = 200, **changes: Any) -> dict[str, Any]:
        answer = host(tenant, pg.dsn, **changes).get(SUMMARY)
        assert answer.status_code == code, answer.text
        return answer.json()

    return SimpleNamespace(
        pg=pg, tenant=tenant, put=put, reservation=reservation, summary=summary,
        history=lambda repo=pg.repo, **given: module("history").PostgresHealingHistory(repo, **given),
        ledger=PostgresHealingLedger(pg.repo), events=lambda owner=tenant: rows(pg, "healing_events", owner, "occurred_at, event_id"),
        reservations=lambda owner=tenant: rows(pg, "paid_call_reservations", owner, "reservation_id"))


@contextmanager
def _locked(box: SimpleNamespace, *tables: str) -> Iterator[None]:
    """Another session locks the tables. It lets go after a minute, so that a wait without a limit fails and ends."""
    with psycopg.connect(box.pg.admin_dsn) as other:
        for table in tables:
            other.execute(f"LOCK TABLE public.{table} IN ACCESS EXCLUSIVE MODE")
        release = threading.Timer(60, other.close)
        release.start()
        try:
            yield
        finally:
            release.cancel()


# --- 1. The answer ---------------------------------------------------------------------------------------------------


def test_pg_an_observing_server_without_events_claims_no_more_than_it_knows(box: SimpleNamespace) -> None:
    """While the mode is observe no event is ever written, so an empty ledger does not show that a run took place."""
    found = box.summary()
    assert (found["status"], found["mode"], found["errors"], found["limits"]) == ("no_known_problem", "observe", [], SUMMARY_LIMITS)
    assert [(probe["probe"], probe["status"], probe["anomaly_count"], probe["truncated"]) for probe in found["probes"]] == [
        ("budget", "ok", 0, False)]
    assert found["ledger"]["status"] == "read" and found["ledger"]["last_event_at"] is None
    now = box.pg.admin.execute("SELECT clock_timestamp() AS at").fetchone()["at"]
    assert timedelta(0) <= now - datetime.fromisoformat(found["evaluated_at"]) < timedelta(minutes=2), "the time of the database"


@pytest.mark.parametrize("mode", ["observe", "heal"])
def test_pg_the_summary_and_the_events_of_a_tenant_with_trouble(box: SimpleNamespace, mode: str) -> None:
    stale, unknown = box.reservation(), box.reservation("unsettled_unknown")
    for age in (3, 2, 1):
        box.put("failed", "doc-1", age * DAY)
    for age in (1, 2, 3):
        box.put("contained", "res-1", age * DAY, action=QUARANTINE)
    box.put("started", "doc-2", timedelta(minutes=1))
    found = box.summary(healing_mode=mode)
    assert (found["status"], found["mode"]) == ("attention", mode)
    assert [(item["kind"], item["target_key"]) for item in found["anomalies"]] == [
        ("budget_pending_stale", stale), ("budget_unsettled", unknown)]
    ledger = found["ledger"]
    assert (ledger["open"], ledger["waiting"], ledger["retry_allowed"], ledger["chronic_actions"]) == (1, 1, 0, [QUARANTINE])
    assert [(item["target_key"], item["state"], item["consecutive_failures"], item["unfinished_attempts"])
            for item in ledger["targets"]] == [("doc-1", "open", 3, 0), ("doc-2", "waiting", 1, 1)]
    assert datetime.fromisoformat(ledger["last_event_at"]) == box.events()[-1]["occurred_at"]
    page = host(box.tenant, box.pg.dsn, healing_mode=mode).get(EVENTS).json()
    assert [event["event_id"] for event in page["events"]] == [str(row["event_id"]) for row in reversed(box.events())]


def test_pg_another_tenant_does_not_show_with_and_without_row_security(box: SimpleNamespace) -> None:
    other = f"{box.tenant}-b"
    box.reservation(owner=other)
    for age in (1, 2, 3):
        box.put("failed", "doc-of-b", age * DAY, owner=other)
        box.put("healed", "doc-of-b", age * DAY, owner=other)
    assert box.summary()["status"] == "no_known_problem"
    assert host(box.tenant, box.pg.dsn).get(EVENTS).json()["events"] == []
    # The end of an attempt of another tenant does not end this one, even with the same id.
    attempt = box.put("started", "doc-1")
    box.put("healed", "doc-1", owner=other, attempt=attempt)
    with PostgresKnowledgeRepository(box.pg.admin_dsn, allow_privileged_role=True) as privileged:
        for repo in (box.pg.repo, privileged):
            seen = box.history(repo).overview(box.tenant)
            assert [(item.breaker.target_key, item.unfinished_attempts) for item in seen.failed_targets] == [("doc-1", 1)]
            assert seen.chronic_actions == frozenset() and seen.last_event_at == box.events()[-1]["occurred_at"]
            assert {event.tenant_id for event in box.history(repo).events(box.tenant, limit=100)} == {box.tenant}
    for blank in ("", " ", None):
        with pytest.raises(ValueError):
            box.history().overview(blank)
        with pytest.raises(ValueError):
            box.history().events(blank, limit=1)


def test_pg_a_name_that_the_budget_cannot_have_is_not_shown_as_a_healthy_budget(pg: SimpleNamespace) -> None:
    """No reservation can belong to such a tenant, so an empty list says nothing. `knowgate heal` refuses it as well."""
    answer = host("\ud300-hub778", pg.dsn).get(SUMMARY)
    assert answer.status_code in (404, 503)
    assert '"ok"' not in answer.text and "no_known_problem" not in answer.text


# --- 2. No lock, no write --------------------------------------------------------------------------------------------


def test_pg_a_running_attempt_is_shown_and_the_run_keeps_its_lock(box: SimpleNamespace) -> None:
    with box.ledger.run_lock(box.tenant) as held:
        assert held is True
        attempt = box.put("started", "doc-1", timedelta(0))
        found = box.summary()["ledger"]
        assert [(item["target_key"], item["consecutive_failures"], item["unfinished_attempts"]) for item in found["targets"]] == [
            ("doc-1", 1, 1)]
        assert box.ledger.holds_run_lock(box.tenant)
        box.put("healed", "doc-1", timedelta(0), attempt=attempt)
        assert box.summary()["status"] == "no_known_problem"


@pytest.mark.parametrize("path", [SUMMARY, EVENTS])
def test_pg_while_the_api_reads_a_run_can_start(box: SimpleNamespace, path: str) -> None:
    """The scheduled run would end with run_lock_busy otherwise, and be missing for an hour."""
    answers: list[Any] = []
    served = host(box.tenant, box.pg.dsn)
    waiting = """SELECT pid FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'
                   AND query LIKE '%%healing_events%%' AND pid <> pg_backend_pid()"""
    with _locked(box, "healing_events"):
        reader = threading.Thread(target=lambda: answers.append(served.get(path)))
        reader.start()
        until = time.monotonic() + 30
        while not (pids := box.pg.admin.execute(waiting).fetchall()):
            assert time.monotonic() < until and reader.is_alive(), "the request does not reach the table"
            time.sleep(0.02)
        locks = box.pg.admin.execute(
            "SELECT count(*) AS n FROM pg_locks WHERE locktype = 'advisory' AND pid = ANY(%s)",
            ([row["pid"] for row in pids],)).fetchone()["n"]
        with box.ledger.run_lock(box.tenant) as held:
            assert (locks, held) == (0, True)
    reader.join(60)
    assert answers and answers[0].status_code in (200, 503)


def test_pg_it_works_in_a_database_that_refuses_every_write(box: SimpleNamespace) -> None:
    box.reservation()
    box.put("failed")
    before = box.events(), box.reservations()
    dsn = make_conninfo(box.pg.dsn, options="-c default_transaction_read_only=on")
    served = host(box.tenant, dsn, knowgate_db_pool_max=1)
    assert served.get(SUMMARY).json()["status"] == "attention"
    assert len(served.get(EVENTS).json()["events"]) == 1
    assert (box.events(), box.reservations()) == before


def test_pg_every_transaction_says_that_it_only_reads(box: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    """Also where the database would allow a write. One connection has to do: a second one could wait for the first."""
    modes: list[str] = []
    original = PostgresKnowledgeRepository._connect

    @contextmanager
    def watched(self: PostgresKnowledgeRepository) -> Iterator[Any]:
        with original(self) as conn:
            yield conn
            modes.append(conn.execute("SHOW transaction_read_only").fetchone()["transaction_read_only"])

    box.put("failed")
    monkeypatch.setattr(PostgresKnowledgeRepository, "_connect", watched)
    with PostgresKnowledgeRepository(box.pg.dsn, pool_max_size=1, pool_timeout=20) as repo:
        history = box.history(repo, statement_timeout=timedelta(seconds=7))
        assert len(history.overview(box.tenant).failed_targets) == len(history.events(box.tenant, limit=5)) == 1
        assert modes and set(modes) == {"on"}
        with original(repo) as conn:
            left = conn.execute("""SELECT current_setting('statement_timeout') AS timeout,
                                       current_setting('app.tenant_id', true) AS tenant""").fetchone()
        assert left["timeout"] == "0" and not left["tenant"], "nothing stays on the pooled connection"


# --- 3. Exact, and at a bounded cost ---------------------------------------------------------------------------------


@pytest.mark.parametrize("seed", range(4))
def test_pg_the_failed_targets_are_those_of_the_policy(box: SimpleNamespace, seed: int) -> None:
    """Attempts without an end, resets, equal times and times in the future, in a random order."""
    luck, start = random.Random(seed), datetime.now(UTC) - 2 * DAY
    for number in range(30):
        target, action = f"doc-{number}", luck.choice([BACKFILL, QUARANTINE])
        for _ in range(luck.randint(1, 9)):
            at = start + luck.randint(0, 6) * HOUR + (5 * DAY if luck.random() < 0.05 else timedelta(0))
            if luck.random() < 0.15:
                box.put("breaker_reset", target, at=at, action=action)
                continue
            attempt = box.put("started", target, at=at, action=action)
            if luck.random() < 0.7:
                end = luck.choice(["failed", "failed", "failed", "healed", "contained", "skipped"])
                box.put(end, target, at=at + luck.choice([timedelta(0), timedelta(minutes=1)]), action=action, attempt=attempt)
    events = [h.HealingEvent.model_validate(row, strict=False) for row in box.events()]
    seen = box.history().overview(box.tenant)
    expected = compute_circuit_breaker_states(events, now=seen.evaluated_at)
    assert {(item.breaker.action, item.breaker.target_key): item.breaker for item in seen.failed_targets} == {
        key: state for key, state in expected.items() if state.consecutive_failures}
    assert len(seen.failed_targets) == len({item.breaker.target_key for item in seen.failed_targets})
    ended = {event.attempt_id for event in events if event.event_kind in ("failed", "healed", "contained", "skipped")}
    for item in seen.failed_targets:
        open_ends = [event for event in events if event.target_key == item.breaker.target_key
                     and event.event_kind == "started" and event.attempt_id not in ended]
        assert 0 <= item.unfinished_attempts <= min(len(open_ends), item.breaker.consecutive_failures)


def test_pg_only_the_attempts_that_count_as_failures_are_unfinished(box: SimpleNamespace) -> None:
    box.put("started", "doc-1", 5 * HOUR)
    box.put("breaker_reset", "doc-1", 4 * HOUR)
    attempt = box.put("started", "doc-1", 3 * HOUR)
    box.put("failed", "doc-1", 3 * HOUR - timedelta(minutes=1), attempt=attempt)
    assert [(item.breaker.consecutive_failures, item.unfinished_attempts) for item in box.history().overview(
        box.tenant).failed_targets] == [(1, 0)], "the attempt before the reset is over"
    box.put("started", "doc-1", HOUR)
    assert [(item.breaker.consecutive_failures, item.unfinished_attempts) for item in box.history().overview(
        box.tenant).failed_targets] == [(2, 1)]


def test_pg_a_long_history_costs_little_and_an_old_failure_is_not_forgotten(box: SimpleNamespace) -> None:
    """30,000 targets that were healed this week. Loaded one by one they took 4.7 KB each, over 250 MB in all."""
    box.pg.admin.execute(
        f"""INSERT INTO public.healing_events ({COLUMNS})
            SELECT %s, gen_random_uuid(), md5('run')::uuid, md5(%s || n)::uuid, kind, 'backfill_ledger_documents',
                   'doc-' || n, 'some_reason', 'loop', NULL, clock_timestamp() - (n %% 6) * interval '1 day' - n * interval '1 ms'
            FROM generate_series(1, 30000) n, unnest(ARRAY['started', 'healed']) kind""", (box.tenant, box.tenant))
    for age in (3, 2, 1):
        box.put("failed", "old", timedelta(days=5 * 365 + age))
    box.pg.admin.execute("ANALYZE public.healing_events")
    history = box.history(max_events=100, statement_timeout=timedelta(seconds=60))
    history.events(box.tenant, limit=1)
    tracemalloc.start()
    try:
        seen, page = history.overview(box.tenant), history.events(box.tenant, limit=101)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert [(item.breaker.target_key, item.breaker.open) for item in seen.failed_targets] == [("old", True)]
    assert seen.chronic_actions == {BACKFILL} and len(page) == 101
    assert peak < 20_000_000, f"{peak} bytes"


def test_pg_too_many_failures_are_an_error_and_never_a_part(box: SimpleNamespace) -> None:
    for number in range(12):
        box.put("failed", f"doc-{number}")
    assert len(box.history(max_events=12).overview(box.tenant).failed_targets) == 12
    with pytest.raises(Exception) as refused:
        box.history(max_events=11).overview(box.tenant)
    assert "doc-" not in str(refused.value)


def test_pg_repeated_success_is_counted_as_by_the_command(box: SimpleNamespace) -> None:
    for age in (1, 2, 8):
        box.put("healed", f"doc-{age}", age * DAY)
    box.put("healed", "ahead", -DAY)
    assert box.history().overview(box.tenant).chronic_actions == box.ledger.chronic_actions(box.tenant) == frozenset()
    box.put("healed", "today", timedelta(minutes=1))
    for minutes in range(1, 6):  # what lies ahead must not stand for the day
        box.put("healed", f"ahead-{minutes}", -timedelta(minutes=minutes))
    assert box.history().overview(box.tenant).chronic_actions == box.ledger.chronic_actions(box.tenant)
    box.put("healed", "doc-3", 3 * DAY)
    assert box.history().overview(box.tenant).chronic_actions == box.ledger.chronic_actions(box.tenant) == {BACKFILL}


def test_pg_pages_over_equal_times_are_complete_while_events_are_added(box: SimpleNamespace) -> None:
    at = datetime.now(UTC) - DAY
    for number in range(45):
        box.put("skipped", f"doc-{number}", at=at + timedelta(microseconds=number // 10))
    expected = [str(row["event_id"]) for row in sorted(
        box.events(), key=lambda row: (row["occurred_at"], row["event_id"]), reverse=True)]
    # The answer does not depend on the time zone of the database.
    served = host(box.tenant, make_conninfo(box.pg.dsn, options="-c timezone=Asia/Seoul"))
    for limit in (1, 9, 45, 100):
        seen, query = [], {"limit": limit}
        for _ in range(70):  # enough for 45 events, also one by one with the new ones
            page = served.get(EVENTS, **query).json()
            seen += [event["event_id"] for event in page["events"]]
            if page["next_cursor"] is None:
                break
            query["cursor"] = page["next_cursor"]
            if len(seen) < 3 * limit:
                box.put("skipped", "new", timedelta(0))
        else:
            pytest.fail("the pages do not end")
        assert [event for event in seen if event in expected] == expected, limit
        box.pg.admin.execute("DELETE FROM public.healing_events WHERE tenant_id = %s AND target_key = 'new'", (box.tenant,))


def test_pg_the_cursor_of_another_tenant_shows_nothing_of_it(box: SimpleNamespace) -> None:
    other = f"{box.tenant}-b"
    for number in range(4):
        box.put("skipped", f"doc-{number}", (number + 1) * HOUR)
        box.put("skipped", f"secret-{number}", (number + 1) * HOUR, owner=other)
    cursor = host(other, box.pg.dsn).get(EVENTS, limit=2).json()["next_cursor"]
    answer = host(box.tenant, box.pg.dsn).get(EVENTS, cursor=cursor)
    assert answer.status_code in (200, 422) and "secret-" not in answer.text


# --- 4. What cannot be read ------------------------------------------------------------------------------------------


def test_pg_locked_tables_end_the_request_in_time(box: SimpleNamespace, caplog: pytest.LogCaptureFixture) -> None:
    """A statement may take five seconds, so both parts end after about ten. The margin is for a busy machine."""
    box.reservation()
    served = host(box.tenant, box.pg.dsn, knowgate_db_pool_max=1)
    assert served.get(SUMMARY).status_code == 200
    with _locked(box, "healing_events", "paid_call_reservations"):
        began = time.monotonic()
        answer = served.get(SUMMARY)
        took = time.monotonic() - began
        page = served.get(EVENTS)
    found = answer.json()
    assert answer.status_code == page.status_code == 503 and took < 40
    assert (found["status"], sorted(found["errors"])) == ("incomplete", ["ledger_unreadable", "probe_unavailable"])
    assert [(probe["probe"], probe["status"]) for probe in found["probes"]] == [("budget", "unavailable")]
    assert found["ledger"] == dict.fromkeys(LEDGER_KEYS) | {"status": "unavailable"}
    assert "statement" not in answer.text + page.text + own_log(caplog)
    assert served.get(SUMMARY).json()["status"] == "attention", "and the next one works again"


def test_pg_no_request_reads_the_documents_or_replays_their_ledger(box: SimpleNamespace) -> None:
    """With 40,000 documents that takes three seconds and 300 MB. It is for the daily run, whatever the metabolism mode."""
    served = host(box.tenant, box.pg.dsn, metabolism_mode="observe")
    with _locked(box, "documents", "document_chunks", "knowledge_events", "knowledge_bodies"):
        answer, page = served.get(SUMMARY), served.get(EVENTS)
    assert answer.status_code == page.status_code == 200
    assert [probe["probe"] for probe in answer.json()["probes"]] == ["budget"]


def test_pg_without_050_the_server_runs_and_the_summary_is_incomplete(
        box: SimpleNamespace, caplog: pytest.LogCaptureFixture) -> None:
    stale = box.reservation()
    box.pg.admin.execute("ALTER TABLE public.healing_events RENAME TO healing_events_away")
    try:
        served = host(box.tenant, box.pg.dsn)
        answer, page = served.get(SUMMARY), served.get(EVENTS)
    finally:
        box.pg.admin.execute("ALTER TABLE public.healing_events_away RENAME TO healing_events")
    found = answer.json()
    assert answer.status_code == page.status_code == 503
    assert found["errors"] == ["ledger_unreadable"] and [item["target_key"] for item in found["anomalies"]] == [stale]
    assert "healing_events" not in answer.text + page.text + own_log(caplog)


@pytest.mark.parametrize("bad", ["target", "time"])
def test_pg_one_row_that_cannot_be_read_is_not_left_out(
        box: SimpleNamespace, caplog: pytest.LogCaptureFixture, bad: str) -> None:
    """The checks of the table allow it. Without a word about it a failure could be missing."""
    other = f"{box.tenant}-b"
    box.put("failed", "doc-1")
    box.put("failed", "doc-1", owner=other)
    if bad == "target":
        box.put("failed", f"{CANARY} {SECRET}")
    else:
        box.put("failed", CANARY, at="infinity")
    served = host(box.tenant, box.pg.dsn)
    answer, page = served.get(SUMMARY), served.get(EVENTS)
    assert answer.status_code == page.status_code == 503 and answer.json()["errors"] == ["ledger_unreadable"]
    for text in (answer.text, page.text, own_log(caplog)):
        assert CANARY not in text and SECRET not in text and "infinity" not in text
    assert host(other, box.pg.dsn).get(SUMMARY).json()["ledger"]["open"] == 0, "another tenant is not affected"


def test_pg_the_words_of_the_owner_stay_in_the_database(box: SimpleNamespace, caplog: pytest.LogCaptureFixture) -> None:
    box.put("breaker_reset", note=CANARY)
    served = host(box.tenant, box.pg.dsn)
    answer, page = served.get(SUMMARY), served.get(EVENTS)
    assert answer.status_code == page.status_code == 200 and page.json()["events"][0]["event_kind"] == "breaker_reset"
    assert CANARY not in answer.text + page.text + caplog.text
