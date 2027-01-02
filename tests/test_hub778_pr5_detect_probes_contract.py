"""HUB-778 PR 5 failing contract tests, part 1: the five probes that only detect.

Written before the implementation. What they freeze:

    knowgate.metabolism.guard_probe     GuardHealthProbe(repo, *, statement_timeout=timedelta(seconds=10))
    knowgate.status.healing_probe       EmbeddingHealthProbe(...), ExecutionHealthProbe(...)      the same arguments
                                        MemoryPublishHealthProbe(repo, *, workspaces, statement_timeout=...)
    knowgate.improve.stall_probe        ImprovementHealthProbe(...)                               the same arguments

1. What is in order is never reported: the owner switches the automatic repair on only after 14 days without a false alarm.
2. Every probe is one look in a READ ONLY transaction. It connects when it is asked and not when it is made, waits for
   nobody longer than its limit, and leaves no setting behind on the pooled connection.
3. `WHERE tenant_id` as well as row security: a role that bypasses row security must not see more.
4. A target is a UUID, the id of a candidate, or the constant `improve-loop`. No title, path, repository, text or URL.
5. What could not be read is `unavailable`. A long list is cut at 100 and says so.
6. Many findings of one cause, and those that nobody can clear, are one finding that points at the newest: the documents of
   an earlier embedding model, and the tasks that are stopped. A new one changes the target, so the alarm changes too.

The PostgreSQL tests need the live PG env of tests/hub_pg.py.
"""

# ruff: noqa: F811 - the fixtures
from __future__ import annotations

import inspect
import threading
import time
from collections.abc import Callable
from datetime import timedelta
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from detect_box import (
    CANARY,
    DAY,
    HOUR,
    KINDS,
    PLAN,
    PROBES,
    TABLES,
    Box,
    Spy,
    build,
    is_uuid,
)
from healing_pg import pg  # noqa: F401 - a fixture
from psycopg.conninfo import make_conninfo

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain import healing as h
from knowgate.domain.models import DocumentPatchRequest, DocumentRecord
from knowgate.improve.store import PostgresImprovementStore
from knowgate.improve.types import Actor, ImprovementMode

each_probe = pytest.mark.parametrize("name", PROBES)
MINUTE = timedelta(minutes=1)


@pytest.fixture
def box(pg: SimpleNamespace) -> Box:
    return Box(pg)


# --- 1. The access guards of the chunks (L5) -------------------------------------------------------------------------


@pytest.mark.parametrize("change", [
    {"tier": "company"}, {"allowed_roles": ["dev", "ops"]}, {"allowed_roles": []}, {"scope_labels": {}}, {"owner_id": "bob"},
    {"workspace_id": "other"}, {"doc_status": "archived"}, {"tenant_id": "another"}], ids=lambda change: next(iter(change)))
def test_pg_a_chunk_with_another_guard_than_its_document_is_found_once(box: Box, change: dict[str, Any]) -> None:
    """Narrower too: which side is right is for a person to say. One of its two chunks is enough."""
    box.doc()
    wrong = box.doc()
    box.set_chunks(wrong, **change)
    assert box.found("room2_guards") == {wrong: "guard_mismatch"}


def test_pg_an_archived_document_whose_chunk_can_still_be_found_is_the_worst_case(box: Box) -> None:
    wrong = box.doc(status="archived")
    assert box.found("room2_guards") == {}
    box.set_chunks(wrong, doc_status="active")
    assert box.found("room2_guards") == {wrong: "guard_mismatch"}


def test_pg_guards_that_the_product_wrote_are_in_order(box: Box) -> None:
    for fields in ({"tier": "personal"}, {"tier": "company", "allowed_roles": []}, {"scope_labels": {}}, {"workspace_id": "other"},
                   {"status": "archived"}, {"status": "deprecated"}, {"chunks": 0}):
        box.doc(**fields)
    changed = box.doc()
    box.repo.patch_document(UUID(changed), DocumentPatchRequest(
        tier="company", allowed_roles=["b", "a"], scope_labels={"env": "dev", "team": "x"}, status="deprecated"))
    demoted = box.doc(status="archived")
    box.sql("UPDATE public.documents SET metabolism_status = 'quarantine' WHERE id = %s", demoted)
    assert box.found("room2_guards") == {}


# --- 2. Documents that the search cannot use (S4) --------------------------------------------------------------------


def test_pg_a_document_with_a_text_and_no_chunk_is_found(box: Box) -> None:
    memo, file = box.doc(chunks=0), box.doc(chunks=0, source_type="local_sync", raw_content=None)
    box.doc(), box.doc(tier="personal"), box.doc(workspace_id="other")
    assert box.found("embeddings") == dict.fromkeys((memo, file), "no_chunks")


def test_pg_a_chunk_that_belongs_to_another_tenant_is_no_chunk(box: Box) -> None:
    lost = box.doc(chunks=1)
    box.set_chunks(lost, tenant_id="another")
    assert box.found("embeddings") == {lost: "no_chunks"}


@pytest.mark.parametrize("fields", [
    {"source_type": "upload", "raw_content": None}, {"source_type": "manual", "raw_content": None},  # nobody knows if it had a text
    {"raw_content": ""}, {"raw_content": " \n\t "}, {"source_type": "local_sync", "raw_content": "\n"},
    {"status": "archived"}, {"status": "deprecated"}, {"age": 59 * MINUTE},
], ids=ascii)
def test_pg_no_chunk_is_in_order_without_a_text_or_a_search(box: Box, fields: dict[str, Any]) -> None:
    """The API takes an empty document, and it has no chunk. Retired documents are not searched."""
    box.doc(chunks=0, **fields)
    assert box.found("embeddings") == {}


def test_pg_documents_of_an_earlier_model_are_one_finding_a_day_after_the_change(box: Box) -> None:
    """One change of a setting is behind all of them, and one reindexing ends it. The newest of them is the target."""
    box.doc(age=10 * DAY), box.doc(age=9 * DAY)
    half = box.doc(age=8 * DAY, model="model-b")
    box.set_chunks(half, embedding_model="model-a")
    box.doc(age=9 * DAY, status="archived")
    box.doc(age=25 * HOUR, model="model-b"), box.doc(age=HOUR, model="model-b")
    lost = box.doc(chunks=0)
    assert box.found("embeddings") == {half: "model_mismatch", lost: "no_chunks"}


def test_pg_a_reindexing_that_goes_on_is_in_order(box: Box) -> None:
    for days in (30, 20, 10):
        box.doc(age=days * DAY, model="model-a")
    box.doc(age=23 * HOUR, model="model-b")
    assert box.found("embeddings") == {}, "less than a day after the change"
    box.doc(age=5 * DAY, model="model-c")
    assert box.found("embeddings") == {}, "the change is the last one, not the first use of a model"


def test_pg_after_going_back_to_the_first_model_the_day_starts_again(box: Box) -> None:
    box.doc(age=30 * DAY, model="model-a")
    between = box.doc(age=3 * DAY, model="model-b")
    back = box.doc(age=2 * HOUR, model="model-a")
    assert box.found("embeddings") == {}, "model-a is old, but it is in use again for two hours only"
    box.sql("UPDATE public.documents SET created_at = now() - interval '2 days' WHERE id = %s", back)
    assert box.found("embeddings") == {between: "model_mismatch"}


# --- 3. Memos that GitHub does not have (S3) -------------------------------------------------------------------------


def test_pg_a_memo_that_waits_for_more_than_a_day_is_found(box: Box) -> None:
    waits, held = box.memo("a", age=25 * HOUR), box.memo("b", age=25 * HOUR, classifier=True)
    box.memo("c", age=23 * HOUR), box.memo("d", waits=False)
    assert box.found("memory_publish") == {waits: "publish_deferred", held: "review_deferred"}


def test_pg_a_memo_that_is_saved_every_day_has_waited_since_the_first_version_that_was_not_published(box: Box) -> None:
    """Every save is a new document, so the age of the newest version alone would never reach a day."""
    published = box.memo("diary", waits=False, status="archived", age=9 * DAY)
    daily = [box.memo("diary", status="archived", age=days * DAY) for days in (3, 2, 1)]
    newest = box.memo("diary", age=HOUR)
    box.replaced(published, *daily, newest)
    assert box.found("memory_publish") == {newest: "publish_deferred"}


def test_pg_an_old_version_that_waited_does_not_count_after_a_publication(box: Box) -> None:
    """An archived version keeps its mark when a later one is published."""
    box.replaced(box.memo("diary", status="archived", age=9 * DAY),
                 box.memo("diary", waits=False, status="archived", age=2 * DAY),
                 box.memo("diary", age=HOUR))
    for other in ({"owner_id": "bob"}, {"workspace_id": "x"}):  # the same name, another memo
        box.memo("other", status="archived", age=9 * DAY, **other)
    box.memo("other", age=HOUR)
    assert box.found("memory_publish", workspaces=("w", "x")) == {}


@pytest.mark.parametrize("fields", [
    {"status": "archived"}, {"status": "deprecated"}, {"source_type": "local_sync"}], ids=str)
def test_pg_what_nobody_would_publish_does_not_wait(box: Box, fields: dict[str, Any]) -> None:
    box.memo(age=9 * DAY, **fields)
    assert box.found("memory_publish") == {}


def test_pg_repositories_that_cannot_be_read_from_the_settings_are_unavailable(box: Box) -> None:
    """None: the setting is there and broken. Nothing at all: no workspace publishes."""
    box.memo()
    assert box.probe("memory_publish", workspaces=None).status is h.ProbeStatus.UNAVAILABLE
    assert box.found("memory_publish", workspaces=()) == {}


# --- 4. Runs that go on only with a person (E2, E3) ------------------------------------------------------------------


def test_pg_a_retry_whose_lease_ran_out_is_found_after_an_hour(box: Box) -> None:
    stuck, first = box.running(attempt=2), box.running(attempt=1)
    box.fault(first)  # with a fault, the first attempt is not taken over either
    box.running(attempt=3, expired=59 * MINUTE)
    assert box.found("execution") == {str(node["lease_id"]): "retry_lease_expired" for node in (stuck, first)}


def test_pg_what_the_runner_or_the_owner_goes_on_with_is_in_order(box: Box) -> None:
    box.running(attempt=1)  # E1: taken over by the next run
    box.running(attempt=2, expired=-MINUTE)
    box.node("pending", attempt=0, expired=None, lease_id=None), box.node("done"), box.node("pending", node=PLAN)
    for reason in ("waiting_decision:policy:deploy", "waiting_decision:x", "policy_denied:deploy"):
        box.node("blocked", blocked_reason=reason)
    failed = box.node("failed", attempt=3, expired=None)
    for seq in (1, 2, 3):
        box.fault(failed, seq=seq)
    box.effect(box.node("done"), confirmed=True, age=9 * DAY)
    box.effect(box.node("done", node=PLAN))
    assert box.found("execution") == {}


def test_pg_an_effect_that_nobody_confirmed_is_found_after_an_hour(box: Box) -> None:
    lost = box.effect(box.node("failed", expired=None))
    first = box.effect(box.running(attempt=1))  # with it, not even the first attempt is taken over
    box.effect(box.running(attempt=1), age=59 * MINUTE)
    box.effect(box.running(attempt=1, expired=-MINUTE), age=5 * HOUR)  # its run is alive and may still confirm it
    assert box.found("execution") == dict.fromkeys((lost, first), "effect_unconfirmed")


def test_pg_all_stops_are_one_finding_and_point_at_the_newest(box: Box) -> None:
    """Nothing in the product lifts a stop, so one finding for each would fill the list for good."""
    unsafe, tired, going = (box.node("failed", expired=None, attempt=attempt) for attempt in (1, 4, 3))
    first = box.fault(unsafe, "P0")
    assert box.found("execution") == {first: "task_stopped"}
    last = [box.fault(tired, seq=seq) for seq in (1, 2, 3, 4)][-1]
    for seq in (1, 2, 3):
        box.fault(going, seq=seq)
    lost = box.effect(unsafe), box.effect(box.node("done"))
    assert box.found("execution") == {last: "task_stopped"} | dict.fromkeys(lost, "effect_unconfirmed"), "a stop does not hide an effect"


def test_pg_one_node_with_three_problems_is_one_finding(box: Box) -> None:
    node = box.running(attempt=2)
    box.effect(node), box.effect(node)
    first = box.found("execution")
    assert list(first.values()) == ["effect_unconfirmed"] and first == box.found("execution"), "the same one each time"
    stop = box.fault(node, "P0")
    assert box.found("execution") == first | {stop: "task_stopped"}


# --- 5. The improvement loop (E4, E5) --------------------------------------------------------------------------------


def test_pg_the_loop_that_the_owner_switched_off_is_in_order(box: Box) -> None:
    """The store keeps a halt with a reason for every `off`, also for that of the owner."""
    store = PostgresImprovementStore(box.repo)
    assert box.found("improvement") == {}, "never switched on"
    store.set_mode(box.tenant, ImprovementMode.PROPOSE, actor=Actor.OWNER)
    assert box.found("improvement") == {}
    store.set_mode(box.tenant, ImprovementMode.OFF, actor=Actor.OWNER)
    box.candidate(over=5 * DAY)
    assert box.found("improvement") == {}
    store.set_mode(box.tenant, ImprovementMode.PROPOSE, actor=Actor.OWNER)
    store.set_mode(box.tenant, ImprovementMode.OFF, actor=Actor.LOOP)
    assert box.found("improvement")["improve-loop"] == "loop_halted"


@pytest.mark.parametrize("reason", ["loop_off:1", "halt:1", f"{CANARY} rollback failed, https://{CANARY}.example"])
def test_pg_a_loop_that_stopped_itself_is_one_finding(box: Box, reason: str) -> None:
    box.switch(reason=reason, age=timedelta(0))
    box.candidate("rollback_failed_halt")
    assert box.found("improvement") == {"improve-loop": "loop_halted"}


def test_pg_a_rollback_has_an_hour(box: Box) -> None:
    box.switch(reason="rollback_in_progress:improve:1:2", age=59 * MINUTE)
    assert box.found("improvement") == {}
    box.switch(reason="rollback_in_progress:improve:1:2", age=61 * MINUTE)
    assert box.found("improvement") == {"improve-loop": "rollback_unfinished"}


def test_pg_an_observation_that_did_not_end_is_found_a_day_later(box: Box) -> None:
    box.switch("propose")
    for status in ("kept", "rolled_back", "owner_modified", "rollback_failed_halt"):
        box.candidate(status, over=9 * DAY)
    box.candidate("awaiting_owner", over=None)
    late = box.candidate(over=25 * HOUR)
    assert box.found("improvement") == {late: "observation_overdue"}
    box.sql("UPDATE public.improvement_candidates SET observed_until = now() - interval '23 hours' WHERE candidate_id = %s", late)
    assert box.found("improvement") == {}


# --- 6. What is true of every probe ----------------------------------------------------------------------------------


@each_probe
def test_a_probe_is_a_port_and_does_not_connect_when_it_is_made(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(PostgresKnowledgeRepository, "_ensure_pool", lambda self: pytest.fail("connected"))
    probe = build(name, PostgresKnowledgeRepository("postgresql://nobody@127.0.0.1:1/none"))
    assert isinstance(probe, h.HealthProbePort) and probe.name == name
    limit = inspect.signature(type(probe)).parameters["statement_timeout"]
    assert (limit.kind, limit.default) == (inspect.Parameter.KEYWORD_ONLY, timedelta(seconds=10))
    for blank in ("", "  "):
        found = probe.probe(blank)
        assert (found.status, found.anomalies) == (h.ProbeStatus.UNAVAILABLE, ()), "row security would answer with nothing"


@each_probe
def test_pg_a_look_is_read_only_and_leaves_nothing_behind(box: Box, name: str) -> None:
    target, before = box.break_one(name), box.everything()
    with PostgresKnowledgeRepository(box.pg.dsn, pool_max_size=1) as repo:
        spy = Spy(repo)
        assert set(box.found(name)) == {target} == {item.target_key for item in box.probe(name, spy, statement_timeout=timedelta(seconds=7)).anomalies}
        assert spy.seen == [{"read_only": "on", "timeout": "7s", "wrote_nothing": True}], "one transaction"
        with repo._connect() as conn:  # the same connection: with admin_sync left on, it would read the chunks of everybody
            assert conn.execute(
                """SELECT COALESCE(current_setting('app.admin_sync', true), '') AS sync, COALESCE(current_setting('app.tenant_id', true), '')
                   AS tenant, current_setting('statement_timeout') AS timeout, current_setting('transaction_read_only') AS read_only"""
            ).fetchone() == {"sync": "", "tenant": "", "timeout": "0", "read_only": "off"}
    with PostgresKnowledgeRepository(make_conninfo(box.pg.dsn, options="-c default_transaction_read_only=on")) as repo:
        assert box.probe(name, repo).status is h.ProbeStatus.ANOMALOUS
    assert box.everything() == before


@each_probe
def test_pg_without_row_security_only_the_named_tenant_is_seen(box: Box, name: str) -> None:
    other = Box(box.pg)
    with PostgresKnowledgeRepository(box.pg.admin_dsn, allow_privileged_role=True) as privileged:
        theirs = other.break_one(name)
        assert box.probe(name, privileged).status is h.ProbeStatus.OK
        mine = box.break_one(name)
        for repo in (box.repo, privileged):
            for owner, target in ((box, mine), (other, theirs)):
                assert [item.target_key for item in owner.probe(name, repo).anomalies] == [target]


def test_pg_the_history_of_another_tenant_changes_no_answer(box: Box) -> None:
    """The second table of a query needs the condition too. Keys repeat between tenants."""
    box.sql("DELETE FROM public.documents")  # those of the other tests are newer and would hide a missing condition
    other = Box(box.pg)
    other.doc(age=2 * DAY, model="model-z"), box.doc(age=9 * DAY)  # not the newest model of this tenant
    other.memo("diary", status="archived", age=9 * DAY), box.memo("diary", age=HOUR)
    node = box.running(attempt=1)
    twin = other.node("failed", expired=None, task_key=node["task_key"], node=node["node_id"])
    other.fault(twin, "P0"), other.effect(twin)
    other.switch(reason="loop_off:1"), box.switch("propose")
    with PostgresKnowledgeRepository(box.pg.admin_dsn, allow_privileged_role=True) as privileged:
        assert {name: box.probe(name, privileged).status.value for name in PROBES} == dict.fromkeys(PROBES, "ok")


@each_probe
def test_pg_a_probe_needs_no_text_no_vector_and_no_right_to_write(box: Box, name: str) -> None:
    """The role may read only these columns. `raw_content` is for documents without a chunk: an empty one is in order."""
    target, role = box.break_one(name), f"reader-{uuid4().hex[:12]}"
    hidden = {"documents": {"title", "drift_summary", "drift_pr_url", "linked_repo", "linked_paths", "tags"}
              | (set() if name == "embeddings" else {"raw_content"}) | (set() if name == "memory_publish" else {"source_filename"}),
              "document_chunks": {"raw_text", "contextual_text", "embedding", "fts_vector", "section_path", "tags"},
              "task_execution_nodes": {"holder", "last_step", "next_action", "write_paths", "repo"},
              "task_execution_effects": {"target", "receipt"}, "task_execution_faults": {"user_id"},
              "improvement_control_state": set(), "improvement_candidates": {"payload_json", "report_json", "target_key"}}
    box.sql(f"""CREATE ROLE "{role}" LOGIN BYPASSRLS PASSWORD 'ephemeral'""")
    try:
        for table, columns in hidden.items():
            shown = [row["attname"] for row in box.sql(
                "SELECT attname FROM pg_attribute WHERE attrelid = %s::regclass AND attnum > 0 AND NOT attisdropped", f"public.{table}")
                if row["attname"] not in columns]
            box.sql(f'GRANT SELECT ({", ".join(shown)}) ON public.{table} TO "{role}"')
        with PostgresKnowledgeRepository(make_conninfo(box.pg.admin_dsn, user=role, password="ephemeral"), allow_privileged_role=True) as repo:
            assert [item.target_key for item in box.probe(name, repo).anomalies] == [target]
    finally:
        box.sql(f'DROP OWNED BY "{role}"'), box.sql(f'DROP ROLE "{role}"')


@each_probe
def test_pg_what_cannot_be_read_is_unavailable_and_not_ok(box: Box, name: str) -> None:
    box.break_one(name)
    table = TABLES[name]
    box.sql(f"ALTER TABLE public.{table} RENAME TO moved_away")
    try:
        assert box.probe(name).status is h.ProbeStatus.UNAVAILABLE
    finally:
        box.sql(f"ALTER TABLE public.moved_away RENAME TO {table}")
    with psycopg.connect(box.pg.admin_dsn) as other:
        other.execute(f"LOCK TABLE public.{table} IN ACCESS EXCLUSIVE MODE")
        release = threading.Timer(8, other.close)  # so that a wait without a limit fails and ends
        release.start()
        started = time.monotonic()
        assert box.probe(name, statement_timeout=timedelta(milliseconds=300)).status is h.ProbeStatus.UNAVAILABLE
        assert time.monotonic() - started < 5
        release.cancel()
    assert box.probe(name).status is h.ProbeStatus.ANOMALOUS


@each_probe
def test_pg_the_time_of_a_finding_is_that_of_the_database(box: Box, name: str) -> None:
    box.break_one(name)
    before, found, after = box.sql("SELECT clock_timestamp() AS at"), box.probe(name), box.sql("SELECT clock_timestamp() AS at")
    assert before[0]["at"] <= found.anomalies[0].observed_at <= after[0]["at"]


@pytest.mark.parametrize("name", [name for name in PROBES if name != "improvement"])  # two findings at most
def test_pg_a_long_list_is_cut_at_a_hundred_and_says_so(box: Box, name: str) -> None:
    for _ in range(100):
        box.break_one(name)
    exact = box.probe(name)
    assert (len(exact.anomalies), exact.truncated) == (100, False)
    assert all(is_uuid(item.target_key) for item in exact.anomalies)
    box.break_one(name)
    cut = box.probe(name)
    assert (len(cut.anomalies), cut.truncated) == (100, True)
    assert [item.target_key for item in cut.anomalies] == [item.target_key for item in box.probe(name).anomalies], "a stable order"


def test_pg_a_candidate_whose_id_may_not_be_shown_is_not_left_out_in_silence(box: Box) -> None:
    box.switch("propose")
    box.candidate(candidate_id="pass" + "word=" + CANARY)
    assert box.probe("improvement").status is h.ProbeStatus.UNAVAILABLE


# --- 7. While others write -------------------------------------------------------------------------------------------


def _while(work: Callable[[], None], look: Callable[[], None], seconds: float = 1.5) -> None:
    """`look` again and again while `work` runs in another thread."""
    stop, errors, rounds = threading.Event(), [], 0

    def loop() -> None:
        try:
            while not stop.is_set():
                work()
        except Exception as error:  # noqa: BLE001
            errors.append(error)

    thread = threading.Thread(target=loop)
    thread.start()
    try:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            look()
            rounds += 1
    finally:
        stop.set()
        thread.join()
    assert not errors and rounds > 3


def test_pg_a_save_a_change_and_a_new_version_are_never_seen_half_done(box: Box) -> None:
    changed, turn = UUID(box.doc()), iter(range(10**9))

    def write() -> None:
        number = next(turn)
        box.repo.patch_document(changed, DocumentPatchRequest(
            tier="company" if number % 2 else "group", allowed_roles=[str(number)], status="archived" if number % 3 else "active"))
        doc = DocumentRecord(tenant_id=box.tenant, workspace_id="w", title="t", tier="group", owner_id="ann", source_type="mcp_memory",
                             source_filename="same.md", raw_content="text")
        box.repo.atomic_upsert_memory(tenant_id=box.tenant, workspace_id="w", owner_id="ann", source_filename="same.md",
                                      archive_previous=True, builder=lambda *_: (doc, [box.chunk(doc)]))

    _while(write, lambda: [pytest.fail(name) for name in ("room2_guards", "embeddings", "memory_publish") if box.found(name)])


def test_pg_a_save_that_is_not_committed_is_neither_seen_nor_waited_for(box: Box) -> None:
    doc = DocumentRecord(tenant_id=box.tenant, workspace_id="w", title="t", tier="group", owner_id="ann", source_type="mcp_memory",
                         source_filename="a.md", raw_content="text")
    with box.repo._connect() as conn, conn.cursor() as cur:
        box.repo.insert_document(cur, doc, [])
        started = time.monotonic()
        assert [name for name in PROBES if box.found(name)] == [] and time.monotonic() - started < 3
        conn.rollback()


def test_every_kind_is_only_for_a_person() -> None:
    from knowgate.domain.healing_policy import automatic_action

    assert [automatic_action(h.AnomalyKind(kind)) for kind in KINDS.values()] == [None] * 5
