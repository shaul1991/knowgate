"""HUB-778 PR 5: what the contract tests of the detect-only probes leave open.

Times that are in the future, texts that only look like one, documents as the product itself saves them, what is left on
a pooled connection after an error, and the probes together with the ledger of PR 4 in one run.
"""

# ruff: noqa: F811 - the fixtures
from __future__ import annotations

import json
import random
import threading
import time
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from detect_box import CANARY, DAY, HOUR, PROBES, Box, build
from healing_pg import pg  # noqa: F401 - a fixture
from ledger_heal_box import Box as LedgerBox
from ledger_heal_box import ledger_pg  # noqa: F401 - a fixture
from test_hub778_pr3_heal_cli_contract import (
    box as budget,  # noqa: F401
)
from test_hub778_pr3_heal_cli_contract import heal, no_connection  # noqa: F401 - fixtures
from test_hub778_pr5_heal_detect_contract import (  # noqa: F401 - cfg and docs are fixtures
    ALL,
    cfg,
    docs,
)

from knowgate.adapters.ai.deterministic import DeterministicEmbeddingAdapter
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain import healing as h
from knowgate.domain.models import (
    DocumentCreateRequest,
    DocumentPatchRequest,
    DocumentRecord,
    Principal,
)
from knowgate.improve import budget as b
from knowgate.services.folder_sync import sync_markdown_folder
from knowgate.services.knowledge_service import KnowledgeService
from knowgate.services.memory_writer import (
    GitHubContentsMemorySink,
    PersonalMemoryWriter,
    SaveMemoryInput,
    _pending_marker,
)

CHUNK_PROBES = ("room2_guards", "embeddings")


@pytest.fixture
def box(pg: SimpleNamespace) -> Box:
    return Box(pg)


@pytest.fixture
def ledger(ledger_pg: SimpleNamespace, budget: SimpleNamespace) -> LedgerBox:
    made = LedgerBox(ledger_pg)
    made.tenant = budget.tenant
    return made


# --- 1. No false alarm -----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("text", ["\u00a0", "\u3000\n", "\x1c\x85\u2028"], ids=ascii)
def test_pg_a_text_that_the_connector_calls_blank_has_no_chunk_and_is_in_order(box: Box, text: str) -> None:
    """The regular expressions of PostgreSQL take some of these for letters."""
    assert not text.strip()
    box.doc(chunks=0, raw_content=text)
    real = box.doc(chunks=0, raw_content=f"{text}a{text}")
    assert box.found("embeddings") == {real: "no_chunks"}


def test_pg_what_the_product_itself_saves_is_in_order(box: Box, tmp_path: Path) -> None:
    service = KnowledgeService(box.repo, MarkdownFileConnector(), DeterministicEmbeddingAdapter(), GitHashFreshnessAdapter())
    (tmp_path / "mcp").mkdir()
    texts = {"a.md": "# A\n\ntext", "heading.md": "# only a heading", "empty.md": "", "blank.md": "---\ntitle: x\n---\n \n",
             "mcp/memo.md": "---\ntitle: memo\n---\ntext", "fence.md": "```\n```", "long.md": "# L\n\n" + "word " * 2000}
    for name, text in texts.items():
        (tmp_path / name).write_text(text, encoding="utf-8")

    def sync() -> None:
        sync_markdown_folder(service, tmp_path, tenant_id=box.tenant, workspace_id="w", prune=True)

    sync()
    (tmp_path / "a.md").write_text("# A\n\nanother text", encoding="utf-8")
    (tmp_path / "long.md").unlink()
    sync()
    for content in ("", "text"):
        doc, _ = service.ingest_document(DocumentCreateRequest(
            tenant_id=box.tenant, workspace_id="other", title="t", owner_id="ann", tier="group", allowed_roles=["b", "a", "b"],
            scope_labels={"z": "1", "a": "2"}, source_filename="up.md", content=content))
        service.patch_document(doc.id, DocumentPatchRequest(tier="company", allowed_roles=["z", "a"]))
    box.sql("UPDATE public.documents SET created_at = created_at - interval '9 days', updated_at = updated_at - interval '9 days'"
            " WHERE tenant_id = %s", box.tenant)
    saved = box.sql("SELECT status, count(*) AS n FROM public.documents WHERE tenant_id = %s GROUP BY 1", box.tenant)
    assert {row["status"]: row["n"] for row in saved} == {"active": 6, "archived": 2}, "a, heading, fence, memo, two uploads"
    assert {name: box.probe(name).status.value for name in PROBES} == dict.fromkeys(PROBES, "ok")


# --- 2. A time in the future hides nothing ---------------------------------------------------------------------------


def _doc_from_the_future(box: Box, at: str, **fields: Any) -> str:
    document_id = box.doc(**fields)
    box.sql("UPDATE public.documents SET created_at = %s::timestamptz, updated_at = %s::timestamptz WHERE id = %s", at, at, document_id)
    return document_id


@pytest.mark.parametrize("at", ["2999-01-01", "infinity"])
def test_pg_what_was_saved_in_the_future_is_not_hidden(box: Box, at: str) -> None:
    lost = _doc_from_the_future(box, at, chunks=0)
    wrong = _doc_from_the_future(box, at)
    box.set_chunks(wrong, tier="company")
    assert box.found("embeddings") == {lost: "no_chunks"} and box.found("room2_guards") == {wrong: "guard_mismatch"}
    memo = box.memo("a")
    box.sql("UPDATE public.documents SET created_at = %s::timestamptz WHERE id = %s", at, memo)
    behind = box.memo("b")  # the version before it was published, says a row of the future
    published = box.memo("b", waits=False, status="archived")
    box.sql("UPDATE public.documents SET created_at = %s::timestamptz WHERE id = %s", at, published)
    assert box.found("memory_publish") == dict.fromkeys((memo, behind), "publish_deferred")


@pytest.mark.parametrize("at", ["2999-01-01", "infinity"])
def test_pg_another_model_in_the_future_is_not_hidden(box: Box, at: str) -> None:
    old = box.doc(age=3 * DAY, model="model-a")
    _doc_from_the_future(box, at, model="model-b")
    assert box.found("embeddings") == {old: "model_mismatch"}


@pytest.mark.parametrize("at", ["2999-01-01", "infinity"])
def test_pg_a_run_and_a_loop_of_the_future_are_not_hidden(box: Box, at: str) -> None:
    lost = box.effect(box.running(attempt=1))
    box.sql("UPDATE public.task_execution_effects SET intended_at = %s::timestamptz WHERE lease_id = %s", at, lost)
    endless = box.running(attempt=1)
    box.sql("UPDATE public.task_execution_nodes SET lease_expires_at = %s::timestamptz WHERE lease_id = %s", at, endless["lease_id"])
    assert box.found("execution") == {lost: "effect_unconfirmed", str(endless["lease_id"]): "retry_lease_expired"}
    lost_too = box.effect(endless)
    assert box.found("execution") == {lost: "effect_unconfirmed", lost_too: "effect_unconfirmed"}, "nobody is alive to confirm it"
    box.switch(reason="rollback_in_progress:improve:1:2")
    box.sql("UPDATE public.improvement_control_state SET halted_at = %s::timestamptz WHERE tenant_id = %s", at, box.tenant)
    late = box.candidate()
    box.sql("UPDATE public.improvement_candidates SET applied_at = %s::timestamptz, observed_until = %s::timestamptz WHERE candidate_id = %s",
            at, at, late)
    assert box.found("improvement") == {"improve-loop": "rollback_unfinished", late: "observation_overdue"}


def test_pg_a_clock_that_is_a_little_ahead_is_in_order(box: Box) -> None:
    """The host gives a document its time, not the database."""
    box.doc(chunks=0, age=timedelta(minutes=-5)), box.memo(age=timedelta(minutes=-5))
    box.running(attempt=2, expired=timedelta(minutes=-15))
    assert {name: box.found(name) for name in ("embeddings", "memory_publish", "execution")} == {
        "embeddings": {}, "memory_publish": {}, "execution": {}}


# --- 3. How many, and of whom ----------------------------------------------------------------------------------------


def test_pg_a_finding_for_many_says_how_many(box: Box) -> None:
    for age in (9, 8, 7):
        box.doc(age=age * DAY, model="model-a")
    box.doc(age=2 * DAY, model="model-b"), box.doc(chunks=0), box.doc(status="archived")
    assert [(item.detail_code, item.count) for item in box.probe("embeddings").anomalies] == [("model_mismatch", 3), ("no_chunks", 1)]
    for _ in range(2):
        box.fault(box.node("failed", expired=None), "P0")
    box.running()
    assert [(item.detail_code, item.count) for item in box.probe("execution").anomalies] == [("task_stopped", 2), ("retry_lease_expired", 1)]


def test_pg_a_probe_says_how_many_it_looked_at(box: Box) -> None:
    """Nothing seen is not the same as all in order: the name of the tenant may be wrong."""
    def seen() -> dict[str, int | None]:
        with PostgresKnowledgeRepository(box.pg.admin_dsn, allow_privileged_role=True) as privileged:
            found = {name: box.probe(name).examined for name in PROBES}
            assert found == {name: box.probe(name, privileged).examined for name in PROBES}
        return found

    other = Box(box.pg)
    for name in PROBES:
        other.break_one(name)
    other.candidate()
    assert seen() == dict.fromkeys(PROBES, 0)
    box.doc(), box.doc(chunks=0, age=HOUR / 2), box.doc(status="archived", source_type="local_sync"), box.memo(waits=False, workspace_id="x")
    box.fault(box.node("failed", expired=None), "P0"), box.running(), box.node("pending", node="@plan")
    box.switch("propose"), box.candidate(over=-DAY), box.candidate("kept")
    assert seen() == {"room2_guards": 4, "embeddings": 3, "memory_publish": 3, "execution": 2, "improvement": 2}
    assert box.probe("memory_publish", workspaces=None).examined is None


def test_pg_a_node_with_the_same_key_in_another_tenant_changes_no_finding(box: Box) -> None:
    other = Box(box.pg)
    mine, stopped = box.running(), box.node("failed", expired=None)
    stop = box.fault(stopped, "P0")
    for node in (mine, stopped):
        twin = other.node("failed", expired=None, task_key=node["task_key"], node=node["node_id"])
        other.fault(twin, "P0", seq=2)  # later
    with PostgresKnowledgeRepository(box.pg.admin_dsn, allow_privileged_role=True) as privileged:
        for repo in (box.repo, privileged):
            assert {item.target_key: (item.detail_code, item.count) for item in box.probe("execution", repo).anomalies} == {
                stop: ("task_stopped", 1), str(mine["lease_id"]): ("retry_lease_expired", 1)}


def test_pg_documents_with_row_security_are_unavailable(box: Box) -> None:
    """Installations may add it. It would leave documents out without a word."""
    box.doc()
    box.sql("ALTER TABLE public.documents ENABLE ROW LEVEL SECURITY")
    try:
        assert {name for name in PROBES if box.probe(name).status is h.ProbeStatus.UNAVAILABLE} == {
            "room2_guards", "embeddings", "memory_publish"}
    finally:
        box.sql("ALTER TABLE public.documents DISABLE ROW LEVEL SECURITY")


# --- 4. The pooled connection ----------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", CHUNK_PROBES)
def test_pg_after_an_error_the_connection_does_not_show_the_chunks_of_everybody(box: Box, name: str) -> None:
    box.doc()
    with PostgresKnowledgeRepository(box.pg.dsn, pool_max_size=1) as repo:
        def seen() -> tuple[int, int, str]:
            with repo._connect() as conn:
                row = conn.execute("""SELECT (SELECT count(*) FROM public.document_chunks) AS chunks, pg_backend_pid() AS pid,
                                             current_setting('statement_timeout') AS timeout""").fetchone()
            return row["chunks"], row["pid"], row["timeout"]

        before = seen()
        assert before[0] == 0, "row security shows nothing without a tenant"
        box.sql("ALTER TABLE public.document_chunks RENAME COLUMN embedding_model TO moved_away")
        box.sql("ALTER TABLE public.document_chunks RENAME COLUMN owner_id TO moved_away_2")
        try:
            assert box.probe(name, repo).status is h.ProbeStatus.UNAVAILABLE
        finally:
            box.sql("ALTER TABLE public.document_chunks RENAME COLUMN moved_away TO embedding_model")
            box.sql("ALTER TABLE public.document_chunks RENAME COLUMN moved_away_2 TO owner_id")
        assert seen() == before, "the same session, with nothing left on"
        assert box.probe(name, repo).status is h.ProbeStatus.OK
        assert seen() == before


# --- 5. Together with the ledger -------------------------------------------------------------------------------------


def test_pg_all_next_steps_come_in_the_order_in_which_they_can_be_done(
        budget: SimpleNamespace, docs: Box, ledger: LedgerBox, cfg: Any) -> None:
    budget.put(status=b.ReservationStatus.UNSETTLED_UNKNOWN)
    for _ in range(6):
        budget.put()
    ledger.change(ledger.put(recorded=True), tier="company")
    answer = budget.heal(cfg(metabolism="observe"), *ALL)
    order = ["set_metabolism_propose", "quarantine_reservation", "resolve_budget", "review_ledger_sync"]
    assert (answer.code, answer.json["next_steps"]) == (1, order)
    lines = [line for line in budget.heal(cfg(metabolism="observe"), *ALL, text=True).out.splitlines() if "다음:" in line]
    assert [next(i for i, line in enumerate(lines) if sign in line) for sign in (
        "KNOWGATE_METABOLISM_MODE", "budget quarantine", "budget resolve", "ledger-sync")] == [0, 1, 2, 3]


def test_pg_without_a_metabolism_all_can_be_in_order(budget: SimpleNamespace, docs: Box, cfg: Any) -> None:
    docs.doc()
    answer = budget.heal(cfg(metabolism="off"), *ALL, "--apply")
    assert (answer.code, answer.json["status"], answer.json["not_checked"]) == (
        0, "ok", [{"probe": "ledger", "reason_code": "feature_off"}])
    text = budget.heal(cfg(metabolism="off"), *ALL, text=True).out
    assert next(line for line in text.splitlines() if "ledger" in line).endswith("확인하지 않음 (기능이 꺼져 있음)")


def test_pg_a_cut_list_of_findings_does_not_stop_the_repair_of_the_ledger(
        budget: SimpleNamespace, docs: Box, ledger: LedgerBox, cfg: Any) -> None:
    for _ in range(101):
        docs.break_one("embeddings")
    target = ledger.put()
    answer = budget.heal(cfg(), *ALL, "--apply")
    assert {probe["probe"] for probe in answer.json["probes"] if probe["truncated"]} == {"embeddings"}
    assert {item["target_key"]: item["status"] for item in answer.json["items"]}[target] == "healed" and answer.code == 1


def test_pg_a_document_whose_chunks_carry_another_tenant_is_left_to_a_person_by_both_probes(
        budget: SimpleNamespace, docs: Box, cfg: Any) -> None:
    """The ledger does not record it (PR 4), and this probe says why."""
    recorder, docs.recorder = docs.recorder, None  # it is not in the ledger
    wrong = docs.doc()
    docs.recorder = recorder
    docs.set_chunks(wrong, tenant_id="another")
    before = docs.everything()
    answer = budget.heal(cfg(), *ALL, "--apply")
    assert {(item["target_key"], item["detail_code"], item["status"]) for item in answer.json["items"]} == {
        (wrong, "guard_mismatch", "skipped"), (wrong, "chunks_differ", "skipped")}
    assert answer.code == 1 and docs.everything() == before


def test_pg_a_person_reads_the_cause_the_number_and_what_was_looked_at(budget: SimpleNamespace, docs: Box, cfg: Any) -> None:
    empty = budget.heal(cfg(), *ALL, text=True)
    assert empty.code == 0 and empty.out.count("살펴본 문서가 0건") == 1
    stops = [docs.fault(docs.node("failed", expired=None), "P0") for _ in range(2)]
    text = budget.heal(cfg(), *ALL, text=True).out
    assert f"{stops[1]} 등 2건 [execution_stuck, task_stopped]" in text and "execution: anomalous, 이상 1건, 살펴봄 2건" in text


def test_pg_when_the_time_of_a_run_is_over_the_findings_are_still_reported(
        budget: SimpleNamespace, docs: Box, ledger: LedgerBox, cfg: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    from knowgate.metabolism.healing_probe import LedgerBackfillExecutor

    targets, clock, ahead = {docs.break_one(name) for name in PROBES}, time.monotonic, [0.0]
    execute = LedgerBackfillExecutor.execute
    ledger.put(), ledger.put()

    def slow(self: Any, tenant_id: str, target_key: str) -> None:
        execute(self, tenant_id, target_key)
        ahead[0] = 7200.0

    monkeypatch.setattr(LedgerBackfillExecutor, "execute", slow)
    monkeypatch.setattr(time, "monotonic", lambda: clock() + ahead[0])
    answer = budget.heal(cfg(), *ALL, "--apply")
    assert (answer.code, answer.json["errors"]) == (2, ["time_limit_reached"])
    found = {item["target_key"]: (item["status"], item["reason_code"]) for item in answer.json["items"]}
    assert {target: found.pop(target) for target in targets} == dict.fromkeys(targets, ("skipped", "no_automatic_action"))
    assert sorted(found.values()) == [("healed", "verified"), ("skipped", "run_stopped")]


def test_pg_a_publication_in_another_tenant_does_not_end_a_wait(box: Box) -> None:
    other = Box(box.pg)
    waits = box.memo("diary", age=25 * HOUR)
    other.memo("diary", waits=False, age=HOUR)
    assert box.found("memory_publish") == {waits: "publish_deferred"}


# --- 6. After the audit ----------------------------------------------------------------------------------------------


def _service(box: Box, model: str) -> KnowledgeService:
    embedder = DeterministicEmbeddingAdapter(model_name=model)
    return KnowledgeService(box.repo, MarkdownFileConnector(), embedder, GitHashFreshnessAdapter())


def _upload(box: Box, service: KnowledgeService, name: str) -> None:
    service.ingest_document(DocumentCreateRequest(
        tenant_id=box.tenant, workspace_id="w", title="t", owner_id="ann", tier="group", allowed_roles=["dev"],
        source_filename=name, content="text"))


def _pass(box: Box, by: timedelta) -> None:
    box.sql("UPDATE public.documents SET created_at = created_at - %s, updated_at = updated_at - %s WHERE tenant_id = %s", by, by, box.tenant)


def test_pg_two_processes_with_different_models_are_found_after_a_day(box: Box) -> None:
    """Each saves once a day, so the last use of either model is never a day old."""
    old, new = _service(box, "model-a"), _service(box, "model-b")
    for day in range(4):
        for service in (old, new):
            _upload(box, service, f"{service.embedder.model_id}-{day}.md")
            found = set(box.found("embeddings").values())
            assert found == ({"model_mismatch"} if day > 1 or (day, service) == (1, new) else set()), day
            _pass(box, 12 * HOUR + timedelta(minutes=1))


def test_pg_a_reindexing_within_a_day_is_in_order_at_every_step(box: Box, tmp_path: Path) -> None:
    """A changed document is a new row, in the order of the folder and not of its age. The process with the earlier model
    still saves at first, and memos come in between."""
    names = [f"{number}.md" for number in range(6)]
    for name in names:
        (tmp_path / name).write_text(f"# {name}\n\ntext", encoding="utf-8")
        sync_markdown_folder(_service(box, "model-a"), tmp_path, tenant_id=box.tenant, workspace_id="w")
        _pass(box, 3 * DAY)
    old, new = _service(box, "model-a"), _service(box, "model-b")
    steps, save = [], box.repo.save_document

    def one_more(doc: Any, chunks: Any) -> Any:
        saved = save(doc, chunks)
        steps.append(box.found("embeddings"))
        _pass(box, HOUR)
        return saved

    box.repo.save_document = one_more
    try:
        for service, name in ((new, "first.md"), (old, "late.md"), (new, "second.md"), (old, "later.md"), (new, "third.md")):
            _upload(box, service, name)
        sync_markdown_folder(new, tmp_path, tenant_id=box.tenant, workspace_id="w", prune=True)
    finally:
        del box.repo.save_document
    assert len(steps) > 10 and not any(steps)


def test_pg_an_order_of_reindexing_changes_nothing(box: Box) -> None:
    ages = [timedelta(days=days) for days in range(2, 12)]
    before = [box.doc(age=age, model="model-a") for age in ages]
    random.Random(778).shuffle(before)
    for number, document_id in enumerate(before):
        box.doc(age=23 * HOUR - number * HOUR, model="model-b")
        assert box.found("embeddings") == {}
        box.sql("UPDATE public.documents SET status = 'archived' WHERE id = %s", document_id)
        assert box.found("embeddings") == {}


BROKEN = [{"w": f"{CANARY}/repo", "x": f"https://github.com/{CANARY}/repo"}, {"w": f"{CANARY}/repo", "x": None}, {"w": f"{CANARY}/repo", " ": "o/r"},
          {"w": f"{CANARY}/repo", " w": "o/r"}]


@pytest.mark.parametrize("repos", BROKEN, ids=str)
def test_pg_one_repository_that_is_dropped_makes_the_setting_unreadable(budget: SimpleNamespace, docs: Box, cfg: Any, repos: dict[str, Any]) -> None:
    docs.memo(workspace_id="x")
    answer = budget.heal(cfg(knowgate_memory_github_repos=json.dumps(repos)), *ALL)
    assert (answer.code, answer.json["errors"], answer.json["not_checked"], answer.json["items"]) == (2, ["probe_unavailable"], [], [])
    assert {probe["probe"] for probe in answer.json["probes"] if probe["status"] == "unavailable"} == {"memory_publish"}


@pytest.mark.parametrize("token", ["", " "], ids=ascii)
@pytest.mark.parametrize("repos", [json.dumps({"w": f"{CANARY}/repo"}), "{"], ids=["mapping", "broken"])
def test_pg_a_lost_token_is_not_a_feature_that_is_off(budget: SimpleNamespace, docs: Box, cfg: Any, token: str, repos: str) -> None:
    """Without it a memo is not even marked, so nothing else would tell."""
    answer = budget.heal(cfg(knowgate_memory_github_token=token, knowgate_memory_github_repos=repos), *ALL)
    assert (answer.code, answer.json["errors"], answer.json["not_checked"]) == (2, ["probe_unavailable"], [])


@pytest.mark.parametrize("repos", ["", " ", "{}"], ids=ascii)
def test_pg_without_a_repository_the_feature_is_off_with_or_without_a_token(budget: SimpleNamespace, docs: Box, cfg: Any, repos: str) -> None:
    docs.memo()
    for changes in ({}, {"knowgate_memory_github_token": ""}):
        answer = budget.heal(cfg(knowgate_memory_github_repos=repos, **changes), *ALL)
        assert (answer.code, answer.json["not_checked"]) == (0, [{"probe": "memory_publish", "reason_code": "feature_off"}])


def test_pg_a_memo_waits_for_a_repository_that_is_not_connected_any_more(budget: SimpleNamespace, docs: Box, cfg: Any) -> None:
    """Only a workspace with a repository leaves the mark. A plain save in another one does not."""
    lost, held = docs.memo("a", workspace_id="x"), docs.memo("b", workspace_id="x", classifier=True)
    docs.memo("c", workspace_id="x", age=23 * HOUR), docs.memo("d", workspace_id="y", waits=False)
    answer = budget.heal(cfg(), *ALL)
    assert (answer.code, answer.json["errors"]) == (1, [])
    assert {item["target_key"]: item["detail_code"] for item in answer.json["items"]} == dict.fromkeys((lost, held), "no_repository")


@pytest.mark.parametrize("failing", [None, "read", "write"])
def test_pg_only_a_connected_workspace_leaves_the_mark(box: Box, monkeypatch: pytest.MonkeyPatch, failing: str | None) -> None:
    """The real writer and the real sink, with GitHub out of reach."""
    sink = GitHubContentsMemorySink("t" * 8, {"main": "o/r"})
    monkeypatch.setattr(httpx.Client, "get", lambda *_, **__: _answer(404) if failing != "read" else _refuse())
    monkeypatch.setattr(httpx.Client, "put", lambda *_, **__: _answer(201) if failing != "write" else _refuse())
    writer = PersonalMemoryWriter(_service(box, "model-a"), allowed_workspaces=["main", "ops"], sink=sink)
    who = Principal(user_id="ann", tenant_id=box.tenant, workspace_id="main", roles=["dev"])
    for workspace in ("main", "ops"):
        writer.save_memory(who, SaveMemoryInput(title="t", content="text", workspace_id=workspace, memory_type="ssot", memory_key="diary"))
    _pass(box, 2 * DAY)
    waits = {row["workspace_id"] for row in box.sql(
        "SELECT workspace_id FROM public.documents WHERE tenant_id = %s AND latest_code_sha LIKE 'github-pending:%%'", box.tenant)}
    assert waits == ({"main"} if failing else set())
    assert set(box.found("memory_publish", workspaces=("family",)).values()) == ({"no_repository"} if failing else set())


def _answer(status: int) -> httpx.Response:
    return httpx.Response(status, json={}, request=httpx.Request("GET", "https://example.invalid"))


def _refuse() -> httpx.Response:
    raise httpx.ConnectError("out of reach")


def test_pg_without_the_cycle_a_lease_that_ran_out_is_taken_over_without_a_person(box: Box) -> None:
    retry, first = box.running(attempt=2), box.running(attempt=1)
    box.fault(first)
    lost, endless = box.effect(box.node("failed", expired=None)), box.running(attempt=1, expired=-2 * HOUR)
    always = {lost: "effect_unconfirmed", str(endless["lease_id"]): "retry_lease_expired"}
    assert box.found("execution", cycle=False) == always
    assert box.found("execution", cycle=True) == box.found("execution") == always | {
        str(node["lease_id"]): "retry_lease_expired" for node in (retry, first)}


def test_pg_the_host_says_whether_the_cycle_is_on(budget: SimpleNamespace, docs: Box, cfg: Any) -> None:
    stuck = str(docs.running(attempt=2)["lease_id"])
    enforce = {"execution_mode": "enforce", "execution_signing_key": "k" * 32}
    assert budget.heal(cfg(**enforce), *ALL).json["items"] == []
    answer = budget.heal(cfg(**enforce, execution_cycle_enabled=True), *ALL)
    assert [(item["target_key"], item["detail_code"]) for item in answer.json["items"]] == [(stuck, "retry_lease_expired")]


def test_pg_a_stop_does_not_hide_an_effect_that_nobody_confirmed(box: Box) -> None:
    """The product gives the fault and the effect the lease of the same run, so one id has two findings here."""
    node = box.running(attempt=2)
    lease = box.effect(node)
    stop = box.fault(node, "P0")
    box.sql("UPDATE public.task_execution_faults SET lease_id = %s WHERE lease_id = %s", lease, stop)
    recent, alive = box.node("failed", expired=None), box.running(attempt=1, expired=-HOUR / 2)
    box.effect(recent, age=59 * HOUR / 60), box.effect(alive)
    newest = [box.fault(other, "P0") for other in (recent, alive, box.running(attempt=2))][-1]
    for cycle in (True, False):
        found = build("execution", box.repo, cycle=cycle).probe(box.tenant)
        assert [(item.target_key, item.detail_code, item.count) for item in found.anomalies] == [
            (newest, "task_stopped", 4), (lease, "effect_unconfirmed", 1)]


def test_pg_a_version_that_was_replaced_by_an_earlier_save_does_not_wait(box: Box) -> None:
    """A save began first and got the lock second, so it is older than the version that it replaced."""
    def save(name: str, began: timedelta, replaced: timedelta | None, waits: bool) -> str:
        made = box.memo(name, waits=waits, age=began, status="active" if replaced is None else "archived")
        if replaced is not None:
            box.sql("UPDATE public.documents SET updated_at = now() - %s WHERE id = %s", replaced, made)
        return made

    minute = timedelta(minutes=1)
    box.replaced(save("a", 3 * DAY - minute, 3 * DAY, True), save("a", 3 * DAY, HOUR, False), save("a", HOUR, None, True))
    assert box.found("memory_publish") == {}, "the earlier save was published"
    save("b", 3 * DAY - minute, 3 * DAY, False)
    lost = save("b", 3 * DAY, None, True)
    assert box.found("memory_publish") == {lost: "publish_deferred"}, "and here it was not"


def test_pg_two_saves_of_one_memo_in_the_wrong_order_are_in_order(box: Box) -> None:
    """The same with the statement of the product: it takes the times and the lock itself."""
    began, go_on, real = threading.Event(), threading.Event(), box.repo._connect

    @contextmanager
    def slow() -> Any:
        with real() as conn:
            if threading.current_thread().name == "first":
                conn.execute("SELECT 1")
                began.set()
                assert go_on.wait(10)
            yield conn

    def save(waits: bool) -> None:
        doc = DocumentRecord(tenant_id=box.tenant, workspace_id="w", title="t", tier="group", owner_id="ann", source_type="mcp_memory",
                             source_filename="same.md", raw_content="text",
                             latest_code_sha=_pending_marker(set(), held_by_classifier=False) if waits else "mcp-sha256:0")
        box.repo.atomic_upsert_memory(tenant_id=box.tenant, workspace_id="w", owner_id="ann", source_filename="same.md",
                                      archive_previous=True, builder=lambda *_: (doc, [box.chunk(doc)]))

    box.repo._connect = slow
    try:
        first = threading.Thread(target=save, args=(False,), name="first")
        first.start()
        assert began.wait(10)
        save(True)
        go_on.set()
        first.join()
    finally:
        del box.repo._connect
    _pass(box, 3 * DAY)
    save(True)
    assert box.found("memory_publish") == {}


def test_pg_a_third_model_in_between_does_not_begin_the_day_again(box: Box) -> None:
    box.doc(age=30 * DAY, model="model-a"), box.doc(age=3 * DAY, model="model-b")
    newest = box.doc(age=2 * DAY, model="model-c")
    box.doc(age=HOUR, model="model-b")
    assert box.found("embeddings") == {newest: "model_mismatch"}, "model-a and model-b are both there for three days"
