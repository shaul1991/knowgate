"""HUB-794 failing contract tests: an access that got wider than the ledger outside the app is not recorded by itself.

Written before the implementation. What they freeze:

1. What does not ask for another access (a folder sync, a verification, tags, a title, a status, archiving, restoring,
   completing, purging, an approved batch) never makes the recorded access wider. The rest of what happened is recorded,
   with the access that the ledger had, so the alarm `access_is_wider` stays and a rebuild follows the ledger.
2. What the owner asks for is recorded, but only the fields of the request. A field that got wider otherwise stays out.
3. "Wider" is what `LedgerHealthProbe` calls wider, also if the access is narrower in another way.
4. A document that the ledger does not know, and a narrower access, are recorded as before.
5. What was held back is one warning with the id of the document and `access_is_wider`. A sync does not fail because of it.
6. `ledger-sync --apply` is the decision of a person and records everything as before.
7. Whoever writes last, the ledger ends where the document is: the document is read while the ledger is locked.
"""

# ruff: noqa: F811 - box and ledger_pg are fixtures
from __future__ import annotations

import logging
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from healing_pg import pg  # noqa: F401 - a fixture
from ledger_heal_box import (  # noqa: F401 - box and ledger_pg are fixtures
    CANARY,
    HOUR,
    UNSAFE,
    Box,
    box,
    ledger_pg,
    lets_in,
)
from psycopg.types.json import Jsonb
from test_wave6_pr7_apply_contract import NOW, _make_approval, _make_proposal

from knowgate.adapters.ai.deterministic import DeterministicEmbeddingAdapter
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain.metabolism import (
    AccessEnvelope,
    AclViolationError,
    CompostSummary,
    LedgerEventKind,
    MetabolismAction,
    Room2Record,
    access_of,
    rebuild_room2_state,
    replay_document_events,
)
from knowgate.domain.models import (
    DocumentCreateRequest,
    DocumentPatchRequest,
    KnowledgeTier,
    Principal,
)
from knowgate.metabolism.apply import CompostPromotionSpec, PostgresMetabolismApplier
from knowgate.metabolism.backfill import backfill_ledger, complete_document
from knowgate.metabolism.ledger import PostgresMetabolismLedger
from knowgate.metabolism.rebuild import PostgresRoom2Rebuilder, RebuildActionKind
from knowgate.metabolism.recorder import MetabolismLedgerRecorder
from knowgate.services.folder_sync import (
    FolderSyncReport,
    restore_archived_folder,
    sync_markdown_folder,
)
from knowgate.services.knowledge_service import KnowledgeService
from knowgate.services.memory_writer import PersonalMemoryWriter, SaveMemoryInput

BASE: dict[str, Any] = {"tier": "group", "allowed_roles": ["dev", "ops"], "scope_labels": {"env": "prod"}}
MORE_ROLES = ["dev", "hr", "ops"]
WIDER: dict[str, dict[str, Any]] = {
    "to everybody": {"tier": "company"},
    "one more role": {"allowed_roles": MORE_ROLES},
    "a condition less": {"scope_labels": {}},
    "fewer roles, a condition less": {"allowed_roles": ["dev"], "scope_labels": {}},
}
WARNING = "access_is_wider"


class Stage:
    """The services of the app in front of a `Box`, with real files and chunks."""

    def __init__(self, box: Box, folder: Path, caplog: pytest.LogCaptureFixture) -> None:
        self.box, self.folder, self.caplog = box, folder, caplog
        self.svc, self.unrecorded = self.service(box.recorder), self.service(None)

    def service(self, ledger: Any, repo: Any = None) -> KnowledgeService:
        return KnowledgeService(repo or self.box.repo, MarkdownFileConnector(), DeterministicEmbeddingAdapter(),
                                GitHashFreshnessAdapter(), ledger=ledger)

    def memo(self, svc: KnowledgeService | None = None, **access: Any) -> str:
        doc, _ = (svc or self.svc).ingest_document(DocumentCreateRequest(**{
            "title": f"{CANARY} title", "content": f"{CANARY} {uuid4().hex}", "owner_id": "owner", "workspace_id": "w",
            "tenant_id": self.box.tenant, "source_type": "mcp_memory", "source_filename": f"{CANARY}/{uuid4().hex}.md"} | BASE | access))
        return str(doc.id)

    def file(self) -> str:
        (self.folder / f"{CANARY}.md").write_text(f"# {CANARY}\n\n{uuid4().hex}\n", encoding="utf-8")
        assert self.sync().created == 1
        return str(self.svc.list_documents(self.box.tenant, "w")[0].id)

    def sync(self, svc: KnowledgeService | None = None, **options: Any) -> FolderSyncReport:
        return sync_markdown_folder(
            svc or self.svc, self.folder, tenant_id=self.box.tenant, workspace_id="w", owner_id="owner", default_tier=KnowledgeTier.GROUP,
            default_roles=BASE["allowed_roles"], default_scope_labels=BASE["scope_labels"], **options)

    def restore(self) -> None:
        path = self.folder / f"{CANARY}.md"
        path.unlink()
        assert self.sync(prune=True, allow_mass_archive=True).archived == 1
        now = datetime.now(UTC)
        assert restore_archived_folder(self.svc, self.folder, since=now - HOUR, until=now + HOUR, tenant_id=self.box.tenant,
                                       workspace_id="w", dry_run=False).restored == 1

    def patch(self, document_id: str, svc: KnowledgeService | None = None, **fields: Any) -> None:
        assert (svc or self.svc).patch_document(UUID(document_id), DocumentPatchRequest(**fields)) is not None

    def out_of_band(self, document_id: str, **columns: Any) -> None:
        """SQL or a restored backup: the document and its chunks change, and neither the app nor the ledger hears of it."""
        self.box.change(document_id, **columns)
        for column, value in columns.items():
            self.box.admin.execute(f"UPDATE public.document_chunks SET {column} = %s WHERE document_id = %s",
                                   (Jsonb(value) if isinstance(value, dict) else value, document_id))

    def record(self, document_id: str) -> Room2Record:
        record = replay_document_events(self.box.ledger.list_events(self.box.tenant, document_id=document_id))
        assert record is not None
        return record

    def access(self, document_id: str) -> AccessEnvelope:
        return access_of(self.box.doc(document_id))

    def readable_by(self, document_id: str) -> list[Any]:
        """The columns that decide who finds it, of the document and of every chunk."""
        return [self.box.admin.execute(f"SELECT tier, owner_id, allowed_roles, scope_labels, workspace_id FROM public.{table} WHERE {key} = %s",
                                       (document_id,)).fetchall() for table, key in (("documents", "id"), ("document_chunks", "document_id"))]

    def alarms(self) -> dict[str, str]:
        """What the probe says once everything has settled."""
        self.box.admin.execute("UPDATE public.documents SET created_at = created_at - interval '1 hour', updated_at = updated_at - interval '1 hour' "
                               "WHERE tenant_id = %s", (self.box.tenant,))
        return {anomaly.target_key: anomaly.detail_code for anomaly in self.box.probe().anomalies}

    def rebuilt_access(self, document_id: str) -> AccessEnvelope:
        report = PostgresRoom2Rebuilder(self.box.repo, mode="propose").rebuild(self.box.tenant)
        (item,) = [item for item in report.items if item.document_id == document_id]
        assert item.action is RebuildActionKind.UPDATE
        return item.target_access

    def warnings(self) -> list[str]:
        """Since the last call. None of them may show the title, the path or who can read the document."""
        found = [record.getMessage() for record in self.caplog.records if record.name.startswith("knowgate") and record.levelno >= logging.WARNING]
        self.caplog.clear()
        assert not [text for text in found if any(word in text for word in (CANARY, "company", "group", "'hr'", "prod", "owner"))]
        return found

    def held_back(self, document_id: str, times: int = 1) -> None:
        found = self.warnings()
        assert len(found) == times and all(document_id in text and WARNING in text for text in found), found


@pytest.fixture
def stage(box: Box, tmp_path: Path, caplog: pytest.LogCaptureFixture) -> Iterator[Stage]:
    folder = tmp_path / "folder"
    folder.mkdir()
    yield Stage(box, folder, caplog)


def _sync(stage: Stage, _: str) -> None:
    report = stage.sync()
    assert (report.unchanged, report.problems, report.skipped) == (1, [], 0), "a sync that held something back is no failure"


# What does not ask for another access -> how to do it, and what the ledger has to know afterwards.
AUTOMATIC: dict[str, tuple[Callable[[Stage, str], Any], Callable[[Room2Record, Room2Record], bool]]] = {
    "sync": (_sync, lambda old, new: new == old),
    "verify": (lambda s, i: s.svc.verify_document(UUID(i)), lambda old, new: new.last_verified_at > old.last_verified_at),
    "tags": (lambda s, i: s.patch(i, tags=["a"]), lambda old, new: new == old),
    "a title, and no access": (lambda s, i: s.patch(i, title="new", tier=None, allowed_roles=None, scope_labels=None), lambda old, new: new == old),
    "archive": (lambda s, i: s.patch(i, status="archived"), lambda old, new: new.retired),
    "deprecate": (lambda s, i: s.patch(i, status="deprecated"), lambda old, new: new.retired),
    "archive and take back": (lambda s, i: (s.patch(i, status="archived"), s.patch(i, status="active")), lambda old, new: not new.retired),
    "restore a folder": (lambda s, i: s.restore(), lambda old, new: not new.retired),
    "complete": (lambda s, i: complete_document(s.box.repo, s.box.ledger, tenant_id=s.box.tenant, document_id=i),
                 lambda old, new: new.completed_at is not None),
}


# --- 1. What does not ask for another access ---------------------------------------------------------------------------


@pytest.mark.parametrize("wider", WIDER)
@pytest.mark.parametrize("what", AUTOMATIC)
def test_pg_a_wider_access_is_held_back_and_the_rest_is_recorded(stage: Stage, what: str, wider: str) -> None:
    act, knows = AUTOMATIC[what]
    document_id = stage.file() if what in ("sync", "restore a folder") else stage.memo()
    before = stage.record(document_id)
    stage.out_of_band(document_id, **WIDER[wider])
    readable = stage.readable_by(document_id)
    stage.warnings()

    act(stage, document_id)

    after = stage.record(document_id)
    assert after.access == before.access, "it recorded an access that nobody asked for"
    assert knows(before, after), "it lost what else happened"
    if what == "complete":  # a command of its own, which answers the person who called it
        stage.warnings()
    else:
        stage.held_back(document_id, 2 if what in ("archive and take back", "restore a folder") else 1)
    assert stage.readable_by(document_id) == readable, "search must find it as before"
    assert stage.alarms() == {document_id: WARNING}
    if wider != "fewer roles, a condition less":  # a rebuild takes no side if each is narrower in one way
        assert stage.rebuilt_access(document_id) == before.access


def test_pg_repeating_a_sync_adds_no_event_and_warns_again(stage: Stage) -> None:
    document_id = stage.file()
    stage.out_of_band(document_id, tier="company")
    events = stage.box.events()
    for _ in range(2):
        stage.sync()
        stage.held_back(document_id)
    assert stage.box.events() == events


def test_pg_a_purge_is_recorded_and_deletes_a_document_that_got_wider(stage: Stage) -> None:
    document_id = stage.memo()
    before = stage.record(document_id)
    stage.out_of_band(document_id, tier="company")
    stage.patch(document_id, status="archived")
    assert stage.svc.purge_archived_documents(stage.box.tenant, "w")["documents"] == 1
    after = stage.record(document_id)
    assert (after.access, after.retired, stage.box.doc(document_id)) == (before.access, True, None)
    assert stage.alarms() == {}


def test_pg_a_newer_version_does_not_inherit_what_got_wider(stage: Stage) -> None:
    """A changed file takes the access of the folder and a memo that of its owner. The old version is retired as it was recorded."""
    old = stage.file()
    recorded = stage.record(old).access
    stage.out_of_band(old, tier="company")
    (stage.folder / f"{CANARY}.md").write_text("# changed\n", encoding="utf-8")
    assert stage.sync().updated == 1
    (new,) = [str(doc.id) for doc in stage.svc.list_documents(stage.box.tenant, "w") if doc.status == "active"]
    assert stage.access(new) == stage.record(new).access == recorded
    assert (stage.record(old).access, stage.record(old).retired) == (recorded, True)

    writer = PersonalMemoryWriter(stage.svc, allowed_tenant=stage.box.tenant, allowed_workspaces=["w"], default_workspace="w")
    ann = Principal(user_id="ann", roles=["dev"], tenant_id=stage.box.tenant, workspace_id="w")
    memos = []
    for text in ("one", "two"):
        memos.append(writer.save_memory(ann, SaveMemoryInput(
            title="memo", content=text, memory_type="event_log", memory_key="k", mode="append"))["document_id"])
        if text == "one":
            personal = stage.record(memos[0]).access
            stage.out_of_band(memos[0], tier="company")
    assert stage.access(memos[1]) == stage.record(memos[1]).access == personal
    assert (stage.record(memos[0]).access, stage.record(memos[0]).retired) == (personal, True)


def test_pg_every_pair_of_access_is_judged_as_the_probe_does(stage: Stage) -> None:
    pairs = stage.box.put_access_pairs()
    wider = {document_id for document_id, kind in stage.box.found().items() if kind is UNSAFE}
    assert 0 < len(wider) < len(pairs) and wider >= {document_id for document_id, (old, new) in pairs.items() if lets_in(old, new)}
    for document_id in pairs:
        stage.svc.verify_document(UUID(document_id))
    records = {record.document_id: record.access for record in rebuild_room2_state(stage.box.ledger.list_events(stage.box.tenant)).records}
    assert records == {document_id: old if document_id in wider else new for document_id, (old, new) in pairs.items()}
    assert len(stage.warnings()) == len(wider)
    assert stage.alarms() == dict.fromkeys(wider, WARNING)


# --- 2. What the owner asks for ----------------------------------------------------------------------------------------

# out of band, the request, what of it the ledger takes, whether an alarm stays
REQUESTS: dict[str, tuple[dict[str, Any], dict[str, Any], dict[str, Any], bool]] = {
    "opens a document in order": ({}, {"tier": "company"}, {"tier": "company"}, False),
    "to its owner": ({}, {"tier": "personal"}, {"tier": "personal"}, False),
    "confirms what got wider": ({"tier": "company"}, {"tier": "company"}, {"tier": "company"}, False),
    "confirms no condition": ({"scope_labels": {}}, {"scope_labels": {}}, {"scope_labels": {}}, False),
    "confirms all of it": (
        *({"tier": "company", "allowed_roles": MORE_ROLES, "scope_labels": {}},) * 3, False),
    "takes it back": ({"allowed_roles": MORE_ROLES}, {"allowed_roles": ["ops", "dev"]}, {}, False),
    "more roles, but no condition was not asked": ({"scope_labels": {}}, {"allowed_roles": MORE_ROLES}, {"allowed_roles": MORE_ROLES}, True),
    "fewer roles, but everybody was not asked": ({"tier": "company"}, {"allowed_roles": ["dev"]}, {"allowed_roles": ["dev"]}, True),
    "a condition, but the role was not asked": (
        {"allowed_roles": MORE_ROLES}, {"scope_labels": {"env": "prod", "team": "a"}}, {"scope_labels": {"env": "prod", "team": "a"}}, True),
    "the roles it had, but everybody was not asked": ({"tier": "company"}, {"allowed_roles": BASE["allowed_roles"], "tags": ["a"]}, {}, True),
    "archives and opens, but no condition was not asked": (
        {"scope_labels": {}}, {"status": "archived", "tier": "company"}, {"tier": "company"}, True),
}


@pytest.mark.parametrize("request_", REQUESTS)
def test_pg_a_request_is_recorded_as_far_as_it_goes(stage: Stage, request_: str) -> None:
    outside, asked, taken, alarm = REQUESTS[request_]
    document_id = stage.memo()
    events = stage.box.events()
    stage.out_of_band(document_id, **outside)
    stage.patch(document_id, **asked)
    record, now = stage.record(document_id), stage.access(document_id)
    wanted = BASE | taken
    assert record.access == now.model_copy(update={
        "tier": KnowledgeTier(wanted["tier"]), "allowed_roles": tuple(sorted(wanted["allowed_roles"])),
        "scope_labels": tuple(sorted(wanted["scope_labels"].items()))})
    assert record.retired == ("status" in asked)
    if not taken:
        assert stage.box.events() == events
    if alarm:
        stage.held_back(document_id)
        assert stage.alarms() == {document_id: WARNING} and stage.rebuilt_access(document_id) == record.access
    else:
        assert record.access == now and stage.warnings() == [] and stage.alarms() == {}


# --- 3. As before: new, narrower, and back -----------------------------------------------------------------------------


@pytest.mark.parametrize("what", ["sync", "verify", "tags"])
def test_pg_new_and_narrower_are_recorded_and_back_as_recorded_is_silent(stage: Stage, what: str) -> None:
    act = AUTOMATIC[what][0]
    document_id = stage.file() if what == "sync" else stage.memo(stage.unrecorded)
    if what != "sync":  # the ledger has nothing to compare it with
        stage.out_of_band(document_id, tier="company")
        act(stage, document_id)
        assert stage.record(document_id).access == stage.access(document_id)
        stage.patch(document_id, **BASE)
    stage.out_of_band(document_id, allowed_roles=["dev"])
    act(stage, document_id)
    assert stage.record(document_id).access == stage.access(document_id)
    recorded = [event for event in stage.box.events() if event["event_kind"] == "recorded"]
    assert stage.warnings() == []

    stage.out_of_band(document_id, tier="company")
    act(stage, document_id)
    stage.held_back(document_id)
    stage.out_of_band(document_id, tier="group")
    act(stage, document_id)
    assert stage.warnings() == [] and stage.alarms() == {}
    assert [event for event in stage.box.events() if event["event_kind"] == "recorded"] == recorded


# --- 4. A person confirms ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("how", ["ledger-sync", "the same request again"])
def test_pg_a_request_whose_record_failed_stays_an_alarm_until_it_is_confirmed(stage: Stage, how: str) -> None:
    document_id = stage.file()
    stage.patch(document_id, stage.unrecorded, tier="company")
    stage.sync()
    stage.patch(document_id, tags=["a"])
    stage.held_back(document_id, 2)
    assert stage.alarms() == {document_id: WARNING}
    if how == "ledger-sync":
        events = stage.box.events()
        preview = backfill_ledger(stage.box.repo, stage.box.ledger, tenant_id=stage.box.tenant)
        assert preview.recordable_count == 1 and stage.box.events() == events
        assert backfill_ledger(stage.box.repo, stage.box.ledger, tenant_id=stage.box.tenant, apply=True).recorded_count == 1
    else:
        stage.patch(document_id, tier="company")
    assert stage.record(document_id).access == stage.access(document_id)
    events = stage.box.events()
    stage.sync()
    assert (stage.alarms(), stage.warnings(), stage.box.events()) == ({}, [], events)


# --- 5. An approved batch ----------------------------------------------------------------------------------------------


def _batch(stage: Stage, document_id: str, action: MetabolismAction, summary: AccessEnvelope | None = None) -> Callable[[], Any]:
    """The approval is about the status of the document, not about who can read it."""
    applier = PostgresMetabolismApplier(stage.box.repo, stage.box.ledger, mode="propose", connector=stage.svc.connector, embedder=stage.svc.embedder)
    proposal = _make_proposal(stage.box.doc(document_id), stage.record(document_id).content_fingerprint, action)
    promotions = {proposal.proposal_id: CompostPromotionSpec(proposal_id=proposal.proposal_id, title="Lesson", summary=CompostSummary(
        summary_lines=("one lesson",), source_document_ids=(document_id,), access=summary))} if summary else {}
    approval = _make_approval((proposal.proposal_id,), tenant_id=stage.box.tenant)

    def run() -> Any:
        scope = {"tenant_id": stage.box.tenant, "owner_id": "owner-1"}
        batch = applier.apply_batch([proposal], approval, now=NOW, compost_promotions=promotions, **scope)
        return lambda: applier.rollback_batch(batch.batch_id, now=NOW + HOUR, **scope)
    return run


def test_pg_a_demotion_and_its_rollback_do_not_record_what_got_wider(stage: Stage) -> None:
    document_id = stage.memo()
    before = stage.record(document_id).access
    stage.out_of_band(document_id, tier="company")
    undo = _batch(stage, document_id, MetabolismAction.DEMOTE_QUARANTINE)()
    assert stage.record(document_id).access == before
    undo()
    assert stage.record(document_id).access == before and stage.alarms() == {document_id: WARNING}


def test_pg_a_summary_is_not_shown_to_more_people_than_the_ledger_lets_read_its_source(stage: Stage) -> None:
    """The summary is a new document, so it would carry what got wider past the alarm."""
    document_id = stage.memo()
    before = stage.record(document_id).access
    stage.out_of_band(document_id, allowed_roles=MORE_ROLES)
    everything = stage.box.everything()
    with pytest.raises(AclViolationError):
        _batch(stage, document_id, MetabolismAction.COMPOST, stage.access(document_id))()
    assert stage.box.everything() == everything
    _batch(stage, document_id, MetabolismAction.COMPOST, before)()
    state = rebuild_room2_state(stage.box.ledger.list_events(stage.box.tenant))  # it refuses a summary that is wider than its source
    assert {record.access for record in state.records} == {before} and len(state.records) == 2


# --- 6. At the same time -----------------------------------------------------------------------------------------------


def _in_order(stage: Stage, document_id: str) -> None:
    doc, record = stage.box.doc(document_id), stage.record(document_id)
    assert (record.access, record.retired) == (access_of(doc), doc.status != "active")
    assert stage.alarms() == {}


@pytest.mark.parametrize("drifting", [False, True])
@pytest.mark.parametrize("change", [{"tier": "company"}, {"allowed_roles": ["dev"]}, {"status": "archived"}], ids=str)
def test_pg_a_sync_does_not_write_what_it_read_before_a_request(stage: Stage, change: dict[str, Any], drifting: bool,
                                                               monkeypatch: pytest.MonkeyPatch) -> None:
    """The sync lists the documents, a request is saved and recorded, and then the sync gets to the file."""
    document_id = stage.file()
    if drifting:  # its events have the time of its creation
        stage.box.change(document_id, drift_status="stale_suspected")
    syncing = stage.service(stage.box.recorder)
    read = syncing.list_documents

    def then_a_request(**scope: Any) -> Any:
        found = read(**scope)
        stage.patch(document_id, **change)
        return found

    monkeypatch.setattr(syncing, "list_documents", then_a_request)
    assert stage.sync(syncing).unchanged == 1
    _in_order(stage, document_id)


@pytest.mark.parametrize("what", ["sync", "verify"])
def test_pg_what_was_recorded_while_it_waits_for_the_ledger_is_seen(stage: Stage, what: str) -> None:
    box, document_id = stage.box, stage.file()
    with ThreadPoolExecutor(1) as pool:
        with box.ledger._transaction(box.tenant, write=True) as rows:
            running = pool.submit(AUTOMATIC[what][0], stage, document_id)
            deadline = time.monotonic() + 8
            while not box.admin.execute("SELECT 1 FROM pg_stat_activity WHERE usename = %s AND wait_event_type = 'Lock'", (box.pg.role,)).fetchone():
                assert time.monotonic() < deadline and not running.done(), "it writes without the lock of the ledger"
                time.sleep(0.01)
            stage.out_of_band(document_id, tier="company")
            box.add_event(document_id, LedgerEventKind.RECORDED, rows=rows, access=stage.access(document_id), approval_id=None, reason=None)
        running.result(20)
    _in_order(stage, document_id)


class _Later:
    """A ledger that keeps the calls, to write them in another order than the documents were saved in."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []

    def __getattr__(self, name: str) -> Callable[..., None]:
        return lambda *args, **options: self.calls.append((name, args, options))


@pytest.mark.parametrize("order", [(0, 1), (1, 0)], ids=["in order", "the other way round"])
@pytest.mark.parametrize("first, second", [
    ({"tier": "company"}, {"allowed_roles": ["hr"]}),
    ({"tier": "company"}, {"tier": "personal"}),
    ({"tier": "personal"}, {"tier": "company"}),
    ({"tier": "company"}, {"tags": ["a"]}),
    ({"allowed_roles": ["hr"], "scope_labels": {}}, {"allowed_roles": ["qa"]}),
    ({"tier": "company"}, {"status": "archived"}),
], ids=str)
def test_pg_two_requests_end_in_order_whichever_is_recorded_first(stage: Stage, first: dict[str, Any], second: dict[str, Any],
                                                                  order: tuple[int, int]) -> None:
    document_id, later = stage.memo(), _Later()
    for request_ in (first, second):
        stage.patch(document_id, stage.service(later), **request_)
    for number in order:
        name, args, options = later.calls[number]
        stage.svc.verify_document(UUID(document_id))  # something automatic comes in between
        getattr(stage.box.recorder, name)(*args, **options)
    _in_order(stage, document_id)


def test_pg_one_connection_is_enough(stage: Stage) -> None:
    """Reading the document again must not wait for a second connection while the first holds the ledger."""
    document_id = stage.memo()
    with PostgresKnowledgeRepository(stage.box.pg.dsn, pool_max_size=1) as repo:
        svc = stage.service(MetabolismLedgerRecorder(PostgresMetabolismLedger(repo, "observe")), repo)
        started = time.monotonic()
        svc.verify_document(UUID(document_id))
    assert timedelta(seconds=time.monotonic() - started) < timedelta(seconds=10)
    assert [event["event_kind"] for event in stage.box.events()] == ["recorded", "reverified"] and stage.warnings() == []
