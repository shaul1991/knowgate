"""HUB-794 edge cases beyond the contract: what `ledger-sync` shows before a person confirms, documents that change or go
while a write waits for the ledger, summaries of several sources, a broken ledger, one connection, and no deadlock."""

# ruff: noqa: F811 - box, ledger_pg and stage are fixtures
from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor
from itertools import chain, combinations, product
from typing import Any
from uuid import UUID

import pytest
from healing_pg import pg  # noqa: F401 - a fixture
from ledger_heal_box import (  # noqa: F401 - box and ledger_pg are fixtures
    ACCESS,
    CANARY,
    HOUR,
    _envelope,
    box,
    ledger_pg,
)
from test_hub794_wider_access_contract import (  # noqa: F401 - stage is a fixture
    BASE,
    MORE_ROLES,
    WARNING,
    Stage,
    _batch,
    _Later,
    stage,
)
from test_wave6_pr7_apply_contract import NOW, _make_approval, _make_proposal

from knowgate import cli
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.config import Settings
from knowgate.domain.healing import TargetChangedError
from knowgate.domain.metabolism import (
    AclViolationError,
    CompostSummary,
    MetabolismAction,
    MetabolismForbiddenTransition,
    access_is_wider,
    recordable_access,
)
from knowgate.domain.models import DocumentPatchRequest, DocumentStatus, KnowledgeTier
from knowgate.metabolism import ledger as ledger_module
from knowgate.metabolism.apply import CompostPromotionSpec, PostgresMetabolismApplier
from knowgate.metabolism.backfill import backfill_ledger, complete_document
from knowgate.metabolism.healing_probe import LedgerBackfillExecutor
from knowgate.metabolism.ledger import (
    InMemoryMetabolismLedger,
    PostgresMetabolismLedger,
)
from knowgate.metabolism.recorder import MetabolismLedgerRecorder

FIELDS = ("tier", "allowed_roles", "scope_labels")


# --- The rule ----------------------------------------------------------------------------------------------------------


def test_only_the_requested_fields_of_a_wider_access_are_taken() -> None:
    subsets = list(chain.from_iterable(combinations(FIELDS, size) for size in range(4)))
    for old, new in product((_envelope("t", access) for access in ACCESS), repeat=2):
        for requested in subsets:
            taken = recordable_access(old, new, requested)
            if not access_is_wider(old, new):
                assert taken == new
                continue
            assert all(getattr(taken, name) == getattr(new if name in requested else old, name) for name in type(old).model_fields)
        assert not access_is_wider(old, recordable_access(old, new)), "nothing was asked for, and it is wider"
    other_tenant = old.model_copy(update={"tenant_id": "other"})
    assert access_is_wider(old, other_tenant)


def test_the_rule_also_holds_without_a_database() -> None:
    """The in-memory ledger has no documents to read again, so it takes the one it is given."""
    from test_hub744_pr2_ledger_hooks_contract import _make_doc
    ledger = InMemoryMetabolismLedger("observe")
    recorder = MetabolismLedgerRecorder(ledger)
    doc = _make_doc(tenant_id="t", raw_content="text").model_copy(update=BASE | {"tier": KnowledgeTier.GROUP})
    recorder.record_saved(doc)
    wider = doc.model_copy(update={"allowed_roles": MORE_ROLES, "scope_labels": {}})
    recorder.sync_document(wider)
    assert len(ledger.list_events("t")) == 1
    recorder.sync_document(wider, requested=["allowed_roles"])
    access = ledger.list_events("t")[-1].access
    assert (access.allowed_roles, access.scope_labels) == (tuple(MORE_ROLES), (("env", "prod"),))


# --- What a person is about to confirm ---------------------------------------------------------------------------------


def test_pg_the_preview_names_what_got_wider_and_shows_no_access(
    stage: Stage, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    wider, mixed, narrower, same, burned = (stage.memo() for _ in range(5))
    new, unknown = stage.memo(stage.unrecorded, tier="company"), stage.memo(stage.unrecorded, source_type="upload", tier="company")
    stage.out_of_band(wider, tier="company")
    stage.out_of_band(mixed, allowed_roles=["dev"], scope_labels={})
    stage.out_of_band(narrower, allowed_roles=["dev"])
    stage.box.demote(burned, "quarantine")
    stage.out_of_band(burned, tier="company")  # what a batch demoted is not confirmed by this command
    monkeypatch.setattr(cli, "PostgresKnowledgeRepository", lambda *_, **__: PostgresKnowledgeRepository(stage.box.pg.dsn))
    cfg = Settings(_env_file=None, knowgate_storage_backend="postgres", metabolism_mode="observe")

    def run(*options: str) -> str:
        assert cli.main(["metabolism", "ledger-sync", "--tenant-id", stage.box.tenant, *options], cfg) == 0
        out = capsys.readouterr().out
        assert not [word for word in (CANARY, "company", "group", "prod", '"dev"', "owner") if word in out]
        return out

    events = stage.box.events()
    preview = json.loads(run("--json"))
    flags = {item["document_id"]: item["access_is_wider"] for item in preview["items"]}
    assert flags == {wider: True, mixed: True} | dict.fromkeys((narrower, same, burned, new, unknown), False)
    assert (preview["access_is_wider_count"], preview["recordable_count"]) == (2, 4)
    text = run()
    marked = [line.split()[0] for line in text.splitlines() if line.endswith(WARNING)]
    assert sorted(marked) == sorted(f"{document_id}" for document_id in (wider, mixed)) and "2건(access_is_wider)" in text
    assert stage.box.events() == events

    applied = json.loads(run("--apply", "--json"))
    assert (applied["access_is_wider_count"], applied["recorded_count"]) == (2, 4)
    assert stage.record(wider).access == stage.access(wider) and stage.record(mixed).access == stage.access(mixed)
    assert json.loads(run("--json"))["access_is_wider_count"] == 0 and WARNING not in run()


# --- While it waits for the ledger -------------------------------------------------------------------------------------


def test_pg_a_value_that_nobody_asked_for_is_not_taken_for_the_request(stage: Stage) -> None:
    """The request made it personal. Before that is recorded, SQL opens it to everybody."""
    document_id = stage.memo()
    updated = stage.box.repo.patch_document(UUID(document_id), DocumentPatchRequest(tier="personal"))
    stage.out_of_band(document_id, tier="company")
    before = stage.record(document_id).access
    stage.box.recorder.sync_document(updated, requested=["tier"])
    assert stage.record(document_id).access == before
    stage.held_back(document_id)


def _record_later(stage: Stage, later: _Later, number: int) -> None:
    name, args, options = later.calls[number]
    getattr(stage.box.recorder, name)(*args, **options)


@pytest.mark.parametrize("source", ["mcp_memory", "upload"])
def test_pg_the_first_record_does_not_take_what_got_wider_since_the_save(stage: Stage, source: str) -> None:
    """The ledger has nothing to compare it with, but the caller knows what it saved."""
    later = _Later()
    document_id = stage.memo(stage.service(later), source_type=source)
    saved = stage.access(document_id)
    stage.out_of_band(document_id, tier="company")
    _record_later(stage, later, 0)
    assert stage.record(document_id).access == saved
    stage.held_back(document_id)
    assert stage.alarms() == {document_id: WARNING}


def test_pg_the_first_record_takes_what_got_narrower_since_the_save(stage: Stage) -> None:
    later = _Later()
    document_id = stage.memo(stage.service(later))
    stage.out_of_band(document_id, allowed_roles=["dev"])
    _record_later(stage, later, 0)
    assert stage.record(document_id).access == stage.access(document_id)
    assert stage.warnings() == [] and stage.alarms() == {}


@pytest.mark.parametrize("order", [(0, 1), (1, 0)], ids=["save first", "request first"])
@pytest.mark.parametrize("asked", [{"tier": "company"}, {"tier": "personal"}, {"allowed_roles": MORE_ROLES, "scope_labels": {}}], ids=str)
def test_pg_a_request_between_a_save_and_its_first_record_leaves_no_alarm(
    stage: Stage, asked: dict[str, Any], order: tuple[int, int],
) -> None:
    later = _Later()
    document_id = stage.memo(stage.service(later))
    stage.patch(document_id, stage.service(later), **asked)
    for number in order:
        _record_later(stage, later, number)
    assert stage.record(document_id).access == stage.access(document_id)
    assert stage.alarms() == {}


def test_pg_a_document_that_is_gone_is_not_brought_back(stage: Stage) -> None:
    document_id = stage.memo()
    read_before = stage.box.doc(document_id)
    stage.patch(document_id, status="archived")
    assert stage.svc.purge_archived_documents(stage.box.tenant, "w")["documents"] == 1
    events = stage.box.events()
    for late in (stage.box.recorder.sync_document, stage.box.recorder.record_verified, stage.box.recorder.record_saved):
        late(read_before)
    with pytest.raises(MetabolismForbiddenTransition, match="document_not_found"):
        complete_document(stage.box.repo, stage.box.ledger, tenant_id=stage.box.tenant, document_id=document_id)
    assert stage.box.events() == events and stage.warnings() == []


def test_pg_a_completion_is_refused_if_the_document_goes_while_it_waits(stage: Stage, monkeypatch: pytest.MonkeyPatch) -> None:
    document_id = stage.memo()
    events = stage.box.events()
    monkeypatch.setattr(ledger_module._PostgresRows, "current", lambda *_: None)
    with pytest.raises(MetabolismForbiddenTransition, match="document_not_found"):
        complete_document(stage.box.repo, stage.box.ledger, tenant_id=stage.box.tenant, document_id=document_id)
    assert stage.box.events() == events


@pytest.mark.parametrize("action", [MetabolismAction.DEMOTE_QUARANTINE, MetabolismAction.COMPOST])
def test_pg_a_document_that_was_demoted_meanwhile_gets_no_event(stage: Stage, action: MetabolismAction) -> None:
    """The events of a composted document do not say so. Only the document does."""
    document_id = stage.memo()
    read_before = stage.box.doc(document_id)
    _batch(stage, document_id, action, stage.access(document_id) if action is MetabolismAction.COMPOST else None)()
    events = stage.box.events()
    for late in (stage.box.recorder.sync_document, stage.box.recorder.record_verified, stage.box.recorder.retire_for_purge):
        late(read_before)
    assert stage.box.events() == events and stage.warnings() == []


def test_pg_a_purge_records_the_retirement_although_the_document_was_restored(stage: Stage) -> None:
    """It may be archived again before the delete. Without the retirement a rebuild could bring it back."""
    document_id = stage.memo()
    stage.patch(document_id, status="archived")
    read_before = stage.box.doc(document_id)
    stage.patch(document_id, status="active")
    stage.box.recorder.retire_for_purge(read_before)
    assert stage.record(document_id).retired
    stage.svc.sync_ledger(UUID(document_id))  # what the purge does with a document that it did not delete
    assert not stage.record(document_id).retired and stage.alarms() == {}


def test_pg_a_broken_ledger_does_not_stop_a_save(stage: Stage, monkeypatch: pytest.MonkeyPatch) -> None:
    document_id = stage.file()
    events = stage.box.events()

    def broken(*_: Any) -> None:
        raise RuntimeError(f"{CANARY} company")

    monkeypatch.setattr(ledger_module._PostgresRows, "current", broken)
    assert stage.sync().unchanged == 1
    stage.patch(document_id, tier="company")
    assert stage.svc.verify_document(UUID(document_id)) is not None
    assert stage.access(document_id).tier == "company" and stage.box.events() == events
    assert len(stage.warnings()) == 3


# --- An approved batch -------------------------------------------------------------------------------------------------


def test_pg_a_batch_warns_about_the_access_that_it_did_not_record(stage: Stage) -> None:
    wider, same = stage.memo(), stage.memo()
    stage.out_of_band(wider, tier="company")
    for document_id in (wider, same):
        _batch(stage, document_id, MetabolismAction.DEMOTE_QUARANTINE)()
    stage.held_back(wider)


def test_pg_one_source_that_got_wider_stops_the_summary_of_all(stage: Stage) -> None:
    ids = [stage.memo() for _ in range(3)]
    ledger_access = stage.record(ids[0]).access
    stage.out_of_band(ids[1], allowed_roles=MORE_ROLES)
    applier = PostgresMetabolismApplier(stage.box.repo, stage.box.ledger, mode="propose", connector=stage.svc.connector, embedder=stage.svc.embedder)

    def compost(access: Any) -> None:
        proposals = [_make_proposal(stage.box.doc(i), stage.record(i).content_fingerprint, MetabolismAction.COMPOST) for i in ids]
        spec = CompostPromotionSpec(proposal_id=proposals[0].proposal_id, title="Lesson", summary=CompostSummary(
            summary_lines=("one lesson",), source_document_ids=tuple(ids), access=access))
        applier.apply_batch(proposals, _make_approval(tuple(p.proposal_id for p in proposals), tenant_id=stage.box.tenant),
                            tenant_id=stage.box.tenant, owner_id="owner-1", now=NOW, compost_promotions={spec.proposal_id: spec})

    everything = stage.box.everything()
    for access in (stage.access(ids[1]), ledger_access):
        with pytest.raises(AclViolationError):
            compost(access)
    assert stage.box.everything() == everything
    stage.out_of_band(ids[1], allowed_roles=BASE["allowed_roles"])
    compost(ledger_access)
    assert stage.warnings() == []


# --- Cost, connections and locks ---------------------------------------------------------------------------------------


def test_pg_a_sync_reads_only_the_events_of_the_document(stage: Stage, monkeypatch: pytest.MonkeyPatch) -> None:
    document_id = stage.file()
    read, asked = ledger_module._PostgresRows.events, []
    monkeypatch.setattr(ledger_module._PostgresRows, "events", lambda rows, name: asked.append(name) or read(rows, name))
    stage.sync()
    assert asked == [document_id]


def test_pg_every_path_works_with_one_connection_and_leaves_no_deadlock(stage: Stage) -> None:
    """Requests, syncs, confirmations, repairs, batches and purges of the same documents at once. A lock that is taken in
    another order ends in a deadlock error, and a second connection in a pool of one in a timeout."""
    box, tenant = stage.box, stage.box.tenant
    file_id, ids = stage.file(), [stage.memo() for _ in range(4)]
    doomed = [stage.memo() for _ in range(4)]
    for document_id in ids:
        stage.box.change(document_id, age=HOUR)
    until = time.monotonic() + 4

    def repeat(step: Any) -> int:
        done = 0
        with PostgresKnowledgeRepository(box.pg.dsn, pool_max_size=1) as repo:
            ledger = PostgresMetabolismLedger(repo, "observe")
            svc = stage.service(MetabolismLedgerRecorder(ledger), repo)
            while time.monotonic() < until:
                step(repo, ledger, svc, done)
                done += 1
        return done

    def request(repo: Any, ledger: Any, svc: Any, n: int) -> None:
        tier = ("company", "group", "personal")[n % 3]
        svc.patch_document(UUID(ids[n % 4]), DocumentPatchRequest(tier=tier, allowed_roles=MORE_ROLES if n % 2 else ["dev"]))

    def verify(repo: Any, ledger: Any, svc: Any, n: int) -> None:
        svc.verify_document(UUID(ids[-n % 4]))
        svc.patch_document(UUID(ids[n % 4]), DocumentPatchRequest(tags=[str(n)]))
        stage.sync(svc)

    def confirm(repo: Any, ledger: Any, svc: Any, n: int) -> None:
        backfill_ledger(repo, ledger, tenant_id=tenant, apply=True)
        complete_document(repo, ledger, tenant_id=tenant, document_id=ids[n % 4])

    def heal(repo: Any, ledger: Any, svc: Any, n: int) -> None:
        box.change(ids[n % 4], age=HOUR)
        try:
            LedgerBackfillExecutor(repo, mode="observe").execute(tenant, ids[n % 4])
        except TargetChangedError:
            pass

    def batch(repo: Any, ledger: Any, svc: Any, n: int) -> None:
        _batch(stage, file_id, MetabolismAction.DEMOTE_QUARANTINE)()()
        if n < len(doomed):
            svc.patch_document(UUID(doomed[n]), DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
        svc.purge_archived_documents(tenant, "w")

    with ThreadPoolExecutor(5) as pool:
        runs = [pool.submit(repeat, step) for step in (request, verify, confirm, heal, batch)]
        assert all(run.result(30) for run in runs)
    failures = [record.getMessage() for record in stage.caplog.records if "Ledger write failed" in record.getMessage()]
    assert failures == []
    for document_id in ids:
        assert stage.record(document_id).access == stage.access(document_id)
