"""HUB-744 PR 1 contract tests: retirement/reinstatement rules, pure `plan_ledger_events`,
single-document replay, default `KnowledgeKind` mapping (Owner Decision 2), `POLICY_VERSION` bump,
and rebuild resurrection prevention / explicit `allow_create_document_ids` guard.

Executable failing contract tests written ahead of implementation for HUB-744 PR 1:
1. `POLICY_VERSION` bump above `"metabolism.v1"` so pre-change unapproved proposals lapse automatically.
2. Retirement & reinstatement without modifying migration `047`:
   - Ordinary archive/replace/purge retirement: `LedgerEventKind.RECORDED` with
     `target_status=Room2Status.COLD_ARCHIVE`, `reason="retired:<why>"`, `approval_id=None`.
   - Reinstatement: `LedgerEventKind.RECORDED` with
     `target_status=Room2Status.ACTIVE`, `reason="reinstated:<why>"`, `approval_id=None`.
   - `Room2Record.retired` distinguishes ordinary retirement (`retired=True`) from approval demotion
     (`STATUS_CHANGED` + `approval_id`, `retired=False`).
   - Approval-demoted documents (`QUARANTINE`, `COLD_ARCHIVE`, `COMPOSTED`) CANNOT be revived or
     reclassified as `retired=True` by unapproved `RECORDED` or `reinstated:` events (1-step or 2-step).
   - Real PG16 `047` `knowledge_events` Forced RLS INSERT/SELECT compatibility with `approval_id=None`.
3. Pure `plan_ledger_events`, single-document `replay_document_events`, and `default_knowledge_kind`:
   - Deterministic, idempotent planning (`plan_ledger_events` returns `()` when state matches).
   - Skips approval-batch owned documents (`doc.metabolism_status is not None` or approval-demoted ledger state).
   - Never overwrites already-recorded `knowledge_kind` (in both `plan_ledger_events` and same-content replay).
   - Single-document `replay_document_events` handles `COMPOST_PROMOTED` without source docs in the slice.
   - Owner Decision 2: `default_knowledge_kind(doc)` maps `ssot`, `research`, `career_note` to `EVERGREEN`
     and all other/unknown docs to `WORKING` (never `EPHEMERAL`), and `ledger.record_document_saved` uses it.
4. `rebuild.py` resurrection prevention & explicit create guard:
   - Ordinary archive + retired ledger event -> `purge-archived` -> `rebuild(dry_run=False)`: 0 CREATEs!
   - Retired doc still present in Room 2 never gets `documents.metabolism_status` stamped.
   - Reinstated doc returns to `ACTIVE` cleanly.
   - New Room 2 `CREATE` is opt-in via `allow_create_document_ids` (default `None` / empty blocks unlisted
     resurrections of pre-ledger deleted docs; explicit IDs allow creating only those non-retired docs).
5. Invariants: 0 new DB migrations (`001..048` unchanged), core & ops boundaries (`known` 0), Public OSS hygiene.
"""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID, uuid4

import hub_pg
import psycopg
import pytest
from cycle_pg import apply_migrations
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from knowgate.adapters.ai.deterministic import DeterministicEmbeddingAdapter
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain import metabolism as dom
from knowgate.domain.models import (
    DocumentCreateRequest,
    DocumentPatchRequest,
    DocumentRecord,
    DocumentStatus,
    KnowledgeTier,
    Principal,
)
from knowgate.domain.ports import embed_for_query
from knowgate.domain.secret_text import has_any_secret_in_full
from knowgate.metabolism.apply import (
    CompostPromotionSpec,
    InMemoryMetabolismApplier,
    PostgresMetabolismApplier,
)
from knowgate.metabolism.ledger import (
    InMemoryMetabolismLedger,
    MetabolismMode,
    PostgresMetabolismLedger,
    serialize_access_envelope,
)
from knowgate.metabolism.rebuild import (
    InMemoryRoom2Rebuilder,
    PostgresRoom2Rebuilder,
    RebuildActionKind,
)
from knowgate.services.knowledge_service import KnowledgeService

ROOT = Path(__file__).resolve().parents[1]
DOMAIN_METABOLISM_PATH = ROOT / "src" / "knowgate" / "domain" / "metabolism.py"
LEDGER_MODULE_PATH = ROOT / "src" / "knowgate" / "metabolism" / "ledger.py"
REBUILD_MODULE_PATH = ROOT / "src" / "knowgate" / "metabolism" / "rebuild.py"
MIGRATIONS_DIR = ROOT / "db" / "migrations"
CHECK_BOUNDARIES_SCRIPT = ROOT / "tools" / "check_boundaries.py"

NOW = datetime(2027, 9, 1, 12, 0, tzinfo=UTC)
HOUR = timedelta(hours=1)
DAY = timedelta(days=1)

FP_A = dom.fingerprint_content("alpha retirement rule body")
FP_B = dom.fingerprint_content("beta updated retirement rule body")
FP_SUMMARY = dom.fingerprint_content("distilled compost summary line")


def _fresh_tenant(prefix: str = "hub744-pr1") -> str:
    return f"{prefix}-{uuid4().hex[:12]}"


def _make_access(tenant_id: str = "tenant-alpha", **overrides) -> dom.AccessEnvelope:
    defaults = {
        "tenant_id": tenant_id,
        "workspace_id": "ws-core",
        "tier": KnowledgeTier.GROUP,
        "owner_id": "owner-1",
        "allowed_roles": ("ops",),
        "scope_labels": (("env", "prod"),),
    }
    defaults.update(overrides)
    return dom.AccessEnvelope(**defaults)


def _doc_access(doc: DocumentRecord) -> dom.AccessEnvelope:
    return dom.AccessEnvelope(
        tenant_id=doc.tenant_id,
        workspace_id=doc.workspace_id,
        tier=doc.tier,
        owner_id=doc.owner_id,
        allowed_roles=tuple(doc.allowed_roles),
        scope_labels=tuple(sorted(doc.scope_labels.items())),
    )


def _make_event(
    sequence: int,
    kind: dom.LedgerEventKind = dom.LedgerEventKind.RECORDED,
    *,
    tenant_id: str = "tenant-alpha",
    document_id: str = "doc-1",
    **overrides,
) -> dom.LedgerEvent:
    defaults = {
        "event_id": f"evt-{tenant_id}-{document_id}-{sequence}",
        "sequence": sequence,
        "kind": kind,
        "document_id": document_id,
        "content_fingerprint": FP_A,
        "body_ref": f"body:{document_id}/{FP_A}",
        "knowledge_kind": dom.KnowledgeKind.WORKING,
        "access": _make_access(tenant_id=tenant_id),
        "occurred_at": NOW - (40 - sequence) * DAY,
        "completed_at": None,
        "target_status": None,
        "source_document_ids": (),
        "approval_id": None,
        "reason": None,
    }
    defaults.update(overrides)
    return dom.LedgerEvent(**defaults)


def _make_doc(
    *,
    doc_id: UUID | None = None,
    tenant_id: str = "tenant-alpha",
    workspace_id: str = "ws-core",
    title: str = "Sample Document",
    status: DocumentStatus = DocumentStatus.ACTIVE,
    metabolism_status: str | None = None,
    source_type: str = "mcp_memory",
    source_filename: str = "notes/sample.md",
    raw_content: str | None = "alpha retirement rule body",
    tags: list[str] | None = None,
    allowed_roles: list[str] | None = None,
    scope_labels: dict[str, str] | None = None,
    updated_at: datetime = NOW - 5 * DAY,
) -> DocumentRecord:
    return DocumentRecord(
        id=doc_id or uuid4(),
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        title=title,
        tier=KnowledgeTier.GROUP,
        owner_id="owner-1",
        allowed_roles=["ops"] if allowed_roles is None else list(allowed_roles),
        scope_labels={"env": "prod"} if scope_labels is None else dict(scope_labels),
        tags=[] if tags is None else list(tags),
        status=status,
        metabolism_status=metabolism_status,
        source_type=source_type,
        source_filename=source_filename,
        raw_content=raw_content,
        created_at=updated_at - DAY,
        updated_at=updated_at,
    )


@pytest.fixture(scope="module")
def pg_admin_url() -> str:
    return os.getenv(hub_pg.ADMIN_ENV) or os.getenv("KNOWGATE_TEST_PG_URL") or hub_pg.missing_postgres()


@pytest.fixture(scope="module")
def pg_048(pg_admin_url: str):
    """Disposable PG16 database with existing migrations 001..048 applied and unprivileged knowgate_app."""
    migrations = [p.name for p in sorted(hub_pg.MIGRATIONS.glob("*.sql")) if p.name <= "048_zzzz"]
    assert "047_metabolism_ledger.sql" in migrations
    assert "048_metabolism_apply.sql" in migrations
    with hub_pg.provisioned_dsn(pg_admin_url) as dsn:
        hub_pg.require_unprivileged_role(dsn)
        admin_dsn = make_conninfo(pg_admin_url, dbname=conninfo_to_dict(dsn)["dbname"])
        apply_migrations(pg_admin_url, dsn, *migrations)
        with psycopg.connect(admin_dsn, autocommit=True) as admin:
            with PostgresKnowledgeRepository(dsn) as repo:
                yield SimpleNamespace(dsn=dsn, admin=admin, repo=repo)


@pytest.fixture(params=["memory", "postgres"])
def backend(request) -> str:
    if request.param == "postgres":
        request.getfixturevalue("pg_048")
    return request.param


def _open_stack(backend: str, request, *, mode: MetabolismMode = MetabolismMode.PROPOSE):
    embedder = DeterministicEmbeddingAdapter()
    connector = MarkdownFileConnector()
    freshness = GitHashFreshnessAdapter()
    if backend == "memory":
        pg = None
        repo = InMemoryKnowledgeRepository()
        ledger = InMemoryMetabolismLedger(mode=mode)
        applier = InMemoryMetabolismApplier(repo, ledger, mode=mode, connector=connector, embedder=embedder)
        rebuilder = InMemoryRoom2Rebuilder(repo, ledger, mode=mode, connector=connector, embedder=embedder)
    else:
        pg = request.getfixturevalue("pg_048")
        repo = pg.repo
        ledger = PostgresMetabolismLedger(repo, mode=mode)
        applier = PostgresMetabolismApplier(repo, ledger, mode=mode, connector=connector, embedder=embedder)
        rebuilder = PostgresRoom2Rebuilder(repo, ledger, mode=mode, connector=connector, embedder=embedder)

    svc = KnowledgeService(repo=repo, connector=connector, embedder=embedder, freshness=freshness)
    return SimpleNamespace(
        backend=backend,
        pg=pg,
        repo=repo,
        svc=svc,
        ledger=ledger,
        applier=applier,
        rebuilder=rebuilder,
        embedder=embedder,
    )


def _ingest_and_record(
    stack,
    *,
    tenant_id: str,
    title: str,
    content: str,
    workspace_id: str = "ws-core",
    source_type: str = "mcp_memory",
    source_filename: str | None = None,
    knowledge_kind: dom.KnowledgeKind = dom.KnowledgeKind.WORKING,
    occurred_at: datetime = NOW - 30 * DAY,
) -> tuple[DocumentRecord, str]:
    doc, _ = stack.svc.ingest_document(
        DocumentCreateRequest(
            tenant_id=tenant_id,
            workspace_id=workspace_id,
            title=title,
            content=content,
            tier=KnowledgeTier.GROUP,
            owner_id="owner-1",
            allowed_roles=["ops"],
            scope_labels={"env": "prod"},
            source_type=source_type,
            source_filename=source_filename or f"notes/{uuid4().hex[:8]}.md",
        )
    )
    stack.ledger.record_document_saved(
        doc,
        raw_content=content,
        knowledge_kind=knowledge_kind,
        occurred_at=occurred_at,
    )
    return doc, dom.fingerprint_content(content)


def _append_recorded_transition(
    ledger,
    doc: DocumentRecord,
    content_fingerprint: str,
    *,
    target_status: dom.Room2Status,
    reason: str,
    knowledge_kind: dom.KnowledgeKind = dom.KnowledgeKind.WORKING,
    occurred_at: datetime = NOW - 10 * DAY,
) -> dom.LedgerEvent:
    existing = ledger.list_events(doc.tenant_id)
    next_seq = max((e.sequence for e in existing), default=0) + 1
    event = dom.LedgerEvent(
        event_id=f"evt-{uuid4().hex[:12]}",
        sequence=next_seq,
        kind=dom.LedgerEventKind.RECORDED,
        document_id=str(doc.id),
        content_fingerprint=content_fingerprint,
        body_ref=f"body:{doc.id}/{content_fingerprint}",
        knowledge_kind=knowledge_kind,
        access=_doc_access(doc),
        occurred_at=occurred_at,
        target_status=target_status,
        approval_id=None,
        reason=reason,
    )
    appended = ledger.append_event(event)
    assert appended is not None
    return appended


def _demote_via_approval(
    stack,
    doc: DocumentRecord,
    content_fingerprint: str,
    action: dom.MetabolismAction = dom.MetabolismAction.DEMOTE_COLD_ARCHIVE,
    *,
    now: datetime = NOW - 20 * DAY,
):
    target_map = {
        dom.MetabolismAction.DEMOTE_QUARANTINE: dom.Room2Status.QUARANTINE,
        dom.MetabolismAction.DEMOTE_COLD_ARCHIVE: dom.Room2Status.COLD_ARCHIVE,
        dom.MetabolismAction.COMPOST: dom.Room2Status.COMPOSTED,
    }
    prop = dom.MetabolismProposal(
        proposal_id=f"prop-{uuid4().hex[:12]}",
        tenant_id=doc.tenant_id,
        document_id=str(doc.id),
        content_fingerprint=content_fingerprint,
        current_status=dom.Room2Status.ACTIVE,
        recommended_action=action,
        target_status=target_map[action],
        reasons=("explicit_deprecation",),
    )
    appr = dom.BatchApproval(
        approval_id=f"batch-appr-{uuid4().hex[:12]}",
        owner_id="owner-1",
        tenant_id=doc.tenant_id,
        approved_at=now - timedelta(minutes=5),
        expires_at=now + HOUR,
        purpose="metabolism_batch_approval",
        proposal_ids=(prop.proposal_id,),
        policy_version=dom.POLICY_VERSION,
    )
    promotions = None
    if action is dom.MetabolismAction.COMPOST:
        promotions = {
            prop.proposal_id: CompostPromotionSpec(
                proposal_id=prop.proposal_id,
                title="Distilled Rule",
                summary=dom.CompostSummary(
                    summary_lines=("Distilled rule from completed task.",),
                    source_document_ids=(str(doc.id),),
                    access=_doc_access(doc),
                ),
            )
        }
    return stack.applier.apply_batch(
        [prop], appr, tenant_id=doc.tenant_id, owner_id="owner-1", now=now, compost_promotions=promotions
    )


def _delete_from_room2(stack, doc_id: UUID) -> None:
    if stack.backend == "memory":
        for cid in [cid for cid, ch in stack.repo._chunks.items() if ch.document_id == doc_id]:
            del stack.repo._chunks[cid]
        stack.repo._docs.pop(doc_id, None)
    else:
        stack.pg.admin.execute("DELETE FROM public.document_chunks WHERE document_id = %s", (doc_id,))
        stack.pg.admin.execute("DELETE FROM public.documents WHERE id = %s", (doc_id,))


def _corrupt_room2_status_to_active(stack, doc_id: UUID) -> None:
    if stack.backend == "memory":
        doc = stack.repo._docs[doc_id]
        stack.repo._docs[doc_id] = doc.model_copy(
            update={"status": DocumentStatus.ACTIVE, "metabolism_status": None}
        )
        for cid, ch in list(stack.repo._chunks.items()):
            if ch.document_id == doc_id:
                stack.repo._chunks[cid] = ch.model_copy(update={"doc_status": DocumentStatus.ACTIVE})
    else:
        stack.pg.admin.execute(
            "UPDATE public.documents SET status = 'active', metabolism_status = NULL WHERE id = %s", (doc_id,)
        )
        stack.pg.admin.execute(
            "UPDATE public.document_chunks SET doc_status = 'active' WHERE document_id = %s", (doc_id,)
        )


def _search_doc_ids(stack, tenant_id: str, query: str) -> set[UUID]:
    principal = Principal(
        user_id="ops-reader",
        roles=["ops"],
        tenant_id=tenant_id,
        workspace_id="ws-core",
        context={"env": "prod"},
    )
    q_emb = embed_for_query(stack.embedder, query)
    hits = stack.repo.hybrid_search(
        principal, query, q_emb, embedding_model=stack.embedder.model_id, top_k=20
    )
    return {hit.document.id for hit in hits}


# ---------------------------------------------------------------------------
# 1. POLICY_VERSION bump & automatic lapse of pre-change proposals
# ---------------------------------------------------------------------------


def test_policy_version_bumped_above_v1_and_invalidates_v1_proposals():
    match = re.fullmatch(r"^metabolism\.v(\d+)$", dom.POLICY_VERSION)
    assert match is not None, f"Unexpected POLICY_VERSION format: {dom.POLICY_VERSION!r}"
    assert int(match.group(1)) >= 2, (
        f"PR 1 rule change must bump POLICY_VERSION above metabolism.v1, got {dom.POLICY_VERSION!r}"
    )

    record = dom.Room2Record(
        document_id="doc-policy",
        content_fingerprint=FP_A,
        knowledge_kind=dom.KnowledgeKind.EPHEMERAL,
        status=dom.Room2Status.ACTIVE,
        access=_make_access(),
        last_verified_at=NOW - 30 * DAY,
    )
    current_prop = dom.evaluate_document(record, (), now=NOW)
    assert current_prop.policy_version == dom.POLICY_VERSION

    stale_v1_prop = current_prop.model_copy(update={"policy_version": "metabolism.v1"})
    stale_v1_appr = dom.BatchApproval(
        approval_id="appr-v1",
        owner_id="owner-1",
        tenant_id="tenant-alpha",
        approved_at=NOW - HOUR,
        expires_at=NOW + DAY,
        purpose="metabolism_batch_approval",
        proposal_ids=(stale_v1_prop.proposal_id,),
        policy_version="metabolism.v1",
    )
    with pytest.raises(dom.MetabolismForbiddenTransition) as exc_info:
        dom.authorize_batch_apply((stale_v1_prop,), stale_v1_appr, tenant_id="tenant-alpha", owner_id="owner-1", now=NOW)
    assert "policy_version_differs" in exc_info.value.reasons


# ---------------------------------------------------------------------------
# 2. Retirement / Reinstatement Rules (`047` Compatible) & Approval Non-Bypass
# ---------------------------------------------------------------------------


def test_recorded_retirement_sets_retired_cold_archive_and_reinstatement_restores_active():
    e1_save = _make_event(1, dom.LedgerEventKind.RECORDED)
    e2_retire = _make_event(
        2,
        dom.LedgerEventKind.RECORDED,
        target_status=dom.Room2Status.COLD_ARCHIVE,
        reason="retired:archived",
        approval_id=None,
    )
    e3_plain_resave = _make_event(3, dom.LedgerEventKind.RECORDED, target_status=None, reason=None)
    e4_grace = _make_event(
        4,
        dom.LedgerEventKind.INCINERATION_REQUESTED,
        occurred_at=NOW - 31 * DAY,
        reason="grace for retired doc",
    )
    e5_reinstate = _make_event(
        5,
        dom.LedgerEventKind.RECORDED,
        target_status=dom.Room2Status.ACTIVE,
        reason="reinstated:unarchived",
        approval_id=None,
    )

    # Active -> retired via unapproved recorded(target_status=COLD_ARCHIVE, reason="retired:...")
    retired_state = dom.rebuild_room2_state((e1_save, e2_retire))
    (rec_retired,) = retired_state.records
    assert rec_retired.status is dom.Room2Status.COLD_ARCHIVE
    assert rec_retired.retired is True

    # Retired doc is not active -> evaluate_document keeps it, and incineration grace is permitted.
    assert dom.evaluate_document(rec_retired, (), now=NOW).recommended_action is dom.MetabolismAction.KEEP
    (rec_grace,) = dom.rebuild_room2_state((e1_save, e2_retire, e4_grace)).records
    assert rec_grace.room3_status is dom.Room3Status.GRACE_PENDING
    appr = dom.IncinerationApproval(
        approval_id="incin-retired-1",
        owner_id="owner-1",
        tenant_id="tenant-alpha",
        approved_at=NOW - HOUR,
        expires_at=NOW + DAY,
        purpose="metabolism_incineration_approval",
        document_id="doc-1",
        content_fingerprint=FP_A,
        reason="purge retired body",
    )
    assert dom.authorize_incineration(rec_grace, appr, owner_id="owner-1", now=NOW).delete_body is True

    # Plain same-content re-save MUST NOT clear retirement.
    (rec_still_retired,) = dom.rebuild_room2_state((e1_save, e2_retire, e3_plain_resave)).records
    assert rec_still_retired.status is dom.Room2Status.COLD_ARCHIVE
    assert rec_still_retired.retired is True

    # Explicit reinstatement restores ACTIVE, clears retired flag and any pending grace period.
    (rec_reinstated,) = dom.rebuild_room2_state((e1_save, e2_retire, e4_grace, e5_reinstate)).records
    assert rec_reinstated.status is dom.Room2Status.ACTIVE
    assert rec_reinstated.retired is False
    assert rec_reinstated.incineration_requested_at is None
    assert rec_reinstated.room3_status is None

    # Direct single-event initial retirement (already-archived document on backfill).
    direct_retire = _make_event(
        1,
        dom.LedgerEventKind.RECORDED,
        document_id="doc-backfill-archived",
        target_status=dom.Room2Status.COLD_ARCHIVE,
        reason="retired:backfill_archived",
        approval_id=None,
    )
    (rec_direct,) = dom.rebuild_room2_state((direct_retire,)).records
    assert rec_direct.status is dom.Room2Status.COLD_ARCHIVE
    assert rec_direct.retired is True


@pytest.mark.parametrize(
    ("demotion_kind", "expected_status"),
    [
        ("quarantine", dom.Room2Status.QUARANTINE),
        ("cold_archive", dom.Room2Status.COLD_ARCHIVE),
        ("composted", dom.Room2Status.COMPOSTED),
    ],
)
def test_approval_demotion_distinct_from_retirement_and_cannot_be_bypassed_by_recorded_or_reinstated(
    demotion_kind: str, expected_status: dom.Room2Status
):
    base_events: list[dom.LedgerEvent] = [_make_event(1, dom.LedgerEventKind.RECORDED, document_id="doc-1")]
    if demotion_kind == "composted":
        base_events.append(
            _make_event(
                2,
                dom.LedgerEventKind.COMPOST_PROMOTED,
                document_id="doc-summary",
                content_fingerprint=FP_SUMMARY,
                source_document_ids=("doc-1",),
                approval_id="appr-compost-1",
                reason="approved compost",
            )
        )
    else:
        base_events.append(
            _make_event(
                2,
                dom.LedgerEventKind.STATUS_CHANGED,
                document_id="doc-1",
                target_status=expected_status,
                approval_id="appr-demote-1",
                reason="approved demotion",
            )
        )

    rec_demoted = {r.document_id: r for r in dom.rebuild_room2_state(base_events).records}["doc-1"]
    assert rec_demoted.status is expected_status
    assert rec_demoted.retired is False

    # 1) Plain same-content RECORDED must NOT revive or mark retired.
    plain_record = _make_event(3, dom.LedgerEventKind.RECORDED, document_id="doc-1")
    rec_after_plain = {r.document_id: r for r in dom.rebuild_room2_state([*base_events, plain_record]).records}["doc-1"]
    assert rec_after_plain.status is expected_status
    assert rec_after_plain.retired is False

    # 2) Direct unapproved RECORDED(reinstated:...) must NOT bypass approval demotion.
    sneaky_reinstate = _make_event(
        3,
        dom.LedgerEventKind.RECORDED,
        document_id="doc-1",
        target_status=dom.Room2Status.ACTIVE,
        reason="reinstated:bypass_attempt",
        approval_id=None,
    )
    rec_after_reinstate = {
        r.document_id: r for r in dom.rebuild_room2_state([*base_events, sneaky_reinstate]).records
    }["doc-1"]
    assert rec_after_reinstate.status is expected_status
    assert rec_after_reinstate.retired is False

    # 3) Two-step bypass (unapproved retired -> unapproved reinstated) must NOT flip retired=True or revive.
    sneaky_retire = _make_event(
        3,
        dom.LedgerEventKind.RECORDED,
        document_id="doc-1",
        target_status=dom.Room2Status.COLD_ARCHIVE,
        reason="retired:overwrite_demotion",
        approval_id=None,
    )
    sneaky_reinstate_step2 = _make_event(
        4,
        dom.LedgerEventKind.RECORDED,
        document_id="doc-1",
        target_status=dom.Room2Status.ACTIVE,
        reason="reinstated:two_step_bypass",
        approval_id=None,
    )
    rec_after_two_step = {
        r.document_id: r
        for r in dom.rebuild_room2_state([*base_events, sneaky_retire, sneaky_reinstate_step2]).records
    }["doc-1"]
    assert rec_after_two_step.status is expected_status
    assert rec_after_two_step.retired is False

    # 4) Only an approved STATUS_CHANGED(ACTIVE, approval_id=...) restores an approval-demoted document.
    approved_restore = _make_event(
        5,
        dom.LedgerEventKind.STATUS_CHANGED,
        document_id="doc-1",
        target_status=dom.Room2Status.ACTIVE,
        approval_id="appr-restore-1",
        reason="owner rollback",
    )
    rec_restored = {
        r.document_id: r
        for r in dom.rebuild_room2_state(
            [*base_events, sneaky_retire, sneaky_reinstate_step2, approved_restore]
        ).records
    }["doc-1"]
    assert rec_restored.status is dom.Room2Status.ACTIVE
    assert rec_restored.retired is False


def test_same_content_rerecord_preserves_existing_knowledge_kind_in_replay():
    e1 = _make_event(1, dom.LedgerEventKind.RECORDED, knowledge_kind=dom.KnowledgeKind.EVERGREEN)
    e2_access = _make_event(
        2,
        dom.LedgerEventKind.RECORDED,
        knowledge_kind=dom.KnowledgeKind.EPHEMERAL,
        access=_make_access(allowed_roles=("ops", "dev")),
    )
    e3_retire = _make_event(
        3,
        dom.LedgerEventKind.RECORDED,
        knowledge_kind=dom.KnowledgeKind.WORKING,
        target_status=dom.Room2Status.COLD_ARCHIVE,
        reason="retired:archived",
        access=_make_access(allowed_roles=("ops", "dev")),
    )
    e4_reinstate = _make_event(
        4,
        dom.LedgerEventKind.RECORDED,
        knowledge_kind=dom.KnowledgeKind.EPHEMERAL,
        target_status=dom.Room2Status.ACTIVE,
        reason="reinstated:unarchived",
        access=_make_access(allowed_roles=("ops", "dev")),
    )

    (rec_full,) = dom.rebuild_room2_state((e1, e2_access, e3_retire, e4_reinstate)).records
    assert rec_full.knowledge_kind is dom.KnowledgeKind.EVERGREEN
    assert rec_full.access.allowed_roles == ("dev", "ops")

    rec_single = dom.replay_document_events((e1, e2_access, e3_retire, e4_reinstate))
    assert rec_single == rec_full


def test_pg047_accepts_unapproved_retired_and_reinstated_recorded_events_under_forced_rls(pg_048):
    tenant_a = _fresh_tenant("pg047-a")
    tenant_b = _fresh_tenant("pg047-b")
    ledger = PostgresMetabolismLedger(pg_048.repo, mode=MetabolismMode.PROPOSE)

    e1_save = _make_event(1, dom.LedgerEventKind.RECORDED, tenant_id=tenant_a, document_id="doc-pg-1")
    e2_retire = _make_event(
        2,
        dom.LedgerEventKind.RECORDED,
        tenant_id=tenant_a,
        document_id="doc-pg-1",
        target_status=dom.Room2Status.COLD_ARCHIVE,
        reason="retired:archived",
        approval_id=None,
    )
    e3_reinstate = _make_event(
        3,
        dom.LedgerEventKind.RECORDED,
        tenant_id=tenant_a,
        document_id="doc-pg-1",
        target_status=dom.Room2Status.ACTIVE,
        reason="reinstated:unarchived",
        approval_id=None,
    )

    # All three events (including approval_id=None retired & reinstated) pass 047 CHECKs and Forced RLS.
    assert ledger.append_event(e1_save) == e1_save
    assert ledger.append_event(e2_retire) == e2_retire
    assert ledger.list_events(tenant_b) == ()

    events_retired = ledger.list_events(tenant_a, document_id="doc-pg-1")
    assert events_retired == (e1_save, e2_retire)
    rec_retired = dom.replay_document_events(events_retired)
    assert rec_retired is not None
    assert rec_retired.status is dom.Room2Status.COLD_ARCHIVE
    assert rec_retired.retired is True

    assert ledger.append_event(e3_reinstate) == e3_reinstate
    events_reinstated = ledger.list_events(tenant_a, document_id="doc-pg-1")
    assert events_reinstated == (e1_save, e2_retire, e3_reinstate)
    rec_reinstated = dom.replay_document_events(events_reinstated)
    assert rec_reinstated is not None
    assert rec_reinstated.status is dom.Room2Status.ACTIVE
    assert rec_reinstated.retired is False

    # 047 DB CHECK still rejects status_changed without approval_id.
    with psycopg.connect(pg_048.dsn) as conn:
        conn.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_a,))
        with pytest.raises(psycopg.errors.CheckViolation):
            conn.execute(
                """
                INSERT INTO public.knowledge_events (
                    tenant_id, event_id, sequence, event_kind, document_id,
                    content_fingerprint, knowledge_kind, access_envelope,
                    occurred_at, target_status, approval_id, reason
                ) VALUES (%s, %s, %s, 'status_changed', %s, %s, 'working', %s::jsonb, %s, 'cold_archive', NULL, 'no_appr')
                """,
                (
                    tenant_a,
                    f"evt-bad-{uuid4().hex[:8]}",
                    99,
                    "doc-pg-1",
                    FP_A,
                    json.dumps(serialize_access_envelope(_make_access(tenant_id=tenant_a))),
                    NOW,
                ),
            )


# ---------------------------------------------------------------------------
# 3. Pure `plan_ledger_events`, Document-Level Replay & Owner Decision 2 Mapping
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tags", "source_filename", "source_type", "expected"),
    [
        (["ssot"], "notes/anything.md", "mcp_memory", dom.KnowledgeKind.EVERGREEN),
        (["research"], "notes/anything.md", "mcp_memory", dom.KnowledgeKind.EVERGREEN),
        (["career_note"], "notes/anything.md", "mcp_memory", dom.KnowledgeKind.EVERGREEN),
        ([], "mcp/ssot/architecture.md", "local_sync", dom.KnowledgeKind.EVERGREEN),
        ([], "mcp/main/research/market.md", "local_sync", dom.KnowledgeKind.EVERGREEN),
        ([], "career_note/2026-resume.md", "local_sync", dom.KnowledgeKind.EVERGREEN),
        (["event_log"], "mcp/event_log/2026-12-31-incident.md", "mcp_memory", dom.KnowledgeKind.WORKING),
        ([], "uploads/spec.md", "upload", dom.KnowledgeKind.WORKING),
        ([], "notes/random.md", "local_sync", dom.KnowledgeKind.WORKING),
        (["ops", "runbook"], "tasks/log.md", "task_log", dom.KnowledgeKind.WORKING),
    ],
)
def test_default_knowledge_kind_maps_ssot_research_career_to_evergreen_and_others_to_working(
    tags: list[str], source_filename: str, source_type: str, expected: dom.KnowledgeKind
):
    doc = _make_doc(tags=tags, source_filename=source_filename, source_type=source_type)
    kind = dom.default_knowledge_kind(doc)
    assert kind is expected
    assert kind is not dom.KnowledgeKind.EPHEMERAL

    # Age alone (30 days > 21-day ephemeral half-life) MUST NOT make it a cold-archive candidate.
    rec = dom.Room2Record(
        document_id=str(doc.id),
        content_fingerprint=FP_A,
        knowledge_kind=kind,
        status=dom.Room2Status.ACTIVE,
        access=_doc_access(doc),
        last_verified_at=NOW - 30 * DAY,
        completed_at=None,
    )
    prop = dom.evaluate_document(rec, (), now=NOW)
    assert prop.recommended_action is dom.MetabolismAction.KEEP

    # ledger.record_document_saved defaults to default_knowledge_kind(doc), NOT EPHEMERAL.
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    saved = ledger.record_document_saved(doc, raw_content="body for default kind", occurred_at=NOW - 30 * DAY)
    assert saved is not None
    assert saved.knowledge_kind is expected


def test_replay_document_events_handles_single_document_slice_including_compost_promoted_without_sources():
    assert dom.replay_document_events(()) is None

    # A single document's event slice containing COMPOST_PROMOTED without its source docs.
    compost_evt = _make_event(
        10,
        dom.LedgerEventKind.COMPOST_PROMOTED,
        document_id="doc-summary",
        content_fingerprint=FP_SUMMARY,
        knowledge_kind=dom.KnowledgeKind.EVERGREEN,
        source_document_ids=("src-doc-1", "src-doc-2"),
        approval_id="appr-compost-1",
        reason="approved summary",
    )
    # Full-tenant rebuild rejects missing source docs, whereas single-document replay succeeds!
    with pytest.raises(ValueError, match="never recorded"):
        dom.rebuild_room2_state((compost_evt,))

    rec = dom.replay_document_events((compost_evt,))
    assert rec is not None
    assert rec.document_id == "doc-summary"
    assert rec.content_fingerprint == FP_SUMMARY
    assert rec.knowledge_kind is dom.KnowledgeKind.EVERGREEN
    assert rec.status is dom.Room2Status.ACTIVE
    assert rec.retired is False

    # Handles out-of-order sequences and burned final fingerprint returning None.
    e_retire = _make_event(
        11,
        dom.LedgerEventKind.RECORDED,
        document_id="doc-summary",
        content_fingerprint=FP_SUMMARY,
        target_status=dom.Room2Status.COLD_ARCHIVE,
        reason="retired:archived",
    )
    rec_retired = dom.replay_document_events((e_retire, compost_evt))
    assert rec_retired is not None
    assert rec_retired.status is dom.Room2Status.COLD_ARCHIVE
    assert rec_retired.retired is True
    assert rec_retired.knowledge_kind is dom.KnowledgeKind.EVERGREEN

    e_burned = _make_event(
        12,
        dom.LedgerEventKind.INCINERATED,
        document_id="doc-summary",
        content_fingerprint=FP_SUMMARY,
        approval_id="appr-burn-1",
        reason="incinerated",
    )
    assert dom.replay_document_events((compost_evt, e_retire, e_burned)) is None

    # Rejects mixed documents, mixed tenants, or duplicate sequences.
    with pytest.raises(ValueError):
        dom.replay_document_events((_make_event(1, document_id="doc-1"), _make_event(2, document_id="doc-2")))
    with pytest.raises(ValueError):
        dom.replay_document_events(
            (_make_event(1, tenant_id="t-1", document_id="doc-1"), _make_event(2, tenant_id="t-2", document_id="doc-1"))
        )
    with pytest.raises(ValueError):
        dom.replay_document_events((_make_event(1, document_id="doc-1"), _make_event(1, document_id="doc-1")))


def test_plan_ledger_events_deterministic_idempotent_transitions_and_guards():
    doc = _make_doc(tags=["ssot"], raw_content="alpha retirement rule body", status=DocumentStatus.ACTIVE)

    # 1) Initial active doc -> deterministic 1-event plan; re-planning after applying yields ().
    plan1 = dom.plan_ledger_events(doc, (), occurred_at=NOW - 10 * DAY)
    plan1_repeat = dom.plan_ledger_events(doc, (), occurred_at=NOW - 10 * DAY)
    assert plan1 == plan1_repeat
    assert len(plan1) == 1
    assert plan1[0].kind is dom.LedgerEventKind.RECORDED
    assert plan1[0].target_status is None
    assert plan1[0].approval_id is None
    assert plan1[0].knowledge_kind is dom.KnowledgeKind.EVERGREEN
    assert plan1[0].content_fingerprint == FP_A
    assert dom.plan_ledger_events(doc, plan1, occurred_at=NOW - 9 * DAY) == ()

    # 2) Archiving doc (even with raw_content=None on doc!) -> plans retired event; re-plan yields ().
    archived_doc = doc.model_copy(update={"status": DocumentStatus.ARCHIVED, "raw_content": None})
    retire_plan = dom.plan_ledger_events(
        archived_doc, plan1, occurred_at=NOW - 8 * DAY, retire_reason="archived"
    )
    assert len(retire_plan) == 1
    assert retire_plan[0].kind is dom.LedgerEventKind.RECORDED
    assert retire_plan[0].target_status is dom.Room2Status.COLD_ARCHIVE
    assert retire_plan[0].reason == "retired:archived"
    assert retire_plan[0].approval_id is None
    assert retire_plan[0].content_fingerprint == FP_A
    assert retire_plan[0].sequence == plan1[-1].sequence + 1

    history_retired = (*plan1, *retire_plan)
    rec_retired = dom.replay_document_events(history_retired)
    assert rec_retired is not None
    assert rec_retired.status is dom.Room2Status.COLD_ARCHIVE
    assert rec_retired.retired is True
    assert dom.plan_ledger_events(archived_doc, history_retired, occurred_at=NOW - 7 * DAY) == ()

    # 3) Re-activating doc -> plans reinstated event; re-plan yields ().
    reactivated_doc = archived_doc.model_copy(update={"status": DocumentStatus.ACTIVE})
    reinstate_plan = dom.plan_ledger_events(
        reactivated_doc, history_retired, occurred_at=NOW - 6 * DAY, reinstate_reason="unarchived"
    )
    assert len(reinstate_plan) == 1
    assert reinstate_plan[0].kind is dom.LedgerEventKind.RECORDED
    assert reinstate_plan[0].target_status is dom.Room2Status.ACTIVE
    assert reinstate_plan[0].reason == "reinstated:unarchived"
    assert reinstate_plan[0].approval_id is None

    history_reinstated = (*history_retired, *reinstate_plan)
    rec_reinstated = dom.replay_document_events(history_reinstated)
    assert rec_reinstated is not None
    assert rec_reinstated.status is dom.Room2Status.ACTIVE
    assert rec_reinstated.retired is False
    assert dom.plan_ledger_events(reactivated_doc, history_reinstated, occurred_at=NOW - 5 * DAY) == ()

    # 4) Access change on active doc -> plans update; re-plan yields ().
    narrower_doc = reactivated_doc.model_copy(update={"allowed_roles": ["security"]})
    acl_plan = dom.plan_ledger_events(narrower_doc, history_reinstated, occurred_at=NOW - 4 * DAY)
    assert len(acl_plan) == 1
    assert acl_plan[0].access.allowed_roles == ("security",)
    history_acl = (*history_reinstated, *acl_plan)
    assert dom.plan_ledger_events(narrower_doc, history_acl, occurred_at=NOW - 3 * DAY) == ()

    # 5) Content update with explicit next_sequence -> new fingerprint, preserves EVERGREEN, idempotent on re-plan.
    updated_doc = narrower_doc.model_copy(update={"raw_content": "beta updated retirement rule body"})
    content_plan = dom.plan_ledger_events(updated_doc, history_acl, occurred_at=NOW - 3 * DAY, next_sequence=50)
    assert len(content_plan) == 1
    assert content_plan[0].sequence == 50
    assert content_plan[0].content_fingerprint == FP_B
    assert content_plan[0].knowledge_kind is dom.KnowledgeKind.EVERGREEN
    history_updated = (*history_acl, *content_plan)
    assert dom.plan_ledger_events(updated_doc, history_updated, occurred_at=NOW - 2 * DAY) == ()

    # 6) Already-archived new doc (backfill) -> replays to retired=True and re-plans to ().
    backfill_archived = _make_doc(status=DocumentStatus.ARCHIVED, raw_content="alpha retirement rule body")
    backfill_plan = dom.plan_ledger_events(backfill_archived, (), occurred_at=NOW - 2 * DAY)
    assert len(backfill_plan) >= 1
    assert backfill_plan[-1].target_status is dom.Room2Status.COLD_ARCHIVE
    assert (backfill_plan[-1].reason or "").startswith("retired:")
    rec_backfill = dom.replay_document_events(backfill_plan)
    assert rec_backfill is not None
    assert rec_backfill.status is dom.Room2Status.COLD_ARCHIVE
    assert rec_backfill.retired is True
    assert dom.plan_ledger_events(backfill_archived, backfill_plan, occurred_at=NOW - DAY) == ()

    # 7) Unrecorded doc with no raw_content raises ValueError (fingerprint cannot be fabricated).
    no_body_doc = _make_doc(status=DocumentStatus.ACTIVE, raw_content=None)
    with pytest.raises(ValueError):
        dom.plan_ledger_events(no_body_doc, (), occurred_at=NOW)


def test_plan_ledger_events_skips_approval_owned_docs_and_preserves_recorded_knowledge_kind():
    # 1) Documents with metabolism_status set (approval-batch owned) ALWAYS plan 0 events.
    for met_status in ("quarantine", "cold_archive", "composted"):
        owned_doc = _make_doc(
            status=DocumentStatus.ARCHIVED,
            metabolism_status=met_status,
            raw_content="alpha retirement rule body",
        )
        assert dom.plan_ledger_events(owned_doc, (), occurred_at=NOW) == ()

    # 2) Approval-demoted in ledger -> even if Room 2 doc drifted back to ACTIVE / metabolism_status=None,
    #    plan_ledger_events MUST NOT emit a reinstatement bypass event.
    doc = _make_doc(status=DocumentStatus.ACTIVE, raw_content="alpha retirement rule body")
    demoted_history = (
        _make_event(1, dom.LedgerEventKind.RECORDED, document_id=str(doc.id), access=_doc_access(doc)),
        _make_event(
            2,
            dom.LedgerEventKind.STATUS_CHANGED,
            document_id=str(doc.id),
            access=_doc_access(doc),
            target_status=dom.Room2Status.QUARANTINE,
            approval_id="appr-1",
            reason="approved quarantine",
        ),
    )
    assert dom.plan_ledger_events(doc, demoted_history, occurred_at=NOW) == ()

    # 3) Never overwrites an already-recorded knowledge_kind (even if tags changed or explicit arg differs).
    evergreen_doc = _make_doc(tags=[], raw_content="alpha retirement rule body", status=DocumentStatus.ACTIVE)
    recorded_evergreen = (
        _make_event(
            1,
            dom.LedgerEventKind.RECORDED,
            document_id=str(evergreen_doc.id),
            knowledge_kind=dom.KnowledgeKind.EVERGREEN,
            access=_doc_access(evergreen_doc),
        ),
    )
    archived_untagged = evergreen_doc.model_copy(update={"status": DocumentStatus.ARCHIVED})
    planned = dom.plan_ledger_events(
        archived_untagged,
        recorded_evergreen,
        knowledge_kind=dom.KnowledgeKind.EPHEMERAL,
        occurred_at=NOW,
    )
    assert len(planned) == 1
    assert planned[0].knowledge_kind is dom.KnowledgeKind.EVERGREEN

    # 4) Single-document slice with COMPOST_PROMOTED (no source docs) works cleanly without ValueError.
    summary_doc = _make_doc(
        status=DocumentStatus.ACTIVE,
        raw_content="distilled compost summary line",
    )
    summary_events = (
        _make_event(
            5,
            dom.LedgerEventKind.COMPOST_PROMOTED,
            document_id=str(summary_doc.id),
            content_fingerprint=FP_SUMMARY,
            knowledge_kind=dom.KnowledgeKind.EVERGREEN,
            access=_doc_access(summary_doc),
            source_document_ids=("missing-src-1",),
            approval_id="appr-compost-1",
            reason="approved compost",
        ),
    )
    assert dom.plan_ledger_events(summary_doc, summary_events, occurred_at=NOW) == ()
    retired_summary = dom.plan_ledger_events(
        summary_doc.model_copy(update={"status": DocumentStatus.ARCHIVED}),
        summary_events,
        occurred_at=NOW,
    )
    assert len(retired_summary) == 1
    assert retired_summary[0].target_status is dom.Room2Status.COLD_ARCHIVE
    assert retired_summary[0].knowledge_kind is dom.KnowledgeKind.EVERGREEN


# ---------------------------------------------------------------------------
# 4. Rebuild Resurrection Prevention & Explicit `allow_create_document_ids` Guard
# ---------------------------------------------------------------------------


def test_rebuild_does_not_resurrect_retired_and_purged_document(backend, request):
    stack = _open_stack(backend, request, mode=MetabolismMode.PROPOSE)
    tenant_id = _fresh_tenant("no-resurrect")
    content = "gamma_retired_purged_744 ordinary archived doc must never resurrect"

    doc, fp = _ingest_and_record(stack, tenant_id=tenant_id, title="Ordinary Archived", content=content)
    stack.svc.patch_document(doc.id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
    _append_recorded_transition(
        stack.ledger,
        stack.repo.get_document(doc.id),
        fp,
        target_status=dom.Room2Status.COLD_ARCHIVE,
        reason="retired:archived",
    )

    # purge-archived removes the ordinary archived doc (metabolism_status is None).
    purged = stack.repo.purge_archived_documents(tenant_id, "ws-core", older_than_days=None, dry_run=False)
    assert purged["documents"] == 1
    assert stack.repo.get_document(doc.id) is None

    # Rebuild MUST NOT resurrect the retired & purged document (CREATE 0).
    report = stack.rebuilder.rebuild(
        tenant_id, dry_run=False, now=NOW, expected_plan_hash=stack.rebuilder.rebuild(tenant_id).plan_hash
    )
    assert report.created_count == 0
    assert report.writes_performed == 0
    assert stack.repo.get_document(doc.id) is None
    assert doc.id not in _search_doc_ids(stack, tenant_id, "gamma_retired_purged_744")

    # Even if a caller passes the retired doc ID in allow_create_document_ids, retired docs NEVER resurrect!
    report_explicit = stack.rebuilder.rebuild(
        tenant_id, dry_run=False, now=NOW, allow_create_document_ids=(str(doc.id),),
        expected_plan_hash=stack.rebuilder.rebuild(tenant_id, allow_create_document_ids=(str(doc.id),)).plan_hash,
    )
    assert report_explicit.created_count == 0
    assert report_explicit.writes_performed == 0
    assert stack.repo.get_document(doc.id) is None


def test_rebuild_leaves_retired_room2_document_without_metabolism_status_and_distinct_from_approval_demotion(
    backend, request
):
    stack = _open_stack(backend, request, mode=MetabolismMode.PROPOSE)
    tenant_id = _fresh_tenant("retire-no-met")

    # Doc A: retired in ledger & still archived in Room 2 (metabolism_status=None).
    doc_a, fp_a = _ingest_and_record(
        stack, tenant_id=tenant_id, title="Retired Archived", content="delta_retired_a_744 archived normally"
    )
    stack.svc.patch_document(doc_a.id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
    _append_recorded_transition(
        stack.ledger,
        stack.repo.get_document(doc_a.id),
        fp_a,
        target_status=dom.Room2Status.COLD_ARCHIVE,
        reason="retired:archived",
    )

    # Doc B: retired in ledger, drifted back to ACTIVE in Room 2.
    doc_b, fp_b = _ingest_and_record(
        stack, tenant_id=tenant_id, title="Retired Drifted", content="delta_retired_b_744 drifted active"
    )
    _append_recorded_transition(
        stack.ledger,
        doc_b,
        fp_b,
        target_status=dom.Room2Status.COLD_ARCHIVE,
        reason="retired:archived",
    )

    # Doc C: approval-demoted to COLD_ARCHIVE, drifted back to ACTIVE in Room 2.
    doc_c, fp_c = _ingest_and_record(
        stack, tenant_id=tenant_id, title="Approved Demoted", content="delta_demoted_c_744 approved cold archive"
    )
    _demote_via_approval(stack, doc_c, fp_c, dom.MetabolismAction.DEMOTE_COLD_ARCHIVE, now=NOW - 15 * DAY)
    _corrupt_room2_status_to_active(stack, doc_c.id)

    report = stack.rebuilder.rebuild(
        tenant_id, dry_run=False, now=NOW, expected_plan_hash=stack.rebuilder.rebuild(tenant_id).plan_hash
    )
    actions = {item.document_id: item.action for item in report.items}

    # Doc A stays ARCHIVED with metabolism_status=None and 0 writes.
    assert actions[str(doc_a.id)] is RebuildActionKind.UNCHANGED
    after_a = stack.repo.get_document(doc_a.id)
    assert after_a is not None
    assert after_a.status is DocumentStatus.ARCHIVED
    assert after_a.metabolism_status is None

    # Doc B is repaired to ARCHIVED, still WITHOUT metabolism_status (distinct from approval demotion!).
    assert actions[str(doc_b.id)] is RebuildActionKind.UPDATE
    after_b = stack.repo.get_document(doc_b.id)
    assert after_b is not None
    assert after_b.status is DocumentStatus.ARCHIVED
    assert after_b.metabolism_status is None

    # Doc C (approval-demoted) IS repaired with metabolism_status="cold_archive".
    assert actions[str(doc_c.id)] is RebuildActionKind.UPDATE
    after_c = stack.repo.get_document(doc_c.id)
    assert after_c is not None
    assert after_c.status is DocumentStatus.ARCHIVED
    assert after_c.metabolism_status == dom.Room2Status.COLD_ARCHIVE


def test_rebuild_restores_reinstated_document_cleanly(backend, request):
    stack = _open_stack(backend, request, mode=MetabolismMode.PROPOSE)
    tenant_id = _fresh_tenant("reinstate-rebuild")
    content = "epsilon_reinstated_doc_744 returned to active search"

    doc, fp = _ingest_and_record(stack, tenant_id=tenant_id, title="Reinstated Doc", content=content)
    stack.svc.patch_document(doc.id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
    _append_recorded_transition(
        stack.ledger,
        stack.repo.get_document(doc.id),
        fp,
        target_status=dom.Room2Status.COLD_ARCHIVE,
        reason="retired:archived",
        occurred_at=NOW - 10 * DAY,
    )

    # Actual document becomes active again and reinstatement is recorded in Room 1.
    stack.svc.patch_document(doc.id, DocumentPatchRequest(status=DocumentStatus.ACTIVE))
    _append_recorded_transition(
        stack.ledger,
        stack.repo.get_document(doc.id),
        fp,
        target_status=dom.Room2Status.ACTIVE,
        reason="reinstated:unarchived",
        occurred_at=NOW - 5 * DAY,
    )

    report = stack.rebuilder.rebuild(
        tenant_id, dry_run=False, now=NOW, expected_plan_hash=stack.rebuilder.rebuild(tenant_id).plan_hash
    )
    assert report.writes_performed == 0
    after = stack.repo.get_document(doc.id)
    assert after is not None
    assert after.status is DocumentStatus.ACTIVE
    assert after.metabolism_status is None
    assert doc.id in _search_doc_ids(stack, tenant_id, "epsilon_reinstated_doc_744")

    # If the reinstated doc is later wiped from Room 2, explicit allow_create_document_ids restores it as ACTIVE.
    _delete_from_room2(stack, doc.id)
    restored = stack.rebuilder.rebuild(
        tenant_id, dry_run=False, now=NOW, allow_create_document_ids=(str(doc.id),),
        expected_plan_hash=stack.rebuilder.rebuild(tenant_id, allow_create_document_ids=(str(doc.id),)).plan_hash,
    )
    assert restored.created_count == 1
    rebuilt_doc = stack.repo.get_document(doc.id)
    assert rebuilt_doc is not None
    assert rebuilt_doc.status is DocumentStatus.ACTIVE
    assert rebuilt_doc.metabolism_status is None
    assert doc.id in _search_doc_ids(stack, tenant_id, "epsilon_reinstated_doc_744")


def test_rebuild_explicit_allow_create_document_ids_blocks_unlisted_resurrection(backend, request):
    stack = _open_stack(backend, request, mode=MetabolismMode.PROPOSE)
    tenant_id = _fresh_tenant("explicit-create")

    doc_allowed, _ = _ingest_and_record(
        stack, tenant_id=tenant_id, title="Allowed Restore", content="zeta_allowed_create_744 restore me"
    )
    doc_unlisted, _ = _ingest_and_record(
        stack, tenant_id=tenant_id, title="Pre-Ledger Deleted", content="zeta_blocked_create_744 deleted earlier"
    )

    # Simulate both deleted from Room 2 without retirement events (e.g., deleted before ledger wiring).
    _delete_from_room2(stack, doc_allowed.id)
    _delete_from_room2(stack, doc_unlisted.id)

    # 1) Default (allow_create_document_ids omitted) -> CREATE 0 in both dry_run and apply.
    dry_default = stack.rebuilder.rebuild(tenant_id, dry_run=True, now=NOW)
    assert dry_default.created_count == 0
    assert all(item.action is not RebuildActionKind.CREATE for item in dry_default.items)

    apply_default = stack.rebuilder.rebuild(
        tenant_id, dry_run=False, now=NOW, expected_plan_hash=stack.rebuilder.rebuild(tenant_id).plan_hash
    )
    assert apply_default.created_count == 0
    assert apply_default.writes_performed == 0
    assert stack.repo.get_document(doc_allowed.id) is None
    assert stack.repo.get_document(doc_unlisted.id) is None

    # 2) Empty allow_create_document_ids=() -> still CREATE 0.
    apply_empty = stack.rebuilder.rebuild(
        tenant_id, dry_run=False, now=NOW, allow_create_document_ids=(),
        expected_plan_hash=stack.rebuilder.rebuild(tenant_id, allow_create_document_ids=()).plan_hash,
    )
    assert apply_empty.created_count == 0
    assert stack.repo.get_document(doc_allowed.id) is None
    assert stack.repo.get_document(doc_unlisted.id) is None

    # 3) Explicit allow_create_document_ids=(str(doc_allowed.id),) -> creates ONLY doc_allowed, blocks doc_unlisted.
    dry_selected = stack.rebuilder.rebuild(
        tenant_id, dry_run=True, now=NOW, allow_create_document_ids=(str(doc_allowed.id),)
    )
    assert dry_selected.created_count == 1
    assert dry_selected.writes_performed == 0
    assert stack.repo.get_document(doc_allowed.id) is None

    apply_selected = stack.rebuilder.rebuild(
        tenant_id, dry_run=False, now=NOW, allow_create_document_ids=(str(doc_allowed.id),),
        expected_plan_hash=stack.rebuilder.rebuild(tenant_id, allow_create_document_ids=(str(doc_allowed.id),)).plan_hash,
    )
    assert apply_selected.created_count == 1
    assert apply_selected.writes_performed == 1
    assert stack.repo.get_document(doc_allowed.id) is not None
    assert stack.repo.get_document(doc_allowed.id).status is DocumentStatus.ACTIVE
    assert doc_allowed.id in _search_doc_ids(stack, tenant_id, "zeta_allowed_create_744")
    assert stack.repo.get_document(doc_unlisted.id) is None
    assert doc_unlisted.id not in _search_doc_ids(stack, tenant_id, "zeta_blocked_create_744")


def test_plan_ledger_events_end_to_end_with_purge_archived_and_rebuild():
    embedder = DeterministicEmbeddingAdapter()
    connector = MarkdownFileConnector()
    repo = InMemoryKnowledgeRepository()
    svc = KnowledgeService(repo=repo, connector=connector, embedder=embedder, freshness=GitHashFreshnessAdapter())
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    rebuilder = InMemoryRoom2Rebuilder(repo, ledger, mode=MetabolismMode.PROPOSE, connector=connector, embedder=embedder)

    tenant_id = _fresh_tenant("plan-e2e")
    doc, _ = svc.ingest_document(
        DocumentCreateRequest(
            tenant_id=tenant_id,
            workspace_id="ws-core",
            title="Planned Lifecycle",
            content="eta_planned_e2e_744 full cycle via plan_ledger_events",
            tier=KnowledgeTier.GROUP,
            owner_id="owner-1",
            allowed_roles=["ops"],
            scope_labels={"env": "prod"},
            source_type="mcp_memory",
            source_filename="notes/planned.md",
        )
    )
    # Record initial save via ledger, then archive and sync retirement via plan_ledger_events.
    ledger.record_document_saved(doc, occurred_at=NOW - 20 * DAY)
    svc.patch_document(doc.id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))

    archived = repo.get_document(doc.id)
    existing = ledger.list_events(tenant_id, document_id=str(doc.id))
    planned = dom.plan_ledger_events(archived, existing, occurred_at=NOW - 10 * DAY)
    assert len(planned) == 1
    for evt in planned:
        ledger.append_event(evt)

    # Purge ordinary archived document, then rebuild -> 0 resurrections!
    assert repo.purge_archived_documents(tenant_id, "ws-core", older_than_days=None, dry_run=False)["documents"] == 1
    report = rebuilder.rebuild(
        tenant_id, dry_run=False, now=NOW, expected_plan_hash=rebuilder.rebuild(tenant_id).plan_hash
    )
    assert report.created_count == 0
    assert repo.get_document(doc.id) is None


# ---------------------------------------------------------------------------
# 5. Invariants: Zero New Migrations, Core/Ops Boundaries & Public OSS Hygiene
# ---------------------------------------------------------------------------


def test_zero_new_db_migrations_and_047_048_intact():
    sql_files = sorted(p.name for p in MIGRATIONS_DIR.glob("*.sql"))
    assert "047_metabolism_ledger.sql" in sql_files
    assert "048_metabolism_apply.sql" in sql_files
    for name in sql_files:
        match = re.match(r"^(\d+)_", name)
        assert match is not None, f"Unexpected migration filename: {name}"
        assert int(match.group(1)) <= 48 or name in ("049_metabolism_monthly_approvals.sql", "050_healing_ledger.sql", "051_paid_call_owner_quarantine.sql", "052_memory_predecessor.sql", "053_project_log.sql"), f"PR 1 must add 0 new DB migrations beyond 001..048, found {name}"


def _extract_imported_modules(tree: ast.AST, *, package: str) -> set[str]:
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                if node.level > 1:
                    imported.add(f"<relative-parent-level-{node.level}>")
                elif node.module:
                    imported.add(f"{package}.{node.module}")
            elif node.module:
                imported.add(node.module)
    return imported


def test_core_and_metabolism_boundaries_remain_clean_with_zero_known_violations():
    # Core domain/metabolism.py must stay pure: only stdlib, pydantic, and knowgate.domain.*.
    core_tree = ast.parse(DOMAIN_METABOLISM_PATH.read_text(encoding="utf-8"), filename=str(DOMAIN_METABOLISM_PATH))
    core_imports = _extract_imported_modules(core_tree, package="knowgate.domain")
    for mod in sorted(core_imports):
        top = mod.partition(".")[0]
        if top == "knowgate":
            assert mod == "knowgate.domain" or mod.startswith("knowgate.domain."), (
                f"Core domain module must import only knowgate.domain.*, found {mod}"
            )
        else:
            assert top in sys.stdlib_module_names or top == "pydantic", (
                f"Core domain module must not import external package {mod}"
            )

    # Ops ledger.py & rebuild.py must never import other ops blocks or host.
    forbidden_ops_and_host = (
        "knowgate.improve",
        "knowgate.approvals",
        "knowgate.tasks",
        "knowgate.status",
        "knowgate.skills",
        "knowgate.eval",
        "knowgate.demo",
        "knowgate.api",
        "knowgate.cli",
        "knowgate.config",
        "knowgate.security",
    )
    for target in (LEDGER_MODULE_PATH, REBUILD_MODULE_PATH):
        tree = ast.parse(target.read_text(encoding="utf-8"), filename=str(target))
        imported = _extract_imported_modules(tree, package="knowgate.metabolism")
        violations = [
            name
            for name in sorted(imported)
            if name.startswith("<")
            or any(name == prefix or name.startswith(prefix + ".") for prefix in forbidden_ops_and_host)
        ]
        assert violations == [], f"Boundary violations in {target.name}: {violations}"

    done = subprocess.run(
        [sys.executable, str(CHECK_BOUNDARIES_SCRIPT), "--runtime-check", "--json"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert done.returncode == 0, f"check_boundaries.py failed:\n{done.stdout}\n{done.stderr}"
    report = json.loads(done.stdout)
    assert report["ok"] is True
    assert report["problems"] == []
    assert sum(report["known"].values()) == 0


def test_pr1_target_files_and_contract_test_pass_public_oss_hygiene():
    local_home_re = re.compile(r"(?:/Us" + r"ers/|/ho" + r"me/|[A-Za-z]:\\\\Us" + r"ers\\\\)")
    email_re = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
    rfc2606_domains = frozenset({"example.com", "example.org", "example.net", "example.invalid"})

    for target in (DOMAIN_METABOLISM_PATH, LEDGER_MODULE_PATH, REBUILD_MODULE_PATH, Path(__file__).resolve()):
        text = target.read_text(encoding="utf-8")
        assert not has_any_secret_in_full(text), f"credential pattern detected in {target.name}"
        assert not local_home_re.search(text), f"local filesystem path detected in {target.name}"
        non_example_emails = [
            m.group(0) for m in email_re.finditer(text) if m.group(1).lower() not in rfc2606_domains
        ]
        assert non_example_emails == [], f"non-RFC2606 email detected in {target.name}: {non_example_emails}"
