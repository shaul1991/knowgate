"""Wave 6 PR 8 contract tests: Room 3 grace-gated incineration (`knowgate.metabolism.purge`),
`purge-archived` protection for metabolism-demoted documents, and Room 1 -> Room 2 deterministic
rebuild (`knowgate.metabolism.rebuild`).

Executable failing contract tests written ahead of implementation for HUB-713 PR 8 (Owner Decision 4B):
1. Fail-Closed default OFF & OBSERVE guard (`KNOWGATE_METABOLISM_MODE`):
   - Default OFF performs 0 DB access and 0 writes for both `MetabolismPurgerPort` and `Room2RebuilderPort`.
   - OBSERVE refuses incineration requests/execution and `rebuild(dry_run=False)` with 0 writes, while
     allowing read-only `rebuild(dry_run=True)` and `list_tombstones`.
2. 30-day grace period (`INCINERATION_GRACE_DAYS = 30`) & `IncinerationApproval` enforcement (`purge.py`):
   - Refuses incineration before `GRACE_PENDING` or before full 30 UTC days elapse (0 ledger events added,
     0 `knowledge_bodies` deleted, 0 `documents` modified).
   - Refuses missing, expired, not-yet-valid, consumed, reused (`approval_id` replay), cross-tenant,
     wrong-owner, wrong-document, or wrong-fingerprint `IncinerationApproval` (0 mutations).
   - Refuses deletion of any document missing from Room 1 `knowledge_events`.
3. Approved incineration execution (content burned + bodyless tombstone preserved):
   - After 30-day grace + valid `IncinerationApproval`:
     (1) appends `INCINERATED` tombstone event (fingerprint, reason, incinerated_at, approval_id, `body_ref=None`)
     (2) deletes the row from `knowledge_bodies` (passing `047` DB incineration-gated DELETE RLS policy)
     (3) removes Room 2 `document_chunks` and `documents` row from active search
     (4) blocks re-storing the incinerated fingerprint body in the same tenant (including under a new `document_id`).
4. Existing `purge-archived` protection for demoted documents (Phase 1 Trap #3 & PR 7 handoff):
   - `purge_archived_documents` (memory, PG16, and CLI) never deletes documents with
     `metabolism_status IS NOT NULL` (`quarantine`, `cold_archive`, `composted`, or `GRACE_PENDING`),
     even when `updated_at` is older than 30 days or `--all-ages` is passed; plain archived docs
     (`metabolism_status IS NULL`) are purged as before.
5. Room 1 ledger -> Room 2 deterministic rebuild (`rebuild.py`):
   - Default `dry_run=True` returns a deterministic diff/plan report with 0 Room 2 writes.
   - `dry_run=False` reconstructs missing docs from non-incinerated `knowledge_bodies`, repairs Room 2
     status/ACL drift, skips missing-body docs (`local_sync`) without fabricating content, and permanently
     removes incinerated tombstones (including re-uploaded documents with a different `document_id` sharing
     the burned fingerprint).
   - Two consecutive rebuilds on the same ledger produce the exact same final Room 2 state (0 duplicate
     documents/chunks, 0 writes on the second pass).
   - Preserves cross-tenant isolation under Forced RLS (incinerating/rebuilding tenant A never affects
     identical content in tenant B).
6. Zero new DB migrations (`001..048` unchanged), `[blocks.metabolism]` boundaries (`known` 0), and
   Public OSS hygiene scoped to PR 8 files without false positives on pre-existing files.
"""

from __future__ import annotations

import ast
import importlib
import json
import os
import re
import subprocess
import sys
import tomllib
from collections.abc import Sequence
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
from knowgate.cli import main as cli_main
from knowgate.config import Settings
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
from knowgate.domain.secret_text import contains_secret, has_any_secret_in_full
from knowgate.metabolism.apply import (
    CompostPromotionSpec,
    InMemoryMetabolismApplier,
    PostgresMetabolismApplier,
)
from knowgate.metabolism.ledger import (
    InMemoryMetabolismLedger,
    KnowledgeBody,
    MetabolismMode,
    PostgresMetabolismLedger,
)
from knowgate.services.knowledge_service import KnowledgeService

ROOT = Path(__file__).resolve().parents[1]
PURGE_MODULE_NAME = "knowgate.metabolism.purge"
REBUILD_MODULE_NAME = "knowgate.metabolism.rebuild"
PURGE_MODULE_PATH = ROOT / "src" / "knowgate" / "metabolism" / "purge.py"
REBUILD_MODULE_PATH = ROOT / "src" / "knowgate" / "metabolism" / "rebuild.py"
MEMORY_REPO_PATH = ROOT / "src" / "knowgate" / "adapters" / "storage" / "memory_repo.py"
POSTGRES_REPO_PATH = ROOT / "src" / "knowgate" / "adapters" / "storage" / "postgres_repo.py"
MIGRATIONS_DIR = ROOT / "db" / "migrations"
BLOCKS_TOML_PATH = ROOT / "tools" / "boundaries" / "blocks.toml"
CHECK_BOUNDARIES_SCRIPT = ROOT / "tools" / "check_boundaries.py"

NOW = datetime(2027, 8, 1, 12, 0, tzinfo=UTC)
HOUR = timedelta(hours=1)
DAY = timedelta(days=1)


def _purge_mod():
    """Import target purge module inside tests so missing-module failures are FAILED, not fixture ERROR."""
    return importlib.import_module(PURGE_MODULE_NAME)


def _rebuild_mod():
    """Import target rebuild module inside tests so missing-module failures are FAILED, not fixture ERROR."""
    return importlib.import_module(REBUILD_MODULE_NAME)


def _fresh_tenant(prefix: str = "pr8") -> str:
    return f"{prefix}-{uuid4().hex[:12]}"


class FailOnTouchRepo:
    """Repository double that fails immediately if any DB connection or attribute is accessed when mode is OFF."""

    def open(self) -> None:
        raise AssertionError("DB repo.open() must not be called when KNOWGATE_METABOLISM_MODE is off")

    def _connect(self):
        raise AssertionError("DB repo._connect() must not be called when KNOWGATE_METABOLISM_MODE is off")

    def __getattr__(self, name: str):
        raise AssertionError(f"DB repo.{name} must not be accessed when KNOWGATE_METABOLISM_MODE is off")


@pytest.fixture(scope="module")
def pg_admin_url() -> str:
    return os.getenv(hub_pg.ADMIN_ENV) or os.getenv("KNOWGATE_TEST_PG_URL") or hub_pg.missing_postgres()


@pytest.fixture(scope="module")
def pg_048(pg_admin_url: str):
    """Disposable PG16 database with all existing migrations 001..048 applied."""
    migrations = [p.name for p in sorted(hub_pg.MIGRATIONS.glob("*.sql")) if p.name <= "048_zzzz"]
    assert "047_metabolism_ledger.sql" in migrations
    assert "048_metabolism_apply.sql" in migrations
    with hub_pg.provisioned_dsn(pg_admin_url) as dsn:
        admin_dsn = make_conninfo(pg_admin_url, dbname=conninfo_to_dict(dsn)["dbname"])
        apply_migrations(pg_admin_url, dsn, *migrations)
        with psycopg.connect(admin_dsn, autocommit=True) as admin:
            with PostgresKnowledgeRepository(dsn) as repo:
                yield SimpleNamespace(dsn=dsn, admin=admin, repo=repo, admin_url=pg_admin_url)


@pytest.fixture(params=["memory", "postgres"])
def backend(request) -> str:
    if request.param == "postgres":
        request.getfixturevalue("pg_048")
    return request.param


def _open_stack(
    backend: str,
    request,
    *,
    mode: MetabolismMode = MetabolismMode.PROPOSE,
    with_purge: bool = False,
    with_rebuild: bool = False,
):
    """Build matched (repo, svc, ledger, applier, [purger], [rebuilder], embedder) for memory or postgres."""
    embedder = DeterministicEmbeddingAdapter()
    connector = MarkdownFileConnector()
    freshness = GitHashFreshnessAdapter()
    purge_mod = _purge_mod() if with_purge else None
    rebuild_mod = _rebuild_mod() if with_rebuild else None

    if backend == "memory":
        pg = None
        repo = InMemoryKnowledgeRepository()
        ledger = InMemoryMetabolismLedger(mode=mode)
        applier = InMemoryMetabolismApplier(repo, ledger, mode=mode, connector=connector, embedder=embedder)
        purger = purge_mod.InMemoryMetabolismPurger(repo, ledger, mode=mode) if purge_mod else None
        rebuilder = (
            rebuild_mod.InMemoryRoom2Rebuilder(repo, ledger, mode=mode, connector=connector, embedder=embedder)
            if rebuild_mod
            else None
        )
    else:
        pg = request.getfixturevalue("pg_048")
        repo = pg.repo
        ledger = PostgresMetabolismLedger(repo, mode=mode)
        applier = PostgresMetabolismApplier(repo, ledger, mode=mode, connector=connector, embedder=embedder)
        purger = purge_mod.PostgresMetabolismPurger(repo, ledger, mode=mode) if purge_mod else None
        rebuilder = (
            rebuild_mod.PostgresRoom2Rebuilder(repo, ledger, mode=mode, connector=connector, embedder=embedder)
            if rebuild_mod
            else None
        )

    svc = KnowledgeService(repo=repo, connector=connector, embedder=embedder, freshness=freshness)
    return SimpleNamespace(
        backend=backend,
        pg=pg,
        repo=repo,
        svc=svc,
        ledger=ledger,
        applier=applier,
        purger=purger,
        rebuilder=rebuilder,
        embedder=embedder,
        connector=connector,
    )


def _ingest_and_record(
    stack,
    *,
    tenant_id: str,
    workspace_id: str = "ws-core",
    title: str,
    content: str,
    tier: KnowledgeTier = KnowledgeTier.GROUP,
    owner_id: str = "owner-1",
    allowed_roles: list[str] | None = None,
    scope_labels: dict[str, str] | None = None,
    source_type: str = "mcp_memory",
    source_filename: str | None = None,
    linked_repo: str | None = None,
    knowledge_kind: dom.KnowledgeKind = dom.KnowledgeKind.EPHEMERAL,
    occurred_at: datetime = NOW - 60 * DAY,
    record_in_ledger: bool = True,
) -> tuple[DocumentRecord, str]:
    roles = ["ops"] if allowed_roles is None else list(allowed_roles)
    labels = {"env": "prod", "region": "kr"} if scope_labels is None else dict(scope_labels)
    doc, _ = stack.svc.ingest_document(
        DocumentCreateRequest(
            tenant_id=tenant_id,
            workspace_id=workspace_id,
            title=title,
            content=content,
            tier=tier,
            owner_id=owner_id,
            allowed_roles=roles,
            scope_labels=labels,
            source_type=source_type,
            source_filename=source_filename or f"notes/{uuid4().hex[:8]}.md",
            linked_repo=linked_repo,
        )
    )
    if record_in_ledger:
        stack.ledger.record_document_saved(
            doc, raw_content=content, knowledge_kind=knowledge_kind, occurred_at=occurred_at
        )
    return doc, dom.fingerprint_content(content)


def _doc_access(doc: DocumentRecord) -> dom.AccessEnvelope:
    return dom.AccessEnvelope(
        tenant_id=doc.tenant_id,
        workspace_id=doc.workspace_id,
        tier=doc.tier,
        owner_id=doc.owner_id,
        allowed_roles=tuple(doc.allowed_roles),
        scope_labels=tuple(sorted(doc.scope_labels.items())),
    )


def _demote_doc(
    stack,
    doc: DocumentRecord,
    content_fingerprint: str,
    action: dom.MetabolismAction = dom.MetabolismAction.DEMOTE_COLD_ARCHIVE,
    *,
    owner_id: str = "owner-1",
    now: datetime = NOW - 45 * DAY,
    compost_title: str = "Distilled Summary",
    compost_lines: tuple[str, ...] = ("Distilled lesson from completed working note.",),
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
        owner_id=owner_id,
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
                title=compost_title,
                summary=dom.CompostSummary(
                    summary_lines=compost_lines,
                    source_document_ids=(str(doc.id),),
                    access=_doc_access(doc),
                ),
            )
        }
    return stack.applier.apply_batch(
        [prop], appr, tenant_id=doc.tenant_id, owner_id=owner_id, now=now, compost_promotions=promotions
    )


def _make_incineration_approval(
    doc_id: str,
    content_fingerprint: str,
    *,
    tenant_id: str,
    owner_id: str = "owner-1",
    approval_id: str | None = None,
    approved_at: datetime = NOW - timedelta(minutes=10),
    expires_at: datetime = NOW + HOUR,
    consumed_at: datetime | None = None,
    reason: str = "confirmed hallucination after 30-day grace",
) -> dom.IncinerationApproval:
    return dom.IncinerationApproval(
        approval_id=approval_id or f"incin-appr-{uuid4().hex[:12]}",
        owner_id=owner_id,
        tenant_id=tenant_id,
        approved_at=approved_at,
        expires_at=expires_at,
        consumed_at=consumed_at,
        purpose="metabolism_incineration_approval",
        document_id=doc_id,
        content_fingerprint=content_fingerprint,
        reason=reason,
    )


def _search_doc_ids(stack, principal: Principal, query: str) -> set[UUID]:
    q_emb = embed_for_query(stack.embedder, query)
    hits = stack.repo.hybrid_search(
        principal,
        query,
        q_emb,
        embedding_model=stack.embedder.model_id,
        top_k=20,
    )
    return {hit.document.id for hit in hits}


def _chunk_count(stack, doc_id: UUID) -> int:
    if stack.backend == "memory":
        return sum(1 for ch in stack.repo._chunks.values() if ch.document_id == doc_id)
    row = stack.pg.admin.execute(
        "SELECT count(*) FROM public.document_chunks WHERE document_id = %s", (doc_id,)
    ).fetchone()
    return int(row[0])


def _delete_from_room2(stack, doc_id: UUID) -> None:
    """Remove a document and its chunks directly from Room 2 to simulate Room 2 loss before rebuild."""
    if stack.backend == "memory":
        for cid in [cid for cid, ch in stack.repo._chunks.items() if ch.document_id == doc_id]:
            del stack.repo._chunks[cid]
        stack.repo._docs.pop(doc_id, None)
    else:
        stack.pg.admin.execute("DELETE FROM public.document_chunks WHERE document_id = %s", (doc_id,))
        stack.pg.admin.execute("DELETE FROM public.documents WHERE id = %s", (doc_id,))


def _corrupt_room2_status_to_active(stack, doc_id: UUID) -> None:
    """Directly corrupt Room 2 status back to active without writing to Room 1 ledger (for rebuild drift test)."""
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


def _backdate_updated_at(stack, doc_ids: Sequence[UUID], when: datetime) -> None:
    """Backdate documents.updated_at for purge-archived age filter testing."""
    if stack.backend == "memory":
        for doc_id in doc_ids:
            doc = stack.repo._docs[doc_id]
            stack.repo._docs[doc_id] = doc.model_copy(update={"updated_at": when})
    else:
        stack.pg.admin.execute(
            "UPDATE public.documents SET updated_at = %s WHERE id = ANY(%s)", (when, list(doc_ids))
        )


def _room2_snapshot(stack, tenant_id: str) -> tuple:
    """Deterministic snapshot of Room 2 documents and chunks for a single tenant."""
    if stack.backend == "memory":
        docs = [
            d
            for _, d in sorted(
                (str(d.id), d) for d in stack.repo._docs.values() if d.tenant_id == tenant_id
            )
        ]
        result = []
        for d in docs:
            chunks = tuple(
                sorted(
                    (
                        ch.chunk_index,
                        ch.section_path,
                        ch.raw_text,
                        ch.doc_status.value,
                        ch.tier.value,
                        ch.owner_id,
                        tuple(sorted(ch.allowed_roles)),
                        tuple(sorted(ch.scope_labels.items())),
                    )
                    for ch in stack.repo._chunks.values()
                    if ch.document_id == d.id
                )
            )
            result.append(
                (
                    str(d.id),
                    d.workspace_id,
                    d.status.value,
                    d.metabolism_status,
                    d.tier.value,
                    d.owner_id,
                    tuple(sorted(d.allowed_roles)),
                    tuple(sorted(d.scope_labels.items())),
                    chunks,
                )
            )
        return tuple(result)

    doc_rows = stack.pg.admin.execute(
        """SELECT id, workspace_id, status, metabolism_status, tier, owner_id, allowed_roles, scope_labels
           FROM public.documents
           WHERE tenant_id = %s
           ORDER BY id::text""",
        (tenant_id,),
    ).fetchall()
    chunk_rows = stack.pg.admin.execute(
        """SELECT document_id, chunk_index, section_path, raw_text, doc_status,
                  tier, owner_id, allowed_roles, scope_labels
           FROM public.document_chunks
           WHERE tenant_id = %s
           ORDER BY document_id::text, chunk_index, section_path, raw_text""",
        (tenant_id,),
    ).fetchall()
    chunks_by_doc: dict[str, list[tuple]] = {}
    for r in chunk_rows:
        labels = tuple(sorted((r[8] or {}).items()))
        chunks_by_doc.setdefault(str(r[0]), []).append(
            (r[1], r[2], r[3], r[4], r[5], r[6], tuple(sorted(r[7] or ())), labels)
        )
    return tuple(
        (
            str(r[0]),
            r[1],
            r[2],
            r[3],
            r[4],
            r[5],
            tuple(sorted(r[6] or ())),
            tuple(sorted((r[7] or {}).items())),
            tuple(chunks_by_doc.get(str(r[0]), ())),
        )
        for r in doc_rows
    )


def _chunk_ids_for_tenant(stack, tenant_id: str) -> set[UUID]:
    if stack.backend == "memory":
        return {ch.id for ch in stack.repo._chunks.values() if ch.tenant_id == tenant_id}
    rows = stack.pg.admin.execute(
        "SELECT id FROM public.document_chunks WHERE tenant_id = %s", (tenant_id,)
    ).fetchall()
    return {r[0] for r in rows}


# ---------------------------------------------------------------------------
# 1. Fail-Closed Default OFF & OBSERVE Modes (`purge.py` & `rebuild.py`)
# ---------------------------------------------------------------------------


def test_purge_and_rebuild_default_off_and_observe_modes_fail_closed_with_zero_db_access(monkeypatch):
    purge_mod = _purge_mod()
    rebuild_mod = _rebuild_mod()
    monkeypatch.delenv("KNOWGATE_METABOLISM_MODE", raising=False)

    tenant_id = _fresh_tenant("off")
    mem_repo = InMemoryKnowledgeRepository()
    mem_ledger_off = InMemoryMetabolismLedger(mode=MetabolismMode.OFF)

    pg_purger_off = purge_mod.PostgresMetabolismPurger(FailOnTouchRepo())
    mem_purger_off = purge_mod.InMemoryMetabolismPurger(mem_repo, mem_ledger_off)
    pg_rebuilder_off = rebuild_mod.PostgresRoom2Rebuilder(FailOnTouchRepo())
    mem_rebuilder_off = rebuild_mod.InMemoryRoom2Rebuilder(mem_repo, mem_ledger_off)

    for purger in (pg_purger_off, mem_purger_off):
        assert purger.mode is MetabolismMode.OFF
        assert isinstance(purger, purge_mod.MetabolismPurgerPort)
        assert purger.list_tombstones(tenant_id) == ()
        with pytest.raises(dom.MetabolismForbiddenTransition):
            purger.request_incineration(str(uuid4()), tenant_id=tenant_id, reason="off test", now=NOW)
        appr = _make_incineration_approval(str(uuid4()), dom.fingerprint_content("off"), tenant_id=tenant_id)
        with pytest.raises(dom.MetabolismForbiddenTransition):
            purger.execute_incineration(
                appr.document_id, appr, tenant_id=tenant_id, owner_id="owner-1", now=NOW
            )

    for rebuilder in (pg_rebuilder_off, mem_rebuilder_off):
        assert rebuilder.mode is MetabolismMode.OFF
        assert isinstance(rebuilder, rebuild_mod.Room2RebuilderPort)
        for dry_run in (True, False):
            report = rebuilder.rebuild(tenant_id, dry_run=dry_run, now=NOW)
            assert report.mode is MetabolismMode.OFF
            assert report.tenant_id == tenant_id
            assert report.dry_run is dry_run
            assert report.db_touched is False
            assert report.writes_performed == 0
            assert report.projected_documents == 0
            assert report.incinerated_fingerprints == ()
            assert report.tombstones == ()
            assert report.items == ()
            assert report.created_count == 0
            assert report.updated_count == 0
            assert report.removed_incinerated_count == 0

    # OBSERVE mode: purger refuses mutations; rebuilder allows dry_run=True and refuses dry_run=False.
    obs_ledger = InMemoryMetabolismLedger(mode=MetabolismMode.OBSERVE)
    obs_purger = purge_mod.InMemoryMetabolismPurger(mem_repo, obs_ledger, mode=MetabolismMode.OBSERVE)
    obs_rebuilder = rebuild_mod.InMemoryRoom2Rebuilder(
        mem_repo,
        obs_ledger,
        mode=MetabolismMode.OBSERVE,
        connector=MarkdownFileConnector(),
        embedder=DeterministicEmbeddingAdapter(),
    )
    svc = KnowledgeService(
        repo=mem_repo,
        connector=MarkdownFileConnector(),
        embedder=DeterministicEmbeddingAdapter(),
        freshness=GitHashFreshnessAdapter(),
    )
    doc, _ = svc.ingest_document(
        DocumentCreateRequest(
            tenant_id=tenant_id,
            workspace_id="ws-core",
            title="Observe Guard",
            content="Observe guard body text",
            tier=KnowledgeTier.GROUP,
            owner_id="owner-1",
            allowed_roles=["ops"],
            source_type="mcp_memory",
            source_filename="obs.md",
        )
    )
    obs_ledger.record_document_saved(doc, raw_content="Observe guard body text", occurred_at=NOW - 40 * DAY)
    events_before = obs_ledger.list_events(tenant_id)

    with pytest.raises(dom.MetabolismForbiddenTransition):
        obs_purger.request_incineration(str(doc.id), tenant_id=tenant_id, reason="observe blocked", now=NOW)
    appr = _make_incineration_approval(
        str(doc.id), dom.fingerprint_content("Observe guard body text"), tenant_id=tenant_id
    )
    with pytest.raises(dom.MetabolismForbiddenTransition):
        obs_purger.execute_incineration(str(doc.id), appr, tenant_id=tenant_id, owner_id="owner-1", now=NOW)

    dry_obs = obs_rebuilder.rebuild(tenant_id, dry_run=True, now=NOW)
    assert dry_obs.mode is MetabolismMode.OBSERVE
    assert dry_obs.dry_run is True
    assert dry_obs.db_touched is True
    assert dry_obs.writes_performed == 0
    assert dry_obs.projected_documents == 1

    with pytest.raises(dom.MetabolismForbiddenTransition):
        obs_rebuilder.rebuild(tenant_id, dry_run=False, now=NOW)

    assert obs_ledger.list_events(tenant_id) == events_before
    assert mem_repo.get_document(doc.id).status is DocumentStatus.ACTIVE


# ---------------------------------------------------------------------------
# 2. 30-Day Grace Period & IncinerationApproval Enforcement (`purge.py`)
# ---------------------------------------------------------------------------


def test_incineration_blocked_before_30_day_grace_with_zero_mutations(backend, request):
    stack = _open_stack(backend, request, mode=MetabolismMode.PROPOSE, with_purge=True)
    tenant_id = _fresh_tenant("grace")
    raw_text = "alpha_grace_guard_phrase_813 outdated operational note"

    doc, fp = _ingest_and_record(
        stack,
        tenant_id=tenant_id,
        title="Grace Guard Doc",
        content=raw_text,
        occurred_at=NOW - 60 * DAY,
    )
    _demote_doc(stack, doc, fp, dom.MetabolismAction.DEMOTE_COLD_ARCHIVE, now=NOW - 45 * DAY)

    # Attempt 1: Before GRACE_PENDING is even requested -> refused with 0 mutations.
    events_pre_grace = stack.ledger.list_events(tenant_id)
    snap_pre_grace = _room2_snapshot(stack, tenant_id)
    early_appr = _make_incineration_approval(str(doc.id), fp, tenant_id=tenant_id)
    with pytest.raises(dom.MetabolismForbiddenTransition):
        stack.purger.execute_incineration(str(doc.id), early_appr, tenant_id=tenant_id, owner_id="owner-1", now=NOW)
    assert stack.ledger.list_events(tenant_id) == events_pre_grace
    assert stack.ledger.get_body(tenant_id, str(doc.id), fp) is not None
    assert _room2_snapshot(stack, tenant_id) == snap_pre_grace

    # Enter GRACE_PENDING at T0 = NOW - 30d + 1s (so at NOW, grace is 1 second short of 30 days).
    grace_start = NOW - dom.INCINERATION_GRACE_DAYS * DAY + timedelta(seconds=1)
    receipt = stack.purger.request_incineration(
        str(doc.id),
        tenant_id=tenant_id,
        reason="scheduled after cold archive review",
        now=grace_start,
    )
    assert receipt.tenant_id == tenant_id
    assert receipt.document_id == str(doc.id)
    assert receipt.content_fingerprint == fp
    assert receipt.requested_at == grace_start
    assert receipt.eligible_at == grace_start + timedelta(days=dom.INCINERATION_GRACE_DAYS)
    assert receipt.room3_status is dom.Room3Status.GRACE_PENDING

    events_after_req = stack.ledger.list_events(tenant_id)
    snap_after_req = _room2_snapshot(stack, tenant_id)
    rebuilt_record = next(
        rec for rec in dom.rebuild_room2_state(events_after_req).records if rec.document_id == str(doc.id)
    )

    # Check 0d, 15d, and 30d - 1s: BOTH domain authorize_incineration and purger.execute_incineration refuse!
    for check_now in (grace_start, grace_start + 15 * DAY, NOW):
        appr = _make_incineration_approval(
            str(doc.id),
            fp,
            tenant_id=tenant_id,
            approved_at=check_now - timedelta(minutes=5),
            expires_at=check_now + HOUR,
        )
        with pytest.raises(dom.MetabolismForbiddenTransition):
            dom.authorize_incineration(rebuilt_record, appr, owner_id="owner-1", now=check_now)
        with pytest.raises(dom.MetabolismForbiddenTransition):
            stack.purger.execute_incineration(str(doc.id), appr, tenant_id=tenant_id, owner_id="owner-1", now=check_now)

    # Strictly 0 mutations: 0 ledger events added, 0 bodies deleted, 0 Room 2 documents/chunks changed.
    assert stack.ledger.list_events(tenant_id) == events_after_req
    assert stack.ledger.get_body(tenant_id, str(doc.id), fp) is not None
    assert _room2_snapshot(stack, tenant_id) == snap_after_req
    assert stack.purger.list_tombstones(tenant_id) == ()


def test_incineration_blocked_on_missing_invalid_mismatched_expired_or_reused_approval(backend, request):
    stack = _open_stack(backend, request, mode=MetabolismMode.PROPOSE, with_purge=True)
    tenant_id = _fresh_tenant("appr")

    doc1, fp1 = _ingest_and_record(
        stack, tenant_id=tenant_id, title="Target One", content="beta_approval_guard_one_813", occurred_at=NOW - 60 * DAY
    )
    doc2, fp2 = _ingest_and_record(
        stack, tenant_id=tenant_id, title="Target Two", content="beta_approval_guard_two_813", occurred_at=NOW - 60 * DAY
    )
    _demote_doc(stack, doc1, fp1, dom.MetabolismAction.DEMOTE_QUARANTINE, now=NOW - 45 * DAY)
    _demote_doc(stack, doc2, fp2, dom.MetabolismAction.DEMOTE_COLD_ARCHIVE, now=NOW - 45 * DAY)
    stack.purger.request_incineration(str(doc1.id), tenant_id=tenant_id, reason="toxic 1", now=NOW - 31 * DAY)
    stack.purger.request_incineration(str(doc2.id), tenant_id=tenant_id, reason="toxic 2", now=NOW - 31 * DAY)

    events_before = stack.ledger.list_events(tenant_id)
    snap_before = _room2_snapshot(stack, tenant_id)

    bad_approvals = [
        None,
        # Expired
        _make_incineration_approval(
            str(doc1.id), fp1, tenant_id=tenant_id, approved_at=NOW - 2 * HOUR, expires_at=NOW
        ),
        # Not yet valid
        _make_incineration_approval(
            str(doc1.id), fp1, tenant_id=tenant_id, approved_at=NOW + HOUR, expires_at=NOW + 2 * HOUR
        ),
        # Already consumed
        _make_incineration_approval(
            str(doc1.id), fp1, tenant_id=tenant_id, consumed_at=NOW - timedelta(seconds=30)
        ),
        # Another tenant
        _make_incineration_approval(str(doc1.id), fp1, tenant_id=_fresh_tenant("other")),
        # Another owner
        _make_incineration_approval(str(doc1.id), fp1, tenant_id=tenant_id, owner_id="other-owner"),
        # Another document_id
        _make_incineration_approval(str(doc2.id), fp1, tenant_id=tenant_id),
        # Another content_fingerprint
        _make_incineration_approval(str(doc1.id), fp2, tenant_id=tenant_id),
    ]
    for bad in bad_approvals:
        with pytest.raises(dom.MetabolismForbiddenTransition):
            stack.purger.execute_incineration(str(doc1.id), bad, tenant_id=tenant_id, owner_id="owner-1", now=NOW)

    assert stack.ledger.list_events(tenant_id) == events_before
    assert stack.ledger.get_body(tenant_id, str(doc1.id), fp1) is not None
    assert _room2_snapshot(stack, tenant_id) == snap_before

    # Replay protection: an approval_id already used for doc1 CANNOT be reused for doc2.
    reused_id = f"incin-once-{uuid4().hex[:10]}"
    valid_doc1 = _make_incineration_approval(str(doc1.id), fp1, tenant_id=tenant_id, approval_id=reused_id)
    burned1 = stack.purger.execute_incineration(
        str(doc1.id), valid_doc1, tenant_id=tenant_id, owner_id="owner-1", now=NOW
    )
    assert burned1.tombstone.approval_id == reused_id

    events_after_one = stack.ledger.list_events(tenant_id)
    replayed_for_doc2 = _make_incineration_approval(str(doc2.id), fp2, tenant_id=tenant_id, approval_id=reused_id)
    with pytest.raises(dom.MetabolismForbiddenTransition):
        stack.purger.execute_incineration(
            str(doc2.id), replayed_for_doc2, tenant_id=tenant_id, owner_id="owner-1", now=NOW + timedelta(minutes=1)
        )

    assert stack.ledger.list_events(tenant_id) == events_after_one
    assert stack.ledger.get_body(tenant_id, str(doc2.id), fp2) is not None
    assert stack.repo.get_document(doc2.id) is not None


def test_incineration_blocked_when_document_has_no_ledger_record(backend, request):
    stack = _open_stack(backend, request, mode=MetabolismMode.PROPOSE, with_purge=True)
    tenant_id = _fresh_tenant("no-ledger")
    raw_text = "gamma_unrecorded_doc_phrase_813 never written to knowledge_events"

    doc, fp = _ingest_and_record(
        stack,
        tenant_id=tenant_id,
        title="Unrecorded Legacy Doc",
        content=raw_text,
        record_in_ledger=False,
    )
    stack.svc.patch_document(doc.id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
    snap_before = _room2_snapshot(stack, tenant_id)
    assert stack.ledger.list_events(tenant_id) == ()

    with pytest.raises(dom.MetabolismForbiddenTransition):
        stack.purger.request_incineration(str(doc.id), tenant_id=tenant_id, reason="missing ledger", now=NOW - 31 * DAY)

    appr = _make_incineration_approval(str(doc.id), fp, tenant_id=tenant_id)
    with pytest.raises(dom.MetabolismForbiddenTransition):
        stack.purger.execute_incineration(str(doc.id), appr, tenant_id=tenant_id, owner_id="owner-1", now=NOW)

    # Document & chunks stay intact; 0 ledger events added.
    assert stack.ledger.list_events(tenant_id) == ()
    assert stack.repo.get_document(doc.id) is not None
    assert _chunk_count(stack, doc.id) >= 1
    assert _room2_snapshot(stack, tenant_id) == snap_before


# ---------------------------------------------------------------------------
# 3. Approved Incineration Execution (Body Burn + Tombstone + Re-store Block)
# ---------------------------------------------------------------------------


def test_approved_incineration_burns_body_cleans_room2_keeps_tombstone_and_blocks_restore(backend, request):
    stack = _open_stack(backend, request, mode=MetabolismMode.PROPOSE, with_purge=True)
    tenant_id = _fresh_tenant("burn-ok")
    principal = Principal(
        user_id="owner-1",
        roles=["ops"],
        tenant_id=tenant_id,
        workspace_id="ws-core",
        context={"env": "prod", "region": "kr"},
    )
    toxic_text = "delta_hallucinated_fact_813 fabricated endpoint behavior"
    keep_text = "delta_control_valid_fact_813 verified production runbook"

    doc_burn, fp_burn = _ingest_and_record(
        stack, tenant_id=tenant_id, title="Toxic Note", content=toxic_text, occurred_at=NOW - 60 * DAY
    )
    doc_keep, fp_keep = _ingest_and_record(
        stack, tenant_id=tenant_id, title="Control Note", content=keep_text, occurred_at=NOW - 60 * DAY
    )
    assert stack.ledger.get_body(tenant_id, str(doc_burn.id), fp_burn) is not None
    initial_chunks = _chunk_count(stack, doc_burn.id)
    assert initial_chunks >= 1

    # Demote -> request incineration grace -> wait exactly 30 days -> approve & execute incineration.
    _demote_doc(stack, doc_burn, fp_burn, dom.MetabolismAction.DEMOTE_QUARANTINE, now=NOW - 40 * DAY)
    grace_at = NOW - dom.INCINERATION_GRACE_DAYS * DAY
    stack.purger.request_incineration(
        str(doc_burn.id), tenant_id=tenant_id, reason="verified wrong answer", now=grace_at
    )

    appr = _make_incineration_approval(
        str(doc_burn.id), fp_burn, tenant_id=tenant_id, reason="verified wrong answer after 30d grace"
    )
    result = stack.purger.execute_incineration(
        str(doc_burn.id), appr, tenant_id=tenant_id, owner_id="owner-1", now=NOW
    )

    assert result.tenant_id == tenant_id
    assert result.document_id == str(doc_burn.id)
    assert result.content_fingerprint == fp_burn
    assert result.body_deleted is True
    assert result.room2_document_deleted is True
    assert result.room2_chunks_deleted == initial_chunks
    assert result.incinerated_at == NOW
    assert result.tombstone == dom.IncinerationTombstone(
        document_id=str(doc_burn.id),
        content_fingerprint=fp_burn,
        reason="verified wrong answer after 30d grace",
        incinerated_at=NOW,
        approval_id=appr.approval_id,
    )

    # 1) Room 1 immutable ledger holds bodyless INCINERATED tombstone event.
    events = stack.ledger.list_events(tenant_id)
    burned_events = [e for e in events if e.kind is dom.LedgerEventKind.INCINERATED]
    assert len(burned_events) == 1
    assert burned_events[0].event_id == result.ledger_event_id
    assert burned_events[0].document_id == str(doc_burn.id)
    assert burned_events[0].content_fingerprint == fp_burn
    assert burned_events[0].body_ref is None
    assert burned_events[0].approval_id == appr.approval_id
    assert burned_events[0].reason == "verified wrong answer after 30d grace"
    assert burned_events[0].occurred_at == NOW
    assert stack.purger.list_tombstones(tenant_id) == (result.tombstone,)

    # 2) knowledge_bodies row is deleted (047 incineration-gated DELETE RLS passed).
    assert stack.ledger.get_body(tenant_id, str(doc_burn.id), fp_burn) is None

    # 3) Room 2 documents & document_chunks cleaned; control doc unaffected.
    assert stack.repo.get_document(doc_burn.id) is None
    assert _chunk_count(stack, doc_burn.id) == 0
    assert doc_burn.id not in _search_doc_ids(stack, principal, "delta_hallucinated_fact_813")
    assert stack.repo.get_document(doc_keep.id) is not None
    assert stack.ledger.get_body(tenant_id, str(doc_keep.id), fp_keep) is not None
    assert doc_keep.id in _search_doc_ids(stack, principal, "delta_control_valid_fact_813")

    # 4) Re-storing the incinerated fingerprint body in the same tenant is blocked (same or new document_id).
    for target_doc_id in (str(doc_burn.id), str(uuid4())):
        re_body = KnowledgeBody(
            tenant_id=tenant_id,
            document_id=target_doc_id,
            content_fingerprint=fp_burn,
            body_ref=f"body:{target_doc_id}/{fp_burn}",
            source_type="mcp_memory",
            raw_content=toxic_text,
            recorded_at=NOW + HOUR,
        )
        with pytest.raises(dom.MetabolismForbiddenTransition):
            stack.ledger.store_body(re_body)
        assert stack.ledger.get_body(tenant_id, target_doc_id, fp_burn) is None

    # 5) Re-executing incineration on an already-incinerated document is refused.
    fresh_appr = _make_incineration_approval(
        str(doc_burn.id),
        fp_burn,
        tenant_id=tenant_id,
        approved_at=NOW + timedelta(minutes=1),
        expires_at=NOW + 2 * HOUR,
    )
    with pytest.raises(dom.MetabolismForbiddenTransition):
        stack.purger.execute_incineration(
            str(doc_burn.id), fresh_appr, tenant_id=tenant_id, owner_id="owner-1", now=NOW + timedelta(minutes=5)
        )


# ---------------------------------------------------------------------------
# 4. Existing `purge-archived` Protection (Phase 1 Trap #3 & PR 7 Handoff)
# ---------------------------------------------------------------------------


def test_purge_archived_preserves_metabolism_demoted_and_grace_pending_docs(backend, request):
    stack = _open_stack(backend, request, mode=MetabolismMode.PROPOSE)
    tenant_id = _fresh_tenant("purge-guard")
    workspace_id = "ws-purge"
    # purge_archived_documents compares updated_at against real UTC now() in both memory and PG16.
    wall_now = datetime.now(UTC)
    aged_45d = wall_now - timedelta(days=45)

    # 1) Plain archived document (metabolism_status IS NULL) -> MUST be purged.
    doc_plain, _ = _ingest_and_record(
        stack,
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        title="Plain Archived",
        content="epsilon_plain_archived_813 regular old archived doc",
        occurred_at=wall_now - timedelta(days=60),
    )
    stack.svc.patch_document(doc_plain.id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
    plain_chunks = _chunk_count(stack, doc_plain.id)
    assert plain_chunks >= 1

    # 2) Quarantine demoted document -> MUST be preserved.
    doc_q, fp_q = _ingest_and_record(
        stack,
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        title="Quarantine Doc",
        content="epsilon_quarantine_doc_813 demoted to quarantine",
        occurred_at=wall_now - timedelta(days=60),
    )
    _demote_doc(stack, doc_q, fp_q, dom.MetabolismAction.DEMOTE_QUARANTINE, now=wall_now - timedelta(days=50))

    # 3) Cold-archive demoted document -> MUST be preserved.
    doc_c, fp_c = _ingest_and_record(
        stack,
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        title="Cold Archive Doc",
        content="epsilon_cold_archive_doc_813 demoted to cold archive",
        occurred_at=wall_now - timedelta(days=60),
    )
    _demote_doc(stack, doc_c, fp_c, dom.MetabolismAction.DEMOTE_COLD_ARCHIVE, now=wall_now - timedelta(days=50))

    # 4) Composted demoted document -> MUST be preserved (promoted summary stays active).
    doc_m, fp_m = _ingest_and_record(
        stack,
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        title="Composted Source",
        content="epsilon_composted_doc_813 working note composted into summary",
        knowledge_kind=dom.KnowledgeKind.WORKING,
        occurred_at=wall_now - timedelta(days=60),
    )
    compost_batch = _demote_doc(
        stack,
        doc_m,
        fp_m,
        dom.MetabolismAction.COMPOST,
        now=wall_now - timedelta(days=50),
        compost_lines=("epsilon_compost_summary_813 condensed rule.",),
    )
    promoted_id = UUID(compost_batch.promoted_document_ids[0])

    # 5) Grace-pending document (cold_archive + INCINERATION_REQUESTED > 30d ago) -> STILL preserved by purge-archived!
    doc_g, fp_g = _ingest_and_record(
        stack,
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        title="Grace Pending Doc",
        content="epsilon_grace_pending_doc_813 waiting for owner IncinerationApproval",
        occurred_at=wall_now - timedelta(days=60),
    )
    _demote_doc(stack, doc_g, fp_g, dom.MetabolismAction.DEMOTE_COLD_ARCHIVE, now=wall_now - timedelta(days=50))
    last_seq = max(e.sequence for e in stack.ledger.list_events(tenant_id))
    stack.ledger.append_event(
        dom.LedgerEvent(
            event_id=f"evt-grace-{uuid4().hex[:8]}",
            sequence=last_seq + 1,
            kind=dom.LedgerEventKind.INCINERATION_REQUESTED,
            document_id=str(doc_g.id),
            content_fingerprint=fp_g,
            body_ref=f"body:{doc_g.id}/{fp_g}",
            knowledge_kind=dom.KnowledgeKind.EPHEMERAL,
            access=_doc_access(doc_g),
            occurred_at=wall_now - timedelta(days=35),
            reason="grace pending without owner incineration approval",
        )
    )

    # 6) Active control document -> MUST be preserved.
    doc_active, _ = _ingest_and_record(
        stack,
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        title="Active Control",
        content="epsilon_active_control_813 active doc",
        occurred_at=wall_now - timedelta(days=60),
    )

    # Backdate all 5 archived docs beyond 30 days.
    protected_ids = (doc_q.id, doc_c.id, doc_m.id, doc_g.id)
    _backdate_updated_at(stack, (doc_plain.id, *protected_ids), aged_45d)

    # Dry-run MUST report ONLY the 1 plain archived doc.
    dry = stack.repo.purge_archived_documents(tenant_id, workspace_id, older_than_days=30, dry_run=True)
    assert dry == {"documents": 1, "chunks": plain_chunks}

    # Real purge (--older-than-days 30) MUST delete ONLY the 1 plain archived doc.
    purged = stack.repo.purge_archived_documents(tenant_id, workspace_id, older_than_days=30, dry_run=False)
    assert purged == {"documents": 1, "chunks": plain_chunks}
    assert stack.repo.get_document(doc_plain.id) is None
    assert _chunk_count(stack, doc_plain.id) == 0

    for protected_id in protected_ids:
        kept = stack.repo.get_document(protected_id)
        assert kept is not None, f"metabolism-demoted document {protected_id} must NOT be purged"
        assert kept.status is DocumentStatus.ARCHIVED
        assert kept.metabolism_status is not None
        assert _chunk_count(stack, protected_id) >= 1

    # Even --all-ages (older_than_days=None) MUST NOT delete metabolism-demoted documents!
    purged_all = stack.repo.purge_archived_documents(tenant_id, workspace_id, older_than_days=None, dry_run=False)
    assert purged_all == {"documents": 0, "chunks": 0}
    for protected_id in (*protected_ids, doc_active.id, promoted_id):
        assert stack.repo.get_document(protected_id) is not None


def test_cli_purge_archived_preserves_metabolism_demoted_docs(monkeypatch, capsys):
    repo = InMemoryKnowledgeRepository()
    embedder = DeterministicEmbeddingAdapter()
    connector = MarkdownFileConnector()
    svc = KnowledgeService(
        repo=repo, connector=connector, embedder=embedder, freshness=GitHashFreshnessAdapter()
    )
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    applier = InMemoryMetabolismApplier(
        repo, ledger, mode=MetabolismMode.PROPOSE, connector=connector, embedder=embedder
    )
    stack = SimpleNamespace(
        backend="memory", pg=None, repo=repo, svc=svc, ledger=ledger, applier=applier, embedder=embedder
    )
    tenant_id = _fresh_tenant("cli-purge")
    workspace_id = "ws-cli"
    wall_now = datetime.now(UTC)

    doc_plain, _ = _ingest_and_record(
        stack,
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        title="CLI Plain Archived",
        content="cli_plain_archived_813",
        occurred_at=wall_now - timedelta(days=60),
    )
    svc.patch_document(doc_plain.id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))

    doc_demoted, fp_demoted = _ingest_and_record(
        stack,
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        title="CLI Demoted Quarantine",
        content="cli_demoted_quarantine_813",
        occurred_at=wall_now - timedelta(days=60),
    )
    _demote_doc(stack, doc_demoted, fp_demoted, dom.MetabolismAction.DEMOTE_QUARANTINE, now=wall_now - timedelta(days=50))
    _backdate_updated_at(stack, (doc_plain.id, doc_demoted.id), wall_now - timedelta(days=45))

    monkeypatch.setattr("knowgate.cli._build_services", lambda _cfg: (svc, None))
    cfg = Settings(
        _env_file=None,
        knowgate_storage_backend="memory",
        knowgate_embed_provider="deterministic",
        knowgate_chat_provider="deterministic",
        knowgate_auth_mode="demo",
        knowgate_auto_seed=False,
        knowgate_default_tenant=tenant_id,
        knowgate_default_workspace=workspace_id,
    )

    assert cli_main(["purge-archived", "--older-than-days", "30", "--json"], settings=cfg) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["documents"] == 1
    assert repo.get_document(doc_plain.id) is None
    assert repo.get_document(doc_demoted.id) is not None
    assert repo.get_document(doc_demoted.id).metabolism_status == dom.Room2Status.QUARANTINE

    assert cli_main(["purge-archived", "--all-ages", "--yes", "--json"], settings=cfg) == 0
    out_all = json.loads(capsys.readouterr().out)
    assert out_all["documents"] == 0
    assert repo.get_document(doc_demoted.id) is not None


# ---------------------------------------------------------------------------
# 5. Room 1 Ledger -> Room 2 Deterministic Rebuild (`rebuild.py`)
# ---------------------------------------------------------------------------


def _seed_rebuild_scenario(stack, tenant_id: str) -> SimpleNamespace:
    """Seed a comprehensive Room 1 + Room 2 scenario for dry-run and real rebuild tests."""
    active_text = "zeta_rebuilt_active_813 authoritative runbook restored from Room 1 body"
    demoted_text = "zeta_drifted_quarantine_813 must return to quarantine on rebuild"
    compost_src_text = "zeta_compost_source_813 completed task notes"
    compost_sum_text = "zeta_compost_summary_813 concise distilled rule"
    toxic_text = "zeta_incinerated_toxic_813 hallucinated guide permanently burned"
    git_text = "zeta_git_no_body_813 local_sync file without Room 1 body"

    t_record = NOW - 50 * DAY
    t_apply = NOW - 40 * DAY
    t_grace = NOW - 35 * DAY
    t_burn = NOW - 5 * DAY

    # 1) Active doc whose Room 2 row is later wiped (must be CREATEd from knowledge_bodies).
    doc_active, fp_active = _ingest_and_record(
        stack, tenant_id=tenant_id, title="Rebuilt Active", content=active_text, occurred_at=t_record
    )

    # 2) Demoted doc whose Room 2 row is corrupted back to ACTIVE (must be UPDATEd back to QUARANTINE).
    doc_demoted, fp_demoted = _ingest_and_record(
        stack, tenant_id=tenant_id, title="Drifted Quarantine", content=demoted_text, occurred_at=t_record
    )
    _demote_doc(stack, doc_demoted, fp_demoted, dom.MetabolismAction.DEMOTE_QUARANTINE, now=t_apply)

    # 3) Composted source + promoted summary (summary wiped from Room 2 -> CREATEd from knowledge_bodies).
    doc_compost_src, fp_compost_src = _ingest_and_record(
        stack,
        tenant_id=tenant_id,
        title="Compost Source",
        content=compost_src_text,
        knowledge_kind=dom.KnowledgeKind.WORKING,
        occurred_at=t_record,
    )
    compost_batch = _demote_doc(
        stack,
        doc_compost_src,
        fp_compost_src,
        dom.MetabolismAction.COMPOST,
        now=t_apply,
        compost_title="Distilled Rule",
        compost_lines=(compost_sum_text,),
    )
    summary_id = UUID(compost_batch.promoted_document_ids[0])

    # 4) Incinerated document -> tombstone for fp_toxic.
    doc_burned, fp_toxic = _ingest_and_record(
        stack, tenant_id=tenant_id, title="Burned Toxic", content=toxic_text, occurred_at=t_record
    )
    _demote_doc(stack, doc_burned, fp_toxic, dom.MetabolismAction.DEMOTE_COLD_ARCHIVE, now=t_apply)
    stack.purger.request_incineration(
        str(doc_burned.id), tenant_id=tenant_id, reason="confirmed hallucination", now=t_grace
    )
    burn_appr = _make_incineration_approval(
        str(doc_burned.id),
        fp_toxic,
        tenant_id=tenant_id,
        approved_at=t_burn - HOUR,
        expires_at=t_burn + HOUR,
        reason="confirmed hallucination",
    )
    stack.purger.execute_incineration(
        str(doc_burned.id), burn_appr, tenant_id=tenant_id, owner_id="owner-1", now=t_burn
    )

    # 5) Re-uploaded ghost document with a DIFFERENT document_id sharing the exact burned fingerprint!
    doc_reupload_ghost, fp_ghost = _ingest_and_record(
        stack,
        tenant_id=tenant_id,
        title="Reuploaded Burned Ghost",
        content=toxic_text,
        occurred_at=NOW - DAY,
    )
    assert fp_ghost == fp_toxic
    assert doc_reupload_ghost.id != doc_burned.id
    assert stack.repo.get_document(doc_reupload_ghost.id) is not None

    # 6) Git-synced doc with NO stored body, wiped from Room 2 -> must be SKIP_MISSING_BODY.
    doc_git_no_body, fp_git = _ingest_and_record(
        stack,
        tenant_id=tenant_id,
        title="Git Synced Note",
        content=git_text,
        source_type="local_sync",
        source_filename="docs/git_note.md",
        linked_repo="org/docs",
        occurred_at=t_record,
    )
    assert stack.ledger.get_body(tenant_id, str(doc_git_no_body.id), fp_git) is None

    # Apply Room 2 damage / drift before running rebuild:
    _delete_from_room2(stack, doc_active.id)
    _delete_from_room2(stack, summary_id)
    _delete_from_room2(stack, doc_git_no_body.id)
    _corrupt_room2_status_to_active(stack, doc_demoted.id)

    return SimpleNamespace(
        doc_active=doc_active,
        doc_demoted=doc_demoted,
        doc_compost_src=doc_compost_src,
        summary_id=summary_id,
        doc_burned=doc_burned,
        doc_reupload_ghost=doc_reupload_ghost,
        doc_git_no_body=doc_git_no_body,
        fp_toxic=fp_toxic,
        active_text=active_text,
        demoted_text=demoted_text,
        compost_sum_text=compost_sum_text,
        toxic_text=toxic_text,
    )


def test_rebuild_dry_run_default_returns_plan_with_zero_room2_writes(backend, request):
    rebuild_mod = _rebuild_mod()
    stack = _open_stack(backend, request, mode=MetabolismMode.PROPOSE, with_purge=True, with_rebuild=True)
    tenant_id = _fresh_tenant("rebuild-dry")
    seeded = _seed_rebuild_scenario(stack, tenant_id)

    snap_before = _room2_snapshot(stack, tenant_id)
    events_before = stack.ledger.list_events(tenant_id)

    # Default dry_run MUST be True and perform 0 writes.
    lost = (str(seeded.doc_active.id), str(seeded.summary_id))
    plan = stack.rebuilder.rebuild(tenant_id, now=NOW, allow_create_document_ids=lost)
    assert plan.mode is MetabolismMode.PROPOSE
    assert plan.tenant_id == tenant_id
    assert plan.dry_run is True
    assert plan.db_touched is True
    assert plan.writes_performed == 0
    assert plan.rebuilt_at == NOW
    assert plan.projected_documents == 5  # active, demoted, compost_src, summary, git_no_body (burned & ghost excluded)
    assert seeded.fp_toxic in plan.incinerated_fingerprints
    assert len(plan.tombstones) == 1

    action_by_doc = {item.document_id: item.action for item in plan.items}
    assert action_by_doc[str(seeded.doc_active.id)] is rebuild_mod.RebuildActionKind.CREATE
    assert action_by_doc[str(seeded.summary_id)] is rebuild_mod.RebuildActionKind.CREATE
    assert action_by_doc[str(seeded.doc_demoted.id)] is rebuild_mod.RebuildActionKind.UPDATE
    assert action_by_doc[str(seeded.doc_reupload_ghost.id)] is rebuild_mod.RebuildActionKind.REMOVE_INCINERATED
    assert action_by_doc[str(seeded.doc_git_no_body.id)] is rebuild_mod.RebuildActionKind.SKIP_MISSING_BODY
    assert action_by_doc[str(seeded.doc_compost_src.id)] is rebuild_mod.RebuildActionKind.UNCHANGED

    assert plan.created_count == 2
    assert plan.updated_count == 1
    assert plan.removed_incinerated_count == 1
    assert plan.skipped_missing_body_count == 1
    assert plan.unchanged_count == 1

    # Room 2 and Room 1 MUST remain 100% untouched.
    assert _room2_snapshot(stack, tenant_id) == snap_before
    assert stack.ledger.list_events(tenant_id) == events_before


def test_rebuild_reconstructs_room2_excludes_incinerated_and_is_idempotent_across_two_runs(backend, request):
    stack = _open_stack(backend, request, mode=MetabolismMode.PROPOSE, with_purge=True, with_rebuild=True)
    tenant_id = _fresh_tenant("rebuild-run")
    seeded = _seed_rebuild_scenario(stack, tenant_id)

    ops_principal = Principal(
        user_id="ops-reader",
        roles=["ops"],
        tenant_id=tenant_id,
        workspace_id="ws-core",
        context={"env": "prod", "region": "kr"},
    )
    dev_principal = Principal(
        user_id="dev-reader",
        roles=["dev"],
        tenant_id=tenant_id,
        workspace_id="ws-core",
        context={"env": "prod", "region": "kr"},
    )

    # First rebuild (dry_run=False): applies full projection from Room 1 -> Room 2.
    lost = (str(seeded.doc_active.id), str(seeded.summary_id))
    first = stack.rebuilder.rebuild(
        tenant_id, dry_run=False, now=NOW, allow_create_document_ids=lost,
        expected_plan_hash=stack.rebuilder.rebuild(tenant_id, allow_create_document_ids=lost).plan_hash,
    )
    assert first.dry_run is False
    assert first.db_touched is True
    assert first.created_count == 2
    assert first.updated_count == 1
    assert first.removed_incinerated_count == 1
    assert first.skipped_missing_body_count == 1
    assert first.unchanged_count == 1
    assert first.writes_performed == 4  # 2 created + 1 updated + 1 removed_incinerated
    assert seeded.fp_toxic in first.incinerated_fingerprints

    # 1) Missing active doc & promoted summary reconstructed with exact ACL & searchable.
    rebuilt_active = stack.repo.get_document(seeded.doc_active.id)
    assert rebuilt_active is not None
    assert rebuilt_active.status is DocumentStatus.ACTIVE
    assert rebuilt_active.metabolism_status is None
    assert rebuilt_active.tier is KnowledgeTier.GROUP
    assert rebuilt_active.allowed_roles == ["ops"]
    assert rebuilt_active.scope_labels == {"env": "prod", "region": "kr"}
    assert seeded.doc_active.id in _search_doc_ids(stack, ops_principal, "zeta_rebuilt_active_813")
    assert seeded.doc_active.id not in _search_doc_ids(stack, dev_principal, "zeta_rebuilt_active_813")

    rebuilt_summary = stack.repo.get_document(seeded.summary_id)
    assert rebuilt_summary is not None
    assert rebuilt_summary.status is DocumentStatus.ACTIVE
    assert seeded.summary_id in _search_doc_ids(stack, ops_principal, "zeta_compost_summary_813")
    assert seeded.summary_id not in _search_doc_ids(stack, dev_principal, "zeta_compost_summary_813")

    # 2) Drifted quarantine doc restored to ARCHIVED / quarantine and hidden from active search.
    rebuilt_demoted = stack.repo.get_document(seeded.doc_demoted.id)
    assert rebuilt_demoted is not None
    assert rebuilt_demoted.status is DocumentStatus.ARCHIVED
    assert rebuilt_demoted.metabolism_status == dom.Room2Status.QUARANTINE
    assert seeded.doc_demoted.id not in _search_doc_ids(stack, ops_principal, "zeta_drifted_quarantine_813")

    # 3) Composted source remains ARCHIVED / composted.
    rebuilt_src = stack.repo.get_document(seeded.doc_compost_src.id)
    assert rebuilt_src is not None
    assert rebuilt_src.status is DocumentStatus.ARCHIVED
    assert rebuilt_src.metabolism_status == dom.Room2Status.COMPOSTED

    # 4) BOTH originally burned doc AND re-uploaded ghost doc (different document_id, same fingerprint)
    #    are completely excluded/removed from Room 2 and search!
    assert stack.repo.get_document(seeded.doc_burned.id) is None
    assert stack.repo.get_document(seeded.doc_reupload_ghost.id) is None
    assert _chunk_count(stack, seeded.doc_burned.id) == 0
    assert _chunk_count(stack, seeded.doc_reupload_ghost.id) == 0
    assert seeded.doc_reupload_ghost.id not in _search_doc_ids(stack, ops_principal, "zeta_incinerated_toxic_813")

    # 5) Missing-body Git doc was skipped safely without fabricating a broken row.
    assert stack.repo.get_document(seeded.doc_git_no_body.id) is None

    # Capture complete Room 2 snapshot + chunk IDs after 1st rebuild.
    snap_after_first = _room2_snapshot(stack, tenant_id)
    chunk_ids_after_first = _chunk_ids_for_tenant(stack, tenant_id)

    # Second consecutive rebuild on the exact same ledger -> 100% deterministic & idempotent (0 writes, 0 duplicates)!
    second = stack.rebuilder.rebuild(
        tenant_id, dry_run=False, now=NOW + HOUR, allow_create_document_ids=lost,
        expected_plan_hash=stack.rebuilder.rebuild(tenant_id, allow_create_document_ids=lost).plan_hash,
    )
    assert second.dry_run is False
    assert second.db_touched is True
    assert second.writes_performed == 0
    assert second.created_count == 0
    assert second.updated_count == 0
    assert second.removed_incinerated_count == 0
    assert second.skipped_missing_body_count == 1
    assert second.unchanged_count == 4
    assert second.projected_documents == first.projected_documents
    assert second.incinerated_fingerprints == first.incinerated_fingerprints
    assert second.tombstones == first.tombstones

    assert _room2_snapshot(stack, tenant_id) == snap_after_first
    assert _chunk_ids_for_tenant(stack, tenant_id) == chunk_ids_after_first


def test_incineration_and_rebuild_preserve_cross_tenant_isolation(backend, request):
    stack = _open_stack(backend, request, mode=MetabolismMode.PROPOSE, with_purge=True, with_rebuild=True)
    tenant_a = _fresh_tenant("iso-a")
    tenant_b = _fresh_tenant("iso-b")
    shared_text = "eta_cross_tenant_shared_text_813 identical text in two isolated tenants"

    doc_a, fp_a = _ingest_and_record(
        stack, tenant_id=tenant_a, title="Tenant A Copy", content=shared_text, occurred_at=NOW - 60 * DAY
    )
    doc_b, fp_b = _ingest_and_record(
        stack, tenant_id=tenant_b, title="Tenant B Copy", content=shared_text, occurred_at=NOW - 60 * DAY
    )
    assert fp_a == fp_b

    snap_b_before = _room2_snapshot(stack, tenant_b)
    events_b_before = stack.ledger.list_events(tenant_b)

    # Tenant A demotes, waits 30 days, and incinerates its copy.
    _demote_doc(stack, doc_a, fp_a, dom.MetabolismAction.DEMOTE_QUARANTINE, now=NOW - 45 * DAY)
    stack.purger.request_incineration(str(doc_a.id), tenant_id=tenant_a, reason="tenant A burn", now=NOW - 31 * DAY)

    # Tenant B cannot execute incineration on tenant A's document.
    wrong_tenant_appr = _make_incineration_approval(str(doc_a.id), fp_a, tenant_id=tenant_b)
    with pytest.raises(dom.MetabolismForbiddenTransition):
        stack.purger.execute_incineration(
            str(doc_a.id), wrong_tenant_appr, tenant_id=tenant_b, owner_id="owner-1", now=NOW
        )

    valid_a = _make_incineration_approval(str(doc_a.id), fp_a, tenant_id=tenant_a, reason="tenant A burn")
    stack.purger.execute_incineration(str(doc_a.id), valid_a, tenant_id=tenant_a, owner_id="owner-1", now=NOW)

    # Rebuild tenant A (dry_run=False) -> MUST NOT touch tenant B even though fingerprint matches!
    report_a = stack.rebuilder.rebuild(
        tenant_a, dry_run=False, now=NOW, expected_plan_hash=stack.rebuilder.rebuild(tenant_a).plan_hash
    )
    assert fp_a in report_a.incinerated_fingerprints
    assert stack.repo.get_document(doc_a.id) is None
    assert stack.ledger.get_body(tenant_a, str(doc_a.id), fp_a) is None

    # Tenant B remains 100% intact, searchable, with 0 tombstones and intact Room 1 body.
    assert stack.purger.list_tombstones(tenant_b) == ()
    assert stack.ledger.list_events(tenant_b) == events_b_before
    assert stack.ledger.get_body(tenant_b, str(doc_b.id), fp_b) is not None
    assert _room2_snapshot(stack, tenant_b) == snap_b_before
    principal_b = Principal(
        user_id="owner-1",
        roles=["ops"],
        tenant_id=tenant_b,
        workspace_id="ws-core",
        context={"env": "prod", "region": "kr"},
    )
    assert doc_b.id in _search_doc_ids(stack, principal_b, "eta_cross_tenant_shared_text_813")

    # Rebuilding tenant B preserves tenant B's document and sees 0 incinerated fingerprints.
    report_b = stack.rebuilder.rebuild(
        tenant_b, dry_run=False, now=NOW, expected_plan_hash=stack.rebuilder.rebuild(tenant_b).plan_hash
    )
    assert report_b.incinerated_fingerprints == ()
    assert report_b.writes_performed == 0
    assert _room2_snapshot(stack, tenant_b) == snap_b_before


# ---------------------------------------------------------------------------
# 6. Zero New Migrations, Block Boundaries & Public OSS Hygiene
# ---------------------------------------------------------------------------


def test_zero_new_db_migrations_added_by_pr8():
    assert PURGE_MODULE_PATH.is_file(), f"Missing target module: {PURGE_MODULE_PATH}"
    assert REBUILD_MODULE_PATH.is_file(), f"Missing target module: {REBUILD_MODULE_PATH}"
    sql_files = sorted(p.name for p in MIGRATIONS_DIR.glob("*.sql"))
    assert "047_metabolism_ledger.sql" in sql_files
    assert "048_metabolism_apply.sql" in sql_files
    for name in sql_files:
        match = re.match(r"^(\d+)_", name)
        assert match is not None, f"Unexpected migration filename: {name}"
        number = int(match.group(1))
        assert number <= 48 or name in ("049_metabolism_monthly_approvals.sql", "050_healing_ledger.sql", "051_paid_call_owner_quarantine.sql", "052_memory_predecessor.sql", "053_project_log.sql"), f"PR 8 must add 0 new DB migrations beyond 001..048, found {name}"
        lower = name.lower()
        assert not any(word in lower for word in ("purge", "rebuild", "incinerat")), (
            f"PR 8 must not add a new purge/rebuild migration: {name}"
        )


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


def test_blocks_toml_registers_purge_and_rebuild_in_metabolism_ops_block():
    assert BLOCKS_TOML_PATH.is_file()
    spec = tomllib.loads(BLOCKS_TOML_PATH.read_text(encoding="utf-8"))
    metabolism_block = spec["blocks"]["metabolism"]
    assert metabolism_block["layer"] == "ops"
    assert PURGE_MODULE_NAME in metabolism_block["modules"]
    assert REBUILD_MODULE_NAME in metabolism_block["modules"]


def test_purge_and_rebuild_ast_respect_ops_boundaries_and_never_import_other_ops_or_host():
    assert PURGE_MODULE_PATH.is_file(), f"Missing target module: {PURGE_MODULE_PATH}"
    assert REBUILD_MODULE_PATH.is_file(), f"Missing target module: {REBUILD_MODULE_PATH}"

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

    for target in (PURGE_MODULE_PATH, REBUILD_MODULE_PATH):
        tree = ast.parse(target.read_text(encoding="utf-8"), filename=str(target))
        imported = _extract_imported_modules(tree, package="knowgate.metabolism")
        assert any(
            name == "knowgate.domain.metabolism" or name.startswith("knowgate.domain.metabolism.")
            for name in imported
        ), f"{target.name} must depend on knowgate.domain.metabolism"
        assert any(
            name == "knowgate.metabolism.ledger" or name.startswith("knowgate.metabolism.ledger.")
            for name in imported
        ), f"{target.name} must depend on knowgate.metabolism.ledger"
        violations = [
            name
            for name in sorted(imported)
            if name.startswith("<")
            or any(name == prefix or name.startswith(prefix + ".") for prefix in forbidden_ops_and_host)
        ]
        assert violations == [], f"Boundary violations in {target.name}: {violations}"


def test_boundaries_gate_passes_with_zero_known_violations_for_pr8():
    assert PURGE_MODULE_PATH.is_file(), f"Missing target module: {PURGE_MODULE_PATH}"
    assert REBUILD_MODULE_PATH.is_file(), f"Missing target module: {REBUILD_MODULE_PATH}"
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
    assert report["blocks"].get("metabolism", 0) >= 9


def test_pr8_files_pass_public_oss_hygiene():
    assert PURGE_MODULE_PATH.is_file(), f"Missing target module: {PURGE_MODULE_PATH}"
    assert REBUILD_MODULE_PATH.is_file(), f"Missing target module: {REBUILD_MODULE_PATH}"

    local_home_re = re.compile(r"(?:/Us" + r"ers/|/ho" + r"me/|[A-Za-z]:\\\\Us" + r"ers\\\\)")
    email_re = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
    rfc2606_domains = frozenset({"example.com", "example.org", "example.net", "example.invalid"})

    # New PR 8 files use full secret scanning (no false positives from legacy files).
    for target in (PURGE_MODULE_PATH, REBUILD_MODULE_PATH, Path(__file__).resolve()):
        text = target.read_text(encoding="utf-8")
        assert not has_any_secret_in_full(text), f"credential pattern detected in {target.name}"
        assert not local_home_re.search(text), f"local filesystem path detected in {target.name}"
        non_example_emails = [
            m.group(0) for m in email_re.finditer(text) if m.group(1).lower() not in rfc2606_domains
        ]
        assert non_example_emails == [], f"non-RFC2606 email detected in {target.name}: {non_example_emails}"

    # Pre-existing storage adapters modified for purge-archived guard use contains_secret to avoid keyword false positives.
    for repo_file in (MEMORY_REPO_PATH, POSTGRES_REPO_PATH):
        text = repo_file.read_text(encoding="utf-8")
        assert not contains_secret(text), f"credential pattern detected in {repo_file.name}"
        assert not local_home_re.search(text), f"local filesystem path detected in {repo_file.name}"
        non_example_emails = [
            m.group(0) for m in email_re.finditer(text) if m.group(1).lower() not in rfc2606_domains
        ]
        assert non_example_emails == [], f"non-RFC2606 email detected in {repo_file.name}: {non_example_emails}"
