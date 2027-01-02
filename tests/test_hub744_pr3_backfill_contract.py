"""HUB-744 PR 3 contract tests: Room 1 ledger backfill (`knowgate.metabolism.backfill`),
incremental `folder_sync` ledger recording, task completion (`complete_document`),
CLI exposure (`knowgate metabolism ledger-sync`, `knowgate metabolism complete`),
and isolated PG16 Forced RLS integration.

Executable failing contract tests written ahead of implementation for HUB-744 PR 3:
1. Backfill module (`knowgate.metabolism.backfill`):
   - Default `apply=False` preview: 0 events, 0 bodies, accurate classification counts & UTF-8 `estimated_body_bytes`.
   - `apply=True` (`observe`/`propose`): `mcp_memory` records fingerprint + body; already `ARCHIVED` (`metabolism_status=None`)
     records save + retirement (`retired=True`); `local_sync` and rawless `upload`/`notion`/`confluence`/`slack`/
     `task_hub_worklog` NEVER stitch chunks (`missing_raw_content`, 0 writes); `metabolism_status is not None` and
     Room 1 approval-demoted docs report `skipped_demoted` (0 writes); existing `knowledge_kind` is preserved;
     new docs use `default_knowledge_kind(doc)`.
   - Complete idempotency (2nd run adds 0 events/bodies), `batch_size` chunking, and mid-run interruption recovery.
   - Timestamp preservation (`occurred_at`): never uses execution `now`; matches `signals.py` (`updated_at` when
     `DriftStatus.SYNCED`, `created_at` otherwise).
   - Fail-Closed `mode=off` (`MetabolismForbiddenTransition`, 0 calls/writes) and tenant + workspace isolation.
2. Incremental `folder_sync` (`services/folder_sync.py`):
   - Unchanged on-disk markdown files backfill fingerprint + `body_ref` into Room 1 (0 bodies, 0 writes on `dry_run=True`,
     idempotent on repeat), skip approval-demoted docs, and preserve Save-First with sanitized logs on ledger errors.
3. Task completion (`complete_document` & `knowgate metabolism complete <doc_id>`):
   - Records `completed_at` for `mcp_memory` & `upload` preserving metadata so `evaluate_document`/`FirstPassPruner`
     emit `COMPOST` after `working_grace_period`; idempotent on identical `completed_at`; refuses non-body sources,
     unrecorded, approval-demoted, incinerated, `mode=off`, and cross-tenant IDs (0 writes).
4. CLI (`src/knowgate/cli.py`), PG16 Forced RLS (`knowgate_app`, skips without PG env), boundaries & hygiene.
"""

from __future__ import annotations

import ast
import importlib
import inspect
import json
import logging
import os
import re
import subprocess
import sys
import tomllib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Self
from uuid import UUID, uuid4

import hub_pg
import psycopg
import pytest
from cycle_pg import apply_migrations
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from knowgate import cli as cli_mod
from knowgate.adapters.ai.deterministic import DeterministicEmbeddingAdapter
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.config import Settings
from knowgate.domain import metabolism as dom
from knowgate.domain import ports as domain_ports
from knowgate.domain.models import (
    DocumentCreateRequest,
    DocumentRecord,
    DocumentStatus,
    DriftStatus,
    KnowledgeTier,
)
from knowgate.domain.secret_text import contains_secret, has_any_secret_in_full
from knowgate.metabolism import ledger as ledger_mod
from knowgate.metabolism.ledger import (
    InMemoryMetabolismLedger,
    MetabolismMode,
    PostgresMetabolismLedger,
)
from knowgate.metabolism.pruner import FirstPassPruner
from knowgate.metabolism.recorder import MetabolismLedgerRecorder, build_document_ledger
from knowgate.metabolism.signals import PostgresMetabolismSignalReader
from knowgate.services.folder_sync import sync_markdown_folder
from knowgate.services.knowledge_service import KnowledgeService

ROOT = Path(__file__).resolve().parents[1]
DOMAIN_DIR = ROOT / "src" / "knowgate" / "domain"
FOLDER_SYNC_PATH = ROOT / "src" / "knowgate" / "services" / "folder_sync.py"
BACKFILL_MODULE_NAME = "knowgate.metabolism.backfill"
BACKFILL_PATH = ROOT / "src" / "knowgate" / "metabolism" / "backfill.py"
CLI_PATH = ROOT / "src" / "knowgate" / "cli.py"
BLOCKS_TOML_PATH = ROOT / "tools" / "boundaries" / "blocks.toml"
MIGRATIONS_DIR = ROOT / "db" / "migrations"
CHECK_BOUNDARIES_SCRIPT = ROOT / "tools" / "check_boundaries.py"

NOW = datetime(2027, 10, 1, 12, 0, tzinfo=UTC)
DAY = timedelta(days=1)


def _backfill_mod():
    try:
        return importlib.import_module(BACKFILL_MODULE_NAME)
    except ModuleNotFoundError as exc:
        pytest.fail(f"{BACKFILL_MODULE_NAME} must be implemented: {exc}")


def _fresh_tenant(prefix: str = "hub744-pr3") -> str:
    return f"{prefix}-{uuid4().hex[:12]}"


def _settings(**overrides: Any) -> Settings:
    return Settings(_env_file=None, **overrides)


def _make_doc(
    *,
    doc_id: UUID | None = None,
    tenant_id: str = "tenant-alpha",
    workspace_id: str = "ws-core",
    title: str = "Backfill Sample",
    tier: KnowledgeTier = KnowledgeTier.GROUP,
    owner_id: str = "owner-1",
    allowed_roles: list[str] | None = None,
    scope_labels: dict[str, str] | None = None,
    tags: list[str] | None = None,
    status: DocumentStatus = DocumentStatus.ACTIVE,
    drift_status: DriftStatus = DriftStatus.SYNCED,
    metabolism_status: str | None = None,
    source_type: str = "mcp_memory",
    source_filename: str = "mcp/notes/sample.md",
    raw_content: str | None = "alpha memo body",
    linked_repo: str | None = None,
    created_at: datetime | None = None,
    updated_at: datetime | None = None,
) -> DocumentRecord:
    resolved_updated = updated_at or (NOW - 10 * DAY)
    resolved_created = created_at or (resolved_updated - 5 * DAY)
    return DocumentRecord(
        id=doc_id or uuid4(), tenant_id=tenant_id, workspace_id=workspace_id, title=title, tier=tier,
        owner_id=owner_id, allowed_roles=["ops"] if allowed_roles is None else list(allowed_roles),
        scope_labels={"env": "prod"} if scope_labels is None else dict(scope_labels),
        tags=[] if tags is None else list(tags), status=status, drift_status=drift_status,
        metabolism_status=metabolism_status, source_type=source_type, source_filename=source_filename,
        raw_content=raw_content, linked_repo=linked_repo, created_at=resolved_created, updated_at=resolved_updated,
    )


def _save_with_chunks(
    repo: InMemoryKnowledgeRepository,
    doc: DocumentRecord,
    chunk_text: str = "chunk text that must never be stitched into a fake fingerprint",
) -> DocumentRecord:
    connector, embedder = MarkdownFileConnector(), DeterministicEmbeddingAdapter()
    return repo.save_document(doc, connector.parse_and_chunk(doc, doc.raw_content or chunk_text, embedder))


def _ingest_req(
    tenant_id: str, title: str, content: str, *, workspace_id: str = "ws-core",
    tier: KnowledgeTier = KnowledgeTier.GROUP, owner_id: str = "owner-1",
    allowed_roles: list[str] | None = None, tags: list[str] | None = None,
    source_type: str = "mcp_memory", source_filename: str = "mcp/notes/work.md",
    linked_repo: str | None = None,
) -> DocumentCreateRequest:
    return DocumentCreateRequest(
        tenant_id=tenant_id, workspace_id=workspace_id, title=title, content=content, tier=tier,
        owner_id=owner_id, allowed_roles=["ops"] if allowed_roles is None else list(allowed_roles),
        tags=[] if tags is None else list(tags), source_type=source_type, source_filename=source_filename,
        linked_repo=linked_repo,
    )


def _append_demotion(ledger: InMemoryMetabolismLedger, doc: DocumentRecord, *, occurred_at: datetime = NOW - 3 * DAY) -> None:
    existing = ledger.list_events(doc.tenant_id, document_id=str(doc.id))
    assert existing, "document must have an initial event before appending demotion"
    last_seq = max(e.sequence for e in ledger.list_events(doc.tenant_id))
    ledger.append_event(dom.LedgerEvent(
        event_id=f"evt-demote-{uuid4().hex[:10]}", sequence=last_seq + 1, kind=dom.LedgerEventKind.STATUS_CHANGED,
        document_id=str(doc.id), content_fingerprint=existing[-1].content_fingerprint, body_ref=existing[-1].body_ref,
        knowledge_kind=existing[-1].knowledge_kind, access=dom.access_of(doc), occurred_at=occurred_at,
        target_status=dom.Room2Status.QUARANTINE, approval_id=f"appr-{uuid4().hex[:8]}", reason="approved quarantine",
    ))


class _SpyLedger:
    def __init__(self, mode: MetabolismMode = MetabolismMode.OFF) -> None:
        self._mode, self.calls = mode, []

    @property
    def mode(self) -> MetabolismMode:
        return self._mode

    def append_event(self, event):
        self.calls.append("append_event")

    def list_events(self, tenant_id: str, *, document_id: str | None = None):
        self.calls.append("list_events")
        return ()

    def store_body(self, body):
        self.calls.append("store_body")

    def get_body(self, tenant_id: str, document_id: str, content_fingerprint: str):
        self.calls.append("get_body")

    def delete_body(self, tenant_id: str, document_id: str, content_fingerprint: str) -> bool:
        self.calls.append("delete_body")
        return False

    def record_document_saved(self, doc, **kwargs):
        self.calls.append("record_document_saved")

    def append_planned(self, doc, plan, **kwargs):
        self.calls.append("append_planned")
        return ()


class _FaultyLedgerProxy:
    """Delegates to InMemoryMetabolismLedger and fails on the N-th write call to test resumability."""

    def __init__(self, inner: InMemoryMetabolismLedger, *, fail_on_write: int | None = None) -> None:
        self._inner, self.fail_on_write, self.write_attempts = inner, fail_on_write, 0

    @property
    def mode(self) -> MetabolismMode:
        return self._inner.mode

    def _check_fault(self) -> None:
        self.write_attempts += 1
        if self.fail_on_write is not None and self.write_attempts == self.fail_on_write:
            raise RuntimeError("simulated mid-batch interruption")

    def append_event(self, event):
        self._check_fault()
        return self._inner.append_event(event)

    def list_events(self, tenant_id: str, *, document_id: str | None = None):
        return self._inner.list_events(tenant_id, document_id=document_id)

    def store_body(self, body):
        self._check_fault()
        return self._inner.store_body(body)

    def get_body(self, tenant_id: str, document_id: str, content_fingerprint: str):
        return self._inner.get_body(tenant_id, document_id, content_fingerprint)

    def delete_body(self, tenant_id: str, document_id: str, content_fingerprint: str) -> bool:
        return self._inner.delete_body(tenant_id, document_id, content_fingerprint)

    def record_document_saved(self, doc, **kwargs):
        self._check_fault()
        return self._inner.record_document_saved(doc, **kwargs)

    def append_planned(self, doc, plan, **kwargs):
        self._check_fault()
        return self._inner.append_planned(doc, plan, **kwargs)


class _FailingDocumentLedger:
    def __init__(self, error_message: str) -> None:
        self.error_message, self.calls = error_message, []

    def _boom(self, op: str, doc: DocumentRecord) -> None:
        self.calls.append((op, doc.id))
        raise RuntimeError(self.error_message)

    def record_saved(self, doc: DocumentRecord, *, raw_content: str | None = None) -> None:
        self._boom("record_saved", doc)

    def sync_document(
        self, doc: DocumentRecord, *, raw_content: str | None = None,
        retire_reason: str = "archived", reinstate_reason: str = "unarchived",
    ) -> None:
        self._boom("sync_document", doc)

    def record_verified(self, doc: DocumentRecord, *, raw_content: str | None = None) -> None:
        self._boom("record_verified", doc)

    def retire_for_purge(self, doc: DocumentRecord, *, reason: str = "purged") -> None:
        self._boom("retire_for_purge", doc)


class _ContextInMemoryRepo(InMemoryKnowledgeRepository):
    """InMemoryKnowledgeRepository with no-op context manager for CLI monkeypatch tests."""

    def open(self) -> None:
        return None

    def close(self) -> None:
        return None

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info: object) -> None:
        return None


@pytest.fixture(scope="module")
def pg_admin_url() -> str:
    return (
        os.getenv(hub_pg.ADMIN_ENV)
        or os.getenv("KNOWGATE_LIVE_PG_URL")
        or os.getenv("KNOWGATE_TEST_PG_URL")
        or hub_pg.missing_postgres()
    )


@pytest.fixture(scope="module")
def pg_048(pg_admin_url: str):
    migrations = [p.name for p in sorted(hub_pg.MIGRATIONS.glob("*.sql")) if p.name <= "048_zzzz"]
    assert "047_metabolism_ledger.sql" in migrations and "048_metabolism_apply.sql" in migrations
    with hub_pg.provisioned_dsn(pg_admin_url) as dsn:
        hub_pg.require_unprivileged_role(dsn)
        admin_dsn = make_conninfo(pg_admin_url, dbname=conninfo_to_dict(dsn)["dbname"])
        apply_migrations(pg_admin_url, dsn, *migrations)
        with psycopg.connect(admin_dsn, autocommit=True) as admin, PostgresKnowledgeRepository(dsn) as repo:
            yield SimpleNamespace(dsn=dsn, admin=admin, repo=repo)


# ---------------------------------------------------------------------------
# 1. Backfill Module (`knowgate.metabolism.backfill`) Contracts
# ---------------------------------------------------------------------------


def test_backfill_module_public_api_and_signatures_contract():
    mod = _backfill_mod()
    for name in ("BackfillStatus", "BackfillItem", "BackfillReport", "CompletionResult", "backfill_ledger", "complete_document"):
        assert hasattr(mod, name), f"{BACKFILL_MODULE_NAME} must export {name}"

    assert {m.value for m in mod.BackfillStatus} == {
        "recordable", "recorded", "already_recorded", "missing_raw_content", "skipped_demoted",
    }

    bf_sig = inspect.signature(mod.backfill_ledger)
    assert bf_sig.parameters["apply"].default is False
    assert bf_sig.parameters["workspace_id"].default is None
    assert bf_sig.parameters["batch_size"].default >= 1
    assert bf_sig.parameters["tenant_id"].kind is inspect.Parameter.KEYWORD_ONLY

    comp_sig = inspect.signature(mod.complete_document)
    for param in ("tenant_id", "document_id", "completed_at"):
        assert param in comp_sig.parameters and comp_sig.parameters[param].kind is inspect.Parameter.KEYWORD_ONLY
    assert comp_sig.parameters["completed_at"].default is None


def test_backfill_dry_run_default_writes_zero_and_classifies_all_document_kinds():
    mod = _backfill_mod()
    repo, ledger = InMemoryKnowledgeRepository(), InMemoryMetabolismLedger(mode=MetabolismMode.OBSERVE)
    tenant_id, other_tenant = _fresh_tenant("dry"), _fresh_tenant("other")

    memo_active_body = "활성 메모 본문 한글 UTF-8 bytes check"
    memo_arch_body = "보관된 일반 메모 원문"
    doc_active = _save_with_chunks(repo, _make_doc(tenant_id=tenant_id, title="Active", raw_content=memo_active_body))
    doc_archived = _save_with_chunks(repo, _make_doc(
        tenant_id=tenant_id, title="Archived", status=DocumentStatus.ARCHIVED,
        metabolism_status=None, raw_content=memo_arch_body,
    ))
    doc_recorded = _save_with_chunks(repo, _make_doc(tenant_id=tenant_id, title="Recorded", raw_content="already in room 1"))
    ledger.record_document_saved(doc_recorded, occurred_at=doc_recorded.updated_at)

    missing_docs = [
        _save_with_chunks(
            repo,
            _make_doc(
                tenant_id=tenant_id, title=f"Rawless {src}", source_type=src,
                source_filename=fname, linked_repo="org/repo", raw_content=None,
            ),
            chunk_text=f"chunk body for {src} must never be stitched",
        )
        for src, fname in (
            ("local_sync", "docs/guide.md"), ("upload", "spec.md"), ("notion", "notion/page.md"),
            ("confluence", "conf/runbook.md"), ("slack", "slack/thread.md"), ("task_hub_worklog", "worklog/HUB-744.md"),
        )
    ]

    doc_dem_r2 = _save_with_chunks(repo, _make_doc(
        tenant_id=tenant_id, status=DocumentStatus.ARCHIVED, metabolism_status="cold_archive", raw_content="demoted r2",
    ))
    doc_dem_r1 = _save_with_chunks(repo, _make_doc(tenant_id=tenant_id, raw_content="demoted r1"))
    ledger.record_document_saved(doc_dem_r1, occurred_at=doc_dem_r1.updated_at)
    _append_demotion(ledger, doc_dem_r1)
    _save_with_chunks(repo, _make_doc(tenant_id=other_tenant, title="Other", raw_content="tenant B memo"))

    events_before = ledger.list_events(tenant_id)
    report = mod.backfill_ledger(repo, ledger, tenant_id=tenant_id)

    assert report.apply is False and report.mode is MetabolismMode.OBSERVE and report.tenant_id == tenant_id
    assert (report.scanned_documents, report.recordable_count, report.recorded_count) == (11, 2, 0)
    assert (report.already_recorded_count, report.missing_raw_content_count, report.skipped_demoted_count) == (1, 6, 2)
    assert (report.events_appended, report.bodies_stored) == (0, 0)
    assert report.estimated_body_bytes == len(memo_active_body.encode("utf-8")) + len(memo_arch_body.encode("utf-8"))

    by_id = {item.document_id: item for item in report.items}
    assert by_id[str(doc_active.id)].status is mod.BackfillStatus.RECORDABLE
    assert by_id[str(doc_active.id)].estimated_body_bytes == len(memo_active_body.encode("utf-8"))
    assert by_id[str(doc_archived.id)].status is mod.BackfillStatus.RECORDABLE
    assert by_id[str(doc_recorded.id)].status is mod.BackfillStatus.ALREADY_RECORDED
    for md in missing_docs:
        assert by_id[str(md.id)].status is mod.BackfillStatus.MISSING_RAW_CONTENT and by_id[str(md.id)].estimated_body_bytes == 0
    assert by_id[str(doc_dem_r2.id)].status is mod.BackfillStatus.SKIPPED_DEMOTED
    assert by_id[str(doc_dem_r1.id)].status is mod.BackfillStatus.SKIPPED_DEMOTED

    assert ledger.list_events(tenant_id) == events_before
    assert ledger.get_body(tenant_id, str(doc_active.id), dom.fingerprint_content(memo_active_body)) is None
    assert ledger.get_body(tenant_id, str(doc_archived.id), dom.fingerprint_content(memo_arch_body)) is None
    assert ledger.list_events(other_tenant) == ()


@pytest.mark.parametrize("mode", [MetabolismMode.OBSERVE, MetabolismMode.PROPOSE])
def test_backfill_apply_records_memory_and_archived_retire_preserves_kind_and_is_idempotent(mode):
    mod = _backfill_mod()
    repo, ledger = InMemoryKnowledgeRepository(), InMemoryMetabolismLedger(mode=mode)
    tenant_id = _fresh_tenant(f"apply-{mode.value}")

    ssot_body, work_body, arch_body = "evergreen decision body", "working scratchpad body", "archived ordinary memo"
    doc_ssot = _save_with_chunks(repo, _make_doc(tenant_id=tenant_id, tags=["ssot"], raw_content=ssot_body))
    doc_work = _save_with_chunks(repo, _make_doc(tenant_id=tenant_id, tags=[], raw_content=work_body))
    doc_arch = _save_with_chunks(repo, _make_doc(
        tenant_id=tenant_id, status=DocumentStatus.ARCHIVED, metabolism_status=None, raw_content=arch_body,
    ))

    # Already recorded as EVERGREEN -> tags cleared & roles changed -> update preserves EVERGREEN
    doc_keep = _save_with_chunks(repo, _make_doc(
        tenant_id=tenant_id, tags=["ssot"], allowed_roles=["ops"], raw_content="preserved evergreen body",
    ))
    ledger.record_document_saved(doc_keep, knowledge_kind=dom.KnowledgeKind.EVERGREEN, occurred_at=doc_keep.updated_at)
    repo._docs[doc_keep.id] = doc_keep.model_copy(update={"tags": [], "allowed_roles": ["security"]})

    rawless_ids = [
        _save_with_chunks(repo, _make_doc(
            tenant_id=tenant_id, source_type=src, source_filename=f"{src}/item.md", raw_content=None,
        ), chunk_text=f"chunk for {src}").id
        for src in ("local_sync", "upload", "notion", "confluence", "slack", "task_hub_worklog")
    ]
    doc_dem_r2 = _save_with_chunks(repo, _make_doc(
        tenant_id=tenant_id, status=DocumentStatus.ARCHIVED, metabolism_status="quarantine", raw_content="dem r2",
    ))
    doc_dem_r1 = _save_with_chunks(repo, _make_doc(tenant_id=tenant_id, raw_content="dem r1"))
    ledger.record_document_saved(doc_dem_r1, occurred_at=doc_dem_r1.updated_at)
    _append_demotion(ledger, doc_dem_r1)
    dem_r1_before = ledger.list_events(tenant_id, document_id=str(doc_dem_r1.id))

    first = mod.backfill_ledger(repo, ledger, tenant_id=tenant_id, apply=True)
    assert first.apply is True and (first.recordable_count, first.recorded_count, first.events_appended) == (4, 4, 4)
    assert (first.bodies_stored, first.missing_raw_content_count, first.skipped_demoted_count) == (3, 6, 2)

    ev_ssot = ledger.list_events(tenant_id, document_id=str(doc_ssot.id))
    assert len(ev_ssot) == 1 and ev_ssot[0].knowledge_kind is dom.KnowledgeKind.EVERGREEN
    assert ledger.get_body(tenant_id, str(doc_ssot.id), dom.fingerprint_content(ssot_body)).raw_content == ssot_body

    ev_work = ledger.list_events(tenant_id, document_id=str(doc_work.id))
    assert len(ev_work) == 1 and ev_work[0].knowledge_kind is dom.KnowledgeKind.WORKING
    assert ledger.get_body(tenant_id, str(doc_work.id), dom.fingerprint_content(work_body)).raw_content == work_body

    ev_arch = ledger.list_events(tenant_id, document_id=str(doc_arch.id))
    assert len(ev_arch) == 1 and ev_arch[0].target_status is dom.Room2Status.COLD_ARCHIVE
    assert (ev_arch[0].reason or "").startswith("retired:") and ev_arch[0].approval_id is None
    rec_arch = dom.replay_document_events(ev_arch)
    assert rec_arch is not None and rec_arch.status is dom.Room2Status.COLD_ARCHIVE and rec_arch.retired is True
    assert ledger.get_body(tenant_id, str(doc_arch.id), dom.fingerprint_content(arch_body)).raw_content == arch_body

    ev_keep = ledger.list_events(tenant_id, document_id=str(doc_keep.id))
    assert len(ev_keep) == 2 and ev_keep[-1].knowledge_kind is dom.KnowledgeKind.EVERGREEN
    assert ev_keep[-1].access.allowed_roles == ("security",)

    for rid in rawless_ids:
        assert ledger.list_events(tenant_id, document_id=str(rid)) == ()
    assert ledger.list_events(tenant_id, document_id=str(doc_dem_r2.id)) == ()
    assert ledger.list_events(tenant_id, document_id=str(doc_dem_r1.id)) == dem_r1_before

    # Complete idempotency on 2nd run
    events_after_first = ledger.list_events(tenant_id)
    second = mod.backfill_ledger(repo, ledger, tenant_id=tenant_id, apply=True)
    assert (second.recordable_count, second.recorded_count, second.events_appended, second.bodies_stored) == (0, 0, 0, 0)
    assert second.estimated_body_bytes == 0 and second.already_recorded_count == 4
    assert ledger.list_events(tenant_id) == events_after_first


def test_backfill_batching_and_resumability_after_mid_run_interruption():
    mod = _backfill_mod()
    tenant_id = _fresh_tenant("batch")

    for bad_size in (0, -3):
        with pytest.raises(ValueError):
            mod.backfill_ledger(
                InMemoryKnowledgeRepository(), InMemoryMetabolismLedger(mode=MetabolismMode.OBSERVE),
                tenant_id=tenant_id, batch_size=bad_size,
            )

    repo1, ledger1 = InMemoryKnowledgeRepository(), InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    docs1 = [_save_with_chunks(repo1, _make_doc(tenant_id=tenant_id, raw_content=f"batch body {i}")) for i in range(5)]
    rep = mod.backfill_ledger(repo1, ledger1, tenant_id=tenant_id, apply=True, batch_size=2)
    assert (rep.batch_size, rep.batches_processed, rep.recorded_count, rep.events_appended, rep.bodies_stored) == (2, 3, 5, 5, 5)
    assert all(len(ledger1.list_events(tenant_id, document_id=str(d.id))) == 1 for d in docs1)

    # Interrupt on 3rd write -> 2 committed -> resume completes remaining 3 with 0 gaps and 0 duplicates
    repo2, inner = InMemoryKnowledgeRepository(), InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    docs2 = [_save_with_chunks(repo2, _make_doc(tenant_id=tenant_id, raw_content=f"resume body {i}")) for i in range(5)]
    faulty = _FaultyLedgerProxy(inner, fail_on_write=3)
    with pytest.raises(RuntimeError, match="interruption"):
        mod.backfill_ledger(repo2, faulty, tenant_id=tenant_id, apply=True, batch_size=2)
    assert len(inner.list_events(tenant_id)) == 2

    faulty.fail_on_write = None
    resumed = mod.backfill_ledger(repo2, faulty, tenant_id=tenant_id, apply=True, batch_size=2)
    assert (resumed.already_recorded_count, resumed.recorded_count, resumed.events_appended, resumed.bodies_stored) == (2, 3, 3, 3)
    assert len(inner.list_events(tenant_id)) == 5
    for d in docs2:
        evts = inner.list_events(tenant_id, document_id=str(d.id))
        assert len(evts) == 1 and inner.get_body(tenant_id, str(d.id), evts[0].content_fingerprint) is not None


def test_backfill_preserves_original_timestamps_matching_signals_rules():
    mod = _backfill_mod()
    repo, ledger = InMemoryKnowledgeRepository(), InMemoryMetabolismLedger(mode=MetabolismMode.OBSERVE)
    tenant_id = _fresh_tenant("timestamps")
    t_created, t_updated = datetime(2026, 1, 10, 9, 0, tzinfo=UTC), datetime(2026, 3, 15, 14, 30, tzinfo=UTC)

    doc_synced = _save_with_chunks(repo, _make_doc(
        tenant_id=tenant_id, drift_status=DriftStatus.SYNCED, raw_content="synced doc",
        created_at=t_created, updated_at=t_updated,
    ))
    doc_stale = _save_with_chunks(repo, _make_doc(
        tenant_id=tenant_id, drift_status=DriftStatus.STALE_SUSPECTED, raw_content="stale doc",
        created_at=t_created, updated_at=t_updated,
    ))
    doc_review = _save_with_chunks(repo, _make_doc(
        tenant_id=tenant_id, drift_status=DriftStatus.NEEDS_REVIEW, raw_content="review doc",
        created_at=t_created, updated_at=t_updated,
    ))

    before_run = datetime.now(UTC)
    assert mod.backfill_ledger(repo, ledger, tenant_id=tenant_id, apply=True).recorded_count == 3

    ev_synced = ledger.list_events(tenant_id, document_id=str(doc_synced.id))[0]
    ev_stale = ledger.list_events(tenant_id, document_id=str(doc_stale.id))[0]
    ev_review = ledger.list_events(tenant_id, document_id=str(doc_review.id))[0]
    assert ev_synced.occurred_at == t_updated
    assert ev_stale.occurred_at == t_created
    assert ev_review.occurred_at == t_created
    assert all(evt.occurred_at < before_run - timedelta(days=30) for evt in (ev_synced, ev_stale, ev_review))


def test_backfill_off_mode_fail_closed_and_tenant_workspace_isolation():
    mod = _backfill_mod()
    repo = InMemoryKnowledgeRepository()
    tenant_a, tenant_b = _fresh_tenant("iso-a"), _fresh_tenant("iso-b")
    d_a1 = _save_with_chunks(repo, _make_doc(tenant_id=tenant_a, workspace_id="ws-1", raw_content="a1"))
    d_a2 = _save_with_chunks(repo, _make_doc(tenant_id=tenant_a, workspace_id="ws-2", raw_content="a2"))
    d_b1 = _save_with_chunks(repo, _make_doc(tenant_id=tenant_b, workspace_id="ws-1", raw_content="b1"))

    spy_off = _SpyLedger(mode=MetabolismMode.OFF)
    for apply_flag in (False, True):
        with pytest.raises(dom.MetabolismForbiddenTransition):
            mod.backfill_ledger(repo, spy_off, tenant_id=tenant_a, apply=apply_flag)
    assert spy_off.calls == []

    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    rep_ws1 = mod.backfill_ledger(repo, ledger, tenant_id=tenant_a, workspace_id="ws-1", apply=True)
    assert rep_ws1.scanned_documents == 1 and rep_ws1.recorded_count == 1
    assert len(ledger.list_events(tenant_a, document_id=str(d_a1.id))) == 1
    assert ledger.list_events(tenant_a, document_id=str(d_a2.id)) == () and ledger.list_events(tenant_b, document_id=str(d_b1.id)) == ()

    rep_all = mod.backfill_ledger(repo, ledger, tenant_id=tenant_a, workspace_id=None, apply=True)
    assert rep_all.scanned_documents == 2 and rep_all.already_recorded_count == 1 and rep_all.recorded_count == 1
    assert len(ledger.list_events(tenant_a, document_id=str(d_a2.id))) == 1 and ledger.list_events(tenant_b) == ()


# ---------------------------------------------------------------------------
# 2. Incremental Folder Sync Ledger Recording (`services/folder_sync.py`)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("mode", [MetabolismMode.OBSERVE, MetabolismMode.PROPOSE])
def test_folder_sync_unchanged_documents_backfill_ledger_idempotently_without_bodies(tmp_path: Path, mode):
    repo, connector = InMemoryKnowledgeRepository(), MarkdownFileConnector()
    embedder, freshness = DeterministicEmbeddingAdapter(), GitHashFreshnessAdapter()
    tenant_id = _fresh_tenant(f"fs-inc-{mode.value}")

    plain_body = "# Plain Note\n\nUnchanged plain markdown body.\n"
    fm_body = "# Frontmatter Guide\n\nUnchanged ssot markdown body.\n"
    (tmp_path / "plain.md").write_text(plain_body, encoding="utf-8")
    (tmp_path / "guide.md").write_text(f"---\ntitle: Frontmatter Guide\ntags:\n  - ssot\n---\n{fm_body}", encoding="utf-8")

    # Pre-ledger sync (ledger=None)
    svc_off = KnowledgeService(repo, connector, embedder, freshness, ledger=None)
    assert sync_markdown_folder(svc_off, tmp_path, tenant_id=tenant_id, workspace_id="ws-core").created == 2

    ledger = InMemoryMetabolismLedger(mode=mode)
    svc_on = KnowledgeService(repo, connector, embedder, freshness, ledger=MetabolismLedgerRecorder(ledger))

    # dry_run=True on unchanged -> 0 ledger writes
    dry_rep = sync_markdown_folder(svc_on, tmp_path, tenant_id=tenant_id, workspace_id="ws-core", dry_run=True)
    assert dry_rep.unchanged == 2 and ledger.list_events(tenant_id) == ()

    # Real sync on unchanged -> records fingerprint + body_ref (0 bodies!)
    inc_rep = sync_markdown_folder(svc_on, tmp_path, tenant_id=tenant_id, workspace_id="ws-core", dry_run=False)
    assert inc_rep.unchanged == 2 and inc_rep.created == 0 and inc_rep.updated == 0

    docs = {d.source_filename: d for d in repo.list_documents(tenant_id=tenant_id, workspace_id="ws-core")}
    for fname, expected_body, expected_kind in (
        ("plain.md", plain_body, dom.KnowledgeKind.WORKING),
        ("guide.md", fm_body, dom.KnowledgeKind.EVERGREEN),
    ):
        doc, fp = docs[fname], dom.fingerprint_content(expected_body)
        evts = ledger.list_events(tenant_id, document_id=str(doc.id))
        assert len(evts) == 1 and evts[0].content_fingerprint == fp and evts[0].knowledge_kind is expected_kind
        assert evts[0].body_ref is not None and evts[0].body_ref.startswith("local_sync:")
        assert ledger.get_body(tenant_id, str(doc.id), fp) is None

    # Repeat unchanged sync -> strictly idempotent (0 new events)
    events_after_inc = ledger.list_events(tenant_id)
    assert sync_markdown_folder(svc_on, tmp_path, tenant_id=tenant_id, workspace_id="ws-core", dry_run=False).unchanged == 2
    assert ledger.list_events(tenant_id) == events_after_inc


def test_folder_sync_unchanged_skips_approval_demoted_and_preserves_save_first_on_ledger_error(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
):
    repo, connector = InMemoryKnowledgeRepository(), MarkdownFileConnector()
    embedder, freshness = DeterministicEmbeddingAdapter(), GitHashFreshnessAdapter()
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    svc = KnowledgeService(repo, connector, embedder, freshness, ledger=MetabolismLedgerRecorder(ledger))
    tenant_id = _fresh_tenant("fs-guard")

    # Keep files on disk so EmptySyncFolderError (#61) is respected throughout
    (tmp_path / "keep.md").write_text("# Keep\n\nNormal unchanged file.\n", encoding="utf-8")
    (tmp_path / "r1_demoted.md").write_text("# R1 Demoted\n\nDemoted in Room 1 ledger.\n", encoding="utf-8")
    (tmp_path / "r2_demoted.md").write_text("# R2 Demoted\n\nDemoted in Room 2 status.\n", encoding="utf-8")

    assert sync_markdown_folder(svc, tmp_path, tenant_id=tenant_id, workspace_id="ws-core").created == 3
    by_name = {d.source_filename: d for d in repo.list_documents(tenant_id=tenant_id, workspace_id="ws-core")}

    doc_r1, doc_r2 = by_name["r1_demoted.md"], by_name["r2_demoted.md"]
    _append_demotion(ledger, doc_r1)
    r1_before = ledger.list_events(tenant_id, document_id=str(doc_r1.id))
    repo._docs[doc_r2.id] = doc_r2.model_copy(update={"status": DocumentStatus.ARCHIVED, "metabolism_status": "cold_archive"})
    r2_before = ledger.list_events(tenant_id, document_id=str(doc_r2.id))

    rep = sync_markdown_folder(svc, tmp_path, tenant_id=tenant_id, workspace_id="ws-core")
    assert any(f.path == "r1_demoted.md" and f.action == "unchanged" for f in rep.files)
    assert any(f.path == "r2_demoted.md" and f.action == "skipped_demoted" for f in rep.files)
    assert ledger.list_events(tenant_id, document_id=str(doc_r1.id)) == r1_before
    replayed_r1 = dom.replay_document_events(ledger.list_events(tenant_id, document_id=str(doc_r1.id)))
    assert replayed_r1 is not None and replayed_r1.status is dom.Room2Status.QUARANTINE and replayed_r1.retired is False
    assert ledger.list_events(tenant_id, document_id=str(doc_r2.id)) == r2_before

    # Save-First on ledger error during unchanged sync: succeeds & logs warning without raw text/secret/exception message
    raw_canary = "CANARY_FOLDER_UNCHANGED_TEXT_744"
    secret_canary = "sk" + "-proj-" + "folderfail0123456789abcdef0123456"
    assert has_any_secret_in_full(secret_canary)

    (tmp_path / "keep.md").write_text(f"# Keep\n\n{raw_canary}\n", encoding="utf-8")
    svc_off = KnowledgeService(repo, connector, embedder, freshness, ledger=None)
    assert sync_markdown_folder(svc_off, tmp_path, tenant_id=tenant_id, workspace_id="ws-core").updated == 1

    failing_ledger = _FailingDocumentLedger(f"ledger_error_msg raw={raw_canary} secret={secret_canary}")
    svc_fail = KnowledgeService(repo, connector, embedder, freshness, ledger=failing_ledger)
    with caplog.at_level(logging.WARNING, logger="knowgate"):
        fail_rep = sync_markdown_folder(svc_fail, tmp_path, tenant_id=tenant_id, workspace_id="ws-core")
    assert fail_rep.unchanged >= 1 and fail_rep.problems == []
    assert any(op == "sync_document" for op, _ in failing_ledger.calls)
    logs = "\n".join(rec.getMessage() for rec in caplog.records)
    assert len(caplog.records) >= 1 and raw_canary not in logs and secret_canary not in logs and "ledger_error_msg" not in logs
    assert not has_any_secret_in_full(logs)


# ---------------------------------------------------------------------------
# 3. Task Completion Timestamp (`complete_document`) & Compost Evaluation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("mode", [MetabolismMode.OBSERVE, MetabolismMode.PROPOSE])
@pytest.mark.parametrize("source_type", ["mcp_memory", "upload"])
def test_complete_document_records_completed_at_preserves_metadata_and_enables_compost(mode, source_type):
    mod = _backfill_mod()
    repo, ledger = InMemoryKnowledgeRepository(), InMemoryMetabolismLedger(mode=mode)
    svc = KnowledgeService(
        repo, MarkdownFileConnector(), DeterministicEmbeddingAdapter(), GitHashFreshnessAdapter(),
        ledger=MetabolismLedgerRecorder(ledger),
    )
    tenant_id = _fresh_tenant(f"complete-{mode.value}-{source_type}")
    doc, _ = svc.ingest_document(_ingest_req(
        tenant_id, "Task Working Note", f"Working task notes for {source_type}.",
        tags=[], source_type=source_type, source_filename=f"work/{source_type}.md",
    ))
    if source_type == "upload":
        assert doc.raw_content is None

    initial_rec = dom.replay_document_events(ledger.list_events(tenant_id, document_id=str(doc.id)))
    assert initial_rec is not None and initial_rec.completed_at is None and initial_rec.knowledge_kind is dom.KnowledgeKind.WORKING

    t_done = datetime(2027, 9, 1, 9, 0, tzinfo=UTC)
    res = mod.complete_document(repo, ledger, tenant_id=tenant_id, document_id=doc.id, completed_at=t_done)
    assert (res.tenant_id, res.document_id, res.completed_at, res.appended) == (tenant_id, str(doc.id), t_done, True)
    assert res.event_id is not None and res.knowledge_kind is dom.KnowledgeKind.WORKING
    assert res.content_fingerprint == initial_rec.content_fingerprint

    after_evts = ledger.list_events(tenant_id, document_id=str(doc.id))
    assert len(after_evts) == 2
    replayed = dom.replay_document_events(after_evts)
    assert replayed is not None and replayed.completed_at == t_done
    assert (replayed.content_fingerprint, replayed.knowledge_kind, replayed.access, replayed.last_verified_at) == (
        initial_rec.content_fingerprint, initial_rec.knowledge_kind, initial_rec.access, initial_rec.last_verified_at,
    )

    # domain/metabolism.py compost evaluation triggers after working_grace_period (14d)
    assert dom.evaluate_document(replayed, (), now=t_done + 13 * DAY).recommended_action is dom.MetabolismAction.KEEP
    eligible = dom.evaluate_document(replayed, (), now=t_done + 15 * DAY)
    assert eligible.recommended_action is dom.MetabolismAction.COMPOST
    assert eligible.target_status is dom.Room2Status.COMPOSTED and "working_grace_period_exceeded" in eligible.reasons

    # Idempotent on repeated call with identical completed_at
    res_repeat = mod.complete_document(repo, ledger, tenant_id=tenant_id, document_id=doc.id, completed_at=t_done)
    assert res_repeat.appended is False and res_repeat.event_id is None and res_repeat.completed_at == t_done
    assert ledger.list_events(tenant_id, document_id=str(doc.id)) == after_evts


def test_complete_document_refuses_unsupported_unrecorded_demoted_burned_off_and_other_tenant():
    mod = _backfill_mod()
    repo, ledger = InMemoryKnowledgeRepository(), InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    svc = KnowledgeService(
        repo, MarkdownFileConnector(), DeterministicEmbeddingAdapter(), GitHashFreshnessAdapter(),
        ledger=MetabolismLedgerRecorder(ledger),
    )
    tenant_a, tenant_b = _fresh_tenant("comp-a"), _fresh_tenant("comp-b")
    t_done = datetime(2027, 9, 10, 12, 0, tzinfo=UTC)

    # 1) Non-body sources (even when recorded in Room 1)
    for src in ("local_sync", "notion", "confluence", "slack", "task_hub_worklog"):
        doc, _ = svc.ingest_document(_ingest_req(
            tenant_a, f"Ext {src}", f"external body {src}", source_type=src, source_filename=f"{src}/d.md", linked_repo="org/r",
        ))
        before = ledger.list_events(tenant_a, document_id=str(doc.id))
        with pytest.raises(dom.MetabolismForbiddenTransition):
            mod.complete_document(repo, ledger, tenant_id=tenant_a, document_id=doc.id, completed_at=t_done)
        assert ledger.list_events(tenant_a, document_id=str(doc.id)) == before

    # 2) Unrecorded mcp_memory and upload docs
    for src, raw in (("mcp_memory", "unrecorded memo"), ("upload", None)):
        unrec = _save_with_chunks(repo, _make_doc(tenant_id=tenant_a, source_type=src, source_filename=f"u/{src}.md", raw_content=raw))
        with pytest.raises(dom.MetabolismForbiddenTransition):
            mod.complete_document(repo, ledger, tenant_id=tenant_a, document_id=unrec.id, completed_at=t_done)
        assert ledger.list_events(tenant_a, document_id=str(unrec.id)) == ()

    # 3) Room 2 demoted, Room 1 demoted, and incinerated docs
    dem_r2 = _save_with_chunks(repo, _make_doc(
        tenant_id=tenant_a, status=DocumentStatus.ARCHIVED, metabolism_status="cold_archive", raw_content="dem r2",
    ))
    with pytest.raises(dom.MetabolismForbiddenTransition):
        mod.complete_document(repo, ledger, tenant_id=tenant_a, document_id=dem_r2.id, completed_at=t_done)
    assert ledger.list_events(tenant_a, document_id=str(dem_r2.id)) == ()

    dem_r1, _ = svc.ingest_document(_ingest_req(tenant_a, "Dem R1", "dem r1 body"))
    _append_demotion(ledger, dem_r1)
    dem_r1_before = ledger.list_events(tenant_a, document_id=str(dem_r1.id))
    with pytest.raises(dom.MetabolismForbiddenTransition):
        mod.complete_document(repo, ledger, tenant_id=tenant_a, document_id=dem_r1.id, completed_at=t_done)
    assert ledger.list_events(tenant_a, document_id=str(dem_r1.id)) == dem_r1_before

    burned_doc, _ = svc.ingest_document(_ingest_req(tenant_a, "Burned", "burned doc body"))
    burned_ev = ledger.list_events(tenant_a, document_id=str(burned_doc.id))[0]
    last_seq = max(e.sequence for e in ledger.list_events(tenant_a))
    ledger.append_event(dom.LedgerEvent(
        event_id=f"evt-burn-{uuid4().hex[:8]}", sequence=last_seq + 1, kind=dom.LedgerEventKind.INCINERATED,
        document_id=str(burned_doc.id), content_fingerprint=burned_ev.content_fingerprint,
        knowledge_kind=burned_ev.knowledge_kind, access=dom.access_of(burned_doc),
        occurred_at=NOW - DAY, approval_id="appr-burn-1", reason="approved burn",
    ))
    burned_before = ledger.list_events(tenant_a, document_id=str(burned_doc.id))
    with pytest.raises(dom.MetabolismForbiddenTransition):
        mod.complete_document(repo, ledger, tenant_id=tenant_a, document_id=burned_doc.id, completed_at=t_done)
    assert ledger.list_events(tenant_a, document_id=str(burned_doc.id)) == burned_before

    # 4) Cross-tenant ID, nonexistent UUID, mode=off, naive datetime
    doc_b, _ = svc.ingest_document(_ingest_req(tenant_b, "Tenant B", "tenant b working note"))
    b_before = ledger.list_events(tenant_b, document_id=str(doc_b.id))
    for target_id in (doc_b.id, uuid4()):
        with pytest.raises(dom.MetabolismForbiddenTransition):
            mod.complete_document(repo, ledger, tenant_id=tenant_a, document_id=target_id, completed_at=t_done)
    assert ledger.list_events(tenant_b, document_id=str(doc_b.id)) == b_before

    spy_off = _SpyLedger(mode=MetabolismMode.OFF)
    with pytest.raises(dom.MetabolismForbiddenTransition):
        mod.complete_document(repo, spy_off, tenant_id=tenant_b, document_id=doc_b.id, completed_at=t_done)
    assert spy_off.calls == []

    with pytest.raises(ValueError):
        mod.complete_document(repo, ledger, tenant_id=tenant_b, document_id=doc_b.id, completed_at=datetime(2027, 9, 10, 12, 0))
    assert ledger.list_events(tenant_b, document_id=str(doc_b.id)) == b_before


# ---------------------------------------------------------------------------
# 4. CLI Contracts (`knowgate metabolism ledger-sync` & `complete`)
# ---------------------------------------------------------------------------


def test_cli_metabolism_ledger_sync_and_complete_fail_closed_when_off_or_non_postgres(monkeypatch):
    def _forbid_db(self, *args, **kwargs):
        raise AssertionError("DB must never be touched when mode=off or backend!=postgres")

    monkeypatch.setattr(PostgresKnowledgeRepository, "_connect", _forbid_db)
    monkeypatch.setattr(PostgresKnowledgeRepository, "open", _forbid_db)

    cfg_off = _settings(knowgate_storage_backend="postgres", metabolism_mode="off")
    assert cli_mod.main(["metabolism", "ledger-sync"], cfg_off) != 0
    assert cli_mod.main(["metabolism", "ledger-sync", "--apply"], cfg_off) != 0
    assert cli_mod.main(["metabolism", "complete", str(uuid4())], cfg_off) != 0

    cfg_mem = _settings(knowgate_storage_backend="memory", metabolism_mode="observe")
    assert cli_mod.main(["metabolism", "ledger-sync"], cfg_mem) != 0
    assert cli_mod.main(["metabolism", "complete", str(uuid4())], cfg_mem) != 0

    cfg_on = _settings(knowgate_storage_backend="postgres", metabolism_mode="observe")
    for bad_argv in (
        ["metabolism", "ledger-sync", "--batch-size", "0"],
        ["metabolism", "complete", "not-a-uuid"],
        ["metabolism", "complete", str(uuid4()), "--completed-at", "2027-09-01T09:00:00"],
    ):
        try:
            assert cli_mod.main(bad_argv, cfg_on) != 0
        except SystemExit as exc:
            assert exc.code != 0


def test_cli_metabolism_ledger_sync_preview_apply_and_complete_json_output(monkeypatch, capsys):
    _backfill_mod()
    repo, ledger = _ContextInMemoryRepo(), InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    tenant_id = _fresh_tenant("cli-json")

    doc_mem = _save_with_chunks(repo, _make_doc(tenant_id=tenant_id, workspace_id="ws-cli", raw_content="cli backfill memo body"))
    doc_ext = _save_with_chunks(repo, _make_doc(
        tenant_id=tenant_id, workspace_id="ws-cli", source_type="local_sync", source_filename="docs/cli.md", raw_content=None,
    ))

    monkeypatch.setattr(cli_mod, "PostgresKnowledgeRepository", lambda *_, **__: repo)
    monkeypatch.setattr(ledger_mod, "PostgresMetabolismLedger", lambda *_a, **_kw: ledger)
    cfg = _settings(
        knowgate_storage_backend="postgres", metabolism_mode="propose",
        knowgate_default_tenant=tenant_id, knowgate_default_workspace="ws-cli",
    )

    # 1) Default preview (`--apply` omitted) -> exit 0, 0 writes
    assert cli_mod.main(
        ["metabolism", "ledger-sync", "--tenant-id", tenant_id, "--workspace-id", "ws-cli", "--batch-size", "2", "--json"], cfg
    ) == 0
    preview = json.loads(capsys.readouterr().out)
    assert preview["apply"] is False and preview["tenant_id"] == tenant_id and preview["workspace_id"] == "ws-cli"
    assert (preview["batch_size"], preview["recordable_count"], preview["recorded_count"], preview["missing_raw_content_count"]) == (2, 1, 0, 1)
    assert preview["events_appended"] == 0 and preview["estimated_body_bytes"] == len(b"cli backfill memo body")
    assert ledger.list_events(tenant_id) == ()

    # 2) Apply -> exit 0, records memo & skips rawless local_sync
    assert cli_mod.main(
        ["metabolism", "ledger-sync", "--apply", "--batch-size", "2", "--tenant-id", tenant_id, "--workspace-id", "ws-cli", "--json"], cfg
    ) == 0
    applied = json.loads(capsys.readouterr().out)
    assert applied["apply"] is True and (applied["recorded_count"], applied["events_appended"], applied["bodies_stored"]) == (1, 1, 1)
    assert len(ledger.list_events(tenant_id, document_id=str(doc_mem.id))) == 1

    # 3) `complete <doc_id>` with explicit --completed-at -> exit 0
    assert cli_mod.main(
        ["metabolism", "complete", str(doc_mem.id), "--tenant-id", tenant_id, "--completed-at", "2027-09-01T09:00:00+00:00", "--json"], cfg
    ) == 0
    comp = json.loads(capsys.readouterr().out)
    assert comp["document_id"] == str(doc_mem.id) and comp["tenant_id"] == tenant_id and comp["appended"] is True
    assert datetime.fromisoformat(comp["completed_at"]) == datetime(2027, 9, 1, 9, 0, tzinfo=UTC)

    # 4) Refused `complete` (local_sync) -> non-zero exit & 0 writes
    before_fail = ledger.list_events(tenant_id)
    assert cli_mod.main(["metabolism", "complete", str(doc_ext.id), "--tenant-id", tenant_id], cfg) != 0
    assert ledger.list_events(tenant_id) == before_fail


# ---------------------------------------------------------------------------
# 5. Live Docker PG16 Forced RLS Integration (`knowgate_app`, skips without PG env)
# ---------------------------------------------------------------------------


def test_postgres_forced_rls_backfill_folder_sync_complete_and_guc_non_leak(pg_048, tmp_path: Path, capsys):
    mod = _backfill_mod()
    tenant_a, tenant_b = _fresh_tenant("pg-pr3-a"), _fresh_tenant("pg-pr3-b")
    embedder, connector, freshness = DeterministicEmbeddingAdapter(), MarkdownFileConnector(), GitHashFreshnessAdapter()

    svc_off = KnowledgeService(pg_048.repo, connector, embedder, freshness, ledger=None)
    doc_a_synced, _ = svc_off.ingest_document(_ingest_req(tenant_a, "PG Synced", "pg16 synced working memo", tags=[]))
    doc_a_stale, _ = svc_off.ingest_document(_ingest_req(tenant_a, "PG Stale", "pg16 stale memo", tags=["ssot"]))
    doc_a_arch, _ = svc_off.ingest_document(_ingest_req(tenant_a, "PG Archived", "pg16 archived ordinary memo"))
    doc_a_dem, _ = svc_off.ingest_document(_ingest_req(tenant_a, "PG Demoted", "pg16 demoted memo"))
    doc_a_upload, _ = svc_off.ingest_document(_ingest_req(
        tenant_a, "PG Upload", "pg16 upload chunk only", source_type="upload", source_filename="legacy.md",
    ))
    doc_b_memo, _ = svc_off.ingest_document(_ingest_req(tenant_b, "PG Tenant B", "tenant b private memo"))

    md_body = "# PG Folder Note\n\nUnchanged markdown file on disk.\n"
    (tmp_path / "pg_note.md").write_text(md_body, encoding="utf-8")
    assert sync_markdown_folder(svc_off, tmp_path, tenant_id=tenant_a, workspace_id="ws-core").created == 1
    local_doc = next(
        d for d in pg_048.repo.list_documents(tenant_id=tenant_a, workspace_id="ws-core") if d.source_type == "local_sync"
    )

    t_created, t_updated = datetime(2026, 2, 1, 8, 0, tzinfo=UTC), datetime(2026, 4, 20, 16, 0, tzinfo=UTC)
    pg_048.admin.execute(
        "UPDATE public.documents SET created_at = %s, updated_at = %s, drift_status = 'synced' WHERE id = %s",
        (t_created, t_updated, doc_a_synced.id),
    )
    pg_048.admin.execute(
        "UPDATE public.documents SET created_at = %s, updated_at = %s, drift_status = 'stale_suspected' WHERE id = %s",
        (t_created, t_updated, doc_a_stale.id),
    )
    pg_048.admin.execute("UPDATE public.documents SET status = 'archived', metabolism_status = NULL WHERE id = %s", (doc_a_arch.id,))
    pg_048.admin.execute("UPDATE public.documents SET status = 'archived', metabolism_status = 'cold_archive' WHERE id = %s", (doc_a_dem.id,))

    pg_ledger = PostgresMetabolismLedger(pg_048.repo, mode=MetabolismMode.PROPOSE)

    # 1) Dry-run under Forced RLS -> 0 writes
    dry = mod.backfill_ledger(pg_048.repo, pg_ledger, tenant_id=tenant_a, apply=False, batch_size=2)
    assert dry.apply is False and (dry.recordable_count, dry.recorded_count, dry.missing_raw_content_count, dry.skipped_demoted_count) == (3, 0, 2, 1)
    assert (dry.events_appended, dry.bodies_stored) == (0, 0) and pg_ledger.list_events(tenant_a) == ()

    # 2) CLI `ledger-sync --apply --batch-size 2` under Forced RLS
    cfg = _settings(
        knowgate_storage_backend="postgres", knowgate_database_url=pg_048.dsn, metabolism_mode="propose",
        knowgate_default_tenant=tenant_a, knowgate_default_workspace="ws-core",
    )
    assert cli_mod.main(["metabolism", "ledger-sync", "--apply", "--batch-size", "2", "--tenant-id", tenant_a, "--json"], cfg) == 0
    cli_applied = json.loads(capsys.readouterr().out)
    assert (cli_applied["recorded_count"], cli_applied["events_appended"], cli_applied["bodies_stored"]) == (3, 3, 3)

    assert pg_ledger.list_events(tenant_a, document_id=str(doc_a_synced.id))[0].occurred_at == t_updated
    assert pg_ledger.list_events(tenant_a, document_id=str(doc_a_stale.id))[0].occurred_at == t_created
    arch_rec = dom.replay_document_events(pg_ledger.list_events(tenant_a, document_id=str(doc_a_arch.id)))
    assert arch_rec is not None and arch_rec.retired is True and arch_rec.status is dom.Room2Status.COLD_ARCHIVE
    assert pg_ledger.list_events(tenant_a, document_id=str(doc_a_upload.id)) == ()
    assert pg_ledger.list_events(tenant_a, document_id=str(doc_a_dem.id)) == ()
    assert pg_ledger.list_events(tenant_b) == ()
    assert mod.backfill_ledger(pg_048.repo, pg_ledger, tenant_id=tenant_a, apply=True, batch_size=2).events_appended == 0

    with pg_048.repo._connect() as conn:
        assert conn.execute("SELECT NULLIF(current_setting('app.tenant_id', true), '') AS t").fetchone()["t"] is None

    # 3) Incremental folder_sync on PG16 records unchanged local_sync (0 bodies) idempotently
    recorder = build_document_ledger(pg_048.repo, mode="propose")
    assert recorder is not None
    svc_on = KnowledgeService(pg_048.repo, connector, embedder, freshness, ledger=recorder)
    assert sync_markdown_folder(svc_on, tmp_path, tenant_id=tenant_a, workspace_id="ws-core").unchanged == 1
    local_evts = pg_ledger.list_events(tenant_a, document_id=str(local_doc.id))
    assert len(local_evts) == 1 and local_evts[0].content_fingerprint == dom.fingerprint_content(md_body)
    assert pg_ledger.get_body(tenant_a, str(local_doc.id), local_evts[0].content_fingerprint) is None
    assert sync_markdown_folder(svc_on, tmp_path, tenant_id=tenant_a, workspace_id="ws-core").unchanged == 1
    assert len(pg_ledger.list_events(tenant_a, document_id=str(local_doc.id))) == 1

    # 4) CLI `complete` on PG16 enables FirstPassPruner COMPOST proposal & enforces tenant/source isolation
    t_done = datetime(2027, 9, 1, 0, 0, tzinfo=UTC)
    assert cli_mod.main(
        ["metabolism", "complete", str(doc_a_synced.id), "--tenant-id", tenant_a, "--completed-at", t_done.isoformat(), "--json"], cfg
    ) == 0
    comp_out = json.loads(capsys.readouterr().out)
    assert comp_out["appended"] is True and comp_out["document_id"] == str(doc_a_synced.id)

    pruner = FirstPassPruner(PostgresMetabolismSignalReader(pg_048.repo, ledger=pg_ledger, mode="propose"), mode="propose")
    prune_rep = pruner.run(tenant_a, workspace_id="ws-core", now=t_done + 15 * DAY)
    assert str(doc_a_synced.id) in {p.document_id for p in prune_rep.proposals if p.recommended_action is dom.MetabolismAction.COMPOST}

    assert cli_mod.main(["metabolism", "complete", str(doc_b_memo.id), "--tenant-id", tenant_a], cfg) != 0
    assert cli_mod.main(["metabolism", "complete", str(local_doc.id), "--tenant-id", tenant_a], cfg) != 0
    assert pg_ledger.list_events(tenant_b) == () and len(pg_ledger.list_events(tenant_a, document_id=str(local_doc.id))) == 1
    with pg_048.repo._connect() as conn:
        assert conn.execute("SELECT NULLIF(current_setting('app.tenant_id', true), '') AS t").fetchone()["t"] is None


# ---------------------------------------------------------------------------
# 6. Structural Invariants: Boundaries, Zero Migrations, Public OSS Hygiene
# ---------------------------------------------------------------------------


def _extract_imported_modules(tree: ast.AST, *, package: str) -> set[str]:
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level > 1:
                imported.add(f"<relative-parent-level-{node.level}>")
            elif node.level == 1 and node.module:
                imported.add(f"{package}.{node.module}")
            elif node.module:
                imported.add(node.module)
    return imported


def test_domain_and_folder_sync_never_import_metabolism_and_port_stays_minimal():
    targets = [(FOLDER_SYNC_PATH, "knowgate.services"), *((p, "knowgate.domain") for p in sorted(DOMAIN_DIR.glob("*.py")))]
    for path, pkg in targets:
        imported = _extract_imported_modules(ast.parse(path.read_text(encoding="utf-8"), filename=str(path)), package=pkg)
        bad = [m for m in sorted(imported) if m == "knowgate.metabolism" or m.startswith("knowgate.metabolism.")]
        assert bad == [], f"{path.relative_to(ROOT)} must never import knowgate.metabolism: {bad}"

    port_methods = {
        name for name, member in inspect.getmembers(domain_ports.DocumentLedgerPort)
        if not name.startswith("_") and callable(member)
    }
    assert port_methods == {"record_saved", "sync_document", "record_verified", "retire_for_purge"}


def test_blocks_toml_registers_backfill_and_boundary_gate_passes():
    spec = tomllib.loads(BLOCKS_TOML_PATH.read_text(encoding="utf-8"))
    metabolism_block = spec["blocks"]["metabolism"]
    assert metabolism_block["layer"] == "ops"
    assert BACKFILL_MODULE_NAME in metabolism_block["modules"], (
        f"{BACKFILL_MODULE_NAME} must be registered under [blocks.metabolism] in tools/boundaries/blocks.toml"
    )
    assert BACKFILL_PATH.exists(), f"{BACKFILL_PATH.relative_to(ROOT)} must exist"

    forbidden = (
        "knowgate.improve", "knowgate.approvals", "knowgate.tasks", "knowgate.status", "knowgate.skills",
        "knowgate.eval", "knowgate.demo", "knowgate.api", "knowgate.cli", "knowgate.config", "knowgate.security",
    )
    imported = _extract_imported_modules(ast.parse(BACKFILL_PATH.read_text(encoding="utf-8")), package="knowgate.metabolism")
    violations = [m for m in sorted(imported) if m.startswith("<") or any(m == p or m.startswith(p + ".") for p in forbidden)]
    assert violations == [], f"Boundary violations in backfill.py: {violations}"

    done = subprocess.run(
        [sys.executable, str(CHECK_BOUNDARIES_SCRIPT), "--runtime-check", "--json"],
        cwd=str(ROOT), capture_output=True, text=True, timeout=120, check=False,
    )
    assert done.returncode == 0, f"check_boundaries.py failed:\n{done.stdout}\n{done.stderr}"
    report = json.loads(done.stdout)
    assert report["ok"] is True and report["problems"] == [] and sum(report["known"].values()) == 0


def test_zero_new_db_migrations_and_public_oss_hygiene():
    sql_files = sorted(p.name for p in MIGRATIONS_DIR.glob("*.sql"))
    assert "047_metabolism_ledger.sql" in sql_files and "048_metabolism_apply.sql" in sql_files
    for name in sql_files:
        match = re.match(r"^(\d+)_", name)
        assert match is not None and (int(match.group(1)) <= 48 or name in ("049_metabolism_monthly_approvals.sql", "050_healing_ledger.sql", "051_paid_call_owner_quarantine.sql", "052_memory_predecessor.sql", "053_project_log.sql")), f"No migrations beyond 001..048 allowed, found {name}"

    local_home_re = re.compile(r"(?:/Us" + r"ers/|/ho" + r"me/|[A-Za-z]:\\\\Us" + r"ers\\\\)")
    email_re = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
    rfc2606_domains = frozenset({"example.com", "example.org", "example.net", "example.invalid"})
    targets = [FOLDER_SYNC_PATH, CLI_PATH, BLOCKS_TOML_PATH, Path(__file__).resolve()]
    if BACKFILL_PATH.exists():
        targets.append(BACKFILL_PATH)

    for target in targets:
        text = target.read_text(encoding="utf-8")
        assert not contains_secret(text), f"credential pattern detected in {target.name}"
        if target == BACKFILL_PATH:
            assert not has_any_secret_in_full(text), f"secret assignment pattern detected in {target.name}"
        assert not local_home_re.search(text), f"local filesystem path detected in {target.name}"
        bad_emails = [m.group(0) for m in email_re.finditer(text) if m.group(1).lower() not in rfc2606_domains]
        assert bad_emails == [], f"non-RFC2606 email detected in {target.name}: {bad_emails}"
