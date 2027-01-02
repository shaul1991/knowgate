"""HUB-744 PR 2 contract tests: Core `DocumentLedgerPort`, `knowgate.metabolism.recorder`,
save/patch/verify/purge/memory/folder-sync/folder-restore hooks, and host (`api/app.py`, `cli.py`) wiring.

Executable failing contract tests written ahead of implementation for HUB-744 PR 2:
1. Core/plug isolation & port contract (`DocumentLedgerPort`, `MetabolismLedgerRecorder`, `build_document_ledger`,
   `KnowledgeService(..., ledger=None)`). Core & plug NEVER import `knowgate.metabolism` (`known` 0).
2. `off` mode zero-DB invariant: `api/app.py` (`create_app`) and `cli.py` (`_build_services`) pass
   `cfg.metabolism_mode` explicitly; `off` or non-Postgres injects `ledger=None` (0 objects, 0 DB calls).
3. PR 1 audit guardrails: updates/archives/restores/saves route through `plan_ledger_events`; approval-demoted
   documents (`metabolism_status is not None` or approval-demoted in Room 1) NEVER receive events or direct
   `record_document_saved` calls, even with brand-new content.
4. Full entrypoint coverage & source-type body branching: `upload` preserves `req.content` in Room 1 bodies;
   `mcp_memory` stores body; `local_sync`/SaaS/worklog store fingerprint + `body_ref` only (0 bodies);
   `verify_document` emits `REVERIFIED` (bootstrapping save if absent), while `MemoryWriter._publish` &
   `publish_deferred` do NOT; `atomic_upsert_memory` preserves 3-tuple return + optional `archived_doc_ids`.
5. Owner Decision 1: normal writes succeed on ledger error with sanitized logs (0 raw body / secret leaks);
   `purge_archived_documents` is Fail-Closed (retires before delete, deletes ONLY succeeded docs, 0 on failure).
6. Isolated PG16 integration & tenant GUC non-leak (skips when PG env is absent).
7. Structural invariants: 0 new DB migrations (`001..048`), boundary gate (`known` 0), Public OSS hygiene.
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
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import hub_pg
import psycopg
import pytest
from cycle_pg import apply_migrations
from fastapi.testclient import TestClient
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from knowgate import cli as cli_mod
from knowgate.adapters.ai.deterministic import DeterministicEmbeddingAdapter
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.connectors.saas import ExternalDocument, sync_external_source
from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.api.app import create_app
from knowgate.config import Settings
from knowgate.domain import metabolism as dom
from knowgate.domain import ports as domain_ports
from knowgate.domain.models import (
    DocumentCreateRequest,
    DocumentPatchRequest,
    DocumentRecord,
    DocumentStatus,
    GitSyncSignal,
    KnowledgeTier,
    Principal,
)
from knowgate.domain.secret_text import contains_secret, has_any_secret_in_full
from knowgate.metabolism.ledger import (
    InMemoryMetabolismLedger,
    MetabolismMode,
    PostgresMetabolismLedger,
)
from knowgate.metabolism.rebuild import InMemoryRoom2Rebuilder, PostgresRoom2Rebuilder
from knowgate.services.folder_sync import restore_archived_folder, sync_markdown_folder
from knowgate.services.knowledge_service import KnowledgeService
from knowgate.services.memory_writer import PersonalMemoryWriter, RemoteMemoryFile, SaveMemoryInput
from knowgate.tasks.models import CompleteTaskInput, TaskItem
from knowgate.tasks.service import TaskHubService
from knowgate.tasks.store import InMemoryTaskStateStore

ROOT = Path(__file__).resolve().parents[1]
PORTS_PATH = ROOT / "src" / "knowgate" / "domain" / "ports.py"
KNOWLEDGE_SERVICE_PATH = ROOT / "src" / "knowgate" / "services" / "knowledge_service.py"
MEMORY_WRITER_PATH = ROOT / "src" / "knowgate" / "services" / "memory_writer.py"
FOLDER_SYNC_PATH = ROOT / "src" / "knowgate" / "services" / "folder_sync.py"
POSTGRES_REPO_PATH = ROOT / "src" / "knowgate" / "adapters" / "storage" / "postgres_repo.py"
MEMORY_REPO_PATH = ROOT / "src" / "knowgate" / "adapters" / "storage" / "memory_repo.py"
RECORDER_MODULE_NAME = "knowgate.metabolism.recorder"
RECORDER_PATH = ROOT / "src" / "knowgate" / "metabolism" / "recorder.py"
API_APP_PATH = ROOT / "src" / "knowgate" / "api" / "app.py"
CLI_PATH = ROOT / "src" / "knowgate" / "cli.py"
MIGRATIONS_DIR = ROOT / "db" / "migrations"
CHECK_BOUNDARIES_SCRIPT = ROOT / "tools" / "check_boundaries.py"

NOW = datetime(2027, 10, 1, 12, 0, tzinfo=UTC)
DAY = timedelta(days=1)


def _document_ledger_port():
    port = getattr(domain_ports, "DocumentLedgerPort", None)
    assert port is not None, "knowgate.domain.ports.DocumentLedgerPort must be defined in core ports"
    return port


def _recorder_mod():
    try:
        return importlib.import_module(RECORDER_MODULE_NAME)
    except ModuleNotFoundError as exc:
        pytest.fail(f"{RECORDER_MODULE_NAME} must be implemented: {exc}")


def _fresh_tenant(prefix: str = "hub744-pr2") -> str:
    return f"{prefix}-{uuid4().hex[:12]}"


def _make_doc(
    *,
    doc_id: UUID | None = None,
    tenant_id: str = "tenant-alpha",
    workspace_id: str = "ws-core",
    title: str = "Sample Doc",
    tier: KnowledgeTier = KnowledgeTier.GROUP,
    owner_id: str = "owner-1",
    allowed_roles: list[str] | None = None,
    scope_labels: dict[str, str] | None = None,
    tags: list[str] | None = None,
    status: DocumentStatus = DocumentStatus.ACTIVE,
    metabolism_status: str | None = None,
    source_type: str = "mcp_memory",
    source_filename: str = "notes/sample.md",
    raw_content: str | None = "alpha body text",
    linked_repo: str | None = None,
    updated_at: datetime = NOW - 2 * DAY,
) -> DocumentRecord:
    return DocumentRecord(
        id=doc_id or uuid4(), tenant_id=tenant_id, workspace_id=workspace_id, title=title, tier=tier,
        owner_id=owner_id, allowed_roles=["ops"] if allowed_roles is None else list(allowed_roles),
        scope_labels={"env": "prod"} if scope_labels is None else dict(scope_labels),
        tags=[] if tags is None else list(tags), status=status, metabolism_status=metabolism_status,
        source_type=source_type, source_filename=source_filename, raw_content=raw_content,
        linked_repo=linked_repo, created_at=updated_at - DAY, updated_at=updated_at,
    )


def _ingest_req(
    tenant_id: str, title: str, content: str, *, workspace_id: str = "ws-core",
    tier: KnowledgeTier = KnowledgeTier.GROUP, owner_id: str = "owner-1",
    allowed_roles: list[str] | None = None, tags: list[str] | None = None,
    source_type: str = "mcp_memory", source_filename: str = "notes/doc.md",
    linked_repo: str | None = None, linked_paths: list[str] | None = None,
    verified_commit_sha: str | None = None,
) -> DocumentCreateRequest:
    return DocumentCreateRequest(
        tenant_id=tenant_id, workspace_id=workspace_id, title=title, content=content, tier=tier,
        owner_id=owner_id, allowed_roles=["ops"] if allowed_roles is None else list(allowed_roles),
        tags=[] if tags is None else list(tags), source_type=source_type, source_filename=source_filename,
        linked_repo=linked_repo, linked_paths=[] if linked_paths is None else list(linked_paths),
        verified_commit_sha=verified_commit_sha,
    )


def _mem_input(
    title: str, content: str, *, workspace_id: str = "main", memory_type: str = "ssot",
    mode: str = "upsert", memory_key: str = "arch-log", effective_date: str = "2027-10-01",
) -> SaveMemoryInput:
    return SaveMemoryInput(
        title=title, content=content, workspace_id=workspace_id, memory_type=memory_type,
        mode=mode, memory_key=memory_key, effective_date=effective_date,
    )


def _build_memory_stack(*, mode: MetabolismMode = MetabolismMode.PROPOSE):
    rec_mod = _recorder_mod()
    repo, ledger = InMemoryKnowledgeRepository(), InMemoryMetabolismLedger(mode=mode)
    recorder = rec_mod.MetabolismLedgerRecorder(ledger)
    embedder, connector, freshness = DeterministicEmbeddingAdapter(), MarkdownFileConnector(), GitHashFreshnessAdapter()
    svc = KnowledgeService(repo=repo, connector=connector, embedder=embedder, freshness=freshness, ledger=recorder)
    return SimpleNamespace(
        repo=repo, ledger=ledger, recorder=recorder, svc=svc,
        embedder=embedder, connector=connector, freshness=freshness,
    )


class _SpyMetabolismLedger:
    def __init__(self, mode: MetabolismMode = MetabolismMode.OFF) -> None:
        self._mode, self.calls = mode, []

    @property
    def mode(self) -> MetabolismMode:
        return self._mode

    def append_event(self, event):
        self.calls.append("append_event")
        return None

    def list_events(self, tenant_id: str, *, document_id: str | None = None):
        self.calls.append("list_events")
        return ()

    def store_body(self, body):
        self.calls.append("store_body")
        return None

    def get_body(self, tenant_id: str, document_id: str, content_fingerprint: str):
        self.calls.append("get_body")
        return None

    def delete_body(self, tenant_id: str, document_id: str, content_fingerprint: str) -> bool:
        self.calls.append("delete_body")
        return False

    def record_document_saved(self, doc, **kwargs):
        self.calls.append("record_document_saved")
        return None


class _FailingDocumentLedger:
    def __init__(self, error_message: str, *, fail_doc_ids: set[UUID] | None = None, delegate: Any = None) -> None:
        self.error_message, self.fail_doc_ids, self.delegate = error_message, fail_doc_ids, delegate
        self.calls: list[tuple[str, UUID]] = []

    def _maybe_fail(self, op: str, doc: DocumentRecord) -> None:
        self.calls.append((op, doc.id))
        if self.fail_doc_ids is None or doc.id in self.fail_doc_ids:
            raise RuntimeError(self.error_message)

    def record_saved(self, doc: DocumentRecord, *, raw_content: str | None = None) -> None:
        self._maybe_fail("record_saved", doc)
        if self.delegate is not None:
            self.delegate.record_saved(doc, raw_content=raw_content)

    def sync_document(
        self, doc: DocumentRecord, *, raw_content: str | None = None,
        retire_reason: str = "archived", reinstate_reason: str = "unarchived",
    ) -> None:
        self._maybe_fail("sync_document", doc)
        if self.delegate is not None:
            self.delegate.sync_document(
                doc, raw_content=raw_content, retire_reason=retire_reason, reinstate_reason=reinstate_reason
            )

    def record_verified(self, doc: DocumentRecord, *, raw_content: str | None = None) -> None:
        self._maybe_fail("record_verified", doc)
        if self.delegate is not None:
            self.delegate.record_verified(doc, raw_content=raw_content)

    def retire_for_purge(self, doc: DocumentRecord, *, reason: str = "purged") -> None:
        self._maybe_fail("retire_for_purge", doc)
        if self.delegate is not None:
            self.delegate.retire_for_purge(doc, reason=reason)


class _FakeMemorySink:
    def __init__(self) -> None:
        self.files: dict[tuple[str, str], tuple[str, str]] = {}
        self.writes: list[str] = []
        self.fail_reads = False

    def read_markdown(self, *, workspace_id: str, rel_path: str) -> RemoteMemoryFile | None:
        if self.fail_reads:
            raise RuntimeError("simulated github check failure")
        url = f"https://github.com/example/knowledge/blob/main/{rel_path}"
        stored = self.files.get((workspace_id, rel_path))
        return RemoteMemoryFile(text=None, sha=None, url=url) if stored is None else RemoteMemoryFile(
            text=stored[0], sha=stored[1], url=url
        )

    def write_markdown(
        self, *, workspace_id: str, rel_path: str, markdown_text: str,
        commit_message: str, expected_sha: str | None = None,
    ) -> str | None:
        sha = f"sha-{len(self.writes) + 1}"
        self.files[(workspace_id, rel_path)] = (markdown_text, sha)
        self.writes.append(rel_path)
        return f"https://github.com/example/knowledge/blob/main/{rel_path}"


class _NonAtomicRepoWrapper:
    def __init__(self, inner: InMemoryKnowledgeRepository) -> None:
        self._inner = inner

    def __getattr__(self, name: str) -> Any:
        if name == "atomic_upsert_memory":
            raise AttributeError(name)
        return getattr(self._inner, name)


class _FakeSaasConnector:
    source_type, source_name = "notion", "notion:test-workspace"

    def __init__(self, docs: list[ExternalDocument]) -> None:
        self._docs = docs

    def fetch_documents(self) -> list[ExternalDocument]:
        return list(self._docs)


class _DummyTracker:
    pass


@pytest.fixture(scope="module")
def pg_admin_url() -> str:
    return os.getenv(hub_pg.ADMIN_ENV) or os.getenv("KNOWGATE_TEST_PG_URL") or hub_pg.missing_postgres()


@pytest.fixture(scope="module")
def pg_048(pg_admin_url: str):
    migrations = [p.name for p in sorted(hub_pg.MIGRATIONS.glob("*.sql")) if p.name <= "048_zzzz"]
    assert "047_metabolism_ledger.sql" in migrations and "048_metabolism_apply.sql" in migrations
    with hub_pg.provisioned_dsn(pg_admin_url) as dsn:
        hub_pg.require_unprivileged_role(dsn)
        admin_dsn = make_conninfo(pg_admin_url, dbname=conninfo_to_dict(dsn)["dbname"])
        apply_migrations(pg_admin_url, dsn, *migrations)
        with psycopg.connect(admin_dsn, autocommit=True) as admin:
            with PostgresKnowledgeRepository(dsn) as repo:
                yield SimpleNamespace(dsn=dsn, admin=admin, repo=repo)


# ---------------------------------------------------------------------------
# 1. Core `DocumentLedgerPort` & `MetabolismLedgerRecorder` Contract
# ---------------------------------------------------------------------------


def test_core_document_ledger_port_and_recorder_protocol_contract():
    port, rec_mod = _document_ledger_port(), _recorder_mod()
    for method_name in ("record_saved", "sync_document", "record_verified", "retire_for_purge"):
        assert hasattr(port, method_name), f"DocumentLedgerPort missing method {method_name}"
    assert hasattr(rec_mod, "MetabolismLedgerRecorder") and hasattr(rec_mod, "build_document_ledger")

    recorder = rec_mod.MetabolismLedgerRecorder(InMemoryMetabolismLedger(mode=MetabolismMode.OBSERVE))
    assert isinstance(recorder, port) and recorder.mode is MetabolismMode.OBSERVE

    sig = inspect.signature(KnowledgeService.__init__)
    assert "ledger" in sig.parameters and sig.parameters["ledger"].default is None

    args = (InMemoryKnowledgeRepository(), MarkdownFileConnector(), DeterministicEmbeddingAdapter(), GitHashFreshnessAdapter())
    assert KnowledgeService(*args).ledger is None
    assert KnowledgeService(*args, ledger=recorder).ledger is recorder


def test_recorder_off_mode_makes_zero_ledger_calls():
    spy = _SpyMetabolismLedger(mode=MetabolismMode.OFF)
    recorder = _recorder_mod().MetabolismLedgerRecorder(spy)
    doc = _make_doc(tenant_id=_fresh_tenant("rec-off"), raw_content="off mode body")

    recorder.record_saved(doc, raw_content="off mode body")
    recorder.sync_document(doc.model_copy(update={"status": DocumentStatus.ARCHIVED}))
    recorder.record_verified(doc)
    recorder.retire_for_purge(doc.model_copy(update={"status": DocumentStatus.ARCHIVED}))
    assert spy.calls == [], f"OFF-mode recorder must make 0 calls, got {spy.calls}"


def test_recorder_uses_plan_ledger_events_and_never_touches_approval_demoted_documents():
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    recorder = _recorder_mod().MetabolismLedgerRecorder(ledger)
    tenant_id = _fresh_tenant("audit-guard")

    # 1) metabolism_status set -> 0 events & 0 bodies even with brand-new raw_content.
    for met_status in ("quarantine", "cold_archive", "composted"):
        demoted = _make_doc(
            tenant_id=tenant_id, status=DocumentStatus.ARCHIVED, metabolism_status=met_status,
            source_type="mcp_memory", raw_content="original demoted body",
        )
        bypass_text = "brand new content attempting bypass"
        recorder.record_saved(demoted, raw_content=bypass_text)
        recorder.sync_document(demoted, raw_content=bypass_text)
        recorder.record_verified(demoted, raw_content=bypass_text)
        recorder.retire_for_purge(demoted)
        assert ledger.list_events(tenant_id, document_id=str(demoted.id)) == ()
        assert ledger.get_body(tenant_id, str(demoted.id), dom.fingerprint_content(bypass_text)) is None

    # 2) Approval-demoted in Room 1 ledger (even if Room 2 drifted back to ACTIVE/metabolism_status=None) ->
    #    MUST NOT call record_document_saved directly or append any event, even with brand-new content.
    drifted = _make_doc(tenant_id=tenant_id, status=DocumentStatus.ACTIVE, metabolism_status=None, raw_content="init")
    first_evt = ledger.record_document_saved(drifted, occurred_at=NOW - 10 * DAY)
    assert first_evt is not None
    ledger.append_event(dom.LedgerEvent(
        event_id=f"evt-demote-{uuid4().hex[:8]}", sequence=first_evt.sequence + 1,
        kind=dom.LedgerEventKind.STATUS_CHANGED, document_id=str(drifted.id),
        content_fingerprint=first_evt.content_fingerprint, body_ref=first_evt.body_ref,
        knowledge_kind=first_evt.knowledge_kind, access=dom.access_of(drifted),
        occurred_at=NOW - 5 * DAY, target_status=dom.Room2Status.QUARANTINE,
        approval_id="appr-q-1", reason="approved quarantine",
    ))
    before = ledger.list_events(tenant_id, document_id=str(drifted.id))

    recorder.record_saved(drifted, raw_content="different content must not revive")
    recorder.sync_document(drifted, raw_content="different content must not revive")
    recorder.record_verified(drifted)
    recorder.retire_for_purge(drifted.model_copy(update={"status": DocumentStatus.ARCHIVED}))
    after = ledger.list_events(tenant_id, document_id=str(drifted.id))
    assert after == before
    replayed = dom.replay_document_events(after)
    assert replayed is not None and replayed.status is dom.Room2Status.QUARANTINE and replayed.retired is False

    # 3) Existing knowledge_kind is preserved across syncs, and identical sync is idempotent.
    evergreen = _make_doc(tenant_id=tenant_id, tags=["ssot"], raw_content="stable policy")
    recorder.record_saved(evergreen)
    ev1 = ledger.list_events(tenant_id, document_id=str(evergreen.id))
    assert len(ev1) == 1 and ev1[0].knowledge_kind is dom.KnowledgeKind.EVERGREEN
    recorder.sync_document(evergreen)
    assert len(ledger.list_events(tenant_id, document_id=str(evergreen.id))) == 1

    recorder.sync_document(evergreen.model_copy(update={"tags": [], "status": DocumentStatus.ARCHIVED}))
    ev2 = ledger.list_events(tenant_id, document_id=str(evergreen.id))
    assert len(ev2) == 2 and ev2[-1].knowledge_kind is dom.KnowledgeKind.EVERGREEN
    assert ev2[-1].target_status is dom.Room2Status.COLD_ARCHIVE and (ev2[-1].reason or "").startswith("retired:")


def test_recorder_source_type_body_persistence_branching():
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.OBSERVE)
    recorder = _recorder_mod().MetabolismLedgerRecorder(ledger)
    tenant_id = _fresh_tenant("body-branch")

    # 1) upload (doc.raw_content is None, raw_content passed explicitly) -> persists KnowledgeBody.
    upload_text = "uploaded architecture spec body"
    upload_doc = _make_doc(tenant_id=tenant_id, source_type="upload", source_filename="spec.md", raw_content=None)
    recorder.record_saved(upload_doc, raw_content=upload_text)
    upload_fp = dom.fingerprint_content(upload_text)
    assert len(ledger.list_events(tenant_id, document_id=str(upload_doc.id))) == 1
    upload_body = ledger.get_body(tenant_id, str(upload_doc.id), upload_fp)
    assert upload_body is not None and upload_body.raw_content == upload_text and upload_body.source_type == "upload"

    # 2) mcp_memory -> persists KnowledgeBody from doc.raw_content.
    memo_text = "personal second-brain memo body"
    memo_doc = _make_doc(tenant_id=tenant_id, source_type="mcp_memory", source_filename="mcp/ssot/m.md", raw_content=memo_text)
    recorder.record_saved(memo_doc)
    memo_body = ledger.get_body(tenant_id, str(memo_doc.id), dom.fingerprint_content(memo_text))
    assert memo_body is not None and memo_body.raw_content == memo_text

    # 3) Reference-only sources -> fingerprint + body_ref ONLY, 0 rows in knowledge_bodies.
    for src_type, fname in (
        ("local_sync", "docs/guide.md"), ("notion", "notion/p1.md"), ("confluence", "conf/p2.md"),
        ("slack", "slack/t3.md"), ("task_hub_worklog", "worklog/HUB-744.md"),
    ):
        ext_text = f"external content for {src_type}"
        ext_doc = _make_doc(tenant_id=tenant_id, source_type=src_type, source_filename=fname, linked_repo="org/repo", raw_content=None)
        recorder.record_saved(ext_doc, raw_content=ext_text)
        ext_fp = dom.fingerprint_content(ext_text)
        evts = ledger.list_events(tenant_id, document_id=str(ext_doc.id))
        assert len(evts) == 1 and evts[0].content_fingerprint == ext_fp
        assert evts[0].body_ref is not None and evts[0].body_ref.startswith(f"{src_type}:")
        assert ledger.get_body(tenant_id, str(ext_doc.id), ext_fp) is None

    # 4) Previously incinerated fingerprint -> body MUST NOT be re-stored.
    burned_text = "incinerated content must never be re-stored"
    burned_fp = dom.fingerprint_content(burned_text)
    burned_doc = _make_doc(tenant_id=tenant_id, source_type="upload", source_filename="burned.md", raw_content=None)
    last_seq = max(e.sequence for e in ledger.list_events(tenant_id))
    ledger.append_event(dom.LedgerEvent(
        event_id=f"evt-burn-{uuid4().hex[:8]}", sequence=last_seq + 1, kind=dom.LedgerEventKind.INCINERATED,
        document_id=str(uuid4()), content_fingerprint=burned_fp, knowledge_kind=dom.KnowledgeKind.WORKING,
        access=dom.access_of(burned_doc), occurred_at=NOW - DAY, approval_id="appr-burn-1", reason="burned",
    ))
    recorder.record_saved(burned_doc, raw_content=burned_text)
    assert ledger.get_body(tenant_id, str(burned_doc.id), burned_fp) is None


# ---------------------------------------------------------------------------
# 2. Host Assembly (`api/app.py`, `cli.py`, `build_document_ledger`) & OFF 0-DB
# ---------------------------------------------------------------------------


def _forbid_pg_and_spy_ledger(monkeypatch) -> list[Any]:
    def _forbid_db(self, *args, **kwargs):
        raise AssertionError("DB must never be touched during host ledger assembly")

    monkeypatch.setattr(PostgresKnowledgeRepository, "_connect", _forbid_db)
    monkeypatch.setattr(PostgresKnowledgeRepository, "open", _forbid_db)
    created: list[Any] = []
    orig_init = PostgresMetabolismLedger.__init__

    def _spy_init(self, *args, **kwargs):
        created.append(kwargs.get("mode"))
        return orig_init(self, *args, **kwargs)

    monkeypatch.setattr(PostgresMetabolismLedger, "__init__", _spy_init)
    return created


def test_build_document_ledger_off_mode_and_non_postgres_returns_none_with_zero_db_calls(monkeypatch):
    rec_mod, port = _recorder_mod(), _document_ledger_port()
    monkeypatch.setenv("KNOWGATE_METABOLISM_MODE", "propose")
    created = _forbid_pg_and_spy_ledger(monkeypatch)
    pg_repo = PostgresKnowledgeRepository("postgresql://knowgate_app:pass@127.0.0.1:5439/knowgate")

    assert rec_mod.build_document_ledger(pg_repo, mode="off") is None
    assert rec_mod.build_document_ledger(pg_repo, mode=MetabolismMode.OFF) is None
    assert rec_mod.build_document_ledger(InMemoryKnowledgeRepository(), mode="observe") is None
    assert rec_mod.build_document_ledger(InMemoryKnowledgeRepository(), mode="propose") is None
    assert created == [], "PostgresMetabolismLedger must not be instantiated when off or non-postgres"

    obs = rec_mod.build_document_ledger(pg_repo, mode="observe")
    prop = rec_mod.build_document_ledger(pg_repo, mode="propose")
    assert isinstance(obs, port) and obs.mode is MetabolismMode.OBSERVE
    assert isinstance(prop, port) and prop.mode is MetabolismMode.PROPOSE
    assert len(created) == 2


def test_host_api_create_app_wires_ledger_only_when_postgres_and_not_off(monkeypatch):
    port = _document_ledger_port()
    monkeypatch.setenv("KNOWGATE_METABOLISM_MODE", "propose")
    created = _forbid_pg_and_spy_ledger(monkeypatch)
    base: dict[str, Any] = {
        "knowgate_deployment": "local", "knowgate_auth_mode": "demo", "knowgate_auto_seed": False,
        "knowgate_database_url": "postgresql://knowgate_app:pass@127.0.0.1:5439/knowgate",
    }

    assert create_app(Settings(knowgate_storage_backend="postgres", metabolism_mode="off", **base), serve_http=False).state.knowledge_service.ledger is None
    assert create_app(Settings(knowgate_storage_backend="memory", metabolism_mode="propose", **base), serve_http=False).state.knowledge_service.ledger is None
    assert created == []

    obs_ledger = create_app(Settings(knowgate_storage_backend="postgres", metabolism_mode="observe", **base), serve_http=False).state.knowledge_service.ledger
    prop_ledger = create_app(Settings(knowgate_storage_backend="postgres", metabolism_mode="propose", **base), serve_http=False).state.knowledge_service.ledger
    assert isinstance(obs_ledger, port) and obs_ledger.mode is MetabolismMode.OBSERVE
    assert isinstance(prop_ledger, port) and prop_ledger.mode is MetabolismMode.PROPOSE


def test_host_cli_build_services_wires_ledger_only_when_postgres_and_not_off(monkeypatch):
    port = _document_ledger_port()
    monkeypatch.setenv("KNOWGATE_METABOLISM_MODE", "propose")
    created = _forbid_pg_and_spy_ledger(monkeypatch)
    base: dict[str, Any] = {
        "knowgate_database_url": "postgresql://knowgate_app:pass@127.0.0.1:5439/knowgate",
        "knowgate_status_page_enabled": False,
    }

    assert cli_mod._build_services(Settings(knowgate_storage_backend="postgres", metabolism_mode="off", **base))[0].ledger is None
    assert cli_mod._build_services(Settings(knowgate_storage_backend="memory", metabolism_mode="propose", **base))[0].ledger is None
    assert created == []

    obs_svc, _ = cli_mod._build_services(Settings(knowgate_storage_backend="postgres", metabolism_mode="observe", **base))
    prop_svc, _ = cli_mod._build_services(Settings(knowgate_storage_backend="postgres", metabolism_mode="propose", **base))
    assert isinstance(obs_svc.ledger, port) and obs_svc.ledger.mode is MetabolismMode.OBSERVE
    assert isinstance(prop_svc.ledger, port) and prop_svc.ledger.mode is MetabolismMode.PROPOSE


# ---------------------------------------------------------------------------
# 3. Entrypoint Hooks (`KnowledgeService`, `MemoryWriter`, `folder_sync`, SaaS, Worklog, HTTP)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("mode", [MetabolismMode.OBSERVE, MetabolismMode.PROPOSE])
def test_knowledge_service_ingest_records_upload_body_and_excludes_external_bodies(mode):
    stack = _build_memory_stack(mode=mode)
    tenant_id = _fresh_tenant(f"ingest-{mode.value}")

    upload_text = "Uploaded runbook body preserved in Room 1."
    upload_doc, chunks = stack.svc.ingest_document(
        _ingest_req(tenant_id, "Upload Runbook", upload_text, tags=["ssot"], source_type="upload", source_filename="runbook.md")
    )
    assert chunks >= 1 and upload_doc.raw_content is None
    upload_fp = dom.fingerprint_content(upload_text)
    evts = stack.ledger.list_events(tenant_id, document_id=str(upload_doc.id))
    assert len(evts) == 1 and evts[0].kind is dom.LedgerEventKind.RECORDED
    assert evts[0].content_fingerprint == upload_fp and evts[0].knowledge_kind is dom.KnowledgeKind.EVERGREEN
    upload_body = stack.ledger.get_body(tenant_id, str(upload_doc.id), upload_fp)
    assert upload_body is not None and upload_body.raw_content == upload_text

    for src_type, fname in (("local_sync", "notes/l.md"), ("notion", "notion/d.md"), ("task_hub_worklog", "worklog/HUB-744.md")):
        text = f"body text for {src_type} {mode.value}"
        doc, _ = stack.svc.ingest_document(
            _ingest_req(tenant_id, f"Doc {src_type}", text, source_type=src_type, source_filename=fname, linked_repo="org/docs")
        )
        fp = dom.fingerprint_content(text)
        ext_evts = stack.ledger.list_events(tenant_id, document_id=str(doc.id))
        assert len(ext_evts) == 1 and ext_evts[0].content_fingerprint == fp
        assert ext_evts[0].knowledge_kind is dom.KnowledgeKind.WORKING
        assert stack.ledger.get_body(tenant_id, str(doc.id), fp) is None


def test_knowledge_service_patch_records_archive_reinstate_access_and_skips_demoted():
    stack = _build_memory_stack(mode=MetabolismMode.PROPOSE)
    tenant_id = _fresh_tenant("patch")
    doc, _ = stack.svc.ingest_document(_ingest_req(tenant_id, "Patchable", "patch lifecycle body", source_filename="mcp/event_log/p.md"))
    assert len(stack.ledger.list_events(tenant_id, document_id=str(doc.id))) == 1

    # Archive -> retired:, idempotent on repeat.
    stack.svc.patch_document(doc.id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
    evts = stack.ledger.list_events(tenant_id, document_id=str(doc.id))
    assert len(evts) == 2 and evts[-1].target_status is dom.Room2Status.COLD_ARCHIVE
    assert (evts[-1].reason or "").startswith("retired:") and evts[-1].approval_id is None
    stack.svc.patch_document(doc.id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
    assert len(stack.ledger.list_events(tenant_id, document_id=str(doc.id))) == 2

    # Unarchive -> reinstated:, access change -> updated AccessEnvelope.
    stack.svc.patch_document(doc.id, DocumentPatchRequest(status=DocumentStatus.ACTIVE))
    evts = stack.ledger.list_events(tenant_id, document_id=str(doc.id))
    assert len(evts) == 3 and evts[-1].target_status is dom.Room2Status.ACTIVE
    assert (evts[-1].reason or "").startswith("reinstated:") and evts[-1].approval_id is None

    stack.svc.patch_document(doc.id, DocumentPatchRequest(allowed_roles=["security"]))
    evts = stack.ledger.list_events(tenant_id, document_id=str(doc.id))
    assert len(evts) == 4 and evts[-1].access.allowed_roles == ("security",)

    # Approval-demoted doc (metabolism_status set) -> 0 events.
    stack.repo._docs[doc.id] = doc.model_copy(update={"status": DocumentStatus.ARCHIVED, "metabolism_status": "cold_archive"})
    stack.svc.patch_document(doc.id, DocumentPatchRequest(allowed_roles=["ops"]))
    assert len(stack.ledger.list_events(tenant_id, document_id=str(doc.id))) == 4
    assert stack.svc.patch_document(uuid4(), DocumentPatchRequest(status=DocumentStatus.ARCHIVED)) is None


def test_knowledge_service_verify_document_records_reverified_and_bootstraps_unrecorded_doc():
    stack = _build_memory_stack(mode=MetabolismMode.PROPOSE)
    tenant_id = _fresh_tenant("verify")
    doc, _ = stack.svc.ingest_document(_ingest_req(
        tenant_id, "Verified", "verified body", source_filename="mcp/ssot/v.md",
        linked_repo="org/repo", linked_paths=["src/app.py"], verified_commit_sha="aaa1111",
    ))

    # Drift signal MUST write 0 ledger events.
    stack.svc.handle_git_sync_signal(
        GitSyncSignal(repo="org/repo", commit_sha="bbb2222", changed_files=["src/app.py"]),
        tenant_id=tenant_id, workspace_id="ws-core",
    )
    assert len(stack.ledger.list_events(tenant_id, document_id=str(doc.id))) == 1

    # Human verify_document -> appends REVERIFIED and advances last_verified_at.
    assert stack.svc.verify_document(doc.id, commit_sha="bbb2222") is not None
    evts = stack.ledger.list_events(tenant_id, document_id=str(doc.id))
    assert [e.kind for e in evts] == [dom.LedgerEventKind.RECORDED, dom.LedgerEventKind.REVERIFIED]
    assert evts[-1].approval_id is None and dom.replay_document_events(evts).last_verified_at == evts[-1].occurred_at

    # Unrecorded doc (saved while ledger=None) -> bootstraps initial RECORDED first, then REVERIFIED!
    off_svc = KnowledgeService(stack.repo, stack.connector, stack.embedder, stack.freshness, ledger=None)
    unrecorded, _ = off_svc.ingest_document(_ingest_req(
        tenant_id, "Pre-Ledger", "saved while off", tier=KnowledgeTier.PERSONAL, source_filename="mcp/ssot/pre.md"
    ))
    assert stack.ledger.list_events(tenant_id, document_id=str(unrecorded.id)) == ()
    stack.svc.verify_document(unrecorded.id)
    boot = stack.ledger.list_events(tenant_id, document_id=str(unrecorded.id))
    assert [e.kind for e in boot] == [dom.LedgerEventKind.RECORDED, dom.LedgerEventKind.REVERIFIED]
    assert boot[0].sequence < boot[1].sequence

    # Approval-demoted doc -> 0 events; missing doc -> None.
    demoted = _make_doc(tenant_id=tenant_id, status=DocumentStatus.ARCHIVED, metabolism_status="quarantine", raw_content="d")
    stack.repo.save_document(demoted, [])
    stack.svc.verify_document(demoted.id)
    assert stack.ledger.list_events(tenant_id, document_id=str(demoted.id)) == ()
    assert stack.svc.verify_document(uuid4()) is None


def test_memory_writer_atomic_and_fallback_record_save_retire_previous_and_publish_not_reverified():
    stack = _build_memory_stack(mode=MetabolismMode.PROPOSE)
    tenant_id = _fresh_tenant("memory")
    principal = Principal(user_id="owner-1", roles=["owner"], tenant_id=tenant_id, workspace_id="main")

    # 1) Both repos keep 3-tuple return + optional keyword-only `archived_doc_ids: list[UUID] | None = None`.
    for repo_cls in (InMemoryKnowledgeRepository, PostgresKnowledgeRepository):
        sig = inspect.signature(repo_cls.atomic_upsert_memory)
        assert "archived_doc_ids" in sig.parameters
        assert sig.parameters["archived_doc_ids"].kind is inspect.Parameter.KEYWORD_ONLY
        assert sig.parameters["archived_doc_ids"].default is None

    # 2) Atomic path + GitHub sink: save + append retire previous doc, `_publish` emits 0 REVERIFIED!
    sink = _FakeMemorySink()
    writer = PersonalMemoryWriter(
        stack.svc, allowed_tenant=tenant_id, allowed_workspaces=["main"], default_workspace="main", sink=sink
    )
    res1 = writer.save_memory(principal, _mem_input("Arch Log", "entry one", mode="upsert", memory_key="arch-log"))
    assert res1["saved"] is True and res1["github_synced"] is True
    doc1_id = res1["document_id"]
    evts1 = stack.ledger.list_events(tenant_id, document_id=doc1_id)
    assert len(evts1) == 1 and evts1[0].kind is dom.LedgerEventKind.RECORDED
    assert stack.ledger.get_body(tenant_id, doc1_id, evts1[0].content_fingerprint) is not None

    res2 = writer.save_memory(
        principal, _mem_input("Arch Log", "entry two", mode="append", memory_key="arch-log", effective_date="2027-10-02")
    )
    assert res2["saved"] is True and res2["archived_previous"] == 1
    doc2_id = res2["document_id"]
    evts1_after = stack.ledger.list_events(tenant_id, document_id=doc1_id)
    assert len(evts1_after) == 2 and evts1_after[-1].target_status is dom.Room2Status.COLD_ARCHIVE
    assert (evts1_after[-1].reason or "").startswith("retired:")
    evts2 = stack.ledger.list_events(tenant_id, document_id=doc2_id)
    assert len(evts2) == 1 and stack.ledger.get_body(tenant_id, doc2_id, evts2[0].content_fingerprint) is not None
    assert all(e.kind is not dom.LedgerEventKind.REVERIFIED for e in stack.ledger.list_events(tenant_id))

    # 3) publish_deferred(apply=True) calls `_publish` -> still 0 REVERIFIED!
    sink.fail_reads = True
    res_def = writer.save_memory(
        principal, _mem_input("Deferred", "saved offline", memory_type="research", memory_key="deferred-note")
    )
    assert res_def["saved"] is True and res_def["github_synced"] is False
    sink.fail_reads = False
    assert any(item["result"] == "published" for item in writer.publish_deferred(tenant_id, apply=True))
    assert all(e.kind is not dom.LedgerEventKind.REVERIFIED for e in stack.ledger.list_events(tenant_id))

    # 4) DR recovered local_sync doc (`mcp/ssot/dr-note.md`) is retired when superseded.
    dr_doc, _ = stack.svc.ingest_document(_ingest_req(
        tenant_id, "DR Note", "recovered from git", workspace_id="main", tier=KnowledgeTier.PERSONAL,
        source_type="local_sync", source_filename="mcp/ssot/dr-note.md",
    ))
    assert writer.save_memory(principal, _mem_input("DR Note", "fresh memo", memory_key="dr-note"))["saved"] is True
    dr_evts = stack.ledger.list_events(tenant_id, document_id=str(dr_doc.id))
    assert len(dr_evts) == 2 and dr_evts[-1].target_status is dom.Room2Status.COLD_ARCHIVE

    # 5) Non-atomic fallback path (repo without `atomic_upsert_memory`) records save + retires previous.
    fb_ledger = InMemoryMetabolismLedger(mode=MetabolismMode.OBSERVE)
    fb_svc = KnowledgeService(
        _NonAtomicRepoWrapper(InMemoryKnowledgeRepository()), stack.connector, stack.embedder, stack.freshness,
        ledger=_recorder_mod().MetabolismLedgerRecorder(fb_ledger),
    )
    fb_writer = PersonalMemoryWriter(fb_svc, allowed_tenant=tenant_id, allowed_workspaces=["main"], default_workspace="main")
    fb1 = fb_writer.save_memory(principal, _mem_input("FB", "v1", memory_type="event_log", memory_key="fb-k"))
    fb2 = fb_writer.save_memory(principal, _mem_input("FB", "v2", memory_type="event_log", memory_key="fb-k"))
    fb1_evts = fb_ledger.list_events(tenant_id, document_id=fb1["document_id"])
    fb2_evts = fb_ledger.list_events(tenant_id, document_id=fb2["document_id"])
    assert len(fb1_evts) == 2 and fb1_evts[-1].target_status is dom.Room2Status.COLD_ARCHIVE
    assert len(fb2_evts) == 1 and fb_ledger.get_body(tenant_id, fb2["document_id"], fb2_evts[0].content_fingerprint) is not None


def test_folder_sync_and_restore_hooks_record_without_bodies_and_respect_demoted(tmp_path: Path):
    stack = _build_memory_stack(mode=MetabolismMode.PROPOSE)
    tenant_id = _fresh_tenant("folder")
    note_a, note_b = tmp_path / "alpha.md", tmp_path / "beta.md"
    body_a1, body_b1 = "# Alpha\n\ninitial alpha body\n", "# Beta\n\ninitial beta body\n"
    note_a.write_text(body_a1, encoding="utf-8")
    note_b.write_text(body_b1, encoding="utf-8")

    # dry_run=True -> 0 events; real sync -> 2 RECORDED events, 0 knowledge_bodies.
    assert sync_markdown_folder(stack.svc, tmp_path, tenant_id=tenant_id, workspace_id="ws-core", dry_run=True).created == 2
    assert stack.ledger.list_events(tenant_id) == ()
    assert sync_markdown_folder(stack.svc, tmp_path, tenant_id=tenant_id, workspace_id="ws-core").created == 2

    by_name = {d.source_filename: d for d in stack.repo.list_documents(tenant_id=tenant_id, workspace_id="ws-core")}
    doc_a_v1, doc_b_v1 = by_name["alpha.md"], by_name["beta.md"]
    for doc, body in ((doc_a_v1, body_a1), (doc_b_v1, body_b1)):
        evts = stack.ledger.list_events(tenant_id, document_id=str(doc.id))
        assert len(evts) == 1 and evts[0].content_fingerprint == dom.fingerprint_content(body)
        assert evts[0].body_ref is not None and evts[0].body_ref.startswith("local_sync:")
        assert stack.ledger.get_body(tenant_id, str(doc.id), evts[0].content_fingerprint) is None

    # Update alpha.md -> new v2 RECORDED (0 bodies) + v1 retired.
    note_a.write_text("# Alpha\n\nupdated alpha body v2\n", encoding="utf-8")
    assert sync_markdown_folder(stack.svc, tmp_path, tenant_id=tenant_id, workspace_id="ws-core").updated == 1
    evts_a1 = stack.ledger.list_events(tenant_id, document_id=str(doc_a_v1.id))
    assert len(evts_a1) == 2 and evts_a1[-1].target_status is dom.Room2Status.COLD_ARCHIVE
    doc_a_v2 = [
        d for d in stack.repo.list_documents(tenant_id=tenant_id, workspace_id="ws-core")
        if d.source_filename == "alpha.md" and d.status is DocumentStatus.ACTIVE
    ][0]
    evts_a2 = stack.ledger.list_events(tenant_id, document_id=str(doc_a_v2.id))
    assert len(evts_a2) == 1 and stack.ledger.get_body(tenant_id, str(doc_a_v2.id), evts_a2[0].content_fingerprint) is None

    # Demoted identical content (`skipped_demoted`) -> 0 new events on demoted doc.
    demoted_b = doc_b_v1.model_copy(update={"status": DocumentStatus.ARCHIVED, "metabolism_status": "cold_archive"})
    stack.repo._docs[demoted_b.id] = demoted_b
    demoted_before = stack.ledger.list_events(tenant_id, document_id=str(demoted_b.id))
    rep_dem = sync_markdown_folder(stack.svc, tmp_path, tenant_id=tenant_id, workspace_id="ws-core")
    assert any(f.path == "beta.md" and f.action == "skipped_demoted" for f in rep_dem.files)
    assert stack.ledger.list_events(tenant_id, document_id=str(demoted_b.id)) == demoted_before

    # Prune removed alpha.md -> doc_a_v2 retired; restore dry_run -> 0 events; real restore -> reinstated (0 bodies).
    t0 = datetime.now(UTC) - timedelta(seconds=1)
    note_a.unlink()
    assert sync_markdown_folder(stack.svc, tmp_path, tenant_id=tenant_id, workspace_id="ws-core", prune=True).archived == 1
    t1 = datetime.now(UTC) + timedelta(seconds=1)
    assert stack.ledger.list_events(tenant_id, document_id=str(doc_a_v2.id))[-1].target_status is dom.Room2Status.COLD_ARCHIVE

    before_restore = len(stack.ledger.list_events(tenant_id))
    assert restore_archived_folder(stack.svc, tmp_path, since=t0, until=t1, tenant_id=tenant_id, workspace_id="ws-core", dry_run=True).restored == 1
    assert len(stack.ledger.list_events(tenant_id)) == before_restore

    assert restore_archived_folder(stack.svc, tmp_path, since=t0, until=t1, tenant_id=tenant_id, workspace_id="ws-core", dry_run=False).restored == 1
    restored_evts = stack.ledger.list_events(tenant_id, document_id=str(doc_a_v2.id))
    assert len(restored_evts) == 3 and restored_evts[-1].target_status is dom.Room2Status.ACTIVE
    assert (restored_evts[-1].reason or "").startswith("reinstated:") and restored_evts[-1].approval_id is None
    assert stack.ledger.get_body(tenant_id, str(doc_a_v2.id), restored_evts[-1].content_fingerprint) is None
    assert stack.ledger.list_events(tenant_id, document_id=str(demoted_b.id)) == demoted_before


def test_saas_connector_worklog_and_http_upload_flow_into_ledger_automatically():
    stack = _build_memory_stack(mode=MetabolismMode.OBSERVE)
    tenant_id = _fresh_tenant("auto-flows")

    # 1) SaaS connector: create (0 bodies) -> update (old retired) -> prune (retired).
    s1 = ExternalDocument("n-1", "Notion Spec", "# Spec\n\nv1", "notion", "notion/spec.md", revision_id="r1")
    r1 = sync_external_source(stack.svc, _FakeSaasConnector([s1]), tenant_id=tenant_id, workspace_id="ws-core")
    n1_evts = stack.ledger.list_events(tenant_id, document_id=r1.document_ids[0])
    assert r1.created == 1 and len(n1_evts) == 1 and stack.ledger.get_body(tenant_id, r1.document_ids[0], n1_evts[0].content_fingerprint) is None

    s2 = ExternalDocument("n-1", "Notion Spec", "# Spec\n\nv2", "notion", "notion/spec.md", revision_id="r2")
    r2 = sync_external_source(stack.svc, _FakeSaasConnector([s2]), tenant_id=tenant_id, workspace_id="ws-core")
    assert r2.updated == 1 and stack.ledger.list_events(tenant_id, document_id=r1.document_ids[0])[-1].target_status is dom.Room2Status.COLD_ARCHIVE
    r3 = sync_external_source(stack.svc, _FakeSaasConnector([]), tenant_id=tenant_id, workspace_id="ws-core", prune=True)
    assert r3.archived == 1 and stack.ledger.list_events(tenant_id, document_id=r2.document_ids[0])[-1].target_status is dom.Room2Status.COLD_ARCHIVE

    # 2) TaskHubService._index_completed_worklog: create (0 bodies) -> supersede (old retired).
    hub = TaskHubService(_DummyTracker(), InMemoryTaskStateStore(), knowledge_service=stack.svc, worklog_workspace="ws-core")
    principal = Principal(user_id="owner-1", roles=["owner"], tenant_id=tenant_id, workspace_id="ws-core")
    issue = TaskItem(key="HUB-744", summary="Ledger hooks worklog", labels=["area:oss"])
    w1_id = hub._index_completed_worklog(
        principal=principal, issue=issue, parent_area="oss",
        params=CompleteTaskInput(task_key="HUB-744", summary="First summary"), followups=[], recorded_at=NOW - DAY,
    )
    w1_evts = stack.ledger.list_events(tenant_id, document_id=w1_id)
    assert len(w1_evts) == 1 and stack.ledger.get_body(tenant_id, w1_id, w1_evts[0].content_fingerprint) is None
    w2_id = hub._index_completed_worklog(
        principal=principal, issue=issue, parent_area="oss",
        params=CompleteTaskInput(task_key="HUB-744", summary="Updated summary"), followups=[], recorded_at=NOW,
    )
    assert w2_id != w1_id and stack.ledger.list_events(tenant_id, document_id=w1_id)[-1].target_status is dom.Room2Status.COLD_ARCHIVE

    # 3) HTTP `/api/v1/documents/upload` preserves uploaded raw body in Room 1 while documents.raw_content is None.
    app = create_app(Settings(
        knowgate_deployment="local", knowgate_storage_backend="memory", knowgate_auth_mode="demo",
        knowgate_auto_seed=False, knowgate_default_tenant=tenant_id, knowgate_default_workspace="ws-core",
    ), serve_http=True)
    http_ledger = InMemoryMetabolismLedger(mode=MetabolismMode.OBSERVE)
    app.state.knowledge_service.ledger = _recorder_mod().MetabolismLedgerRecorder(http_ledger)
    uploaded_text = "# Uploaded Policy\n\nExact uploaded markdown body preserved in Room 1."
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/documents/upload",
            headers={"X-Demo-User": "owner-1", "X-Demo-Roles": "sec_admin", "X-Demo-Tenant": tenant_id},
            data={"title": "HTTP Policy", "tier": "group", "allowed_roles": '["ops"]', "workspace_id": "ws-core", "recommend_classification": "false"},
            files={"file": ("policy.md", uploaded_text.encode("utf-8"), "text/markdown")},
        )
    assert resp.status_code == 200, resp.text
    up_id = resp.json()["document"]["id"]
    assert app.state.repo.get_document(UUID(up_id)).raw_content is None
    assert len(http_ledger.list_events(tenant_id, document_id=up_id)) == 1
    up_body = http_ledger.get_body(tenant_id, up_id, dom.fingerprint_content(uploaded_text))
    assert up_body is not None and up_body.raw_content == uploaded_text


# ---------------------------------------------------------------------------
# 4. Owner Decision 1: Save-First on Failure + Fail-Closed Purge Exception
# ---------------------------------------------------------------------------


def test_ledger_failure_does_not_break_normal_writes_and_logs_without_raw_content_or_secrets(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
):
    _document_ledger_port()
    raw_canary = "CANARY_RAW_DOCUMENT_TEXT_744_DO_NOT_LOG"
    secret_canary = "sk" + "-proj-" + "canary0123456789abcdef0123456789"
    assert has_any_secret_in_full(secret_canary)

    failing = _FailingDocumentLedger(f"ledger exploded raw={raw_canary} secret={secret_canary}")
    repo = InMemoryKnowledgeRepository()
    svc = KnowledgeService(repo, MarkdownFileConnector(), DeterministicEmbeddingAdapter(), GitHashFreshnessAdapter(), ledger=failing)
    tenant_id = _fresh_tenant("save-first")
    principal = Principal(user_id="owner-1", roles=["owner"], tenant_id=tenant_id, workspace_id="main")

    with caplog.at_level(logging.WARNING, logger="knowgate"):
        doc, chunks = svc.ingest_document(_ingest_req(
            tenant_id, "Save First", f"Body {raw_canary}", workspace_id="main", tier=KnowledgeTier.PERSONAL,
            source_type="upload", source_filename="doc.md",
        ))
        assert chunks >= 1 and repo.get_document(doc.id) is not None
        assert svc.patch_document(doc.id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED)).status is DocumentStatus.ARCHIVED
        assert svc.verify_document(doc.id, commit_sha="abc1234").verified_commit_sha == "abc1234"

        writer = PersonalMemoryWriter(svc, allowed_tenant=tenant_id, allowed_workspaces=["main"], default_workspace="main")
        m1 = writer.save_memory(principal, _mem_input("SF Memo", f"v1 {raw_canary}", memory_key="sf-memo"))
        m2 = writer.save_memory(principal, _mem_input("SF Memo", f"v2 {raw_canary}", mode="append", memory_key="sf-memo"))
        assert m1["saved"] is True and m2["saved"] is True and repo.get_document(UUID(m2["document_id"])) is not None

        md = tmp_path / "resilient.md"
        md.write_text(f"# Resilient\n\n{raw_canary}\n", encoding="utf-8")
        assert sync_markdown_folder(svc, tmp_path, tenant_id=tenant_id, workspace_id="main").created == 1
        t0 = datetime.now(UTC) - timedelta(seconds=1)
        md.unlink()
        assert sync_markdown_folder(svc, tmp_path, tenant_id=tenant_id, workspace_id="main", prune=True, allow_mass_archive=True).archived == 1
        t1 = datetime.now(UTC) + timedelta(seconds=1)
        assert restore_archived_folder(svc, tmp_path, since=t0, until=t1, tenant_id=tenant_id, workspace_id="main", dry_run=False).restored == 1

    assert {"record_saved", "sync_document", "record_verified"} <= {op for op, _ in failing.calls}
    assert len(caplog.records) >= 1, "Ledger failures must emit warning logs"
    logs = "\n".join(rec.getMessage() for rec in caplog.records)
    assert raw_canary not in logs and secret_canary not in logs and not has_any_secret_in_full(logs)


@pytest.mark.parametrize("mode", [MetabolismMode.OBSERVE, MetabolismMode.PROPOSE])
def test_purge_archived_retires_before_delete_and_fails_closed_on_ledger_error(mode, caplog: pytest.LogCaptureFixture):
    stack = _build_memory_stack(mode=mode)
    tenant_id = _fresh_tenant(f"purge-{mode.value}")

    # 1) Unretired archived doc: dry_run writes 0 events; real purge retires BEFORE deleting -> rebuild creates 0.
    doc_ok, _ = stack.svc.ingest_document(_ingest_req(tenant_id, "Purge OK", "purge_ok_744 body", source_filename="mcp/event_log/ok.md"))
    stack.repo.patch_document(doc_ok.id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
    assert stack.svc.purge_archived_documents(tenant_id=tenant_id, workspace_id="ws-core", dry_run=True)["documents"] == 1
    assert len(stack.ledger.list_events(tenant_id, document_id=str(doc_ok.id))) == 1

    purged = stack.svc.purge_archived_documents(tenant_id=tenant_id, workspace_id="ws-core", dry_run=False)
    assert purged["documents"] == 1 and purged["chunks"] >= 1 and stack.repo.get_document(doc_ok.id) is None
    evts_ok = stack.ledger.list_events(tenant_id, document_id=str(doc_ok.id))
    assert len(evts_ok) == 2 and evts_ok[-1].target_status is dom.Room2Status.COLD_ARCHIVE
    if mode is MetabolismMode.PROPOSE:
        rebuilder = InMemoryRoom2Rebuilder(stack.repo, stack.ledger, mode=mode, connector=stack.connector, embedder=stack.embedder)
        assert rebuilder.rebuild(
            tenant_id, dry_run=False, now=NOW, expected_plan_hash=rebuilder.rebuild(tenant_id).plan_hash
        ).created_count == 0

    # 2) Fail-Closed: partial failure deletes ONLY succeeded doc; all-failing deletes 0 docs/chunks; demoted untouched.
    doc_fail, _ = stack.svc.ingest_document(_ingest_req(tenant_id, "Fail", "purge_fail_744", source_filename="mcp/event_log/f.md"))
    doc_pass, _ = stack.svc.ingest_document(_ingest_req(tenant_id, "Pass", "purge_pass_744", source_filename="mcp/event_log/p.md"))
    stack.repo.patch_document(doc_fail.id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
    stack.repo.patch_document(doc_pass.id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
    chunks_before = sum(1 for c in stack.repo._chunks.values() if c.document_id == doc_fail.id)

    doc_demoted = _make_doc(tenant_id=tenant_id, status=DocumentStatus.ARCHIVED, metabolism_status="cold_archive", raw_content="d")
    stack.repo.save_document(doc_demoted, [])

    secret_canary = "sk" + "-proj-" + "purgefail0123456789abcdef01234567"
    partial_ledger = _FailingDocumentLedger(f"down secret={secret_canary}", fail_doc_ids={doc_fail.id}, delegate=stack.recorder)
    svc_partial = KnowledgeService(stack.repo, stack.connector, stack.embedder, stack.freshness, ledger=partial_ledger)

    with caplog.at_level(logging.WARNING, logger="knowgate"):
        res_partial = svc_partial.purge_archived_documents(tenant_id=tenant_id, workspace_id="ws-core", dry_run=False)
    assert res_partial["documents"] == 1 and stack.repo.get_document(doc_pass.id) is None
    assert stack.repo.get_document(doc_fail.id) is not None
    assert sum(1 for c in stack.repo._chunks.values() if c.document_id == doc_fail.id) == chunks_before
    assert stack.repo.get_document(doc_demoted.id) is not None
    assert all(did != doc_demoted.id for _, did in partial_ledger.calls)

    assert svc_partial.purge_archived_documents(tenant_id=tenant_id, workspace_id="ws-core", dry_run=False) == {"documents": 0, "chunks": 0}
    assert stack.repo.get_document(doc_fail.id) is not None
    assert secret_canary not in "\n".join(r.getMessage() for r in caplog.records)

    # 3) OFF mode (`ledger=None`) deletes normally.
    svc_off = KnowledgeService(stack.repo, stack.connector, stack.embedder, stack.freshness, ledger=None)
    assert svc_off.purge_archived_documents(tenant_id=tenant_id, workspace_id="ws-core", dry_run=False)["documents"] == 1
    assert stack.repo.get_document(doc_fail.id) is None


# ---------------------------------------------------------------------------
# 5. Isolated PG16 Integration & Tenant GUC Non-Leak (skips without PG env)
# ---------------------------------------------------------------------------


def test_postgres_end_to_end_hooks_guc_non_leak_and_fail_closed_purge(pg_048):
    rec_mod = _recorder_mod()
    tenant_a, tenant_b = _fresh_tenant("pg-pr2-a"), _fresh_tenant("pg-pr2-b")
    assert rec_mod.build_document_ledger(pg_048.repo, mode="off") is None

    recorder = rec_mod.build_document_ledger(pg_048.repo, mode="observe")
    assert recorder is not None
    embedder, connector = DeterministicEmbeddingAdapter(), MarkdownFileConnector()
    svc = KnowledgeService(pg_048.repo, connector, embedder, GitHashFreshnessAdapter(), ledger=recorder)

    # 1) Upload ingest preserves raw_content in knowledge_bodies while documents.raw_content is None.
    upload_text = "pg16 uploaded raw content preserved in knowledge_bodies"
    upload_doc, _ = svc.ingest_document(
        _ingest_req(tenant_a, "PG Upload", upload_text, source_type="upload", source_filename="pg-upload.md")
    )
    assert upload_doc.raw_content is None
    assert pg_048.admin.execute(
        "SELECT count(*) FROM public.knowledge_events WHERE tenant_id = %s AND document_id = %s",
        (tenant_a, str(upload_doc.id)),
    ).fetchone()[0] == 1
    body_row = pg_048.admin.execute(
        "SELECT raw_content, source_type FROM public.knowledge_bodies WHERE tenant_id = %s AND document_id = %s",
        (tenant_a, str(upload_doc.id)),
    ).fetchone()
    assert body_row is not None and body_row[0] == upload_text and body_row[1] == "upload"

    # 2) Tenant GUC non-leak on pooled connection + tenant-B GUC-less save_document.
    with pg_048.repo._connect() as conn:
        assert conn.execute("SELECT NULLIF(current_setting('app.tenant_id', true), '') AS t").fetchone()["t"] is None
    doc_b = _make_doc(tenant_id=tenant_b, source_type="local_sync", source_filename="b.md", raw_content=None)
    pg_048.repo.save_document(doc_b, connector.parse_and_chunk(doc_b, "tenant b body", embedder))
    assert pg_048.repo.get_document(doc_b.id) is not None

    # 3) PG16 PersonalMemoryWriter (atomic_upsert_memory + archived_doc_ids) -> v2 saved, v1 retired!
    writer = PersonalMemoryWriter(svc, allowed_tenant=tenant_a, allowed_workspaces=["ws-core"], default_workspace="ws-core")
    principal = Principal(user_id="owner-1", roles=["owner"], tenant_id=tenant_a, workspace_id="ws-core")
    m1 = writer.save_memory(principal, _mem_input("PG Memo", "pg v1", workspace_id="ws-core", memory_key="pg-memo"))
    m2 = writer.save_memory(
        principal, _mem_input("PG Memo", "pg v2", workspace_id="ws-core", mode="append", memory_key="pg-memo", effective_date="2027-10-02")
    )
    pg_ledger = PostgresMetabolismLedger(pg_048.repo, mode=MetabolismMode.PROPOSE)
    m1_evts = pg_ledger.list_events(tenant_a, document_id=m1["document_id"])
    m2_evts = pg_ledger.list_events(tenant_a, document_id=m2["document_id"])
    assert len(m1_evts) == 2 and m1_evts[-1].target_status is dom.Room2Status.COLD_ARCHIVE
    assert (m1_evts[-1].reason or "").startswith("retired:")
    assert len(m2_evts) == 1 and pg_ledger.get_body(tenant_a, m2["document_id"], m2_evts[0].content_fingerprint) is not None

    # 4) Verify document on PG16 -> REVERIFIED row.
    svc.verify_document(UUID(m2["document_id"]), commit_sha="pgsha1")
    assert [e.kind for e in pg_ledger.list_events(tenant_a, document_id=m2["document_id"])] == [
        dom.LedgerEventKind.RECORDED, dom.LedgerEventKind.REVERIFIED
    ]

    # 5) PG16 Fail-Closed purge: failing retire_for_purge blocks deletion; working recorder retires before delete & rebuild=0.
    pg_048.repo.patch_document(upload_doc.id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
    fail_svc = KnowledgeService(
        pg_048.repo, connector, embedder, GitHashFreshnessAdapter(),
        ledger=_FailingDocumentLedger("pg16 fail", fail_doc_ids={upload_doc.id}, delegate=recorder),
    )
    assert fail_svc.purge_archived_documents(tenant_id=tenant_a, workspace_id="ws-core", dry_run=False)["documents"] == 1
    assert pg_048.repo.get_document(UUID(m1["document_id"])) is None and pg_048.repo.get_document(upload_doc.id) is not None

    assert svc.purge_archived_documents(tenant_id=tenant_a, workspace_id="ws-core", dry_run=False)["documents"] == 1
    assert pg_048.repo.get_document(upload_doc.id) is None
    assert pg_ledger.list_events(tenant_a, document_id=str(upload_doc.id))[-1].target_status is dom.Room2Status.COLD_ARCHIVE

    rebuilder = PostgresRoom2Rebuilder(pg_048.repo, pg_ledger, mode=MetabolismMode.PROPOSE, connector=connector, embedder=embedder)
    assert rebuilder.rebuild(
        tenant_a, dry_run=False, now=NOW, expected_plan_hash=rebuilder.rebuild(tenant_a).plan_hash
    ).created_count == 0
    assert pg_048.repo.get_document(upload_doc.id) is None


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


def test_core_plug_isolation_recorder_boundaries_and_zero_known_violations():
    for path, pkg in (
        (PORTS_PATH, "knowgate.domain"), (KNOWLEDGE_SERVICE_PATH, "knowgate.services"),
        (MEMORY_WRITER_PATH, "knowgate.services"), (FOLDER_SYNC_PATH, "knowgate.services"),
    ):
        imported = _extract_imported_modules(ast.parse(path.read_text(encoding="utf-8"), filename=str(path)), package=pkg)
        bad = [m for m in sorted(imported) if m == "knowgate.metabolism" or m.startswith("knowgate.metabolism.")]
        assert bad == [], f"{path.name} must never import knowgate.metabolism: {bad}"

    for mod in sorted(_extract_imported_modules(ast.parse(PORTS_PATH.read_text(encoding="utf-8")), package="knowgate.domain")):
        top = mod.partition(".")[0]
        if top == "knowgate":
            assert mod == "knowgate.domain" or mod.startswith("knowgate.domain."), f"Core port bad import: {mod}"
        else:
            assert top in sys.stdlib_module_names or top == "pydantic", f"Core port external import: {mod}"

    assert RECORDER_PATH.exists(), f"{RECORDER_PATH.relative_to(ROOT)} must exist"
    forbidden = (
        "knowgate.improve", "knowgate.approvals", "knowgate.tasks", "knowgate.status", "knowgate.skills",
        "knowgate.eval", "knowgate.demo", "knowgate.api", "knowgate.cli", "knowgate.config", "knowgate.security",
    )
    rec_imports = _extract_imported_modules(ast.parse(RECORDER_PATH.read_text(encoding="utf-8")), package="knowgate.metabolism")
    rec_bad = [m for m in sorted(rec_imports) if m.startswith("<") or any(m == p or m.startswith(p + ".") for p in forbidden)]
    assert rec_bad == [], f"Boundary violations in recorder.py: {rec_bad}"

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
    targets = [
        PORTS_PATH, KNOWLEDGE_SERVICE_PATH, MEMORY_WRITER_PATH, FOLDER_SYNC_PATH,
        POSTGRES_REPO_PATH, MEMORY_REPO_PATH, API_APP_PATH, CLI_PATH, Path(__file__).resolve(),
    ]
    if RECORDER_PATH.exists():
        targets.append(RECORDER_PATH)

    for target in targets:
        text = target.read_text(encoding="utf-8")
        assert not contains_secret(text), f"credential pattern detected in {target.name}"
        if target == RECORDER_PATH:
            assert not has_any_secret_in_full(text), f"secret assignment pattern detected in {target.name}"
        assert not local_home_re.search(text), f"local filesystem path detected in {target.name}"
        bad_emails = [m.group(0) for m in email_re.finditer(text) if m.group(1).lower() not in rfc2606_domains]
        assert bad_emails == [], f"non-RFC2606 email detected in {target.name}: {bad_emails}"
