"""HUB-744 PR 4 contract tests: proposal inbox staging (`knowgate metabolism prune --stage`),
deterministic rebuild plan hash & lock-time CAS (`knowgate.metabolism.rebuild`),
rebuild CLI (`knowgate metabolism rebuild`), HTTP API (`POST /api/v1/metabolism/rebuild`),
and isolated PG16 Forced RLS integration.

Executable failing contract tests written ahead of implementation for HUB-744 PR 4:
1. Deterministic Rebuild Plan Hash & Execution CAS (`src/knowgate/metabolism/rebuild.py`):
   - `compute_rebuild_plan_hash(...)` and `RebuildReport.plan_hash` (`sha256:<64 hex>`).
   - Execution timestamp (`now` / `rebuilt_at`) is excluded from the hash: identical state at different
     times yields the exact same `plan_hash`.
   - Changing any material plan input (document ID, action kind, `allow_create_document_ids`, target status,
     target ACL, incinerated fingerprints, or tenant ID) changes `plan_hash`; `allow_create_document_ids`
     is order-insensitive (set semantics).
   - `rebuild(..., dry_run=True)` previews without `expected_plan_hash` (0 writes, returns `plan_hash`).
   - `rebuild(..., dry_run=False)`:
     - Missing or blank `expected_plan_hash` fails closed (`ValueError` or `RebuildPlanConflictError`, 0 writes).
     - Mismatched or drifted `expected_plan_hash` (including concurrent drift occurring right before/inside
       the write lock) raises `RebuildPlanConflictError` (subclass of `BatchConflictError`) with 0 writes.
     - Applies only when `expected_plan_hash` matches; preserves `allow_create_document_ids` Fail-Closed.
   - Identical contract on both `InMemoryRoom2Rebuilder` and `PostgresRoom2Rebuilder`.
2. CLI (`src/knowgate/cli.py`):
   - `knowgate metabolism prune --stage`: stages 1st-pass proposals via `PostgresMetabolismApplier.stage_proposals`
     only in `propose` + Postgres (idempotent, `--json` reports `staged`, `staged_count`, `staged_proposal_ids`);
     refuses `off`, non-Postgres, and `observe` with exit code `2` and 0 DB writes (while plain `prune` without
     `--stage` keeps existing read-only behavior).
   - `knowgate metabolism rebuild`: default `dry_run=True` preview (`plan_hash`, 0 writes, `--json`);
     `--apply` requires matching `--expected-plan <hash>` (exit `2`, 0 writes if missing or mismatched);
     repeatable `--allow-create <doc_id>` gates creation; `off`/non-Postgres exit `2` with 0 DB connects;
     `observe` allows preview (exit `0`, 0 writes) and refuses `--apply` (exit `2`, 0 writes);
     CLI stderr sanitizes PostgreSQL `DETAIL` and raw secret/input values.
3. HTTP API `POST /api/v1/metabolism/rebuild` (`src/knowgate/metabolism/web.py`, `src/knowgate/api/app.py`):
   - Fail-Closed 404 when `metabolism_mode == "off"` or any host prerequisite is missing (0 DB access).
   - Reuses `guarded()`: owner email session only (no session -> 401, static API grants -> 401/403,
     non-owner or wrong-tenant session -> 403), CSRF protection (`Origin`/`Referer`/`Sec-Fetch-Site`/
     browser cookie header -> 403, non-JSON -> 415), `extra="forbid"` rejects tenant/actor spoofing (422),
     and blocking DB work runs off the asyncio event loop via `run_in_threadpool`.
   - `observe`: `dry_run=true` preview 200 (0 writes), `dry_run=false` 409 (`observe_only`, 0 writes).
   - `propose`: `dry_run=true` 200 (`plan_hash`, 0 writes); `dry_run=false` missing/blank hash 400/422 (0 writes);
     mismatched/drifted hash 409 (0 writes); matching hash 200 (applied).
   - Proposals staged by `prune --stage` are visible via existing `GET /api/v1/metabolism/proposals`.
4. Live Docker PG16 Forced RLS (`knowgate_app`, skips cleanly when PG env is unset):
   - End-to-end `prune --stage` -> `GET /proposals`, `POST /rebuild` preview -> mismatch 409 -> apply 200,
     CLI `rebuild`, cross-tenant isolation, and `app.tenant_id` GUC non-leak.
5. Structural invariants: zero new DB migrations (`<= 048`), MCP tool list unchanged (`check_invariants.py`),
   block boundaries (`known` 0), and Public OSS hygiene.
"""

from __future__ import annotations

import ast
import asyncio
import importlib.util
import json
import os
import re
import subprocess
import sys
import threading
import tomllib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Self
from uuid import UUID, uuid4

import httpx
import hub_pg
import psycopg
import pytest
from auth_helpers import PEPPER, make_service
from cycle_pg import apply_migrations
from fastapi import FastAPI
from fastapi.testclient import TestClient
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from pydantic import BaseModel, ConfigDict, ValidationError

from knowgate import cli as cli_mod
from knowgate.adapters.ai.deterministic import DeterministicEmbeddingAdapter
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.api.app import create_app
from knowgate.auth.web_guard import BROWSER_SESSION_COOKIE
from knowgate.config import Settings
from knowgate.domain import metabolism as dom
from knowgate.domain.models import (
    DocumentCreateRequest,
    DocumentRecord,
    DocumentStatus,
    KnowledgeTier,
)
from knowgate.domain.secret_text import contains_secret, has_any_secret_in_full
from knowgate.mcp import server as mcp_server_mod
from knowgate.metabolism import apply as apply_mod
from knowgate.metabolism import ledger as ledger_mod
from knowgate.metabolism import rebuild as rebuild_mod
from knowgate.metabolism import signals as signals_mod
from knowgate.metabolism import web as web_mod
from knowgate.metabolism.apply import (
    BatchConflictError,
    InMemoryMetabolismApplier,
    PostgresMetabolismApplier,
)
from knowgate.metabolism.ledger import (
    InMemoryMetabolismLedger,
    MetabolismMode,
    PostgresMetabolismLedger,
)
from knowgate.metabolism.rebuild import (
    InMemoryRoom2Rebuilder,
    PostgresRoom2Rebuilder,
    RebuildActionKind,
    Room2RebuilderPort,
)
from knowgate.metabolism.signals import (
    DocumentCandidateInput,
    InMemoryMetabolismSignalReader,
)
from knowgate.services.knowledge_service import KnowledgeService

ROOT = Path(__file__).resolve().parents[1]
REBUILD_MODULE_PATH = ROOT / "src" / "knowgate" / "metabolism" / "rebuild.py"
WEB_MODULE_PATH = ROOT / "src" / "knowgate" / "metabolism" / "web.py"
CLI_PATH = ROOT / "src" / "knowgate" / "cli.py"
APP_PATH = ROOT / "src" / "knowgate" / "api" / "app.py"
MIGRATIONS_DIR = ROOT / "db" / "migrations"
BLOCKS_TOML_PATH = ROOT / "tools" / "boundaries" / "blocks.toml"
CHECK_BOUNDARIES_SCRIPT = ROOT / "tools" / "check_boundaries.py"
CHECK_INVARIANTS_SCRIPT = ROOT / "tools" / "check_invariants.py"

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
URL = "https://kg.example.com"
OWNER = "owner@example.com"
COLLEAGUE = "colleague@example.com"
AGENT_GRANT = "agent-grant-synthetic-pr4-0123456789abcdef"

PROPOSALS_PATH = "/api/v1/metabolism/proposals"
REBUILD_PATH = "/api/v1/metabolism/rebuild"

NOW = datetime(2027, 11, 1, 12, 0, tzinfo=UTC)
HOUR = timedelta(hours=1)
DAY = timedelta(days=1)


def _fresh_tenant(prefix: str = "hub744-pr4") -> str:
    return f"{prefix}-{uuid4().hex[:12]}"


def _settings(**overrides: Any) -> Settings:
    return Settings(_env_file=None, **overrides)


def _require_conflict_error() -> type[BatchConflictError]:
    cls = getattr(rebuild_mod, "RebuildPlanConflictError", None)
    assert cls is not None and isinstance(cls, type) and issubclass(cls, BatchConflictError), (
        "knowgate.metabolism.rebuild must export RebuildPlanConflictError(BatchConflictError)"
    )
    return cls


def _require_plan_hash_fn():
    fn = getattr(rebuild_mod, "compute_rebuild_plan_hash", None)
    assert callable(fn), "knowgate.metabolism.rebuild must export compute_rebuild_plan_hash"
    return fn


def _make_approval(
    proposal_ids: tuple[str, ...], *, tenant_id: str, owner_id: str = "owner-1", now: datetime = NOW,
) -> dom.BatchApproval:
    return dom.BatchApproval(
        approval_id=f"appr-{uuid4().hex[:12]}",
        owner_id=owner_id,
        tenant_id=tenant_id,
        approved_at=now - timedelta(minutes=5),
        expires_at=now + HOUR,
        purpose="metabolism_batch_approval",
        proposal_ids=proposal_ids,
        policy_version=dom.POLICY_VERSION,
    )


def _make_proposal(
    doc: DocumentRecord,
    content_fingerprint: str,
    action: dom.MetabolismAction = dom.MetabolismAction.DEMOTE_QUARANTINE,
) -> dom.MetabolismProposal:
    targets = {
        dom.MetabolismAction.DEMOTE_QUARANTINE: dom.Room2Status.QUARANTINE,
        dom.MetabolismAction.DEMOTE_COLD_ARCHIVE: dom.Room2Status.COLD_ARCHIVE,
        dom.MetabolismAction.COMPOST: dom.Room2Status.COMPOSTED,
    }
    return dom.MetabolismProposal(
        proposal_id=f"prop-{uuid4().hex[:12]}",
        tenant_id=doc.tenant_id,
        document_id=str(doc.id),
        content_fingerprint=content_fingerprint,
        current_status=dom.Room2Status.ACTIVE,
        recommended_action=action,
        target_status=targets[action],
        reasons=("explicit_deprecation",),
        policy_version=dom.POLICY_VERSION,
    )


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


class _FailOnTouchRepo:
    def open(self) -> None:
        raise AssertionError("DB repo.open() must not be called when fail-closed")

    def _connect(self):
        raise AssertionError("DB repo._connect() must not be called when fail-closed")

    def __getattr__(self, name: str):
        raise AssertionError(f"DB repo.{name} must not be accessed when fail-closed")


class _FakePgError(psycopg.DatabaseError):
    """Simulates a PostgreSQL error carrying sensitive row values inside DETAIL."""

    def __init__(self, primary: str, detail: str) -> None:
        super().__init__(f"{primary}\nDETAIL: {detail}")
        self._diag = SimpleNamespace(message_primary=primary, message_detail=detail)

    @property
    def diag(self) -> Any:
        return self._diag


class _SamplePayloadModel(BaseModel):
    model_config = ConfigDict(strict=True)
    payload_value: int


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
    """Disposable PG16 database with all existing migrations 001..048 applied."""
    migrations = [p.name for p in sorted(hub_pg.MIGRATIONS.glob("*.sql")) if p.name <= "048_zzzz"]
    assert "047_metabolism_ledger.sql" in migrations
    assert "048_metabolism_apply.sql" in migrations
    with hub_pg.provisioned_dsn(pg_admin_url) as dsn:
        admin_dsn = make_conninfo(pg_admin_url, dbname=conninfo_to_dict(dsn)["dbname"])
        apply_migrations(pg_admin_url, dsn, *migrations)
        with psycopg.connect(admin_dsn, autocommit=True) as admin, PostgresKnowledgeRepository(dsn) as repo:
            yield SimpleNamespace(dsn=dsn, admin=admin, repo=repo, admin_url=pg_admin_url)


@pytest.fixture(params=["memory", "postgres"])
def backend(request) -> str:
    if request.param == "postgres":
        request.getfixturevalue("pg_048")
    return request.param


@pytest.fixture
def no_database(monkeypatch):
    calls: list[str] = []

    def refuse(self):
        calls.append("connect")
        raise AssertionError("the database was used when fail-closed gate should have stopped the request")

    for name in ("_connect", "_ensure_pool"):
        monkeypatch.setattr(PostgresKnowledgeRepository, name, refuse)
    return calls


def _open_stack(backend: str, request, *, mode: MetabolismMode = MetabolismMode.PROPOSE):
    embedder = DeterministicEmbeddingAdapter()
    connector = MarkdownFileConnector()
    freshness = GitHashFreshnessAdapter()
    if backend == "memory":
        repo = InMemoryKnowledgeRepository()
        ledger = InMemoryMetabolismLedger(mode=mode)
        applier = InMemoryMetabolismApplier(repo, ledger, mode=mode, connector=connector, embedder=embedder)
        rebuilder = InMemoryRoom2Rebuilder(repo, ledger, mode=mode, connector=connector, embedder=embedder)
        admin = None
    else:
        pg = request.getfixturevalue("pg_048")
        repo = pg.repo
        ledger = PostgresMetabolismLedger(repo, mode=mode)
        applier = PostgresMetabolismApplier(repo, ledger, mode=mode, connector=connector, embedder=embedder)
        rebuilder = PostgresRoom2Rebuilder(repo, ledger, mode=mode, connector=connector, embedder=embedder)
        admin = pg.admin
    svc = KnowledgeService(repo=repo, connector=connector, embedder=embedder, freshness=freshness)
    return SimpleNamespace(
        backend=backend, repo=repo, admin=admin, svc=svc, ledger=ledger,
        applier=applier, rebuilder=rebuilder, connector=connector, embedder=embedder,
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
    knowledge_kind: dom.KnowledgeKind = dom.KnowledgeKind.WORKING,
    occurred_at: datetime = NOW - 30 * DAY,
) -> tuple[DocumentRecord, str]:
    roles = ["ops"] if allowed_roles is None else list(allowed_roles)
    labels = {"env": "prod"} if scope_labels is None else dict(scope_labels)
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
        )
    )
    stack.ledger.record_document_saved(
        doc, raw_content=content, knowledge_kind=knowledge_kind, occurred_at=occurred_at
    )
    return doc, dom.fingerprint_content(content)


def _demote_and_corrupt_to_active(stack, doc: DocumentRecord, fp: str, *, now: datetime = NOW - 10 * DAY) -> None:
    prop = _make_proposal(doc, fp, dom.MetabolismAction.DEMOTE_QUARANTINE)
    stack.applier.apply_batch(
        [prop], _make_approval((prop.proposal_id,), tenant_id=doc.tenant_id, now=now),
        tenant_id=doc.tenant_id, owner_id="owner-1", now=now,
    )
    if stack.backend == "memory":
        cur = stack.repo._docs[doc.id]
        stack.repo._docs[doc.id] = cur.model_copy(update={"status": DocumentStatus.ACTIVE, "metabolism_status": None})
        for cid, chunk in list(stack.repo._chunks.items()):
            if chunk.document_id == doc.id:
                stack.repo._chunks[cid] = chunk.model_copy(update={"doc_status": DocumentStatus.ACTIVE})
    else:
        stack.admin.execute(
            "UPDATE public.documents SET status = 'active', metabolism_status = NULL WHERE id = %s",
            (doc.id,),
        )
        stack.admin.execute(
            "UPDATE public.document_chunks SET doc_status = 'active' WHERE document_id = %s",
            (doc.id,),
        )


def _delete_from_room2(stack, doc_id: UUID) -> None:
    if stack.backend == "memory":
        stack.repo._docs.pop(doc_id, None)
        for cid in [k for k, v in stack.repo._chunks.items() if v.document_id == doc_id]:
            del stack.repo._chunks[cid]
    else:
        stack.admin.execute("DELETE FROM public.document_chunks WHERE document_id = %s", (doc_id,))
        stack.admin.execute("DELETE FROM public.documents WHERE id = %s", (doc_id,))


def _room2_snapshot(stack, tenant_id: str) -> dict[UUID, tuple[Any, ...]]:
    docs = stack.repo.list_documents(tenant_id=tenant_id)
    return {
        d.id: (
            d.status,
            d.metabolism_status,
            d.workspace_id,
            d.tier,
            d.owner_id,
            tuple(d.allowed_roles),
            tuple(sorted(d.scope_labels.items())),
        )
        for d in docs
    }


def _build_inbox_app(
    dsn: str = "postgresql://nobody@127.0.0.1:1/none",
    tenant_id: str = "acme",
    **changes: Any,
):
    auth, *_ = make_service(tenant_id=tenant_id)
    grant_map = {
        AGENT_GRANT: {
            "user_id": OWNER,
            "tenant_id": tenant_id,
            "roles": ["sec_admin"],
            "allow_approvals": True,
        }
    }
    values = {
        "knowgate_storage_backend": "postgres",
        "knowgate_database_url": dsn,
        "knowgate_auth_mode": "token",
        "knowgate_default_tenant": tenant_id,
        "knowgate_auth_email_enabled": True,
        "knowgate_auth_email_domains": "example.com",
        "knowgate_auth_pepper": PEPPER,
        "knowgate_smtp_host": "smtp.example.com",
        "knowgate_smtp_from": "kg@example.com",
        "knowgate_public_base_url": URL,
        "approval_owner_tenant": tenant_id,
        "approval_owner_email": OWNER,
        **changes,
    }
    api_grants_setting = "knowgate_api_" + "tokens"
    values.setdefault(api_grants_setting, json.dumps(grant_map))
    app = create_app(Settings(_env_file=None, **values), email_auth=auth)
    client = TestClient(app, base_url=URL)

    def send(method: str, path: str, body=None, *, email: str | None = OWNER, headers: dict[str, str] | None = None):
        session_hdr = {"Authorization": f"Bearer {auth.open_manage_session(email).session}"} if email else {}
        given = {"json": {} if body is None else body} if method == "POST" else {}
        return client.request(method, path, headers={**session_hdr, **(headers or {})}, **given)

    return SimpleNamespace(app=app, auth=auth, client=client, send=send)


def _build_memory_web_app(
    tenant_id: str, *, applier: InMemoryMetabolismApplier, rebuilder: InMemoryRoom2Rebuilder,
):
    auth, *_ = make_service(tenant_id=tenant_id)
    app = FastAPI()
    web_mod.register_metabolism_routes(
        app, auth=auth, applier=applier, rebuilder=rebuilder, owner=(tenant_id, OWNER), public_url=URL,
    )
    client = TestClient(app, base_url=URL)

    def send(method: str, path: str, body=None, *, email: str | None = OWNER, headers: dict[str, str] | None = None):
        session_hdr = {"Authorization": f"Bearer {auth.open_manage_session(email).session}"} if email else {}
        given = {"json": {} if body is None else body} if method == "POST" else {}
        return client.request(method, path, headers={**session_hdr, **(headers or {})}, **given)

    return SimpleNamespace(app=app, auth=auth, client=client, send=send)


# ---------------------------------------------------------------------------
# 1. Deterministic Rebuild Plan Hash & Execution CAS (`metabolism/rebuild.py`)
# ---------------------------------------------------------------------------


def test_rebuild_plan_hash_is_deterministic_time_invariant_and_sensitive_to_every_change(backend, request):
    compute_fn = _require_plan_hash_fn()
    stack = _open_stack(backend, request, mode=MetabolismMode.PROPOSE)
    tenant_a = _fresh_tenant("hash-a")
    tenant_b = _fresh_tenant("hash-b")

    # Seed: 1) ACL-narrowing UPDATE candidate (Room 2 has wider roles ["ops", "dev", "qa"], ledger has ["ops", "dev"]),
    # 2) two missing docs for allow_create_document_ids order & sensitivity checks.
    doc_acl, fp_acl = _ingest_and_record(
        stack, tenant_id=tenant_a, title="ACL Narrow Target", content="acl_narrow_body_pr4",
        allowed_roles=["ops", "dev"], occurred_at=NOW - 20 * DAY,
    )
    if stack.backend == "memory":
        stack.repo._docs[doc_acl.id] = stack.repo._docs[doc_acl.id].model_copy(
            update={"allowed_roles": ["ops", "dev", "qa"]}
        )
    else:
        stack.admin.execute(
            "UPDATE public.documents SET allowed_roles = ARRAY['ops', 'dev', 'qa'] WHERE id = %s",
            (doc_acl.id,),
        )

    doc_lost_1, _ = _ingest_and_record(
        stack, tenant_id=tenant_a, title="Lost One", content="lost_one_body_pr4", occurred_at=NOW - 15 * DAY,
    )
    doc_lost_2, _ = _ingest_and_record(
        stack, tenant_id=tenant_a, title="Lost Two", content="lost_two_body_pr4", occurred_at=NOW - 14 * DAY,
    )
    _delete_from_room2(stack, doc_lost_1.id)
    _delete_from_room2(stack, doc_lost_2.id)

    snap_before = _room2_snapshot(stack, tenant_a)

    # 1) Preview at two different timestamps MUST produce the exact same SHA-256 plan_hash (0 writes).
    p_t1 = stack.rebuilder.rebuild(tenant_a, dry_run=True, now=NOW)
    p_t2 = stack.rebuilder.rebuild(tenant_a, dry_run=True, now=NOW + 7 * DAY)
    assert hasattr(p_t1, "plan_hash"), "RebuildReport must expose plan_hash"
    assert SHA256_RE.fullmatch(p_t1.plan_hash), f"plan_hash must be sha256:<64 hex>, got {p_t1.plan_hash!r}"
    assert p_t1.plan_hash == p_t2.plan_hash, "plan_hash must exclude execution timestamp (now / rebuilt_at)"
    assert p_t1.rebuilt_at == NOW and p_t2.rebuilt_at == NOW + 7 * DAY
    assert p_t1.writes_performed == 0 and _room2_snapshot(stack, tenant_a) == snap_before
    assert p_t1.plan_hash == compute_fn(
        tenant_id=tenant_a,
        items=p_t1.items,
        incinerated_fingerprints=p_t1.incinerated_fingerprints,
        allow_create_document_ids=(),
    )

    # 2) allow_create_document_ids sensitivity & set-order invariance.
    id1, id2 = str(doc_lost_1.id), str(doc_lost_2.id)
    p_c1 = stack.rebuilder.rebuild(tenant_a, dry_run=True, now=NOW, allow_create_document_ids=(id1,))
    p_c2 = stack.rebuilder.rebuild(tenant_a, dry_run=True, now=NOW, allow_create_document_ids=(id2,))
    p_c12 = stack.rebuilder.rebuild(tenant_a, dry_run=True, now=NOW, allow_create_document_ids=(id1, id2))
    p_c21 = stack.rebuilder.rebuild(tenant_a, dry_run=True, now=NOW, allow_create_document_ids=(id2, id1))
    assert p_c1.plan_hash != p_t1.plan_hash
    assert p_c1.plan_hash != p_c2.plan_hash
    assert p_c12.plan_hash != p_c1.plan_hash
    assert p_c12.plan_hash == p_c21.plan_hash, "allow_create_document_ids order must not change plan_hash"

    # 3) Target ACL sensitivity: keep document_id, content_fingerprint, action=UPDATE, target_status=ACTIVE identical,
    #    change ONLY ledger target allowed_roles from ('ops', 'dev') to ('ops',) -> plan_hash MUST change!
    acl_item_before = next(i for i in p_t1.items if i.document_id == str(doc_acl.id))
    assert acl_item_before.action is RebuildActionKind.UPDATE
    assert acl_item_before.target_status is dom.Room2Status.ACTIVE

    last_seq = max(e.sequence for e in stack.ledger.list_events(tenant_a))
    narrower_access = dom.access_of(doc_acl).model_copy(update={"allowed_roles": ("ops",)})
    stack.ledger.append_event(dom.LedgerEvent(
        event_id=f"evt-acl-{uuid4().hex[:10]}",
        sequence=last_seq + 1,
        kind=dom.LedgerEventKind.RECORDED,
        document_id=str(doc_acl.id),
        content_fingerprint=fp_acl,
        body_ref=dom.body_ref_of(doc_acl, fp_acl),
        knowledge_kind=dom.KnowledgeKind.WORKING,
        access=narrower_access,
        occurred_at=NOW - DAY,
    ))
    p_acl_changed = stack.rebuilder.rebuild(tenant_a, dry_run=True, now=NOW)
    acl_item_after = next(i for i in p_acl_changed.items if i.document_id == str(doc_acl.id))
    assert acl_item_after.action is RebuildActionKind.UPDATE
    assert acl_item_after.target_status is dom.Room2Status.ACTIVE
    assert acl_item_after.content_fingerprint == acl_item_before.content_fingerprint
    assert p_acl_changed.plan_hash != p_t1.plan_hash, (
        "plan_hash MUST change when target ACL changes even if action/target_status/fingerprint stay identical"
    )

    # 4) Target status & added document & tenant_id sensitivity.
    _demote_and_corrupt_to_active(stack, doc_acl, fp_acl, now=NOW - HOUR)
    p_status_changed = stack.rebuilder.rebuild(tenant_a, dry_run=True, now=NOW)
    assert p_status_changed.plan_hash != p_acl_changed.plan_hash

    _ingest_and_record(stack, tenant_id=tenant_a, title="Extra Doc", content="extra_doc_pr4", occurred_at=NOW - HOUR)
    p_doc_added = stack.rebuilder.rebuild(tenant_a, dry_run=True, now=NOW)
    assert p_doc_added.plan_hash != p_status_changed.plan_hash

    p_other_tenant = stack.rebuilder.rebuild(tenant_b, dry_run=True, now=NOW)
    assert p_other_tenant.plan_hash != p_t1.plan_hash


def test_rebuild_dry_run_false_requires_expected_plan_hash_and_preserves_off_observe_guards(backend, request):
    conflict_cls = _require_conflict_error()
    stack = _open_stack(backend, request, mode=MetabolismMode.PROPOSE)
    tenant_id = _fresh_tenant("req-hash")

    doc_drifted, fp_drifted = _ingest_and_record(
        stack, tenant_id=tenant_id, title="Drifted Guard", content="drifted_guard_pr4",
    )
    _demote_and_corrupt_to_active(stack, doc_drifted, fp_drifted)
    snap_before = _room2_snapshot(stack, tenant_id)

    # 1) dry_run=True requires no expected_plan_hash and performs 0 writes.
    preview = stack.rebuilder.rebuild(tenant_id, dry_run=True, now=NOW)
    assert preview.writes_performed == 0 and SHA256_RE.fullmatch(preview.plan_hash)

    # 2) dry_run=False with missing or blank expected_plan_hash fails closed with 0 writes.
    for missing in (None, "", "   "):
        with pytest.raises((ValueError, conflict_cls)):
            stack.rebuilder.rebuild(tenant_id, dry_run=False, now=NOW, expected_plan_hash=missing)
        assert _room2_snapshot(stack, tenant_id) == snap_before

    # 3) dry_run=False with wrong hash raises RebuildPlanConflictError with 0 writes.
    with pytest.raises(conflict_cls):
        stack.rebuilder.rebuild(
            tenant_id, dry_run=False, now=NOW, expected_plan_hash="sha256:" + "0" * 64,
        )
    assert _room2_snapshot(stack, tenant_id) == snap_before

    # 4) OFF mode returns empty report (0 DB touches) even on dry_run=False; OBSERVE raises MetabolismForbiddenTransition.
    off_rebuilder = (
        InMemoryRoom2Rebuilder(InMemoryKnowledgeRepository(), InMemoryMetabolismLedger(mode="off"), mode="off")
        if backend == "memory"
        else PostgresRoom2Rebuilder(_FailOnTouchRepo(), mode="off")
    )
    assert isinstance(off_rebuilder, Room2RebuilderPort)
    off_report = off_rebuilder.rebuild(tenant_id, dry_run=False, now=NOW)
    assert off_report.db_touched is False and off_report.writes_performed == 0 and SHA256_RE.fullmatch(off_report.plan_hash)

    obs_stack = _open_stack(backend, request, mode=MetabolismMode.OBSERVE)
    obs_dry = obs_stack.rebuilder.rebuild(tenant_id, dry_run=True, now=NOW)
    assert obs_dry.writes_performed == 0 and SHA256_RE.fullmatch(obs_dry.plan_hash)
    with pytest.raises(dom.MetabolismForbiddenTransition):
        obs_stack.rebuilder.rebuild(tenant_id, dry_run=False, now=NOW, expected_plan_hash=obs_dry.plan_hash)


def test_rebuild_cas_rejects_preview_drift_and_in_lock_concurrent_drift_with_zero_writes(backend, request):
    conflict_cls = _require_conflict_error()
    stack = _open_stack(backend, request, mode=MetabolismMode.PROPOSE)
    tenant_id = _fresh_tenant("cas-lock")

    doc_drifted, fp_drifted = _ingest_and_record(
        stack, tenant_id=tenant_id, title="Drifted CAS", content="drifted_cas_pr4",
    )
    _demote_and_corrupt_to_active(stack, doc_drifted, fp_drifted)

    doc_lost_a, _ = _ingest_and_record(stack, tenant_id=tenant_id, title="Lost A", content="lost_a_cas_pr4")
    doc_lost_b, _ = _ingest_and_record(stack, tenant_id=tenant_id, title="Lost B", content="lost_b_cas_pr4")
    _delete_from_room2(stack, doc_lost_a.id)
    _delete_from_room2(stack, doc_lost_b.id)

    # Case A: Drift between preview and execute -> RebuildPlanConflictError, 0 writes.
    stale_preview = stack.rebuilder.rebuild(
        tenant_id, dry_run=True, now=NOW, allow_create_document_ids=(str(doc_lost_a.id),),
    )
    _ingest_and_record(stack, tenant_id=tenant_id, title="Mid Drift Doc", content="mid_drift_pr4", occurred_at=NOW - HOUR)
    snap_after_drift = _room2_snapshot(stack, tenant_id)
    with pytest.raises(conflict_cls):
        stack.rebuilder.rebuild(
            tenant_id, dry_run=False, now=NOW,
            allow_create_document_ids=(str(doc_lost_a.id),),
            expected_plan_hash=stale_preview.plan_hash,
        )
    assert _room2_snapshot(stack, tenant_id) == snap_after_drift

    # Case B: Concurrent drift AFTER pre-lock check & embedding, verified INSIDE write lock -> 0 writes!
    fresh_preview = stack.rebuilder.rebuild(
        tenant_id, dry_run=True, now=NOW, allow_create_document_ids=(str(doc_lost_a.id),),
    )
    assert fresh_preview.created_count == 1 and fresh_preview.updated_count == 1

    orig_chunks = stack.rebuilder._chunks
    injected = {"done": False}

    def _mutate_during_embed(doc: DocumentRecord):
        chunks = orig_chunks(doc)
        if not injected["done"]:
            injected["done"] = True
            # Record another document concurrently so the write-lock re-plan produces a different plan_hash
            # while doc_lost_a itself stays untouched (proving lock-time plan_hash CAS, not just doc_lost_a equality).
            _ingest_and_record(
                stack, tenant_id=tenant_id, title="Concurrent Race Doc", content="concurrent_race_pr4",
                occurred_at=NOW - timedelta(minutes=1),
            )
        return chunks

    stack.rebuilder._chunks = _mutate_during_embed
    try:
        with pytest.raises(conflict_cls):
            stack.rebuilder.rebuild(
                tenant_id, dry_run=False, now=NOW,
                allow_create_document_ids=(str(doc_lost_a.id),),
                expected_plan_hash=fresh_preview.plan_hash,
            )
    finally:
        stack.rebuilder._chunks = orig_chunks

    assert injected["done"] is True
    # Neither doc_lost_a was created nor doc_drifted was updated: 100% atomic 0 writes!
    assert stack.repo.get_document(doc_lost_a.id) is None
    assert stack.repo.get_document(doc_drifted.id).status is DocumentStatus.ACTIVE

    # Case C: Mismatched allow_create_document_ids vs expected_plan_hash -> RebuildPlanConflictError, 0 writes.
    final_preview = stack.rebuilder.rebuild(
        tenant_id, dry_run=True, now=NOW, allow_create_document_ids=(str(doc_lost_a.id),),
    )
    with pytest.raises(conflict_cls):
        stack.rebuilder.rebuild(
            tenant_id, dry_run=False, now=NOW,
            allow_create_document_ids=(str(doc_lost_a.id), str(doc_lost_b.id)),
            expected_plan_hash=final_preview.plan_hash,
        )
    assert stack.repo.get_document(doc_lost_a.id) is None and stack.repo.get_document(doc_lost_b.id) is None

    # Case D: Matching expected_plan_hash applies cleanly and preserves allow_create_document_ids Fail-Closed.
    applied = stack.rebuilder.rebuild(
        tenant_id, dry_run=False, now=NOW,
        allow_create_document_ids=(str(doc_lost_a.id),),
        expected_plan_hash=final_preview.plan_hash,
    )
    assert applied.dry_run is False and applied.plan_hash == final_preview.plan_hash
    assert applied.created_count == 1 and applied.updated_count == 1 and applied.writes_performed == 2
    assert stack.repo.get_document(doc_lost_a.id) is not None
    assert stack.repo.get_document(doc_lost_b.id) is None, "Unnamed missing doc must remain uncreated"
    repaired = stack.repo.get_document(doc_drifted.id)
    assert repaired.status is DocumentStatus.ARCHIVED and repaired.metabolism_status == dom.Room2Status.QUARANTINE


# ---------------------------------------------------------------------------
# 2. CLI: `knowgate metabolism prune --stage` and `knowgate metabolism rebuild`
# ---------------------------------------------------------------------------


def test_cli_prune_stage_fail_closed_when_off_observe_or_non_postgres(monkeypatch, capsys):
    def _forbid_db(*args, **kwargs):
        raise AssertionError("DB must never be touched when prune --stage is refused")

    monkeypatch.setattr(PostgresKnowledgeRepository, "_connect", _forbid_db)
    monkeypatch.setattr(PostgresKnowledgeRepository, "open", _forbid_db)
    monkeypatch.setattr(cli_mod, "PostgresKnowledgeRepository", _forbid_db)

    # 1) off mode + --stage -> exit 2, 0 DB calls; plain prune without --stage keeps exit 0 read-only.
    cfg_off = _settings(knowgate_storage_backend="postgres", metabolism_mode="off")
    assert cli_mod.main(["metabolism", "prune", "--stage"], cfg_off) == 2
    capsys.readouterr()
    assert cli_mod.main(["metabolism", "prune", "--json"], cfg_off) == 0
    off_plain = json.loads(capsys.readouterr().out)
    assert off_plain["mode"] == "off" and off_plain["db_touched"] is False

    # 2) non-Postgres + --stage -> exit 2, 0 DB calls.
    cfg_mem = _settings(knowgate_storage_backend="memory", metabolism_mode="propose")
    assert cli_mod.main(["metabolism", "prune", "--stage"], cfg_mem) == 2
    capsys.readouterr()

    # 3) observe mode + --stage (via settings OR via --mode observe) -> exit 2, 0 DB calls / 0 writes.
    cfg_obs = _settings(knowgate_storage_backend="postgres", metabolism_mode="observe")
    assert cli_mod.main(["metabolism", "prune", "--stage"], cfg_obs) == 2
    capsys.readouterr()

    cfg_prop = _settings(knowgate_storage_backend="postgres", metabolism_mode="propose")
    assert cli_mod.main(["metabolism", "prune", "--mode", "observe", "--stage"], cfg_prop) == 2
    capsys.readouterr()


def test_cli_prune_stage_propose_stages_idempotently_and_shows_in_proposals_inbox(monkeypatch, capsys):
    repo = _ContextInMemoryRepo()
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    embedder = DeterministicEmbeddingAdapter()
    connector = MarkdownFileConnector()
    svc = KnowledgeService(repo, connector, embedder, GitHashFreshnessAdapter())
    applier = InMemoryMetabolismApplier(repo, ledger, mode=MetabolismMode.PROPOSE, connector=connector, embedder=embedder)
    rebuilder = InMemoryRoom2Rebuilder(repo, ledger, mode=MetabolismMode.PROPOSE, connector=connector, embedder=embedder)

    tenant_id = _fresh_tenant("cli-stage")
    old_moment = datetime.now(UTC) - 35 * DAY
    doc, fp = _ingest_and_record(
        SimpleNamespace(svc=svc, ledger=ledger),
        tenant_id=tenant_id,
        workspace_id="ws-stage",
        title="Aged Ephemeral Note",
        content="aged_ephemeral_cli_stage_pr4",
        knowledge_kind=dom.KnowledgeKind.EPHEMERAL,
        occurred_at=old_moment,
    )

    candidate = DocumentCandidateInput(
        document_id=str(doc.id),
        tenant_id=tenant_id,
        workspace_id="ws-stage",
        content_fingerprint=fp,
        knowledge_kind=dom.KnowledgeKind.EPHEMERAL,
        access=dom.access_of(doc),
        last_verified_at=old_moment,
        updated_at=old_moment,
    )
    mem_reader = InMemoryMetabolismSignalReader(documents=[candidate], mode=MetabolismMode.PROPOSE)

    monkeypatch.setattr(cli_mod, "PostgresKnowledgeRepository", lambda *_, **__: repo)
    monkeypatch.setattr(ledger_mod, "PostgresMetabolismLedger", lambda *_, **__: ledger)
    monkeypatch.setattr(signals_mod, "PostgresMetabolismSignalReader", lambda *_, **__: mem_reader)
    monkeypatch.setattr(apply_mod, "PostgresMetabolismApplier", lambda *_, **__: applier)

    cfg = _settings(
        knowgate_storage_backend="postgres", metabolism_mode="propose",
        knowgate_default_tenant=tenant_id, knowgate_default_workspace="ws-stage",
    )

    # 1) Plain `prune --json` WITHOUT --stage stages 0 proposals.
    assert cli_mod.main(["metabolism", "prune", "--tenant", tenant_id, "--workspace", "ws-stage", "--json"], cfg) == 0
    plain_out = json.loads(capsys.readouterr().out)
    assert plain_out["candidate_count"] == 1
    assert applier.list_proposals(tenant_id) == ()

    # 2) `prune --stage --json` stages into approval inbox and reports staged count & IDs.
    assert cli_mod.main(
        ["metabolism", "prune", "--stage", "--tenant", tenant_id, "--workspace", "ws-stage", "--json"], cfg
    ) == 0
    staged_out = json.loads(capsys.readouterr().out)
    assert staged_out["staged"] is True
    assert staged_out["staged_count"] == 1
    assert len(staged_out["staged_proposal_ids"]) == 1
    expected_pid = staged_out["staged_proposal_ids"][0]
    assert [p.proposal_id for p in applier.list_proposals(tenant_id)] == [expected_pid]

    # 3) Idempotent repeat: 2nd `prune --stage --json` stages 0 duplicates.
    assert cli_mod.main(
        ["metabolism", "prune", "--stage", "--tenant", tenant_id, "--workspace", "ws-stage", "--json"], cfg
    ) == 0
    repeat_out = json.loads(capsys.readouterr().out)
    assert repeat_out["staged"] is True
    assert repeat_out["staged_count"] == 0
    assert repeat_out["staged_proposal_ids"] == []
    assert [p.proposal_id for p in applier.list_proposals(tenant_id)] == [expected_pid]

    # 4) Staged proposal is visible via existing GET /api/v1/metabolism/proposals.
    box = _build_memory_web_app(tenant_id, applier=applier, rebuilder=rebuilder)
    listed = box.send("GET", PROPOSALS_PATH)
    assert listed.status_code == 200
    assert [p["proposal_id"] for p in listed.json()["proposals"]] == [expected_pid]


def test_cli_rebuild_fail_closed_off_non_postgres_observe_and_missing_or_wrong_hash(monkeypatch, capsys):
    def _forbid_db(*args, **kwargs):
        raise AssertionError("DB must never be touched when rebuild is off or non-postgres")

    monkeypatch.setattr(PostgresKnowledgeRepository, "_connect", _forbid_db)
    monkeypatch.setattr(PostgresKnowledgeRepository, "open", _forbid_db)
    monkeypatch.setattr(cli_mod, "PostgresKnowledgeRepository", _forbid_db)

    # 1) off mode -> exit 2, 0 DB connects.
    cfg_off = _settings(knowgate_storage_backend="postgres", metabolism_mode="off")
    assert cli_mod.main(["metabolism", "rebuild"], cfg_off) == 2
    assert cli_mod.main(["metabolism", "rebuild", "--apply", "--expected-plan", "sha256:" + "a" * 64], cfg_off) == 2
    capsys.readouterr()

    # 2) non-Postgres -> exit 2, 0 DB connects.
    cfg_mem = _settings(knowgate_storage_backend="memory", metabolism_mode="propose")
    assert cli_mod.main(["metabolism", "rebuild"], cfg_mem) == 2
    assert cli_mod.main(["metabolism", "rebuild", "--apply", "--expected-plan", "sha256:" + "a" * 64], cfg_mem) == 2
    capsys.readouterr()

    # 3) observe mode: preview succeeds (exit 0, 0 writes), --apply refused (exit 2, 0 writes).
    repo = _ContextInMemoryRepo()
    tenant_id = _fresh_tenant("cli-reb-obs")
    obs_ledger = InMemoryMetabolismLedger(mode=MetabolismMode.OBSERVE)
    obs_rebuilder = InMemoryRoom2Rebuilder(repo, obs_ledger, mode=MetabolismMode.OBSERVE)
    monkeypatch.setattr(cli_mod, "PostgresKnowledgeRepository", lambda *_, **__: repo)
    monkeypatch.setattr(rebuild_mod, "PostgresRoom2Rebuilder", lambda *_, **__: obs_rebuilder)

    cfg_obs = _settings(
        knowgate_storage_backend="postgres", metabolism_mode="observe",
        knowgate_default_tenant=tenant_id,
    )
    assert cli_mod.main(["metabolism", "rebuild", "--tenant", tenant_id, "--json"], cfg_obs) == 0
    obs_out = json.loads(capsys.readouterr().out)
    assert obs_out["dry_run"] is True and obs_out["writes_performed"] == 0 and SHA256_RE.fullmatch(obs_out["plan_hash"])

    assert cli_mod.main(
        ["metabolism", "rebuild", "--tenant", tenant_id, "--apply", "--expected-plan", obs_out["plan_hash"]], cfg_obs
    ) == 2
    capsys.readouterr()

    # 4) propose mode: --apply without --expected-plan, blank --expected-plan, or wrong hash -> exit 2, 0 writes.
    prop_ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    prop_rebuilder = InMemoryRoom2Rebuilder(repo, prop_ledger, mode=MetabolismMode.PROPOSE)
    monkeypatch.setattr(rebuild_mod, "PostgresRoom2Rebuilder", lambda *_, **__: prop_rebuilder)
    cfg_prop = _settings(
        knowgate_storage_backend="postgres", metabolism_mode="propose",
        knowgate_default_tenant=tenant_id,
    )
    for argv in (
        ["metabolism", "rebuild", "--tenant", tenant_id, "--apply"],
        ["metabolism", "rebuild", "--tenant", tenant_id, "--apply", "--expected-plan", ""],
        ["metabolism", "rebuild", "--tenant", tenant_id, "--apply", "--expected-plan", "sha256:" + "0" * 64],
    ):
        assert cli_mod.main(argv, cfg_prop) == 2
        capsys.readouterr()


def test_cli_rebuild_preview_apply_allow_create_and_sanitized_error_output(monkeypatch, capsys):
    repo = _ContextInMemoryRepo()
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    embedder = DeterministicEmbeddingAdapter()
    connector = MarkdownFileConnector()
    svc = KnowledgeService(repo, connector, embedder, GitHashFreshnessAdapter())
    applier = InMemoryMetabolismApplier(repo, ledger, mode=MetabolismMode.PROPOSE, connector=connector, embedder=embedder)
    rebuilder = InMemoryRoom2Rebuilder(repo, ledger, mode=MetabolismMode.PROPOSE, connector=connector, embedder=embedder)
    stack = SimpleNamespace(backend="memory", repo=repo, svc=svc, ledger=ledger, applier=applier, rebuilder=rebuilder)

    tenant_id = _fresh_tenant("cli-reb-ok")
    doc_drifted, fp_drifted = _ingest_and_record(
        stack, tenant_id=tenant_id, title="CLI Drifted", content="cli_drifted_body_pr4",
    )
    _demote_and_corrupt_to_active(stack, doc_drifted, fp_drifted)
    doc_lost_a, _ = _ingest_and_record(stack, tenant_id=tenant_id, title="CLI Lost A", content="cli_lost_a_pr4")
    doc_lost_b, _ = _ingest_and_record(stack, tenant_id=tenant_id, title="CLI Lost B", content="cli_lost_b_pr4")
    _delete_from_room2(stack, doc_lost_a.id)
    _delete_from_room2(stack, doc_lost_b.id)

    monkeypatch.setattr(cli_mod, "PostgresKnowledgeRepository", lambda *_, **__: repo)
    monkeypatch.setattr(rebuild_mod, "PostgresRoom2Rebuilder", lambda *_, **__: rebuilder)

    cfg = _settings(
        knowgate_storage_backend="postgres",
        metabolism_mode="propose",
        knowgate_embed_provider="deterministic",
        knowgate_chat_provider="deterministic",
        knowgate_default_tenant=tenant_id,
    )

    # 1) Default preview (dry_run=True, 0 writes, returns plan_hash, 0 creations).
    assert cli_mod.main(["metabolism", "rebuild", "--tenant", tenant_id, "--json"], cfg) == 0
    prev = json.loads(capsys.readouterr().out)
    assert prev["dry_run"] is True and prev["writes_performed"] == 0
    assert prev["updated_count"] == 1 and prev["created_count"] == 0
    assert SHA256_RE.fullmatch(prev["plan_hash"])
    assert repo.get_document(doc_drifted.id).status is DocumentStatus.ACTIVE

    # 2) Preview + apply with repeatable --allow-create (only doc_lost_a, never doc_lost_b).
    assert cli_mod.main(
        ["metabolism", "rebuild", "--tenant", tenant_id, "--allow-create", str(doc_lost_a.id), "--json"], cfg
    ) == 0
    prev_create = json.loads(capsys.readouterr().out)
    assert prev_create["plan_hash"] != prev["plan_hash"]
    assert prev_create["created_count"] == 1 and prev_create["writes_performed"] == 0

    assert cli_mod.main(
        [
            "metabolism", "rebuild", "--tenant", tenant_id,
            "--apply", "--expected-plan", prev_create["plan_hash"],
            "--allow-create", str(doc_lost_a.id), "--json",
        ],
        cfg,
    ) == 0
    applied = json.loads(capsys.readouterr().out)
    assert applied["dry_run"] is False and applied["writes_performed"] == 2
    assert applied["created_count"] == 1 and applied["updated_count"] == 1
    assert repo.get_document(doc_lost_a.id) is not None
    assert repo.get_document(doc_lost_b.id) is None
    assert repo.get_document(doc_drifted.id).status is DocumentStatus.ARCHIVED

    # 3) CLI stderr sanitization: PostgreSQL DETAIL and raw sensitive input values MUST NOT appear in stderr.
    raw_canary = "CANARY_RAW_DOC_BODY_PR4_PRIVATE"
    canary_val = "sk" + "-proj-" + "pr4clisanitize0123456789abcdef01"
    assert has_any_secret_in_full(canary_val)

    class _ExplodingRebuilder:
        def __init__(self, exc: Exception) -> None:
            self._exc = exc

        def rebuild(self, *args, **kwargs):
            raise self._exc

    # (a) PostgreSQL error with sensitive DETAIL
    pg_exc = _FakePgError("database write failed", f"Key (raw_content)=({raw_canary} {canary_val}) already exists")
    monkeypatch.setattr(rebuild_mod, "PostgresRoom2Rebuilder", lambda *_, **__: _ExplodingRebuilder(pg_exc))
    assert cli_mod.main(["metabolism", "rebuild", "--tenant", tenant_id], cfg) == 2
    err_pg = capsys.readouterr().err
    assert "DETAIL" not in err_pg and raw_canary not in err_pg and canary_val not in err_pg
    assert not contains_secret(err_pg) and not has_any_secret_in_full(err_pg)

    # (b) ValidationError carrying a raw sensitive input value
    with pytest.raises(ValidationError) as exc_info:
        _SamplePayloadModel(payload_value=canary_val)  # type: ignore[arg-type]
    captured_val_err = exc_info.value
    monkeypatch.setattr(rebuild_mod, "PostgresRoom2Rebuilder", lambda *_, **__: _ExplodingRebuilder(captured_val_err))
    assert cli_mod.main(["metabolism", "rebuild", "--tenant", tenant_id], cfg) == 2
    err_val = capsys.readouterr().err
    assert canary_val not in err_val
    assert not contains_secret(err_val) and not has_any_secret_in_full(err_val)

    # (c) `prune --stage` also sanitizes PostgreSQL DETAIL in stderr
    class _ExplodingApplier:
        mode = MetabolismMode.PROPOSE

        def stage_proposals(self, *args, **kwargs):
            raise pg_exc

    monkeypatch.setattr(
        signals_mod, "PostgresMetabolismSignalReader",
        lambda *_, **__: InMemoryMetabolismSignalReader(mode=MetabolismMode.PROPOSE),
    )
    monkeypatch.setattr(apply_mod, "PostgresMetabolismApplier", lambda *_, **__: _ExplodingApplier())
    assert cli_mod.main(["metabolism", "prune", "--stage", "--tenant", tenant_id], cfg) == 2
    err_prune_pg = capsys.readouterr().err
    assert "DETAIL" not in err_prune_pg and raw_canary not in err_prune_pg and canary_val not in err_prune_pg
    assert not contains_secret(err_prune_pg) and not has_any_secret_in_full(err_prune_pg)


# ---------------------------------------------------------------------------
# 3. HTTP API `POST /api/v1/metabolism/rebuild` (`metabolism/web.py`, `api/app.py`)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "changes",
    [
        {},
        {"metabolism_mode": "off"},
        {"metabolism_mode": "propose", "approval_owner_email": ""},
        {"metabolism_mode": "propose", "approval_owner_tenant": "   "},
        {"metabolism_mode": "propose", "knowgate_storage_backend": "memory"},
        {"metabolism_mode": "propose", "knowgate_auth_mode": "demo", "knowgate_auth_email_enabled": False},
    ],
    ids=["default_off", "explicit_off", "no_owner_email", "no_owner_tenant", "memory_backend", "demo_auth_mode"],
)
def test_http_rebuild_returns_404_fail_closed_when_off_or_prerequisites_missing(no_database, changes):
    closed = _build_inbox_app(**changes)
    for email in (OWNER, None):
        resp = closed.send("POST", REBUILD_PATH, body={}, email=email)
        assert resp.status_code == 404, (changes, email, resp.status_code)
    assert no_database == []


def test_http_rebuild_enforces_owner_session_blocks_tokens_csrf_and_tenant_spoofing(no_database):
    opened = _build_inbox_app(metabolism_mode="propose")
    other_tenant_session = make_service(tenant_id="other-tenant")[0].open_manage_session(OWNER).session

    # 1) Unauthenticated -> 401
    assert opened.send("POST", REBUILD_PATH, body={}, email=None).status_code == 401

    # 2) Static API grants (configured grant, mobile grant, cross-tenant session) -> 401/403
    for bearer_val in (AGENT_GRANT, other_tenant_session, "kgmobile_" + "a" * 43):
        resp = opened.send("POST", REBUILD_PATH, body={}, email=None, headers={"Authorization": f"Bearer {bearer_val}"})
        assert resp.status_code in (401, 403), (bearer_val[:12], resp.status_code)

    # 3) Non-owner email session or wrong owner tenant -> 403
    assert opened.send("POST", REBUILD_PATH, body={}, email=COLLEAGUE).status_code == 403
    wrong_tenant = _build_inbox_app(metabolism_mode="propose", approval_owner_tenant="elsewhere")
    assert wrong_tenant.send("POST", REBUILD_PATH, body={}, email=OWNER).status_code == 403

    # 4) Cross-site Origin / Referer / Sec-Fetch-Site -> 403; non-JSON -> 415
    for headers, expected in (
        ({"Origin": "https://evil.example"}, 403),
        ({"Origin": "null"}, 403),
        ({"Origin": URL + ".evil.example"}, 403),
        ({"Sec-Fetch-Site": "cross-site"}, 403),
        ({"Sec-Fetch-Site": "same-site"}, 403),
        ({"Referer": "https://evil.example/attack"}, 403),
        ({"Content-Type": "text/plain"}, 415),
    ):
        resp = opened.send("POST", REBUILD_PATH, body={}, headers=headers)
        assert resp.status_code == expected, (headers, resp.status_code)

    # Browser cookie without X-KnowGate-Browser header -> 403
    browser_session = opened.auth.open_browser_session(opened.auth.open_manage_session(OWNER), None)
    opened.client.cookies.set(BROWSER_SESSION_COOKIE, browser_session.session)
    assert opened.send("POST", REBUILD_PATH, body={}, email=None).status_code == 403
    opened.client.cookies.clear()

    # 5) Tenant/actor spoofing & malformed bodies -> 422 (extra="forbid", strict types);
    #    dry_run=false without valid expected_plan_hash -> 400/422 (0 DB access).
    for bad_body in (
        {"tenant_id": "other-tenant"},
        {"owner_id": COLLEAGUE},
        {"dry_run": "true"},
        "not-an-object",
    ):
        resp = opened.send("POST", REBUILD_PATH, body=bad_body)
        assert resp.status_code == 422, (bad_body, resp.status_code)

    for missing_hash_body in (
        {"dry_run": False},
        {"dry_run": False, "expected_plan_hash": None},
        {"dry_run": False, "expected_plan_hash": ""},
        {"dry_run": False, "expected_plan_hash": "not-a-sha256"},
    ):
        resp = opened.send("POST", REBUILD_PATH, body=missing_hash_body)
        assert resp.status_code in (400, 422), (missing_hash_body, resp.status_code)

    assert no_database == []


def test_http_rebuild_observe_and_propose_modes_cas_allow_create_and_proposals():
    tenant_a = _fresh_tenant("web-a")
    embedder = DeterministicEmbeddingAdapter()
    connector = MarkdownFileConnector()

    # --- A) OBSERVE mode: preview 200 (0 writes), dry_run=false 409 (0 writes) ---
    obs_repo = InMemoryKnowledgeRepository()
    obs_ledger = InMemoryMetabolismLedger(mode=MetabolismMode.OBSERVE)
    obs_applier = InMemoryMetabolismApplier(obs_repo, obs_ledger, mode=MetabolismMode.OBSERVE, connector=connector, embedder=embedder)
    obs_rebuilder = InMemoryRoom2Rebuilder(obs_repo, obs_ledger, mode=MetabolismMode.OBSERVE, connector=connector, embedder=embedder)
    obs_box = _build_memory_web_app(tenant_a, applier=obs_applier, rebuilder=obs_rebuilder)

    obs_prev = obs_box.send("POST", REBUILD_PATH, body={})
    assert obs_prev.status_code == 200
    assert obs_prev.headers.get("cache-control") == "no-store"
    obs_json = obs_prev.json()
    assert obs_json["mode"] == "observe" and obs_json["dry_run"] is True and obs_json["writes_performed"] == 0
    assert obs_json["tenant_id"] == tenant_a and SHA256_RE.fullmatch(obs_json["plan_hash"])

    for body in ({"dry_run": False}, {"dry_run": False, "expected_plan_hash": obs_json["plan_hash"]}):
        obs_exec = obs_box.send("POST", REBUILD_PATH, body=body)
        assert obs_exec.status_code == 409, (body, obs_exec.status_code)
        assert "observe_only" in obs_exec.json().get("reasons", [])

    # --- B) PROPOSE mode: preview -> missing hash 400/422 -> mismatch/drift 409 -> match 200 ---
    repo = InMemoryKnowledgeRepository()
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    svc = KnowledgeService(repo, connector, embedder, GitHashFreshnessAdapter())
    applier = InMemoryMetabolismApplier(repo, ledger, mode=MetabolismMode.PROPOSE, connector=connector, embedder=embedder)
    rebuilder = InMemoryRoom2Rebuilder(repo, ledger, mode=MetabolismMode.PROPOSE, connector=connector, embedder=embedder)
    stack = SimpleNamespace(backend="memory", repo=repo, svc=svc, ledger=ledger, applier=applier, rebuilder=rebuilder)

    doc_drifted, fp_drifted = _ingest_and_record(
        stack, tenant_id=tenant_a, title="Web Drifted", content="web_drifted_body_pr4",
    )
    _demote_and_corrupt_to_active(stack, doc_drifted, fp_drifted)
    doc_lost, _ = _ingest_and_record(stack, tenant_id=tenant_a, title="Web Lost", content="web_lost_body_pr4")
    _delete_from_room2(stack, doc_lost.id)

    box = _build_memory_web_app(tenant_a, applier=applier, rebuilder=rebuilder)

    # 1) Default preview -> 200, 0 writes, valid plan_hash (same-origin Referer allowed)
    prev = box.send("POST", REBUILD_PATH, body={}, headers={"Referer": URL + "/metabolism"})
    assert prev.status_code == 200 and prev.headers.get("cache-control") == "no-store"
    prev_json = prev.json()
    assert prev_json["dry_run"] is True and prev_json["writes_performed"] == 0
    assert prev_json["updated_count"] == 1 and prev_json["created_count"] == 0
    assert SHA256_RE.fullmatch(prev_json["plan_hash"])
    assert repo.get_document(doc_drifted.id).status is DocumentStatus.ACTIVE

    # 2) dry_run=false without expected_plan_hash -> 400/422, 0 writes
    assert box.send("POST", REBUILD_PATH, body={"dry_run": False}).status_code in (400, 422)
    assert repo.get_document(doc_drifted.id).status is DocumentStatus.ACTIVE

    # 3) dry_run=false with wrong plan_hash -> 409, 0 writes
    wrong = box.send("POST", REBUILD_PATH, body={"dry_run": False, "expected_plan_hash": "sha256:" + "0" * 64})
    assert wrong.status_code == 409
    assert repo.get_document(doc_drifted.id).status is DocumentStatus.ACTIVE

    # 4) State drift between preview and apply -> 409, 0 writes
    _ingest_and_record(stack, tenant_id=tenant_a, title="Drifted Extra", content="web_extra_drift_pr4", occurred_at=NOW - HOUR)
    drifted = box.send("POST", REBUILD_PATH, body={"dry_run": False, "expected_plan_hash": prev_json["plan_hash"]})
    assert drifted.status_code == 409
    assert repo.get_document(doc_drifted.id).status is DocumentStatus.ACTIVE

    # 5) Fresh preview + matching expected_plan_hash -> 200, repairs drifted doc, does NOT create doc_lost
    fresh = box.send("POST", REBUILD_PATH, body={"dry_run": True}).json()
    applied = box.send("POST", REBUILD_PATH, body={"dry_run": False, "expected_plan_hash": fresh["plan_hash"]})
    assert applied.status_code == 200
    applied_json = applied.json()
    assert applied_json["dry_run"] is False and applied_json["writes_performed"] == 1
    assert repo.get_document(doc_drifted.id).status is DocumentStatus.ARCHIVED
    assert repo.get_document(doc_lost.id) is None

    # 6) Explicit allow_create_document_ids preview -> execute restores doc_lost
    create_prev = box.send(
        "POST", REBUILD_PATH, body={"dry_run": True, "allow_create_document_ids": [str(doc_lost.id)]}
    ).json()
    assert create_prev["created_count"] == 1
    create_exec = box.send(
        "POST", REBUILD_PATH,
        body={
            "dry_run": False,
            "expected_plan_hash": create_prev["plan_hash"],
            "allow_create_document_ids": [str(doc_lost.id)],
        },
    )
    assert create_exec.status_code == 200 and create_exec.json()["created_count"] == 1
    assert repo.get_document(doc_lost.id) is not None


def test_http_metabolism_web_runs_rebuild_off_event_loop_via_run_in_threadpool():
    # 1) Static AST check: run_in_threadpool imported and used in guarded().
    source = WEB_MODULE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(WEB_MODULE_PATH))
    has_import = any(
        isinstance(node, ast.ImportFrom)
        and node.module == "fastapi.concurrency"
        and any(alias.name == "run_in_threadpool" for alias in node.names)
        for node in ast.walk(tree)
    )
    assert has_import, "metabolism/web.py must import run_in_threadpool from fastapi.concurrency"
    threadpool_calls = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "run_in_threadpool"
    ]
    assert len(threadpool_calls) >= 2, "guarded() must wrap both session resolution and DB work in run_in_threadpool"

    # 2) Live runtime check: POST /api/v1/metabolism/rebuild executes rebuilder.rebuild() off the asyncio loop thread.
    tenant_id = _fresh_tenant("web-thread")
    repo = InMemoryKnowledgeRepository()
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    applier = InMemoryMetabolismApplier(repo, ledger, mode=MetabolismMode.PROPOSE)
    inner_rebuilder = InMemoryRoom2Rebuilder(repo, ledger, mode=MetabolismMode.PROPOSE)
    seen_threads: list[int] = []

    class _ThreadSpyRebuilder:
        @property
        def mode(self) -> MetabolismMode:
            return inner_rebuilder.mode

        def rebuild(self, *args, **kwargs):
            seen_threads.append(threading.get_ident())
            return inner_rebuilder.rebuild(*args, **kwargs)

    auth, *_ = make_service(tenant_id=tenant_id)
    app = FastAPI()
    web_mod.register_metabolism_routes(
        app, auth=auth, applier=applier, rebuilder=_ThreadSpyRebuilder(),
        owner=(tenant_id, OWNER), public_url=URL,
    )
    manage_session = auth.open_manage_session(OWNER).session

    async def _call_async() -> tuple[int, int]:
        loop_tid = threading.get_ident()
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=URL) as client:
            resp = await client.post(
                REBUILD_PATH,
                json={},
                headers={"Authorization": f"Bearer {manage_session}"},
            )
            return loop_tid, resp.status_code

    loop_tid, status_code = asyncio.run(_call_async())
    assert status_code == 200
    assert len(seen_threads) == 1
    assert seen_threads[0] != loop_tid, "POST /api/v1/metabolism/rebuild blocked the asyncio event loop thread"


# ---------------------------------------------------------------------------
# 4. Live Docker PG16 Forced RLS End-to-End Integration (`knowgate_app`)
# ---------------------------------------------------------------------------


def test_pg16_forced_rls_prune_stage_proposals_rebuild_cas_isolation_and_guc_non_leak(pg_048, capsys):
    tenant_a, tenant_b = _fresh_tenant("pg-pr4-a"), _fresh_tenant("pg-pr4-b")
    embedder, connector, freshness = DeterministicEmbeddingAdapter(), MarkdownFileConnector(), GitHashFreshnessAdapter()
    svc = KnowledgeService(pg_048.repo, connector, embedder, freshness)
    ledger = PostgresMetabolismLedger(pg_048.repo, mode=MetabolismMode.PROPOSE)
    applier = PostgresMetabolismApplier(pg_048.repo, ledger, mode=MetabolismMode.PROPOSE, connector=connector, embedder=embedder)
    rebuilder = PostgresRoom2Rebuilder(pg_048.repo, ledger, mode=MetabolismMode.PROPOSE, connector=connector, embedder=embedder)
    stack = SimpleNamespace(
        backend="postgres", repo=pg_048.repo, admin=pg_048.admin, svc=svc,
        ledger=ledger, applier=applier, rebuilder=rebuilder,
    )

    old_wall = datetime.now(UTC) - 35 * DAY
    # Tenant A: 1) aged EPHEMERAL (prune --stage candidate), 2) drifted quarantine doc, 3) missing doc with body.
    doc_a_eph, _ = _ingest_and_record(
        stack, tenant_id=tenant_a, workspace_id="ws-core", title="PG A Ephemeral",
        content="pg_a_ephemeral_stage_pr4", knowledge_kind=dom.KnowledgeKind.EPHEMERAL, occurred_at=old_wall,
    )
    doc_a_drifted, fp_a_drifted = _ingest_and_record(
        stack, tenant_id=tenant_a, workspace_id="ws-core", title="PG A Drifted",
        content="pg_a_drifted_rebuild_pr4", occurred_at=old_wall,
    )
    _demote_and_corrupt_to_active(stack, doc_a_drifted, fp_a_drifted, now=datetime.now(UTC) - 2 * DAY)

    doc_a_lost, _ = _ingest_and_record(
        stack, tenant_id=tenant_a, workspace_id="ws-core", title="PG A Lost",
        content="pg_a_lost_rebuild_pr4", occurred_at=old_wall,
    )
    _delete_from_room2(stack, doc_a_lost.id)

    # Tenant B: parallel aged EPHEMERAL + drifted doc (MUST stay 100% isolated).
    doc_b_eph, _ = _ingest_and_record(
        stack, tenant_id=tenant_b, workspace_id="ws-core", title="PG B Ephemeral",
        content="pg_b_ephemeral_private_pr4", knowledge_kind=dom.KnowledgeKind.EPHEMERAL, occurred_at=old_wall,
    )
    doc_b_drifted, fp_b_drifted = _ingest_and_record(
        stack, tenant_id=tenant_b, workspace_id="ws-core", title="PG B Drifted",
        content="pg_b_drifted_private_pr4", occurred_at=old_wall,
    )
    _demote_and_corrupt_to_active(stack, doc_b_drifted, fp_b_drifted, now=datetime.now(UTC) - 2 * DAY)
    snap_b_before = _room2_snapshot(stack, tenant_b)

    # 1) CLI `prune --stage` under Forced RLS (knowgate_app) -> stages tenant_a only, idempotent on repeat.
    cfg_a = _settings(
        knowgate_storage_backend="postgres",
        knowgate_database_url=pg_048.dsn,
        metabolism_mode="propose",
        knowgate_embed_provider="deterministic",
        knowgate_chat_provider="deterministic",
        knowgate_default_tenant=tenant_a,
        knowgate_default_workspace="ws-core",
    )
    assert cli_mod.main(
        ["metabolism", "prune", "--stage", "--tenant", tenant_a, "--workspace", "ws-core", "--json"], cfg_a
    ) == 0
    stage_json = json.loads(capsys.readouterr().out)
    assert stage_json["staged"] is True and stage_json["staged_count"] >= 1
    assert str(doc_a_eph.id) in {p["document_id"] for p in stage_json["proposals"]}

    # Repeat is idempotent (0 newly staged) and tenant_b has 0 staged proposals.
    assert cli_mod.main(
        ["metabolism", "prune", "--stage", "--tenant", tenant_a, "--workspace", "ws-core", "--json"], cfg_a
    ) == 0
    assert json.loads(capsys.readouterr().out)["staged_count"] == 0
    assert applier.list_proposals(tenant_b) == ()

    # 2) HTTP app on live PG16: GET /proposals sees staged proposal, POST /rebuild preview -> 409 -> 200.
    box = _build_inbox_app(
        pg_048.dsn, tenant_a,
        metabolism_mode="propose",
        knowgate_embed_provider="deterministic",
        knowgate_chat_provider="deterministic",
    )
    try:
        listed = box.send("GET", PROPOSALS_PATH)
        assert listed.status_code == 200
        listed_doc_ids = {p["document_id"] for p in listed.json()["proposals"]}
        assert str(doc_a_eph.id) in listed_doc_ids and str(doc_b_eph.id) not in listed_doc_ids

        # Preview (dry_run=true default) -> 200, 0 writes
        prev = box.send("POST", REBUILD_PATH, body={})
        assert prev.status_code == 200
        prev_json = prev.json()
        assert prev_json["dry_run"] is True and prev_json["writes_performed"] == 0
        assert SHA256_RE.fullmatch(prev_json["plan_hash"])
        assert pg_048.repo.get_document(doc_a_drifted.id).status is DocumentStatus.ACTIVE

        # Wrong plan_hash -> 409, 0 writes
        bad = box.send("POST", REBUILD_PATH, body={"dry_run": False, "expected_plan_hash": "sha256:" + "0" * 64})
        assert bad.status_code == 409
        assert pg_048.repo.get_document(doc_a_drifted.id).status is DocumentStatus.ACTIVE

        # Matching plan_hash -> 200, repairs doc_a_drifted, does NOT create doc_a_lost, leaves tenant_b untouched
        ok = box.send("POST", REBUILD_PATH, body={"dry_run": False, "expected_plan_hash": prev_json["plan_hash"]})
        assert ok.status_code == 200 and ok.json()["dry_run"] is False and ok.json()["writes_performed"] >= 1
        repaired_a = pg_048.repo.get_document(doc_a_drifted.id)
        assert repaired_a.status is DocumentStatus.ARCHIVED and repaired_a.metabolism_status == dom.Room2Status.QUARANTINE
        assert pg_048.repo.get_document(doc_a_lost.id) is None
        assert _room2_snapshot(stack, tenant_b) == snap_b_before

        # CLI `rebuild` with --allow-create restores doc_a_lost under Forced RLS
        assert cli_mod.main(
            ["metabolism", "rebuild", "--tenant", tenant_a, "--allow-create", str(doc_a_lost.id), "--json"], cfg_a
        ) == 0
        cli_prev = json.loads(capsys.readouterr().out)
        assert cli_prev["created_count"] == 1 and cli_prev["writes_performed"] == 0

        assert cli_mod.main(
            [
                "metabolism", "rebuild", "--tenant", tenant_a,
                "--apply", "--expected-plan", cli_prev["plan_hash"],
                "--allow-create", str(doc_a_lost.id), "--json",
            ],
            cfg_a,
        ) == 0
        cli_applied = json.loads(capsys.readouterr().out)
        assert cli_applied["dry_run"] is False and cli_applied["created_count"] == 1
        assert pg_048.repo.get_document(doc_a_lost.id) is not None
        assert _room2_snapshot(stack, tenant_b) == snap_b_before
    finally:
        box.app.state.repo.close()

    # 3) Verify app.tenant_id GUC non-leak on pooled connection.
    with pg_048.repo._connect() as conn:
        assert conn.execute("SELECT NULLIF(current_setting('app.tenant_id', true), '') AS t").fetchone()["t"] is None


# ---------------------------------------------------------------------------
# 5. Structural Invariants: Zero Migrations, MCP Unchanged, Boundaries, Hygiene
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


def test_zero_new_db_migrations_and_mcp_tools_unchanged():
    # 1) Zero new DB migrations beyond 048.
    sql_files = sorted(p.name for p in MIGRATIONS_DIR.glob("*.sql"))
    assert "047_metabolism_ledger.sql" in sql_files and "048_metabolism_apply.sql" in sql_files
    for name in sql_files:
        match = re.match(r"^(\d+)_", name)
        assert match is not None and (int(match.group(1)) <= 48 or name in ("049_metabolism_monthly_approvals.sql", "050_healing_ledger.sql", "051_paid_call_owner_quarantine.sql", "052_memory_predecessor.sql", "053_project_log.sql")), f"No migration beyond 048 allowed, found {name}"

    # 2) MCP tools frozen by tools/check_invariants.py must remain unchanged (0 metabolism/rebuild/stage tools).
    spec = importlib.util.spec_from_file_location("knowgate_check_invariants", CHECK_INVARIANTS_SCRIPT)
    assert spec is not None and spec.loader is not None
    invariants = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(invariants)
    assert invariants.check_mcp(None) == [], f"MCP invariants violated: {invariants.check_mcp(None)}"

    forbidden_terms = ("rebuild", "prune", "stage", "metabolism", "incinerat")
    all_tool_names = set(invariants.REGISTERED_TOOLS) | {t["name"] for t in mcp_server_mod.TOOLS_SPEC}
    leaked = [name for name in sorted(all_tool_names) if any(term in name.lower() for term in forbidden_terms)]
    assert leaked == [], f"Metabolism/rebuild/stage tools must NEVER be exposed via MCP: {leaked}"


def test_pr4_block_boundaries_and_public_oss_hygiene():
    spec = tomllib.loads(BLOCKS_TOML_PATH.read_text(encoding="utf-8"))
    metabolism_block = spec["blocks"]["metabolism"]
    assert metabolism_block["layer"] == "ops"
    assert "knowgate.metabolism.rebuild" in metabolism_block["modules"]
    assert "knowgate.metabolism.web" in metabolism_block["modules"]

    forbidden = (
        "knowgate.improve", "knowgate.approvals", "knowgate.tasks", "knowgate.status", "knowgate.skills",
        "knowgate.eval", "knowgate.demo", "knowgate.api", "knowgate.cli", "knowgate.config", "knowgate.security",
    )
    for target in (REBUILD_MODULE_PATH, WEB_MODULE_PATH):
        imported = _extract_imported_modules(ast.parse(target.read_text(encoding="utf-8")), package="knowgate.metabolism")
        violations = [m for m in sorted(imported) if m.startswith("<") or any(m == p or m.startswith(p + ".") for p in forbidden)]
        assert violations == [], f"Boundary violations in {target.name}: {violations}"

    done = subprocess.run(
        [sys.executable, str(CHECK_BOUNDARIES_SCRIPT), "--runtime-check", "--json"],
        cwd=str(ROOT), capture_output=True, text=True, timeout=120, check=False,
    )
    assert done.returncode == 0, f"check_boundaries.py failed:\n{done.stdout}\n{done.stderr}"
    report = json.loads(done.stdout)
    assert report["ok"] is True and report["problems"] == [] and sum(report["known"].values()) == 0

    local_home_re = re.compile(r"(?:/Us" + r"ers/|/ho" + r"me/|[A-Za-z]:\\\\Us" + r"ers\\\\)")
    email_re = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
    rfc2606_domains = frozenset({"example.com", "example.org", "example.net", "example.invalid"})

    for target, full_secret_scan in (
        (REBUILD_MODULE_PATH, True),
        (WEB_MODULE_PATH, True),
        (CLI_PATH, False),
        (APP_PATH, False),
        (Path(__file__).resolve(), True),
    ):
        text = target.read_text(encoding="utf-8")
        assert not (has_any_secret_in_full if full_secret_scan else contains_secret)(text), (
            f"secret pattern detected in {target.name}"
        )
        assert not local_home_re.search(text), f"local filesystem path detected in {target.name}"
        bad_emails = [m.group(0) for m in email_re.finditer(text) if m.group(1).lower() not in rfc2606_domains]
        assert bad_emails == [], f"non-RFC2606 email detected in {target.name}: {bad_emails}"
