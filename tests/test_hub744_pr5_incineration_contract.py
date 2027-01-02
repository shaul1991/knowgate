"""HUB-744 PR 5 contract tests: same-fingerprint sibling batch incineration (`knowgate.metabolism.purge`),
incineration HTTP API (`knowgate.metabolism.web`, `knowgate.api.app`), read-only tombstones CLI with
negative incineration CLI contract (`knowgate.cli`), and live PG16 Forced RLS integration.

Executable failing contract tests written ahead of implementation for HUB-744 PR 5 (Owner Decision 4A):
1. Same-fingerprint sibling batch incineration (`src/knowgate/metabolism/purge.py`):
   - Discovers every same-tenant document/body sharing `content_fingerprint`.
   - Active-sibling refusal: if ANY same-tenant sibling is `ACTIVE` (in Room 1 ledger or Room 2),
     both `request_incineration` and `execute_incineration` refuse the entire operation with 0 writes.
   - Cross-tenant isolation: identical fingerprint documents/bodies in another tenant are never inspected,
     listed, blocked by, or deleted.
   - `IncinerationGraceReceipt` & `list_incinerations(tenant_id)`:
     - Receipt includes `sibling_document_ids` (all same-tenant siblings), 30-day `eligible_at`, and
       `scope_notice` (`INCINERATION_SCOPE_NOTICE`: exact-fingerprint ledger bodies & Room 2 docs only;
       does NOT delete appended/derived notes, GitHub history, DB backups, or query traces).
     - `list_incinerations(tenant_id)` lists pending grace requests (with siblings, `eligible_at`,
       `scope_notice`, zero raw content); returns `()` with 0 DB access when mode is `off`.
   - Atomic `execute_incineration` with CAS verification:
     - Enforces 30-day grace period and single-use `approval_id` (0 writes on refusal).
     - Verifies `expected_content_fingerprint`, `expected_sibling_document_ids` (order-insensitive set),
       and `expected_reason` against current state; any mismatch raises `BatchConflictError` subclass
       (HTTP 409) with 0 writes.
     - Single atomic transaction appends `INCINERATED` (same `approval_id`, `body_ref=None`) for each
       unincinerated sibling, deletes all sibling rows in `knowledge_bodies` and verifies remaining
       count == 0 (rolling back if non-zero), and deletes all sibling Room 2 documents & chunks.
     - Residual sibling cleanup: if a fingerprint was previously incinerated on the primary doc leaving
       non-active sibling bodies behind, a fresh approval cleans up the remaining siblings to 0 bodies
       (still enforcing primary grace period and refusing if any sibling is active).
     - Full atomic rollback on mid-flight sibling/body deletion failure (0 events, 0 bodies, 0 docs changed).
2. HTTP API (`src/knowgate/metabolism/web.py`, `src/knowgate/api/app.py`):
   - `guarded()` forwards `document_id` (as well as `batch_id`) safely.
   - `register_metabolism_routes(..., purger: MetabolismPurgerPort | None = None)` wired in `api/app.py`
     inside the existing Fail-Closed guard; `mode=off` or missing host prerequisites -> HTTP 404 (0 DB calls).
   - 4 endpoints:
     1) `GET /api/v1/metabolism/incinerations` (`observe` & `propose` -> 200, `Cache-Control: no-store`, no raw text)
     2) `GET /api/v1/metabolism/tombstones` (`observe` & `propose` -> 200, `Cache-Control: no-store`, no raw text)
     3) `POST /api/v1/metabolism/documents/{document_id}/incineration/request`
        (`observe` -> 409; `propose` -> active sibling 409, success 200/201 with siblings, 30d grace, scope notice)
     4) `POST /api/v1/metabolism/documents/{document_id}/incineration/execute`
        (`observe` -> 409; `propose` -> strict `extra="forbid"` body rejecting `approval_id`/`tenant_id`/`actor`/`now`
        with 422; CAS mismatch/active sibling/early grace/unrequested -> 409; valid -> 200 with 0 bodies remaining).
   - Full security guards: 401 unauthenticated, 401/403 API Bearer/mobile tokens, 403 non-owner/wrong tenant,
     403 cross-site `Origin`/`Referer`/`Sec-Fetch-Site`/repeated headers/cookie without browser header,
     415 non-JSON, and `run_in_threadpool` off-event-loop execution for all 4 routes.
3. Read-only CLI (`src/knowgate/cli.py`):
   - `knowgate metabolism tombstones` (`--tenant-id`/`--tenant`, `--json`):
     - `off` or non-Postgres -> exit 2 with 0 DB connects.
     - `observe`/`propose` + Postgres -> exit 0, prints tombstones (fingerprint, reason, timestamp),
       no raw content, errors sanitized via `_without_row_values`.
   - Negative contract: `knowgate metabolism` has NO incineration request/execute/purge subcommand.
4. Live Docker PG16 Forced RLS integration (`knowgate_app`, skips cleanly when PG env is unset).
5. Structural invariants: 0 new DB migrations (`001..048` untouched), MCP tool list unchanged,
   block boundaries (`known` 0), and Public OSS hygiene.
"""

from __future__ import annotations

import argparse
import ast
import asyncio
import hashlib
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
    DocumentPatchRequest,
    DocumentRecord,
    DocumentStatus,
    KnowledgeTier,
)
from knowgate.domain.secret_text import contains_secret, has_any_secret_in_full
from knowgate.mcp import server as mcp_server_mod
from knowgate.metabolism import apply as apply_mod
from knowgate.metabolism import ledger as ledger_mod
from knowgate.metabolism import purge as purge_mod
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
from knowgate.metabolism.purge import (
    InMemoryMetabolismPurger,
    MetabolismPurgerPort,
    PostgresMetabolismPurger,
)
from knowgate.services.knowledge_service import KnowledgeService

ROOT = Path(__file__).resolve().parents[1]
PURGE_MODULE_PATH = ROOT / "src" / "knowgate" / "metabolism" / "purge.py"
WEB_MODULE_PATH = ROOT / "src" / "knowgate" / "metabolism" / "web.py"
CLI_PATH = ROOT / "src" / "knowgate" / "cli.py"
APP_PATH = ROOT / "src" / "knowgate" / "api" / "app.py"
MIGRATIONS_DIR = ROOT / "db" / "migrations"
# Of the lines "<name> <sha256 of the file>", as they are on main at the base of PR 5.
MIGRATIONS_001_048_SHA256 = "1995c3bf52d348266d80325e5963ecd6083b91a495910c263f865b25b9ec761f"
BLOCKS_TOML_PATH = ROOT / "tools" / "boundaries" / "blocks.toml"
CHECK_BOUNDARIES_SCRIPT = ROOT / "tools" / "check_boundaries.py"
CHECK_INVARIANTS_SCRIPT = ROOT / "tools" / "check_invariants.py"

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
URL = "https://kg.example.com"
OWNER = "owner@example.com"
COLLEAGUE = "colleague@example.com"
AGENT_GRANT = "agent-grant-synthetic-pr5-0123456789abcdef"

INCINERATIONS_PATH = "/api/v1/metabolism/incinerations"
TOMBSTONES_PATH = "/api/v1/metabolism/tombstones"

NOW = datetime(2027, 12, 1, 12, 0, tzinfo=UTC)
HOUR = timedelta(hours=1)
DAY = timedelta(days=1)


def _request_path(document_id: str | UUID) -> str:
    return f"/api/v1/metabolism/documents/{document_id}/incineration/request"


def _execute_path(document_id: str | UUID) -> str:
    return f"/api/v1/metabolism/documents/{document_id}/incineration/execute"


def _fresh_tenant(prefix: str = "hub744-pr5") -> str:
    return f"{prefix}-{uuid4().hex[:12]}"


def _settings(**overrides: Any) -> Settings:
    return Settings(_env_file=None, **overrides)


def _assert_scope_notice(notice: Any) -> None:
    """Scope notice must clearly state exact-fingerprint deletion scope and non-deleted exclusions."""
    assert isinstance(notice, str) and notice.strip(), f"scope_notice must be a non-empty string, got {notice!r}"
    low = notice.lower()
    assert any(tok in low for tok in ("room 2", "원장", "원문", "body", "fingerprint", "지문")), (
        f"scope_notice must specify exact-fingerprint ledger body & Room 2 deletion scope: {notice!r}"
    )
    assert "github" in low, f"scope_notice must note GitHub is not deleted: {notice!r}"
    assert any(tok in low for tok in ("backup", "백업")), (
        f"scope_notice must note DB backups are not deleted: {notice!r}"
    )
    assert any(tok in low for tok in ("query", "trace", "질의")), (
        f"scope_notice must note query history/traces are not deleted: {notice!r}"
    )
    assert any(tok in low for tok in ("not ", "않", "only", "만")), (
        f"scope_notice must clearly delimit what is NOT deleted: {notice!r}"
    )


def _make_batch_approval(
    proposal_ids: tuple[str, ...], *, tenant_id: str, owner_id: str = "owner-1", now: datetime = NOW,
) -> dom.BatchApproval:
    return dom.BatchApproval(
        approval_id=f"batch-appr-{uuid4().hex[:12]}",
        owner_id=owner_id,
        tenant_id=tenant_id,
        approved_at=now - timedelta(minutes=5),
        expires_at=now + HOUR,
        purpose="metabolism_batch_approval",
        proposal_ids=proposal_ids,
        policy_version=dom.POLICY_VERSION,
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
    reason: str = "confirmed duplicate toxic content",
) -> dom.IncinerationApproval:
    return dom.IncinerationApproval(
        approval_id=approval_id or f"incin-appr-{uuid4().hex[:12]}",
        owner_id=owner_id,
        tenant_id=tenant_id,
        approved_at=approved_at,
        expires_at=expires_at,
        purpose="metabolism_incineration_approval",
        document_id=doc_id,
        content_fingerprint=content_fingerprint,
        reason=reason,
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
        purger = InMemoryMetabolismPurger(repo, ledger, mode=mode)
        admin = None
    else:
        pg = request.getfixturevalue("pg_048")
        repo = pg.repo
        ledger = PostgresMetabolismLedger(repo, mode=mode)
        applier = PostgresMetabolismApplier(repo, ledger, mode=mode, connector=connector, embedder=embedder)
        purger = PostgresMetabolismPurger(repo, ledger, mode=mode)
        admin = pg.admin
    svc = KnowledgeService(repo=repo, connector=connector, embedder=embedder, freshness=freshness)
    return SimpleNamespace(
        backend=backend, repo=repo, admin=admin, svc=svc, ledger=ledger,
        applier=applier, purger=purger, connector=connector, embedder=embedder,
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
    knowledge_kind: dom.KnowledgeKind = dom.KnowledgeKind.EPHEMERAL,
    occurred_at: datetime = NOW - 60 * DAY,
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
        doc, raw_content=content, knowledge_kind=knowledge_kind, occurred_at=occurred_at,
    )
    return doc, dom.fingerprint_content(content)


def _demote_doc(
    stack,
    doc: DocumentRecord,
    fp: str,
    action: dom.MetabolismAction = dom.MetabolismAction.DEMOTE_COLD_ARCHIVE,
    *,
    owner_id: str = "owner-1",
    now: datetime = NOW - 45 * DAY,
):
    targets = {
        dom.MetabolismAction.DEMOTE_QUARANTINE: dom.Room2Status.QUARANTINE,
        dom.MetabolismAction.DEMOTE_COLD_ARCHIVE: dom.Room2Status.COLD_ARCHIVE,
    }
    prop = dom.MetabolismProposal(
        proposal_id=f"prop-{uuid4().hex[:12]}",
        tenant_id=doc.tenant_id,
        document_id=str(doc.id),
        content_fingerprint=fp,
        current_status=dom.Room2Status.ACTIVE,
        recommended_action=action,
        target_status=targets[action],
        reasons=("explicit_deprecation",),
        policy_version=dom.POLICY_VERSION,
    )
    return stack.applier.apply_batch(
        [prop], _make_batch_approval((prop.proposal_id,), tenant_id=doc.tenant_id, owner_id=owner_id, now=now),
        tenant_id=doc.tenant_id, owner_id=owner_id, now=now,
    )


def _retire_doc(stack, doc: DocumentRecord, raw_content: str, *, now: datetime = NOW - 45 * DAY) -> DocumentRecord:
    """Archive a document without batch approval and record the retirement in the ledger."""
    archived = stack.svc.patch_document(doc.id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
    stack.ledger.append_planned(
        archived,
        lambda existing, next_seq: dom.plan_ledger_events(
            archived, existing, raw_content=raw_content, occurred_at=now,
            retire_reason="archived", next_sequence=next_seq,
        ),
        raw_content=raw_content,
    )
    return archived


def _corrupt_room2_active(stack, doc_id: UUID) -> None:
    if stack.backend == "memory":
        cur = stack.repo._docs[doc_id]
        stack.repo._docs[doc_id] = cur.model_copy(update={"status": DocumentStatus.ACTIVE, "metabolism_status": None})
        for cid, chunk in list(stack.repo._chunks.items()):
            if chunk.document_id == doc_id:
                stack.repo._chunks[cid] = chunk.model_copy(update={"doc_status": DocumentStatus.ACTIVE})
    else:
        stack.admin.execute(
            "UPDATE public.documents SET status = 'active', metabolism_status = NULL WHERE id = %s",
            (doc_id,),
        )
        stack.admin.execute(
            "UPDATE public.document_chunks SET doc_status = 'active' WHERE document_id = %s",
            (doc_id,),
        )


def _count_bodies_for_fingerprint(stack, tenant_id: str, fp: str) -> int:
    if stack.backend == "memory":
        rows = stack.ledger._tenants.get(tenant_id)
        if rows is None:
            return 0
        return sum(1 for (_, body_fp) in rows._bodies if body_fp == fp)
    row = stack.admin.execute(
        "SELECT count(*) FROM public.knowledge_bodies WHERE tenant_id = %s AND content_fingerprint = %s",
        (tenant_id, fp),
    ).fetchone()
    return int(row[0])


def _chunk_count(stack, doc_id: UUID) -> int:
    if stack.backend == "memory":
        return sum(1 for ch in stack.repo._chunks.values() if ch.document_id == doc_id)
    row = stack.admin.execute(
        "SELECT count(*) FROM public.document_chunks WHERE document_id = %s",
        (doc_id,),
    ).fetchone()
    return int(row[0])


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
            _chunk_count(stack, d.id),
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
    tenant_id: str,
    *,
    applier: InMemoryMetabolismApplier,
    purger: InMemoryMetabolismPurger | None,
):
    auth, *_ = make_service(tenant_id=tenant_id)
    app = FastAPI()
    web_mod.register_metabolism_routes(
        app, auth=auth, applier=applier, purger=purger, owner=(tenant_id, OWNER), public_url=URL,
    )
    client = TestClient(app, base_url=URL)

    def send(method: str, path: str, body=None, *, email: str | None = OWNER, headers: dict[str, str] | None = None):
        session_hdr = {"Authorization": f"Bearer {auth.open_manage_session(email).session}"} if email else {}
        given = {"json": {} if body is None else body} if method == "POST" else {}
        return client.request(method, path, headers={**session_hdr, **(headers or {})}, **given)

    return SimpleNamespace(app=app, auth=auth, client=client, send=send)


# ---------------------------------------------------------------------------
# 1. Same-Fingerprint Sibling Batch Incineration (`src/knowgate/metabolism/purge.py`)
# ---------------------------------------------------------------------------


def test_sibling_active_refuses_both_request_and_execute_with_zero_writes(backend, request):
    stack = _open_stack(backend, request, mode=MetabolismMode.PROPOSE)
    tenant_a = _fresh_tenant("sib-act-a")
    tenant_b = _fresh_tenant("sib-act-b")
    shared_text = "alpha_shared_sibling_text_pr5_active_guard"

    doc_a1, fp = _ingest_and_record(
        stack, tenant_id=tenant_a, title="A1 Demoted", content=shared_text, occurred_at=NOW - 60 * DAY,
    )
    doc_a2, fp2 = _ingest_and_record(
        stack, tenant_id=tenant_a, title="A2 Active Sibling", content=shared_text, occurred_at=NOW - 55 * DAY,
    )
    doc_b1, fp_b = _ingest_and_record(
        stack, tenant_id=tenant_b, title="B1 Other Tenant Active", content=shared_text, occurred_at=NOW - 50 * DAY,
    )
    assert fp == fp2 == fp_b

    _demote_doc(stack, doc_a1, fp, now=NOW - 45 * DAY)
    events_before = stack.ledger.list_events(tenant_a)
    snap_before = _room2_snapshot(stack, tenant_a)

    # 1) Active sibling A2 exists in tenant_a -> request_incineration(A1) MUST be refused with 0 writes.
    with pytest.raises(dom.MetabolismForbiddenTransition):
        stack.purger.request_incineration(str(doc_a1.id), tenant_id=tenant_a, reason="blocked by active sibling", now=NOW - 35 * DAY)
    assert stack.ledger.list_events(tenant_a) == events_before
    assert _room2_snapshot(stack, tenant_a) == snap_before
    assert _count_bodies_for_fingerprint(stack, tenant_a, fp) == 2

    # 2) Demote A2 too; tenant_b's B1 is STILL ACTIVE, which must NOT block tenant_a!
    batch_a2 = _demote_doc(stack, doc_a2, fp, now=NOW - 40 * DAY)
    receipt = stack.purger.request_incineration(
        str(doc_a1.id), tenant_id=tenant_a, reason="both demoted", now=NOW - 35 * DAY,
    )
    assert set(receipt.sibling_document_ids) == {str(doc_a1.id), str(doc_a2.id)}
    assert str(doc_b1.id) not in receipt.sibling_document_ids

    # 3) If A2 is rolled back to ACTIVE during the grace period -> execute_incineration(A1) MUST refuse (0 writes).
    stack.applier.rollback_batch(batch_a2.batch_id, tenant_id=tenant_a, owner_id="owner-1", now=NOW - 10 * DAY)
    events_after_rb = stack.ledger.list_events(tenant_a)
    snap_after_rb = _room2_snapshot(stack, tenant_a)
    appr = _make_incineration_approval(str(doc_a1.id), fp, tenant_id=tenant_a, reason="both demoted")
    with pytest.raises(dom.MetabolismForbiddenTransition):
        stack.purger.execute_incineration(
            str(doc_a1.id), appr, tenant_id=tenant_a, owner_id="owner-1",
            expected_content_fingerprint=fp,
            expected_sibling_document_ids=(str(doc_a1.id), str(doc_a2.id)),
            expected_reason="both demoted",
            now=NOW,
        )
    assert stack.ledger.list_events(tenant_a) == events_after_rb
    assert _room2_snapshot(stack, tenant_a) == snap_after_rb
    assert _count_bodies_for_fingerprint(stack, tenant_a, fp) == 2

    # 4) Demote A2 again, then corrupt ONLY Room 2 status of A2 back to ACTIVE -> execute MUST STILL refuse (0 writes).
    _demote_doc(stack, doc_a2, fp, now=NOW - 5 * DAY)
    _corrupt_room2_active(stack, doc_a2.id)
    events_corrupt = stack.ledger.list_events(tenant_a)
    snap_corrupt = _room2_snapshot(stack, tenant_a)
    appr2 = _make_incineration_approval(str(doc_a1.id), fp, tenant_id=tenant_a, reason="both demoted")
    with pytest.raises(dom.MetabolismForbiddenTransition):
        stack.purger.execute_incineration(
            str(doc_a1.id), appr2, tenant_id=tenant_a, owner_id="owner-1",
            expected_content_fingerprint=fp,
            expected_sibling_document_ids=(str(doc_a1.id), str(doc_a2.id)),
            expected_reason="both demoted",
            now=NOW,
        )
    assert stack.ledger.list_events(tenant_a) == events_corrupt
    assert _room2_snapshot(stack, tenant_a) == snap_corrupt
    assert _count_bodies_for_fingerprint(stack, tenant_a, fp) == 2
    assert _count_bodies_for_fingerprint(stack, tenant_b, fp) == 1


def test_request_incineration_receipt_and_list_incinerations_include_siblings_grace_scope_without_raw_content(
    backend, request,
):
    # 1) OFF mode: list_incinerations returns () with 0 DB touches.
    pg_off = PostgresMetabolismPurger(_FailOnTouchRepo(), mode=MetabolismMode.OFF)
    mem_off = InMemoryMetabolismPurger(InMemoryKnowledgeRepository(), InMemoryMetabolismLedger(mode="off"), mode="off")
    for purger_off in (pg_off, mem_off):
        assert isinstance(purger_off, MetabolismPurgerPort)
        assert hasattr(purger_off, "list_incinerations"), "MetabolismPurgerPort must provide list_incinerations"
        assert purger_off.list_incinerations(_fresh_tenant("off-incin")) == ()

    # 2) PROPOSE mode: receipt & list_incinerations expose siblings, 30-day eligible_at, scope_notice, zero raw text.
    stack = _open_stack(backend, request, mode=MetabolismMode.PROPOSE)
    tenant_a = _fresh_tenant("list-a")
    tenant_b = _fresh_tenant("list-b")
    private_body = "beta_private_body_canary_pr5_must_never_leak"

    doc_a1, fp = _ingest_and_record(
        stack, tenant_id=tenant_a, title="A1 Primary", content=private_body, occurred_at=NOW - 60 * DAY,
    )
    doc_a2, _ = _ingest_and_record(
        stack, tenant_id=tenant_a, title="A2 Retired Sibling", content=private_body, occurred_at=NOW - 58 * DAY,
    )
    _ingest_and_record(
        stack, tenant_id=tenant_b, title="B1 Isolated", content=private_body, occurred_at=NOW - 55 * DAY,
    )
    _demote_doc(stack, doc_a1, fp, now=NOW - 45 * DAY)
    _retire_doc(stack, doc_a2, private_body, now=NOW - 44 * DAY)

    assert hasattr(purge_mod, "INCINERATION_SCOPE_NOTICE"), "purge.py must export INCINERATION_SCOPE_NOTICE"
    _assert_scope_notice(purge_mod.INCINERATION_SCOPE_NOTICE)

    req_at = NOW - 10 * DAY
    receipt = stack.purger.request_incineration(
        str(doc_a1.id), tenant_id=tenant_a, reason="duplicate outdated note", now=req_at,
    )
    expected_siblings = tuple(sorted((str(doc_a1.id), str(doc_a2.id))))
    assert receipt.tenant_id == tenant_a
    assert receipt.document_id == str(doc_a1.id)
    assert receipt.content_fingerprint == fp
    assert receipt.requested_at == req_at
    assert receipt.eligible_at == req_at + timedelta(days=dom.INCINERATION_GRACE_DAYS)
    assert receipt.room3_status is dom.Room3Status.GRACE_PENDING
    assert receipt.sibling_document_ids == expected_siblings
    _assert_scope_notice(receipt.scope_notice)
    assert private_body not in receipt.model_dump_json()

    pending = stack.purger.list_incinerations(tenant_a)
    assert len(pending) == 1
    item = pending[0]
    assert item.document_id == str(doc_a1.id)
    assert item.content_fingerprint == fp
    assert item.requested_at == req_at
    assert item.eligible_at == receipt.eligible_at
    assert item.sibling_document_ids == expected_siblings
    assert item.reason == "duplicate outdated note"
    _assert_scope_notice(item.scope_notice)
    assert private_body not in item.model_dump_json()

    # Cross-tenant isolation: tenant_b sees 0 pending incinerations.
    assert stack.purger.list_incinerations(tenant_b) == ()

    # OBSERVE mode allows reading list_incinerations without mutations.
    obs_purger = (
        InMemoryMetabolismPurger(stack.repo, stack.ledger, mode=MetabolismMode.OBSERVE)
        if backend == "memory"
        else PostgresMetabolismPurger(stack.repo, stack.ledger, mode=MetabolismMode.OBSERVE)
    )
    assert len(obs_purger.list_incinerations(tenant_a)) == 1


def test_execute_incineration_enforces_grace_single_use_approval_and_cas_confirmation(backend, request):
    stack = _open_stack(backend, request, mode=MetabolismMode.PROPOSE)
    tenant_a = _fresh_tenant("cas-a")
    tenant_b = _fresh_tenant("cas-b")
    shared_text = "gamma_cas_batch_burn_body_pr5"
    other_text = "gamma_other_doc_for_replay_check_pr5"
    req_reason = "confirmed toxic duplicate across siblings"

    doc_a1, fp = _ingest_and_record(
        stack, tenant_id=tenant_a, title="A1", content=shared_text, occurred_at=NOW - 60 * DAY,
    )
    doc_a2, _ = _ingest_and_record(
        stack, tenant_id=tenant_a, title="A2", content=shared_text, occurred_at=NOW - 59 * DAY,
    )
    doc_other, fp_other = _ingest_and_record(
        stack, tenant_id=tenant_a, title="Other", content=other_text, occurred_at=NOW - 60 * DAY,
    )
    doc_b1, _ = _ingest_and_record(
        stack, tenant_id=tenant_b, title="B1", content=shared_text, occurred_at=NOW - 60 * DAY,
    )
    _demote_doc(stack, doc_a1, fp, now=NOW - 45 * DAY)
    _retire_doc(stack, doc_a2, shared_text, now=NOW - 44 * DAY)
    _demote_doc(stack, doc_other, fp_other, now=NOW - 45 * DAY)
    stack.purger.request_incineration(str(doc_other.id), tenant_id=tenant_a, reason="other burn", now=NOW - 35 * DAY)

    # Request grace at NOW - 30d + 1s (so at NOW it is 1 second too early).
    grace_start = NOW - dom.INCINERATION_GRACE_DAYS * DAY + timedelta(seconds=1)
    stack.purger.request_incineration(str(doc_a1.id), tenant_id=tenant_a, reason=req_reason, now=grace_start)
    events_pre = stack.ledger.list_events(tenant_a)
    snap_pre = _room2_snapshot(stack, tenant_a)
    snap_b_pre = _room2_snapshot(stack, tenant_b)

    # 1) 1 second before 30 days -> MetabolismForbiddenTransition, 0 writes.
    early_appr = _make_incineration_approval(str(doc_a1.id), fp, tenant_id=tenant_a, reason=req_reason)
    with pytest.raises(dom.MetabolismForbiddenTransition):
        stack.purger.execute_incineration(
            str(doc_a1.id), early_appr, tenant_id=tenant_a, owner_id="owner-1",
            expected_content_fingerprint=fp,
            expected_sibling_document_ids=(str(doc_a1.id), str(doc_a2.id)),
            expected_reason=req_reason,
            now=NOW,
        )
    assert stack.ledger.list_events(tenant_a) == events_pre
    assert _room2_snapshot(stack, tenant_a) == snap_pre

    # Move past 30 days.
    burn_now = NOW + timedelta(seconds=5)

    # 2) CAS mismatches -> BatchConflictError (subclass), 0 writes.
    # (a) Wrong expected_content_fingerprint
    with pytest.raises(BatchConflictError):
        stack.purger.execute_incineration(
            str(doc_a1.id),
            _make_incineration_approval(str(doc_a1.id), fp, tenant_id=tenant_a, reason=req_reason),
            tenant_id=tenant_a, owner_id="owner-1",
            expected_content_fingerprint=fp_other,
            expected_sibling_document_ids=(str(doc_a1.id), str(doc_a2.id)),
            expected_reason=req_reason,
            now=burn_now,
        )
    # (b) Missing sibling in expected_sibling_document_ids
    with pytest.raises(BatchConflictError):
        stack.purger.execute_incineration(
            str(doc_a1.id),
            _make_incineration_approval(str(doc_a1.id), fp, tenant_id=tenant_a, reason=req_reason),
            tenant_id=tenant_a, owner_id="owner-1",
            expected_content_fingerprint=fp,
            expected_sibling_document_ids=(str(doc_a1.id),),
            expected_reason=req_reason,
            now=burn_now,
        )
    # (c) Extra unknown sibling ID
    with pytest.raises(BatchConflictError):
        stack.purger.execute_incineration(
            str(doc_a1.id),
            _make_incineration_approval(str(doc_a1.id), fp, tenant_id=tenant_a, reason=req_reason),
            tenant_id=tenant_a, owner_id="owner-1",
            expected_content_fingerprint=fp,
            expected_sibling_document_ids=(str(doc_a1.id), str(doc_a2.id), str(uuid4())),
            expected_reason=req_reason,
            now=burn_now,
        )
    # (d) Reason mismatch vs INCINERATION_REQUESTED reason
    with pytest.raises(BatchConflictError):
        stack.purger.execute_incineration(
            str(doc_a1.id),
            _make_incineration_approval(str(doc_a1.id), fp, tenant_id=tenant_a, reason="different reason"),
            tenant_id=tenant_a, owner_id="owner-1",
            expected_content_fingerprint=fp,
            expected_sibling_document_ids=(str(doc_a1.id), str(doc_a2.id)),
            expected_reason="different reason",
            now=burn_now,
        )
    assert stack.ledger.list_events(tenant_a) == events_pre
    assert _room2_snapshot(stack, tenant_a) == snap_pre
    assert _count_bodies_for_fingerprint(stack, tenant_a, fp) == 2

    # (e) New non-active sibling A3 appears after grace request -> stale list (A1, A2) MUST raise BatchConflictError!
    doc_a3, _ = _ingest_and_record(
        stack, tenant_id=tenant_a, title="A3 Late Sibling", content=shared_text, occurred_at=NOW - 5 * DAY,
    )
    _retire_doc(stack, doc_a3, shared_text, now=NOW - 4 * DAY)
    events_with_a3 = stack.ledger.list_events(tenant_a)
    snap_with_a3 = _room2_snapshot(stack, tenant_a)

    with pytest.raises(BatchConflictError):
        stack.purger.execute_incineration(
            str(doc_a1.id),
            _make_incineration_approval(str(doc_a1.id), fp, tenant_id=tenant_a, reason=req_reason),
            tenant_id=tenant_a, owner_id="owner-1",
            expected_content_fingerprint=fp,
            expected_sibling_document_ids=(str(doc_a1.id), str(doc_a2.id)),
            expected_reason=req_reason,
            now=burn_now,
        )
    assert stack.ledger.list_events(tenant_a) == events_with_a3
    assert _room2_snapshot(stack, tenant_a) == snap_with_a3
    assert _count_bodies_for_fingerprint(stack, tenant_a, fp) == 3

    # 3) Matching CAS with reversed sibling order (order-insensitive set) -> atomic batch burn succeeds!
    once_approval_id = f"single-use-{uuid4().hex[:12]}"
    valid_appr = _make_incineration_approval(
        str(doc_a1.id), fp, tenant_id=tenant_a, approval_id=once_approval_id, reason=req_reason,
    )
    all_three_sorted = tuple(sorted((str(doc_a1.id), str(doc_a2.id), str(doc_a3.id))))
    result = stack.purger.execute_incineration(
        str(doc_a1.id), valid_appr, tenant_id=tenant_a, owner_id="owner-1",
        expected_content_fingerprint=fp,
        expected_sibling_document_ids=tuple(reversed(all_three_sorted)),
        expected_reason=req_reason,
        now=burn_now,
    )
    assert result.tenant_id == tenant_a
    assert result.document_id == str(doc_a1.id)
    assert result.content_fingerprint == fp
    assert result.sibling_document_ids == all_three_sorted
    assert result.incinerated_document_ids == all_three_sorted
    assert len(result.ledger_event_ids) == 3
    assert result.body_deleted is True
    assert result.bodies_deleted_count == 3
    assert result.remaining_bodies_count == 0
    assert result.room2_document_deleted is True
    assert result.room2_documents_deleted_count == 3
    assert result.room2_chunks_deleted >= 3

    # Verify Room 1 events, 0 remaining bodies, Room 2 deleted, pending cleared, tenant B untouched.
    incin_events = [
        e for e in stack.ledger.list_events(tenant_a)
        if e.kind is dom.LedgerEventKind.INCINERATED and e.content_fingerprint == fp
    ]
    assert len(incin_events) == 3
    assert tuple(sorted(e.document_id for e in incin_events)) == all_three_sorted
    assert all(e.approval_id == once_approval_id and e.body_ref is None and e.reason == req_reason for e in incin_events)
    assert _count_bodies_for_fingerprint(stack, tenant_a, fp) == 0
    for burned_doc in (doc_a1, doc_a2, doc_a3):
        assert stack.repo.get_document(burned_doc.id) is None
        assert _chunk_count(stack, burned_doc.id) == 0
    assert all(item.document_id != str(doc_a1.id) for item in stack.purger.list_incinerations(tenant_a))

    # Tenant B is 100% intact.
    assert _count_bodies_for_fingerprint(stack, tenant_b, fp) == 1
    assert _room2_snapshot(stack, tenant_b) == snap_b_pre
    assert stack.repo.get_document(doc_b1.id) is not None

    # 4) Single-use approval_id cannot be reused for doc_other.
    events_before_replay = stack.ledger.list_events(tenant_a)
    replay_appr = _make_incineration_approval(
        str(doc_other.id), fp_other, tenant_id=tenant_a, approval_id=once_approval_id, reason="other burn",
    )
    with pytest.raises(dom.MetabolismForbiddenTransition):
        stack.purger.execute_incineration(
            str(doc_other.id), replay_appr, tenant_id=tenant_a, owner_id="owner-1",
            expected_content_fingerprint=fp_other,
            expected_sibling_document_ids=(str(doc_other.id),),
            expected_reason="other burn",
            now=burn_now + timedelta(minutes=1),
        )
    assert stack.ledger.list_events(tenant_a) == events_before_replay
    assert stack.repo.get_document(doc_other.id) is not None


def test_execute_incineration_cleans_up_residual_siblings_of_already_incinerated_fingerprint(backend, request):
    stack = _open_stack(backend, request, mode=MetabolismMode.PROPOSE)
    tenant_id = _fresh_tenant("residual")
    shared_text = "delta_legacy_partial_burn_residual_sibling_pr5"
    req_reason = "legacy primary burned"

    doc_primary, fp = _ingest_and_record(
        stack, tenant_id=tenant_id, title="Legacy Primary", content=shared_text, occurred_at=NOW - 60 * DAY,
    )
    doc_sibling, _ = _ingest_and_record(
        stack, tenant_id=tenant_id, title="Legacy Residual Sibling", content=shared_text, occurred_at=NOW - 58 * DAY,
    )
    _demote_doc(stack, doc_primary, fp, now=NOW - 50 * DAY)

    # Simulate legacy pre-PR-5 state: primary requested >30d ago and was incinerated alone,
    # leaving doc_sibling's body in knowledge_bodies and row in Room 2.
    last_seq = max(e.sequence for e in stack.ledger.list_events(tenant_id))
    primary_access = dom.access_of(doc_primary)
    stack.ledger.append_event(dom.LedgerEvent(
        event_id=f"legacy-req-{uuid4().hex[:8]}",
        sequence=last_seq + 1,
        kind=dom.LedgerEventKind.INCINERATION_REQUESTED,
        document_id=str(doc_primary.id),
        content_fingerprint=fp,
        body_ref=dom.body_ref_of(doc_primary, fp),
        knowledge_kind=dom.KnowledgeKind.EPHEMERAL,
        access=primary_access,
        occurred_at=NOW - 35 * DAY,
        reason=req_reason,
    ))
    stack.ledger.append_event(dom.LedgerEvent(
        event_id=f"legacy-burn-{uuid4().hex[:8]}",
        sequence=last_seq + 2,
        kind=dom.LedgerEventKind.INCINERATED,
        document_id=str(doc_primary.id),
        content_fingerprint=fp,
        body_ref=None,
        knowledge_kind=dom.KnowledgeKind.EPHEMERAL,
        access=primary_access,
        occurred_at=NOW - 5 * DAY,
        approval_id="legacy-approval-id",
        reason=req_reason,
    ))
    assert stack.ledger.delete_body(tenant_id, str(doc_primary.id), fp) is True
    if stack.backend == "memory":
        stack.repo._docs.pop(doc_primary.id, None)
        for cid in [k for k, v in stack.repo._chunks.items() if v.document_id == doc_primary.id]:
            del stack.repo._chunks[cid]
    else:
        stack.admin.execute("DELETE FROM public.document_chunks WHERE document_id = %s", (doc_primary.id,))
        stack.admin.execute("DELETE FROM public.documents WHERE id = %s", (doc_primary.id,))
    assert _count_bodies_for_fingerprint(stack, tenant_id, fp) == 1

    # 1) While residual sibling is still ACTIVE -> cleanup MUST be refused with 0 writes.
    events_active = stack.ledger.list_events(tenant_id)
    with pytest.raises(dom.MetabolismForbiddenTransition):
        stack.purger.execute_incineration(
            str(doc_primary.id),
            _make_incineration_approval(str(doc_primary.id), fp, tenant_id=tenant_id, reason=req_reason),
            tenant_id=tenant_id, owner_id="owner-1",
            expected_content_fingerprint=fp,
            expected_sibling_document_ids=(str(doc_primary.id), str(doc_sibling.id)),
            expected_reason=req_reason,
            now=NOW,
        )
    assert stack.ledger.list_events(tenant_id) == events_active
    assert _count_bodies_for_fingerprint(stack, tenant_id, fp) == 1

    # 2) Retire residual sibling, then verify primary grace period is STILL enforced (sub-30d -> refused, 0 writes).
    archived_sib = stack.svc.patch_document(doc_sibling.id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
    last_seq = max(e.sequence for e in stack.ledger.list_events(tenant_id))
    stack.ledger.append_event(dom.LedgerEvent(
        event_id=f"retire-sib-{uuid4().hex[:8]}",
        sequence=last_seq + 1,
        kind=dom.LedgerEventKind.RECORDED,
        document_id=str(archived_sib.id),
        content_fingerprint=fp,
        body_ref=None,
        knowledge_kind=dom.KnowledgeKind.EPHEMERAL,
        access=dom.access_of(archived_sib),
        occurred_at=NOW - 2 * DAY,
        target_status=dom.Room2Status.COLD_ARCHIVE,
        reason="retired:archived",
    ))

    early_now = NOW - 10 * DAY  # only 25 days after primary's INCINERATION_REQUESTED (NOW - 35d)
    events_pre_grace = stack.ledger.list_events(tenant_id)
    with pytest.raises(dom.MetabolismForbiddenTransition):
        stack.purger.execute_incineration(
            str(doc_primary.id),
            _make_incineration_approval(
                str(doc_primary.id), fp, tenant_id=tenant_id, reason=req_reason,
                approved_at=early_now - timedelta(minutes=5), expires_at=early_now + HOUR,
            ),
            tenant_id=tenant_id, owner_id="owner-1",
            expected_content_fingerprint=fp,
            expected_sibling_document_ids=(str(doc_primary.id), str(doc_sibling.id)),
            expected_reason=req_reason,
            now=early_now,
        )
    assert stack.ledger.list_events(tenant_id) == events_pre_grace
    assert _count_bodies_for_fingerprint(stack, tenant_id, fp) == 1

    # 3) After primary's 30-day grace elapses -> fresh approval cleans up remaining sibling to 0 bodies!
    cleanup_appr = _make_incineration_approval(str(doc_primary.id), fp, tenant_id=tenant_id, reason=req_reason)
    cleaned = stack.purger.execute_incineration(
        str(doc_primary.id), cleanup_appr, tenant_id=tenant_id, owner_id="owner-1",
        expected_content_fingerprint=fp,
        expected_sibling_document_ids=(str(doc_primary.id), str(doc_sibling.id)),
        expected_reason=req_reason,
        now=NOW,
    )
    assert cleaned.remaining_bodies_count == 0
    assert cleaned.bodies_deleted_count == 1
    assert cleaned.incinerated_document_ids == (str(doc_sibling.id),)
    assert set(cleaned.sibling_document_ids) == {str(doc_primary.id), str(doc_sibling.id)}
    assert _count_bodies_for_fingerprint(stack, tenant_id, fp) == 0
    assert stack.repo.get_document(doc_sibling.id) is None
    assert _chunk_count(stack, doc_sibling.id) == 0

    # Primary's original INCINERATED event was not duplicated; sibling got 1 INCINERATED event with cleanup_appr.
    incin_events = [
        e for e in stack.ledger.list_events(tenant_id)
        if e.kind is dom.LedgerEventKind.INCINERATED and e.content_fingerprint == fp
    ]
    assert len(incin_events) == 2
    assert {e.document_id for e in incin_events} == {str(doc_primary.id), str(doc_sibling.id)}

    # 4) Now that 0 residual siblings remain, calling execute_incineration again is refused (content_incinerated).
    with pytest.raises(dom.MetabolismForbiddenTransition):
        stack.purger.execute_incineration(
            str(doc_primary.id),
            _make_incineration_approval(str(doc_primary.id), fp, tenant_id=tenant_id, reason=req_reason),
            tenant_id=tenant_id, owner_id="owner-1",
            now=NOW + timedelta(minutes=5),
        )


def test_execute_incineration_rolls_back_atomically_on_mid_flight_sibling_or_body_failure(backend, request, monkeypatch):
    stack = _open_stack(backend, request, mode=MetabolismMode.PROPOSE)
    tenant_id = _fresh_tenant("rollback")
    shared_text = "epsilon_atomic_rollback_siblings_pr5"
    req_reason = "atomic sibling burn"

    doc_a, fp = _ingest_and_record(
        stack, tenant_id=tenant_id, title="Sib A", content=shared_text, occurred_at=NOW - 60 * DAY,
    )
    doc_b, _ = _ingest_and_record(
        stack, tenant_id=tenant_id, title="Sib B", content=shared_text, occurred_at=NOW - 59 * DAY,
    )
    _demote_doc(stack, doc_a, fp, now=NOW - 45 * DAY)
    _retire_doc(stack, doc_b, shared_text, now=NOW - 44 * DAY)
    stack.purger.request_incineration(str(doc_a.id), tenant_id=tenant_id, reason=req_reason, now=NOW - 35 * DAY)

    events_before = stack.ledger.list_events(tenant_id)
    snap_before = _room2_snapshot(stack, tenant_id)
    assert _count_bodies_for_fingerprint(stack, tenant_id, fp) == 2

    apply_rows_cls = apply_mod._MemoryRows if backend == "memory" else apply_mod._PostgresRows
    ledger_rows_cls = ledger_mod._MemoryRows if backend == "memory" else ledger_mod._PostgresRows

    # Case 1: Mid-flight failure on the 2nd sibling's Room 2 removal -> 100% rollback!
    orig_remove_doc = apply_rows_cls.remove_document
    doc_calls = {"n": 0}

    def _fail_second_doc(self, document_id):
        doc_calls["n"] += 1
        if doc_calls["n"] == 2:
            raise RuntimeError("injected mid-sibling Room 2 failure")
        return orig_remove_doc(self, document_id)

    with monkeypatch.context() as patch:
        patch.setattr(apply_rows_cls, "remove_document", _fail_second_doc)
        with pytest.raises(RuntimeError, match="injected mid-sibling Room 2 failure"):
            stack.purger.execute_incineration(
                str(doc_a.id),
                _make_incineration_approval(str(doc_a.id), fp, tenant_id=tenant_id, reason=req_reason),
                tenant_id=tenant_id, owner_id="owner-1",
                expected_content_fingerprint=fp,
                expected_sibling_document_ids=(str(doc_a.id), str(doc_b.id)),
                expected_reason=req_reason,
                now=NOW,
            )
    assert doc_calls["n"] == 2
    assert stack.ledger.list_events(tenant_id) == events_before
    assert _count_bodies_for_fingerprint(stack, tenant_id, fp) == 2
    assert _room2_snapshot(stack, tenant_id) == snap_before

    # Case 2: Residual body remains after body deletion (2nd remove_body returns False without deleting) -> 100% rollback!
    orig_remove_body = ledger_rows_cls.remove_body
    body_calls = {"n": 0}

    def _skip_second_body(self, document_id, content_fingerprint):
        body_calls["n"] += 1
        if body_calls["n"] == 2:
            return False
        return orig_remove_body(self, document_id, content_fingerprint)

    with monkeypatch.context() as patch:
        patch.setattr(ledger_rows_cls, "remove_body", _skip_second_body)
        with pytest.raises(RuntimeError):
            stack.purger.execute_incineration(
                str(doc_a.id),
                _make_incineration_approval(str(doc_a.id), fp, tenant_id=tenant_id, reason=req_reason),
                tenant_id=tenant_id, owner_id="owner-1",
                expected_content_fingerprint=fp,
                expected_sibling_document_ids=(str(doc_a.id), str(doc_b.id)),
                expected_reason=req_reason,
                now=NOW,
            )
    assert body_calls["n"] >= 2
    assert stack.ledger.list_events(tenant_id) == events_before
    assert _count_bodies_for_fingerprint(stack, tenant_id, fp) == 2
    assert _room2_snapshot(stack, tenant_id) == snap_before

    # Case 3: Without injected failures, clean burn succeeds completely.
    done = stack.purger.execute_incineration(
        str(doc_a.id),
        _make_incineration_approval(str(doc_a.id), fp, tenant_id=tenant_id, reason=req_reason),
        tenant_id=tenant_id, owner_id="owner-1",
        expected_content_fingerprint=fp,
        expected_sibling_document_ids=(str(doc_a.id), str(doc_b.id)),
        expected_reason=req_reason,
        now=NOW,
    )
    assert done.remaining_bodies_count == 0
    assert _count_bodies_for_fingerprint(stack, tenant_id, fp) == 0
    assert stack.repo.get_document(doc_a.id) is None and stack.repo.get_document(doc_b.id) is None


# ---------------------------------------------------------------------------
# 2. HTTP API (`src/knowgate/metabolism/web.py`, `src/knowgate/api/app.py`)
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
def test_http_incineration_routes_return_404_fail_closed_when_off_or_prerequisites_missing(no_database, changes):
    closed = _build_inbox_app(**changes)
    doc_id = str(uuid4())
    for email in (OWNER, None):
        for method, path, body in (
            ("GET", INCINERATIONS_PATH, None),
            ("GET", TOMBSTONES_PATH, None),
            ("POST", _request_path(doc_id), {"reason": "test"}),
            ("POST", _execute_path(doc_id), {
                "expected_content_fingerprint": "sha256:" + "a" * 64,
                "expected_sibling_document_ids": [doc_id],
                "reason": "test",
            }),
        ):
            resp = closed.send(method, path, body=body, email=email)
            assert resp.status_code == 404, (changes, email, method, path, resp.status_code)
    assert no_database == []

    # Direct registration with purger=None must also leave all 4 routes unregistered (404).
    tenant_id = _fresh_tenant("no-purger")
    repo = InMemoryKnowledgeRepository()
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    applier = InMemoryMetabolismApplier(repo, ledger, mode=MetabolismMode.PROPOSE)
    box = _build_memory_web_app(tenant_id, applier=applier, purger=None)
    for method, path in (
        ("GET", INCINERATIONS_PATH),
        ("GET", TOMBSTONES_PATH),
        ("POST", _request_path(doc_id)),
        ("POST", _execute_path(doc_id)),
    ):
        assert box.send(method, path, body={}).status_code == 404, (method, path)


def test_http_incineration_routes_enforce_owner_session_reject_tokens_csrf_and_strict_body(no_database):
    opened = _build_inbox_app(metabolism_mode="propose")
    other_tenant_session = make_service(tenant_id="other-tenant")[0].open_manage_session(OWNER).session
    doc_id = str(uuid4())
    valid_fp = "sha256:" + "a" * 64
    req_body = {"reason": "outdated"}
    exec_body = {
        "expected_content_fingerprint": valid_fp,
        "expected_sibling_document_ids": [doc_id],
        "reason": "outdated",
    }

    all_endpoints = (
        ("GET", INCINERATIONS_PATH, None),
        ("GET", TOMBSTONES_PATH, None),
        ("POST", _request_path(doc_id), req_body),
        ("POST", _execute_path(doc_id), exec_body),
    )

    # 1) Unauthenticated -> 401 on all 4 endpoints.
    for method, path, body in all_endpoints:
        assert opened.send(method, path, body=body, email=None).status_code == 401, (method, path)

    # 2) Static API Bearer token, mobile token, cross-tenant session -> 401/403 on all 4 endpoints.
    for bearer_val in (AGENT_GRANT, other_tenant_session, "kgmobile_" + "a" * 43):
        for method, path, body in all_endpoints:
            resp = opened.send(method, path, body=body, email=None, headers={"Authorization": f"Bearer {bearer_val}"})
            assert resp.status_code in (401, 403), (bearer_val[:12], method, path, resp.status_code)

    # 3) Non-owner email session or wrong owner tenant -> 403 on all 4 endpoints.
    wrong_tenant = _build_inbox_app(metabolism_mode="propose", approval_owner_tenant="elsewhere")
    for method, path, body in all_endpoints:
        assert opened.send(method, path, body=body, email=COLLEAGUE).status_code == 403, (method, path)
        assert wrong_tenant.send(method, path, body=body, email=OWNER).status_code == 403, (method, path)

    # 4) Cross-site CSRF & Content-Type guards on both POST endpoints.
    post_endpoints = ((_request_path(doc_id), req_body), (_execute_path(doc_id), exec_body))
    for path, body in post_endpoints:
        for headers, expected in (
            ({"Origin": "https://evil.example"}, 403),
            ({"Origin": "null"}, 403),
            ({"Origin": URL + ".evil.example"}, 403),
            ({"Sec-Fetch-Site": "cross-site"}, 403),
            ({"Sec-Fetch-Site": "same-site"}, 403),
            ({"Referer": "https://evil.example/attack"}, 403),
            ({"Content-Type": "text/plain"}, 415),
        ):
            resp = opened.send("POST", path, body=body, headers=headers)
            assert resp.status_code == expected, (path, headers, resp.status_code)

        # Repeated Origin / Referer headers and forged Host -> 403.
        session_hdr = ("Authorization", f"Bearer {opened.auth.open_manage_session(OWNER).session}")
        for raw_headers in (
            [("Origin", URL), ("Origin", "https://evil.example")],
            [("Referer", URL + "/ok"), ("Referer", "https://evil.example/attack")],
            [("Referer", URL + "/ok"), ("Referer", URL + "/ok")],
            [("Host", "evil.example"), ("Referer", "https://evil.example/attack")],
        ):
            resp = opened.client.post(path, json=body, headers=[session_hdr, *raw_headers])
            assert resp.status_code == 403, (path, raw_headers, resp.status_code)

        # Browser cookie without X-KnowGate-Browser header -> 403.
        browser_session = opened.auth.open_browser_session(opened.auth.open_manage_session(OWNER), None)
        opened.client.cookies.set(BROWSER_SESSION_COOKIE, browser_session.session)
        assert opened.send("POST", path, body=body, email=None).status_code == 403, path
        opened.client.cookies.clear()

    # 5) Strict input validation (extra="forbid", strict=True) rejects server-decided fields with 422 (0 DB calls).
    for bad_req in (
        {},
        {"reason": ""},
        {"reason": "   "},
        {"reason": 123},
        {"reason": "ok", "tenant_id": "other-tenant"},
        {"reason": "ok", "owner_id": COLLEAGUE},
        {"reason": "ok", "actor": COLLEAGUE},
        {"reason": "ok", "approval_id": "forged"},
        {"reason": "ok", "now": NOW.isoformat()},
        {"reason": "ok", "document_id": doc_id},
        "not-an-object",
    ):
        resp = opened.send("POST", _request_path(doc_id), body=bad_req)
        assert resp.status_code == 422, (bad_req, resp.status_code)

    for bad_exec in (
        {},
        {"expected_content_fingerprint": valid_fp, "reason": "ok"},
        {"expected_sibling_document_ids": [doc_id], "reason": "ok"},
        {"expected_content_fingerprint": valid_fp, "expected_sibling_document_ids": [doc_id]},
        {"expected_content_fingerprint": "not-a-sha256", "expected_sibling_document_ids": [doc_id], "reason": "ok"},
        {"expected_content_fingerprint": valid_fp, "expected_sibling_document_ids": [], "reason": "ok"},
        {"expected_content_fingerprint": valid_fp, "expected_sibling_document_ids": [doc_id, doc_id], "reason": "ok"},
        {"expected_content_fingerprint": valid_fp, "expected_sibling_document_ids": [doc_id], "reason": "   "},
        {**exec_body, "approval_id": "forged-appr"},
        {**exec_body, "tenant_id": "other-tenant"},
        {**exec_body, "owner_id": COLLEAGUE},
        {**exec_body, "actor": COLLEAGUE},
        {**exec_body, "now": NOW.isoformat()},
        {**exec_body, "approved_at": NOW.isoformat()},
        {**exec_body, "expires_at": (NOW + HOUR).isoformat()},
        {**exec_body, "document_id": doc_id},
        "not-an-object",
    ):
        resp = opened.send("POST", _execute_path(doc_id), body=bad_exec)
        assert resp.status_code == 422, (bad_exec, resp.status_code)

    assert no_database == []


def test_http_incineration_observe_and_propose_lifecycle_cas_and_no_raw_content():
    tenant_id = _fresh_tenant("web-life")
    embedder = DeterministicEmbeddingAdapter()
    connector = MarkdownFileConnector()
    freshness = GitHashFreshnessAdapter()

    # --- A) OBSERVE mode: GET endpoints 200 (no-store), POST endpoints 409 (observe_only, 0 writes) ---
    obs_repo = InMemoryKnowledgeRepository()
    obs_ledger = InMemoryMetabolismLedger(mode=MetabolismMode.OBSERVE)
    obs_applier = InMemoryMetabolismApplier(obs_repo, obs_ledger, mode=MetabolismMode.OBSERVE, connector=connector, embedder=embedder)
    obs_purger = InMemoryMetabolismPurger(obs_repo, obs_ledger, mode=MetabolismMode.OBSERVE)
    obs_box = _build_memory_web_app(tenant_id, applier=obs_applier, purger=obs_purger)

    for get_path, key in ((INCINERATIONS_PATH, "incinerations"), (TOMBSTONES_PATH, "tombstones")):
        resp = obs_box.send("GET", get_path)
        assert resp.status_code == 200, (get_path, resp.status_code)
        assert resp.headers.get("cache-control") == "no-store"
        data = resp.json()
        assert data["mode"] == "observe" and data[key] == []

    dummy_id = str(uuid4())
    for post_path, body in (
        (_request_path(dummy_id), {"reason": "observe blocked"}),
        (_execute_path(dummy_id), {
            "expected_content_fingerprint": "sha256:" + "a" * 64,
            "expected_sibling_document_ids": [dummy_id],
            "reason": "observe blocked",
        }),
    ):
        resp = obs_box.send("POST", post_path, body=body)
        assert resp.status_code == 409, (post_path, resp.status_code)
        assert "observe_only" in resp.json().get("reasons", [])

    # --- B) PROPOSE mode: full request -> list -> 409 guards -> execute -> tombstones ---
    repo = InMemoryKnowledgeRepository()
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    svc = KnowledgeService(repo, connector, embedder, freshness)
    applier = InMemoryMetabolismApplier(repo, ledger, mode=MetabolismMode.PROPOSE, connector=connector, embedder=embedder)
    purger = InMemoryMetabolismPurger(repo, ledger, mode=MetabolismMode.PROPOSE)
    stack = SimpleNamespace(backend="memory", repo=repo, svc=svc, ledger=ledger, applier=applier, purger=purger)
    box = _build_memory_web_app(tenant_id, applier=applier, purger=purger)

    # Pair 1: active sibling blocks request (409, 0 writes)
    blocked_text = "web_pr5_blocked_active_sibling_canary"
    doc_b1, fp_b = _ingest_and_record(stack, tenant_id=tenant_id, title="B1", content=blocked_text)
    _ingest_and_record(stack, tenant_id=tenant_id, title="B2 Active", content=blocked_text)
    _demote_doc(stack, doc_b1, fp_b, owner_id=OWNER)
    events_before_blocked = ledger.list_events(tenant_id)

    resp_blocked = box.send("POST", _request_path(doc_b1.id), body={"reason": "should fail"})
    assert resp_blocked.status_code == 409
    assert ledger.list_events(tenant_id) == events_before_blocked

    # Pair 2: non-active siblings -> HTTP request succeeds (200/201), GET /incinerations shows it, immediate execute 409.
    fresh_text = "web_pr5_fresh_grace_canary_never_expose"
    doc_f1, fp_f = _ingest_and_record(stack, tenant_id=tenant_id, title="F1", content=fresh_text)
    doc_f2, _ = _ingest_and_record(stack, tenant_id=tenant_id, title="F2", content=fresh_text)
    _demote_doc(stack, doc_f1, fp_f, owner_id=OWNER)
    _retire_doc(stack, doc_f2, fresh_text)

    req_resp = box.send(
        "POST", _request_path(doc_f1.id), body={"reason": "fresh grace reason"},
        headers={"Referer": URL + "/metabolism"},
    )
    assert req_resp.status_code in (200, 201)
    assert req_resp.headers.get("cache-control") == "no-store"
    req_json = req_resp.json()
    assert req_json["document_id"] == str(doc_f1.id)
    assert req_json["content_fingerprint"] == fp_f
    assert sorted(req_json["sibling_document_ids"]) == sorted([str(doc_f1.id), str(doc_f2.id)])
    assert req_json["room3_status"] == "grace_pending"
    _assert_scope_notice(req_json["scope_notice"])
    assert fresh_text not in req_resp.text and "raw_content" not in req_json

    # GET /incinerations shows pending request with zero raw content.
    listed = box.send("GET", INCINERATIONS_PATH)
    assert listed.status_code == 200 and listed.headers.get("cache-control") == "no-store"
    assert fresh_text not in listed.text and "raw_content" not in listed.text
    listed_ids = {item["document_id"]: item for item in listed.json()["incinerations"]}
    assert str(doc_f1.id) in listed_ids
    assert sorted(listed_ids[str(doc_f1.id)]["sibling_document_ids"]) == sorted([str(doc_f1.id), str(doc_f2.id)])

    # Immediate execute before 30-day grace -> 409, 0 writes.
    early_exec = box.send("POST", _execute_path(doc_f1.id), body={
        "expected_content_fingerprint": fp_f,
        "expected_sibling_document_ids": [str(doc_f1.id), str(doc_f2.id)],
        "reason": "fresh grace reason",
    })
    assert early_exec.status_code == 409
    assert _count_bodies_for_fingerprint(stack, tenant_id, fp_f) == 2

    # Unrequested document -> 409, 0 writes.
    unreq_text = "web_pr5_unrequested_doc_canary"
    doc_unreq, fp_unreq = _ingest_and_record(stack, tenant_id=tenant_id, title="Unreq", content=unreq_text)
    _demote_doc(stack, doc_unreq, fp_unreq, owner_id=OWNER)
    assert box.send("POST", _execute_path(doc_unreq.id), body={
        "expected_content_fingerprint": fp_unreq,
        "expected_sibling_document_ids": [str(doc_unreq.id)],
        "reason": "never requested",
    }).status_code == 409

    # Pair 3: grace started 31 days ago (real wall UTC) -> test CAS 409s then valid 200 burn + GET /tombstones!
    wall_now = datetime.now(UTC)
    aged_text = "web_pr5_aged_burn_canary_never_expose"
    aged_reason = "aged duplicate confirmed"
    doc_m1, fp_m = _ingest_and_record(
        stack, tenant_id=tenant_id, title="M1", content=aged_text, occurred_at=wall_now - 60 * DAY,
    )
    doc_m2, _ = _ingest_and_record(
        stack, tenant_id=tenant_id, title="M2", content=aged_text, occurred_at=wall_now - 59 * DAY,
    )
    _demote_doc(stack, doc_m1, fp_m, owner_id=OWNER, now=wall_now - 45 * DAY)
    _retire_doc(stack, doc_m2, aged_text, now=wall_now - 44 * DAY)
    purger.request_incineration(str(doc_m1.id), tenant_id=tenant_id, reason=aged_reason, now=wall_now - 31 * DAY)

    # CAS mismatch checks -> 409, 0 writes.
    for bad_cas in (
        {"expected_content_fingerprint": fp_f, "expected_sibling_document_ids": [str(doc_m1.id), str(doc_m2.id)], "reason": aged_reason},
        {"expected_content_fingerprint": fp_m, "expected_sibling_document_ids": [str(doc_m1.id)], "reason": aged_reason},
        {"expected_content_fingerprint": fp_m, "expected_sibling_document_ids": [str(doc_m1.id), str(doc_m2.id)], "reason": "wrong reason"},
    ):
        assert box.send("POST", _execute_path(doc_m1.id), body=bad_cas).status_code == 409, bad_cas
    assert _count_bodies_for_fingerprint(stack, tenant_id, fp_m) == 2

    # Exact CAS (with reversed sibling list) -> 200, 0 remaining bodies, Room 2 removed, tombstones listed!
    burned_resp = box.send("POST", _execute_path(doc_m1.id), body={
        "expected_content_fingerprint": fp_m,
        "expected_sibling_document_ids": [str(doc_m2.id), str(doc_m1.id)],
        "reason": aged_reason,
    })
    assert burned_resp.status_code == 200
    assert burned_resp.headers.get("cache-control") == "no-store"
    assert aged_text not in burned_resp.text and "raw_content" not in burned_resp.text
    burned_json = burned_resp.json()
    assert burned_json["remaining_bodies_count"] == 0
    assert burned_json["bodies_deleted_count"] == 2
    assert burned_json["room2_documents_deleted_count"] == 2
    assert sorted(burned_json["sibling_document_ids"]) == sorted([str(doc_m1.id), str(doc_m2.id)])
    assert _count_bodies_for_fingerprint(stack, tenant_id, fp_m) == 0
    assert repo.get_document(doc_m1.id) is None and repo.get_document(doc_m2.id) is None

    # GET /tombstones shows both burned siblings with zero raw text.
    tombs_resp = box.send("GET", TOMBSTONES_PATH)
    assert tombs_resp.status_code == 200 and tombs_resp.headers.get("cache-control") == "no-store"
    assert aged_text not in tombs_resp.text and "raw_content" not in tombs_resp.text
    tombs = tombs_resp.json()["tombstones"]
    assert {t["document_id"] for t in tombs} == {str(doc_m1.id), str(doc_m2.id)}
    assert all(t["content_fingerprint"] == fp_m and t["reason"] == aged_reason and t["incinerated_at"] for t in tombs)

    # M1 is no longer pending in GET /incinerations; re-executing M1 -> 409.
    after_listed = {item["document_id"] for item in box.send("GET", INCINERATIONS_PATH).json()["incinerations"]}
    assert str(doc_m1.id) not in after_listed and str(doc_f1.id) in after_listed
    assert box.send("POST", _execute_path(doc_m1.id), body={
        "expected_content_fingerprint": fp_m,
        "expected_sibling_document_ids": [str(doc_m1.id), str(doc_m2.id)],
        "reason": aged_reason,
    }).status_code == 409


def test_http_incineration_routes_run_off_event_loop_via_run_in_threadpool():
    tenant_id = _fresh_tenant("web-thread")
    repo = InMemoryKnowledgeRepository()
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    applier = InMemoryMetabolismApplier(repo, ledger, mode=MetabolismMode.PROPOSE)
    doc_id = str(uuid4())
    fp = dom.fingerprint_content("threadpool_spy_pr5")
    seen: list[tuple[str, int, str | None]] = []

    class _ThreadSpyPurger:
        @property
        def mode(self) -> MetabolismMode:
            return MetabolismMode.PROPOSE

        def list_incinerations(self, tid: str):
            seen.append(("list_incinerations", threading.get_ident(), None))
            return ()

        def list_tombstones(self, tid: str):
            seen.append(("list_tombstones", threading.get_ident(), None))
            return ()

        def request_incineration(self, document_id: str, **kwargs):
            seen.append(("request_incineration", threading.get_ident(), document_id))
            raise dom.MetabolismForbiddenTransition("document_not_in_ledger")

        def execute_incineration(self, document_id: str, approval, **kwargs):
            seen.append(("execute_incineration", threading.get_ident(), document_id))
            raise dom.MetabolismForbiddenTransition("document_not_in_ledger")

    auth, *_ = make_service(tenant_id=tenant_id)
    app = FastAPI()
    web_mod.register_metabolism_routes(
        app, auth=auth, applier=applier, purger=_ThreadSpyPurger(),
        owner=(tenant_id, OWNER), public_url=URL,
    )
    session_hdr = {"Authorization": f"Bearer {auth.open_manage_session(OWNER).session}"}

    async def _call_all() -> tuple[int, list[int]]:
        loop_tid = threading.get_ident()
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=URL) as client:
            statuses = [
                (await client.get(INCINERATIONS_PATH, headers=session_hdr)).status_code,
                (await client.get(TOMBSTONES_PATH, headers=session_hdr)).status_code,
                (await client.post(_request_path(doc_id), json={"reason": "spy"}, headers=session_hdr)).status_code,
                (await client.post(
                    _execute_path(doc_id),
                    json={"expected_content_fingerprint": fp, "expected_sibling_document_ids": [doc_id], "reason": "spy"},
                    headers=session_hdr,
                )).status_code,
            ]
            return loop_tid, statuses

    loop_tid, statuses = asyncio.run(_call_all())
    assert statuses == [200, 200, 409, 409]
    assert [name for name, _, _ in seen] == [
        "list_incinerations", "list_tombstones", "request_incineration", "execute_incineration",
    ]
    assert all(tid != loop_tid for _, tid, _ in seen), f"DB work blocked asyncio event loop: {seen}"
    assert seen[2][2] == doc_id and seen[3][2] == doc_id, f"guarded() must forward document_id path param: {seen}"


# ---------------------------------------------------------------------------
# 3. CLI Read-Only `tombstones` & Negative Incineration CLI Contract (`cli.py`)
# ---------------------------------------------------------------------------


def test_cli_metabolism_tombstones_fail_closed_and_read_only_with_sanitized_errors(monkeypatch, capsys):
    def _forbid_db(*args, **kwargs):
        raise AssertionError("DB must never be touched when tombstones is off or non-postgres")

    # 1) off mode -> exit 2, 0 DB connects.
    with monkeypatch.context() as patch:
        patch.setattr(PostgresKnowledgeRepository, "_connect", _forbid_db)
        patch.setattr(PostgresKnowledgeRepository, "open", _forbid_db)
        patch.setattr(cli_mod, "PostgresKnowledgeRepository", _forbid_db)

        cfg_off = _settings(knowgate_storage_backend="postgres", metabolism_mode="off")
        assert cli_mod.main(["metabolism", "tombstones"], cfg_off) == 2
        capsys.readouterr()

        # 2) non-Postgres -> exit 2, 0 DB connects.
        cfg_mem = _settings(knowgate_storage_backend="memory", metabolism_mode="propose")
        assert cli_mod.main(["metabolism", "tombstones"], cfg_mem) == 2
        capsys.readouterr()

    # 3) observe & propose + Postgres -> exit 0, outputs tombstones without raw content.
    repo = _ContextInMemoryRepo()
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    embedder = DeterministicEmbeddingAdapter()
    connector = MarkdownFileConnector()
    svc = KnowledgeService(repo, connector, embedder, GitHashFreshnessAdapter())
    applier = InMemoryMetabolismApplier(repo, ledger, mode=MetabolismMode.PROPOSE, connector=connector, embedder=embedder)
    purger = InMemoryMetabolismPurger(repo, ledger, mode=MetabolismMode.PROPOSE)
    stack = SimpleNamespace(backend="memory", repo=repo, svc=svc, ledger=ledger, applier=applier, purger=purger)

    tenant_id = _fresh_tenant("cli-tomb")
    raw_canary = "CLI_TOMBSTONE_RAW_BODY_CANARY_PR5_PRIVATE"
    doc, fp = _ingest_and_record(stack, tenant_id=tenant_id, title="Burned CLI Doc", content=raw_canary)
    _demote_doc(stack, doc, fp)
    purger.request_incineration(str(doc.id), tenant_id=tenant_id, reason="cli tombstone test", now=NOW - 31 * DAY)
    purger.execute_incineration(
        str(doc.id),
        _make_incineration_approval(str(doc.id), fp, tenant_id=tenant_id, reason="cli tombstone test"),
        tenant_id=tenant_id, owner_id="owner-1",
        expected_content_fingerprint=fp,
        expected_sibling_document_ids=(str(doc.id),),
        expected_reason="cli tombstone test",
        now=NOW,
    )

    monkeypatch.setattr(cli_mod, "PostgresKnowledgeRepository", lambda *_, **__: repo)

    for mode_name, flag in (("observe", "--tenant"), ("propose", "--tenant-id")):
        mode_purger = InMemoryMetabolismPurger(repo, ledger, mode=mode_name)
        monkeypatch.setattr(purge_mod, "PostgresMetabolismPurger", lambda *_, _p=mode_purger, **__: _p)
        cfg = _settings(knowgate_storage_backend="postgres", metabolism_mode=mode_name, knowgate_default_tenant=tenant_id)

        assert cli_mod.main(["metabolism", "tombstones", flag, tenant_id, "--json"], cfg) == 0
        out_json_text = capsys.readouterr().out
        assert raw_canary not in out_json_text
        parsed = json.loads(out_json_text)
        assert parsed["mode"] == mode_name
        assert parsed["tenant_id"] == tenant_id
        assert len(parsed["tombstones"]) == 1
        tomb = parsed["tombstones"][0]
        assert tomb["document_id"] == str(doc.id)
        assert tomb["content_fingerprint"] == fp
        assert tomb["reason"] == "cli tombstone test"
        assert tomb["incinerated_at"]

        # Human-readable output also contains fingerprint & reason and zero raw text.
        assert cli_mod.main(["metabolism", "tombstones", flag, tenant_id], cfg) == 0
        plain_text = capsys.readouterr().out
        assert fp in plain_text and "cli tombstone test" in plain_text and raw_canary not in plain_text

    # 4) Sanitized error output (_without_row_values): PG DETAIL and ValidationError secrets never reach stderr.
    canary_val = "sk" + "-proj-" + "pr5clisanitize0123456789abcdef01"
    assert has_any_secret_in_full(canary_val)

    class _ExplodingPurger:
        def __init__(self, exc: Exception) -> None:
            self._exc = exc

        def list_tombstones(self, tenant_id: str):
            raise self._exc

    cfg_prop = _settings(knowgate_storage_backend="postgres", metabolism_mode="propose", knowgate_default_tenant=tenant_id)
    pg_exc = _FakePgError("database read failed", f"Key (raw_content)=({raw_canary} {canary_val}) denied")
    monkeypatch.setattr(purge_mod, "PostgresMetabolismPurger", lambda *_, **__: _ExplodingPurger(pg_exc))
    assert cli_mod.main(["metabolism", "tombstones", "--tenant", tenant_id], cfg_prop) == 2
    err_pg = capsys.readouterr().err
    assert "DETAIL" not in err_pg and raw_canary not in err_pg and canary_val not in err_pg
    assert not contains_secret(err_pg) and not has_any_secret_in_full(err_pg)

    with pytest.raises(ValidationError) as val_info:
        _SamplePayloadModel(payload_value=canary_val)  # type: ignore[arg-type]
    monkeypatch.setattr(purge_mod, "PostgresMetabolismPurger", lambda *_, **__: _ExplodingPurger(val_info.value))
    assert cli_mod.main(["metabolism", "tombstones", "--tenant", tenant_id], cfg_prop) == 2
    err_val = capsys.readouterr().err
    assert canary_val not in err_val
    assert not contains_secret(err_val) and not has_any_secret_in_full(err_val)


def test_cli_metabolism_negative_contract_forbids_incineration_subcommands():
    parser = cli_mod._build_parser(_settings(knowgate_storage_backend="postgres", metabolism_mode="propose"))
    top_sub = next(action for action in parser._actions if isinstance(action, argparse._SubParsersAction))
    metabolism_parser = top_sub.choices["metabolism"]
    meta_sub = next(action for action in metabolism_parser._actions if isinstance(action, argparse._SubParsersAction))
    choices = set(meta_sub.choices)

    assert "tombstones" in choices, "knowgate metabolism must expose read-only `tombstones` subcommand"
    forbidden = {"incinerate", "incineration", "incinerations", "purge", "burn", "delete"}
    assert choices.isdisjoint(forbidden), f"CLI must NEVER expose incineration commands: {choices & forbidden}"

    for bad_cmd in ("incinerate", "incineration", "purge"):
        with pytest.raises(SystemExit) as exc_info:
            parser.parse_args(["metabolism", bad_cmd])
        assert exc_info.value.code == 2


# ---------------------------------------------------------------------------
# 4. Live Docker PG16 Forced RLS End-to-End Integration (`knowgate_app`)
# ---------------------------------------------------------------------------


def test_pg16_forced_rls_incineration_sibling_http_cli_isolation_and_guc_non_leak(pg_048, capsys):
    # Verify non-privileged app role (Forced RLS active).
    with psycopg.connect(pg_048.dsn) as conn:
        role = conn.execute("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user").fetchone()
        assert role == (False,)

    tenant_a, tenant_b = _fresh_tenant("pg-pr5-a"), _fresh_tenant("pg-pr5-b")
    embedder, connector, freshness = DeterministicEmbeddingAdapter(), MarkdownFileConnector(), GitHashFreshnessAdapter()
    svc = KnowledgeService(pg_048.repo, connector, embedder, freshness)
    ledger = PostgresMetabolismLedger(pg_048.repo, mode=MetabolismMode.PROPOSE)
    applier = PostgresMetabolismApplier(pg_048.repo, ledger, mode=MetabolismMode.PROPOSE, connector=connector, embedder=embedder)
    purger = PostgresMetabolismPurger(pg_048.repo, ledger, mode=MetabolismMode.PROPOSE)
    stack = SimpleNamespace(
        backend="postgres", repo=pg_048.repo, admin=pg_048.admin, svc=svc,
        ledger=ledger, applier=applier, purger=purger,
    )

    wall_now = datetime.now(UTC)
    shared_text = "PG16_SHARED_SIBLING_PRIVATE_CANARY_PR5"
    blocked_text = "PG16_ACTIVE_SIBLING_BLOCKED_CANARY_PR5"
    burn_reason = "pg16 confirmed duplicate burn"

    # Tenant A non-active siblings (A1 demoted, A2 retired) + active sibling pair (A3 demoted, A4 active).
    doc_a1, fp_shared = _ingest_and_record(
        stack, tenant_id=tenant_a, title="PG A1", content=shared_text, occurred_at=wall_now - 60 * DAY,
    )
    doc_a2, _ = _ingest_and_record(
        stack, tenant_id=tenant_a, title="PG A2", content=shared_text, occurred_at=wall_now - 59 * DAY,
    )
    _demote_doc(stack, doc_a1, fp_shared, owner_id=OWNER, now=wall_now - 45 * DAY)
    _retire_doc(stack, doc_a2, shared_text, now=wall_now - 44 * DAY)

    doc_a3, fp_blocked = _ingest_and_record(
        stack, tenant_id=tenant_a, title="PG A3", content=blocked_text, occurred_at=wall_now - 60 * DAY,
    )
    doc_a4, _ = _ingest_and_record(
        stack, tenant_id=tenant_a, title="PG A4 Active", content=blocked_text, occurred_at=wall_now - 59 * DAY,
    )
    _demote_doc(stack, doc_a3, fp_blocked, owner_id=OWNER, now=wall_now - 45 * DAY)

    # Tenant B holds an ACTIVE copy of the exact same shared_text (must remain 100% untouched).
    doc_b1, fp_b = _ingest_and_record(
        stack, tenant_id=tenant_b, title="PG B1 Same Content", content=shared_text, occurred_at=wall_now - 60 * DAY,
    )
    assert fp_b == fp_shared
    snap_b_before = _room2_snapshot(stack, tenant_b)

    box = _build_inbox_app(
        pg_048.dsn, tenant_a,
        metabolism_mode="propose",
        knowgate_embed_provider="deterministic",
        knowgate_chat_provider="deterministic",
    )
    try:
        # 1) Active sibling A4 blocks request on A3 -> 409, 0 writes.
        events_pre = ledger.list_events(tenant_a)
        assert box.send("POST", _request_path(doc_a3.id), body={"reason": "blocked"}).status_code == 409
        assert ledger.list_events(tenant_a) == events_pre
        assert pg_048.repo.get_document(doc_a4.id) is not None

        # 2) HTTP request on A1 -> 200/201 with both A1 & A2 siblings, 30d grace, scope_notice, zero raw text.
        req_resp = box.send("POST", _request_path(doc_a1.id), body={"reason": burn_reason})
        assert req_resp.status_code in (200, 201)
        assert shared_text not in req_resp.text and "raw_content" not in req_resp.text
        req_data = req_resp.json()
        assert sorted(req_data["sibling_document_ids"]) == sorted([str(doc_a1.id), str(doc_a2.id)])
        _assert_scope_notice(req_data["scope_notice"])

        # 3) GET /incinerations shows pending A1 with both siblings, zero raw text.
        incin_list = box.send("GET", INCINERATIONS_PATH)
        assert incin_list.status_code == 200 and shared_text not in incin_list.text
        pending_map = {item["document_id"]: item for item in incin_list.json()["incinerations"]}
        assert str(doc_a1.id) in pending_map
        assert sorted(pending_map[str(doc_a1.id)]["sibling_document_ids"]) == sorted([str(doc_a1.id), str(doc_a2.id)])

        # 4) Execute before 30 days -> 409, 0 deletions.
        early = box.send("POST", _execute_path(doc_a1.id), body={
            "expected_content_fingerprint": fp_shared,
            "expected_sibling_document_ids": [str(doc_a1.id), str(doc_a2.id)],
            "reason": burn_reason,
        })
        assert early.status_code == 409
        assert _count_bodies_for_fingerprint(stack, tenant_a, fp_shared) == 2

        # Advance past 30-day grace by backdating the incineration_requested event's occurred_at via admin connection.
        pg_048.admin.execute(
            """UPDATE public.knowledge_events
               SET occurred_at = occurred_at - interval '31 days'
               WHERE tenant_id = %s AND document_id = %s AND event_kind = 'incineration_requested'""",
            (tenant_a, str(doc_a1.id)),
        )

        # 5) After 30 days: mismatched sibling list -> 409, 0 deletions.
        mismatch = box.send("POST", _execute_path(doc_a1.id), body={
            "expected_content_fingerprint": fp_shared,
            "expected_sibling_document_ids": [str(doc_a1.id)],
            "reason": burn_reason,
        })
        assert mismatch.status_code == 409
        assert _count_bodies_for_fingerprint(stack, tenant_a, fp_shared) == 2

        # 6) Matching CAS (reversed sibling order) -> 200, 0 remaining bodies, Room 2 removed!
        burned = box.send("POST", _execute_path(doc_a1.id), body={
            "expected_content_fingerprint": fp_shared,
            "expected_sibling_document_ids": [str(doc_a2.id), str(doc_a1.id)],
            "reason": burn_reason,
        })
        assert burned.status_code == 200
        assert shared_text not in burned.text and "raw_content" not in burned.text
        assert burned.json()["remaining_bodies_count"] == 0
        assert _count_bodies_for_fingerprint(stack, tenant_a, fp_shared) == 0
        assert pg_048.repo.get_document(doc_a1.id) is None and pg_048.repo.get_document(doc_a2.id) is None
        assert _chunk_count(stack, doc_a1.id) == 0 and _chunk_count(stack, doc_a2.id) == 0

        # 7) GET /tombstones shows both burned siblings with zero raw text.
        tombs_resp = box.send("GET", TOMBSTONES_PATH)
        assert tombs_resp.status_code == 200 and shared_text not in tombs_resp.text
        tomb_docs = {t["document_id"] for t in tombs_resp.json()["tombstones"]}
        assert {str(doc_a1.id), str(doc_a2.id)} <= tomb_docs

        # 8) CLI `knowgate metabolism tombstones` under live PG16 Forced RLS -> exit 0, zero raw text.
        cfg_a = _settings(
            knowgate_storage_backend="postgres",
            knowgate_database_url=pg_048.dsn,
            metabolism_mode="propose",
            knowgate_default_tenant=tenant_a,
        )
        assert cli_mod.main(["metabolism", "tombstones", "--tenant", tenant_a, "--json"], cfg_a) == 0
        cli_out = capsys.readouterr().out
        assert shared_text not in cli_out
        cli_tombs = json.loads(cli_out)["tombstones"]
        assert {t["document_id"] for t in cli_tombs} == {str(doc_a1.id), str(doc_a2.id)}
    finally:
        box.app.state.repo.close()

    # 9) Cross-tenant isolation: Tenant B's identical-fingerprint doc & body are 100% preserved.
    assert _count_bodies_for_fingerprint(stack, tenant_b, fp_shared) == 1
    assert _room2_snapshot(stack, tenant_b) == snap_b_before
    assert pg_048.repo.get_document(doc_b1.id) is not None
    assert purger.list_tombstones(tenant_b) == ()

    # 10) Verify app.tenant_id GUC non-leak on pooled connection.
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
    # 1) Zero new DB migrations beyond 048 and 001..048 untouched.
    sql_files = sorted(p.name for p in MIGRATIONS_DIR.glob("*.sql"))
    assert "047_metabolism_ledger.sql" in sql_files and "048_metabolism_apply.sql" in sql_files
    for name in sql_files:
        match = re.match(r"^(\d+)_", name)
        assert match is not None and (int(match.group(1)) <= 48 or name in ("049_metabolism_monthly_approvals.sql", "050_healing_ledger.sql", "051_paid_call_owner_quarantine.sql", "052_memory_predecessor.sql", "053_project_log.sql")), f"No migration beyond 048 allowed, found {name}"
    listing = "".join(
        f"{name} {hashlib.sha256((MIGRATIONS_DIR / name).read_bytes()).hexdigest()}\n" for name in sql_files
        if name not in ("049_metabolism_monthly_approvals.sql", "050_healing_ledger.sql", "051_paid_call_owner_quarantine.sql", "052_memory_predecessor.sql", "053_project_log.sql"))
    assert hashlib.sha256(listing.encode()).hexdigest() == MIGRATIONS_001_048_SHA256, (
        "a migration of 001..048 was edited, deleted, renamed or added")

    spec = importlib.util.spec_from_file_location("knowgate_check_invariants", CHECK_INVARIANTS_SCRIPT)
    assert spec is not None and spec.loader is not None
    invariants = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(invariants)
    # The shallow checkout of CI has no origin/main; the digest above needs no ref.
    has_main = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", "origin/main^{commit}"], cwd=ROOT, capture_output=True, check=False,
    ).returncode == 0
    immutable_problems, added_migrations = invariants.check_migrations("origin/main" if has_main else "HEAD", None)
    assert immutable_problems == [], f"Existing migrations were modified: {immutable_problems}"
    assert set(added_migrations) <= {"db/migrations/049_metabolism_monthly_approvals.sql", "db/migrations/050_healing_ledger.sql", "db/migrations/051_paid_call_owner_quarantine.sql", "db/migrations/052_memory_predecessor.sql", "db/migrations/053_project_log.sql"}, f"PR 5 must add 0 new migrations, found: {added_migrations}"

    # 2) MCP tools frozen by tools/check_invariants.py must remain unchanged (0 incineration/tombstone/purge tools).
    assert invariants.check_mcp(None) == [], f"MCP invariants violated: {invariants.check_mcp(None)}"

    forbidden_terms = ("incinerat", "tombstone", "purge", "metabolism", "rebuild", "prune")
    all_tool_names = set(invariants.REGISTERED_TOOLS) | {t["name"] for t in mcp_server_mod.TOOLS_SPEC}
    leaked = [name for name in sorted(all_tool_names) if any(term in name.lower() for term in forbidden_terms)]
    assert leaked == [], f"Incineration/metabolism tools must NEVER be exposed via MCP: {leaked}"


def test_pr5_block_boundaries_and_public_oss_hygiene():
    spec = tomllib.loads(BLOCKS_TOML_PATH.read_text(encoding="utf-8"))
    metabolism_block = spec["blocks"]["metabolism"]
    assert metabolism_block["layer"] == "ops"
    assert "knowgate.metabolism.purge" in metabolism_block["modules"]
    assert "knowgate.metabolism.web" in metabolism_block["modules"]

    forbidden = (
        "knowgate.improve", "knowgate.approvals", "knowgate.tasks", "knowgate.status", "knowgate.skills",
        "knowgate.eval", "knowgate.demo", "knowgate.api", "knowgate.cli", "knowgate.config", "knowgate.security",
    )
    for target in (PURGE_MODULE_PATH, WEB_MODULE_PATH):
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
        (PURGE_MODULE_PATH, True),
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
