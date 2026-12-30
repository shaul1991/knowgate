"""Wave 6 PR 7 contract tests: batch approval apply, atomic CAS rollback, 404 Fail-Closed inbox API,
`folder_sync` non-revival of demoted documents, and migration `048_metabolism_apply.sql`.

Executable failing contract tests written ahead of implementation for HUB-713 PR 7:
1. Default 404 Fail-Closed Approval Inbox API (`knowgate-fail-closed-defaults`):
   - `KNOWGATE_METABOLISM_MODE=off` (or unset) or missing prerequisites -> HTTP 404 and 0 DB access on all
     `/api/v1/metabolism/*` routes (`GET /proposals`, `POST /batches/apply`, `POST /batches/{batch_id}/rollback`).
   - When enabled, unauthenticated callers, static API tokens, cross-tenant tokens, non-owners, cross-site POSTs,
     non-JSON payloads, and forged `approval_id` bodies are rejected (401/403/415/422) with 0 DB access.
2. No changes without valid owner approval (Owner Decision 3):
   - Missing, expired, not-yet-valid, consumed/reused, wrong-tenant, wrong-owner, unapproved-proposal, or
     wrong-policy-version `BatchApproval` -> `MetabolismForbiddenTransition` with 0 Room 2 & Room 1 writes.
   - `INCINERATE` (and `KEEP`) proposals are never staged or executed by PR 7 batch apply (PR 8 exclusive).
3. Single-transaction atomic apply & one-click CAS rollback:
   - Atomically: (a) demotes `documents.status='archived'` + `documents.metabolism_status` + `document_chunks.doc_status='archived'`
     (100% compatible with `014` Forced RLS `doc_status = 'active'` search isolation), (b) creates promoted summary
     document on `COMPOST` without widening ACL (`validate_compost_access`), (c) appends Room 1 `knowledge_events`
     (`STATUS_CHANGED` / `COMPOST_PROMOTED`), (d) persists `metabolism_batches` + `metabolism_batch_items`.
   - Any mid-batch failure rolls back 100% of writes (0 docs/chunks/events/batches modified).
   - `rollback_batch` restores prior status & deactivates promoted summaries in 1 call, records restoration events,
     updates `compute_rollback_rate`, and enforces CAS against duplicate rollback, version mismatch, cross-tenant
     access, and intermediate edits after apply.
4. `folder_sync.py` demoted document non-revival (Phase 1 Trap #2):
   - Re-running `sync_markdown_folder` with unchanged file content skips metabolism-demoted docs (`skipped_demoted`)
     and never revives them as new `active` documents; after `rollback_batch`, re-sync keeps them `active` (`unchanged`).
5. Migration `048_metabolism_apply.sql` (additive-only, 2x idempotent, Forced RLS, tenant isolation, `knowgate_app`
   grants, and compatibility with tenant-GUC-less `save_document`).
6. Block boundaries (`[blocks.metabolism]` in `blocks.toml`, AST ops/host isolation, `check_boundaries.py --runtime-check`)
   and Public OSS hygiene (0 secrets, 0 personal emails, 0 local paths).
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
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID, uuid4

import hub_pg
import psycopg
import pytest
from auth_helpers import PEPPER, make_service
from cycle_pg import PRIVILEGES, apply_migrations
from fastapi.testclient import TestClient
from psycopg.conninfo import conninfo_to_dict, make_conninfo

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
    ChunkRecord,
    DocumentCreateRequest,
    DocumentPatchRequest,
    DocumentRecord,
    DocumentStatus,
    KnowledgeTier,
    Principal,
)
from knowgate.domain.ports import embed_for_query
from knowgate.domain.secret_text import contains_secret, has_any_secret_in_full
from knowgate.metabolism.ledger import (
    InMemoryMetabolismLedger,
    MetabolismMode,
    PostgresMetabolismLedger,
)
from knowgate.services.folder_sync import sync_markdown_folder
from knowgate.services.knowledge_service import KnowledgeService

ROOT = Path(__file__).resolve().parents[1]
APPLY_MODULE_NAME = "knowgate.metabolism.apply"
APPLY_MODULE_PATH = ROOT / "src" / "knowgate" / "metabolism" / "apply.py"
WEB_MODULE_PATH = ROOT / "src" / "knowgate" / "metabolism" / "web.py"
FOLDER_SYNC_PATH = ROOT / "src" / "knowgate" / "services" / "folder_sync.py"
MIGRATIONS_DIR = ROOT / "db" / "migrations"
MIGRATION_NAME = "048_metabolism_apply.sql"
MIGRATION_PATH = MIGRATIONS_DIR / MIGRATION_NAME
BLOCKS_TOML_PATH = ROOT / "tools" / "boundaries" / "blocks.toml"
CHECK_BOUNDARIES_SCRIPT = ROOT / "tools" / "check_boundaries.py"

NEW_TABLES = ("metabolism_proposals", "metabolism_batches", "metabolism_batch_items")

URL = "https://kg.example.com"
OWNER = "owner@example.com"
COLLEAGUE = "colleague@example.com"
AGENT_GRANT = "agent-grant-synthetic-pr7-0123456789abcdef"

PROPOSALS_PATH = "/api/v1/metabolism/proposals"
APPLY_PATH = "/api/v1/metabolism/batches/apply"
ROLLBACK_PATH = "/api/v1/metabolism/batches/{batch_id}/rollback"
INBOX_ROUTES = (
    ("GET", PROPOSALS_PATH),
    ("POST", APPLY_PATH),
    ("POST", ROLLBACK_PATH.format(batch_id="batch-1")),
)

NOW = datetime(2027, 6, 1, 12, 0, tzinfo=UTC)
HOUR = timedelta(hours=1)
DAY = timedelta(days=1)


def _apply_mod():
    """Import the target ops apply module inside tests so missing-module failures are FAILED, not fixture ERROR."""
    return importlib.import_module(APPLY_MODULE_NAME)


def _fresh_tenant(prefix: str = "pr7") -> str:
    return f"{prefix}-{uuid4().hex[:12]}"


def _schema_snapshot(admin: psycopg.Connection) -> list[list[tuple]]:
    names = ["public.documents", *(f"public.{table}" for table in NEW_TABLES)]
    queries = (
        (
            "SELECT oid, relrowsecurity, relforcerowsecurity, relacl::text"
            " FROM pg_class WHERE oid = ANY(%s::regclass[]) ORDER BY oid"
        ),
        (
            "SELECT attrelid, attname, atttypid, attnotnull, attacl::text"
            " FROM pg_attribute WHERE attrelid = ANY(%s::regclass[]) AND attnum > 0 AND NOT attisdropped"
            " ORDER BY 1, attnum"
        ),
        (
            "SELECT conrelid, conname, pg_get_constraintdef(oid)"
            " FROM pg_constraint WHERE conrelid = ANY(%s::regclass[]) ORDER BY 1, 2"
        ),
        "SELECT pg_get_indexdef(indexrelid) FROM pg_index WHERE indrelid = ANY(%s::regclass[]) ORDER BY 1",
        (
            "SELECT polrelid, polname, polcmd, pg_get_expr(polqual, polrelid), pg_get_expr(polwithcheck, polrelid)"
            " FROM pg_policy WHERE polrelid = ANY(%s::regclass[]) ORDER BY 1, 2"
        ),
        (
            "SELECT tgrelid, tgname, pg_get_triggerdef(oid)"
            " FROM pg_trigger WHERE tgrelid = ANY(%s::regclass[]) AND NOT tgisinternal ORDER BY 1, 2"
        ),
    )
    return [admin.execute(q, (names,)).fetchall() for q in queries]


class FailOnTouchRepo:
    """Repository double that fails immediately if any DB connection or method is touched when mode is OFF."""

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
    """Disposable PG16 database with 001..047 + 048 applied twice (idempotency verified)."""
    if not MIGRATION_PATH.is_file():
        pytest.fail(f"Missing target migration: {MIGRATION_PATH}", pytrace=False)
    base_047 = [p.name for p in sorted(hub_pg.MIGRATIONS.glob("*.sql")) if p.name < "048_"]
    with hub_pg.provisioned_dsn(pg_admin_url) as dsn:
        admin_dsn = make_conninfo(pg_admin_url, dbname=conninfo_to_dict(dsn)["dbname"])
        apply_migrations(pg_admin_url, dsn, *base_047, MIGRATION_NAME)
        with psycopg.connect(admin_dsn, autocommit=True) as admin:
            before = _schema_snapshot(admin)
            apply_migrations(pg_admin_url, dsn, MIGRATION_NAME)
            assert _schema_snapshot(admin) == before
            with PostgresKnowledgeRepository(dsn) as repo:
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


def _open_stack(mod, backend: str, request, *, mode: MetabolismMode = MetabolismMode.PROPOSE):
    """Build matched (repo, knowledge_service, ledger, applier, embedder) for memory or postgres."""
    embedder = DeterministicEmbeddingAdapter()
    connector = MarkdownFileConnector()
    freshness = GitHashFreshnessAdapter()
    if backend == "memory":
        repo = InMemoryKnowledgeRepository()
        ledger = InMemoryMetabolismLedger(mode=mode)
        applier = mod.InMemoryMetabolismApplier(
            repo, ledger, mode=mode, connector=connector, embedder=embedder
        )
    else:
        pg = request.getfixturevalue("pg_048")
        repo = pg.repo
        ledger = PostgresMetabolismLedger(repo, mode=mode)
        applier = mod.PostgresMetabolismApplier(
            repo, ledger, mode=mode, connector=connector, embedder=embedder
        )
    svc = KnowledgeService(repo=repo, connector=connector, embedder=embedder, freshness=freshness)
    return SimpleNamespace(repo=repo, svc=svc, ledger=ledger, applier=applier, embedder=embedder)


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
    occurred_at: datetime = NOW - 30 * DAY,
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
        )
    )
    stack.ledger.record_document_saved(
        doc, raw_content=content, knowledge_kind=knowledge_kind, occurred_at=occurred_at
    )
    return doc, dom.fingerprint_content(content)


def _make_proposal(
    doc: DocumentRecord,
    content_fingerprint: str,
    action: dom.MetabolismAction,
    *,
    proposal_id: str | None = None,
    reasons: tuple[str, ...] = ("explicit_deprecation",),
    policy_version: str = dom.POLICY_VERSION,
) -> dom.MetabolismProposal:
    target_map = {
        dom.MetabolismAction.DEMOTE_QUARANTINE: dom.Room2Status.QUARANTINE,
        dom.MetabolismAction.DEMOTE_COLD_ARCHIVE: dom.Room2Status.COLD_ARCHIVE,
        dom.MetabolismAction.COMPOST: dom.Room2Status.COMPOSTED,
        dom.MetabolismAction.KEEP: None,
        dom.MetabolismAction.INCINERATE: None,
    }
    return dom.MetabolismProposal(
        proposal_id=proposal_id or f"prop-{uuid4().hex[:12]}",
        tenant_id=doc.tenant_id,
        document_id=str(doc.id),
        content_fingerprint=content_fingerprint,
        current_status=dom.Room2Status.ACTIVE,
        recommended_action=action,
        target_status=target_map[action],
        reasons=reasons,
        policy_version=policy_version,
    )


def _make_approval(
    proposal_ids: tuple[str, ...],
    *,
    tenant_id: str,
    owner_id: str = "owner-1",
    approval_id: str | None = None,
    approved_at: datetime = NOW - timedelta(minutes=5),
    expires_at: datetime = NOW + HOUR,
    consumed_at: datetime | None = None,
    policy_version: str = dom.POLICY_VERSION,
) -> dom.BatchApproval:
    return dom.BatchApproval(
        approval_id=approval_id or f"appr-{uuid4().hex[:12]}",
        owner_id=owner_id,
        tenant_id=tenant_id,
        approved_at=approved_at,
        expires_at=expires_at,
        consumed_at=consumed_at,
        purpose="metabolism_batch_approval",
        proposal_ids=proposal_ids,
        policy_version=policy_version,
    )


def _doc_access(doc: DocumentRecord) -> dom.AccessEnvelope:
    return dom.AccessEnvelope(
        tenant_id=doc.tenant_id,
        workspace_id=doc.workspace_id,
        tier=doc.tier,
        owner_id=doc.owner_id,
        allowed_roles=tuple(doc.allowed_roles),
        scope_labels=tuple(sorted(doc.scope_labels.items())),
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


def _build_inbox_app(
    dsn: str = "postgresql://nobody@127.0.0.1:1/none",
    tenant_id: str = "acme",
    **changes,
):
    """Build real FastAPI app with owner email session helpers (mirrors Wave 5.5b improvement inbox)."""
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


# ---------------------------------------------------------------------------
# 1. Default 404 Fail-Closed Approval Inbox API (`knowgate-fail-closed-defaults`)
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
def test_metabolism_inbox_routes_return_404_when_off_or_incomplete_without_touching_db(no_database, changes):
    assert APPLY_MODULE_PATH.is_file(), f"Missing target module: {APPLY_MODULE_PATH}"
    closed = _build_inbox_app(**changes)
    for method, path in INBOX_ROUTES:
        for email in (OWNER, None):
            resp = closed.send(method, path, email=email)
            assert resp.status_code == 404, (method, path, email, resp.status_code)
    assert no_database == []


def test_metabolism_inbox_rejects_unauthenticated_api_tokens_and_non_owners_with_zero_db_access(no_database):
    opened = _build_inbox_app(metabolism_mode="observe")
    other_tenant_session = make_service(tenant_id="other-tenant")[0].open_manage_session(OWNER).session

    for method, path in INBOX_ROUTES:
        assert opened.send(method, path, email=None).status_code == 401, (method, path)
        assert opened.send(method, path, email=COLLEAGUE).status_code == 403, (method, path)
        for bearer_val in (AGENT_GRANT, other_tenant_session, "kgmobile_" + "a" * 43):
            resp = opened.send(method, path, email=None, headers={"Authorization": f"Bearer {bearer_val}"})
            assert resp.status_code == 401, (method, path, bearer_val[:12], resp.status_code)

    wrong_owner_tenant = _build_inbox_app(metabolism_mode="propose", approval_owner_tenant="elsewhere")
    for method, path in INBOX_ROUTES:
        assert wrong_owner_tenant.send(method, path, email=OWNER).status_code == 403, (method, path)

    assert no_database == []


@pytest.mark.parametrize(
    ("headers", "expected_status"),
    [
        ({"Origin": "https://evil.example"}, 403),
        ({"Origin": "null"}, 403),
        ({"Sec-Fetch-Site": "cross-site"}, 403),
        ({"Sec-Fetch-Site": "same-site"}, 403),
        ({"Content-Type": "text/plain"}, 415),
    ],
)
def test_metabolism_inbox_blocks_cross_site_and_non_json_post_requests(no_database, headers, expected_status):
    opened = _build_inbox_app(metabolism_mode="propose")
    for _, path in INBOX_ROUTES[1:]:
        resp = opened.send("POST", path, body={}, headers=headers)
        assert resp.status_code == expected_status, (path, headers, resp.status_code)
    assert no_database == []


def test_metabolism_inbox_rejects_forged_approval_id_and_malformed_bodies(no_database):
    opened = _build_inbox_app(metabolism_mode="propose")
    digest = "sha256:" + "0" * 64
    valid_apply = {
        "proposal_ids": ["prop-1"],
        "expected_policy_version": dom.POLICY_VERSION,
        "expected_fingerprints": {"prop-1": digest},
    }
    bad_apply_bodies = [
        {},
        {**valid_apply, "approval_id": "forged-approval-id"},  # server issues approval_id, never caller
        {**valid_apply, "proposal_ids": []},
        {k: v for k, v in valid_apply.items() if k != "expected_policy_version"},
        {k: v for k, v in valid_apply.items() if k != "expected_fingerprints"},
        {**valid_apply, "expected_fingerprints": {"prop-1": "not-a-digest"}},
        "not-an-object",
    ]
    for body in bad_apply_bodies:
        resp = opened.send("POST", APPLY_PATH, body=body)
        assert resp.status_code == 422, (body, resp.status_code)

    bad_rollback_bodies = [
        {},
        {"expected_batch_version": "1"},
        {"expected_batch_version": 0},
        {"expected_batch_version": 1, "approval_id": "forged"},
    ]
    rollback_url = ROLLBACK_PATH.format(batch_id="batch-1")
    for body in bad_rollback_bodies:
        resp = opened.send("POST", rollback_url, body=body)
        assert resp.status_code == 422, (body, resp.status_code)

    assert no_database == []


# ---------------------------------------------------------------------------
# 2. No Changes Without Valid Owner Approval & INCINERATE Exclusion
# ---------------------------------------------------------------------------


def test_off_and_observe_modes_refuse_batch_apply_with_zero_db_access_or_writes(monkeypatch):
    mod = _apply_mod()
    monkeypatch.delenv("KNOWGATE_METABOLISM_MODE", raising=False)

    # Default mode is OFF with zero DB access.
    pg_off = mod.PostgresMetabolismApplier(FailOnTouchRepo())
    mem_repo = InMemoryKnowledgeRepository()
    mem_ledger = InMemoryMetabolismLedger(mode=MetabolismMode.OFF)
    mem_off = mod.InMemoryMetabolismApplier(mem_repo, mem_ledger)
    assert pg_off.mode is MetabolismMode.OFF
    assert mem_off.mode is MetabolismMode.OFF
    assert isinstance(pg_off, mod.MetabolismApplierPort)
    assert isinstance(mem_off, mod.MetabolismApplierPort)

    tenant_id = _fresh_tenant("off")
    dummy_doc = DocumentRecord(
        tenant_id=tenant_id,
        workspace_id="ws-core",
        title="Off Guard",
        tier=KnowledgeTier.GROUP,
        owner_id="owner-1",
        allowed_roles=["ops"],
        source_filename="off.md",
    )
    prop = _make_proposal(dummy_doc, dom.fingerprint_content("off content"), dom.MetabolismAction.DEMOTE_QUARANTINE)
    appr = _make_approval((prop.proposal_id,), tenant_id=tenant_id)

    for applier in (pg_off, mem_off):
        assert applier.list_proposals(tenant_id) == ()
        assert applier.list_batches(tenant_id) == ()
        assert applier.stage_proposals(tenant_id, [prop]) == ()
        with pytest.raises(dom.MetabolismForbiddenTransition):
            applier.apply_batch([prop], appr, tenant_id=tenant_id, owner_id="owner-1", now=NOW)
        with pytest.raises(dom.MetabolismForbiddenTransition):
            applier.rollback_batch("batch-1", tenant_id=tenant_id, owner_id="owner-1", now=NOW)

    # OBSERVE mode forbids apply_batch with zero Room 2 / Room 1 writes.
    obs_ledger = InMemoryMetabolismLedger(mode=MetabolismMode.OBSERVE)
    obs_applier = mod.InMemoryMetabolismApplier(mem_repo, obs_ledger, mode=MetabolismMode.OBSERVE)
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
            title="Observe Doc",
            content="Observe body",
            tier=KnowledgeTier.GROUP,
            owner_id="owner-1",
            allowed_roles=["ops"],
            source_filename="obs.md",
        )
    )
    obs_ledger.record_document_saved(doc, raw_content="Observe body", occurred_at=NOW - DAY)
    events_before = obs_ledger.list_events(tenant_id)
    obs_prop = _make_proposal(doc, dom.fingerprint_content("Observe body"), dom.MetabolismAction.DEMOTE_QUARANTINE)
    obs_appr = _make_approval((obs_prop.proposal_id,), tenant_id=tenant_id)

    with pytest.raises(dom.MetabolismForbiddenTransition):
        obs_applier.apply_batch([obs_prop], obs_appr, tenant_id=tenant_id, owner_id="owner-1", now=NOW)

    assert mem_repo.get_document(doc.id).status is DocumentStatus.ACTIVE
    assert getattr(mem_repo.get_document(doc.id), "metabolism_status", None) is None
    assert obs_ledger.list_events(tenant_id) == events_before
    assert obs_applier.list_batches(tenant_id) == ()


def test_apply_batch_refuses_missing_invalid_expired_consumed_or_wrong_scope_approval(backend, request):
    mod = _apply_mod()
    stack = _open_stack(mod, backend, request, mode=MetabolismMode.PROPOSE)
    tenant_id = _fresh_tenant("authz")
    doc, fp = _ingest_and_record(
        stack, tenant_id=tenant_id, title="Guard Doc", content="Critical operational runbook details."
    )
    prop = _make_proposal(doc, fp, dom.MetabolismAction.DEMOTE_QUARANTINE)
    events_before = stack.ledger.list_events(tenant_id)

    invalid_approvals = [
        None,
        _make_approval((prop.proposal_id,), tenant_id=tenant_id, approved_at=NOW - 2 * HOUR, expires_at=NOW),
        _make_approval((prop.proposal_id,), tenant_id=tenant_id, approved_at=NOW + HOUR, expires_at=NOW + 2 * HOUR),
        _make_approval((prop.proposal_id,), tenant_id=tenant_id, consumed_at=NOW - timedelta(seconds=10)),
        _make_approval((prop.proposal_id,), tenant_id=_fresh_tenant("other")),
        _make_approval((prop.proposal_id,), tenant_id=tenant_id, owner_id="other-owner"),
        _make_approval(("prop-different",), tenant_id=tenant_id),
        _make_approval((prop.proposal_id,), tenant_id=tenant_id, policy_version="metabolism.v0"),
    ]
    for bad_approval in invalid_approvals:
        with pytest.raises(dom.MetabolismForbiddenTransition):
            stack.applier.apply_batch([prop], bad_approval, tenant_id=tenant_id, owner_id="owner-1", now=NOW)

    # Zero mutations in Room 2, Room 1, or batch store.
    unchanged = stack.repo.get_document(doc.id)
    assert unchanged is not None and unchanged.status is DocumentStatus.ACTIVE
    assert getattr(unchanged, "metabolism_status", None) is None
    assert stack.ledger.list_events(tenant_id) == events_before
    assert stack.applier.list_batches(tenant_id) == ()


def test_approval_id_cannot_be_reused_twice_for_second_batch(backend, request):
    mod = _apply_mod()
    stack = _open_stack(mod, backend, request, mode=MetabolismMode.PROPOSE)
    tenant_id = _fresh_tenant("reuse")
    doc1, fp1 = _ingest_and_record(stack, tenant_id=tenant_id, title="Doc One", content="First doc content.")
    doc2, fp2 = _ingest_and_record(stack, tenant_id=tenant_id, title="Doc Two", content="Second doc content.")
    prop1 = _make_proposal(doc1, fp1, dom.MetabolismAction.DEMOTE_QUARANTINE)
    prop2 = _make_proposal(doc2, fp2, dom.MetabolismAction.DEMOTE_COLD_ARCHIVE)

    shared_approval = _make_approval(
        (prop1.proposal_id, prop2.proposal_id), tenant_id=tenant_id, approval_id=f"appr-once-{uuid4().hex[:8]}"
    )
    first = stack.applier.apply_batch([prop1], shared_approval, tenant_id=tenant_id, owner_id="owner-1", now=NOW)
    assert first.applied_count == 1

    events_after_first = stack.ledger.list_events(tenant_id)
    # Reusing the same approval_id (even with consumed_at=None in memory) MUST be refused.
    with pytest.raises(dom.MetabolismForbiddenTransition):
        stack.applier.apply_batch([prop2], shared_approval, tenant_id=tenant_id, owner_id="owner-1", now=NOW)

    assert stack.repo.get_document(doc2.id).status is DocumentStatus.ACTIVE
    assert stack.ledger.list_events(tenant_id) == events_after_first
    assert len(stack.applier.list_batches(tenant_id)) == 1


def test_incinerate_and_keep_proposals_are_never_executed_by_pr7_batch_apply(backend, request):
    mod = _apply_mod()
    stack = _open_stack(mod, backend, request, mode=MetabolismMode.PROPOSE)
    tenant_id = _fresh_tenant("no-burn")
    doc1, fp1 = _ingest_and_record(stack, tenant_id=tenant_id, title="Normal Doc", content="Normal content for demotion.")
    doc2, fp2 = _ingest_and_record(stack, tenant_id=tenant_id, title="Burn Candidate", content="Toxic content for PR 8.")

    prop_demote = _make_proposal(doc1, fp1, dom.MetabolismAction.DEMOTE_QUARANTINE)
    prop_burn = _make_proposal(doc2, fp2, dom.MetabolismAction.INCINERATE, reasons=("incineration_candidate",))
    prop_keep = _make_proposal(doc2, fp2, dom.MetabolismAction.KEEP, reasons=("no_sufficient_reason",))
    events_before = stack.ledger.list_events(tenant_id)

    # Staging INCINERATE is refused fail-closed.
    with pytest.raises((dom.MetabolismForbiddenTransition, ValueError)):
        stack.applier.stage_proposals(tenant_id, [prop_burn])

    # Batch containing INCINERATE alone or mixed with a valid demotion is refused as a whole.
    for bad_batch in ([prop_burn], [prop_demote, prop_burn], [prop_keep]):
        appr = _make_approval(tuple(p.proposal_id for p in bad_batch), tenant_id=tenant_id)
        with pytest.raises(dom.MetabolismForbiddenTransition):
            stack.applier.apply_batch(bad_batch, appr, tenant_id=tenant_id, owner_id="owner-1", now=NOW)

    # Both documents remain ACTIVE, body stays intact, 0 events added, 0 batches created.
    assert stack.repo.get_document(doc1.id).status is DocumentStatus.ACTIVE
    assert stack.repo.get_document(doc2.id).status is DocumentStatus.ACTIVE
    assert stack.ledger.get_body(tenant_id, str(doc2.id), fp2) is not None
    assert stack.ledger.list_events(tenant_id) == events_before
    assert stack.applier.list_batches(tenant_id) == ()


# ---------------------------------------------------------------------------
# 3. Atomic Apply, 014 RLS Isolation, Compost ACL Guard & One-Click CAS Rollback
# ---------------------------------------------------------------------------


def test_atomic_batch_apply_demotes_documents_isolates_search_and_records_ledger_and_batch(backend, request):
    mod = _apply_mod()
    stack = _open_stack(mod, backend, request, mode=MetabolismMode.PROPOSE)
    tenant_id = _fresh_tenant("apply")
    principal = Principal(
        user_id="owner-1",
        roles=["ops"],
        tenant_id=tenant_id,
        workspace_id="ws-core",
        context={"env": "prod", "region": "kr"},
    )

    doc_q, fp_q = _ingest_and_record(
        stack, tenant_id=tenant_id, title="Quarantine Target", content="alpha_quarantine_unique_token_713"
    )
    doc_c, fp_c = _ingest_and_record(
        stack, tenant_id=tenant_id, title="Cold Target", content="beta_cold_archive_unique_token_713"
    )
    doc_keep, _ = _ingest_and_record(
        stack, tenant_id=tenant_id, title="Control Active", content="gamma_active_control_token_713"
    )

    # Pre-condition: all 3 documents are visible through RLS active search.
    assert doc_q.id in _search_doc_ids(stack, principal, "alpha_quarantine_unique_token_713")
    assert doc_c.id in _search_doc_ids(stack, principal, "beta_cold_archive_unique_token_713")
    assert doc_keep.id in _search_doc_ids(stack, principal, "gamma_active_control_token_713")

    prop_q = _make_proposal(doc_q, fp_q, dom.MetabolismAction.DEMOTE_QUARANTINE)
    prop_c = _make_proposal(doc_c, fp_c, dom.MetabolismAction.DEMOTE_COLD_ARCHIVE)
    approval = _make_approval((prop_q.proposal_id, prop_c.proposal_id), tenant_id=tenant_id)

    result = stack.applier.apply_batch(
        [prop_q, prop_c], approval, tenant_id=tenant_id, owner_id="owner-1", now=NOW
    )
    assert result.tenant_id == tenant_id
    assert result.approval_id == approval.approval_id
    assert result.status == "applied"
    assert result.batch_version == 1
    assert result.applied_count == 2
    assert result.rolled_back_count == 0
    assert len(result.items) == 2
    assert len(result.ledger_event_ids) == 2

    # 1) Room 2 documents demoted (archived + metabolism_status) & isolated from 014 RLS search.
    after_q = stack.repo.get_document(doc_q.id)
    after_c = stack.repo.get_document(doc_c.id)
    after_keep = stack.repo.get_document(doc_keep.id)
    assert after_q.status is DocumentStatus.ARCHIVED
    assert after_q.metabolism_status == dom.Room2Status.QUARANTINE
    assert after_c.status is DocumentStatus.ARCHIVED
    assert after_c.metabolism_status == dom.Room2Status.COLD_ARCHIVE
    assert after_keep.status is DocumentStatus.ACTIVE
    assert after_keep.metabolism_status is None

    assert doc_q.id not in _search_doc_ids(stack, principal, "alpha_quarantine_unique_token_713")
    assert doc_c.id not in _search_doc_ids(stack, principal, "beta_cold_archive_unique_token_713")
    assert doc_keep.id in _search_doc_ids(stack, principal, "gamma_active_control_token_713")

    # 2) Room 1 ledger contains STATUS_CHANGED events and replays identically via PR 2 rebuild_room2_state.
    events = stack.ledger.list_events(tenant_id)
    status_events = [e for e in events if e.kind is dom.LedgerEventKind.STATUS_CHANGED]
    assert len(status_events) == 2
    assert {e.document_id: e.target_status for e in status_events} == {
        str(doc_q.id): dom.Room2Status.QUARANTINE,
        str(doc_c.id): dom.Room2Status.COLD_ARCHIVE,
    }
    assert all(e.approval_id == approval.approval_id for e in status_events)

    rebuilt = {r.document_id: r.status for r in dom.rebuild_room2_state(events).records}
    assert rebuilt[str(doc_q.id)] is dom.Room2Status.QUARANTINE
    assert rebuilt[str(doc_c.id)] is dom.Room2Status.COLD_ARCHIVE
    assert rebuilt[str(doc_keep.id)] is dom.Room2Status.ACTIVE

    # 3) Batch persisted and rollback rate starts at 0.0.
    batches = stack.applier.list_batches(tenant_id)
    assert len(batches) == 1 and batches[0].batch_id == result.batch_id
    rate = stack.applier.get_rollback_rate(tenant_id)
    assert rate == dom.RollbackRateReport(total_applied=2, total_rolled_back=0, rollback_rate=0.0, batch_count=1)


def test_compost_promotion_creates_summary_without_widening_acl_and_rejects_acl_widening(backend, request):
    mod = _apply_mod()
    stack = _open_stack(mod, backend, request, mode=MetabolismMode.PROPOSE)
    tenant_id = _fresh_tenant("compost")
    src_doc, src_fp = _ingest_and_record(
        stack,
        tenant_id=tenant_id,
        title="Working Note",
        content="verbose_working_note_token_713 detailed investigation steps",
        tier=KnowledgeTier.GROUP,
        allowed_roles=["ops"],
        scope_labels={"env": "prod", "region": "kr"},
        knowledge_kind=dom.KnowledgeKind.WORKING,
    )
    prop = _make_proposal(src_doc, src_fp, dom.MetabolismAction.COMPOST, reasons=("working_grace_period_exceeded",))
    src_access = _doc_access(src_doc)
    events_before = stack.ledger.list_events(tenant_id)

    # Attempt 1: widening tier to COMPANY or adding role 'dev' or dropping scope_labels MUST fail with AclViolationError.
    widened_envelopes = [
        src_access.model_copy(update={"tier": KnowledgeTier.COMPANY}),
        src_access.model_copy(update={"allowed_roles": ("dev", "ops")}),
        src_access.model_copy(update={"scope_labels": (("env", "prod"),)}),
    ]
    for widened in widened_envelopes:
        bad_spec = mod.CompostPromotionSpec(
            proposal_id=prop.proposal_id,
            title="Widened Summary",
            summary=dom.CompostSummary(
                summary_lines=("concise_lesson_token_713 always verify migrations twice.",),
                source_document_ids=(str(src_doc.id),),
                access=widened,
            ),
        )
        appr = _make_approval((prop.proposal_id,), tenant_id=tenant_id)
        with pytest.raises(dom.AclViolationError):
            stack.applier.apply_batch(
                [prop],
                appr,
                tenant_id=tenant_id,
                owner_id="owner-1",
                now=NOW,
                compost_promotions={prop.proposal_id: bad_spec},
            )

    assert stack.repo.get_document(src_doc.id).status is DocumentStatus.ACTIVE
    assert stack.ledger.list_events(tenant_id) == events_before
    assert stack.applier.list_batches(tenant_id) == ()

    # Attempt 2: exact (or narrower) AccessEnvelope succeeds atomically.
    good_spec = mod.CompostPromotionSpec(
        proposal_id=prop.proposal_id,
        title="Distilled Lesson",
        summary=dom.CompostSummary(
            summary_lines=("concise_lesson_token_713 always verify migrations twice.",),
            source_document_ids=(str(src_doc.id),),
            access=src_access,
        ),
    )
    good_appr = _make_approval((prop.proposal_id,), tenant_id=tenant_id)
    result = stack.applier.apply_batch(
        [prop],
        good_appr,
        tenant_id=tenant_id,
        owner_id="owner-1",
        now=NOW,
        compost_promotions={prop.proposal_id: good_spec},
    )
    assert len(result.promoted_document_ids) == 1
    promoted_id = UUID(result.promoted_document_ids[0])

    # Source demoted to COMPOSTED & hidden from search; promoted summary is ACTIVE & respects ACL.
    after_src = stack.repo.get_document(src_doc.id)
    promoted_doc = stack.repo.get_document(promoted_id)
    assert after_src.status is DocumentStatus.ARCHIVED
    assert after_src.metabolism_status == dom.Room2Status.COMPOSTED
    assert promoted_doc is not None and promoted_doc.status is DocumentStatus.ACTIVE
    assert promoted_doc.tier is KnowledgeTier.GROUP
    assert promoted_doc.allowed_roles == ["ops"]
    assert promoted_doc.scope_labels == {"env": "prod", "region": "kr"}

    ops_principal = Principal(
        user_id="ops-user", roles=["ops"], tenant_id=tenant_id, workspace_id="ws-core",
        context={"env": "prod", "region": "kr"},
    )
    dev_principal = Principal(
        user_id="dev-user", roles=["dev"], tenant_id=tenant_id, workspace_id="ws-core",
        context={"env": "prod", "region": "kr"},
    )
    assert src_doc.id not in _search_doc_ids(stack, ops_principal, "verbose_working_note_token_713")
    assert promoted_id in _search_doc_ids(stack, ops_principal, "concise_lesson_token_713")
    assert promoted_id not in _search_doc_ids(stack, dev_principal, "concise_lesson_token_713")

    # Room 1 ledger records COMPOST_PROMOTED and replays cleanly.
    events = stack.ledger.list_events(tenant_id)
    compost_events = [e for e in events if e.kind is dom.LedgerEventKind.COMPOST_PROMOTED]
    assert len(compost_events) == 1
    assert compost_events[0].document_id == str(promoted_id)
    assert compost_events[0].source_document_ids == (str(src_doc.id),)
    assert compost_events[0].approval_id == good_appr.approval_id
    rebuilt = {r.document_id: r.status for r in dom.rebuild_room2_state(events).records}
    assert rebuilt[str(src_doc.id)] is dom.Room2Status.COMPOSTED
    assert rebuilt[str(promoted_id)] is dom.Room2Status.ACTIVE


def test_batch_apply_is_atomic_all_or_nothing_on_mid_batch_failure(backend, request):
    mod = _apply_mod()
    stack = _open_stack(mod, backend, request, mode=MetabolismMode.PROPOSE)
    tenant_a = _fresh_tenant("atomic-a")
    tenant_b = _fresh_tenant("atomic-b")
    principal_a = Principal(
        user_id="owner-1", roles=["ops"], tenant_id=tenant_a, workspace_id="ws-core",
        context={"env": "prod", "region": "kr"},
    )

    doc_valid, fp_valid = _ingest_and_record(
        stack, tenant_id=tenant_a, title="Valid First", content="atomic_first_doc_token_713"
    )
    doc_other_tenant, fp_other = _ingest_and_record(
        stack, tenant_id=tenant_b, title="Other Tenant Doc", content="atomic_other_tenant_token_713"
    )
    events_before = stack.ledger.list_events(tenant_a)

    # Second proposal references a document UUID owned by tenant_b (pretending tenant_a in proposal).
    prop_ok = _make_proposal(doc_valid, fp_valid, dom.MetabolismAction.DEMOTE_QUARANTINE)
    prop_bad_target = dom.MetabolismProposal(
        proposal_id=f"prop-cross-{uuid4().hex[:8]}",
        tenant_id=tenant_a,
        document_id=str(doc_other_tenant.id),
        content_fingerprint=fp_other,
        current_status=dom.Room2Status.ACTIVE,
        recommended_action=dom.MetabolismAction.DEMOTE_COLD_ARCHIVE,
        target_status=dom.Room2Status.COLD_ARCHIVE,
        reasons=("explicit_deprecation",),
    )
    appr = _make_approval((prop_ok.proposal_id, prop_bad_target.proposal_id), tenant_id=tenant_a)

    with pytest.raises((mod.BatchConflictError, dom.MetabolismForbiddenTransition)):
        stack.applier.apply_batch([prop_ok, prop_bad_target], appr, tenant_id=tenant_a, owner_id="owner-1", now=NOW)

    # First doc MUST remain completely untouched (all-or-nothing rollback), and other tenant untouched.
    assert stack.repo.get_document(doc_valid.id).status is DocumentStatus.ACTIVE
    assert stack.repo.get_document(doc_valid.id).metabolism_status is None
    assert doc_valid.id in _search_doc_ids(stack, principal_a, "atomic_first_doc_token_713")
    assert stack.repo.get_document(doc_other_tenant.id).status is DocumentStatus.ACTIVE
    assert stack.ledger.list_events(tenant_a) == events_before
    assert stack.applier.list_batches(tenant_a) == ()


def test_rollback_batch_restores_all_docs_and_deactivates_promoted_summary_in_one_call(backend, request):
    mod = _apply_mod()
    stack = _open_stack(mod, backend, request, mode=MetabolismMode.PROPOSE)
    tenant_id = _fresh_tenant("rollback")
    principal = Principal(
        user_id="owner-1", roles=["ops"], tenant_id=tenant_id, workspace_id="ws-core",
        context={"env": "prod", "region": "kr"},
    )

    doc_q, fp_q = _ingest_and_record(stack, tenant_id=tenant_id, title="RB Q", content="rb_quarantine_token_713")
    doc_c, fp_c = _ingest_and_record(stack, tenant_id=tenant_id, title="RB C", content="rb_cold_token_713")
    doc_m, fp_m = _ingest_and_record(
        stack, tenant_id=tenant_id, title="RB M", content="rb_compost_source_token_713",
        knowledge_kind=dom.KnowledgeKind.WORKING,
    )
    doc_b2, fp_b2 = _ingest_and_record(stack, tenant_id=tenant_id, title="Batch 2 Doc", content="rb_second_batch_713")

    p_q = _make_proposal(doc_q, fp_q, dom.MetabolismAction.DEMOTE_QUARANTINE)
    p_c = _make_proposal(doc_c, fp_c, dom.MetabolismAction.DEMOTE_COLD_ARCHIVE)
    p_m = _make_proposal(doc_m, fp_m, dom.MetabolismAction.COMPOST)
    spec_m = mod.CompostPromotionSpec(
        proposal_id=p_m.proposal_id,
        title="RB Summary",
        summary=dom.CompostSummary(
            summary_lines=("rb_promoted_summary_token_713 condensed rule.",),
            source_document_ids=(str(doc_m.id),),
            access=_doc_access(doc_m),
        ),
    )
    appr1 = _make_approval((p_q.proposal_id, p_c.proposal_id, p_m.proposal_id), tenant_id=tenant_id)
    applied = stack.applier.apply_batch(
        [p_q, p_c, p_m], appr1, tenant_id=tenant_id, owner_id="owner-1", now=NOW,
        compost_promotions={p_m.proposal_id: spec_m},
    )
    promoted_id = UUID(applied.promoted_document_ids[0])
    assert promoted_id in _search_doc_ids(stack, principal, "rb_promoted_summary_token_713")

    # Single-call rollback restores all 3 docs and deactivates promoted summary.
    rb = stack.applier.rollback_batch(
        applied.batch_id,
        tenant_id=tenant_id,
        owner_id="owner-1",
        expected_batch_version=applied.batch_version,
        reason="false_positive_review",
        now=NOW + HOUR,
    )
    assert rb.batch_id == applied.batch_id
    assert rb.status == "rolled_back"
    assert rb.batch_version == applied.batch_version + 1
    assert rb.rolled_back_count == 3
    assert set(rb.restored_document_ids) == {str(doc_q.id), str(doc_c.id), str(doc_m.id)}
    assert rb.deactivated_promoted_ids == (str(promoted_id),)
    assert len(rb.ledger_event_ids) >= 3

    for d_id, token in (
        (doc_q.id, "rb_quarantine_token_713"),
        (doc_c.id, "rb_cold_token_713"),
        (doc_m.id, "rb_compost_source_token_713"),
    ):
        restored = stack.repo.get_document(d_id)
        assert restored.status is DocumentStatus.ACTIVE
        assert restored.metabolism_status is None
        assert d_id in _search_doc_ids(stack, principal, token)

    # Promoted summary from the rolled-back batch is deactivated and removed from active search.
    assert stack.repo.get_document(promoted_id).status is DocumentStatus.ARCHIVED
    assert promoted_id not in _search_doc_ids(stack, principal, "rb_promoted_summary_token_713")

    # Room 1 ledger replay reflects full restoration.
    rebuilt = {r.document_id: r.status for r in dom.rebuild_room2_state(stack.ledger.list_events(tenant_id)).records}
    assert rebuilt[str(doc_q.id)] is dom.Room2Status.ACTIVE
    assert rebuilt[str(doc_c.id)] is dom.Room2Status.ACTIVE
    assert rebuilt[str(doc_m.id)] is dom.Room2Status.ACTIVE
    assert rebuilt[str(promoted_id)] is not dom.Room2Status.ACTIVE

    # Rollback rate reflects 3/3 = 1.0, then after a 2nd batch of 1 applied doc becomes 3/4 = 0.75.
    assert stack.applier.get_rollback_rate(tenant_id) == dom.RollbackRateReport(
        total_applied=3, total_rolled_back=3, rollback_rate=1.0, batch_count=1
    )
    p_b2 = _make_proposal(doc_b2, fp_b2, dom.MetabolismAction.DEMOTE_COLD_ARCHIVE)
    appr2 = _make_approval((p_b2.proposal_id,), tenant_id=tenant_id, expires_at=NOW + 3 * HOUR)
    stack.applier.apply_batch([p_b2], appr2, tenant_id=tenant_id, owner_id="owner-1", now=NOW + 2 * HOUR)
    assert stack.applier.get_rollback_rate(tenant_id) == dom.RollbackRateReport(
        total_applied=4, total_rolled_back=3, rollback_rate=0.75, batch_count=2
    )


def test_rollback_batch_cas_blocks_duplicate_wrong_version_cross_tenant_and_concurrent_edit(backend, request):
    mod = _apply_mod()
    stack = _open_stack(mod, backend, request, mode=MetabolismMode.PROPOSE)
    tenant_a = _fresh_tenant("cas-a")
    tenant_b = _fresh_tenant("cas-b")

    doc1, fp1 = _ingest_and_record(stack, tenant_id=tenant_a, title="CAS Doc 1", content="cas_doc_1_token")
    doc2, fp2 = _ingest_and_record(stack, tenant_id=tenant_a, title="CAS Doc 2", content="cas_doc_2_token")

    p1 = _make_proposal(doc1, fp1, dom.MetabolismAction.DEMOTE_QUARANTINE)
    b1 = stack.applier.apply_batch(
        [p1], _make_approval((p1.proposal_id,), tenant_id=tenant_a), tenant_id=tenant_a, owner_id="owner-1", now=NOW
    )

    # 1) Wrong batch_version rejected (CAS).
    with pytest.raises(mod.BatchConflictError):
        stack.applier.rollback_batch(
            b1.batch_id, tenant_id=tenant_a, owner_id="owner-1", expected_batch_version=99, now=NOW + HOUR
        )
    assert stack.repo.get_document(doc1.id).status is DocumentStatus.ARCHIVED

    # 2) Cross-tenant rollback rejected without touching tenant_a.
    with pytest.raises(mod.BatchConflictError):
        stack.applier.rollback_batch(
            b1.batch_id, tenant_id=tenant_b, owner_id="owner-1", expected_batch_version=1, now=NOW + HOUR
        )
    assert stack.repo.get_document(doc1.id).status is DocumentStatus.ARCHIVED

    # 3) Valid first rollback succeeds; duplicate rollback rejected.
    stack.applier.rollback_batch(
        b1.batch_id, tenant_id=tenant_a, owner_id="owner-1", expected_batch_version=1, now=NOW + HOUR
    )
    events_after_rb = stack.ledger.list_events(tenant_a)
    with pytest.raises(mod.BatchConflictError):
        stack.applier.rollback_batch(
            b1.batch_id, tenant_id=tenant_a, owner_id="owner-1", expected_batch_version=1, now=NOW + 2 * HOUR
        )
    with pytest.raises(mod.BatchConflictError):
        stack.applier.rollback_batch(
            b1.batch_id, tenant_id=tenant_a, owner_id="owner-1", expected_batch_version=2, now=NOW + 2 * HOUR
        )
    assert stack.ledger.list_events(tenant_a) == events_after_rb

    # 4) Concurrent / intermediate edit after apply blocks rollback (CAS on document state/updated_at).
    p2 = _make_proposal(doc2, fp2, dom.MetabolismAction.DEMOTE_COLD_ARCHIVE)
    b2 = stack.applier.apply_batch(
        [p2], _make_approval((p2.proposal_id,), tenant_id=tenant_a), tenant_id=tenant_a, owner_id="owner-1", now=NOW
    )
    # Simulate manual edit after batch apply (touches updated_at / title).
    stack.svc.patch_document(doc2.id, DocumentPatchRequest(title="Manually Edited After Demotion"))
    events_before_conflict = stack.ledger.list_events(tenant_a)

    with pytest.raises(mod.BatchConflictError):
        stack.applier.rollback_batch(
            b2.batch_id, tenant_id=tenant_a, owner_id="owner-1", expected_batch_version=1, now=NOW + 3 * HOUR
        )
    assert stack.repo.get_document(doc2.id).title == "Manually Edited After Demotion"
    assert stack.repo.get_document(doc2.id).status is DocumentStatus.ARCHIVED
    assert stack.ledger.list_events(tenant_a) == events_before_conflict


# ---------------------------------------------------------------------------
# 4. `folder_sync.py` Demoted Document Non-Revival (Phase 1 Trap #2)
# ---------------------------------------------------------------------------


def test_folder_sync_does_not_revive_demoted_document_when_content_unchanged(backend, request, tmp_path: Path):
    mod = _apply_mod()
    stack = _open_stack(mod, backend, request, mode=MetabolismMode.PROPOSE)
    tenant_id = _fresh_tenant("fsync")
    workspace_id = "ws-sync"
    principal = Principal(user_id="owner-1", roles=["ops"], tenant_id=tenant_id, workspace_id=workspace_id)

    vault = tmp_path / "vault"
    vault.mkdir()
    files_content = {
        "keep.md": "# Keep Note\nfsync_keep_unique_token_713 stays active.\n",
        "quarantine.md": "# Quarantine Note\nfsync_quarantine_unique_token_713 demoted to quarantine.\n",
        "cold.md": "# Cold Note\nfsync_cold_unique_token_713 demoted to cold archive.\n",
        "compost.md": "# Compost Note\nfsync_compost_unique_token_713 composted into summary.\n",
    }
    for name, body in files_content.items():
        (vault / name).write_text(body, encoding="utf-8")

    # 1) Initial folder sync creates all 4 active documents.
    first = sync_markdown_folder(
        stack.svc, vault, owner_id="owner-1", tenant_id=tenant_id, workspace_id=workspace_id
    )
    assert first.created == 4
    by_name = {
        d.source_filename: d
        for d in stack.svc.list_documents(tenant_id=tenant_id, workspace_id=workspace_id)
        if d.status is DocumentStatus.ACTIVE
    }
    assert set(by_name) == set(files_content)

    # Record the 3 target docs in Room 1 ledger and demote them via PR 7 batch apply.
    proposals = []
    compost_promotions = {}
    action_by_name = {
        "quarantine.md": dom.MetabolismAction.DEMOTE_QUARANTINE,
        "cold.md": dom.MetabolismAction.DEMOTE_COLD_ARCHIVE,
        "compost.md": dom.MetabolismAction.COMPOST,
    }
    for name, action in action_by_name.items():
        doc = by_name[name]
        body_text = files_content[name]
        stack.ledger.record_document_saved(
            doc,
            raw_content=body_text,
            knowledge_kind=dom.KnowledgeKind.WORKING if action is dom.MetabolismAction.COMPOST else dom.KnowledgeKind.EPHEMERAL,
            occurred_at=NOW - 10 * DAY,
        )
        prop = _make_proposal(doc, dom.fingerprint_content(body_text), action)
        proposals.append(prop)
        if action is dom.MetabolismAction.COMPOST:
            compost_promotions[prop.proposal_id] = mod.CompostPromotionSpec(
                proposal_id=prop.proposal_id,
                title="Folder Sync Compost Lesson",
                summary=dom.CompostSummary(
                    summary_lines=("fsync_compost_summary_713 distilled lesson.",),
                    source_document_ids=(str(doc.id),),
                    access=_doc_access(doc),
                ),
            )

    appr = _make_approval(tuple(p.proposal_id for p in proposals), tenant_id=tenant_id)
    batch = stack.applier.apply_batch(
        proposals, appr, tenant_id=tenant_id, owner_id="owner-1", now=NOW, compost_promotions=compost_promotions
    )
    assert batch.applied_count == 3

    # 2) Re-run folder_sync WITHOUT changing disk files -> MUST NOT revive any demoted doc!
    second = sync_markdown_folder(
        stack.svc, vault, owner_id="owner-1", tenant_id=tenant_id, workspace_id=workspace_id
    )
    assert second.created == 0, f"Demoted docs must not be revived as new active docs: {second.files}"
    assert second.updated == 0
    assert second.unchanged == 1
    assert second.skipped == 3
    actions_map = {item.path: item.action for item in second.files}
    assert actions_map["keep.md"] == "unchanged"
    for demoted_name in ("quarantine.md", "cold.md", "compost.md"):
        assert actions_map[demoted_name] == "skipped_demoted"

    active_local = [
        d
        for d in stack.svc.list_documents(tenant_id=tenant_id, workspace_id=workspace_id)
        if d.source_type == "local_sync" and d.status is DocumentStatus.ACTIVE
    ]
    assert [d.source_filename for d in active_local] == ["keep.md"]
    assert by_name["quarantine.md"].id not in _search_doc_ids(stack, principal, "fsync_quarantine_unique_token_713")
    assert by_name["cold.md"].id not in _search_doc_ids(stack, principal, "fsync_cold_unique_token_713")
    assert by_name["compost.md"].id not in _search_doc_ids(stack, principal, "fsync_compost_unique_token_713")

    # 3) Roll back the batch -> all 3 restored to ACTIVE; next folder_sync keeps all 4 active (`unchanged`).
    stack.applier.rollback_batch(
        batch.batch_id, tenant_id=tenant_id, owner_id="owner-1", expected_batch_version=batch.batch_version, now=NOW + HOUR
    )
    third = sync_markdown_folder(
        stack.svc, vault, owner_id="owner-1", tenant_id=tenant_id, workspace_id=workspace_id
    )
    assert third.created == 0
    assert third.updated == 0
    assert third.skipped == 0
    assert third.unchanged == 4

    active_after_rb = {
        d.source_filename
        for d in stack.svc.list_documents(tenant_id=tenant_id, workspace_id=workspace_id)
        if d.source_type == "local_sync" and d.status is DocumentStatus.ACTIVE
    }
    assert active_after_rb == set(files_content)
    assert by_name["quarantine.md"].id in _search_doc_ids(stack, principal, "fsync_quarantine_unique_token_713")


# ---------------------------------------------------------------------------
# 5. End-to-End HTTP Inbox Flow on PG16
# ---------------------------------------------------------------------------


def test_http_metabolism_inbox_end_to_end_apply_rollback_and_tenant_isolation_pg16(pg_048):
    mod = _apply_mod()
    tenant_a = _fresh_tenant("http-a")
    tenant_b = _fresh_tenant("http-b")
    embedder = DeterministicEmbeddingAdapter()
    svc = KnowledgeService(
        repo=pg_048.repo,
        connector=MarkdownFileConnector(),
        embedder=embedder,
        freshness=GitHashFreshnessAdapter(),
    )
    ledger = PostgresMetabolismLedger(pg_048.repo, mode=MetabolismMode.PROPOSE)
    applier = mod.PostgresMetabolismApplier(
        pg_048.repo, ledger, mode=MetabolismMode.PROPOSE, connector=MarkdownFileConnector(), embedder=embedder
    )
    stack = SimpleNamespace(repo=pg_048.repo, svc=svc, ledger=ledger, applier=applier, embedder=embedder)

    doc_a, fp_a = _ingest_and_record(
        stack, tenant_id=tenant_a, title="HTTP Target A", content="http_inbox_target_a_token_713", owner_id=OWNER
    )
    doc_b, fp_b = _ingest_and_record(
        stack, tenant_id=tenant_b, title="HTTP Target B", content="http_inbox_target_b_token_713", owner_id=OWNER
    )
    prop_a = _make_proposal(doc_a, fp_a, dom.MetabolismAction.DEMOTE_QUARANTINE)
    prop_b = _make_proposal(doc_b, fp_b, dom.MetabolismAction.DEMOTE_QUARANTINE)
    applier.stage_proposals(tenant_a, [prop_a])
    applier.stage_proposals(tenant_b, [prop_b])

    box = _build_inbox_app(pg_048.dsn, tenant_a, metabolism_mode="propose")
    try:
        # 1) GET proposals shows only tenant_a, with Cache-Control: no-store and rollback_rate 0.0.
        listed = box.send("GET", PROPOSALS_PATH)
        assert listed.status_code == 200
        assert listed.headers.get("cache-control") == "no-store"
        body = listed.json()
        assert body["policy_version"] == dom.POLICY_VERSION
        assert [item["proposal_id"] for item in body["proposals"]] == [prop_a.proposal_id]
        assert body["rollback_rate"]["rollback_rate"] == 0.0

        # 2) Cross-tenant proposal_id returns 404 without touching tenant_b.
        cross = box.send(
            "POST",
            APPLY_PATH,
            body={
                "proposal_ids": [prop_b.proposal_id],
                "expected_policy_version": dom.POLICY_VERSION,
                "expected_fingerprints": {prop_b.proposal_id: fp_b},
            },
        )
        assert cross.status_code == 404
        assert pg_048.repo.get_document(doc_b.id).status is DocumentStatus.ACTIVE

        # 3) Stale fingerprint or wrong policy_version returns 409 with 0 writes.
        stale = box.send(
            "POST",
            APPLY_PATH,
            body={
                "proposal_ids": [prop_a.proposal_id],
                "expected_policy_version": dom.POLICY_VERSION,
                "expected_fingerprints": {prop_a.proposal_id: "sha256:" + "0" * 64},
            },
        )
        assert stale.status_code == 409
        assert pg_048.repo.get_document(doc_a.id).status is DocumentStatus.ACTIVE

        # 4) Browser cookie session without X-KnowGate-Browser header is blocked (403).
        browser_session = box.auth.open_browser_session(box.auth.open_manage_session(OWNER), None)
        box.client.cookies.set(BROWSER_SESSION_COOKIE, browser_session.session)
        no_hdr = box.send(
            "POST",
            APPLY_PATH,
            email=None,
            body={
                "proposal_ids": [prop_a.proposal_id],
                "expected_policy_version": dom.POLICY_VERSION,
                "expected_fingerprints": {prop_a.proposal_id: fp_a},
            },
        )
        assert no_hdr.status_code == 403
        box.client.cookies.clear()

        # 5) Valid owner batch apply succeeds (200) and hides doc_a from RLS search.
        applied = box.send(
            "POST",
            APPLY_PATH,
            body={
                "proposal_ids": [prop_a.proposal_id],
                "expected_policy_version": dom.POLICY_VERSION,
                "expected_fingerprints": {prop_a.proposal_id: fp_a},
            },
        )
        assert applied.status_code == 200
        applied_json = applied.json()
        batch_id = applied_json["batch_id"]
        assert applied_json["status"] == "applied"
        assert applied_json["batch_version"] == 1
        assert applied_json["applied_count"] == 1
        assert pg_048.repo.get_document(doc_a.id).status is DocumentStatus.ARCHIVED
        assert pg_048.repo.get_document(doc_a.id).metabolism_status == dom.Room2Status.QUARANTINE

        # 6) Wrong batch_version rollback -> 409; valid rollback -> 200; duplicate rollback -> 409.
        rb_url = ROLLBACK_PATH.format(batch_id=batch_id)
        assert box.send("POST", rb_url, body={"expected_batch_version": 99, "reason": "bad"}).status_code == 409
        rolled = box.send("POST", rb_url, body={"expected_batch_version": 1, "reason": "owner_undo"})
        assert rolled.status_code == 200
        assert rolled.json()["status"] == "rolled_back"
        assert rolled.json()["batch_version"] == 2
        assert pg_048.repo.get_document(doc_a.id).status is DocumentStatus.ACTIVE
        assert pg_048.repo.get_document(doc_a.id).metabolism_status is None
        assert box.send("POST", rb_url, body={"expected_batch_version": 1, "reason": "dup"}).status_code == 409

        # 7) Rollback rate updated to 1.0 in GET /proposals.
        after_list = box.send("GET", PROPOSALS_PATH).json()
        assert after_list["rollback_rate"]["rollback_rate"] == 1.0
        assert after_list["rollback_rate"]["total_rolled_back"] == 1
    finally:
        box.app.state.repo.close()

    # 8) OBSERVE mode HTTP inbox allows GET and rollback, refuses apply with 409 (`observe_only`).
    obs_box = _build_inbox_app(pg_048.dsn, tenant_a, metabolism_mode="observe")
    try:
        assert obs_box.send("GET", PROPOSALS_PATH).status_code == 200
        refused = obs_box.send(
            "POST",
            APPLY_PATH,
            body={
                "proposal_ids": [prop_a.proposal_id],
                "expected_policy_version": dom.POLICY_VERSION,
                "expected_fingerprints": {prop_a.proposal_id: fp_a},
            },
        )
        assert refused.status_code == 409
        assert "observe_only" in refused.json().get("reasons", [])
    finally:
        obs_box.app.state.repo.close()


# ---------------------------------------------------------------------------
# 6. Migration `048_metabolism_apply.sql`: Additive-Only, Forced RLS & Grants
# ---------------------------------------------------------------------------


def test_migration_048_static_contract_additive_only_and_forced_rls():
    assert MIGRATION_PATH.is_file(), f"Missing target migration: {MIGRATION_PATH}"
    sql_text = MIGRATION_PATH.read_text(encoding="utf-8")
    normalized = " ".join(sql_text.lower().split())

    # Additive column on documents without breaking existing 001..047 migrations or 014 RLS.
    assert "alter table public.documents add column if not exists metabolism_status" in normalized
    for status_val in ("quarantine", "cold_archive", "composted"):
        assert f"'{status_val}'" in normalized

    for table in NEW_TABLES:
        assert f"create table if not exists public.{table}" in normalized
        assert f"alter table public.{table} enable row level security" in normalized
        assert f"alter table public.{table} force row level security" in normalized

    # Revoke from PUBLIC/knowgate_app and Supabase API roles.
    assert "revoke all on table" in normalized
    for role in ("anon", "authenticated", "service_role"):
        assert role in normalized, f"048 must guard Supabase role {role!r}"

    # Strictly additive: no DROP TABLE/COLUMN/CONSTRAINT, no triggers on documents, no incinerate action allowed.
    for forbidden_re, msg in (
        (r"\bdrop\s+table\b", "048 must be additive-only (no DROP TABLE)"),
        (r"\bdrop\s+column\b", "048 must be additive-only (no DROP COLUMN)"),
        (r"\bdrop\s+constraint\b", "048 must not drop existing constraints on documents"),
        (r"create\s+trigger\b[^;]*\bon\s+(?:public\.)?documents\b", "048 must not attach triggers to documents"),
        (r"'incinerate'", "048 batch tables must not allow 'incinerate' action"),
    ):
        assert not re.search(forbidden_re, normalized), msg


def test_migration_048_pg16_idempotency_forced_rls_grants_and_tenantless_save_document(pg_048):
    mod = _apply_mod()
    tenant_a = _fresh_tenant("rls48-a")
    tenant_b = _fresh_tenant("rls48-b")
    embedder = DeterministicEmbeddingAdapter()
    svc = KnowledgeService(
        repo=pg_048.repo,
        connector=MarkdownFileConnector(),
        embedder=embedder,
        freshness=GitHashFreshnessAdapter(),
    )
    ledger = PostgresMetabolismLedger(pg_048.repo, mode=MetabolismMode.PROPOSE)
    applier = mod.PostgresMetabolismApplier(
        pg_048.repo, ledger, mode=MetabolismMode.PROPOSE, connector=MarkdownFileConnector(), embedder=embedder
    )
    stack = SimpleNamespace(repo=pg_048.repo, svc=svc, ledger=ledger, applier=applier, embedder=embedder)

    # Phase 1 Trap #6: PostgresKnowledgeRepository.save_document runs WITHOUT app.tenant_id; MUST succeed after 048.
    doc_a, fp_a = _ingest_and_record(stack, tenant_id=tenant_a, title="RLS48 Doc", content="rls48_body_text")
    raw_doc = DocumentRecord(
        tenant_id=tenant_a,
        workspace_id="ws-core",
        title="Direct Save Without Tenant GUC",
        tier=KnowledgeTier.GROUP,
        owner_id="owner-1",
        allowed_roles=["ops"],
        source_filename="direct.md",
    )
    raw_chunk = ChunkRecord(
        document_id=raw_doc.id,
        tenant_id=raw_doc.tenant_id,
        workspace_id=raw_doc.workspace_id,
        chunk_index=0,
        section_path="root",
        raw_text="direct save text",
        contextual_text="direct save text",
        embedding=[0.01] * 768,
        tier=raw_doc.tier,
        owner_id=raw_doc.owner_id,
        allowed_roles=["ops"],
        scope_labels={},
        doc_status=DocumentStatus.ACTIVE,
    )
    assert pg_048.repo.save_document(raw_doc, [raw_chunk]).id == raw_doc.id

    # Seed 1 staged proposal + 1 applied batch + 1 batch item in tenant_a.
    prop = _make_proposal(doc_a, fp_a, dom.MetabolismAction.DEMOTE_QUARANTINE)
    applier.stage_proposals(tenant_a, [prop])
    applied = applier.apply_batch(
        [prop], _make_approval((prop.proposal_id,), tenant_id=tenant_a), tenant_id=tenant_a, owner_id="owner-1", now=NOW
    )

    with psycopg.connect(pg_048.dsn, autocommit=True) as app:
        # 1) Forced RLS and exact knowgate_app privileges (SELECT, INSERT, UPDATE — no DELETE/TRUNCATE).
        for table in NEW_TABLES:
            forced, held = app.execute(
                """SELECT relrowsecurity AND relforcerowsecurity,
                          ARRAY(SELECT p FROM unnest(%s::text[]) p WHERE has_table_privilege(c.oid, p))
                   FROM pg_class c WHERE oid = to_regclass(%s)""",
                (PRIVILEGES, f"public.{table}"),
            ).fetchone()
            assert (forced, held) == (True, ["SELECT", "INSERT", "UPDATE"]), (table, forced, held)

        # 2) Forced RLS tenant isolation: unset, empty, and tenant_b all see 0 rows & cannot write.
        for who, expected_visible in ((None, 0), ("", 0), (tenant_b, 0), (tenant_a, 1)):
            if who is not None:
                app.execute("SELECT set_config('app.tenant_id', %s, false)", (who,))
            for table in NEW_TABLES:
                seen = app.execute(f"SELECT count(*) FROM public.{table}").fetchone()[0]
                assert seen == expected_visible, (who, table, seen)
            with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
                app.execute(
                    """INSERT INTO public.metabolism_batches
                           (tenant_id, batch_id, approval_id, owner_id, policy_version, status,
                            applied_count, rolled_back_count, batch_version, applied_at)
                       VALUES ('t-unowned', 'b-x', 'a-x', 'o', 'metabolism.v1', 'applied', 1, 0, 1, now())"""
                )

        # 3) DB-level audit protection: DELETE/TRUNCATE rejected; duplicate approval_id and incinerate rejected.
        app.execute("SELECT set_config('app.tenant_id', %s, false)", (tenant_a,))
        for table in NEW_TABLES:
            with pytest.raises(psycopg.Error):
                app.execute(f"DELETE FROM public.{table}")
            with pytest.raises(psycopg.Error):
                app.execute(f"TRUNCATE public.{table}")

        # Duplicate (tenant_id, approval_id) rejected at DB UNIQUE level.
        with pytest.raises(psycopg.errors.UniqueViolation):
            app.execute(
                """INSERT INTO public.metabolism_batches
                       (tenant_id, batch_id, approval_id, owner_id, policy_version, status,
                        applied_count, rolled_back_count, batch_version, applied_at)
                   VALUES (%s, 'b-dup-appr', %s, 'owner-1', 'metabolism.v1', 'applied', 1, 0, 1, now())""",
                (tenant_a, applied.approval_id),
            )

        # rolled_back_count > applied_count rejected at DB CHECK level.
        with pytest.raises(psycopg.errors.CheckViolation):
            app.execute(
                """INSERT INTO public.metabolism_batches
                       (tenant_id, batch_id, approval_id, owner_id, policy_version, status,
                        applied_count, rolled_back_count, batch_version, applied_at)
                   VALUES (%s, 'b-bad-cnt', 'appr-bad-cnt', 'owner-1', 'metabolism.v1', 'applied', 1, 2, 1, now())""",
                (tenant_a,),
            )

        # INCINERATE action rejected at DB CHECK level.
        with pytest.raises(psycopg.errors.CheckViolation):
            app.execute(
                """INSERT INTO public.metabolism_proposals
                       (tenant_id, proposal_id, document_id, content_fingerprint, recommended_action,
                        target_status, reasons, policy_version, status)
                   VALUES (%s, 'p-burn', %s, %s, 'incinerate', NULL, ARRAY['burn'], 'metabolism.v1', 'pending')""",
                (tenant_a, str(doc_a.id), fp_a),
            )


# ---------------------------------------------------------------------------
# 7. Block Boundaries & Public OSS Hygiene
# ---------------------------------------------------------------------------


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


def test_blocks_toml_registers_apply_in_metabolism_ops_block():
    assert BLOCKS_TOML_PATH.is_file()
    spec = tomllib.loads(BLOCKS_TOML_PATH.read_text(encoding="utf-8"))
    metabolism_block = spec["blocks"]["metabolism"]
    assert metabolism_block["layer"] == "ops"
    assert APPLY_MODULE_NAME in metabolism_block["modules"]


def test_apply_and_folder_sync_ast_respect_ops_and_plug_boundaries():
    assert APPLY_MODULE_PATH.is_file(), f"Missing target module: {APPLY_MODULE_PATH}"

    # 1) apply.py (and optional metabolism/web.py) must never import other ops blocks or host blocks.
    forbidden_ops_and_host = (
        "knowgate.improve.apply_rules",
        "knowgate.improve.budget",
        "knowgate.improve.gates",
        "knowgate.improve.loop",
        "knowgate.improve.signals",
        "knowgate.improve.plan_binding",
        "knowgate.improve.store",
        "knowgate.approvals",
        "knowgate.tasks.service",
        "knowgate.tasks.store",
        "knowgate.tasks.runner",
        "knowgate.tasks.cycle",
        "knowgate.status.service",
        "knowgate.status.web",
        "knowgate.status.rules",
        "knowgate.skills",
        "knowgate.eval.company_store",
        "knowgate.eval.company_web",
        "knowgate.demo",
        "knowgate.api",
        "knowgate.cli",
        "knowgate.config",
        "knowgate.security",
    )
    targets = [APPLY_MODULE_PATH]
    if WEB_MODULE_PATH.is_file():
        targets.append(WEB_MODULE_PATH)

    for target in targets:
        tree = ast.parse(target.read_text(encoding="utf-8"), filename=str(target))
        imported = _extract_imported_modules(tree, package="knowgate.metabolism")
        violations = [
            name
            for name in sorted(imported)
            if name.startswith("<")
            or any(name == prefix or name.startswith(prefix + ".") for prefix in forbidden_ops_and_host)
        ]
        assert violations == [], f"Boundary violations in {target.name}: {violations}"

    # 2) folder_sync.py is in plug/ingest and must NEVER import ops knowgate.metabolism.
    fs_tree = ast.parse(FOLDER_SYNC_PATH.read_text(encoding="utf-8"), filename=str(FOLDER_SYNC_PATH))
    fs_imported = _extract_imported_modules(fs_tree, package="knowgate.services")
    assert not any(
        name == "knowgate.metabolism" or name.startswith("knowgate.metabolism.") for name in fs_imported
    ), f"folder_sync.py (plug) must not import knowgate.metabolism (ops): {sorted(fs_imported)}"


def test_boundaries_gate_passes_with_zero_known_violations_for_pr7():
    assert APPLY_MODULE_PATH.is_file(), f"Missing target module: {APPLY_MODULE_PATH}"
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
    assert report["blocks"].get("metabolism", 0) >= 6


def test_pr7_files_pass_public_oss_hygiene():
    assert APPLY_MODULE_PATH.is_file(), f"Missing target module: {APPLY_MODULE_PATH}"
    assert MIGRATION_PATH.is_file(), f"Missing target migration: {MIGRATION_PATH}"

    local_home_re = re.compile(r"(?:/Us" + r"ers/|/ho" + r"me/|[A-Za-z]:\\\\Us" + r"ers\\\\)")
    email_re = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
    rfc2606_domains = frozenset({"example.com", "example.org", "example.net", "example.invalid"})

    prod_targets = [APPLY_MODULE_PATH, MIGRATION_PATH, FOLDER_SYNC_PATH]
    if WEB_MODULE_PATH.is_file():
        prod_targets.append(WEB_MODULE_PATH)

    for target in prod_targets:
        text = target.read_text(encoding="utf-8")
        assert not (contains_secret if target == FOLDER_SYNC_PATH else has_any_secret_in_full)(text), f"secret pattern detected in {target.name}"
        assert not local_home_re.search(text), f"local filesystem path detected in {target.name}"
        assert not email_re.search(text), f"email address detected in {target.name}"

    test_text = Path(__file__).resolve().read_text(encoding="utf-8")
    assert not has_any_secret_in_full(test_text), "secret pattern detected in contract test"
    assert not local_home_re.search(test_text), "local filesystem path detected in contract test"
    non_example_emails = [m.group(0) for m in email_re.finditer(test_text) if m.group(1).lower() not in rfc2606_domains]
    assert non_example_emails == [], f"non-RFC2606 email address detected in contract test: {non_example_emails}"
