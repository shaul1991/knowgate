"""Wave 6 PR 3 contract tests: Room 1 immutable ledger (`knowgate.metabolism.ledger`) + migration `047`.

Executable failing contract tests written ahead of implementation for HUB-713 PR 3:
1. Fail-Closed default OFF (`KNOWGATE_METABOLISM_MODE` in `off|observe|propose`, 0 DB access & 0 writes when `off`).
2. Core / ops block boundary (`[blocks.metabolism]` in `blocks.toml`, imports `knowgate.domain.metabolism`,
   never imports other `ops` or `host` blocks, `check_boundaries.py --runtime-check` has 0 known violations).
3. `db/migrations/047_metabolism_ledger.sql`: additive-only, independent of `046` (`045+047` and `045+046+047`),
   2x idempotent, Forced RLS on `knowledge_events` and `knowledge_bodies`, append-only `knowgate_app` grants on
   `knowledge_events` (`UPDATE`/`DELETE` denied at DB level), 500MB Git-folder body exclusion on `knowledge_bodies`,
   and incineration-gated `DELETE` on `knowledge_bodies`.
4. `AccessEnvelope.scope_labels` duplicate-key preservation or explicit refusal (no silent `dict()` overwrite).
5. Compatibility with tenant-GUC-less `PostgresKnowledgeRepository.save_document` (Phase 1 trap #6).
6. Unified `MetabolismLedgerPort` (`InMemoryMetabolismLedger` + `PostgresMetabolismLedger`) lossless round-trip
   into PR 2 `rebuild_room2_state`.
7. Public OSS hygiene checks (zero secrets, personal emails, or local home paths).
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
from uuid import uuid4

import hub_pg
import psycopg
import pytest
from cycle_pg import PRIVILEGES, apply_migrations
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from pydantic import ValidationError

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain import metabolism as dom
from knowgate.domain.models import (
    ChunkRecord,
    DocumentRecord,
    DocumentStatus,
    KnowledgeTier,
    Principal,
)
from knowgate.domain.secret_text import has_any_secret_in_full

ROOT = Path(__file__).resolve().parents[1]
LEDGER_MODULE_NAME = "knowgate.metabolism.ledger"
LEDGER_MODULE_PATH = ROOT / "src" / "knowgate" / "metabolism" / "ledger.py"
MIGRATION_NAME = "047_metabolism_ledger.sql"
MIGRATION_PATH = ROOT / "db" / "migrations" / MIGRATION_NAME
BLOCKS_TOML_PATH = ROOT / "tools" / "boundaries" / "blocks.toml"
CHECK_BOUNDARIES_SCRIPT = ROOT / "tools" / "check_boundaries.py"

TABLES = ("knowledge_events", "knowledge_bodies")
REQUIRED_EVENT_COLUMNS = (
    "tenant_id",
    "event_id",
    "sequence",
    "event_kind",
    "document_id",
    "content_fingerprint",
    "body_ref",
    "knowledge_kind",
    "access_envelope",
    "occurred_at",
    "completed_at",
    "target_status",
    "source_document_ids",
    "approval_id",
    "reason",
)
REQUIRED_BODY_COLUMNS = (
    "tenant_id",
    "document_id",
    "content_fingerprint",
    "body_ref",
    "source_type",
    "raw_content",
    "recorded_at",
)

# Exact PR 1 046 DDL used only when testing 045+046+047 before 046 is merged onto this branch.
PR1_046_FALLBACK_SQL = """
ALTER TABLE public.paid_call_reservations
    ADD COLUMN IF NOT EXISTS is_automatic boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS budget_scope text NOT NULL DEFAULT 'general'
        CHECK (budget_scope IN ('general', 'improve', 'metabolism')),
    ADD COLUMN IF NOT EXISTS pre_approval_month_kst text
        CHECK (pre_approval_month_kst ~ '^[0-9]{4}-(0[1-9]|1[0-2])$')
        CHECK (NOT is_automatic OR (budget_scope = 'metabolism' AND pre_approval_month_kst IS NOT NULL)),
    ADD COLUMN IF NOT EXISTS pre_approval_cap_krw numeric(18, 6)
        CHECK (pre_approval_cap_krw > 0 AND pre_approval_cap_krw <= 50000)
        CHECK ((pre_approval_cap_krw IS NULL) = (pre_approval_month_kst IS NULL));
"""

NOW = datetime(2027, 5, 1, 12, 0, tzinfo=UTC)
DAY = timedelta(days=1)

RAW_WORK = "Temporary investigation note for task wrap-up."
RAW_EPHEM = "Short-lived deployment checklist for release candidate."
RAW_EVER = "Core invariant: every write is tenant-isolated."
RAW_SUMMARY = "Always verify migration idempotency twice before rollout."

FP_WORK = dom.fingerprint_content(RAW_WORK)
FP_EPHEM = dom.fingerprint_content(RAW_EPHEM)
FP_EVER = dom.fingerprint_content(RAW_EVER)
FP_SUMMARY = dom.fingerprint_content(RAW_SUMMARY)


def _ledger_mod():
    """Import the target ops ledger module inside tests so missing-module failures are FAILED, not fixture ERROR."""
    return importlib.import_module(LEDGER_MODULE_NAME)


def _make_access(tenant_id: str = "tenant-alpha", **overrides) -> dom.AccessEnvelope:
    defaults = {
        "tenant_id": tenant_id,
        "workspace_id": "ws-core",
        "tier": KnowledgeTier.GROUP,
        "owner_id": "owner-1",
        "allowed_roles": ("dev", "ops"),
        "scope_labels": (("env", "prod"), ("region", "kr")),
    }
    defaults.update(overrides)
    return dom.AccessEnvelope(**defaults)


def _make_event(
    sequence: int,
    kind: dom.LedgerEventKind,
    *,
    tenant_id: str = "tenant-alpha",
    **overrides,
) -> dom.LedgerEvent:
    defaults = {
        "event_id": f"evt-{tenant_id}-{sequence}",
        "sequence": sequence,
        "kind": kind,
        "document_id": "doc-1",
        "content_fingerprint": FP_EPHEM,
        "body_ref": f"body://{tenant_id}/doc-1/v{sequence}",
        "knowledge_kind": dom.KnowledgeKind.EPHEMERAL,
        "access": _make_access(tenant_id=tenant_id),
        "occurred_at": NOW - (30 - sequence) * DAY,
        "completed_at": None,
        "target_status": None,
        "source_document_ids": (),
        "approval_id": None,
        "reason": None,
    }
    defaults.update(overrides)
    return dom.LedgerEvent(**defaults)


def _make_body(
    mod,
    *,
    tenant_id: str = "tenant-alpha",
    document_id: str = "doc-1",
    raw_content: str = RAW_EPHEM,
    source_type: str = "mcp_memory",
    **overrides,
):
    fp = dom.fingerprint_content(raw_content)
    defaults = {
        "tenant_id": tenant_id,
        "document_id": document_id,
        "content_fingerprint": fp,
        "body_ref": f"body://{tenant_id}/{document_id}/{fp[-12:]}",
        "source_type": source_type,
        "raw_content": raw_content,
        "recorded_at": NOW,
    }
    defaults.update(overrides)
    return mod.KnowledgeBody(**defaults)


def _make_doc(
    *,
    tenant_id: str = "tenant-alpha",
    source_type: str = "mcp_memory",
    source_filename: str = "notes/memo.md",
    raw_content: str | None = RAW_WORK,
    linked_repo: str | None = None,
) -> DocumentRecord:
    return DocumentRecord(
        tenant_id=tenant_id,
        workspace_id="ws-core",
        title="Sample Metabolism Document",
        tier=KnowledgeTier.GROUP,
        owner_id="owner-1",
        allowed_roles=["dev", "ops"],
        scope_labels={"env": "prod", "region": "kr"},
        status=DocumentStatus.ACTIVE,
        source_type=source_type,
        source_filename=source_filename,
        raw_content=raw_content,
        linked_repo=linked_repo,
    )


def _make_chunk(doc: DocumentRecord, text: str) -> ChunkRecord:
    return ChunkRecord(
        document_id=doc.id,
        tenant_id=doc.tenant_id,
        workspace_id=doc.workspace_id,
        chunk_index=0,
        section_path="root",
        raw_text=text,
        contextual_text=text,
        embedding=[0.01] * 768,
        tier=doc.tier,
        owner_id=doc.owner_id,
        allowed_roles=list(doc.allowed_roles),
        scope_labels=dict(doc.scope_labels),
        tags=list(doc.tags),
        doc_status=doc.status,
    )


def _schema_snapshot(admin: psycopg.Connection) -> list[list[tuple]]:
    names = [f"public.{table}" for table in TABLES]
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
    """Repository double that fails the test immediately if any DB connection or method is touched."""

    def open(self) -> None:
        raise AssertionError("DB repo.open() must not be called when KNOWGATE_METABOLISM_MODE is off")

    def _connect(self):
        raise AssertionError("DB repo._connect() must not be called when KNOWGATE_METABOLISM_MODE is off")

    def __getattr__(self, name: str):
        raise AssertionError(f"DB repo.{name} must not be accessed when KNOWGATE_METABOLISM_MODE is off")


@pytest.fixture(scope="module")
def pg_admin_url() -> str:
    return os.getenv(hub_pg.ADMIN_ENV) or hub_pg.missing_postgres()


@pytest.fixture(scope="module")
def pg_047(pg_admin_url: str):
    """Disposable PG16 database with 001..045 + 047 applied twice (independent of 046)."""
    if not MIGRATION_PATH.is_file():
        pytest.fail(f"Missing target migration: {MIGRATION_PATH}", pytrace=False)
    base_045 = [p.name for p in sorted(hub_pg.MIGRATIONS.glob("*.sql")) if p.name < "046_"]
    with hub_pg.provisioned_dsn(pg_admin_url) as dsn:
        admin_dsn = make_conninfo(pg_admin_url, dbname=conninfo_to_dict(dsn)["dbname"])
        apply_migrations(pg_admin_url, dsn, *base_045, MIGRATION_NAME)
        with psycopg.connect(admin_dsn, autocommit=True) as admin:
            before = _schema_snapshot(admin)
            apply_migrations(pg_admin_url, dsn, MIGRATION_NAME)
            assert _schema_snapshot(admin) == before
            with PostgresKnowledgeRepository(dsn) as repo:
                yield SimpleNamespace(dsn=dsn, admin=admin, repo=repo, admin_url=pg_admin_url)


@pytest.fixture(params=["memory", "postgres"])
def backend(request) -> str:
    if request.param == "postgres":
        request.getfixturevalue("pg_047")
    return request.param


def _open_ledger(mod, backend: str, request, *, mode=None):
    resolved_mode = mod.MetabolismMode.OBSERVE if mode is None else mode
    if backend == "memory":
        return mod.InMemoryMetabolismLedger(mode=resolved_mode)
    pg = request.getfixturevalue("pg_047")
    return mod.PostgresMetabolismLedger(pg.repo, mode=resolved_mode)


def _fresh_tenant(prefix: str = "t") -> str:
    return f"{prefix}-{uuid4().hex[:12]}"


# ---------------------------------------------------------------------------
# 1. Default OFF Fail-Closed (`KNOWGATE_METABOLISM_MODE`)
# ---------------------------------------------------------------------------


def test_metabolism_mode_enum_and_default_off_fail_closed(monkeypatch):
    mod = _ledger_mod()
    assert mod.METABOLISM_MODE_ENV == "KNOWGATE_METABOLISM_MODE"
    assert {m.value for m in mod.MetabolismMode} == {"off", "observe", "propose"}

    monkeypatch.delenv(mod.METABOLISM_MODE_ENV, raising=False)
    assert mod.resolve_metabolism_mode() is mod.MetabolismMode.OFF
    assert mod.resolve_metabolism_mode(None) is mod.MetabolismMode.OFF
    assert mod.resolve_metabolism_mode("") is mod.MetabolismMode.OFF
    assert mod.resolve_metabolism_mode("   ") is mod.MetabolismMode.OFF

    for literal, expected in (
        ("off", mod.MetabolismMode.OFF),
        ("observe", mod.MetabolismMode.OBSERVE),
        ("propose", mod.MetabolismMode.PROPOSE),
    ):
        assert mod.resolve_metabolism_mode(literal) is expected
        assert mod.resolve_metabolism_mode(env={mod.METABOLISM_MODE_ENV: literal}) is expected

    # Invalid values must Fail-Closed: either raise ValueError or resolve strictly to OFF (never observe/propose).
    for invalid in ("auto", "on", "true", "1", "apply", "enabled", "invalid"):
        try:
            resolved = mod.resolve_metabolism_mode(invalid)
        except ValueError:
            pass
        else:
            assert resolved is mod.MetabolismMode.OFF, f"invalid mode {invalid!r} must fail closed"

        try:
            resolved_env = mod.resolve_metabolism_mode(env={mod.METABOLISM_MODE_ENV: invalid})
        except ValueError:
            pass
        else:
            assert resolved_env is mod.MetabolismMode.OFF, f"invalid env mode {invalid!r} must fail closed"

    # Both store implementations default to OFF when KNOWGATE_METABOLISM_MODE is unset.
    mem = mod.InMemoryMetabolismLedger()
    pg_store = mod.PostgresMetabolismLedger(FailOnTouchRepo())
    assert mem.mode is mod.MetabolismMode.OFF
    assert pg_store.mode is mod.MetabolismMode.OFF
    assert isinstance(mem, mod.MetabolismLedgerPort)
    assert isinstance(pg_store, mod.MetabolismLedgerPort)


def test_off_mode_performs_zero_db_access_and_zero_writes(monkeypatch):
    mod = _ledger_mod()
    monkeypatch.delenv(mod.METABOLISM_MODE_ENV, raising=False)

    repo = FailOnTouchRepo()
    pg_off_unset = mod.PostgresMetabolismLedger(repo)
    monkeypatch.setenv(mod.METABOLISM_MODE_ENV, "off")
    pg_off_explicit = mod.PostgresMetabolismLedger(repo)
    mem_off = mod.InMemoryMetabolismLedger()
    tenant_id = _fresh_tenant("off")
    evt = _make_event(1, dom.LedgerEventKind.RECORDED, tenant_id=tenant_id)
    body = _make_body(mod, tenant_id=tenant_id)
    doc = _make_doc(tenant_id=tenant_id)

    for ledger in (pg_off_unset, pg_off_explicit, mem_off):
        assert ledger.mode is mod.MetabolismMode.OFF
        assert ledger.append_event(evt) is None
        assert ledger.list_events(tenant_id) == ()
        assert ledger.store_body(body) is None
        assert ledger.get_body(tenant_id, body.document_id, body.content_fingerprint) is None
        assert ledger.delete_body(tenant_id, body.document_id, body.content_fingerprint) is False
        assert ledger.record_document_saved(doc, raw_content=RAW_WORK) is None


# ---------------------------------------------------------------------------
# 2. Core / Ops Block Boundary Contract (`blocks.toml`, AST, `check_boundaries.py`)
# ---------------------------------------------------------------------------


def _extract_imported_modules(tree: ast.AST) -> set[str]:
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
                    imported.add(f"knowgate.metabolism.{node.module}")
            elif node.module:
                imported.add(node.module)
        elif isinstance(node, ast.Call):
            func_name = node.func.id if isinstance(node.func, ast.Name) else getattr(node.func, "attr", "")
            if func_name in {"import_module", "__import__"}:
                if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    imported.add(node.args[0].value)
                else:
                    imported.add("<dynamic-import>")
    return imported


def test_metabolism_ledger_registered_as_ops_block_in_blocks_toml():
    assert BLOCKS_TOML_PATH.is_file()
    spec = tomllib.loads(BLOCKS_TOML_PATH.read_text(encoding="utf-8"))
    blocks = spec["blocks"]
    assert "metabolism" in blocks, "blocks.toml must define [blocks.metabolism]"
    metabolism_block = blocks["metabolism"]
    assert metabolism_block["layer"] == "ops"
    assert "knowgate.metabolism" in metabolism_block["modules"]
    assert LEDGER_MODULE_NAME in metabolism_block["modules"]


def test_metabolism_ledger_ast_imports_domain_metabolism_and_forbids_other_ops_or_host_blocks():
    assert LEDGER_MODULE_PATH.is_file(), f"Missing target ledger module: {LEDGER_MODULE_PATH}"
    tree = ast.parse(LEDGER_MODULE_PATH.read_text(encoding="utf-8"), filename=str(LEDGER_MODULE_PATH))
    imported = _extract_imported_modules(tree)

    assert any(
        mod == "knowgate.domain.metabolism" or mod.startswith("knowgate.domain.metabolism.")
        for mod in imported
    ), "knowgate.metabolism.ledger must import pure contracts from knowgate.domain.metabolism"

    forbidden_prefixes = (
        # Other isolated ops blocks
        "knowgate.improve",
        "knowgate.tasks",
        "knowgate.approvals",
        "knowgate.status",
        "knowgate.skills",
        "knowgate.eval",
        "knowgate.demo",
        # Host layer blocks
        "knowgate.api",
        "knowgate.cli",
        "knowgate.config",
        "knowgate.security",
        # Unrelated plug blocks
        "knowgate.auth",
        "knowgate.mcp",
        "knowgate.wiki",
        "knowgate.live_tools",
        "knowgate.integrations",
        "knowgate.adapters.ai",
        "knowgate.services",
    )
    allowed_knowgate = {
        "knowgate.domain.metabolism",
        "knowgate.domain.models",
        "knowgate.adapters.storage.postgres_repo",
    }

    violations: list[str] = []
    for mod in sorted(imported):
        if mod.startswith("<"):
            violations.append(f"disallowed relative/dynamic import: {mod}")
            continue
        if mod == "knowgate" or mod.startswith("knowgate."):
            if any(mod == prefix or mod.startswith(prefix + ".") for prefix in forbidden_prefixes):
                violations.append(f"forbidden cross-block import: {mod}")
            elif mod not in allowed_knowgate and not mod.startswith("knowgate.metabolism."):
                violations.append(f"unexpected knowgate import in metabolism.ledger: {mod}")

    assert violations == [], f"Boundary violations in {LEDGER_MODULE_PATH.name}: {violations}"


def test_boundaries_gate_passes_with_zero_known_violations():
    assert LEDGER_MODULE_PATH.is_file(), f"Missing target ledger module: {LEDGER_MODULE_PATH}"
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
    assert report["blocks"].get("metabolism", 0) >= 2


# ---------------------------------------------------------------------------
# 3. `AccessEnvelope.scope_labels` Duplicate-Key Loss Prevention (PR 2 Audit Memo)
# ---------------------------------------------------------------------------


def test_scope_labels_serialize_as_sorted_pairs_array_not_dict():
    mod = _ledger_mod()
    access = _make_access(scope_labels=(("region", "kr"), ("env", "prod")))
    serialized = mod.serialize_access_envelope(access)

    assert isinstance(serialized, dict)
    assert serialized["tenant_id"] == access.tenant_id
    assert isinstance(serialized["scope_labels"], list), "scope_labels must serialize as a JSON list of [key, value] pairs"
    assert serialized["scope_labels"] == [["env", "prod"], ["region", "kr"]]

    restored = mod.deserialize_access_envelope(serialized)
    assert restored == access

    # Malformed or dict-shaped scope_labels must be rejected Fail-Closed (never silently coerced).
    for bad_scope in ({"env": "prod"}, [["env"]], [["env", "prod", "extra"]], "env=prod"):
        bad_payload = {**serialized, "scope_labels": bad_scope}
        with pytest.raises(ValueError):
            mod.deserialize_access_envelope(bad_payload)


def test_duplicate_scope_label_keys_never_silently_overwrite_or_shift_acl(backend, request):
    mod = _ledger_mod()
    tenant_id = _fresh_tenant("dupkey")
    conflicting = _make_access(
        tenant_id=tenant_id,
        scope_labels=(("env", "dev"), ("env", "prod")),
    )
    dev_user = Principal(user_id="u1", roles=["dev"], tenant_id=tenant_id, workspace_id="ws-core", context={"env": "dev"})
    prod_user = Principal(user_id="u2", roles=["dev"], tenant_id=tenant_id, workspace_id="ws-core", context={"env": "prod"})
    assert not conflicting.allows(dev_user)
    assert not conflicting.allows(prod_user)

    # Direct serializer check: either explicit ValueError refusal OR lossless sorted pair-array preservation.
    try:
        serialized = mod.serialize_access_envelope(conflicting)
    except ValueError:
        serializer_rejected = True
    else:
        serializer_rejected = False
        assert serialized["scope_labels"] == [["env", "dev"], ["env", "prod"]]
        restored = mod.deserialize_access_envelope(serialized)
        assert restored.scope_labels == (("env", "dev"), ("env", "prod"))
        assert not restored.allows(dev_user)
        assert not restored.allows(prod_user)

    # Full ledger persistence round-trip check (both InMemory and PostgreSQL JSONB).
    ledger = _open_ledger(mod, backend, request, mode=mod.MetabolismMode.OBSERVE)
    event = _make_event(1, dom.LedgerEventKind.RECORDED, tenant_id=tenant_id, access=conflicting)
    try:
        ledger.append_event(event)
    except ValueError:
        # Explicit Fail-Closed refusal of duplicate scope_label keys is allowed and leaves 0 rows written.
        assert ledger.list_events(tenant_id) == ()
    else:
        assert not serializer_rejected, "ledger must not bypass serializer rejection"
        stored = ledger.list_events(tenant_id)
        assert len(stored) == 1
        restored_access = stored[0].access
        assert restored_access.scope_labels == (("env", "dev"), ("env", "prod"))
        assert not restored_access.allows(dev_user)
        assert not restored_access.allows(prod_user)


# ---------------------------------------------------------------------------
# 4. Body Storage Eligibility (500MB Rule) & Incineration-Gated Deletion
# ---------------------------------------------------------------------------


def test_should_persist_body_allows_memory_and_upload_and_excludes_git_folder():
    mod = _ledger_mod()
    assert mod.should_persist_body("mcp_memory") is True
    assert mod.should_persist_body("upload") is True
    assert mod.should_persist_body("local_sync") is False
    assert mod.should_persist_body("git_folder") is False
    assert mod.should_persist_body("") is False

    # KnowledgeBody rejects Git-folder source_type and fingerprint mismatch Fail-Closed.
    with pytest.raises((ValidationError, ValueError)):
        _make_body(mod, source_type="local_sync")
    with pytest.raises((ValidationError, ValueError)):
        _make_body(mod, raw_content=RAW_EPHEM, content_fingerprint=FP_WORK)


def test_ledger_port_body_storage_and_incineration_gated_deletion(backend, request):
    mod = _ledger_mod()
    ledger = _open_ledger(mod, backend, request, mode=mod.MetabolismMode.PROPOSE)
    tenant_a = _fresh_tenant("body-a")
    tenant_b = _fresh_tenant("body-b")

    body_memo = _make_body(mod, tenant_id=tenant_a, document_id="doc-memo", raw_content=RAW_EPHEM, source_type="mcp_memory")
    body_upload = _make_body(mod, tenant_id=tenant_a, document_id="doc-up", raw_content=RAW_WORK, source_type="upload")

    assert ledger.store_body(body_memo) == body_memo
    assert ledger.store_body(body_upload) == body_upload
    assert ledger.get_body(tenant_a, "doc-memo", FP_EPHEM) == body_memo
    assert ledger.get_body(tenant_a, "doc-up", FP_WORK) == body_upload
    # Cross-tenant body read returns None.
    assert ledger.get_body(tenant_b, "doc-memo", FP_EPHEM) is None

    # 1) Deletion without ANY ledger event -> Fail-Closed refusal, body remains intact.
    with pytest.raises(dom.MetabolismForbiddenTransition):
        ledger.delete_body(tenant_a, "doc-memo", FP_EPHEM)
    assert ledger.get_body(tenant_a, "doc-memo", FP_EPHEM) == body_memo

    # 2) Deletion after RECORDED + INCINERATION_REQUESTED (grace pending only) -> still refused.
    ledger.append_event(_make_event(1, dom.LedgerEventKind.RECORDED, tenant_id=tenant_a, document_id="doc-memo", content_fingerprint=FP_EPHEM))
    ledger.append_event(
        _make_event(
            2,
            dom.LedgerEventKind.INCINERATION_REQUESTED,
            tenant_id=tenant_a,
            document_id="doc-memo",
            content_fingerprint=FP_EPHEM,
            reason="grace started",
        )
    )
    with pytest.raises(dom.MetabolismForbiddenTransition):
        ledger.delete_body(tenant_a, "doc-memo", FP_EPHEM)
    assert ledger.get_body(tenant_a, "doc-memo", FP_EPHEM) == body_memo

    # 3) Approved INCINERATED event for a DIFFERENT document, fingerprint, or tenant does NOT authorize doc-memo deletion.
    ledger.append_event(
        _make_event(
            3,
            dom.LedgerEventKind.INCINERATED,
            tenant_id=tenant_a,
            document_id="doc-other",
            content_fingerprint=FP_EPHEM,
            body_ref=None,
            approval_id="incin-other-doc",
            reason="different doc",
        )
    )
    ledger.append_event(
        _make_event(
            4,
            dom.LedgerEventKind.INCINERATED,
            tenant_id=tenant_a,
            document_id="doc-memo",
            content_fingerprint=FP_WORK,
            body_ref=None,
            approval_id="incin-other-fp",
            reason="different fingerprint",
        )
    )
    ledger.append_event(
        _make_event(
            1,
            dom.LedgerEventKind.INCINERATED,
            tenant_id=tenant_b,
            document_id="doc-memo",
            content_fingerprint=FP_EPHEM,
            body_ref=None,
            approval_id="incin-other-tenant",
            reason="different tenant",
        )
    )
    with pytest.raises(dom.MetabolismForbiddenTransition):
        ledger.delete_body(tenant_a, "doc-memo", FP_EPHEM)
    assert ledger.get_body(tenant_a, "doc-memo", FP_EPHEM) == body_memo

    # 4) Exact matching approved INCINERATED event -> deletion succeeds, ledger events stay 100% intact.
    ledger.append_event(
        _make_event(
            5,
            dom.LedgerEventKind.INCINERATED,
            tenant_id=tenant_a,
            document_id="doc-memo",
            content_fingerprint=FP_EPHEM,
            body_ref=None,
            approval_id="incin-exact-1",
            reason="confirmed hallucination after 30d grace",
        )
    )
    assert ledger.delete_body(tenant_a, "doc-memo", FP_EPHEM) is True
    assert ledger.get_body(tenant_a, "doc-memo", FP_EPHEM) is None
    # Unrelated body stays untouched, and immutable ledger history remains complete.
    assert ledger.get_body(tenant_a, "doc-up", FP_WORK) == body_upload
    assert len(ledger.list_events(tenant_a)) == 5


# ---------------------------------------------------------------------------
# 5. Document Save Compatibility Without `app.tenant_id` GUC (Phase 1 Trap #6)
# ---------------------------------------------------------------------------


def test_record_document_saved_respects_500mb_git_folder_rule_and_working_completed_at(backend, request):
    mod = _ledger_mod()
    ledger = _open_ledger(mod, backend, request, mode=mod.MetabolismMode.OBSERVE)
    tenant_id = _fresh_tenant("docsave")

    # 1) Git folder sync document (`local_sync`): records fingerprint + path body_ref only, 0 rows in knowledge_bodies.
    git_doc = _make_doc(
        tenant_id=tenant_id,
        source_type="local_sync",
        source_filename="docs/architecture.md",
        raw_content=None,
        linked_repo="org/repo",
    )
    git_event = ledger.record_document_saved(
        git_doc,
        raw_content=RAW_EVER,
        knowledge_kind=dom.KnowledgeKind.EVERGREEN,
        occurred_at=NOW - 5 * DAY,
    )
    assert git_event is not None
    assert git_event.kind is dom.LedgerEventKind.RECORDED
    assert git_event.document_id == str(git_doc.id)
    assert git_event.content_fingerprint == FP_EVER
    assert git_event.body_ref is not None and "docs/architecture.md" in git_event.body_ref
    assert ledger.get_body(tenant_id, str(git_doc.id), FP_EVER) is None

    # 2) Memory document (`mcp_memory`, working + completed_at): stores both immutable event AND body.
    completed_at = NOW - 20 * DAY
    memo_doc = _make_doc(
        tenant_id=tenant_id,
        source_type="mcp_memory",
        source_filename="notes/task-wrap.md",
        raw_content=RAW_WORK,
    )
    memo_event = ledger.record_document_saved(
        memo_doc,
        knowledge_kind=dom.KnowledgeKind.WORKING,
        occurred_at=NOW - 21 * DAY,
        completed_at=completed_at,
    )
    assert memo_event is not None
    assert memo_event.sequence == git_event.sequence + 1
    assert memo_event.knowledge_kind is dom.KnowledgeKind.WORKING
    assert memo_event.completed_at == completed_at
    assert memo_event.body_ref is not None

    stored_body = ledger.get_body(tenant_id, str(memo_doc.id), FP_WORK)
    assert stored_body is not None
    assert stored_body.raw_content == RAW_WORK
    assert stored_body.source_type == "mcp_memory"


def test_postgres_save_document_without_tenant_guc_remains_compatible_and_guc_does_not_leak(pg_047):
    mod = _ledger_mod()
    tenant_a = _fresh_tenant("guc-a")
    tenant_b = _fresh_tenant("guc-b")

    doc_a = _make_doc(tenant_id=tenant_a, source_type="mcp_memory", source_filename="a.md", raw_content=RAW_WORK)
    doc_b = _make_doc(tenant_id=tenant_b, source_type="local_sync", source_filename="b.md", raw_content=None, linked_repo="r/b")

    # 1) Existing postgres_repo.save_document runs without setting app.tenant_id and MUST succeed with 047 applied.
    pg_047.repo.save_document(doc_a, [_make_chunk(doc_a, RAW_WORK)])
    assert pg_047.repo.get_document(doc_a.id) is not None

    # 2) OFF mode writes 0 ledger rows and 0 body rows.
    ledger_off = mod.PostgresMetabolismLedger(pg_047.repo, mode=mod.MetabolismMode.OFF)
    assert ledger_off.record_document_saved(doc_a) is None
    assert pg_047.admin.execute("SELECT count(*) FROM public.knowledge_events WHERE tenant_id = %s", (tenant_a,)).fetchone()[0] == 0
    assert pg_047.admin.execute("SELECT count(*) FROM public.knowledge_bodies WHERE tenant_id = %s", (tenant_a,)).fetchone()[0] == 0

    # 3) Active mode explicitly scopes transaction-local app.tenant_id and writes safely.
    ledger_on = mod.PostgresMetabolismLedger(pg_047.repo, mode=mod.MetabolismMode.OBSERVE)
    saved_event = ledger_on.record_document_saved(doc_a, knowledge_kind=dom.KnowledgeKind.WORKING, completed_at=NOW - 15 * DAY)
    assert saved_event is not None
    assert pg_047.admin.execute("SELECT count(*) FROM public.knowledge_events WHERE tenant_id = %s", (tenant_a,)).fetchone()[0] == 1
    assert pg_047.admin.execute("SELECT count(*) FROM public.knowledge_bodies WHERE tenant_id = %s", (tenant_a,)).fetchone()[0] == 1

    # 4) Pooled connection must NOT leak tenant_a's app.tenant_id GUC to subsequent tenant-GUC-less saves.
    with pg_047.repo._connect() as conn:
        leaked = conn.execute("SELECT NULLIF(current_setting('app.tenant_id', true), '') AS t").fetchone()["t"]
        assert leaked is None
    pg_047.repo.save_document(doc_b, [_make_chunk(doc_b, RAW_EVER)])
    assert pg_047.repo.get_document(doc_b.id) is not None

    # 5) Recording a local_sync document in active mode writes 1 event and 0 rows to knowledge_bodies.
    git_event = ledger_on.record_document_saved(doc_b, raw_content=RAW_EVER, knowledge_kind=dom.KnowledgeKind.EVERGREEN)
    assert git_event is not None
    assert pg_047.admin.execute("SELECT count(*) FROM public.knowledge_events WHERE tenant_id = %s", (tenant_b,)).fetchone()[0] == 1
    assert pg_047.admin.execute("SELECT count(*) FROM public.knowledge_bodies WHERE tenant_id = %s", (tenant_b,)).fetchone()[0] == 0


# ---------------------------------------------------------------------------
# 6. Ledger -> PR 2 `rebuild_room2_state` Deterministic Round-Trip
# ---------------------------------------------------------------------------


def test_ledger_roundtrip_preserves_all_event_fields_and_matches_rebuild_room2_state(backend, request):
    mod = _ledger_mod()
    ledger = _open_ledger(mod, backend, request, mode=mod.MetabolismMode.PROPOSE)
    tenant_id = _fresh_tenant("roundtrip")
    other_tenant = _fresh_tenant("isolated")
    env = _make_access(tenant_id=tenant_id)
    work_completed_at = NOW - 20 * DAY

    events = (
        _make_event(
            1,
            dom.LedgerEventKind.RECORDED,
            tenant_id=tenant_id,
            document_id="doc-work",
            content_fingerprint=FP_WORK,
            body_ref=f"body://{tenant_id}/doc-work",
            knowledge_kind=dom.KnowledgeKind.WORKING,
            access=env,
            occurred_at=NOW - 25 * DAY,
            completed_at=work_completed_at,
        ),
        _make_event(
            2,
            dom.LedgerEventKind.RECORDED,
            tenant_id=tenant_id,
            document_id="doc-ephem",
            content_fingerprint=FP_EPHEM,
            body_ref=f"body://{tenant_id}/doc-ephem",
            knowledge_kind=dom.KnowledgeKind.EPHEMERAL,
            access=env,
            occurred_at=NOW - 24 * DAY,
        ),
        _make_event(
            3,
            dom.LedgerEventKind.RECORDED,
            tenant_id=tenant_id,
            document_id="doc-ever",
            content_fingerprint=FP_EVER,
            body_ref=None,
            knowledge_kind=dom.KnowledgeKind.EVERGREEN,
            access=env,
            occurred_at=NOW - 23 * DAY,
        ),
        _make_event(
            4,
            dom.LedgerEventKind.REVERIFIED,
            tenant_id=tenant_id,
            document_id="doc-ever",
            content_fingerprint=FP_EVER,
            body_ref=None,
            knowledge_kind=dom.KnowledgeKind.EVERGREEN,
            access=env,
            occurred_at=NOW - 10 * DAY,
        ),
        _make_event(
            5,
            dom.LedgerEventKind.STATUS_CHANGED,
            tenant_id=tenant_id,
            document_id="doc-ephem",
            content_fingerprint=FP_EPHEM,
            body_ref=f"body://{tenant_id}/doc-ephem",
            knowledge_kind=dom.KnowledgeKind.EPHEMERAL,
            access=env,
            occurred_at=NOW - 12 * DAY,
            target_status=dom.Room2Status.QUARANTINE,
            approval_id="batch-appr-1",
            reason="two wrong-answer reports plus code drift",
        ),
        _make_event(
            6,
            dom.LedgerEventKind.COMPOST_PROMOTED,
            tenant_id=tenant_id,
            document_id="doc-summary",
            content_fingerprint=FP_SUMMARY,
            body_ref=f"body://{tenant_id}/doc-summary",
            knowledge_kind=dom.KnowledgeKind.EVERGREEN,
            access=env,
            occurred_at=NOW - 5 * DAY,
            source_document_ids=("doc-work",),
            approval_id="batch-appr-2",
            reason="composted completed working document",
        ),
        _make_event(
            7,
            dom.LedgerEventKind.INCINERATION_REQUESTED,
            tenant_id=tenant_id,
            document_id="doc-ephem",
            content_fingerprint=FP_EPHEM,
            body_ref=f"body://{tenant_id}/doc-ephem",
            knowledge_kind=dom.KnowledgeKind.EPHEMERAL,
            access=env,
            occurred_at=NOW - 35 * DAY,
            reason="entered 30-day grace",
        ),
        _make_event(
            8,
            dom.LedgerEventKind.INCINERATED,
            tenant_id=tenant_id,
            document_id="doc-ephem",
            content_fingerprint=FP_EPHEM,
            body_ref=None,
            knowledge_kind=dom.KnowledgeKind.EPHEMERAL,
            access=env,
            occurred_at=NOW - 1 * DAY,
            approval_id="incin-appr-1",
            reason="confirmed hallucination after grace",
        ),
    )

    # Noise event in another tenant must never bleed into tenant_id.
    ledger.append_event(_make_event(1, dom.LedgerEventKind.RECORDED, tenant_id=other_tenant, document_id="doc-other"))
    for event in events:
        assert ledger.append_event(event) == event

    # Duplicate sequence or duplicate event_id within the same tenant is rejected.
    with pytest.raises(ValueError):
        ledger.append_event(_make_event(1, dom.LedgerEventKind.RECORDED, tenant_id=tenant_id, event_id="evt-dup-seq"))
    with pytest.raises(ValueError):
        ledger.append_event(_make_event(99, dom.LedgerEventKind.RECORDED, tenant_id=tenant_id, event_id=events[0].event_id))

    stored = ledger.list_events(tenant_id)
    assert stored == events

    # Deterministic 100% equality with pure PR 2 rebuild_room2_state.
    expected_state = dom.rebuild_room2_state(events)
    rebuilt_state = dom.rebuild_room2_state(stored)
    assert rebuilt_state == expected_state
    assert rebuilt_state.model_dump_json() == expected_state.model_dump_json()

    # Filtered document query returns exact sequence subset.
    work_events = ledger.list_events(tenant_id, document_id="doc-work")
    assert work_events == (events[0],)
    assert work_events[0].completed_at == work_completed_at
    # End-to-end PR 2 P1-1 check: rebuilt working doc retains completed_at and becomes a COMPOST candidate.
    work_only_record = dom.rebuild_room2_state(work_events).records[0]
    assert work_only_record.completed_at == work_completed_at
    assert dom.evaluate_document(work_only_record, (), now=NOW).recommended_action is dom.MetabolismAction.COMPOST


# ---------------------------------------------------------------------------
# 7. Migration `047` Schema, Immutability, Forced RLS, Independence & Hygiene
# ---------------------------------------------------------------------------


def test_migration_047_static_contract_is_additive_independent_of_046_and_forced_rls():
    assert MIGRATION_PATH.is_file(), f"Missing target migration: {MIGRATION_PATH}"
    sql_text = MIGRATION_PATH.read_text(encoding="utf-8")
    normalized = " ".join(sql_text.lower().split())

    assert "create table if not exists public.knowledge_events" in normalized
    assert "create table if not exists public.knowledge_bodies" in normalized

    for col in REQUIRED_EVENT_COLUMNS:
        assert re.search(rf"\b{re.escape(col)}\b", normalized), f"047 missing column {col!r} on knowledge_events"
    for col in REQUIRED_BODY_COLUMNS:
        assert re.search(rf"\b{re.escape(col)}\b", normalized), f"047 missing column {col!r} on knowledge_bodies"

    for table in TABLES:
        assert f"alter table public.{table} enable row level security" in normalized
        assert f"alter table public.{table} force row level security" in normalized

    # Must revoke from PUBLIC/knowgate_app and Supabase API roles.
    assert "revoke all on table" in normalized
    for role in ("anon", "authenticated", "service_role"):
        assert role in normalized, f"047 must guard Supabase role {role!r}"

    # Must NOT depend on 046 (paid_call_reservations) or attach triggers to public.documents.
    for forbidden in (
        "paid_call_reservations",
        "is_automatic",
        "budget_scope",
        "pre_approval_month_kst",
        "pre_approval_cap_krw",
    ):
        assert forbidden not in normalized, f"047 must be independent of 046 ({forbidden})"
    assert not re.search(r"create\s+trigger\b[^;]*\bon\s+(?:public\.)?documents\b", normalized), (
        "047 must not attach a trigger to documents (save_document runs without app.tenant_id)"
    )


def test_migration_047_pg16_applies_independently_of_046_and_with_046_idempotently(pg_admin_url: str):
    if not MIGRATION_PATH.is_file():
        pytest.fail(f"Missing target migration: {MIGRATION_PATH}", pytrace=False)

    base_045 = [p.name for p in sorted(hub_pg.MIGRATIONS.glob("*.sql")) if p.name < "046_"]
    migration_046_files = sorted(hub_pg.MIGRATIONS.glob("046_*.sql"))

    # Path A: 001..045 + 047 (without 046) -> applied twice, identical catalog.
    with hub_pg.provisioned_dsn(pg_admin_url) as dsn_a:
        admin_dsn_a = make_conninfo(pg_admin_url, dbname=conninfo_to_dict(dsn_a)["dbname"])
        apply_migrations(pg_admin_url, dsn_a, *base_045, MIGRATION_NAME)
        with psycopg.connect(admin_dsn_a, autocommit=True) as admin_a:
            before_a = _schema_snapshot(admin_a)
            apply_migrations(pg_admin_url, dsn_a, MIGRATION_NAME)
            assert _schema_snapshot(admin_a) == before_a

    # Path B: 001..045 + 046 + 047 -> applied twice, identical catalog.
    with hub_pg.provisioned_dsn(pg_admin_url) as dsn_b:
        admin_dsn_b = make_conninfo(pg_admin_url, dbname=conninfo_to_dict(dsn_b)["dbname"])
        apply_migrations(pg_admin_url, dsn_b, *base_045)
        with psycopg.connect(admin_dsn_b, autocommit=True) as admin_b:
            if migration_046_files:
                apply_migrations(pg_admin_url, dsn_b, migration_046_files[0].name)
            else:
                admin_b.execute(PR1_046_FALLBACK_SQL)
            apply_migrations(pg_admin_url, dsn_b, MIGRATION_NAME)
            before_b = _schema_snapshot(admin_b)
            apply_migrations(pg_admin_url, dsn_b, MIGRATION_NAME)
            assert _schema_snapshot(admin_b) == before_b


def test_migration_047_pg16_enforces_immutable_ledger_forced_rls_and_incineration_gated_body_delete(pg_047):
    mod = _ledger_mod()
    tenant_a = _fresh_tenant("rls-a")
    tenant_b = _fresh_tenant("rls-b")

    # Seed one event and one body in tenant_a via the port.
    ledger = mod.PostgresMetabolismLedger(pg_047.repo, mode=mod.MetabolismMode.PROPOSE)
    ledger.append_event(
        _make_event(1, dom.LedgerEventKind.RECORDED, tenant_id=tenant_a, document_id="doc-rls", content_fingerprint=FP_EPHEM)
    )
    ledger.store_body(
        _make_body(mod, tenant_id=tenant_a, document_id="doc-rls", raw_content=RAW_EPHEM, source_type="mcp_memory")
    )

    with psycopg.connect(pg_047.dsn, autocommit=True) as app:
        # 1) Forced RLS and exact table privileges for knowgate_app.
        for table, expected_privs in (
            ("knowledge_events", ["SELECT", "INSERT"]),
            ("knowledge_bodies", ["SELECT", "INSERT", "DELETE"]),
        ):
            forced, held = app.execute(
                """SELECT relrowsecurity AND relforcerowsecurity,
                          ARRAY(SELECT p FROM unnest(%s::text[]) p WHERE has_table_privilege(c.oid, p))
                   FROM pg_class c WHERE oid = to_regclass(%s)""",
                (PRIVILEGES, f"public.{table}"),
            ).fetchone()
            assert (forced, held) == (True, expected_privs), (table, forced, held)

        # 2) Forced RLS tenant isolation: unset, empty, and another tenant all see 0 rows & cannot insert.
        for who, expected_visible in ((None, 0), ("", 0), (tenant_b, 0), (tenant_a, 1)):
            if who is not None:
                app.execute("SELECT set_config('app.tenant_id', %s, false)", (who,))
            for table in TABLES:
                seen = app.execute(f"SELECT count(*) FROM public.{table}").fetchone()[0]
                assert seen == expected_visible, (who, table, seen)
            with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
                app.execute(
                    """INSERT INTO public.knowledge_bodies
                           (tenant_id, document_id, content_fingerprint, body_ref, source_type, raw_content)
                       VALUES ('t-unowned', 'd', %s, 'ref', 'mcp_memory', 'x')""",
                    (FP_EPHEM,),
                )

        # 3) Immutability of knowledge_events and knowledge_bodies UPDATE at DB level under tenant_a.
        app.execute("SELECT set_config('app.tenant_id', %s, false)", (tenant_a,))
        for statement in (
            "UPDATE public.knowledge_events SET reason = 'tampered'",
            "DELETE FROM public.knowledge_events",
            "TRUNCATE public.knowledge_events",
            "UPDATE public.knowledge_bodies SET raw_content = 'tampered'",
            "TRUNCATE public.knowledge_bodies",
        ):
            with pytest.raises(psycopg.Error):
                app.execute(statement)

        # 4) 500MB free-DB constraint enforced at DB CHECK level: local_sync cannot be inserted into knowledge_bodies.
        with pytest.raises(psycopg.errors.CheckViolation):
            app.execute(
                """INSERT INTO public.knowledge_bodies
                       (tenant_id, document_id, content_fingerprint, body_ref, source_type, raw_content)
                   VALUES (%s, 'doc-git', %s, 'path:repo/a.md', 'local_sync', 'should be rejected')""",
                (tenant_a, FP_EVER),
            )

        # 4b) Unapproved INCINERATED event is rejected at DB CHECK level.
        with pytest.raises(psycopg.errors.CheckViolation):
            app.execute(
                """INSERT INTO public.knowledge_events
                       (tenant_id, event_id, sequence, event_kind, document_id, content_fingerprint,
                        knowledge_kind, access_envelope, occurred_at, approval_id, reason)
                   VALUES (%s, 'evt-unapproved-burn', 99, 'incinerated', 'doc-rls', %s,
                           'ephemeral', %s::jsonb, now(), NULL, 'missing approval')""",
                (tenant_a, FP_EPHEM, json.dumps(mod.serialize_access_envelope(_make_access(tenant_id=tenant_a)))),
            )

        # 5) Direct SQL DELETE on knowledge_bodies is Fail-Closed BEFORE an approved INCINERATED event exists.
        try:
            cur = app.execute(
                "DELETE FROM public.knowledge_bodies WHERE tenant_id = %s AND document_id = 'doc-rls' AND content_fingerprint = %s",
                (tenant_a, FP_EPHEM),
            )
            assert cur.rowcount == 0
        except psycopg.Error:
            pass
        assert (
            pg_047.admin.execute(
                "SELECT count(*) FROM public.knowledge_bodies WHERE tenant_id = %s AND document_id = 'doc-rls'",
                (tenant_a,),
            ).fetchone()[0]
            == 1
        )

        # 6) After recording an approved INCINERATED event for the exact (tenant, document, fingerprint), DELETE succeeds
        #    while knowledge_events remains untouched.
        ledger.append_event(
            _make_event(
                2,
                dom.LedgerEventKind.INCINERATED,
                tenant_id=tenant_a,
                document_id="doc-rls",
                content_fingerprint=FP_EPHEM,
                body_ref=None,
                approval_id="incin-db-1",
                reason="approved db-level incineration",
            )
        )
        deleted = app.execute(
            "DELETE FROM public.knowledge_bodies WHERE tenant_id = %s AND document_id = 'doc-rls' AND content_fingerprint = %s",
            (tenant_a, FP_EPHEM),
        ).rowcount
        assert deleted == 1
        assert (
            pg_047.admin.execute(
                "SELECT count(*) FROM public.knowledge_bodies WHERE tenant_id = %s AND document_id = 'doc-rls'",
                (tenant_a,),
            ).fetchone()[0]
            == 0
        )
        assert (
            pg_047.admin.execute(
                "SELECT count(*) FROM public.knowledge_events WHERE tenant_id = %s AND document_id = 'doc-rls'",
                (tenant_a,),
            ).fetchone()[0]
            == 2
        )


def test_pr3_ledger_files_pass_public_oss_hygiene():
    assert LEDGER_MODULE_PATH.is_file(), f"Missing target ledger module: {LEDGER_MODULE_PATH}"
    assert MIGRATION_PATH.is_file(), f"Missing target migration: {MIGRATION_PATH}"
    local_home_re = re.compile(r"(?:/Us" + r"ers/|/ho" + r"me/|[A-Za-z]:\\\\Us" + r"ers\\\\)")
    email_re = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

    for target in (LEDGER_MODULE_PATH, MIGRATION_PATH, Path(__file__)):
        text = target.read_text(encoding="utf-8")
        assert not has_any_secret_in_full(text), f"secret pattern detected in {target.name}"
        assert not local_home_re.search(text), f"local filesystem path detected in {target.name}"
        assert not email_re.search(text), f"email address detected in {target.name}"
