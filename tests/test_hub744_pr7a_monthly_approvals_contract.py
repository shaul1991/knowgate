"""HUB-744 PR 7A failing contract tests: monthly pre-approval store (`049`) and owner HTTP API.

Executable failing contract tests written ahead of implementation for HUB-744 PR 7A
(Design doc sections 4.5, 5.1-5.2, 6):

1. Migration `db/migrations/049_metabolism_monthly_approvals.sql`:
   - Existing `001..048*.sql` migrations remain byte-for-byte untouched.
   - Strictly additive append-only event table `public.metabolism_monthly_approvals`
     (`issued` / `revoked` events; columns: `tenant_id`, `approval_id`, `event_kind`,
     `budget_scope`, `month_kst`, `cap_krw`, `actor`, `reason`, `occurred_at`).
   - CHECK constraints on `cap_krw` (`> 0` and `<= 50000`), `month_kst` (`YYYY-MM`),
     and `event_kind` (`'issued'`, `'revoked'`).
   - Forced RLS (`ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY`) with
     `tenant_id = NULLIF(current_setting('app.tenant_id', true), '')` default-deny.
   - Least-privilege `knowgate_app` grants: strictly `SELECT, INSERT` (no `UPDATE`/`DELETE`,
     revoked from `PUBLIC`, `anon`, `authenticated`, `service_role`).
   - Passes `tools/check_invariants.py` and `tools/check_new_migrations.py`, and is 2x idempotent.
2. Core Port, Models, Exceptions & Block Boundaries (`src/knowgate/domain/budget.py`,
   `src/knowgate/improve/monthly_approval.py`, `tools/boundaries/blocks.toml`):
   - Preserves `MonthlyApprovalPort.get_active_approval(tenant_id, month_kst, *, scope=...)`
     100% backwards-compatible with PR 6 read-only callers.
   - Exports `MonthlyApprovalStatus`, `MonthlyApprovalRecord`, `MonthlyApprovalStorePort`,
     `MonthlyApprovalConflictError`, and `MonthlyApprovalNotFoundError` in `knowgate.domain.budget`.
   - `InMemoryMonthlyApprovalStore` and `PostgresMonthlyApprovalStore` in
     `knowgate.improve.monthly_approval` (registered in `[blocks.improve]`):
     - `issue_approval(tenant_id, *, month_kst, cap_krw, actor, reason, now=None)`
     - `revoke_approval(tenant_id, approval_id, *, actor, reason, now=None)`
     - `get_active_approval(tenant_id, month_kst, *, scope=BudgetScope.METABOLISM)`
     - `list_approvals(tenant_id, *, month_kst=None)`
   - Strict block isolation: `improve/monthly_approval.py` never imports `knowgate.metabolism`,
     and `metabolism/web.py` never imports `knowgate.improve` (wires only through core
     `knowgate.domain.budget`, assembled by host `knowgate.api.app`).
3. Owner Email-Session HTTP API (`src/knowgate/metabolism/web.py`, `src/knowgate/api/app.py`):
   - `register_metabolism_routes(..., monthly_approvals: MonthlyApprovalStorePort | None = None)`:
     unregistered (HTTP 404, 0 DB calls) when `monthly_approvals is None`, `metabolism_mode == "off"`,
     or any Fail-Closed host prerequisite is missing.
   - `GET /api/v1/metabolism/monthly-approvals` (optional `?month_kst=YYYY-MM`; 200 in `observe` & `propose`).
   - `POST /api/v1/metabolism/monthly-approvals` (`observe` -> 409 `observe_only`; `propose` -> strict
     `extra="forbid"` body, default current KST month and `METABOLISM_DEFAULT_MONTHLY_CAP_KRW`=30,000,
     rejects server-decided fields & invalid bounds with 422, duplicate active with 409, success 200/201).
   - `POST /api/v1/metabolism/monthly-approvals/{approval_id}/revoke` (`observe` -> 409 `observe_only`;
     `propose` -> strict `extra="forbid"` body accepting only `reason`, unknown/cross-tenant ID -> 404,
     already-revoked ID -> 409, success -> 200 with `status="revoked"`).
   - Full owner session, token rejection, CSRF/Referer/Content-Type, `Cache-Control: no-store`,
     and `run_in_threadpool` off-event-loop enforcement.
4. Negative CLI & MCP contracts:
   - `knowgate metabolism` CLI exposes NO monthly-approval issue/revoke subcommand.
   - MCP tool registry remains unchanged (`tools/check_invariants.py`).
5. Live Docker PG16 Forced RLS integration (`knowgate_app`, skips cleanly when PG env is unset).
"""

from __future__ import annotations

import argparse
import ast
import asyncio
import hashlib
import importlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import threading
import tomllib
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import hub_pg
import psycopg
import pytest
from auth_helpers import PEPPER, make_service
from cycle_pg import PRIVILEGES, apply_migrations
from fastapi import FastAPI
from fastapi.testclient import TestClient
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from pydantic import ValidationError

from knowgate import cli as cli_mod
from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.api.app import create_app
from knowgate.auth.web_guard import BROWSER_SESSION_COOKIE
from knowgate.config import Settings
from knowgate.domain import budget as core_budget
from knowgate.domain.secret_text import contains_secret, has_any_secret_in_full
from knowgate.improve import budget as improve_budget
from knowgate.mcp import server as mcp_server_mod
from knowgate.metabolism import web as web_mod
from knowgate.metabolism.apply import InMemoryMetabolismApplier
from knowgate.metabolism.ledger import InMemoryMetabolismLedger, MetabolismMode

ROOT = Path(__file__).resolve().parents[1]
MIGRATIONS_DIR = ROOT / "db" / "migrations"
MIGRATION_049_NAME = "049_metabolism_monthly_approvals.sql"
MIGRATION_049_PATH = MIGRATIONS_DIR / MIGRATION_049_NAME
MIGRATION_050_NAME = "050_healing_ledger.sql"  # added by HUB-778 PR 2
MIGRATION_051_NAME = "051_paid_call_owner_quarantine.sql"
MIGRATION_052_NAME = "052_memory_predecessor.sql"
MIGRATION_053_NAME = "053_project_log.sql"
# Of the lines "<name> <sha256 of the file>"; the same value as in the contract test of PR 5.
MIGRATIONS_001_048_SHA256 = "1995c3bf52d348266d80325e5963ecd6083b91a495910c263f865b25b9ec761f"
DOMAIN_BUDGET_PATH = ROOT / "src" / "knowgate" / "domain" / "budget.py"
MONTHLY_APPROVAL_MODULE = "knowgate.improve.monthly_approval"
MONTHLY_APPROVAL_PATH = ROOT / "src" / "knowgate" / "improve" / "monthly_approval.py"
WEB_MODULE_PATH = ROOT / "src" / "knowgate" / "metabolism" / "web.py"
APP_PATH = ROOT / "src" / "knowgate" / "api" / "app.py"
BLOCKS_TOML_PATH = ROOT / "tools" / "boundaries" / "blocks.toml"
CHECK_BOUNDARIES_SCRIPT = ROOT / "tools" / "check_boundaries.py"
CHECK_INVARIANTS_SCRIPT = ROOT / "tools" / "check_invariants.py"
CHECK_NEW_MIGRATIONS_SCRIPT = ROOT / "tools" / "check_new_migrations.py"

TABLE_NAME = "metabolism_monthly_approvals"
REQUIRED_COLUMNS = frozenset({
    "tenant_id",
    "approval_id",
    "event_kind",
    "budget_scope",
    "month_kst",
    "cap_krw",
    "actor",
    "reason",
    "occurred_at",
})

URL = "https://kg.example.com"
OWNER = "owner@example.com"
COLLEAGUE = "colleague@example.com"
AGENT_GRANT = "agent-grant-synthetic-pr7a-0123456789abcdef"
APPROVALS_PATH = "/api/v1/metabolism/monthly-approvals"

# 2026-12-15 12:00 UTC == 2026-12-15 21:00 KST -> month_kst == "2026-12"
NOW = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)
HOUR = timedelta(hours=1)
D = Decimal


def _revoke_path(approval_id: str) -> str:
    return f"{APPROVALS_PATH}/{approval_id}/revoke"


def _fresh_tenant(prefix: str = "hub744-pr7a") -> str:
    return f"{prefix}-{uuid4().hex[:12]}"


def _settings(**overrides: Any) -> Settings:
    return Settings(_env_file=None, **overrides)


def _import_store_module():
    return importlib.import_module(MONTHLY_APPROVAL_MODULE)


def _load_script(module_name: str, path: Path):
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _extract_imported_modules(tree: ast.AST, *, package: str) -> set[str]:
    """Return runtime-imported module names (excluding TYPE_CHECKING-only blocks)."""
    found: set[str] = set()

    def _visit(node: ast.AST) -> None:
        if isinstance(node, ast.If):
            test = node.test
            if (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or (
                isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"
            ):
                for child in node.orelse:
                    _visit(child)
                return
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level > 1:
                found.add(f"<relative-parent-level-{node.level}>")
            elif node.level == 1 and node.module:
                found.add(f"{package}.{node.module}")
            elif node.module:
                found.add(node.module)
        elif isinstance(node, ast.Call):
            func = node.func
            func_name = func.id if isinstance(func, ast.Name) else (func.attr if isinstance(func, ast.Attribute) else "")
            if func_name in ("__import__", "import_module"):
                if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    found.add(node.args[0].value)
                else:
                    found.add(f"<dynamic:{func_name}>")
        for child in ast.iter_child_nodes(node):
            _visit(child)

    _visit(tree)
    return found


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
    monthly_approvals: Any,
):
    auth, *_ = make_service(tenant_id=tenant_id)
    app = FastAPI()
    web_mod.register_metabolism_routes(
        app,
        auth=auth,
        applier=applier,
        monthly_approvals=monthly_approvals,
        owner=(tenant_id, OWNER),
        public_url=URL,
    )
    client = TestClient(app, base_url=URL)

    def send(method: str, path: str, body=None, *, email: str | None = OWNER, headers: dict[str, str] | None = None):
        session_hdr = {"Authorization": f"Bearer {auth.open_manage_session(email).session}"} if email else {}
        given = {"json": {} if body is None else body} if method == "POST" else {}
        return client.request(method, path, headers={**session_hdr, **(headers or {})}, **given)

    return SimpleNamespace(app=app, auth=auth, client=client, send=send)


@pytest.fixture(scope="module")
def pg_admin_url() -> str:
    return (
        os.getenv(hub_pg.ADMIN_ENV)
        or os.getenv("KNOWGATE_TASK_HUB_PG_ADMIN_URL")
        or os.getenv("KNOWGATE_LIVE_PG_URL")
        or os.getenv("KNOWGATE_TEST_PG_URL")
        or hub_pg.missing_postgres()
    )


@pytest.fixture(scope="module")
def pg_base(pg_admin_url: str):
    """Disposable PG16 database with existing 001..048 migrations applied (0 fixture errors pre-implementation)."""
    migrations = [p.name for p in sorted(hub_pg.MIGRATIONS.glob("*.sql")) if p.name <= "048_zzzz"]
    assert "046_paid_call_automatic_scope.sql" in migrations
    assert "047_metabolism_ledger.sql" in migrations
    assert "048_metabolism_apply.sql" in migrations
    with hub_pg.provisioned_dsn(pg_admin_url) as dsn:
        admin_dsn = make_conninfo(pg_admin_url, dbname=conninfo_to_dict(dsn)["dbname"])
        apply_migrations(pg_admin_url, dsn, *migrations)
        with psycopg.connect(admin_dsn, autocommit=True) as admin, PostgresKnowledgeRepository(dsn) as repo:
            yield SimpleNamespace(dsn=dsn, admin=admin, repo=repo, admin_url=pg_admin_url, applied_049=False)


def _ensure_049_applied(pg: SimpleNamespace) -> None:
    """Apply migration 049 twice consecutively for 2x idempotency (asserts inside test body, never fixture setup)."""
    assert MIGRATION_049_PATH.is_file(), f"Missing target migration: {MIGRATION_049_PATH}"
    if not pg.applied_049:
        apply_migrations(pg.admin_url, pg.dsn, MIGRATION_049_NAME, MIGRATION_049_NAME)
        pg.applied_049 = True


@pytest.fixture(params=["memory", "postgres"])
def backend(request) -> str:
    if request.param == "postgres":
        request.getfixturevalue("pg_base")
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


def _open_store(backend: str, request):
    mod = _import_store_module()
    if backend == "memory":
        return SimpleNamespace(backend="memory", store=mod.InMemoryMonthlyApprovalStore(), admin=None, repo=None)
    pg = request.getfixturevalue("pg_base")
    _ensure_049_applied(pg)
    return SimpleNamespace(backend="postgres", store=mod.PostgresMonthlyApprovalStore(pg.repo), admin=pg.admin, repo=pg.repo)


def _row_count(ctx: SimpleNamespace, tenant_id: str) -> int:
    if ctx.backend == "postgres":
        row = ctx.admin.execute(
            f"SELECT count(*) FROM public.{TABLE_NAME} WHERE tenant_id = %s",
            (tenant_id,),
        ).fetchone()
        return int(row[0])
    # For memory store, count reconstructed events/records (each active=1 event, each revoked=2 events).
    records = ctx.store.list_approvals(tenant_id)
    return sum(2 if rec.status == core_budget.MonthlyApprovalStatus.REVOKED else 1 for rec in records)


# ---------------------------------------------------------------------------
# 1. Migration `049_metabolism_monthly_approvals.sql` Static & Invariant Checks
# ---------------------------------------------------------------------------


def test_migration_049_exists_additive_forced_rls_append_only_and_passes_checkers():
    assert MIGRATION_049_PATH.is_file(), f"Missing target migration: {MIGRATION_049_PATH}"
    sql_text = MIGRATION_049_PATH.read_text(encoding="utf-8")
    normalized = " ".join(sql_text.lower().split())

    # 1) 001..048 untouched and 049 is the sole added migration; passes check_invariants RLS rules.
    invariants = _load_script("knowgate_check_invariants_pr7a", CHECK_INVARIANTS_SCRIPT)
    # Needs no ref: the shallow checkout of a pull request has no origin/main, and after the merge main has 049 too.
    listing = "".join(
        f"{path.name} {hashlib.sha256(path.read_bytes()).hexdigest()}\n"
        for path in sorted(MIGRATIONS_DIR.glob("*.sql")) if path.name not in (MIGRATION_049_NAME, MIGRATION_050_NAME, MIGRATION_051_NAME, MIGRATION_052_NAME, MIGRATION_053_NAME))
    assert hashlib.sha256(listing.encode()).hexdigest() == MIGRATIONS_001_048_SHA256, (
        "a migration of 001..048 was edited, deleted or renamed, or one other than 049 to 053 was added")
    has_main = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", "origin/main^{commit}"], cwd=ROOT, capture_output=True, check=False,
    ).returncode == 0
    base = "origin/main" if has_main else "HEAD"
    path_049 = f"db/migrations/{MIGRATION_049_NAME}"
    immutable_problems, added_migrations = invariants.check_migrations(base, None)
    assert immutable_problems == [], f"Existing migrations 001..048 must not be modified: {immutable_problems}"
    added_migrations = [path for path in added_migrations if path not in (
        f"db/migrations/{MIGRATION_050_NAME}", f"db/migrations/{MIGRATION_051_NAME}", f"db/migrations/{MIGRATION_052_NAME}", f"db/migrations/{MIGRATION_053_NAME}")]
    assert added_migrations == ([] if path_049 in invariants.migrations(base) else [path_049]), (
        f"PR 7A must add strictly {MIGRATION_049_NAME}, found: {added_migrations}"
    )

    rls_problems, rls_exemptions = invariants.check_rls(sql_text)
    assert rls_problems == [], f"check_invariants.check_rls failed on 049: {rls_problems}"
    assert rls_exemptions == [], f"049 must not use rls-exempt: {rls_exemptions}"

    # 2) Passes backward-compatibility migration safety checker (tools/check_new_migrations.py).
    mig_checker = _load_script("knowgate_check_new_migrations_pr7a", CHECK_NEW_MIGRATIONS_SCRIPT)
    new_tables = mig_checker.created_tables(sql_text)
    assert TABLE_NAME in new_tables, f"049 must create table public.{TABLE_NAME}"
    safety_problems = [
        (line, problem, text)
        for line, text, _ in mig_checker.statements(sql_text)
        for problem in mig_checker.problems(text, new_tables)
    ]
    assert safety_problems == [], f"check_new_migrations reported risky statements in 049: {safety_problems}"

    # 3) Static schema, CHECK constraints, Forced RLS, and append-only grants/policies.
    assert f"create table if not exists public.{TABLE_NAME}" in normalized
    for col in REQUIRED_COLUMNS:
        assert re.search(rf"\b{col}\b", normalized), f"049 missing required column {col!r}"
    assert "'issued'" in normalized and "'revoked'" in normalized
    assert "50000" in normalized, "049 must enforce cap_krw <= 50000 CHECK constraint"
    assert "^[0-9]{4}-(0[1-9]|1[0-2])$" in sql_text, "049 must enforce YYYY-MM month_kst CHECK constraint"
    assert f"alter table public.{TABLE_NAME} enable row level security" in normalized
    assert f"alter table public.{TABLE_NAME} force row level security" in normalized
    assert re.search(r"\brevoke all on (?:table )?", normalized), "049 must REVOKE ALL from PUBLIC/knowgate_app"
    for role in ("anon", "authenticated", "service_role"):
        assert role in normalized, f"049 must revoke table access from Supabase role {role!r}"
    assert re.search(
        rf"\bgrant select, insert on (?:table )?public\.{TABLE_NAME} to knowgate_app\b", normalized
    ), "049 must GRANT SELECT, INSERT ON public.metabolism_monthly_approvals TO knowgate_app"

    # Append-only & strictly additive negative checks:
    for forbidden_re, msg in (
        (r"\bgrant\b[^;]*\b(?:update|delete|truncate|all)\b[^;]*\bknowgate_app\b", "049 must grant only SELECT, INSERT to knowgate_app"),
        (r"\bcreate\s+policy\b[^;]*\bfor\s+(?:update|delete|all)\b", "049 must define only SELECT and INSERT policies (append-only)"),
        (r"\bdrop\s+table\b", "049 must be additive-only (no DROP TABLE)"),
        (r"\bdrop\s+column\b", "049 must be additive-only (no DROP COLUMN)"),
        (r"\bdrop\s+constraint\b", "049 must not drop existing constraints"),
        (r"\balter\s+table\s+(?:public\.)?documents\b", "049 must not modify public.documents"),
        (r"\btruncate\b", "049 must not TRUNCATE tables"),
    ):
        assert not re.search(forbidden_re, normalized), msg


# ---------------------------------------------------------------------------
# 2. Core Port, Models, Exceptions & Block Boundaries
# ---------------------------------------------------------------------------


def test_core_budget_exports_monthly_approval_models_port_exceptions_and_preserves_pr6_compat():
    for symbol in (
        "MonthlyApprovalPort",
        "MonthlyApprovalStorePort",
        "MonthlyApprovalStatus",
        "MonthlyApprovalRecord",
        "MonthlyApprovalConflictError",
        "MonthlyApprovalNotFoundError",
    ):
        assert hasattr(core_budget, symbol), f"Missing knowgate.domain.budget.{symbol}"

    assert issubclass(core_budget.MonthlyApprovalConflictError, core_budget.BudgetError)
    assert issubclass(core_budget.MonthlyApprovalNotFoundError, core_budget.BudgetError)
    assert core_budget.MonthlyApprovalStatus.ACTIVE == "active"
    assert core_budget.MonthlyApprovalStatus.REVOKED == "revoked"

    # PR 6 backwards compatibility: read-only implementer with ONLY get_active_approval still satisfies MonthlyApprovalPort!
    class _ReadOnlyApprovalPort:
        def get_active_approval(
            self,
            tenant_id: str,
            month_kst: str,
            *,
            scope: core_budget.BudgetScope = core_budget.BudgetScope.METABOLISM,
        ) -> core_budget.MonthlyPreApproval | None:
            return None

    assert isinstance(_ReadOnlyApprovalPort(), core_budget.MonthlyApprovalPort)
    assert not isinstance(_ReadOnlyApprovalPort(), core_budget.MonthlyApprovalStorePort)

    # MonthlyApprovalRecord strict validation & immutability
    record = core_budget.MonthlyApprovalRecord(
        approval_id="mapp-001",
        tenant_id="tenant-a",
        scope=core_budget.BudgetScope.METABOLISM,
        month_kst="2026-12",
        cap_krw=D("2000"),
        actor=OWNER,
        reason="monthly cleanup approval",
        issued_at=NOW,
        status=core_budget.MonthlyApprovalStatus.ACTIVE,
    )
    assert record.status is core_budget.MonthlyApprovalStatus.ACTIVE
    assert record.revoked_at is None and record.revoked_by is None and record.revoked_reason is None

    with pytest.raises(ValidationError):
        record.cap_krw = D("1000")  # type: ignore[misc]

    canary_secret = "sk" + "-proj-" + "pr7asecretcanary0123456789abcdef"
    for bad_kwargs in (
        {"month_kst": "2026-13"},
        {"month_kst": "2026-00"},
        {"month_kst": "2026-12-01"},
        {"cap_krw": D("0")},
        {"cap_krw": D("-10")},
        {"cap_krw": core_budget.MONTHLY_CAP_KRW + D("1")},
        {"reason": "   "},
        {"reason": canary_secret},
        {"issued_at": datetime(2026, 12, 15, 12, 0)},  # naive datetime
        {"unexpected_extra": "boom"},
    ):
        base: dict[str, Any] = {
            "approval_id": "mapp-002",
            "tenant_id": "tenant-a",
            "scope": core_budget.BudgetScope.METABOLISM,
            "month_kst": "2026-12",
            "cap_krw": D("2000"),
            "actor": OWNER,
            "reason": "valid reason",
            "issued_at": NOW,
            "status": core_budget.MonthlyApprovalStatus.ACTIVE,
        }
        base.update(bad_kwargs)
        with pytest.raises(ValidationError):
            core_budget.MonthlyApprovalRecord(**base)


def test_pr7a_lego_block_boundaries_and_no_cross_ops_imports():
    assert MONTHLY_APPROVAL_PATH.is_file(), f"Missing target module: {MONTHLY_APPROVAL_PATH}"
    spec = tomllib.loads(BLOCKS_TOML_PATH.read_text(encoding="utf-8"))

    improve_block = spec["blocks"]["improve"]
    assert improve_block["layer"] == "ops"
    assert MONTHLY_APPROVAL_MODULE in improve_block["modules"], (
        f"{MONTHLY_APPROVAL_MODULE} must be registered under [blocks.improve].modules in tools/boundaries/blocks.toml"
    )
    assert "knowgate.metabolism.web" in spec["blocks"]["metabolism"]["modules"]

    # 1) improve/monthly_approval.py must NEVER import knowgate.metabolism or any other ops/host block.
    improve_imports = _extract_imported_modules(
        ast.parse(MONTHLY_APPROVAL_PATH.read_text(encoding="utf-8")),
        package="knowgate.improve",
    )
    forbidden_for_improve = (
        "knowgate.metabolism", "knowgate.approvals", "knowgate.tasks", "knowgate.status", "knowgate.skills",
        "knowgate.eval", "knowgate.demo", "knowgate.api", "knowgate.cli", "knowgate.config", "knowgate.security",
    )
    imp_violations = [
        m for m in sorted(improve_imports)
        if m.startswith("<") or any(m == p or m.startswith(p + ".") for p in forbidden_for_improve)
    ]
    assert imp_violations == [], f"Cross-block imports forbidden in monthly_approval.py: {imp_violations}"

    # 2) metabolism/web.py must NEVER import knowgate.improve (binds strictly via core knowgate.domain.budget).
    web_imports = _extract_imported_modules(
        ast.parse(WEB_MODULE_PATH.read_text(encoding="utf-8")),
        package="knowgate.metabolism",
    )
    forbidden_for_web = (
        "knowgate.improve", "knowgate.approvals", "knowgate.tasks", "knowgate.status", "knowgate.skills",
        "knowgate.eval", "knowgate.demo", "knowgate.api", "knowgate.cli", "knowgate.config", "knowgate.security",
    )
    web_violations = [
        m for m in sorted(web_imports)
        if m.startswith("<") or any(m == p or m.startswith(p + ".") for p in forbidden_for_web)
    ]
    assert web_violations == [], f"metabolism/web.py must NEVER import improve or sibling ops/host blocks: {web_violations}"

    # 3) domain/budget.py remains pure core (no DB/HTTP/ops/plug imports).
    core_imports = _extract_imported_modules(
        ast.parse(DOMAIN_BUDGET_PATH.read_text(encoding="utf-8")),
        package="knowgate.domain",
    )
    forbidden_for_core = (
        "psycopg", "fastapi", "starlette", "httpx",
        "knowgate.adapters", "knowgate.metabolism", "knowgate.improve.budget",
        "knowgate.improve.monthly_approval", "knowgate.api", "knowgate.cli",
    )
    core_violations = [
        m for m in sorted(core_imports)
        if m.startswith("<") or any(m == p or m.startswith(p + ".") for p in forbidden_for_core)
    ]
    assert core_violations == [], f"domain/budget.py must stay pure core: {core_violations}"

    # 4) Full repository boundary gate with --runtime-check passes with 0 problems and 0 known violations.
    done = subprocess.run(
        [sys.executable, str(CHECK_BOUNDARIES_SCRIPT), "--runtime-check", "--json"],
        cwd=str(ROOT), capture_output=True, text=True, timeout=120, check=False,
    )
    assert done.returncode == 0, f"check_boundaries.py failed:\n{done.stdout}\n{done.stderr}"
    report = json.loads(done.stdout)
    assert report["ok"] is True and report["problems"] == [] and sum(report["known"].values()) == 0


# ---------------------------------------------------------------------------
# 3. Store Contract (`InMemoryMonthlyApprovalStore` & `PostgresMonthlyApprovalStore`)
# ---------------------------------------------------------------------------


def test_store_issue_get_active_list_and_budget_guard_compatibility(backend, request):
    ctx = _open_store(backend, request)
    store = ctx.store
    tenant_a, tenant_b = _fresh_tenant("store-a"), _fresh_tenant("store-b")

    assert isinstance(store, core_budget.MonthlyApprovalPort)
    assert isinstance(store, core_budget.MonthlyApprovalStorePort)

    # Empty state: no active approval, empty list.
    assert store.get_active_approval(tenant_a, "2026-12") is None
    assert tuple(store.list_approvals(tenant_a)) == ()

    # Issue approval for 2026-12.
    rec = store.issue_approval(
        tenant_a,
        month_kst="2026-12",
        cap_krw=D("2000"),
        actor=OWNER,
        reason="December metabolism cleanup allowance",
        now=NOW,
    )
    assert isinstance(rec, core_budget.MonthlyApprovalRecord)
    assert rec.approval_id and rec.approval_id.strip() == rec.approval_id
    assert rec.tenant_id == tenant_a
    assert rec.scope is core_budget.BudgetScope.METABOLISM
    assert rec.month_kst == "2026-12"
    assert rec.cap_krw == D("2000")
    assert rec.actor == OWNER
    assert rec.reason == "December metabolism cleanup allowance"
    assert rec.issued_at == NOW
    assert rec.status is core_budget.MonthlyApprovalStatus.ACTIVE
    assert rec.revoked_at is None and rec.revoked_by is None and rec.revoked_reason is None

    # Active approval lookup matches MonthlyPreApproval and is scoped by tenant, month, and budget scope.
    pre = store.get_active_approval(tenant_a, "2026-12")
    assert pre == core_budget.MonthlyPreApproval(
        approval_id=rec.approval_id,
        tenant_id=tenant_a,
        scope=core_budget.BudgetScope.METABOLISM,
        month_kst="2026-12",
        cap_krw=D("2000"),
    )
    assert store.get_active_approval(tenant_a, "2027-01") is None
    assert store.get_active_approval(tenant_b, "2026-12") is None
    assert store.get_active_approval(tenant_a, "2026-12", scope=core_budget.BudgetScope.GENERAL) is None
    assert store.get_active_approval(tenant_a, "2026-12", scope=core_budget.BudgetScope.IMPROVE) is None

    # Direct integration with MonthlyBudgetGuard enforces the issued monthly approval's cap.
    guard = improve_budget.MonthlyBudgetGuard(
        improve_budget.MemoryBudgetStore(clock=lambda: NOW),
        tenant_a,
    )
    reserved = guard.reserve(
        core_budget.BudgetReservationRequest(
            tenant_id=tenant_a,
            caller_path="metabolism_compost",
            model_id="gemini-3.8-flash",
            max_estimated_krw=D("500"),
            is_automatic=True,
            approval_id=pre.approval_id,
            request_id=f"req-{uuid4().hex[:8]}",
            budget_scope=core_budget.BudgetScope.METABOLISM,
            monthly_approval=pre,
        )
    )
    assert reserved.may_call is True
    with pytest.raises(core_budget.MonthlyCapExceededError):
        guard.reserve(
            core_budget.BudgetReservationRequest(
                tenant_id=tenant_a,
                caller_path="metabolism_compost",
                model_id="gemini-3.8-flash",
                max_estimated_krw=D("1501"),
                is_automatic=True,
                approval_id=pre.approval_id,
                request_id=f"req-{uuid4().hex[:8]}",
                budget_scope=core_budget.BudgetScope.METABOLISM,
                monthly_approval=pre,
            )
        )

    # Multi-month issuance and filtered listing remain isolated per tenant and month.
    rec_next = store.issue_approval(
        tenant_a,
        month_kst="2027-01",
        cap_krw=core_budget.METABOLISM_DEFAULT_MONTHLY_CAP_KRW,
        actor=OWNER,
        reason="January allowance",
        now=NOW + HOUR,
    )
    assert rec_next.approval_id != rec.approval_id
    all_a = tuple(store.list_approvals(tenant_a))
    assert {item.approval_id for item in all_a} == {rec.approval_id, rec_next.approval_id}
    only_dec = tuple(store.list_approvals(tenant_a, month_kst="2026-12"))
    assert [item.approval_id for item in only_dec] == [rec.approval_id]
    only_jan = tuple(store.list_approvals(tenant_a, month_kst="2027-01"))
    assert [item.approval_id for item in only_jan] == [rec_next.approval_id]
    assert tuple(store.list_approvals(tenant_a, month_kst="2027-02")) == ()
    assert tuple(store.list_approvals(tenant_b)) == ()


def test_store_issue_validation_and_duplicate_active_conflict_zero_writes(backend, request):
    ctx = _open_store(backend, request)
    store = ctx.store
    tenant_a, tenant_b = _fresh_tenant("val-a"), _fresh_tenant("val-b")
    canary_secret = "sk" + "-proj-" + "pr7astoresecret0123456789abcdef"

    # Invalid arguments are rejected with 0 writes.
    invalid_calls: list[dict[str, Any]] = [
        {"month_kst": "", "cap_krw": D("1000"), "actor": OWNER, "reason": "ok"},
        {"month_kst": "2026-00", "cap_krw": D("1000"), "actor": OWNER, "reason": "ok"},
        {"month_kst": "2026-13", "cap_krw": D("1000"), "actor": OWNER, "reason": "ok"},
        {"month_kst": "2026-12-01", "cap_krw": D("1000"), "actor": OWNER, "reason": "ok"},
        {"month_kst": "2026-12", "cap_krw": D("0"), "actor": OWNER, "reason": "ok"},
        {"month_kst": "2026-12", "cap_krw": D("-1"), "actor": OWNER, "reason": "ok"},
        {"month_kst": "2026-12", "cap_krw": core_budget.MONTHLY_CAP_KRW + D("0.000001"), "actor": OWNER, "reason": "ok"},
        {"month_kst": "2026-12", "cap_krw": D("50001"), "actor": OWNER, "reason": "ok"},
        {"month_kst": "2026-12", "cap_krw": D("NaN"), "actor": OWNER, "reason": "ok"},
        {"month_kst": "2026-12", "cap_krw": D("Infinity"), "actor": OWNER, "reason": "ok"},
        {"month_kst": "2026-12", "cap_krw": True, "actor": OWNER, "reason": "ok"},
        {"month_kst": "2026-12", "cap_krw": D("1000"), "actor": "", "reason": "ok"},
        {"month_kst": "2026-12", "cap_krw": D("1000"), "actor": "has space", "reason": "ok"},
        {"month_kst": "2026-12", "cap_krw": D("1000"), "actor": OWNER, "reason": "   "},
        {"month_kst": "2026-12", "cap_krw": D("1000"), "actor": OWNER, "reason": canary_secret},
        {"month_kst": "2026-12", "cap_krw": D("1000"), "actor": OWNER, "reason": "ok", "now": datetime(2026, 12, 15, 0, 0)},
    ]
    for kwargs in invalid_calls:
        with pytest.raises((ValueError, TypeError)):
            store.issue_approval(tenant_a, **kwargs)
    assert _row_count(ctx, tenant_a) == 0

    with pytest.raises(ValueError):
        store.list_approvals(tenant_a, month_kst="2026-99")

    # Upper cap boundary (50,000 KRW) is accepted.
    first = store.issue_approval(
        tenant_a,
        month_kst="2026-12",
        cap_krw=core_budget.MONTHLY_CAP_KRW,
        actor=OWNER,
        reason="exact upper cap",
        now=NOW,
    )
    assert first.cap_krw == core_budget.MONTHLY_CAP_KRW
    count_after_first = _row_count(ctx, tenant_a)

    # Duplicate active approval in same (tenant_a, 2026-12) -> conflict, 0 writes.
    with pytest.raises(core_budget.MonthlyApprovalConflictError):
        store.issue_approval(
            tenant_a,
            month_kst="2026-12",
            cap_krw=D("1000"),
            actor=OWNER,
            reason="duplicate should fail",
            now=NOW + HOUR,
        )
    assert _row_count(ctx, tenant_a) == count_after_first
    active = store.get_active_approval(tenant_a, "2026-12")
    assert active is not None and active.approval_id == first.approval_id and active.cap_krw == core_budget.MONTHLY_CAP_KRW

    # Same month in another tenant succeeds independently.
    other = store.issue_approval(
        tenant_b,
        month_kst="2026-12",
        cap_krw=D("1500"),
        actor=OWNER,
        reason="other tenant December",
        now=NOW,
    )
    assert other.tenant_id == tenant_b and other.approval_id != first.approval_id


def test_store_revoke_append_only_refusals_and_same_month_reissue(backend, request):
    ctx = _open_store(backend, request)
    store = ctx.store
    tenant_a, tenant_b = _fresh_tenant("rev-a"), _fresh_tenant("rev-b")

    rec1 = store.issue_approval(
        tenant_a,
        month_kst="2026-12",
        cap_krw=D("2000"),
        actor=OWNER,
        reason="initial approval",
        now=NOW,
    )
    count_after_issue = _row_count(ctx, tenant_a)
    assert count_after_issue == 1

    # 1) Unknown ID -> MonthlyApprovalNotFoundError, 0 writes.
    with pytest.raises(core_budget.MonthlyApprovalNotFoundError):
        store.revoke_approval(tenant_a, "nonexistent-approval-id", actor=OWNER, reason="missing", now=NOW + HOUR)
    assert _row_count(ctx, tenant_a) == count_after_issue

    # 2) Cross-tenant revoke -> MonthlyApprovalNotFoundError, 0 writes, tenant_a stays active.
    with pytest.raises(core_budget.MonthlyApprovalNotFoundError):
        store.revoke_approval(tenant_b, rec1.approval_id, actor=OWNER, reason="cross tenant", now=NOW + HOUR)
    assert _row_count(ctx, tenant_a) == count_after_issue
    assert _row_count(ctx, tenant_b) == 0
    assert store.get_active_approval(tenant_a, "2026-12") is not None

    # 3) Blank reason or naive datetime -> ValueError, 0 writes.
    with pytest.raises(ValueError):
        store.revoke_approval(tenant_a, rec1.approval_id, actor=OWNER, reason="   ", now=NOW + HOUR)
    with pytest.raises(ValueError):
        store.revoke_approval(tenant_a, rec1.approval_id, actor=OWNER, reason="ok", now=datetime(2026, 12, 15, 13, 0))
    assert _row_count(ctx, tenant_a) == count_after_issue

    # 4) Valid revoke appends a 'revoked' event without mutating/deleting the 'issued' event.
    revoked = store.revoke_approval(
        tenant_a,
        rec1.approval_id,
        actor=OWNER,
        reason="pause automatic cleanup",
        now=NOW + HOUR,
    )
    assert revoked.approval_id == rec1.approval_id
    assert revoked.status is core_budget.MonthlyApprovalStatus.REVOKED
    assert revoked.cap_krw == D("2000")
    assert revoked.actor == OWNER
    assert revoked.reason == "initial approval"
    assert revoked.issued_at == NOW
    assert revoked.revoked_at == NOW + HOUR
    assert revoked.revoked_by == OWNER
    assert revoked.revoked_reason == "pause automatic cleanup"

    count_after_revoke = _row_count(ctx, tenant_a)
    assert count_after_revoke == 2
    if ctx.backend == "postgres":
        kinds = [
            row[0]
            for row in ctx.admin.execute(
                f"SELECT event_kind FROM public.{TABLE_NAME} WHERE tenant_id = %s AND approval_id = %s ORDER BY occurred_at",
                (tenant_a, rec1.approval_id),
            ).fetchall()
        ]
        assert kinds == ["issued", "revoked"]

    # Immediately inactive!
    assert store.get_active_approval(tenant_a, "2026-12") is None

    # 5) Already-revoked ID -> MonthlyApprovalConflictError, 0 writes.
    with pytest.raises(core_budget.MonthlyApprovalConflictError):
        store.revoke_approval(tenant_a, rec1.approval_id, actor=OWNER, reason="double revoke", now=NOW + 2 * HOUR)
    assert _row_count(ctx, tenant_a) == count_after_revoke

    # 6) Re-issuing for the same month succeeds with a brand-new approval_id.
    rec2 = store.issue_approval(
        tenant_a,
        month_kst="2026-12",
        cap_krw=D("4500"),
        actor=OWNER,
        reason="reissued after review",
        now=NOW + 3 * HOUR,
    )
    assert rec2.approval_id != rec1.approval_id
    assert rec2.status is core_budget.MonthlyApprovalStatus.ACTIVE
    active = store.get_active_approval(tenant_a, "2026-12")
    assert active is not None and active.approval_id == rec2.approval_id and active.cap_krw == D("4500")

    history = tuple(store.list_approvals(tenant_a, month_kst="2026-12"))
    by_id = {item.approval_id: item for item in history}
    assert set(by_id) == {rec1.approval_id, rec2.approval_id}
    assert by_id[rec1.approval_id].status is core_budget.MonthlyApprovalStatus.REVOKED
    assert by_id[rec2.approval_id].status is core_budget.MonthlyApprovalStatus.ACTIVE


# ---------------------------------------------------------------------------
# 4. Owner Email-Session HTTP API (`metabolism/web.py`, `api/app.py`)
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
def test_http_monthly_approvals_404_fail_closed_when_off_or_missing_prerequisites(no_database, changes):
    closed = _build_inbox_app(**changes)
    for email in (OWNER, None):
        for method, path, body in (
            ("GET", APPROVALS_PATH, None),
            ("POST", APPROVALS_PATH, {"reason": "blocked"}),
            ("POST", _revoke_path("appr-1"), {"reason": "blocked"}),
        ):
            resp = closed.send(method, path, body=body, email=email)
            assert resp.status_code == 404, (changes, email, method, path, resp.status_code)
    assert no_database == []


def test_http_register_metabolism_routes_with_monthly_approvals_none_returns_404():
    """Direct registration with monthly_approvals=None must leave all 3 routes unregistered (404)."""
    tenant_id = _fresh_tenant("no-store")
    repo = InMemoryKnowledgeRepository()
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    applier = InMemoryMetabolismApplier(repo, ledger, mode=MetabolismMode.PROPOSE)
    box = _build_memory_web_app(tenant_id, applier=applier, monthly_approvals=None)
    for method, path in (
        ("GET", APPROVALS_PATH),
        ("POST", APPROVALS_PATH),
        ("POST", _revoke_path("appr-1")),
    ):
        assert box.send(method, path, body={}).status_code == 404, (method, path)


def test_http_monthly_approvals_security_guards_csrf_non_json_and_strict_body(no_database):
    opened = _build_inbox_app(metabolism_mode="propose")
    other_tenant_session = make_service(tenant_id="other-tenant")[0].open_manage_session(OWNER).session
    issue_body = {"month_kst": "2027-02", "cap_krw": 2000, "reason": "guard test"}
    revoke_body = {"reason": "guard revoke"}
    revoke_url = _revoke_path("appr-guard-1")

    all_endpoints = (
        ("GET", APPROVALS_PATH, None),
        ("POST", APPROVALS_PATH, issue_body),
        ("POST", revoke_url, revoke_body),
    )

    # 1) Unauthenticated -> 401 on all 3 endpoints.
    for method, path, body in all_endpoints:
        assert opened.send(method, path, body=body, email=None).status_code == 401, (method, path)

    # 2) Static API Bearer token, mobile token, cross-tenant email session -> 401/403 on all 3 endpoints.
    for bearer_val in (AGENT_GRANT, other_tenant_session, "kgmobile_" + "a" * 43):
        for method, path, body in all_endpoints:
            resp = opened.send(method, path, body=body, email=None, headers={"Authorization": f"Bearer {bearer_val}"})
            assert resp.status_code in (401, 403), (bearer_val[:12], method, path, resp.status_code)

    # 3) Non-owner email session or wrong owner tenant -> 403 on all 3 endpoints.
    wrong_tenant = _build_inbox_app(metabolism_mode="propose", approval_owner_tenant="elsewhere")
    for method, path, body in all_endpoints:
        assert opened.send(method, path, body=body, email=COLLEAGUE).status_code == 403, (method, path)
        assert wrong_tenant.send(method, path, body=body, email=OWNER).status_code == 403, (method, path)

    # 4) Cross-site CSRF, repeated Origin/Referer, cookie without browser header, and non-JSON 415 on POSTs.
    for path, body in ((APPROVALS_PATH, issue_body), (revoke_url, revoke_body)):
        for headers, expected in (
            ({"Origin": "https://evil.example"}, 403),
            ({"Origin": "null"}, 403),
            ({"Origin": URL + ".evil.example"}, 403),
            ({"Sec-Fetch-Site": "cross-site"}, 403),
            ({"Sec-Fetch-Site": "same-site"}, 403),
            ({"Referer": "https://evil.example/attack"}, 403),
            ({"Content-Type": "text/plain"}, 415),
            ({"Content-Type": "application/x-www-form-urlencoded"}, 415),
        ):
            resp = opened.send("POST", path, body=body, headers=headers)
            assert resp.status_code == expected, (path, headers, resp.status_code)

        session_hdr = ("Authorization", f"Bearer {opened.auth.open_manage_session(OWNER).session}")
        for raw_headers in (
            [("Origin", URL), ("Origin", "https://evil.example")],
            [("Referer", URL + "/ok"), ("Referer", "https://evil.example/attack")],
            [("Referer", URL + "/ok"), ("Referer", URL + "/ok")],
            [("Host", "evil.example"), ("Referer", "https://evil.example/attack")],
        ):
            resp = opened.client.post(path, json=body, headers=[session_hdr, *raw_headers])
            assert resp.status_code == 403, (path, raw_headers, resp.status_code)

        browser_session = opened.auth.open_browser_session(opened.auth.open_manage_session(OWNER), None)
        opened.client.cookies.set(BROWSER_SESSION_COOKIE, browser_session.session)
        assert opened.send("POST", path, body=body, email=None).status_code == 403, path
        opened.client.cookies.clear()

    # 5) Invalid query param on GET -> 422 (0 DB calls).
    for bad_month in ("2026-00", "2026-13", "2026-12-01", "not-a-month"):
        resp = opened.send("GET", f"{APPROVALS_PATH}?month_kst={bad_month}")
        assert resp.status_code == 422, (bad_month, resp.status_code)

    # 6) Strict input validation (extra="forbid", strict=True) rejects bounds & server-decided fields with 422.
    canary_secret = "sk" + "-proj-" + "pr7ahttpsecret0123456789abcdef01"
    for bad_issue in (
        {},
        {"reason": ""},
        {"reason": "   "},
        {"reason": 123},
        {"reason": canary_secret},
        {"reason": "ok", "cap_krw": 0},
        {"reason": "ok", "cap_krw": -100},
        {"reason": "ok", "cap_krw": 50001},
        {"reason": "ok", "cap_krw": 50000.01},
        {"reason": "ok", "cap_krw": True},
        {"reason": "ok", "cap_krw": "not-a-number"},
        {"reason": "ok", "month_kst": "2026-00"},
        {"reason": "ok", "month_kst": "2026-13"},
        {"reason": "ok", "month_kst": 202612},
        {"reason": "ok", "approval_id": "forged-id"},
        {"reason": "ok", "tenant_id": "other-tenant"},
        {"reason": "ok", "actor": COLLEAGUE},
        {"reason": "ok", "approved_by": COLLEAGUE},
        {"reason": "ok", "issued_at": NOW.isoformat()},
        {"reason": "ok", "now": NOW.isoformat()},
        {"reason": "ok", "status": "active"},
        {"reason": "ok", "scope": "general"},
        "not-an-object",
    ):
        resp = opened.send("POST", APPROVALS_PATH, body=bad_issue)
        assert resp.status_code == 422, (bad_issue, resp.status_code)

    for bad_revoke in (
        {},
        {"reason": ""},
        {"reason": "   "},
        {"reason": 123},
        {"reason": canary_secret},
        {"reason": "ok", "tenant_id": "other-tenant"},
        {"reason": "ok", "actor": COLLEAGUE},
        {"reason": "ok", "revoked_by": COLLEAGUE},
        {"reason": "ok", "now": NOW.isoformat()},
        {"reason": "ok", "approval_id": "forged"},
        {"reason": "ok", "status": "revoked"},
        {"reason": "ok", "cap_krw": 1000},
        "not-an-object",
    ):
        resp = opened.send("POST", revoke_url, body=bad_revoke)
        assert resp.status_code == 422, (bad_revoke, resp.status_code)

    assert no_database == []


def test_http_monthly_approvals_observe_and_propose_lifecycle_defaults_and_cache_headers():
    mod = _import_store_module()
    tenant_id = _fresh_tenant("web-life")
    other_tenant = _fresh_tenant("web-other")

    # --- A) OBSERVE mode: GET 200 (no-store), POST issue & revoke 409 (observe_only, 0 writes) ---
    obs_store = mod.InMemoryMonthlyApprovalStore()
    obs_repo = InMemoryKnowledgeRepository()
    obs_ledger = InMemoryMetabolismLedger(mode=MetabolismMode.OBSERVE)
    obs_applier = InMemoryMetabolismApplier(obs_repo, obs_ledger, mode=MetabolismMode.OBSERVE)
    obs_box = _build_memory_web_app(tenant_id, applier=obs_applier, monthly_approvals=obs_store)

    for path in (APPROVALS_PATH, f"{APPROVALS_PATH}?month_kst=2027-03"):
        resp = obs_box.send("GET", path)
        assert resp.status_code == 200, (path, resp.status_code)
        assert resp.headers.get("cache-control") == "no-store"
        data = resp.json()
        assert data["mode"] == "observe" and data["approvals"] == []

    for path, body in (
        (APPROVALS_PATH, {"reason": "observe blocked"}),
        (_revoke_path("appr-1"), {"reason": "observe blocked"}),
    ):
        resp = obs_box.send("POST", path, body=body)
        assert resp.status_code == 409, (path, resp.status_code)
        assert "observe_only" in resp.json().get("reasons", [])
    assert tuple(obs_store.list_approvals(tenant_id)) == ()

    # --- B) PROPOSE mode: defaults, explicit cap/month, conflict 409, revoke 404/409/200, reissue ---
    store = mod.InMemoryMonthlyApprovalStore()
    other_rec = store.issue_approval(
        other_tenant, month_kst="2028-03", cap_krw=D("1000"), actor=OWNER, reason="other tenant", now=NOW,
    )
    repo = InMemoryKnowledgeRepository()
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    applier = InMemoryMetabolismApplier(repo, ledger, mode=MetabolismMode.PROPOSE)
    box = _build_memory_web_app(tenant_id, applier=applier, monthly_approvals=store)

    # 1) Issue with defaults (omits month_kst & cap_krw -> current KST month & 30,000 KRW default).
    before_month = core_budget.kst_month_key(datetime.now(UTC))
    resp_default = box.send(
        "POST", APPROVALS_PATH, body={"reason": "default month and cap"}, headers={"Referer": URL + "/metabolism"},
    )
    after_month = core_budget.kst_month_key(datetime.now(UTC))
    assert resp_default.status_code in (200, 201)
    assert resp_default.headers.get("cache-control") == "no-store"
    d_default = resp_default.json()
    assert d_default["approval_id"]
    assert d_default["month_kst"] in {before_month, after_month}
    expected_cur_month = d_default["month_kst"]
    assert D(str(d_default["cap_krw"])) == core_budget.METABOLISM_DEFAULT_MONTHLY_CAP_KRW
    assert (d_default.get("actor") or d_default.get("approved_by")) == OWNER
    assert d_default["status"] == "active"
    assert d_default["issued_at"]

    # 2) Duplicate active approval for the same month -> 409, 0 writes.
    before_dup = len(tuple(store.list_approvals(tenant_id)))
    resp_dup = box.send("POST", APPROVALS_PATH, body={"month_kst": expected_cur_month, "cap_krw": 2000, "reason": "dup"})
    assert resp_dup.status_code == 409
    assert len(tuple(store.list_approvals(tenant_id))) == before_dup

    # 3) Explicit month & custom cap (2,000 KRW).
    resp_custom = box.send("POST", APPROVALS_PATH, body={"month_kst": "2028-03", "cap_krw": 2000, "reason": "march budget"})
    assert resp_custom.status_code in (200, 201)
    assert resp_custom.headers.get("cache-control") == "no-store"
    d_custom = resp_custom.json()
    assert d_custom["month_kst"] == "2028-03"
    assert D(str(d_custom["cap_krw"])) == D("2000")
    assert d_custom["status"] == "active"
    march_id = d_custom["approval_id"]

    # 4) GET listing (all + filtered by month_kst; never leaks other_tenant).
    resp_all = box.send("GET", APPROVALS_PATH)
    assert resp_all.status_code == 200 and resp_all.headers.get("cache-control") == "no-store"
    assert {item["approval_id"] for item in resp_all.json()["approvals"]} == {d_default["approval_id"], march_id}

    resp_march = box.send("GET", f"{APPROVALS_PATH}?month_kst=2028-03")
    assert resp_march.status_code == 200 and resp_march.headers.get("cache-control") == "no-store"
    assert [item["approval_id"] for item in resp_march.json()["approvals"]] == [march_id]

    # 5) Revoke unknown ID & cross-tenant ID -> 404, 0 writes.
    assert box.send("POST", _revoke_path("unknown-id"), body={"reason": "missing"}).status_code == 404
    assert box.send("POST", _revoke_path(other_rec.approval_id), body={"reason": "cross tenant"}).status_code == 404
    assert store.get_active_approval(other_tenant, "2028-03") is not None

    # 6) Valid revoke -> 200 (status="revoked", no-store), immediately inactive.
    resp_rev = box.send("POST", _revoke_path(march_id), body={"reason": "revoking march"})
    assert resp_rev.status_code == 200 and resp_rev.headers.get("cache-control") == "no-store"
    d_rev = resp_rev.json()
    assert d_rev["approval_id"] == march_id
    assert d_rev["status"] == "revoked"
    assert d_rev["revoked_at"]
    assert d_rev["revoked_by"] == OWNER
    assert d_rev["revoked_reason"] == "revoking march"
    assert store.get_active_approval(tenant_id, "2028-03") is None

    # 7) Re-revoking already-revoked ID -> 409.
    assert box.send("POST", _revoke_path(march_id), body={"reason": "again"}).status_code == 409

    # 8) Re-issuing same month after revoke succeeds with a new approval_id.
    resp_reissue = box.send("POST", APPROVALS_PATH, body={"month_kst": "2028-03", "cap_krw": 5000, "reason": "reissue"})
    assert resp_reissue.status_code in (200, 201)
    assert resp_reissue.json()["approval_id"] != march_id
    assert resp_reissue.json()["status"] == "active"
    active_march = store.get_active_approval(tenant_id, "2028-03")
    assert active_march is not None and active_march.cap_krw == D("5000")


def test_http_monthly_approvals_routes_run_off_event_loop_via_run_in_threadpool():
    tenant_id = _fresh_tenant("web-thread")
    repo = InMemoryKnowledgeRepository()
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    applier = InMemoryMetabolismApplier(repo, ledger, mode=MetabolismMode.PROPOSE)
    seen: list[tuple[str, int, str | None]] = []

    class _ThreadSpyStore:
        def get_active_approval(self, tid: str, month_kst: str, *, scope=core_budget.BudgetScope.METABOLISM):
            return None

        def list_approvals(self, tid: str, *, month_kst: str | None = None):
            seen.append(("list_approvals", threading.get_ident(), month_kst))
            return ()

        def issue_approval(self, tid: str, *, month_kst: str, cap_krw: Decimal, actor: str, reason: str, now=None):
            seen.append(("issue_approval", threading.get_ident(), month_kst))
            return core_budget.MonthlyApprovalRecord(
                approval_id="spy-appr-1",
                tenant_id=tid,
                scope=core_budget.BudgetScope.METABOLISM,
                month_kst=month_kst,
                cap_krw=cap_krw,
                actor=actor,
                reason=reason,
                issued_at=NOW,
                status=core_budget.MonthlyApprovalStatus.ACTIVE,
            )

        def revoke_approval(self, tid: str, approval_id: str, *, actor: str, reason: str, now=None):
            seen.append(("revoke_approval", threading.get_ident(), approval_id))
            return core_budget.MonthlyApprovalRecord(
                approval_id=approval_id,
                tenant_id=tid,
                scope=core_budget.BudgetScope.METABOLISM,
                month_kst="2027-04",
                cap_krw=D("2000"),
                actor=actor,
                reason="orig",
                issued_at=NOW,
                status=core_budget.MonthlyApprovalStatus.REVOKED,
                revoked_at=NOW + HOUR,
                revoked_by=actor,
                revoked_reason=reason,
            )

    auth, *_ = make_service(tenant_id=tenant_id)
    app = FastAPI()
    web_mod.register_metabolism_routes(
        app,
        auth=auth,
        applier=applier,
        monthly_approvals=_ThreadSpyStore(),
        owner=(tenant_id, OWNER),
        public_url=URL,
    )
    session_hdr = {"Authorization": f"Bearer {auth.open_manage_session(OWNER).session}"}

    async def _call_all() -> tuple[int, list[int]]:
        loop_tid = threading.get_ident()
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=URL) as client:
            statuses = [
                (await client.get(f"{APPROVALS_PATH}?month_kst=2027-04", headers=session_hdr)).status_code,
                (await client.post(
                    APPROVALS_PATH,
                    json={"month_kst": "2027-04", "cap_krw": 2000, "reason": "spy"},
                    headers=session_hdr,
                )).status_code,
                (await client.post(
                    _revoke_path("spy-appr-42"),
                    json={"reason": "spy revoke"},
                    headers=session_hdr,
                )).status_code,
            ]
            return loop_tid, statuses

    loop_tid, statuses = asyncio.run(_call_all())
    assert statuses[0] == 200 and statuses[1] in (200, 201) and statuses[2] == 200
    assert [name for name, _, _ in seen] == ["list_approvals", "issue_approval", "revoke_approval"]
    assert all(tid != loop_tid for _, tid, _ in seen), f"DB work blocked asyncio event loop: {seen}"
    assert seen[0][2] == "2027-04" and seen[1][2] == "2027-04" and seen[2][2] == "spy-appr-42"


# ---------------------------------------------------------------------------
# 5. Negative CLI & MCP Contracts + Public OSS Hygiene
# ---------------------------------------------------------------------------


def test_cli_and_mcp_negative_contracts_forbid_monthly_approval_commands():
    # 1) CLI: knowgate metabolism MUST NOT expose any monthly-approval issue/revoke/list subcommand.
    parser = cli_mod._build_parser(_settings(knowgate_storage_backend="postgres", metabolism_mode="propose"))
    top_sub = next(action for action in parser._actions if isinstance(action, argparse._SubParsersAction))
    metabolism_parser = top_sub.choices["metabolism"]
    meta_sub = next(action for action in metabolism_parser._actions if isinstance(action, argparse._SubParsersAction))
    choices = set(meta_sub.choices)

    forbidden = {
        "monthly-approval", "monthly-approvals", "approval", "approvals",
        "approve", "issue-approval", "revoke-approval", "pre-approve", "preapproval",
    }
    assert choices.isdisjoint(forbidden), f"CLI must NEVER expose monthly-approval commands: {choices & forbidden}"
    for bad_cmd in ("monthly-approvals", "approve", "issue-approval", "revoke-approval"):
        with pytest.raises(SystemExit) as exc_info:
            parser.parse_args(["metabolism", bad_cmd])
        assert exc_info.value.code == 2

    # 2) MCP: tool list frozen by tools/check_invariants.py must remain unchanged.
    invariants = _load_script("knowgate_check_invariants_mcp_pr7a", CHECK_INVARIANTS_SCRIPT)
    assert invariants.check_mcp(None) == [], f"MCP invariants violated: {invariants.check_mcp(None)}"
    all_tool_names = set(invariants.REGISTERED_TOOLS) | {t["name"] for t in mcp_server_mod.TOOLS_SPEC}
    leaked = [name for name in sorted(all_tool_names) if any(tok in name.lower() for tok in ("monthly", "approv", "metabolism", "budget"))]
    assert leaked == [], f"Monthly-approval / metabolism tools must NEVER be exposed via MCP: {leaked}"


def test_pr7a_public_oss_hygiene():
    assert MIGRATION_049_PATH.is_file(), f"Missing target migration: {MIGRATION_049_PATH}"
    assert MONTHLY_APPROVAL_PATH.is_file(), f"Missing target module: {MONTHLY_APPROVAL_PATH}"

    local_home_re = re.compile(r"(?:/Us" + r"ers/|/ho" + r"me/|[A-Za-z]:\\\\Us" + r"ers\\\\)")
    email_re = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
    rfc2606_domains = frozenset({"example.com", "example.org", "example.net", "example.invalid"})

    for target, full_secret_scan in (
        (MIGRATION_049_PATH, True),
        (DOMAIN_BUDGET_PATH, False),
        (MONTHLY_APPROVAL_PATH, True),
        (WEB_MODULE_PATH, True),
        (APP_PATH, False),
        (Path(__file__).resolve(), False),
    ):
        text = target.read_text(encoding="utf-8")
        assert not (has_any_secret_in_full if full_secret_scan else contains_secret)(text), (
            f"secret pattern detected in {target.name}"
        )
        assert not local_home_re.search(text), f"local filesystem path detected in {target.name}"
        bad_emails = [m.group(0) for m in email_re.finditer(text) if m.group(1).lower() not in rfc2606_domains]
        assert bad_emails == [], f"non-RFC2606 email detected in {target.name}: {bad_emails}"


# ---------------------------------------------------------------------------
# 6. Live Docker PG16 Forced RLS & Full HTTP Lifecycle Integration
# ---------------------------------------------------------------------------


def test_pg16_049_idempotency_forced_rls_grants_checks_and_adversarial_update_delete(pg_base):
    _ensure_049_applied(pg_base)
    # Re-apply once more explicitly to confirm idempotency even on a populated DB.
    apply_migrations(pg_base.admin_url, pg_base.dsn, MIGRATION_049_NAME)

    tenant_a, tenant_b = _fresh_tenant("pg-rls-a"), _fresh_tenant("pg-rls-b")

    with psycopg.connect(pg_base.dsn, autocommit=True) as app:
        # 1) Unprivileged role, Forced RLS enabled, exact SELECT + INSERT privileges only.
        assert app.execute("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user").fetchone() == (False,)
        forced, held, cols = app.execute(
            """SELECT relrowsecurity AND relforcerowsecurity AND pg_get_userbyid(relowner) <> current_user,
                      ARRAY(SELECT p FROM unnest(%s::text[]) p WHERE has_table_privilege(c.oid, p)),
                      ARRAY(SELECT attname::text FROM pg_attribute
                            WHERE attrelid = c.oid AND attnum > 0 AND NOT attisdropped)
               FROM pg_class c WHERE oid = to_regclass(%s)""",
            (PRIVILEGES, f"public.{TABLE_NAME}"),
        ).fetchone()
        assert forced is True, f"{TABLE_NAME} must have ENABLE + FORCE ROW LEVEL SECURITY owned by non-app role"
        assert held == ["SELECT", "INSERT"], f"knowgate_app privileges must be strictly SELECT, INSERT; got {held}"
        assert REQUIRED_COLUMNS <= set(cols), f"Missing required columns: {REQUIRED_COLUMNS - set(cols)}"

        # 2) Default-deny when app.tenant_id is unset or empty string.
        insert_sql = (
            f"INSERT INTO public.{TABLE_NAME} "
            "(tenant_id, approval_id, event_kind, budget_scope, month_kst, cap_krw, actor, reason, occurred_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)"
        )
        for bad_guc in (None, ""):
            if bad_guc is not None:
                app.execute("SELECT set_config('app.tenant_id', %s, false)", (bad_guc,))
            assert app.execute(f"SELECT count(*) FROM public.{TABLE_NAME}").fetchone() == (0,)
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                app.execute(
                    insert_sql,
                    (tenant_a, f"appr-deny-{uuid4().hex[:8]}", "issued", "metabolism", "2027-05", D("2000"), OWNER, "deny", NOW),
                )

        # 3) Valid INSERT under tenant_a succeeds; cross-tenant INSERT fails under RLS.
        app.execute("SELECT set_config('app.tenant_id', %s, false)", (tenant_a,))
        good_id = f"appr-good-{uuid4().hex[:8]}"
        app.execute(insert_sql, (tenant_a, good_id, "issued", "metabolism", "2027-05", D("2000"), OWNER, "valid", NOW))
        assert app.execute(f"SELECT count(*) FROM public.{TABLE_NAME} WHERE approval_id = %s", (good_id,)).fetchone() == (1,)

        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            app.execute(
                insert_sql,
                (tenant_b, f"appr-xtenant-{uuid4().hex[:8]}", "issued", "metabolism", "2027-05", D("2000"), OWNER, "x", NOW),
            )

        # 4) DB-level CHECK constraints enforce cap_krw (0 < cap <= 50000), month_kst (YYYY-MM), event_kind.
        for bad_row in (
            (tenant_a, f"c1-{uuid4().hex[:6]}", "issued", "metabolism", "2027-05", D("0"), OWNER, "zero", NOW),
            (tenant_a, f"c2-{uuid4().hex[:6]}", "issued", "metabolism", "2027-05", D("-10"), OWNER, "neg", NOW),
            (tenant_a, f"c3-{uuid4().hex[:6]}", "issued", "metabolism", "2027-05", D("50000.000001"), OWNER, "over", NOW),
            (tenant_a, f"c4-{uuid4().hex[:6]}", "issued", "metabolism", "2027-00", D("2000"), OWNER, "m00", NOW),
            (tenant_a, f"c5-{uuid4().hex[:6]}", "issued", "metabolism", "2027-13", D("2000"), OWNER, "m13", NOW),
            (tenant_a, f"c6-{uuid4().hex[:6]}", "issued", "metabolism", "2027-05-01", D("2000"), OWNER, "mfull", NOW),
            (tenant_a, f"c7-{uuid4().hex[:6]}", "updated", "metabolism", "2027-05", D("2000"), OWNER, "badkind", NOW),
            (tenant_a, f"c8-{uuid4().hex[:6]}", "deleted", "metabolism", "2027-05", D("2000"), OWNER, "badkind2", NOW),
        ):
            with pytest.raises(psycopg.errors.CheckViolation):
                app.execute(insert_sql, bad_row)

        # 5) Adversarial UPDATE & DELETE by knowgate_app are strictly denied even with matching tenant GUC!
        with pytest.raises((psycopg.errors.InsufficientPrivilege, psycopg.errors.RaiseException)):
            app.execute(
                f"UPDATE public.{TABLE_NAME} SET cap_krw = 50000 WHERE tenant_id = %s AND approval_id = %s",
                (tenant_a, good_id),
            )
        with pytest.raises((psycopg.errors.InsufficientPrivilege, psycopg.errors.RaiseException)):
            app.execute(
                f"DELETE FROM public.{TABLE_NAME} WHERE tenant_id = %s AND approval_id = %s",
                (tenant_a, good_id),
            )

        # 6) Cross-tenant SELECT isolation: tenant_b sees 0 rows of tenant_a.
        app.execute("SELECT set_config('app.tenant_id', %s, false)", (tenant_b,))
        assert app.execute(f"SELECT count(*) FROM public.{TABLE_NAME} WHERE approval_id = %s", (good_id,)).fetchone() == (0,)

    # Admin confirms original row is completely intact.
    row = pg_base.admin.execute(
        f"SELECT cap_krw, event_kind FROM public.{TABLE_NAME} WHERE tenant_id = %s AND approval_id = %s",
        (tenant_a, good_id),
    ).fetchone()
    assert row == (D("2000.000000"), "issued")


def test_pg16_http_monthly_approvals_full_lifecycle_and_guc_non_leak(pg_base):
    _ensure_049_applied(pg_base)
    mod = _import_store_module()
    store = mod.PostgresMonthlyApprovalStore(pg_base.repo)

    tenant_a, tenant_b = _fresh_tenant("pg-e2e-a"), _fresh_tenant("pg-e2e-b")
    target_month = "2027-06"

    # Seed an active approval for tenant_b on the same month (must remain 100% isolated).
    rec_b = store.issue_approval(
        tenant_b, month_kst=target_month, cap_krw=D("3000"), actor=OWNER, reason="tenant b budget", now=NOW,
    )

    box = _build_inbox_app(
        pg_base.dsn,
        tenant_a,
        metabolism_mode="propose",
        knowgate_embed_provider="deterministic",
        knowgate_chat_provider="deterministic",
    )
    try:
        # 1) POST issue -> 200/201, matches get_active_approval.
        issued_resp = box.send(
            "POST", APPROVALS_PATH, body={"month_kst": target_month, "cap_krw": 2000, "reason": "pg16 e2e june"},
        )
        assert issued_resp.status_code in (200, 201)
        assert issued_resp.headers.get("cache-control") == "no-store"
        issued = issued_resp.json()
        appr_id = issued["approval_id"]
        assert issued["status"] == "active" and issued["month_kst"] == target_month and D(str(issued["cap_krw"])) == D("2000")

        active = store.get_active_approval(tenant_a, target_month)
        assert active is not None and active.approval_id == appr_id and active.cap_krw == D("2000")

        # 2) GET list -> 200, shows only tenant_a (never tenant_b).
        listed = box.send("GET", f"{APPROVALS_PATH}?month_kst={target_month}")
        assert listed.status_code == 200 and listed.headers.get("cache-control") == "no-store"
        assert [item["approval_id"] for item in listed.json()["approvals"]] == [appr_id]

        # 3) Duplicate POST -> 409, 0 extra rows.
        dup = box.send("POST", APPROVALS_PATH, body={"month_kst": target_month, "cap_krw": 1500, "reason": "duplicate"})
        assert dup.status_code == 409
        assert pg_base.admin.execute(
            f"SELECT count(*) FROM public.{TABLE_NAME} WHERE tenant_id = %s AND month_kst = %s",
            (tenant_a, target_month),
        ).fetchone() == (1,)

        # 4) Cross-tenant revoke attempt -> 404, tenant_b stays active.
        assert box.send("POST", _revoke_path(rec_b.approval_id), body={"reason": "cross tenant"}).status_code == 404
        assert store.get_active_approval(tenant_b, target_month) is not None

        # 5) POST revoke -> 200, get_active_approval immediately returns None.
        rev_resp = box.send("POST", _revoke_path(appr_id), body={"reason": "stop june cleanup"})
        assert rev_resp.status_code == 200 and rev_resp.headers.get("cache-control") == "no-store"
        assert rev_resp.json()["status"] == "revoked"
        assert store.get_active_approval(tenant_a, target_month) is None

        # 6) Double revoke -> 409.
        assert box.send("POST", _revoke_path(appr_id), body={"reason": "again"}).status_code == 409

        # 7) Re-issue for the same month -> 200/201 with new approval_id, active immediately.
        reissued_resp = box.send(
            "POST", APPROVALS_PATH, body={"month_kst": target_month, "cap_krw": 4500, "reason": "reissued june"},
        )
        assert reissued_resp.status_code in (200, 201)
        new_id = reissued_resp.json()["approval_id"]
        assert new_id != appr_id
        new_active = store.get_active_approval(tenant_a, target_month)
        assert new_active is not None and new_active.approval_id == new_id and new_active.cap_krw == D("4500")
    finally:
        box.app.state.repo.close()

    # 8) Tenant B unaffected & pooled connection has zero app.tenant_id GUC leak.
    active_b = store.get_active_approval(tenant_b, target_month)
    assert active_b is not None and active_b.approval_id == rec_b.approval_id and active_b.cap_krw == D("3000")
    with pg_base.repo._connect() as conn:
        assert conn.execute("SELECT NULLIF(current_setting('app.tenant_id', true), '') AS t").fetchone()["t"] is None
