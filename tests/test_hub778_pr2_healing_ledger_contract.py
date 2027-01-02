"""HUB-778 PR 2 failing contract tests: the append-only event table (050) and its PostgreSQL ledger.

Written before the implementation. What they freeze:

1. `db/migrations/050_healing_ledger.sql`: one new append-only table, `healing_events`. 001..049 stay as they are.
2. `knowgate.healing.ledger.PostgresHealingLedger`: a HealingLedgerPort. The database sets the time of an event,
   `breakers` reads every event of the tenant, and `run_lock` never waits.
3. The loop cannot reset a breaker with `append`. The owner's `reset_breaker` is not part of the port and needs a reason.
4. `compute_circuit_breaker_states` gives the same result for an iterator as for a list.
5. `target_key` refuses control characters and secrets, and no error repeats what was refused.
6. A new ops block. Core does not import it, and nothing runs it yet: no command, no route, no schedule.

The target modules are imported inside the tests and 050 is applied inside them too, so that a missing file fails the
tests that need it and not the collection or a fixture. The PostgreSQL tests need the live PG env of tests/hub_pg.py.
"""

from __future__ import annotations

import ast
import hashlib
import importlib
import importlib.util
import inspect
import json
import os
import re
import subprocess
import sys
import threading
import tomllib
import traceback
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import hub_pg
import psycopg
import pytest
from cycle_pg import PRIVILEGES, apply_migrations
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from pydantic import ValidationError

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain import healing as h
from knowgate.domain.healing_policy import compute_circuit_breaker_states, plan_healing
from knowgate.domain.secret_text import contains_secret

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "knowgate"
MIGRATIONS_DIR = ROOT / "db" / "migrations"
MIGRATION_050 = "050_healing_ledger.sql"
MIGRATION_050_PATH = MIGRATIONS_DIR / MIGRATION_050
# SHA-256 over sorted "<name> <file-sha256>\n" lines for db/migrations/001..049*.sql, the value HUB-744 PR 7B pins.
MIGRATIONS_001_049_SHA256 = "0f207b90043c9833b032e9badc32a17c00e2690526f5b4b24f1896904df32e1f"
BLOCKS_TOML_PATH = ROOT / "tools" / "boundaries" / "blocks.toml"
LEDGER_MODULE = "knowgate.healing.ledger"
LEDGER_PATH = SRC / "healing" / "ledger.py"
TABLE = "healing_events"
API_ROLES = ("anon", "authenticated", "service_role")

NOW = datetime(2026, 12, 31, 12, 0, tzinfo=UTC)
MINUTE, HOUR, DAY = timedelta(minutes=1), timedelta(hours=1), timedelta(days=1)
QUARANTINE = h.HealingActionKind.QUARANTINE_STALE_RESERVATION
BACKFILL = h.HealingActionKind.BACKFILL_LEDGER_DOCUMENTS
COLUMNS = {  # name: (type, not null)
    "tenant_id": ("text", True), "event_id": ("uuid", True), "run_id": ("uuid", True), "attempt_id": ("uuid", True),
    "event_kind": ("text", True), "action_kind": ("text", True), "target_key": ("text", True),
    "reason_code": ("text", True), "actor": ("text", True), "note": ("text", False),
    "occurred_at": ("timestamp with time zone", True),
}
# Assembled at run time, so that this file holds nothing that looks like a secret.
SECRETS = {
    "api key": "sk" + "-proj-" + "hub778canary0123456789abcdef",
    "github": "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
    "google": "AI" + "za" + "SyHub778Canary0123456789abcdefghij",
    "url password": "postgres" + "://app:" + "hub778canary" + "@db/x",
    "key and value": "pass" + "word: " + "hub778canary",
    "bearer": "Bea" + "rer " + "hub778canary0123456789",
}
SECRET = SECRETS["api key"]
CONTROLS = {
    "newline": "\n", "return": "\r", "tab": "\t", "nul": "\x00", "escape": "\x1b", "delete": "\x7f", "c1 newline": "\x85",
    "line separator": "\u2028", "paragraph separator": "\u2029",
}


def _tenant(name: str = "a") -> str:
    return f"hub778-pr2-{name}-{uuid4().hex[:12]}"


def _event(kind: str, tenant: str = "tenant", at: datetime = NOW, *, action: h.HealingActionKind = QUARANTINE,
           target: str = "res-1", attempt: UUID | None = None, **changes: Any) -> h.HealingEvent:
    return h.HealingEvent(**{
        "tenant_id": tenant, "event_id": uuid4(), "run_id": uuid4(), "attempt_id": attempt or uuid4(),
        "event_kind": h.HealingEventKind(kind), "action_kind": action, "target_key": target,
        "reason_code": "some_reason", "actor": h.HealingActor("owner" if kind == "breaker_reset" else "loop"),
        "occurred_at": at} | changes)


def _load_script(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(f"hub778_pr2_{name}", ROOT / "tools" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@contextmanager
def _refused_without_repeating(*values: str, error: type[Exception] | tuple[type[Exception], ...] = ValueError) -> Iterator[None]:
    """The error, its repr and everything it was raised from hold none of the values."""
    with pytest.raises(error) as refused:
        yield
    shown = f"{refused.value!r}\n{''.join(traceback.format_exception(refused.value))}"
    for value in values:
        assert value not in shown and repr(value)[1:-1] not in shown, "the error repeats what it refused"


# --- 1. Migration 050, as text ---------------------------------------------------------------------------------------


def test_050_is_the_only_new_migration_and_001_to_049_are_unchanged() -> None:
    """The digest needs no git ref, so this also works in a shallow checkout and after the merge."""
    listing = "".join(
        f"{path.name} {hashlib.sha256(path.read_bytes()).hexdigest()}\n"
        for path in sorted(MIGRATIONS_DIR.glob("*.sql")) if path.name not in (MIGRATION_050, "051_paid_call_owner_quarantine.sql", "052_memory_predecessor.sql", "053_project_log.sql"))
    assert hashlib.sha256(listing.encode()).hexdigest() == MIGRATIONS_001_049_SHA256, (
        "001..049 stay byte for byte unchanged and only 050 to 053 are added")
    assert MIGRATION_050_PATH.is_file(), f"missing {MIGRATION_050}"


def test_050_passes_the_migration_checkers_and_only_adds() -> None:
    text = MIGRATION_050_PATH.read_text(encoding="utf-8")
    assert _load_script("check_invariants").check_rls(text) == ([], [])

    checker = _load_script("check_new_migrations")
    assert checker.created_tables(text) == {TABLE}
    risky = [(line, problem) for line, statement, _ in checker.statements(text)
             for problem in checker.problems(statement, {TABLE})]
    assert risky == []
    assert "breaks-previous-version" not in text and "rls-exempt" not in text
    for line, statement, _ in checker.statements(text):
        assert not re.search(r"\bCREATE (?:OR REPLACE )?(?:FUNCTION|TRIGGER|PROCEDURE|VIEW|ROLE|EXTENSION)\b", statement, re.IGNORECASE), line
        for table in re.findall(r"\b(?:TABLE|ON)(?: IF NOT EXISTS| IF EXISTS| TABLE)? (public\.\w+)", statement, re.IGNORECASE):
            assert table == f"public.{TABLE}", f"line {line} touches {table}"


# --- 2. Migration 050 in PostgreSQL ----------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def pg_admin_url() -> str:
    return os.getenv(hub_pg.ADMIN_ENV) or hub_pg.missing_postgres()


@pytest.fixture(scope="module")
def pg_base(pg_admin_url: str) -> Iterator[SimpleNamespace]:
    """A disposable database with 001..049 and an unprivileged app role. _apply_050 adds 050 inside a test."""
    names = [path.name for path in sorted(MIGRATIONS_DIR.glob("*.sql")) if path.name < "050_"]
    with hub_pg.provisioned_dsn(pg_admin_url) as made:
        apply_migrations(pg_admin_url, made, *names)
        dsn = make_conninfo(made, options="-c lock_timeout=5000")  # a lock that waits fails instead of hanging
        admin_dsn = make_conninfo(pg_admin_url, dbname=conninfo_to_dict(dsn)["dbname"])
        with psycopg.connect(admin_dsn, autocommit=True) as admin, PostgresKnowledgeRepository(dsn) as repo:
            yield SimpleNamespace(dsn=dsn, admin_dsn=admin_dsn, admin=admin, repo=repo, admin_url=pg_admin_url, applied=False)


def _apply_050(pg: SimpleNamespace) -> None:
    assert MIGRATION_050_PATH.is_file(), f"missing {MIGRATION_050}"
    if not pg.applied:
        apply_migrations(pg.admin_url, pg.dsn, MIGRATION_050, MIGRATION_050)
        pg.applied = True


@pytest.fixture
def app(pg_base: SimpleNamespace) -> Iterator[psycopg.Connection[Any]]:
    """A connection of the app role that has no tenant yet."""
    with psycopg.connect(pg_base.dsn, autocommit=True) as conn:
        yield conn


def _use(conn: psycopg.Connection[Any], tenant: str) -> None:
    conn.execute("SELECT set_config('app.tenant_id', %s, false)", (tenant,))


def _row(tenant: str, **changes: Any) -> dict[str, Any]:
    return {
        "tenant_id": tenant, "event_id": uuid4(), "run_id": uuid4(), "attempt_id": uuid4(), "event_kind": "started",
        "action_kind": QUARANTINE.value, "target_key": "res-1", "reason_code": "some_reason", "actor": "loop"} | changes


def _reset_row(tenant: str, **changes: Any) -> dict[str, Any]:
    return _row(tenant, event_kind="breaker_reset", actor="owner", note="checked") | changes


def _insert(conn: psycopg.Connection[Any], row: dict[str, Any]) -> None:
    conn.execute(sql.SQL("INSERT INTO public.healing_events ({}) VALUES ({})").format(
        sql.SQL(", ").join(map(sql.Identifier, row)), sql.SQL(", ").join(map(sql.Placeholder, row))), row)


def _rows(pg: SimpleNamespace, tenant: str) -> list[dict[str, Any]]:
    with pg.admin.cursor(row_factory=psycopg.rows.dict_row) as cur:
        return cur.execute("SELECT * FROM public.healing_events WHERE tenant_id = %s ORDER BY occurred_at", (tenant,)).fetchall()


def _held(conn: psycopg.Connection[Any], role: str) -> list[str]:
    return [name for name in PRIVILEGES if conn.execute(
        "SELECT has_table_privilege(%s, 'public.healing_events', %s)", (role, name)).fetchone() == (True,)]


def _catalog(conn: psycopg.Connection[Any]) -> dict[str, set[Any]]:
    """Everything in schema public that a migration could change, without what belongs to healing_events."""
    others = "c.relnamespace = 'public'::regnamespace AND c.relname NOT LIKE 'healing_events%'"
    queries = {
        "relations": f"SELECT relname, relkind::text, relrowsecurity, relforcerowsecurity, relacl::text FROM pg_class c WHERE {others}",
        "columns": f"""SELECT c.relname, attname, atttypid, atttypmod, attnotnull, attacl::text, pg_get_expr(adbin, adrelid)
                       FROM pg_class c JOIN pg_attribute a ON attrelid = c.oid AND attnum > 0
                       LEFT JOIN pg_attrdef ON adrelid = c.oid AND adnum = attnum WHERE {others}""",
        "constraints": f"SELECT c.relname, conname, pg_get_constraintdef(x.oid) FROM pg_constraint x JOIN pg_class c ON conrelid = c.oid WHERE {others}",
        "indexes": f"SELECT c.relname, pg_get_indexdef(indexrelid) FROM pg_index JOIN pg_class c ON indrelid = c.oid WHERE {others}",
        "policies": f"""SELECT c.relname, polname, polcmd::text, polroles::text, pg_get_expr(polqual, polrelid),
                            pg_get_expr(polwithcheck, polrelid) FROM pg_policy JOIN pg_class c ON polrelid = c.oid WHERE {others}""",
        "triggers": f"SELECT c.relname, pg_get_triggerdef(t.oid) FROM pg_trigger t JOIN pg_class c ON tgrelid = c.oid WHERE {others}",
        "functions": "SELECT oid, prosrc, proacl::text FROM pg_proc WHERE pronamespace = 'public'::regnamespace",
        "roles": "SELECT rolname, rolsuper, rolbypassrls, rolinherit FROM pg_roles",
        "defaults": "SELECT defaclrole, defaclobjtype::text, defaclacl::text FROM pg_default_acl",
    }
    return {name: set(conn.execute(query).fetchall()) for name, query in queries.items()}


def test_pg_050_adds_one_table_and_applies_twice_without_a_change(pg_base: SimpleNamespace) -> None:
    """Runs first of the PostgreSQL tests when the file runs in order; the comparison holds in any order."""
    assert MIGRATION_050_PATH.is_file(), f"missing {MIGRATION_050}"

    def own() -> list[Any]:
        return pg_base.admin.execute(
            """SELECT c.oid, relname, relkind::text, relacl::text, relrowsecurity, relforcerowsecurity,
                   ARRAY(SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = c.oid ORDER BY 1),
                   ARRAY(SELECT polname || pg_get_expr(coalesce(polqual, polwithcheck), polrelid)
                         FROM pg_policy WHERE polrelid = c.oid ORDER BY 1)
               FROM pg_class c WHERE relname LIKE 'healing_events%' AND relnamespace = 'public'::regnamespace
               ORDER BY relname""").fetchall()

    before = _catalog(pg_base.admin)
    apply_migrations(pg_base.admin_url, pg_base.dsn, MIGRATION_050)
    once, tenant = own(), _tenant()
    assert sorted((name, kind) for _, name, kind, *_ in once) == [
        (TABLE, "r"), ("healing_events_pkey", "i"), ("healing_events_target", "i")]
    _insert(pg_base.admin, _row(tenant))
    kept = _rows(pg_base, tenant)
    apply_migrations(pg_base.admin_url, pg_base.dsn, MIGRATION_050)
    assert own() == once and _rows(pg_base, tenant) == kept
    assert _catalog(pg_base.admin) == before, "050 changed something other than its own table"
    pg_base.applied = True


def test_pg_050_columns_keys_and_index(pg_base: SimpleNamespace) -> None:
    _apply_050(pg_base)
    columns = pg_base.admin.execute(
        """SELECT attname, format_type(atttypid, atttypmod), attnotnull, pg_get_expr(adbin, adrelid)
           FROM pg_attribute LEFT JOIN pg_attrdef ON adrelid = attrelid AND adnum = attnum
           WHERE attrelid = 'public.healing_events'::regclass AND attnum > 0 AND NOT attisdropped""").fetchall()
    assert {name: (kind, required) for name, kind, required, _ in columns} == COLUMNS
    assert {name: default for name, *_, default in columns if default} == {"occurred_at": "clock_timestamp()"}, (
        "the time is the moment of the insert, not the start of the transaction")
    indexes = [row[0] for row in pg_base.admin.execute(
        "SELECT pg_get_indexdef(indexrelid) FROM pg_index WHERE indrelid = 'public.healing_events'::regclass").fetchall()]
    assert sorted(definition.partition(" USING ")[2] for definition in indexes) == [
        "btree (tenant_id, action_kind, target_key, occurred_at DESC)", "btree (tenant_id, event_id)"]
    triggers = pg_base.admin.execute("SELECT count(*) FROM pg_trigger WHERE tgrelid = 'public.healing_events'::regclass")
    assert triggers.fetchone() == (0,)


@pytest.mark.parametrize("changes", [
    {"tenant_id": " "}, {"event_kind": "detected"}, {"event_kind": "Started"}, {"action_kind": "purge"},
    {"target_key": ""}, {"target_key": " \t"}, {"target_key": "t" * 201},
    {"reason_code": ""}, {"reason_code": "Free text"}, {"reason_code": "1st"}, {"reason_code": "a" * 65}, {"reason_code": "code\n"},
    {"actor": "agent"},
    {"actor": "owner"}, {"event_kind": "healed", "actor": "owner"},  # the owner only resets
    {"event_kind": "breaker_reset", "note": "checked"},  # the loop never resets
    {"note": "a note"}, {"event_kind": "failed", "note": "why"},  # only a reset has a note
    {"event_kind": "breaker_reset", "actor": "owner"},  # and it needs one
    {"event_kind": "breaker_reset", "actor": "owner", "note": ""},
    {"event_kind": "breaker_reset", "actor": "owner", "note": " \n"},
    {"event_kind": "breaker_reset", "actor": "owner", "note": "n" * 501},
], ids=lambda changes: json.dumps(changes)[:50])
def test_pg_050_checks_refuse(pg_base: SimpleNamespace, app: Any, changes: dict[str, Any]) -> None:
    _apply_050(pg_base)
    tenant = changes.get("tenant_id") or _tenant()
    _use(app, tenant)
    with pytest.raises(psycopg.errors.CheckViolation):
        _insert(app, _row(tenant) | changes)
    assert _rows(pg_base, tenant) == []


def test_pg_050_checks_accept_every_valid_event_and_require_every_column(pg_base: SimpleNamespace, app: Any) -> None:
    _apply_050(pg_base)
    tenant = _tenant()
    _use(app, tenant)
    valid = [_row(tenant, event_kind=kind) for kind in ("started", "healed", "contained", "failed", "skipped")]
    valid += [_row(tenant, action_kind=BACKFILL.value, target_key="t" * 200, reason_code="a" * 64),
              _reset_row(tenant, note="원" * 500)]
    for row in valid:
        _insert(app, row)
    assert len(_rows(pg_base, tenant)) == len(valid)
    for column, (_, required) in COLUMNS.items():
        if required and column != "tenant_id":  # without a tenant the row policy already refuses
            with pytest.raises(psycopg.errors.NotNullViolation):
                _insert(app, _row(tenant) | {column: None})
    with pytest.raises(psycopg.errors.UniqueViolation):
        _insert(app, valid[0])
    other = _tenant("b")
    _use(app, other)
    _insert(app, valid[0] | {"tenant_id": other})  # an id belongs to its tenant
    assert len(_rows(pg_base, tenant)) == len(valid) and len(_rows(pg_base, other)) == 1


def test_pg_app_role_may_only_read_and_add(pg_base: SimpleNamespace, app: Any) -> None:
    _apply_050(pg_base)
    tenant = _tenant()
    _insert(pg_base.admin, _row(tenant))
    kept = _rows(pg_base, tenant)
    assert app.execute("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user").fetchone() == (False,)
    assert _held(app, "knowgate_app") == _held(app, app.info.user) == ["SELECT", "INSERT"]
    _use(app, tenant)
    changes = ("UPDATE public.healing_events SET reason_code = 'edited'", "DELETE FROM public.healing_events",
               "TRUNCATE public.healing_events")
    for statement in changes:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            app.execute(statement)

    # Reading and adding are the only policies, so a later grant alone does not make the events changeable.
    pg_base.admin.execute("GRANT UPDATE, DELETE ON public.healing_events TO knowgate_app")
    try:
        assert [app.execute(statement).rowcount for statement in changes[:2]] == [0, 0]
    finally:
        apply_migrations(pg_base.admin_url, pg_base.dsn, MIGRATION_050)
    assert _held(app, "knowgate_app") == ["SELECT", "INSERT"], "applying 050 again takes back what was granted since"
    assert _rows(pg_base, tenant) == kept


def test_pg_row_security_is_forced_and_has_two_policies(pg_base: SimpleNamespace) -> None:
    _apply_050(pg_base)
    assert pg_base.admin.execute(
        """SELECT relrowsecurity, relforcerowsecurity, pg_has_role('knowgate_app', relowner, 'MEMBER')
           FROM pg_class WHERE oid = 'public.healing_events'::regclass""").fetchone() == (True, True, False)
    policies = pg_base.admin.execute(
        """SELECT cmd, permissive, roles::text, coalesce(qual, with_check), qual IS NULL, with_check IS NULL
           FROM pg_policies WHERE schemaname = 'public' AND tablename = 'healing_events' ORDER BY cmd""").fetchall()
    assert [row[:3] for row in policies] == [
        ("INSERT", "PERMISSIVE", "{knowgate_app}"), ("SELECT", "PERMISSIVE", "{knowgate_app}")]
    assert [row[4:] for row in policies] == [(True, False), (False, True)]
    for expression in (row[3] for row in policies):
        assert re.fullmatch(
            r"\(tenant_id = NULLIF\(current_setting\('app\.tenant_id'::text, true\), ''::text\)\)", expression), expression


def test_pg_tenants_do_not_see_or_write_each_other_and_no_tenant_sees_nothing(pg_base: SimpleNamespace, app: Any) -> None:
    _apply_050(pg_base)
    mine, theirs = _tenant("a"), _tenant("b")
    for tenant in (mine, theirs):
        _insert(pg_base.admin, _row(tenant))
    everything = "SELECT tenant_id FROM public.healing_events"
    for unset in (True, False):  # never set, and set to an empty string
        if not unset:
            _use(app, "")
        assert app.execute(everything).fetchall() == []
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
            _insert(app, _row(mine))
    _use(app, mine)
    assert app.execute(everything).fetchall() == [(mine,)]
    assert app.execute(f"{everything} WHERE tenant_id = %s", (theirs,)).fetchall() == []
    for row in (_row(theirs), _reset_row(theirs)):  # a reset for another tenant would hide its failures
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
            _insert(app, row)
    assert len(_rows(pg_base, theirs)) == len(_rows(pg_base, mine)) == 1


def test_pg_050_takes_back_the_default_privileges_of_api_roles_and_public(pg_admin_url: str) -> None:
    """Supabase grants every new table to its API roles. Only 001 is applied before, so 050 needs no other migration."""
    assert MIGRATION_050_PATH.is_file(), f"missing {MIGRATION_050}"
    with psycopg.connect(pg_admin_url, autocommit=True) as cluster:
        made = [role for role in API_ROLES
                if not cluster.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone()]
        try:
            for role in made:
                cluster.execute(sql.SQL("CREATE ROLE {}").format(sql.Identifier(role)))
            with hub_pg.provisioned_dsn(pg_admin_url) as dsn, psycopg.connect(
                    make_conninfo(pg_admin_url, dbname=conninfo_to_dict(dsn)["dbname"]), autocommit=True) as admin:
                admin.execute("ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO"
                              f" PUBLIC, knowgate_app, {', '.join(API_ROLES)}")
                apply_migrations(pg_admin_url, dsn, MIGRATION_050)
                assert {role: _held(admin, role) for role in API_ROLES} == {role: [] for role in API_ROLES}
                assert _held(admin, "knowgate_app") == ["SELECT", "INSERT"]
                granted = {row[0] for row in admin.execute(
                    """SELECT grantee FROM pg_class, aclexplode(relacl)
                       WHERE oid = 'public.healing_events'::regclass AND grantee <> relowner""").fetchall()}
                assert granted == {admin.execute("SELECT 'knowgate_app'::regrole::oid").fetchone()[0]}, "0 is PUBLIC"
        finally:
            for role in made:
                cluster.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))


# --- 3. The ledger ---------------------------------------------------------------------------------------------------


@pytest.fixture
def box(pg_base: SimpleNamespace) -> SimpleNamespace:
    """Opens the ledger with the first call of box.ledger(), so that a missing module fails the test and not the fixture."""
    def ledger(repo: Any = None) -> Any:
        _apply_050(pg_base)
        return importlib.import_module(LEDGER_MODULE).PostgresHealingLedger(repo or pg_base.repo)

    return SimpleNamespace(pg=pg_base, ledger=ledger, tenant=_tenant())


def _state(ledger: Any, tenant: str, target: str = "res-1", action: h.HealingActionKind = QUARANTINE) -> h.CircuitBreakerState:
    return ledger.breakers(tenant)[action, target]


def _fail(ledger: Any, tenant: str, times: int, target: str = "res-1", at: datetime = NOW) -> None:
    for _ in range(times):
        attempt = uuid4()
        ledger.append(_event("started", tenant, at, target=target, attempt=attempt))
        ledger.append(_event("failed", tenant, at, target=target, attempt=attempt))


def _db_now(pg: SimpleNamespace) -> datetime:
    return pg.admin.execute("SELECT clock_timestamp()").fetchone()[0]


def test_ledger_is_the_port_and_the_reset_is_not_part_of_the_port(monkeypatch: pytest.MonkeyPatch) -> None:
    ledger_class = importlib.import_module(LEDGER_MODULE).PostgresHealingLedger
    monkeypatch.setattr(PostgresKnowledgeRepository, "_ensure_pool", lambda self: pytest.fail("connected too early"))
    ledger = ledger_class(PostgresKnowledgeRepository("postgresql://nobody@127.0.0.1:1/none"))
    assert isinstance(ledger, h.HealingLedgerPort)
    port = {name for name in vars(h.HealingLedgerPort) if not name.startswith("_")}
    assert port == {"run_lock", "breakers", "append"}, "the loop gets the port, so a reset must not be in it"
    for name in port:
        assert list(inspect.signature(getattr(ledger_class, name)).parameters) == list(
            inspect.signature(getattr(h.HealingLedgerPort, name)).parameters)
    reset = inspect.signature(ledger_class.reset_breaker).parameters
    assert list(reset) == ["self", "tenant_id", "action", "target_key", "reason"]
    assert reset["reason"].kind is inspect.Parameter.KEYWORD_ONLY and reset["reason"].default is inspect.Parameter.empty


def test_ledger_reads_no_app_clock_and_takes_no_session_lock() -> None:
    """Behind a transaction pooler a session lock could stay with a connection that somebody else gets next."""
    source = LEDGER_PATH.read_text(encoding="utf-8")
    calls = {node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
             for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Call)}
    assert not calls & {"now", "utcnow", "today", "time", "time_ns"}, "the database tells the time"
    assert re.findall(r"\bpg_(?:try_)?advisory\w*", source) == ["pg_try_advisory_xact_lock"]


@pytest.mark.parametrize("claimed", [NOW - 9000 * DAY, NOW + 9000 * DAY], ids=["past", "future"])
def test_pg_append_keeps_the_event_but_the_database_sets_the_time(box: SimpleNamespace, claimed: datetime) -> None:
    ledger, events = box.ledger(), []
    before = _db_now(box.pg)
    for kind in ("started", "healed", "contained", "failed", "skipped"):
        events.append(_event(kind, box.tenant, claimed, action=BACKFILL, target="문서-1", reason_code=f"because_{kind}"))
        assert ledger.append(events[-1]) is None
    after, rows = _db_now(box.pg), _rows(box.pg, box.tenant)
    times = [row.pop("occurred_at") for row in rows]
    assert rows == [event.model_dump(mode="python", exclude={"occurred_at"}) for event in events]
    assert before <= times[0] and times == sorted(set(times)) and times[-1] <= after


def test_pg_wrong_times_of_the_caller_change_no_breaker(box: SimpleNamespace) -> None:
    ledger, tenant = box.ledger(), box.tenant
    _fail(ledger, tenant, 3, at=NOW + 9000 * DAY)
    ledger.reset_breaker(tenant, QUARANTINE, "res-1", reason="checked")
    assert _state(ledger, tenant).consecutive_failures == 0, "the reset came after the failures"
    _fail(ledger, tenant, 1, at=NOW - 9000 * DAY)
    state = _state(ledger, tenant)
    assert state.consecutive_failures == 1, "and this failure came after the reset"
    assert state.retry_after == _rows(box.pg, tenant)[-1]["occurred_at"] + HOUR


def test_pg_breakers_are_the_states_of_the_stored_events(box: SimpleNamespace) -> None:
    ledger, tenant = box.ledger(), box.tenant
    assert dict(ledger.breakers(tenant)) == {}
    _fail(ledger, tenant, 2)
    ledger.append(_event("started", tenant))  # the process died in it
    _fail(ledger, tenant, 2, target="res-2")
    ledger.append(_event("healed", tenant, target="res-2"))
    ledger.append(_event("failed", tenant, action=BACKFILL))
    found = ledger.breakers(tenant)
    assert {key: (state.consecutive_failures, state.open) for key, state in found.items()} == {
        (QUARANTINE, "res-1"): (3, True), (QUARANTINE, "res-2"): (0, False), (BACKFILL, "res-1"): (1, False)}
    assert all(isinstance(state, h.CircuitBreakerState) and (state.action, state.target_key) == key
               for key, state in found.items())
    ledger.append(_event("healed", tenant))
    assert _state(ledger, tenant).open is True, "only the owner closes an open breaker"
    ledger.reset_breaker(tenant, QUARANTINE, "res-1", reason="checked")
    closed = _state(ledger, tenant)
    assert (closed.consecutive_failures, closed.open, closed.retry_after) == (0, False, None)


def test_pg_breakers_read_every_event_however_old_or_many(box: SimpleNamespace) -> None:
    """A page, a time window or `latest N` would forget the failures and heal the target again."""
    ledger = box.ledger()
    fill = """INSERT INTO public.healing_events
                  (tenant_id, event_id, run_id, attempt_id, event_kind, action_kind, target_key, reason_code, actor, occurred_at)
              SELECT %s, gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), %s, %s, %s || n %% %s, 'some_reason', 'loop',
                     clock_timestamp() - %s::interval + n * interval '1 second' FROM generate_series(1, %s) n"""
    for kind, target, targets, age, count in (
            ("failed", "old-", 1, "4000 days", 3), ("skipped", "old-", 1, "300 days", 6000), ("failed", "new-", 6000, "1 day", 6000)):
        box.pg.admin.execute(fill, (box.tenant, kind, QUARANTINE.value, target, targets, age, count))
    found = ledger.breakers(box.tenant)
    assert found[QUARANTINE, "old-0"].open is True and found[QUARANTINE, "old-0"].consecutive_failures == 3
    assert len(found) == 6001


def test_pg_breakers_of_another_tenant_stay_out_even_for_a_role_without_row_security(box: SimpleNamespace) -> None:
    ledger, other = box.ledger(), _tenant("b")
    _fail(ledger, box.tenant, 3)
    _fail(ledger, other, 1, target="res-9")
    ledger.reset_breaker(other, QUARANTINE, "res-1", reason="checked")
    with PostgresKnowledgeRepository(box.pg.admin_dsn, allow_privileged_role=True) as privileged:
        for found in (ledger, box.ledger(privileged)):
            assert {key[1]: state.open for key, state in found.breakers(box.tenant).items()} == {"res-1": True}
            assert set(found.breakers(other)) == {(QUARANTINE, "res-1"), (QUARANTINE, "res-9")}


def test_pg_what_cannot_be_read_is_an_error_and_not_a_clean_record(box: SimpleNamespace) -> None:
    ledger = box.ledger()
    for blank in ("", "  ", None):  # row security would answer an empty tenant with no events, so with no failures
        for call in (lambda t: ledger.breakers(t), lambda t: ledger.run_lock(t).__enter__(),
                     lambda t: ledger.reset_breaker(t, QUARANTINE, "res-1", reason="checked")):
            with pytest.raises(ValueError):
                call(blank)

    box.pg.admin.execute("ALTER TABLE public.healing_events RENAME TO healing_events_away")
    try:
        with pytest.raises(psycopg.Error):
            ledger.breakers(box.tenant)
        with pytest.raises(psycopg.Error):
            ledger.append(_event("started", box.tenant))
    finally:
        box.pg.admin.execute("ALTER TABLE public.healing_events_away RENAME TO healing_events")

    try:  # a stricter CHECK in 050 is welcome
        for _ in range(3):
            _insert(box.pg.admin, _row(box.tenant, event_kind="failed", target_key="res\n1"))
    except psycopg.errors.CheckViolation:
        return
    with _refused_without_repeating("res\n1"):
        ledger.breakers(box.tenant)


def test_pg_append_never_records_a_reset(box: SimpleNamespace) -> None:
    ledger, tenant = box.ledger(), box.tenant
    _fail(ledger, tenant, 3)
    reset = _event("breaker_reset", tenant, note="checked")
    loop = _event("healed", tenant)
    forged = [reset, reset.model_copy(update={"note": None}), reset.model_copy(update={"actor": h.HealingActor.LOOP}),
              loop.model_copy(update={"event_kind": h.HealingEventKind.BREAKER_RESET}),
              loop.model_copy(update={"event_kind": "breaker_reset", "actor": "owner"})]
    for event in forged:
        with pytest.raises(ValueError):
            ledger.append(event)
    assert len(_rows(box.pg, tenant)) == 6 and _state(ledger, tenant).open is True


def test_pg_append_checks_the_event_again(box: SimpleNamespace) -> None:
    """model_copy skips validation, and what is stored here can never be removed."""
    ledger, valid = box.ledger(), _event("failed", box.tenant)
    for field, value in (("target_key", f"res {SECRET}"), ("target_key", "res\nforged line"), ("target_key", " "),
                         ("reason_code", "Free text of a document"), ("note", f"why {SECRET}"), ("tenant_id", " ")):
        with _refused_without_repeating(*([value] if value.strip() else [])):
            ledger.append(valid.model_copy(update={field: value}))
    for other in (None, {}, "failed", valid.model_dump(mode="json")):
        with pytest.raises((ValueError, TypeError)):
            ledger.append(other)
    assert _rows(box.pg, box.tenant) == []


def test_pg_append_refuses_the_same_event_twice_and_keeps_the_first(box: SimpleNamespace) -> None:
    """A write that was dropped in silence could be a failure that nobody counts."""
    ledger, event = box.ledger(), _event("started", box.tenant)
    ledger.append(event)
    kept = _rows(box.pg, box.tenant)
    for again in (event, event.model_copy(update={"event_kind": h.HealingEventKind.FAILED})):
        with pytest.raises((psycopg.Error, ValueError)):
            ledger.append(again)
    assert _rows(box.pg, box.tenant) == kept


def test_pg_owner_reset_is_recorded_with_its_reason(box: SimpleNamespace) -> None:
    ledger, tenant = box.ledger(), box.tenant
    _fail(ledger, tenant, 3)
    _fail(ledger, tenant, 3, target="res-2")
    before = _db_now(box.pg)
    event = ledger.reset_breaker(tenant, QUARANTINE, "res-1", reason="원인 확인 후 해제")
    row = _rows(box.pg, tenant)[-1]
    assert (row["event_kind"], row["actor"], row["note"]) == ("breaker_reset", "owner", "원인 확인 후 해제")
    assert (row["action_kind"], row["target_key"]) == (QUARANTINE.value, "res-1")
    assert before <= row["occurred_at"] <= _db_now(box.pg)
    assert isinstance(event, h.HealingEvent)
    assert event.model_dump() == row, "what is returned is what was stored, with the time of the database"
    assert row["attempt_id"] not in {other["attempt_id"] for other in _rows(box.pg, tenant)[:-1]}
    assert (_state(ledger, tenant).open, _state(ledger, tenant, "res-2").open) == (False, True)
    ledger.reset_breaker(tenant, QUARANTINE, "res-2", reason="n" * 500)
    assert _state(ledger, tenant, "res-2").open is False


def test_pg_reset_without_a_usable_reason_or_target_records_nothing(box: SimpleNamespace) -> None:
    ledger, tenant = box.ledger(), box.tenant
    _fail(ledger, tenant, 3)
    with pytest.raises(TypeError):
        ledger.reset_breaker(tenant, QUARANTINE, "res-1")
    for reason in (None, "", "  ", "\n\t", "n" * 501):
        with pytest.raises(ValueError):
            ledger.reset_breaker(tenant, QUARANTINE, "res-1", reason=reason)
    for secret in SECRETS.values():
        with _refused_without_repeating(secret):
            ledger.reset_breaker(tenant, QUARANTINE, "res-1", reason=f"rotated {secret}")
        with _refused_without_repeating(secret):
            ledger.reset_breaker(tenant, QUARANTINE, secret, reason="checked")
    for action, target in ((QUARANTINE, " "), (QUARANTINE, "res-1\n"), (QUARANTINE, "t" * 201), ("purge", "res-1"), (None, "res-1")):
        with pytest.raises(ValueError):
            ledger.reset_breaker(tenant, action, target, reason="checked")
    assert len(_rows(box.pg, tenant)) == 6 and _state(ledger, tenant).open is True


def test_pg_no_call_leaves_its_tenant_on_the_pooled_connection(box: SimpleNamespace) -> None:
    with PostgresKnowledgeRepository(box.pg.dsn, pool_max_size=1) as repo:  # everybody gets the same connection
        ledger = box.ledger(repo)

        def hold() -> None:
            with ledger.run_lock(box.tenant):
                pass

        for call in (lambda: ledger.append(_event("failed", box.tenant)), lambda: ledger.breakers(box.tenant), hold,
                     lambda: ledger.reset_breaker(box.tenant, QUARANTINE, "res-1", reason="checked")):
            call()
            with repo._connect() as conn:
                assert conn.execute("SELECT count(*) AS n FROM public.healing_events").fetchone() == {"n": 0}
                assert not conn.execute("SELECT current_setting('app.tenant_id', true) AS t").fetchone()["t"]


# --- 4. The run lock -------------------------------------------------------------------------------------------------


def _try(ledger: Any, tenant: str) -> bool:
    with ledger.run_lock(tenant) as got:
        assert got is True or got is False
        return got


def _try_elsewhere(ledger: Any, tenant: str) -> bool:
    """From another thread, as a lock of the same session would be granted again."""
    with ThreadPoolExecutor(1) as pool:
        return pool.submit(_try, ledger, tenant).result()


def test_pg_run_lock_is_held_once_for_each_tenant_and_does_not_wait(box: SimpleNamespace) -> None:
    with PostgresKnowledgeRepository(box.pg.dsn) as second:  # as another process would have
        here, there, other = box.ledger(), box.ledger(second), _tenant("b")
        with here.run_lock(box.tenant) as got:
            assert got is True
            for ledger in (there, here, there):  # leaving without the lock must not release it for the holder
                assert _try_elsewhere(ledger, box.tenant) is False
            assert _try_elsewhere(there, other) is True
        assert _try(there, box.tenant) is True and _try(here, box.tenant) is True


def test_pg_run_lock_has_one_winner_among_many_at_once(box: SimpleNamespace) -> None:
    runs = 6
    start, done = threading.Barrier(runs), threading.Barrier(runs)
    with PostgresKnowledgeRepository(box.pg.dsn, pool_max_size=runs) as repo:
        ledger = box.ledger(repo)

        def run(_: int) -> bool:
            start.wait(timeout=20)
            with ledger.run_lock(box.tenant) as got:
                done.wait(timeout=20)  # nobody leaves before everybody has tried
                return got

        with ThreadPoolExecutor(runs) as pool:
            assert sorted(pool.map(run, range(runs))) == [False] * (runs - 1) + [True]


@pytest.mark.parametrize("error", [RuntimeError("boom"), KeyboardInterrupt(), psycopg.OperationalError("boom")],
                         ids=lambda error: type(error).__name__)
def test_pg_run_lock_is_released_when_the_run_fails(box: SimpleNamespace, error: BaseException) -> None:
    ledger = box.ledger()
    with pytest.raises(type(error)) as raised, ledger.run_lock(box.tenant) as got:
        assert got is True
        raise error
    assert raised.value is error, "the lock hides no error"
    assert _try_elsewhere(ledger, box.tenant) is True
    with ledger.run_lock(box.tenant):
        with pytest.raises(type(error)), ledger.run_lock(box.tenant) as got:
            assert got is False
            raise error
        assert _try_elsewhere(ledger, box.tenant) is False, "a run that did not get the lock released it"


def test_pg_what_a_run_records_is_kept_at_once_and_when_the_run_fails(box: SimpleNamespace) -> None:
    """`started` has to be on record before the action runs, so it must not wait for the transaction of the lock."""
    with PostgresKnowledgeRepository(box.pg.dsn, pool_max_size=2) as repo:  # one for the lock and one for the work
        ledger = box.ledger(repo)
        with pytest.raises(RuntimeError), ledger.run_lock(box.tenant) as got:
            assert got is True and dict(ledger.breakers(box.tenant)) == {}
            for count in (1, 2, 3):
                ledger.append(_event("started", box.tenant))
                assert len(_rows(box.pg, box.tenant)) == count
            assert _state(ledger, box.tenant).open is True
            ledger.reset_breaker(box.tenant, QUARANTINE, "res-1", reason="checked")  # the owner need not wait for a run
            raise RuntimeError("the run died")
        assert len(_rows(box.pg, box.tenant)) == 4 and _state(ledger, box.tenant).open is False


def test_pg_run_lock_is_not_a_lock_that_the_actions_need(box: SimpleNamespace) -> None:
    """An action takes the lock of the budget or of the ledger while the run holds this one."""
    names = ("knowgate.paid_budget:", "knowgate.metabolism.ledger:", "knowgate.monthly_approval:",
             "knowgate.improve.write:", "knowgate.improve.loop:", "")
    source = "".join(path.read_text(encoding="utf-8") for path in SRC.rglob("*.py"))
    assert all(name in source for name in names), "a lock was renamed; update this list"
    with box.ledger().run_lock(box.tenant) as got, box.pg.admin.transaction():
        assert got is True
        for name in names:
            assert box.pg.admin.execute(
                "SELECT pg_try_advisory_xact_lock(hashtextextended(%s, 0))", (name + box.tenant,)).fetchone() == (True,), name


# --- 5. Policy and target_key ----------------------------------------------------------------------------------------


def test_breaker_states_of_an_iterator_are_those_of_the_list() -> None:
    """A database cursor can be read once. Read twice, it gave no states: no failures, and so permission to heal."""
    events = [_event("failed", at=NOW - hours * HOUR) for hours in (3, 2, 1)] + [_event("healed", target="res-2")]
    expected = compute_circuit_breaker_states(events, now=NOW)
    assert expected[QUARANTINE, "res-1"].open is True and len(expected) == 2
    for once in ((event for event in events), iter(events), (*events,)):
        assert compute_circuit_breaker_states(once, now=NOW) == expected
    assert compute_circuit_breaker_states(iter(()), now=NOW) == {}
    with pytest.raises(ValueError):
        compute_circuit_breaker_states((event for event in [*events, _event("breaker_reset", "another tenant")]), now=NOW)

    anomaly = h.Anomaly(kind=h.AnomalyKind.BUDGET_PENDING_STALE, target_key="res-1", detail_code="stale", observed_at=NOW)
    probe = h.HealthProbeResult(probe="budget", status=h.ProbeStatus.ANOMALOUS, anomalies=(anomaly,))
    (decision,) = plan_healing(
        run_id=uuid4(), tenant_id="tenant", mode=h.HealingMode.HEAL, probes=[probe], now=NOW,
        breakers=compute_circuit_breaker_states((event for event in events), now=NOW)).decisions
    assert decision.verdict is h.HealingVerdict.BLOCKED


def _with_target(target: str) -> dict[str, Any]:
    """Builds each model that has a target_key."""
    return {
        "Anomaly": lambda: h.Anomaly(
            kind=h.AnomalyKind.BUDGET_PENDING_STALE, target_key=target, detail_code="stale", observed_at=NOW),
        "CircuitBreakerState": lambda: h.CircuitBreakerState(
            action=QUARANTINE, target_key=target, consecutive_failures=0, open=False, retry_after=None),
        "HealingEvent": lambda: _event("failed", target=target),
    }


MODELS_WITH_TARGET = tuple(_with_target("res-1"))


@pytest.mark.parametrize("model", MODELS_WITH_TARGET)
@pytest.mark.parametrize("control", CONTROLS)
def test_target_key_refuses_control_characters(model: str, control: str) -> None:
    char = CONTROLS[control]
    for target in (f"res{char}canary", f"res-canary{char}", f"{char}res-canary"):
        with _refused_without_repeating("canary", error=ValidationError):
            _with_target(target)[model]()


@pytest.mark.parametrize("model", MODELS_WITH_TARGET)
@pytest.mark.parametrize("form", SECRETS)
def test_target_key_refuses_secrets(model: str, form: str) -> None:
    for target in (SECRETS[form], f"res-1 {SECRETS[form]}"):
        with _refused_without_repeating(SECRETS[form], "canary", error=ValidationError):
            _with_target(target)[model]()


def test_target_key_is_refused_in_json_and_in_nested_models_without_being_repeated() -> None:
    anomaly = _with_target("res-1")["Anomaly"]()
    for target in (f"res {SECRET}", "res\ncanary"):
        with _refused_without_repeating(SECRET, "canary", error=ValidationError):
            h.Anomaly.model_validate_json(json.dumps(anomaly.model_dump(mode="json") | {"target_key": target}))
        with _refused_without_repeating(SECRET, "canary", error=ValidationError):
            h.HealthProbeResult(probe="budget", status=h.ProbeStatus.ANOMALOUS,
                                anomalies=(anomaly.model_copy(update={"target_key": target}),))


@pytest.mark.parametrize("target", [
    "7d9f3c52-0b1e-4c6a-9a44-2f6c1d8e5b70", "7d9f3c520b1e4c6a9a442f6c1d8e5b70", "res-1", "docs/guide.md", "문서 1",
    "mcp/2026-12/keyboard-notes.md", "t" * 200,
], ids=["uuid", "hex", "short", "path", "korean", "path with key in a word", "longest"])
def test_target_key_keeps_the_ids_in_use(target: str) -> None:
    """Reservations have a uuid in hex and documents a uuid. Nothing is trimmed or rewritten: it has to match a row."""
    for build in _with_target(target).values():
        assert build().target_key == target


# --- 6. Block, exposure, hygiene -------------------------------------------------------------------------------------


def _imports(path: Path) -> set[str]:
    """Also inside functions and under TYPE_CHECKING; `from a import b` counts as a and as a.b."""
    package = ".".join(("knowgate", *path.relative_to(SRC).parent.parts))
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            base = package.split(".")[:len(package.split(".")) - node.level + 1] if node.level else []
            name = ".".join([*base, *filter(None, [node.module])])
            found |= {name, *(f"{name}.{alias.name}" for alias in node.names)}
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):  # import_module("...")
            found.add(node.value)
    return found


def test_healing_is_an_ops_block_without_exceptions() -> None:
    config = tomllib.loads(BLOCKS_TOML_PATH.read_text(encoding="utf-8"))
    block = config["blocks"].get("healing", {})
    assert block.get("layer") == "ops" and not block.get("shared"), "register [blocks.healing]"
    assert {"knowgate.healing", LEDGER_MODULE} <= set(block["modules"])
    assert [entry for entry in config["allow"] if "knowgate.healing" in entry["from"] + entry["to"]] == []
    done = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "check_boundaries.py"), "--runtime-check", "--json"], cwd=ROOT,
        capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stdout + done.stderr
    report = json.loads(done.stdout)
    assert report["problems"] == [] and sum(report["known"].values()) == 0


def test_core_does_not_import_the_block_and_nothing_starts_it_yet() -> None:
    assert LEDGER_PATH.is_file(), "missing knowgate/healing/ledger.py"
    core = set(tomllib.loads(BLOCKS_TOML_PATH.read_text(encoding="utf-8"))["blocks"]["core"]["modules"])
    users = set()
    for path in SRC.rglob("*.py"):
        parts = path.relative_to(SRC).with_suffix("").parts
        module = ".".join(("knowgate", *(parts[:-1] if parts[-1] == "__init__" else parts)))
        if not f"{module}.".startswith("knowgate.healing.") and any(
                f"{name}.".startswith("knowgate.healing.") for name in _imports(path)):
            users.add(module)
    assert users & core == set()
    if (SRC / "healing" / "runner.py").exists():  # PR 3 adds the loop and its command
        return
    assert users == set(), "PR 2 adds no command, route or schedule"
    assert {path.name for path in (SRC / "healing").glob("*.py")} == {"__init__.py", "ledger.py"}
    for host in ("cli.py", "config.py", "api/app.py", "mcp/server.py"):
        assert "healing" not in (SRC / host).read_text(encoding="utf-8").lower(), host


@pytest.mark.parametrize("path", [MIGRATION_050_PATH, LEDGER_PATH, Path(__file__).resolve()], ids=lambda path: path.name)
def test_public_hygiene(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert not contains_secret(text)
    assert not re.search(r"/(?:Us" + r"ers|ho" + r"me)/\w", text), "a local path"
    assert not re.search(r"[\w.+-]+@[\w-]+\.[A-Za-z]{2,}", text), "an email address"
