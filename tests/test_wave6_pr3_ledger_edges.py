"""Cases of `knowgate.metabolism.ledger` and migration 047 next to their frozen contract tests: history that would be
rewritten, burned content that would come back, half a save, and rows that skip the Python checks."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor

import psycopg
import pytest
from cycle_pg import PRIVILEGES, apply_migrations
from test_wave6_pr3_ledger_contract import (
    FP_EPHEM,
    FP_WORK,
    MIGRATION_NAME,
    NOW,
    RAW_WORK,
    TABLES,
    _fresh_tenant,
    _make_access,
    _make_body,
    _make_doc,
    _make_event,
    _open_ledger,
    backend,  # noqa: F401 - fixture
    pg_047,  # noqa: F401 - fixture
    pg_admin_url,  # noqa: F401 - fixture
)

from knowgate.domain import metabolism as dom
from knowgate.domain.models import KnowledgeTier
from knowgate.metabolism import ledger as mod

Kind = dom.LedgerEventKind


@pytest.fixture
def ledger(backend, request):  # noqa: F811
    return _open_ledger(mod, backend, request)


def burn(ledger, tenant_id: str, sequence: int, document_id: str = "doc-1", fingerprint: str = FP_WORK) -> None:
    ledger.append_event(_make_event(
        sequence, Kind.INCINERATED, tenant_id=tenant_id, document_id=document_id, content_fingerprint=fingerprint,
        body_ref=None, approval_id="a1", reason="checked"))


def test_mode_comes_from_the_environment_and_a_typo_never_turns_it_on(monkeypatch):
    monkeypatch.setenv(mod.METABOLISM_MODE_ENV, " Observe ")
    assert mod.InMemoryMetabolismLedger().mode is mod.MetabolismMode.OBSERVE
    assert mod.InMemoryMetabolismLedger(mode="off").mode is mod.MetabolismMode.OFF
    assert mod.resolve_metabolism_mode("") is mod.MetabolismMode.OFF  # blank is an answer, not a missing one
    assert mod.resolve_metabolism_mode(env={}) is mod.MetabolismMode.OFF
    monkeypatch.setenv(mod.METABOLISM_MODE_ENV, "observ")
    with pytest.raises(ValueError):
        mod.InMemoryMetabolismLedger()


def test_an_event_cannot_be_put_into_the_past_of_the_ledger(ledger):
    tenant = _fresh_tenant()
    first = ledger.append_event(_make_event(5, Kind.RECORDED, tenant_id=tenant))
    with pytest.raises(ValueError):
        ledger.append_event(_make_event(3, Kind.RECORDED, tenant_id=tenant))
    assert ledger.list_events(tenant) == (first,)


def test_an_event_that_skipped_validation_is_refused(ledger):
    tenant = _fresh_tenant()
    event = _make_event(1, Kind.INCINERATED, tenant_id=tenant, approval_id="a1", reason="checked")
    with pytest.raises(ValueError):
        ledger.append_event(event.model_copy(update={"approval_id": None}))
    assert ledger.list_events(tenant) == ()


def test_an_event_goes_to_the_tenant_of_its_access(ledger):
    owner, other = _fresh_tenant("owner"), _fresh_tenant("other")
    ledger.append_event(_make_event(1, Kind.RECORDED, tenant_id=owner))
    assert len(ledger.list_events(owner)) == 1
    assert ledger.list_events(other) == ledger.list_events("") == ()


def test_saves_at_the_same_time_get_sequences_without_a_gap(ledger):
    tenant = _fresh_tenant("race")
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(lambda _: ledger.record_document_saved(_make_doc(tenant_id=tenant)), range(12)))
    assert [event.sequence for event in ledger.list_events(tenant)] == list(range(1, 13))


def test_burned_content_is_not_stored_again(ledger):
    tenant = _fresh_tenant("burned")
    burn(ledger, tenant, 1)
    with pytest.raises(dom.MetabolismForbiddenTransition):
        ledger.store_body(_make_body(mod, tenant_id=tenant, document_id="doc-2", raw_content=RAW_WORK))

    doc = _make_doc(tenant_id=tenant)
    event = ledger.record_document_saved(doc)  # the save itself must not fail
    assert (event.sequence, event.body_ref) == (2, None)
    assert ledger.get_body(tenant, str(doc.id), FP_WORK) is None
    assert dom.rebuild_room2_state(ledger.list_events(tenant)).records == ()
    # Another tenant's decision does not count.
    other = _make_doc(tenant_id=_fresh_tenant("kept"))
    ledger.record_document_saved(other)
    assert ledger.get_body(other.tenant_id, str(other.id), FP_WORK) is not None


def test_saving_the_same_content_again_keeps_the_first_body(ledger):
    doc = _make_doc(tenant_id=_fresh_tenant("again"))
    first = ledger.record_document_saved(doc)
    body = ledger.get_body(doc.tenant_id, str(doc.id), FP_WORK)
    second = ledger.record_document_saved(doc)
    assert (second.sequence, second.body_ref) == (first.sequence + 1, first.body_ref)
    later = body.model_copy(update={"recorded_at": NOW})
    assert ledger.store_body(later) == body == ledger.get_body(doc.tenant_id, str(doc.id), FP_WORK)


def test_the_recorded_access_is_that_of_the_document(ledger):
    doc = _make_doc(tenant_id=_fresh_tenant("access"))
    assert ledger.record_document_saved(doc).access == _make_access(tenant_id=doc.tenant_id)
    personal = doc.model_copy(update={"tier": KnowledgeTier.PERSONAL, "allowed_roles": [], "scope_labels": {}})
    ledger.record_document_saved(personal)
    restored = ledger.list_events(doc.tenant_id)[-1].access
    assert (restored.tier, restored.allowed_roles, restored.scope_labels) == (KnowledgeTier.PERSONAL, (), ())


def test_a_save_without_content_or_with_a_time_without_zone_records_nothing(ledger):
    tenant = _fresh_tenant("invalid")
    with pytest.raises(ValueError):
        ledger.record_document_saved(_make_doc(tenant_id=tenant, source_type="local_sync", raw_content=None))
    with pytest.raises(ValueError):
        ledger.record_document_saved(_make_doc(tenant_id=tenant), completed_at=NOW.replace(tzinfo=None))
    assert ledger.list_events(tenant) == ()


def test_a_refused_body_does_not_show_its_text():
    with pytest.raises(ValueError) as refused:
        _make_body(mod, raw_content=RAW_WORK, content_fingerprint=FP_EPHEM)
    assert RAW_WORK not in str(refused.value)
    assert RAW_WORK not in repr(_make_body(mod, raw_content=RAW_WORK))


def test_postgres_keeps_no_event_when_its_body_cannot_be_stored(pg_047, monkeypatch):  # noqa: F811
    ledger = mod.PostgresMetabolismLedger(pg_047.repo, mode="observe")
    doc = _make_doc(tenant_id=_fresh_tenant("half"))

    def fail(*_):
        raise psycopg.OperationalError("connection lost")

    with monkeypatch.context() as patch:
        patch.setattr(mod._PostgresRows, "add_body", fail)
        with pytest.raises(psycopg.OperationalError):
            ledger.record_document_saved(doc)
    assert ledger.list_events(doc.tenant_id) == ()
    assert ledger.record_document_saved(doc).sequence == 1


def test_postgres_refuses_what_python_refuses(pg_047):  # noqa: F811
    ledger = mod.PostgresMetabolismLedger(pg_047.repo, mode="observe")
    tenant = _fresh_tenant("sql")
    burn(ledger, tenant, 1)
    access = mod.serialize_access_envelope(_make_access(tenant_id=tenant))
    valid = {
        "tenant_id": tenant, "event_id": "e2", "sequence": 2, "event_kind": "recorded", "document_id": "doc-1",
        "content_fingerprint": FP_WORK, "knowledge_kind": "working", "access_envelope": access, "occurred_at": NOW,
        "approval_id": "a1", "reason": "checked"}
    with psycopg.connect(pg_047.dsn, autocommit=True) as app:
        app.execute("SELECT set_config('app.tenant_id', %s, false)", (tenant,))

        def insert(**changes) -> None:
            row = valid | changes
            row["access_envelope"] = json.dumps(row["access_envelope"])
            app.execute(f"INSERT INTO public.knowledge_events ({', '.join(row)})"
                        f" VALUES ({', '.join(['%s'] * len(row))})", tuple(row.values()))

        for changes in (
            {"access_envelope": access | {"scope_labels": {"env": "prod"}}},
            {"access_envelope": {key: value for key, value in access.items() if key != "scope_labels"}},
            {"access_envelope": access | {"tenant_id": "another"}},
            {"event_kind": "incinerated", "approval_id": "  "},
            {"event_kind": "incinerated", "reason": None},
            {"event_kind": "status_changed"},
            {"event_kind": "compost_promoted"},
            {"event_kind": "erased"},
            {"content_fingerprint": "sha256:abc"},
            {"sequence": 0},
        ):
            with pytest.raises(psycopg.errors.CheckViolation):
                insert(**changes)
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
            app.execute(
                """INSERT INTO public.knowledge_bodies
                       (tenant_id, document_id, content_fingerprint, body_ref, source_type, raw_content)
                   VALUES (%s, 'doc-2', %s, 'body:doc-2', 'upload', %s)""", (tenant, FP_WORK, RAW_WORK))
        insert()  # the row itself was fine
    assert len(ledger.list_events(tenant)) == 2


def test_migration_047_takes_back_what_supabase_grants_to_its_api_roles(pg_047):  # noqa: F811
    roles = ("anon", "authenticated", "service_role")
    tables = ", ".join(f"public.{table}" for table in TABLES)
    made = [role for role in roles
            if not pg_047.admin.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone()]
    try:
        for role in made:
            pg_047.admin.execute(f"CREATE ROLE {role}")
        pg_047.admin.execute(f"GRANT ALL ON {tables} TO {', '.join(roles)}")
        apply_migrations(pg_047.admin_url, pg_047.dsn, MIGRATION_NAME)
        held = pg_047.admin.execute(
            """SELECT r, t, p FROM unnest(%s::text[]) r, unnest(%s::text[]) t, unnest(%s::text[]) p
               WHERE has_table_privilege(r, 'public.' || t, p)""", (list(roles), list(TABLES), PRIVILEGES)).fetchall()
        assert held == []
    finally:
        for role in made:
            pg_047.admin.execute(f"DROP OWNED BY {role}")
            pg_047.admin.execute(f"DROP ROLE {role}")
