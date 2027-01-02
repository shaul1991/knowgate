"""HUB-797 (4). Only a committed owner quarantine leaves a time against the tenant and reservation.

The owner command has no user identity or note. Its DB evidence must survive settlement without
turning into a run, a success of the loop, a breaker reset, or an approval for a paid call.
"""

# ruff: noqa: F811 - pytest fixtures
from __future__ import annotations

import os
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime
from decimal import Decimal
from threading import Barrier
from types import SimpleNamespace
from typing import Any

import hub_pg
import pytest
from cycle_pg import PRIVILEGES, apply_migrations
from healing_pg import pg  # noqa: F401
from psycopg import sql
from test_hub778_pr3_budget_quarantine_contract import STALE, _ask, _put
from test_hub778_pr3_heal_cli_contract import CANARY, MINUTE, heal  # noqa: F401
from test_hub778_pr3_heal_cli_contract import box as budget  # noqa: F401
from test_hub778_pr5_heal_detect_contract import no_network, quarantine  # noqa: F401
from test_wave6_pr1_budget_contract import COLUMNS_046

from knowgate import cli
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.improve import budget as b

pytestmark = pytest.mark.usefixtures("no_network")


def _marks(conn: Any, target: str) -> list[tuple[str, datetime]]:
    """Inspect the reservation key, leaving the physical choice of column or relation open.

    Read by reservation_id alone as the app role so a same-id row visible across tenants fails the test.
    Exclude the pre-existing budget fields. A fixed owner tag may be implicit in the storage name.
    """
    tables = conn.execute(
        """SELECT table_name FROM information_schema.columns JOIN information_schema.tables
               USING (table_catalog, table_schema, table_name)
           WHERE table_schema = 'public' AND table_type = 'BASE TABLE'
           GROUP BY table_name HAVING bool_or(column_name = 'tenant_id') AND bool_or(column_name = 'reservation_id')"""
    ).fetchall()
    marks = []
    for table in tables:
        name = table["table_name"]
        existing = COLUMNS_046 if name == "paid_call_reservations" else {"tenant_id", "reservation_id"}
        query = sql.SQL("SELECT * FROM public.{} WHERE reservation_id = %s").format(sql.Identifier(name))
        for row in conn.execute(query, (target,)):
            evidence = {k: v for k, v in row.items() if k not in existing and v is not None}
            if not evidence and name == "paid_call_reservations":
                continue
            if "actor" in evidence:
                assert evidence.pop("actor") == "owner"
            assert len(evidence) == 1, "only the time belongs with the reservation key"
            (when,) = evidence.values()
            assert isinstance(when, datetime) and when.utcoffset() is not None
            marks.append((row["tenant_id"], when))
    return marks


def _history(budget: SimpleNamespace, target: str, tenant: str | None = None) -> list[tuple[str, datetime]]:
    with budget.pg.repo._connect() as conn:
        conn.execute("SET TRANSACTION READ ONLY")
        conn.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant or budget.tenant,))
        return _marks(conn, target)


@pytest.mark.parametrize("healing, text", [("off", False), ("heal", True)])
def test_pg_only_one_owner_time_survives_retry_and_settlement(
        budget: SimpleNamespace, quarantine: Any, healing: str, text: bool) -> None:
    # The *call* was automatic and approved. The quarantine is manual.
    at = budget.ledger.database_time() - STALE
    approval = b.MonthlyPreApproval(approval_id=CANARY, tenant_id=budget.tenant, scope=b.BudgetScope.METABOLISM,
                                    month_kst=b.kst_month_key(at), cap_krw=Decimal(1000))
    target = budget.put(approval_id=CANARY, is_automatic=True, budget_scope=approval.scope,
                        monthly_approval=approval, reserved_at=at, month_key=approval.month_kst)
    before, totals = budget.reservations()[0], budget.guard.snapshot()
    assert _history(budget, target) == []
    start = budget.ledger.database_time()
    answer = quarantine(budget.cfg(healing), target, text=text)
    end = budget.ledger.database_time()
    assert answer.code == 0
    if text:
        assert target in answer.out and "budget resolve" in answer.out
    else:
        assert (answer.json["reservation_id"], answer.json["next_steps"]) == (target, ["resolve_budget"])
    after = budget.reservations()[0]
    assert {k: after[k] for k in COLUMNS_046} == {k: before[k] for k in COLUMNS_046} | {"status": "unsettled_unknown"}
    assert budget.guard.snapshot() == totals and budget.events() == []
    with pytest.raises(b.UnsettledReservationError):
        _ask(budget.guard, budget.tenant)
    saved = _history(budget, target)
    again = quarantine(budget.cfg(healing), target)
    assert (again.code, again.json["errors"]) == (2, ["not_quarantinable"])
    assert _history(budget, target) == saved
    budget.guard.resolve_unsettled(target, Decimal(0), reason="synthetic invoice checked")
    assert budget.reservations()[0]["status"] == "settled" and not budget.guard.snapshot().has_unsettled
    assert _history(budget, target) == saved
    assert len(saved) == 1, "the successful manual quarantine must remain traceable"
    assert saved[0][0] == budget.tenant and start <= saved[0][1] <= end


def test_pg_same_id_in_two_tenants_has_two_independent_histories(budget: SimpleNamespace, quarantine: Any) -> None:
    target, other = budget.put(), budget.tenant + "-other"
    budget.put(owner=other, reservation_id=target)
    assert quarantine(budget.cfg(), target, "--tenant", other).code == 0
    assert budget.reservations()[0]["status"] == "pending"
    assert _history(budget, target) == []
    theirs = _history(budget, target, other)
    assert quarantine(budget.cfg(), target).code == 0
    assert _history(budget, target, other) == theirs
    assert [tenant for tenant, _ in theirs] == [other]
    assert [tenant for tenant, _ in _history(budget, target)] == [budget.tenant]


def test_pg_refusals_and_unknown_cost_have_no_owner_record(budget: SimpleNamespace, quarantine: Any) -> None:
    stale, fresh, released = budget.put(), budget.put(5 * MINUTE), budget.put(status=b.ReservationStatus.RELEASED)
    unknown = budget.put()
    budget.guard.settle(unknown, None)
    before = budget.reservations()
    for mode in ("off", "observe"):
        assert quarantine(budget.cfg(metabolism=mode), stale).json["errors"] == ["metabolism_mode_not_propose"]
    for target in (fresh, released, unknown, "absent"):
        assert quarantine(budget.cfg(), target).json["errors"] == ["not_quarantinable"]
    assert budget.reservations() == before and budget.events() == []
    for target in (stale, fresh, released, unknown, "absent"):
        assert _history(budget, target) == []


def test_pg_preview_and_automatic_containment_leave_no_owner_record(budget: SimpleNamespace, quarantine: Any) -> None:
    stale = budget.put()
    preview = budget.heal(budget.cfg(), "--once")
    assert (stale, "planned") in [(i["target_key"], i["status"]) for i in preview.json["items"]]
    assert budget.reservations()[0]["status"] == "pending" and budget.events() == []
    assert _history(budget, stale) == []
    applied = budget.heal(budget.cfg(), "--once", "--apply")
    assert (stale, "contained") in [(i["target_key"], i["status"]) for i in applied.json["items"]]
    assert [(e["actor"], e["event_kind"], e["target_key"]) for e in budget.events()] == [
        ("loop", "started", stale), ("loop", "contained", stale)]
    assert quarantine(budget.cfg(), stale).json["errors"] == ["not_quarantinable"]
    assert _history(budget, stale) == []


def test_pg_manual_quarantine_neither_clears_a_failure_nor_counts_as_a_third_day(
        budget: SimpleNamespace, quarantine: Any) -> None:
    target = budget.put()
    budget.pg.admin.execute(
        """INSERT INTO public.healing_events
               (tenant_id, event_id, run_id, attempt_id, event_kind, action_kind, target_key, reason_code, actor, occurred_at)
           SELECT %s, gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), kind, 'quarantine_stale_reservation',
                  CASE WHEN kind = 'failed' THEN %s ELSE 'other-' || days END, 'some_reason', 'loop',
                  now() - days * interval '1 day'
           FROM (VALUES ('contained', 2), ('contained', 1), ('failed', 3)) AS prior(kind, days)""",
        (budget.tenant, target))
    events = budget.events()
    breakers = budget.ledger.breakers(budget.tenant)
    assert any(state.consecutive_failures == 1 for state in breakers.values())
    assert quarantine(budget.cfg(), target, text=True).code == 0
    assert budget.events() == events and budget.ledger.breakers(budget.tenant) == breakers
    assert budget.ledger.chronic_actions(budget.tenant) == frozenset()
    assert budget.heal(budget.cfg(), "--once").json["chronic_actions"] == []


def test_pg_original_budget_and_loop_grants_stay_tenant_scoped(pg: SimpleNamespace) -> None:
    with pg.repo._connect() as conn:
        for table, allowed in (("paid_call_reservations", {"SELECT", "INSERT", "UPDATE"}),
                               ("healing_events", {"SELECT", "INSERT"})):
            row = conn.execute(
                """SELECT relrowsecurity AND relforcerowsecurity AS forced,
                          ARRAY(SELECT p FROM unnest(%s::text[]) p WHERE has_table_privilege(c.oid, p)) AS grants
                   FROM pg_class c WHERE oid = to_regclass(%s)""", (PRIVILEGES, f"public.{table}")).fetchone()
            assert row["forced"] and set(row["grants"]) == allowed


def test_pg_two_owner_commands_compete_for_one_transition(budget: SimpleNamespace) -> None:
    target, start = budget.put(), Barrier(2)
    cfg = budget.cfg()

    def attempt() -> str | None:
        # Use the command handler directly to avoid two threads capturing the same stdout.
        start.wait(timeout=20)
        return cli._budget_quarantine(SimpleNamespace(tenant=budget.tenant, reservation_id=target), cfg)

    with ThreadPoolExecutor(2) as pool:
        both = [pool.submit(attempt) for _ in range(2)]
        assert {f.result(timeout=30) for f in both} == {None, "not_quarantinable"}
    assert budget.reservations()[0]["status"] == "unsettled_unknown"
    assert [tenant for tenant, _ in _history(budget, target)] == [budget.tenant]


def test_pg_interrupting_the_budget_transaction_rolls_back_both_writes(
        budget: SimpleNamespace, quarantine: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    target, original = budget.put(), b.PostgresBudgetStore.transaction
    before, staged, outside = budget.reservations(), [], []

    @contextmanager
    def interrupt(store: Any, tenant: str) -> Iterator[Any]:
        with original(store, tenant) as ledger:
            yield ledger
            # Observe after the last write and before the real commit, then roll it back.
            staged.append((ledger.get(target).status, _marks(ledger._cur.connection, target)))
            outside.append((budget.reservations(), _history(budget, target)))
            raise RuntimeError(CANARY)

    with monkeypatch.context() as patch:
        patch.setattr(b.PostgresBudgetStore, "transaction", interrupt)
        failed = quarantine(budget.cfg(), target)
    assert (failed.code, failed.json["errors"]) == (2, ["database_unavailable"])
    assert outside == [(before, [])], "neither change may be visible to another connection yet"
    assert budget.reservations() == before and _history(budget, target) == [] and budget.events() == []
    assert quarantine(budget.cfg(), target).code == 0
    assert [status for status, _ in staged] == ["unsettled_unknown"]
    assert [tenant for tenant, _ in staged[0][1]] == [budget.tenant], "the mark must already be in the budget transaction"
    assert [tenant for tenant, _ in _history(budget, target)] == [budget.tenant]


def test_pg_without_history_storage_the_owner_command_must_not_commit(budget: SimpleNamespace, quarantine: Any) -> None:
    """A database still at 050 can change the status but has nowhere to record the owner action."""
    admin = os.environ[hub_pg.ADMIN_ENV]
    with hub_pg.provisioned_dsn(admin) as dsn:
        apply_migrations(admin, dsn, *(p.name for p in sorted(hub_pg.MIGRATIONS.glob("*.sql")) if p.name < "051_"))
        with PostgresKnowledgeRepository(dsn) as repo:
            store = b.PostgresBudgetStore(repo)
            pending = _put(store, budget.tenant, STALE)
            answer = quarantine(budget.cfg(dsn=dsn), pending.reservation_id)
            with store.reading(budget.tenant) as ledger:
                current = ledger.get(pending.reservation_id)
            assert (answer.code, answer.json["errors"], current.status) == (2, ["database_unavailable"], "pending")
            assert current == pending
