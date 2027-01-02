"""One pass of the improvement loop and the change of a real rule, on PostgreSQL 16 through the unprivileged app role.

Needs KNOWGATE_LIVE_PG_ADMIN_URL like tests/hub_pg.py. All migrations are applied in order, then 043 and 051 are replayed.
"""

from __future__ import annotations

import json
import os
from dataclasses import replace
from datetime import UTC, datetime
from decimal import Decimal
from functools import partial
from types import SimpleNamespace
from uuid import uuid4

import hub_pg
import psycopg
import pytest
from cycle_pg import PRIVILEGES, apply_migrations
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from test_wave53a_improve_contracts import scope
from test_wave54b_improve_budget import TABLE
from test_wave55b_improvement_inbox import OWNER, PATH, expected, inbox

from knowgate import cli
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.config import Settings
from knowgate.eval.runner import run_benchmark
from knowgate.improve import apply_rules, budget
from knowgate.improve.apply_rules import (
    ABSENT,
    LearnedRuleTargetApplier,
    apply_learned_rule_in_tx,
    owner_modified_after_apply,
    read_rule_version,
    rollback_learned_rule_in_tx,
)
from knowgate.improve.gates import OfflineGateRunner, canonical_content
from knowgate.improve.loop import ImprovementLoopRunner, SignalBatch
from knowgate.improve.signals import ImprovementSignal, TaskLineage
from knowgate.improve.store import ObservedSignals, PostgresImprovementStore
from knowgate.improve.types import (
    Actor,
    CandidateKind,
    ForbiddenTransition,
    RuleApplyConflictError,
    TaskRelation,
)
from knowgate.improve.types import CandidateStatus as S
from knowgate.improve.types import ImprovementMode as M
from knowgate.improve.types import RollbackResult as R
from knowgate.status.learned import POLICY_KEY
from knowgate.status.rules import PostgresOperatingRulesStore
from knowgate.tasks.retrospective import TEMPLATES

MIGRATION, SCOPE_MIGRATION = "043_paid_call_reservations.sql", "046_paid_call_automatic_scope.sql"
QUARANTINE_MIGRATION = "051_paid_call_owner_quarantine.sql"
NOW = datetime(2027, 1, 15, 12, tzinfo=UTC)
KEY = "rule:learned-timeout"
INCIDENT = ObservedSignals(same_signal_recurrence=0, safety_gate_failed=False, p0_incident=True, owner_rejected=False,
                           owner_modified_after_apply=False)
RESERVATIONS = "public.paid_call_reservations"
SCHEMA = (
    "SELECT relrowsecurity, relforcerowsecurity, relacl::text FROM pg_class WHERE oid = %s::regclass",
    "SELECT attname, atttypid, atttypmod, attnotnull FROM pg_attribute WHERE attrelid = %s::regclass AND attnum > 0 ORDER BY attnum",
    "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = %s::regclass ORDER BY 1",
    "SELECT pg_get_indexdef(indexrelid) FROM pg_index WHERE indrelid = %s::regclass ORDER BY 1",
    ("SELECT polname, polcmd, polroles, pg_get_expr(polqual, polrelid), pg_get_expr(polwithcheck, polrelid)"
     " FROM pg_policy WHERE polrelid = %s::regclass"))


def schema(conn):
    return [conn.execute(query, (RESERVATIONS,)).fetchall() for query in SCHEMA]


@pytest.fixture(scope="module")
def pg():
    admin_url = os.getenv(hub_pg.ADMIN_ENV) or hub_pg.missing_postgres()
    with hub_pg.provisioned_dsn(admin_url) as dsn:
        apply_migrations(admin_url, dsn, *sorted(path.name for path in hub_pg.MIGRATIONS.glob("*.sql")))
        admin_dsn = make_conninfo(admin_url, dbname=conninfo_to_dict(dsn)["dbname"])
        with psycopg.connect(admin_dsn, autocommit=True) as admin, PostgresKnowledgeRepository(dsn) as repo:
            yield SimpleNamespace(admin_url=admin_url, dsn=dsn, admin=admin, repo=repo, summary=run_benchmark("eng_ops")[1])


class Tenant:
    """A tenant whose owner has the loop and the maintenance of learned rules on, with one repeated timeout."""

    def __init__(self, pg, mode=M.PROPOSE, policy=True):
        self.pg, self.id, self.benchmarks = pg, f"t-{uuid4().hex[:12]}", 0
        self.store, self.rules = PostgresImprovementStore(pg.repo), PostgresOperatingRulesStore(pg.repo)
        self.rules.create_rule(tenant_id=self.id, rule_key=POLICY_KEY, title="Maintenance", category="workflow", target="mcp",
                               enabled=policy)
        if mode is not M.OFF:
            self.store.set_mode(self.id, mode, actor=Actor.OWNER)
        self.scope = scope(tenant_id=self.id)
        self.signals = [self.signal(1), self.signal(2)]

    def signal(self, number, reason="timeout", **lineage):
        task = f"HUB-{number}"
        return ImprovementSignal(
            signal_id=f"retrospective:{reason}-{number}", kind=CandidateKind.LEARNED_RULE, reason=reason, scope=self.scope,
            content_digest="sha256:" + "0" * 64, observed_at=NOW, lineage=TaskLineage(**{
                "task_key": task, "origin_task_key": task, "relation": TaskRelation.ORIGIN, "origin_candidate_id": None, **lineage}))

    def run(self, mode=M.PROPOSE, summary=None, **changes):
        def benchmark():
            self.benchmarks += 1
            return summary or self.pg.summary
        given = {"store": self.store, "gates": OfflineGateRunner(run_eng_ops=benchmark), "templates": TEMPLATES,
                 "read_signals": lambda _: SignalBatch(self.scope, tuple(self.signals)), **changes}
        return ImprovementLoopRunner(**given).run_once(self.id, mode=mode)

    def waiting(self):
        [found] = self.run().candidates
        assert (found.status, found.reasons) == (S.AWAITING_OWNER, ())
        return self.store.get_candidate(self.id, found.candidate_id)

    def read(self, cur):
        return read_rule_version(cur, self.id, KEY)

    def apply(self, candidate, approval=None, change=apply_learned_rule_in_tx, content=None):
        approval = approval or self.store.issue_approval(self.id, candidate.candidate_id, owner_id="owner-1")
        self.store.apply_with_approval(
            None, self.id, candidate.candidate_id, approval, owner_id="owner-1", read_version_fn=self.read,
            apply_target_fn=lambda cur: change(cur, self.id, content or candidate))
        return approval

    def applied(self):
        candidate = self.waiting()
        self.apply(candidate)
        return candidate, self.value("SELECT applied_version FROM public.improvement_candidates WHERE tenant_id = %s")

    def roll_back(self, candidate, version, change=rollback_learned_rule_in_tx):
        return self.store.record_rollback(self.id, candidate.candidate_id, INCIDENT, read_version_fn=self.read,
                                          rollback_target_fn=lambda cur: change(cur, self.id, KEY, version)[0])

    def rule(self):
        return next((rule for rule in self.rules.list_rules(self.id) if f"rule:{rule.rule_key}" == KEY), None)

    def value(self, query):
        return self.pg.admin.execute(query, (self.id,)).fetchone()[0]

    def rows(self):
        """Every row the loop could write, to compare before and after."""
        return {table: self.pg.admin.execute(
            f"SELECT to_jsonb(t) FROM public.{table} t WHERE tenant_id = %s ORDER BY to_jsonb(t)::text", (self.id,)).fetchall()
            for table in ("operating_rules", "operating_rule_history", "improvement_control_state", "improvement_candidates",
                          "improvement_approvals", "improvement_events", "improvement_blocked_digests", "paid_call_reservations")}


@pytest.fixture
def tenant(pg):
    return Tenant(pg)


# --- migration 043 ---

def test_043_is_repeatable_and_equals_the_table_the_budget_was_tested_with(pg):
    before = schema(pg.admin)
    apply_migrations(pg.admin_url, pg.dsn, MIGRATION, MIGRATION)
    assert schema(pg.admin) == before and before[0][0][:2] == (True, True)
    apply_migrations(pg.admin_url, pg.dsn, QUARANTINE_MIGRATION, QUARANTINE_MIGRATION)
    assert schema(pg.admin) == before
    with pg.admin.transaction(force_rollback=True):
        pg.admin.execute(f"DROP TABLE {RESERVATIONS}")
        pg.admin.execute(TABLE)
        pg.admin.execute((hub_pg.MIGRATIONS / SCOPE_MIGRATION).read_text(encoding="utf-8"))
        pg.admin.execute(f"ALTER TABLE {RESERVATIONS} ADD COLUMN owner_quarantined_at timestamptz")
        assert schema(pg.admin) == before


def test_043_gives_the_app_role_only_its_own_tenant(pg, tenant):
    guard = budget.MonthlyBudgetGuard(budget.PostgresBudgetStore(pg.repo), tenant.id)
    guard.reserve(budget.BudgetReservationRequest(
        tenant_id=tenant.id, caller_path="reindex", model_id="m", max_estimated_krw=Decimal(1), is_automatic=False,
        approval_id="a", request_id="r"))
    assert guard.snapshot().held_krw == 1
    with psycopg.connect(pg.dsn, autocommit=True) as app:
        assert app.execute("SELECT ARRAY(SELECT p FROM unnest(%s::text[]) p WHERE has_table_privilege(%s, p))",
                           (PRIVILEGES, RESERVATIONS)).fetchone()[0] == ["SELECT", "INSERT", "UPDATE"]
        for who, seen in ((None, 0), ("", 0), ("t-other", 0), (tenant.id, 1)):
            if who is not None:
                app.execute("SELECT set_config('app.tenant_id', %s, false)", (who,))
            assert app.execute(f"SELECT count(*) FROM {RESERVATIONS}").fetchone()[0] == seen
            assert app.execute(f"UPDATE {RESERVATIONS} SET model_id = 'x'").rowcount == seen
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
            app.execute(f"INSERT INTO {RESERVATIONS} SELECT 't-other', 'x', 'x', month_key, caller_path, model_id, approval_id,"
                        f" max_estimated_krw, actual_krw, status, reserved_at FROM {RESERVATIONS}")


def test_046_refuses_automatic_rows_without_a_monthly_approval_of_cleanup(pg, tenant):
    insert = f"""INSERT INTO {RESERVATIONS} (tenant_id, reservation_id, request_id, month_key, caller_path, model_id,
                     approval_id, max_estimated_krw, status, reserved_at, is_automatic, budget_scope,
                     pre_approval_month_kst, pre_approval_cap_krw)
                 VALUES (%s, 'x', 'x', '2026-12', 'p', 'm', 'a', 1, 'pending', now(), %s, %s, %s, %s)"""
    for row in ((True, "metabolism", None, None), (True, "improve", "2026-12", 1), (True, "general", "2026-12", 1),
                (False, "other", None, None), (False, "metabolism", "2026-12", None), (False, "metabolism", None, 1),
                (True, "metabolism", "2026-13", 1), (True, "metabolism", "2026-12", 50001)):
        with pytest.raises(psycopg.errors.CheckViolation):
            pg.admin.execute(insert, (tenant.id, *row))
    pg.admin.execute(insert, (tenant.id, True, "metabolism", "2026-12", 50000))


# --- how far a run goes ---

class Untouched:
    def __getattr__(self, name):
        pytest.fail(f"used {name}")


def test_off_touches_nothing():
    runner = ImprovementLoopRunner(Untouched(), Untouched(), lambda _: pytest.fail("read signals"), TEMPLATES)
    result = runner.run_once("t", mode=M.OFF)
    assert (result.mode, result.db_touched, result.candidates) == (M.OFF, False, ())
    with pytest.raises(ValueError):
        runner.run_once("t", mode="apply")


@pytest.mark.parametrize("switch", [M.OFF, M.OBSERVE, M.PROPOSE])
def test_observe_reports_and_writes_nothing(pg, switch):
    tenant = Tenant(pg, switch)
    tenant.signals.append(tenant.signal(3, "unsafe"))
    before = tenant.rows()
    result = tenant.run(M.OBSERVE)
    assert (result.mode, result.signals, tenant.benchmarks) == (M.OBSERVE, 3, 2)
    assert {(item.target_key, item.status, item.reasons) for item in result.candidates} == {
        (KEY, None, ()), ("rule:learned-unsafe", None, ("too_few_distinct_origin_tasks",))}
    assert tenant.rows() == before


def test_propose_needs_the_switch_of_the_owner_too(pg):
    for switch, mode, stopped in ((M.OFF, M.PROPOSE, "the loop is off"), (M.OBSERVE, M.OBSERVE, None)):
        tenant = Tenant(pg, switch)
        before = tenant.rows()
        result = tenant.run()
        assert (result.mode, result.stopped) == (mode, stopped) and tenant.rows() == before
        assert tenant.benchmarks == (0 if stopped else 1)


def test_two_runs_do_not_overlap(tenant):
    with tenant.store.loop_run(tenant.id):
        assert tenant.run().stopped == "another run is active"


def test_propose_stops_at_the_owner_and_does_so_once(tenant):
    candidate = tenant.waiting()
    assert (candidate.target_key, candidate.target_version) == (KEY, ABSENT)
    before = tenant.rows()
    assert not before["paid_call_reservations"] and len(before["operating_rules"]) == 1 and not before["improvement_approvals"]
    tenant.signals.append(tenant.signal(3))
    assert [item.status for item in tenant.run().candidates] == [S.AWAITING_OWNER]
    assert tenant.rows() == before and tenant.benchmarks == 1


@pytest.mark.parametrize("step", ["propose", "record_verification", "transition"])
def test_an_interrupted_run_is_taken_up_again(tenant, monkeypatch, step):
    real = getattr(tenant.store, step)

    def interrupted(*args, **kwargs):
        real(*args, **kwargs)
        raise KeyboardInterrupt
    with monkeypatch.context() as patch:
        patch.setattr(tenant.store, step, interrupted)
        with pytest.raises(KeyboardInterrupt):
            tenant.run()
    tenant.signals = []  # also when the signals are gone
    tenant.run()
    assert [row[0] for row in tenant.pg.admin.execute(
        "SELECT to_status FROM public.improvement_events WHERE tenant_id = %s ORDER BY event_id", (tenant.id,))] == [
        "proposed", "verified", "awaiting_owner"]


def test_a_failed_check_is_tried_again_three_times_at_most(tenant):
    bad = replace(tenant.pg.summary, passed=79)
    outcomes = [tenant.run(summary=bad).candidates[0] for _ in range(4)]
    assert [item.status for item in outcomes] == [S.VERIFICATION_FAILED] * 4
    assert [item.reasons for item in outcomes] == [("eng_ops_exact_80",)] * 3 + [("verification_retry_limit",)]


def test_nothing_is_proposed_while_the_owner_has_learned_rules_off(pg):
    tenant = Tenant(pg, policy=False)
    before = tenant.rows()
    assert [(item.status, item.reasons) for item in tenant.run().candidates] == [(None, ("learned_rules_off",))]
    assert tenant.rows() == before


def test_signals_of_another_tenant_are_refused(tenant):
    with pytest.raises(PermissionError, match="another tenant"):
        tenant.run(read_signals=lambda _: SignalBatch(scope(), ()))


# --- the closed loop: approval, rule, rollback ---

def test_the_closed_loop_from_proposal_to_rollback(tenant):
    candidate = tenant.waiting()
    approval = tenant.apply(candidate)
    rule, template = tenant.rule(), TEMPLATES["timeout"]
    assert (rule.title, rule.description, rule.tags) == (template.title, template.description, template.tags)
    assert (rule.enabled, rule.is_learned, rule.scope_type, rule.enforcement, rule.category, rule.target, rule.match_mode,
            rule.priority) == (True, True, "tagged", "ai_mcp", "quality", "mcp", "all", 150)
    [created] = tenant.rules.history(tenant.id, rule_id=rule.id)
    assert (created["operation"], created["actor"]["agent"], created["actor"]["candidate_id"], created["actor"]["task_key"]) == (
        "created", "knowgate-improve", candidate.candidate_id, "HUB-1")

    before = tenant.rows()
    with pytest.raises(ForbiddenTransition):  # the approval is used up
        tenant.apply(candidate, approval)
    assert tenant.rows() == before

    version = tenant.value("SELECT applied_version FROM public.improvement_candidates WHERE tenant_id = %s")
    assert tenant.roll_back(candidate, version).to_status is S.ROLLED_BACK
    after = tenant.rule()
    assert (after.id, after.enabled, after.description) == (rule.id, False, rule.description)
    assert [item["operation"] for item in tenant.rules.history(tenant.id, rule_id=rule.id)] == ["updated", "created"]
    assert tenant.store.get_control_state(tenant.id)["mode"] == "propose"

    before = tenant.rows()
    assert [item.status for item in tenant.run().candidates] == [S.ROLLED_BACK]
    tenant.scope = scope(tenant_id=tenant.id, acl_signature="acl-2")  # another candidate id, the same idea
    tenant.signals = [tenant.signal(4), tenant.signal(5)]
    [again] = tenant.run().candidates
    assert again.status is None and "previously_refused" in again.reasons
    assert tenant.rows() == before


def test_a_rejected_idea_is_not_proposed_again(tenant):
    tenant.store.transition(tenant.id, tenant.waiting().candidate_id, S.REJECTED, actor=Actor.OWNER)
    before = tenant.rows()
    assert [item.status for item in tenant.run().candidates] == [S.REJECTED]
    assert tenant.rows() == before


def test_a_failure_after_the_rule_was_written_undoes_the_rule_and_keeps_the_approval(tenant):
    candidate = tenant.waiting()
    approval = tenant.store.issue_approval(tenant.id, candidate.candidate_id, owner_id="owner-1")
    before = tenant.rows()

    def broken(cur, *args):
        apply_learned_rule_in_tx(cur, *args)
        assert cur.execute("SELECT count(*) AS n FROM public.operating_rules WHERE rule_key = 'learned-timeout'").fetchone()["n"] == 1
        raise OSError("disk")
    with pytest.raises(OSError):
        tenant.apply(candidate, approval, broken)
    assert tenant.rows() == before
    tenant.apply(candidate, approval)
    assert tenant.rule().enabled


def test_only_the_approved_content_is_written(tenant):
    candidate = tenant.waiting()
    changed = json.loads(candidate.content) | {"description": "완료 전에 결과를 다시 확인한다."}
    other = candidate.model_copy(update={"content": canonical_content(changed)})
    before = tenant.rows()
    with pytest.raises(PermissionError, match="no approval"):
        tenant.apply(candidate, content=other)
    with pytest.raises(PermissionError, match="no approval"), tenant.store._tx(tenant.id) as cur:
        apply_learned_rule_in_tx(cur, tenant.id, candidate)  # outside apply_with_approval
    assert tenant.rows() | {"improvement_approvals": []} == before
    assert tenant.value("SELECT count(consumed_at) FROM public.improvement_approvals WHERE tenant_id = %s") == 0


@pytest.mark.parametrize("change", ["policy_off", "same_text", "deleted_text"])
def test_what_the_owner_did_while_the_candidate_waited_counts(tenant, change):
    candidate = tenant.waiting()
    if change == "policy_off":
        [policy] = tenant.rules.list_rules(tenant.id)
        tenant.rules.update_rule(tenant_id=tenant.id, rule_id=policy.id, enabled=False)
    else:
        made = tenant.rules.create_rule(tenant_id=tenant.id, rule_key="mine", title="Mine", target="mcp",
                                        description=TEMPLATES["timeout"].description)
        if change == "deleted_text":
            tenant.rules.delete_rule(tenant_id=tenant.id, rule_id=made.id)
    with pytest.raises(RuleApplyConflictError):
        tenant.apply(candidate)
    assert tenant.rule() is None


@pytest.mark.parametrize("edit", ["text", "off_and_on", "without_a_time", "deleted"])
def test_a_rule_that_a_person_changed_is_left_alone(tenant, edit):
    _, version = tenant.applied()
    rule = tenant.rule()
    if edit == "deleted":
        tenant.rules.delete_rule(tenant_id=tenant.id, rule_id=rule.id)
    elif edit == "without_a_time":  # and undone again, so that only the history shows it
        for tags in (["x"], list(rule.tags)):
            tenant.pg.admin.execute("UPDATE public.operating_rules SET tags = %s WHERE id = %s", (tags, rule.id))
        assert tenant.rule() == rule
    else:
        for change in ({"description": "Mine"},) if edit == "text" else ({"enabled": False}, {"enabled": True}):
            tenant.rules.update_rule(tenant_id=tenant.id, rule_id=rule.id, **change)
    before = tenant.rows()
    with tenant.store._tx(tenant.id) as cur:
        assert owner_modified_after_apply(cur, tenant.id, KEY, version)
        outcome, seen, after = rollback_learned_rule_in_tx(cur, tenant.id, KEY, version)
        assert outcome is R.NOT_ATTEMPTED and seen == after == tenant.read(cur)
    assert tenant.rows() == before


@pytest.mark.parametrize("result", [R.UNKNOWN, R.FAILED])
def test_an_unclear_rollback_stops_the_loop_for_good(tenant, monkeypatch, result):
    candidate, version = tenant.applied()

    def unclear(cur, *args):
        assert rollback_learned_rule_in_tx(cur, *args)[0] is R.SUCCEEDED
        return R.UNKNOWN, version, None
    if result is R.FAILED:
        monkeypatch.setattr(apply_rules, "_write", lambda *_: 1 / 0)
    event = tenant.roll_back(candidate, version, unclear if result is R.UNKNOWN else rollback_learned_rule_in_tx)
    assert event.to_status is S.ROLLBACK_FAILED_HALT and event.reasons[0] == f"rollback_{result}"
    assert tenant.rule().enabled  # what was done is undone
    before = tenant.rows()
    with PostgresKnowledgeRepository(tenant.pg.dsn) as repo:  # as after a restart
        fresh = PostgresImprovementStore(repo)
        assert fresh.get_control_state(tenant.id)["mode"] == "off"
        assert tenant.run(store=fresh).stopped == "the loop is off"
    assert tenant.rows() == before


def test_a_lost_connection_is_an_unknown_result(tenant):
    _, version = tenant.applied()
    with psycopg.connect(tenant.pg.dsn, row_factory=psycopg.rows.dict_row) as conn:
        conn.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant.id,))
        cur = conn.cursor()
        tenant.pg.admin.execute("SELECT pg_terminate_backend(%s)", (conn.info.backend_pid,))
        assert rollback_learned_rule_in_tx(cur, tenant.id, KEY, version) == (R.UNKNOWN, None, None)
        conn.close()
    assert tenant.rule().enabled


def test_what_the_caller_writes_next_is_not_recorded_as_the_loops(tenant):
    candidate = tenant.waiting()

    def change(cur, *args):
        apply_learned_rule_in_tx(cur, *args)
        cur.execute("UPDATE public.operating_rules SET title = 'x' WHERE tenant_id = %s AND rule_key = %s", (tenant.id, POLICY_KEY))
    tenant.apply(candidate, change=change)
    assert tenant.rules.history(tenant.id)[0]["actor"] == {"source": "manual"}


def test_a_revision_changes_only_the_description_of_the_loops_own_rule(tenant):
    """The loop only creates, but an approved revision goes the same way."""
    tenant.applied()
    rule = tenant.rule()
    with tenant.store._tx(tenant.id) as cur:
        version = tenant.read(cur)
    text = "시간 초과 뒤에는 실제 반영 상태를 먼저 대조하고 다시 시도한다."
    old = tenant.store.get_active_observation(tenant.id)
    revised = old.model_copy(update={"candidate_id": "c2", "status": S.PROPOSED, "target_version": version, "content": canonical_content(
        {"action": "revise", "rule_key": rule.rule_key, "description": text})})
    # The cooldown and the open observation would hold it back for weeks.
    tenant.pg.admin.execute("""UPDATE public.improvement_candidates SET status = 'kept', applied_at = applied_at - interval '30 days'
                               WHERE tenant_id = %s""", (tenant.id,))
    tenant.pg.admin.execute("UPDATE public.improvement_events SET occurred_at = occurred_at - interval '30 days' WHERE tenant_id = %s",
                            (tenant.id,))
    tenant.store.propose(revised)
    assert [item.status for item in tenant.run().candidates if item.candidate_id == "c2"] == [S.AWAITING_OWNER]
    tenant.apply(tenant.store.get_candidate(tenant.id, "c2"))
    now = tenant.rule()
    assert (now.id, now.title, now.tags, now.description) == (rule.id, rule.title, rule.tags, text)


def test_the_whole_way_through_the_app(pg, tenant):
    """run_once, the owner's inbox and operating_rules together: nothing is passed in but the signals."""
    def open_inbox(**changes):
        made = inbox(pg.dsn, tenant.id, applier=None, **changes)
        opened.append(made)
        return made

    opened = []
    try:
        candidate = tenant.waiting()
        before = tenant.rows()
        closed = open_inbox()  # the default is off
        assert closed.send("GET", PATH).status_code == closed.post("approve", expected(candidate), candidate.candidate_id).status_code == 404
        assert closed.app.state.repo._pool is None and tenant.rows() == before

        box = open_inbox(improvement_mode="propose")
        [shown] = box.send("GET", PATH).json()["candidates"]
        assert (shown["candidate_id"], shown["status"], shown["target_version"]) == (candidate.candidate_id, "awaiting_owner", ABSENT)
        name = shown["candidate_id"]
        assert box.post("approve", expected(candidate), name).json()["to_status"] == "applied"
        rule = tenant.rule()
        assert (rule.enabled, rule.description) == (True, TEMPLATES["timeout"].description)
        assert tenant.value("SELECT owner_id FROM public.improvement_approvals WHERE tenant_id = %s AND consumed_at IS NOT NULL") == OWNER
        assert box.post("approve", expected(candidate), name).status_code == 409

        [shown] = box.send("GET", PATH).json()["candidates"]
        answer = box.post("rollback", {"expected_applied_version": shown["applied_version"]}, name)
        assert (answer.json()["to_status"], answer.json()["force_mode"]) == ("rolled_back", None)
        assert (tenant.rule().id, tenant.rule().enabled) == (rule.id, False)

        tenant.signals = [tenant.signal(number, "unsafe") for number in (1, 2)]
        [other] = [item for item in tenant.run().candidates if item.status is S.AWAITING_OWNER]
        assert box.post("reject", name=other.candidate_id).json()["to_status"] == "rejected"

        before = tenant.rows()
        for acl in ("acl-1", "acl-2"):  # the same candidates, then the same ideas under new ids
            tenant.scope = scope(tenant_id=tenant.id, acl_signature=acl)
            tenant.signals = [tenant.signal(number, reason) for number in (7, 8) for reason in ("timeout", "unsafe")]
            found = tenant.run().candidates
            assert {item.status for item in found} == ({S.ROLLED_BACK, S.REJECTED} if acl == "acl-1" else {None})
            assert acl == "acl-1" or all("previously_refused" in item.reasons for item in found)
        assert len(before["improvement_blocked_digests"]) == 2 and tenant.rows() == before
    finally:
        for made in opened:
            made.app.state.repo.close()


@pytest.fixture
def box(pg, tenant):
    made = inbox(pg.dsn, tenant.id, applier=None, improvement_mode="propose")
    yield made
    made.app.state.repo.close()


class Dying(LearnedRuleTargetApplier):
    """Loses the connection at one moment of the rollback, as a crash of the server or the network does."""

    def __init__(self, admin, moment):
        self.admin, self.moment = admin, moment

    def cut(self, cur, moment):
        if self.moment == moment:
            self.admin.execute("SELECT pg_terminate_backend(%s, 5000)", (cur.connection.info.backend_pid,))

    def read_version(self, cur, *args):
        self.cut(cur, "reading")
        return super().read_version(cur, *args)

    def rollback_in_tx(self, cur, *args):
        self.cut(cur, "before")
        result = super().rollback_in_tx(cur, *args)
        self.cut(cur, "after")
        return result


@pytest.mark.parametrize("moment", ["reading", "before", "after"])
def test_a_connection_lost_during_a_rollback_leaves_the_loop_off(pg, tenant, box, moment):
    candidate, version = tenant.applied()
    dying = inbox(pg.dsn, tenant.id, applier=Dying(pg.admin, moment), improvement_mode="propose")
    seen = {"expected_applied_version": version}
    try:
        assert dying.post("rollback", seen, candidate.candidate_id).status_code == 503
    finally:
        dying.app.state.repo.close()
    assert tenant.rule().enabled and tenant.store.get_active_observation(tenant.id)
    tenant.signals = [tenant.signal(number, "unsafe") for number in (1, 2)]
    before = tenant.rows()
    with PostgresKnowledgeRepository(pg.dsn) as repo:  # as after a restart
        fresh = PostgresImprovementStore(repo)
        state = fresh.get_control_state(tenant.id)
        assert state["mode"] == "off" and state["halted_reason"].startswith(f"rollback_in_progress:{candidate.candidate_id}:")
        assert tenant.run(store=fresh).stopped == "the loop is off"
    assert tenant.rows() == before
    # The owner can finish it, but only the owner's switch starts the loop again.
    assert box.post("rollback", seen, candidate.candidate_id).json()["to_status"] == "rolled_back"
    assert not tenant.rule().enabled and tenant.store.get_control_state(tenant.id)["mode"] == "off"


@pytest.mark.parametrize("switch", [M.PROPOSE, M.OBSERVE, M.OFF])
def test_a_rollback_keeps_the_switch_as_the_owner_left_it(tenant, switch):
    candidate, version = tenant.applied()
    tenant.store.set_mode(tenant.id, switch, actor=Actor.OWNER, reason="holiday")
    before, during = tenant.store.get_control_state(tenant.id), []

    def watched(cur, *args):
        during.append(tenant.store.get_control_state(tenant.id)["mode"])  # what another connection sees
        return rollback_learned_rule_in_tx(cur, *args)
    assert tenant.roll_back(candidate, version, watched).to_status is S.ROLLED_BACK
    assert during == ["off"] and tenant.store.get_control_state(tenant.id) == before


def test_a_halt_that_came_in_between_is_not_undone(tenant, monkeypatch):
    candidate, version = tenant.applied()
    real = tenant.store._halt_for_rollback

    def halted_again(*args):
        found = real(*args)
        tenant.store.set_mode(tenant.id, M.OFF, actor=Actor.OWNER, reason="stop")
        return found
    monkeypatch.setattr(tenant.store, "_halt_for_rollback", halted_again)
    assert tenant.roll_back(candidate, version).to_status is S.ROLLED_BACK
    state = tenant.store.get_control_state(tenant.id)
    assert (state["mode"], state["halted_reason"]) == ("off", "stop")


@pytest.mark.parametrize("edited", [False, True], ids=["rolled_back", "edited"])
@pytest.mark.parametrize("other", ["owner_off", "lost_rollback", "refused_rollback"])
def test_only_the_very_halt_of_a_rollback_is_undone(pg, tenant, box, monkeypatch, other, edited):
    candidate, version = tenant.applied()
    seen, real, answers = {"expected_applied_version": version}, PostgresImprovementStore._halt_for_rollback, []
    dying = inbox(pg.dsn, tenant.id, applier=Dying(pg.admin, "before"), improvement_mode="propose")

    def edit():  # changed and changed back: only the target itself finds out
        rule = tenant.rule()
        for tags in (["x"], list(rule.tags)):
            pg.admin.execute("UPDATE public.operating_rules SET tags = %s WHERE id = %s", (tags, rule.id))

    def interrupted(*args):
        monkeypatch.setattr(PostgresImprovementStore, "_halt_for_rollback", real)  # only the first rollback
        found = real(*args)
        if other == "owner_off":
            tenant.store.set_mode(tenant.id, M.OFF, actor=Actor.OWNER)
        elif other == "lost_rollback":
            answers.append(dying.post("rollback", seen, candidate.candidate_id).status_code)
        else:
            with pytest.raises(ForbiddenTransition, match="target_changed"):
                tenant.roll_back(candidate, version, lambda *args: (R.NOT_ATTEMPTED,))
        return found
    monkeypatch.setattr(PostgresImprovementStore, "_halt_for_rollback", interrupted)
    if edited:
        edit()
    try:
        answer = box.post("rollback", seen, candidate.candidate_id)
    finally:
        dying.app.state.repo.close()
    assert answers == ([503] if other == "lost_rollback" else [])
    assert answer.status_code == (409 if edited else 200) and tenant.rule().enabled is edited
    assert tenant.store.get_control_state(tenant.id)["mode"] == "off"
    tenant.signals = [tenant.signal(number, "unsafe") for number in (1, 2)]
    before = tenant.rows()
    assert tenant.run().stopped == "the loop is off" and tenant.rows() == before


def test_a_loop_switched_on_in_between_stops_the_rollback(tenant, monkeypatch):
    candidate, version = tenant.applied()
    real = tenant.store._halt_for_rollback

    def switched_on(*args):
        found = real(*args)
        tenant.store.set_mode(tenant.id, M.PROPOSE, actor=Actor.OWNER)
        return found
    monkeypatch.setattr(tenant.store, "_halt_for_rollback", switched_on)
    with pytest.raises(ForbiddenTransition, match="loop_switched_on"):
        tenant.roll_back(candidate, version)
    assert tenant.rule().enabled


def test_a_refused_rollback_is_a_conflict_and_the_loop_goes_on(tenant, box):
    candidate, version = tenant.applied()
    rule = tenant.rule()
    for tags in (["x"], list(rule.tags)):  # changed and changed back: only the target itself finds out
        tenant.pg.admin.execute("UPDATE public.operating_rules SET tags = %s WHERE id = %s", (tags, rule.id))
    before = tenant.rows()
    answer = box.post("rollback", {"expected_applied_version": version}, candidate.candidate_id)
    assert (answer.status_code, answer.json()["reasons"]) == (409, ["target_changed", "owner_rejected"])
    assert tenant.rows() == before and before["improvement_control_state"][0][0]["mode"] == "propose"


@pytest.mark.parametrize(("change", "reason"), [("policy_off", "learned_rules_off"), ("same_text", "duplicate_text")])
def test_a_conflict_with_the_rules_is_a_409_that_leaves_no_approval(tenant, box, change, reason):
    candidate = tenant.waiting()
    if change == "policy_off":
        [policy] = tenant.rules.list_rules(tenant.id)
        tenant.rules.update_rule(tenant_id=tenant.id, rule_id=policy.id, enabled=False)
    else:
        tenant.rules.create_rule(tenant_id=tenant.id, rule_key="mine", title="Mine", description=TEMPLATES["timeout"].description)
    before = tenant.rows()
    for _ in range(3):
        answer = box.post("approve", expected(candidate), candidate.candidate_id)
        assert (answer.status_code, answer.json()["reasons"]) == (409, [reason])
    assert tenant.rows() == before and before["improvement_approvals"] == []


# --- command line and settings ---

def settings(**changes):
    return Settings(_env_file=None, **changes)


def test_the_setting_is_off_by_default_and_takes_no_other_value(monkeypatch):
    monkeypatch.delenv("KNOWGATE_IMPROVEMENT_MODE", raising=False)
    assert settings().improvement_mode == "off"
    monkeypatch.setenv("KNOWGATE_IMPROVEMENT_MODE", " Observe ")
    assert settings().improvement_mode == "observe"
    monkeypatch.setenv("KNOWGATE_IMPROVEMENT_MODE", "apply")
    with pytest.raises(ValueError):
        settings()


def test_the_command_is_off_by_default_and_cannot_raise_the_mode(monkeypatch, capsys):
    monkeypatch.setattr(cli, "PostgresKnowledgeRepository", lambda *_, **__: pytest.fail("opened the database"))
    run = partial(cli.main, settings=settings(knowgate_storage_backend="postgres"))
    assert run(["improve", "--once", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {"mode": "off", "db_touched": False, "status": "disabled (off)"}
    assert run(["improve", "--once", "--mode", "observe"]) == 2
    observing = settings(knowgate_storage_backend="postgres", improvement_mode="observe")
    assert cli.main(["improve", "--once", "--mode", "propose"], observing) == 2
    assert cli.main(["improve", "--once", "--mode", "off"], observing) == 0
    assert cli.main(["improve", "--once"], settings(improvement_mode="observe")) == 2  # the memory backend
    with pytest.raises(SystemExit):
        run(["improve"])


def test_the_command_runs_on_the_database(pg, tenant, capsys):
    halted = Tenant(pg, M.OFF)
    cfg = settings(knowgate_storage_backend="postgres", knowgate_database_url=pg.dsn, improvement_mode="propose", knowgate_db_pool_max=1)
    for who, mode, code, stopped in ((tenant, "propose", 0, None), (tenant, "observe", 0, None), (halted, "propose", 1, "the loop is off")):
        before = who.rows()
        assert cli.main(["improve", "--once", "--tenant", who.id, "--mode", mode, "--json"], cfg) == code
        found = json.loads(capsys.readouterr().out)
        assert (found["mode"], found["stopped"], found["candidates"]) == (mode, stopped, []) and who.rows() == before
