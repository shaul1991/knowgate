"""The store of the improvement loop on a real PostgreSQL 16, used through the unprivileged app role.

Needs KNOWGATE_LIVE_PG_ADMIN_URL, a disposable pgvector cluster. A database is made for this module, with every
migration applied in order and 042 once more. Each test has tenants of its own.
"""

from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, time, timedelta
from types import SimpleNamespace
from uuid import uuid4

import hub_pg
import psycopg
import pytest
from cycle_pg import PRIVILEGES, apply_migrations
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from test_wave53a_improve_contracts import candidate, ref, report, scope

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.improve.store import (
    LoopUnavailable,
    ObservedSignals,
    PostgresImprovementStore,
)
from knowgate.improve.types import (
    Actor,
    ApprovalBinding,
    ForbiddenTransition,
)
from knowgate.improve.types import CandidateStatus as S
from knowgate.improve.types import ImprovementMode as M
from knowgate.improve.types import LimitedAction as L
from knowgate.improve.types import ObservationOutcome as O
from knowgate.improve.types import RollbackResult as R

MIGRATION = "042_improvement_loop.sql"
TABLES = ("improvement_control_state", "improvement_candidates", "improvement_approvals", "improvement_events",
          "improvement_blocked_digests")
DAY = timedelta(days=1)
QUIET = {"same_signal_recurrence": 0, "safety_gate_failed": False, "p0_incident": False, "owner_rejected": False,
         "owner_modified_after_apply": False}
CALM, INCIDENT = ObservedSignals(**QUIET), ObservedSignals(**{**QUIET, "p0_incident": True})


@pytest.fixture(scope="module")
def pg():
    admin_url = os.getenv(hub_pg.ADMIN_ENV) or hub_pg.missing_postgres()
    names = sorted(path.name for path in hub_pg.MIGRATIONS.glob("*.sql"))
    assert MIGRATION in names
    with hub_pg.provisioned_dsn(admin_url) as dsn:
        admin_dsn = make_conninfo(admin_url, dbname=conninfo_to_dict(dsn)["dbname"])
        apply_migrations(admin_url, dsn, *names)
        with psycopg.connect(admin_dsn, autocommit=True) as admin:
            before = schema(admin)
            apply_migrations(admin_url, dsn, MIGRATION)
            assert schema(admin) == before
            admin.execute("""CREATE TABLE public.target (tenant_id text PRIMARY KEY, version text NOT NULL);
                             GRANT SELECT, INSERT, UPDATE ON public.target TO knowgate_app""")
            with PostgresKnowledgeRepository(dsn) as repo:
                yield SimpleNamespace(dsn=dsn, admin=admin, store=PostgresImprovementStore(repo))


def schema(admin):
    """Everything 042 defines, to compare before and after applying it again."""
    names = [f"public.{table}" for table in TABLES]
    return [admin.execute(query, (names,)).fetchall() for query in (
        "SELECT oid, relrowsecurity, relforcerowsecurity, relacl::text FROM pg_class WHERE oid = ANY(%s::regclass[]) ORDER BY oid",
        "SELECT attrelid, attname, atttypid, attnotnull, attacl::text FROM pg_attribute WHERE attrelid = ANY(%s::regclass[]) ORDER BY 1, attnum",
        "SELECT conrelid, conname, pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = ANY(%s::regclass[]) ORDER BY 1, 2",
        "SELECT pg_get_indexdef(indexrelid) FROM pg_index WHERE indrelid = ANY(%s::regclass[]) ORDER BY 1",
        ("SELECT polrelid, polname, polcmd, pg_get_expr(polqual, polrelid), pg_get_expr(polwithcheck, polrelid)"
         " FROM pg_policy WHERE polrelid = ANY(%s::regclass[]) ORDER BY 1, 2"))]


class Tenant:
    """One tenant with the loop on and a target at version v1."""

    def __init__(self, pg, mode=M.PROPOSE):
        self.pg, self.store, self.admin, self.id = pg, pg.store, pg.admin, f"t-{uuid4().hex[:12]}"
        self.admin.execute("INSERT INTO public.target VALUES (%s, 'v1')", (self.id,))
        if mode is not M.OFF:
            self.store.set_mode(self.id, mode, actor=Actor.OWNER)

    def candidate(self, name="c1", **changes):
        mine = scope(tenant_id=self.id)
        return candidate(**{"candidate_id": name, "content": f"Check the lease, {name}", "scope": mine,
                            "evidence": (ref(1, scope=mine), ref(2, scope=mine)), **changes})

    def waiting(self, name="c1", **changes):
        """A candidate that waits for the owner."""
        made = self.candidate(name, **changes)
        self.store.propose(made)
        self.store.record_verification(self.id, report(of=made))
        self.store.transition(self.id, name, S.AWAITING_OWNER, actor=Actor.LOOP)
        return made

    def read(self, cur):
        return cur.execute("SELECT version FROM public.target WHERE tenant_id = %s FOR UPDATE", (self.id,)).fetchone()["version"]

    def write(self, version, returns=None):
        def change(cur):
            cur.execute("UPDATE public.target SET version = %s WHERE tenant_id = %s", (version, self.id))
            if isinstance(returns, Exception):
                raise returns
            return returns
        return change

    def apply(self, approval, name="c1", *, conn=None, owner_id="owner-1", change=None):
        return self.store.apply_with_approval(conn, self.id, name, approval, owner_id=owner_id, read_version_fn=self.read,
                                              apply_target_fn=change or self.write("v2"))

    def applied(self, name="c1", **changes):
        self.waiting(name, **changes)
        return self.apply(self.store.issue_approval(self.id, name, owner_id="owner-1"), name)

    def roll_back(self, change, signals=INCIDENT, name="c1", read=None):
        return self.store.record_rollback(self.id, name, signals, read_version_fn=read or self.read, rollback_target_fn=change)

    def one(self, query):
        return self.admin.execute(query, (self.id,)).fetchone()[0]

    def events(self):
        return [row[0] for row in self.admin.execute(
            "SELECT to_status FROM public.improvement_events WHERE tenant_id = %s ORDER BY event_id", (self.id,))]

    def state(self):
        """What must be the same after a refused or failed change."""
        return (self.one("SELECT version FROM public.target WHERE tenant_id = %s"), self.events(),
                self.one("SELECT array_agg(status ORDER BY candidate_id) FROM public.improvement_candidates WHERE tenant_id = %s"),
                self.one("SELECT count(consumed_at) FROM public.improvement_approvals WHERE tenant_id = %s"),
                self.store.get_control_state(self.id))


@pytest.fixture
def tenant(pg):
    return Tenant(pg)


def reasons(call, *args, **kwargs):
    with pytest.raises(ForbiddenTransition) as caught:
        call(*args, **kwargs)
    return caught.value.reasons


@pytest.fixture
def app(pg):
    with psycopg.connect(pg.dsn, autocommit=True) as conn:
        yield conn


def as_tenant(conn, tenant_id):
    conn.execute("SELECT set_config('app.tenant_id', %s, false)", (tenant_id,))


# --- migration, privileges and tenants ---

def test_the_app_role_has_only_the_privileges_it_needs(app):
    for table in TABLES:
        forced, held = app.execute(
            """SELECT relrowsecurity AND relforcerowsecurity, ARRAY(SELECT p FROM unnest(%s::text[]) p WHERE has_table_privilege(c.oid, p))
               FROM pg_class c WHERE oid = to_regclass(%s)""", (PRIVILEGES, f"public.{table}")).fetchone()
        assert (forced, held) == (True, ["SELECT", "INSERT"]), table
    columns = {tuple(row) for row in app.execute(
        """SELECT c.relname::text, a.attname::text FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0
           WHERE c.oid = ANY(%s::regclass[]) AND c.relkind = 'r' AND has_column_privilege(c.oid, a.attnum, 'UPDATE')""",
        ([f"public.{table}" for table in TABLES],))}
    assert columns == {
        *(("improvement_control_state", name) for name in ("mode", "halted_reason", "halted_at", "updated_at")),
        *(("improvement_candidates", name) for name in (
            "status", "report_json", "verification_attempts", "applied_version", "applied_at", "observed_until",
            "owner_modified_after_apply", "updated_at")),
        ("improvement_approvals", "consumed_at")}


def test_rows_are_out_of_reach_without_the_tenant_or_from_another_one(pg, tenant, app):
    tenant.applied()
    refused = tenant.candidate("c2", target_key="rule:other")
    pg.admin.execute("""INSERT INTO public.improvement_blocked_digests VALUES (%s, %s, 'c2', 'rejected', now())""",
                     (tenant.id, refused.proposal_digest))
    for who, expected in ((None, 0), ("", 0), (Tenant(pg, M.OFF).id, 0), (tenant.id, 1)):
        if who is not None:
            as_tenant(app, who)
        for table in TABLES:
            seen = app.execute(f"SELECT count(*) FROM public.{table}").fetchone()[0]
            assert (seen > 0) == bool(expected), (who, table)
        for change in ("improvement_control_state SET mode = 'propose'", "improvement_candidates SET updated_at = now()"):
            assert app.execute(f"UPDATE public.{change}").rowcount == expected, (who, change)
        for insert in ("improvement_control_state (tenant_id) VALUES ('t-x')",
                       f"improvement_blocked_digests VALUES ('t-x', '{refused.proposal_digest}', 'c', 'r', now())"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
                app.execute(f"INSERT INTO public.{insert}")


@pytest.mark.parametrize("statement", [
    "UPDATE public.improvement_events SET actor = 'owner'", "DELETE FROM public.improvement_events",
    "TRUNCATE public.improvement_events", "DELETE FROM public.improvement_blocked_digests",
    "UPDATE public.improvement_blocked_digests SET reason = 'x'", "DELETE FROM public.improvement_approvals",
    "UPDATE public.improvement_approvals SET expires_at = now() + interval '1 year'",
    "UPDATE public.improvement_candidates SET payload_json = '{}'", "DELETE FROM public.improvement_candidates",
])
def test_history_and_approved_content_cannot_be_changed(tenant, app, statement):
    as_tenant(app, tenant.id)
    with pytest.raises(psycopg.errors.InsufficientPrivilege, match="permission denied"):
        app.execute(statement)


def test_a_used_approval_cannot_be_made_unused(tenant, app):
    tenant.applied()
    as_tenant(app, tenant.id)
    assert app.execute("UPDATE public.improvement_approvals SET consumed_at = NULL").rowcount == 0
    with pytest.raises(psycopg.errors.UniqueViolation):  # nor can a second use be recorded
        app.execute("""INSERT INTO public.improvement_events (tenant_id, candidate_id, from_status, to_status, actor, occurred_at,
                           content_digest, evidence_digest, trust_level, policy_version, approval_id)
                       SELECT tenant_id, candidate_id, from_status, to_status, actor, occurred_at, content_digest,
                           evidence_digest, trust_level, policy_version, approval_id
                       FROM public.improvement_events WHERE to_status = 'applied'""")


# --- one candidate from proposal to the end ---

def test_a_candidate_comes_back_as_it_was_stored(tenant):
    made = tenant.waiting(content="Check the lease\n— 'before' a retry %s")
    stored = tenant.store.get_candidate(tenant.id, "c1")
    assert stored == made.model_copy(update={"status": S.AWAITING_OWNER})
    assert (stored.content_digest, stored.evidence_digest) == (made.content_digest, made.evidence_digest)
    assert tenant.events() == ["proposed", "verified", "awaiting_owner"]
    assert tenant.store.get_candidate(Tenant(tenant.pg).id, "c1") is None


@pytest.mark.parametrize("mode", [M.OFF, M.OBSERVE])
def test_nothing_is_created_or_applied_unless_the_owner_allows_it(pg, mode):
    tenant = Tenant(pg, mode)  # OFF is a tenant without any row
    assert reasons(tenant.store.propose, tenant.candidate()) == ("mode_not_propose",)
    tenant.store.set_mode(tenant.id, M.PROPOSE, actor=Actor.OWNER)
    tenant.waiting()
    approval = tenant.store.issue_approval(tenant.id, "c1", owner_id="owner-1")
    tenant.store.set_mode(tenant.id, mode, actor=Actor.OWNER)
    before = tenant.state()
    assert reasons(tenant.apply, approval) == ("mode_not_propose",)
    assert reasons(tenant.store.issue_approval, tenant.id, "c1", owner_id="owner-1") == ("mode_not_propose",)
    assert tenant.state() == before


def test_the_loop_may_only_switch_itself_off(tenant):
    tenant.store.set_mode(tenant.id, M.OFF, actor=Actor.LOOP, reason="budget")
    assert tenant.store.get_control_state(tenant.id)["halted_reason"] == "budget"
    reasons = set()
    for actor in (Actor.LOOP, Actor.OWNER, Actor.OWNER):  # without a reason each one still replaces the last
        tenant.store.set_mode(tenant.id, M.OFF, actor=actor)
        reasons.add(tenant.store.get_control_state(tenant.id)["halted_reason"])
    assert len(reasons) == 3 and {reason.split(":")[0] for reason in reasons} == {"loop_off", "owner_off"}
    with pytest.raises(PermissionError):
        tenant.store.set_mode(tenant.id, M.PROPOSE, actor=Actor.LOOP)
    tenant.store.set_mode(tenant.id, M.OBSERVE, actor=Actor.OWNER)
    state = tenant.store.get_control_state(tenant.id)
    assert (state["mode"], state["halted_reason"], state["halted_at"]) == ("observe", None, None)


def test_a_rejected_idea_stays_blocked(tenant):
    made = tenant.waiting()
    assert reasons(tenant.store.transition, tenant.id, "c1", S.REJECTED, actor=Actor.LOOP) == ("owner_only",)
    assert reasons(tenant.store.transition, tenant.id, "c1", S.APPLIED, actor=Actor.OWNER) == ("needs_its_own_method",)
    tenant.store.transition(tenant.id, "c1", S.REJECTED, actor=Actor.OWNER)
    assert tenant.store.is_proposal_blocked(tenant.id, made.proposal_digest)
    assert not tenant.store.is_proposal_blocked(Tenant(tenant.pg).id, made.proposal_digest)
    again = tenant.candidate("c9", content=made.content.upper(), target_version="v7")
    assert reasons(tenant.store.propose, again) == ("previously_refused",)


def test_failed_attempts_are_counted_for_the_retry_limit(tenant):
    made = tenant.candidate()
    tenant.store.propose(made)
    for attempt in range(3):
        tenant.store.record_verification(tenant.id, report(False, of=made))
        if attempt < 2:
            tenant.store.transition(tenant.id, "c1", S.PROPOSED, actor=Actor.LOOP)
    assert reasons(tenant.store.transition, tenant.id, "c1", S.PROPOSED, actor=Actor.LOOP) == ("verification_retry_limit",)
    assert tenant.store.count_daily_actions(tenant.id) == {L.CREATE: 1, L.VERIFY: 3, L.APPLY: 0}


def test_the_daily_limit_counts_utc_days_and_holds_for_parallel_writers(tenant):
    def propose(number):
        try:
            return tenant.store.propose(tenant.candidate(f"c{number}")) and "created"
        except ForbiddenTransition as refused:
            return refused.reasons
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(propose, range(8)))
    assert (results.count("created"), results.count(("daily_limit",))) == (5, 3)
    midnight = datetime.combine(tenant.one("SELECT clock_timestamp() FROM (SELECT %s) x").astimezone(UTC).date(),
                                time(), UTC)
    for moment, count in ((midnight, 5), (midnight - timedelta(microseconds=1), 0)):
        tenant.admin.execute("UPDATE public.improvement_events SET occurred_at = %s WHERE tenant_id = %s", (moment, tenant.id))
        assert tenant.store.count_daily_actions(tenant.id)[L.CREATE] == count
    assert propose(9) == "created"


def test_one_run_of_the_loop_at_a_time(pg, tenant):
    with tenant.store.loop_run(tenant.id) as mode:
        assert mode is M.PROPOSE
        with pytest.raises(LoopUnavailable, match="another run"), tenant.store.loop_run(tenant.id):
            pytest.fail("two runs at once")
        with tenant.store.loop_run(Tenant(pg).id):
            tenant.store.propose(tenant.candidate())  # the run does not block its own writes
    with tenant.store.loop_run(tenant.id):
        pass
    with pytest.raises(LoopUnavailable, match="off"), tenant.store.loop_run(Tenant(pg, M.OFF).id):
        pytest.fail("ran while off")


# --- applying ---

def test_applying_uses_the_approval_and_starts_the_observation(tenant):
    event = tenant.applied()
    assert (event.to_status, event.actor) == (S.APPLIED, Actor.OWNER)
    assert tenant.state()[:4] == ("v2", ["proposed", "verified", "awaiting_owner", "applied"], ["applied"], 1)
    assert tenant.one("SELECT applied_version || ' ' || (observed_until - applied_at)::text"
                      " FROM public.improvement_candidates WHERE tenant_id = %s") == "v2 14 days"
    assert tenant.store.get_active_observation(tenant.id).candidate_id == "c1"
    assert tenant.store.get_cooldown_until(tenant.id, "rule:retry") == event.occurred_at + 7 * DAY
    assert tenant.store.get_cooldown_until(tenant.id, "rule:other") is None
    assert reasons(tenant.store.propose, tenant.candidate("c2")) == ("target_cooldown",)


@pytest.mark.parametrize("change", ["raises", "breaks_the_transaction", "does_nothing"])
@pytest.mark.parametrize("own_connection", [True, False])
def test_a_failed_change_leaves_nothing_behind(pg, tenant, change, own_connection):
    tenant.waiting()
    approval = tenant.store.issue_approval(tenant.id, "c1", owner_id="owner-1")
    before = tenant.state()

    def swallowed(cur):
        tenant.write("v2")(cur)
        try:
            cur.execute("SELECT 1/0")
        except psycopg.Error:
            pass
    broken = {"raises": tenant.write("v2", OSError("disk")), "breaks_the_transaction": swallowed, "does_nothing": lambda cur: None}[change]
    if own_connection:
        with pytest.raises((OSError, RuntimeError, psycopg.Error)):
            tenant.apply(approval, change=broken)
    else:
        with psycopg.connect(pg.dsn) as conn:  # the caller goes on and commits its transaction
            conn.execute("SELECT 1")
            with pytest.raises((OSError, RuntimeError, psycopg.Error)):
                tenant.apply(approval, conn=conn, change=broken)
    assert tenant.state() == before
    assert tenant.apply(approval).to_status is S.APPLIED  # the approval is still good


def test_applying_is_part_of_the_callers_transaction(pg, tenant):
    tenant.waiting()
    approval = tenant.store.issue_approval(tenant.id, "c1", owner_id="owner-1")
    before = tenant.state()
    with psycopg.connect(pg.dsn) as conn:
        conn.execute("SELECT 1")
        tenant.apply(approval, conn=conn)
        conn.rollback()
        assert tenant.state() == before
        conn.execute("SELECT set_config('app.tenant_id', 't-other', true)")
        with pytest.raises(ValueError, match="another tenant"):
            tenant.apply(approval, conn=conn)


def test_an_approval_works_once_even_for_two_callers_at_the_same_time(tenant):
    tenant.waiting()
    approval = tenant.store.issue_approval(tenant.id, "c1", owner_id="owner-1")

    def attempt(_):
        try:
            return tenant.apply(approval).to_status
        except ForbiddenTransition as refused:
            return refused.reasons
    with ThreadPoolExecutor(2) as pool:
        assert set(pool.map(attempt, range(2))) == {S.APPLIED, ("not_a_transition",)}
    assert tenant.events().count("applied") == 1
    # Even if the candidate were waiting again, the approval is used up.
    tenant.admin.execute("""UPDATE public.improvement_candidates SET status = 'awaiting_owner', applied_version = NULL,
                            applied_at = NULL, observed_until = NULL WHERE tenant_id = %s""", (tenant.id,))
    assert "approval_already_used" in reasons(tenant.apply, approval)


def test_only_the_approval_that_the_server_issued_counts(tenant):
    tenant.waiting()
    good = tenant.store.issue_approval(tenant.id, "c1", owner_id="owner-1")
    before = tenant.state()

    def forged(**changes):
        return ApprovalBinding(**{**good.model_dump(), **changes})
    assert "approval_not_issued" in reasons(tenant.apply, forged(approval_id="made-up"))
    assert "differs_from_issued_approval" in reasons(tenant.apply, forged(expires_at=good.expires_at + DAY))
    assert reasons(tenant.apply, SimpleNamespace(approval_id=good.approval_id)) == ("not_an_improvement_approval",)
    assert reasons(tenant.apply, good, owner_id="owner-2") == ("owner_mismatch",)
    assert tenant.state() == before
    tenant.admin.execute("UPDATE public.target SET version = 'v1b' WHERE tenant_id = %s", (tenant.id,))
    assert reasons(tenant.apply, good) == ("target_version_mismatch",)
    tenant.admin.execute("UPDATE public.target SET version = 'v1' WHERE tenant_id = %s", (tenant.id,))
    brief = tenant.store.issue_approval(tenant.id, "c1", owner_id="owner-1", ttl=timedelta(milliseconds=1))
    assert reasons(tenant.apply, brief) == ("approval_expired",)


def test_approvals_are_issued_only_for_a_waiting_candidate_and_a_short_time(tenant):
    tenant.store.propose(tenant.candidate())
    assert reasons(tenant.store.issue_approval, tenant.id, "c1", owner_id="owner-1") == ("not_awaiting_owner",)
    for ttl in (timedelta(0), 8 * DAY):
        with pytest.raises(ValueError, match="ttl"):
            tenant.store.issue_approval(tenant.id, "c1", owner_id="owner-1", ttl=ttl)


# --- observation and rollback ---

def test_the_observation_ends_after_the_window(tenant):
    tenant.applied()
    def observe():
        return tenant.store.record_observation(tenant.id, "c1", CALM, read_version_fn=tenant.read).outcome
    assert observe() is O.CONTINUE
    assert reasons(tenant.roll_back, tenant.write("v3", R.SUCCEEDED), CALM) == ("window_open",)
    tenant.admin.execute("UPDATE public.improvement_candidates SET applied_at = applied_at - interval '14 days'"
                         " WHERE tenant_id = %s", (tenant.id,))
    assert observe() is O.KEPT
    assert tenant.store.get_active_observation(tenant.id) is None
    assert reasons(observe) == ("not_applied",)


def test_a_rollback_is_saved_with_the_change_and_blocks_the_idea(tenant):
    tenant.applied()
    decision = tenant.store.record_observation(tenant.id, "c1", INCIDENT, read_version_fn=tenant.read)
    assert decision.outcome is O.AUTO_ROLLBACK and tenant.events()[-1] == "applied"
    event = tenant.roll_back(tenant.write("v3", R.SUCCEEDED))
    assert (event.to_status, event.reasons, tenant.state()[0]) == (S.ROLLED_BACK, ("p0_incident",), "v3")
    assert tenant.store.is_proposal_blocked(tenant.id, tenant.candidate().proposal_digest)
    assert tenant.store.get_control_state(tenant.id)["mode"] == "propose"


@pytest.mark.parametrize(("returns", "reason", "version"), [
    (R.UNKNOWN, "rollback_unknown", "v2"), (None, "rollback_unknown", "v2"), (R.FAILED, "rollback_failed", "v2"),
    (OSError("secret"), "rollback_failed", "v2"), ("same", "rollback_result_unproven", "v2"), ("unreadable", "version_unknown", "v2"),
])
def test_an_unclear_rollback_stops_the_loop_for_good(pg, tenant, returns, reason, version):
    tenant.applied()
    change = tenant.write("v2", R.SUCCEEDED) if returns == "same" else tenant.write("v3", returns)
    event = tenant.roll_back(change, read=(lambda cur: cur.execute("SELECT 1/0")) if returns == "unreadable" else None)
    assert (event.to_status, event.reasons) == (S.ROLLBACK_FAILED_HALT, (reason, "p0_incident"))
    assert tenant.state()[0] == version  # a partial rollback was undone
    with PostgresKnowledgeRepository(pg.dsn) as repo:  # as after a restart
        fresh = PostgresImprovementStore(repo)
        state = fresh.get_control_state(tenant.id)
        assert (state["mode"], state["halted_reason"]) == ("off", f"{reason}, p0_incident") and state["halted_at"]
        with pytest.raises(LoopUnavailable), fresh.loop_run(tenant.id):
            pytest.fail("ran after a halt")
        assert "mode_not_propose" in reasons(fresh.propose, tenant.candidate("c2", target_key="rule:other"))
    assert tenant.store.is_proposal_blocked(tenant.id, tenant.candidate().proposal_digest)


@pytest.mark.parametrize("by", ["version", "signal"])
def test_a_persons_edit_is_never_rolled_back(tenant, by):
    tenant.applied()
    signals, expected = INCIDENT, "version_changed"
    if by == "version":
        tenant.admin.execute("UPDATE public.target SET version = 'edited' WHERE tenant_id = %s", (tenant.id,))
    else:
        signals = ObservedSignals(**{**QUIET, "p0_incident": True, "owner_modified_after_apply": True})
        expected = "owner_modified_after_apply"
    before = tenant.state()
    assert reasons(tenant.roll_back, lambda cur: pytest.fail("rolled back"), signals) == (expected, "p0_incident")
    assert tenant.state() == before
    decision = tenant.store.record_observation(tenant.id, "c1", signals, read_version_fn=tenant.read)
    assert decision.outcome is O.BLOCK_MANUAL_EDIT and tenant.events()[-1] == "owner_modified"
    assert tenant.one("SELECT owner_modified_after_apply FROM public.improvement_candidates WHERE tenant_id = %s")
