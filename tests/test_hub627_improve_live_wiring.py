"""The improvement loop on what a real execution cycle left in PostgreSQL 16. No signal is injected anywhere.

Tasks run through tests/cycle_harness.py, the loop through the command line, the owner through the real app.
Needs KNOWGATE_LIVE_PG_ADMIN_URL like tests/hub_pg.py. All migrations are applied in order, and 044 once more.
"""

from __future__ import annotations

import json
import os
from dataclasses import replace
from types import SimpleNamespace
from uuid import uuid4

import hub_pg
import psycopg
import pytest
from auth_helpers import make_service
from cycle_harness import World
from cycle_pg import PRIVILEGES, apply_migrations
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from test_execution_2e import step
from test_execution_4e import ended
from test_wave53b_improve_store import schema
from test_wave55b_improvement_inbox import OWNER, URL, expected, inbox, no_database  # noqa: F401 - fixture

from knowgate import cli
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.auth.web_guard import BROWSER_SESSION_COOKIE
from knowgate.config import Settings
from knowgate.domain.models import Principal
from knowgate.improve.plan_binding import ledger_signals, lineage_of
from knowgate.improve.store import PostgresImprovementStore
from knowgate.improve.types import Actor, TaskRelation
from knowgate.improve.types import ImprovementMode as M
from knowgate.status.learned import POLICY_KEY
from knowgate.status.rules import PostgresOperatingRulesStore
from knowgate.tasks.cycle_types import CycleOutcome
from knowgate.tasks.jira_client import text_to_adf
from knowgate.tasks.models import TaskItem

MODE = "/api/v1/improvements/mode"
MIGRATION = "044_improvement_live_wiring.sql"
PLANS = "public.task_execution_plans"
KEY = "learned-unsafe"
R = TaskRelation


@pytest.fixture(scope="module")
def pg():
    admin_url = os.getenv(hub_pg.ADMIN_ENV) or hub_pg.missing_postgres()
    with hub_pg.provisioned_dsn(admin_url) as dsn:
        apply_migrations(admin_url, dsn, *sorted(path.name for path in hub_pg.MIGRATIONS.glob("*.sql")))
        with psycopg.connect(make_conninfo(admin_url, dbname=conninfo_to_dict(dsn)["dbname"]), autocommit=True) as admin:
            yield SimpleNamespace(admin_url=admin_url, dsn=dsn, admin=admin)


class Live(World):
    """One tenant with the execution cycle, the command line and the owner's app on one database."""

    def __init__(self, pg):
        super().__init__(pg.dsn)
        self.pg, self.host = pg, self.process(record_plans=True)
        self.store = PostgresImprovementStore(self.host.repo)
        self.rules = PostgresOperatingRulesStore(self.host.repo)
        self.rules.create_rule(tenant_id=self.tenant, rule_key=POLICY_KEY, title="Maintenance", category="workflow", target="mcp",
                               enabled=True)

    def ran(self, goal, description="", *, kind="unsafe", labels=None, **fields):
        """A task with a plan of its own that ended with `kind`, and its key."""
        real, goal_step = self.task, replace(step("n1", "file_edit"), goal=goal)

        def task(process, *_nodes):
            made = real(process, goal_step)
            self.jira.issues[made.key]["fields"].update({"description": text_to_adf(description), **fields})
            if labels:
                self.jira.issues[made.key]["fields"]["labels"] = labels
            return made
        self.task = task
        try:
            result, made = ended(self, self.host, kind)
        finally:
            self.task = real
        assert result.status is (CycleOutcome.STOPPED if kind == "unsafe" else CycleOutcome.COMPLETED), result
        return made.key

    def signals(self, **changes):
        principal = Principal(**{"user_id": "user", "roles": [], "tenant_id": self.tenant, "workspace_id": "main", **changes})
        return ledger_signals(self.host.repo, principal, profile="personal")

    def relations(self):
        return {item.lineage.task_key: (item.lineage.relation, item.lineage.origin_task_key) for item in self.signals()}

    def settings(self, mode="propose"):
        return Settings(_env_file=None, knowgate_storage_backend="postgres", knowgate_database_url=self.dsn, improvement_mode=mode,
                        knowgate_default_user="user", knowgate_jev_profile="personal")

    def once(self, capsys, mode="propose"):
        code = cli.main(["improve", "--once", "--tenant", self.tenant, "--mode", mode, "--json"], self.settings())
        return code, json.loads(capsys.readouterr().out)

    def value(self, query):
        return self.pg.admin.execute(query, (self.tenant,)).fetchone()[0]

    def state(self):
        row = self.store.get_control_state(self.tenant)
        return row["mode"], row["halted_reason"]

    def version(self):
        return self.store.get_versioned_state(self.tenant)["state_version"]

    def history(self):
        return self.pg.admin.execute("SELECT from_status, to_status, actor, reasons FROM public.improvement_events"
                                     " WHERE tenant_id = %s AND candidate_id IS NULL ORDER BY event_id", (self.tenant,)).fetchall()


@pytest.fixture
def live(pg):
    made = Live(pg)
    yield made
    for repo in made.repos:
        repo.close()


@pytest.fixture
def box(live):
    made = inbox(live.dsn, live.tenant, improvement_mode="propose", applier=None)
    yield made
    made.app.state.repo.close()


def body(target, current, version=0, **changes):
    return {"target_mode": target, "expected_current_mode": current, "expected_state_version": version, "reason": "canary", **changes}


# --- the closed loop ---

def test_the_loop_closes_on_real_runs_alone(live, box, capsys):
    tasks = {live.ran("fix the parser"), live.ran("move the cache")}
    assert live.once(capsys)[1]["stopped"] == "the loop is off"

    assert box.send("POST", MODE, body("observe", "off")).json()["mode"] == "observe"
    code, seen = live.once(capsys)
    assert (code, seen["mode"], seen["signals"]) == (0, "observe", 2)
    assert [(item["target_key"], item["status"], item["reasons"]) for item in seen["candidates"]] == [(f"rule:{KEY}", None, [])]
    assert live.value("SELECT count(*) FROM public.improvement_candidates WHERE tenant_id = %s") == 0

    assert box.send("POST", MODE, body("propose", "observe", 1)).status_code == 200
    code, seen = live.once(capsys)
    assert (code, [(item["target_key"], item["status"]) for item in seen["candidates"]]) == (0, [(f"rule:{KEY}", "awaiting_owner")])

    [item] = box.send("GET", "/api/v1/improvements/candidates").json()["candidates"]
    assert {found["task_key"] for found in item["evidence"]} == tasks
    assert not [word for word in ("fix the parser", "move the cache", "hunter2") if word in json.dumps([item, seen])]
    made = live.store.get_candidate(live.tenant, item["candidate_id"])
    assert box.post("approve", expected(made), made.candidate_id).json()["to_status"] == "applied"

    def rule():
        return next(found for found in live.rules.list_rules(live.tenant) if found.rule_key == KEY)
    assert rule().enabled
    [item] = box.send("GET", "/api/v1/improvements/candidates").json()["candidates"]
    answer = box.post("rollback", {"expected_applied_version": item["applied_version"]}, made.candidate_id)
    assert (answer.json()["to_status"], rule().enabled, live.state()) == ("rolled_back", False, ("propose", None))

    live.ran("a third task")  # new evidence does not bring the idea back
    assert live.once(capsys)[1]["candidates"] == [] and live.store.is_proposal_blocked(live.tenant, made.proposal_digest)
    assert live.value("SELECT count(*) FROM public.improvement_candidates WHERE tenant_id = %s") == 1
    assert live.value("SELECT count(*) FROM public.paid_call_reservations WHERE tenant_id = %s") == 0
    assert live.store.count_daily_actions(live.tenant)["create"] == 1  # the two mode changes are not counted
    assert live.history() == [("mode:off", "mode:observe", "owner", ["canary"]), ("mode:observe", "mode:propose", "owner", ["canary"])]


# --- lineage and isolation ---

@pytest.mark.parametrize(("text", "fields", "relation", "origin", "candidate"), [
    ("", {}, R.ORIGIN, "HUB-9", None),
    ("UTF-8, SHA-256 and HUB-9 itself", {}, R.ORIGIN, "HUB-9", None),
    ("More\n\nFollow-up from HUB-1", {}, R.FOLLOWUP, "HUB-1", None),
    ("Follow-up from HUB-1\nFollow-up from HUB-2", {}, R.UNKNOWN, "HUB-9", None),
    ("again as in hub-1", {}, R.UNKNOWN, "HUB-9", None),
    ("", {"summary": "HUB-1 rerun"}, R.UNKNOWN, "HUB-9", None),
    ("", {"parent_key": "HUB-1"}, R.UNKNOWN, "HUB-9", None),
    ("from improve:" + "a" * 32, {}, R.ORIGIN, "HUB-9", "improve:" + "a" * 32),
])
def test_only_a_ticket_without_any_hint_is_an_origin(text, fields, relation, origin, candidate):
    found = lineage_of(TaskItem(**{"key": "HUB-9", "summary": "Work", "description": text, **fields}))
    assert (found.task_key, found.relation, found.origin_task_key, found.origin_candidate_id) == ("HUB-9", relation, origin, candidate)


def test_reruns_followups_and_unclear_tasks_do_not_add_up(live, capsys):
    first = live.ran("fix the parser")
    again = live.ran("fix the parser")  # another ticket with the same work
    follow = live.ran("tidy up", f"Follow-up from {first}")
    unclear = live.ran("look again", f"as in {first}")
    improved = live.ran("try the idea", "improve:" + "0" * 32)
    assert live.relations() == {first: (R.ORIGIN, first), again: (R.RERUN, first), follow: (R.FOLLOWUP, first),
                                unclear: (R.UNKNOWN, unclear), improved: (R.ORIGIN, improved)}
    live.store.set_mode(live.tenant, M.PROPOSE, actor=Actor.OWNER)
    code, seen = live.once(capsys)
    assert (code, seen["signals"]) == (0, 5)
    assert [(item["status"], item["reasons"]) for item in seen["candidates"]] == [(None, ["too_few_distinct_origin_tasks"])]
    live.ran("move the cache")
    assert [item["status"] for item in live.once(capsys)[1]["candidates"]] == ["awaiting_owner"]


def test_another_tenant_or_user_sees_nothing(pg, live, capsys):
    other = Live(pg)
    try:
        for goal in ("fix the parser", "move the cache"):
            other.ran(goal)
        live.ran("fix the parser")  # the only one here, and not a rerun of the other tenant's
        assert [item.lineage.relation for item in live.signals()] == [R.ORIGIN]
        assert len(other.signals()) == 2 and live.signals(user_id="colleague") == ()
        live.store.set_mode(live.tenant, M.PROPOSE, actor=Actor.OWNER)
        seen = live.once(capsys)[1]
        assert (seen["signals"], [item["status"] for item in seen["candidates"]]) == (1, [None])
    finally:
        for repo in other.repos:
            repo.close()


@pytest.mark.parametrize("why", ["work_area", "secret", "switched_off", "tracker_down"])
def test_a_plan_that_may_not_teach_is_not_kept_and_the_task_goes_on(live, monkeypatch, why):
    goal, labels = "fix the parser", None
    if why == "work_area":
        labels = ["area:work-meta"]
    elif why == "secret":
        goal = "use ghp_" + "a" * 36
    elif why == "switched_off":
        live.host.cycle.record_plans = False
    else:
        monkeypatch.setattr(live.host.cycle, "_vouch", lambda *_: (_ for _ in ()).throw(LookupError("gone")))
    live.ran(goal, labels=labels, kind="verified")
    assert live.value(f"SELECT count(*) FROM {PLANS} WHERE tenant_id = %s") == 0 and live.signals() == ()


@pytest.mark.parametrize("change", ["binding = jsonb_set(binding, '{plan,nodes,0,goal}', '\"other\"')",
                                    "binding = jsonb_set(binding, '{labels}', '[\"area:oss\"]')", "labels = '{area:work-meta}'",
                                    "binding = '{}'"])
def test_a_stored_plan_that_is_not_the_one_of_the_ledger_gives_nothing(live, change):
    live.ran("fix the parser")
    assert len(live.signals()) == 1
    live.pg.admin.execute(f"UPDATE {PLANS} SET {change} WHERE tenant_id = %s", (live.tenant,))
    assert live.signals() == ()


# --- migration 044 ---

def test_044_is_repeatable_and_the_app_role_only_adds_rows_of_its_tenant(pg, live):
    def now():
        return schema(pg.admin), pg.admin.execute(
            "SELECT relrowsecurity, relforcerowsecurity, relacl::text, (SELECT array_agg(pg_get_constraintdef(c.oid) ORDER BY conname)"
            f" FROM pg_constraint c WHERE conrelid = pg_class.oid) FROM pg_class WHERE oid = '{PLANS}'::regclass").fetchone()
    before = now()
    apply_migrations(pg.admin_url, pg.dsn, MIGRATION, MIGRATION)
    assert now() == before and before[1][:2] == (True, True)
    live.ran("fix the parser")
    with psycopg.connect(pg.dsn, autocommit=True) as app:
        assert app.execute("SELECT ARRAY(SELECT p FROM unnest(%s::text[]) p WHERE has_table_privilege(%s, p))",
                           (PRIVILEGES, PLANS)).fetchone()[0] == ["SELECT", "INSERT"]
        for who, seen in ((None, 0), ("", 0), ("t-other", 0), (live.tenant, 1)):
            if who is not None:
                app.execute("SELECT set_config('app.tenant_id', %s, false)", (who,))
            assert app.execute(f"SELECT count(*) FROM {PLANS}").fetchone()[0] == seen
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
            app.execute(f"INSERT INTO {PLANS} SELECT 't-other', task_key, node_id, user_id, labels, binding, relation, origin_task_key,"
                        f" origin_candidate_id, recorded_at FROM {PLANS}")
        for status in ("applied", "mode:propose"):  # neither a candidate's event without one nor a mode change of the loop
            with pytest.raises(psycopg.errors.CheckViolation):
                app.execute("INSERT INTO public.improvement_events (tenant_id, from_status, to_status, actor, occurred_at, policy_version,"
                            " reasons) VALUES (%s, 'mode:off', %s, 'loop', now(), 'v', '{x}')", (live.tenant, status))


def test_044_keeps_the_rows_of_the_previous_version_and_counts_its_writes():
    admin_url = os.getenv(hub_pg.ADMIN_ENV) or hub_pg.missing_postgres()
    names = sorted(path.name for path in hub_pg.MIGRATIONS.glob("*.sql") if path.name < MIGRATION)
    # What the previous version sends.
    old_write = """INSERT INTO public.improvement_control_state (tenant_id, mode, halted_reason, halted_at)
                   VALUES ('t-old', %(mode)s, %(reason)s::text, CASE WHEN %(reason)s::text IS NOT NULL THEN clock_timestamp() END)
                   ON CONFLICT (tenant_id) DO UPDATE SET mode = EXCLUDED.mode, updated_at = clock_timestamp(),
                       halted_reason = EXCLUDED.halted_reason, halted_at = EXCLUDED.halted_at"""
    old_event = """INSERT INTO public.improvement_events (tenant_id, candidate_id, from_status, to_status, actor, occurred_at,
                       content_digest, evidence_digest, trust_level, policy_version)
                   VALUES ('t-old', 'c1', %s, %s, 'loop', now(), 'd', 'd', 'trusted', 'v')"""
    moves = [(None, "proposed"), ("proposed", "verified")] * 7
    with hub_pg.provisioned_dsn(admin_url) as dsn:
        apply_migrations(admin_url, dsn, *names)
        with psycopg.connect(make_conninfo(admin_url, dbname=conninfo_to_dict(dsn)["dbname"]), autocommit=True) as admin, \
                psycopg.connect(dsn, autocommit=True) as app, PostgresKnowledgeRepository(dsn) as repo:
            app.execute("SELECT set_config('app.tenant_id', 't-old', false)")
            app.execute("""INSERT INTO public.improvement_candidates
                (tenant_id, candidate_id, workspace_id, kind, status, target_key, target_version, proposal_digest, content_digest,
                 evidence_digest, acl_signature, trust_level, payload_json, created_at, updated_at)
                SELECT 't-old', 'c1', 'w', 'learned_rule', 'proposed', 'rule:x', 'v1', d, d, d, 'a', 'trusted', '{}', now(), now()
                FROM (SELECT 'sha256:' || repeat('0', 64)) AS t(d)""")
            app.execute(old_write, {"mode": "off", "reason": "budget"})
            for move in moves:
                app.execute(old_event, move)

            def rows():
                return [admin.execute(f"SELECT to_jsonb(t) FROM public.{table} t ORDER BY to_jsonb(t)::text").fetchall()
                        for table in ("improvement_events", "improvement_control_state", "improvement_candidates")]
            before = rows()
            assert len(before[0]) == 14
            store, seen = PostgresImprovementStore(repo), []
            for _ in range(2):
                apply_migrations(admin_url, dsn, MIGRATION)
                assert rows() == before
            seen.append(store.get_versioned_state("t-old"))
            for write in ({"mode": "off", "reason": "budget"}, {"mode": "off", "reason": "budget"}, {"mode": "observe", "reason": None}):
                app.execute(old_write, write)
                seen.append(store.get_versioned_state("t-old"))
            app.execute(old_event, moves[0])
            apply_migrations(admin_url, dsn, "042_improvement_loop.sql", MIGRATION)  # nothing is lost or counted again
            assert store.get_versioned_state("t-old") == seen[-1]
            store.set_mode("t-old", M.OFF, actor=Actor.OWNER)
            assert store.get_versioned_state("t-old")["state_version"] == 4
    assert [(row["mode"], row["halted_reason"], row["state_version"]) for row in seen] == [
        ("off", "budget", 0), ("off", "budget", 1), ("off", "budget", 2), ("observe", None, 3)]
    assert seen[1]["halt_id"] and seen[2]["halt_id"] not in (None, seen[1]["halt_id"]) and seen[0]["halt_id"] is seen[3]["halt_id"] is None


def test_only_its_own_tenant_reaches_the_version_of_a_switch(pg, live):
    live.store.set_mode(live.tenant, M.OBSERVE, actor=Actor.OWNER)
    table = "public.improvement_mode_versions"
    assert pg.admin.execute("SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid = %s::regclass", (table,)).fetchone()[0]
    with psycopg.connect(pg.dsn, autocommit=True) as app:
        assert app.execute("SELECT ARRAY(SELECT p FROM unnest(%s::text[]) p WHERE has_table_privilege(%s, p))",
                           (PRIVILEGES, table)).fetchone()[0] == ["SELECT", "INSERT"]
        for who, seen in ((None, 0), ("", 0), ("t-other", 0), (live.tenant, 1)):
            if who is not None:
                app.execute("SELECT set_config('app.tenant_id', %s, false)", (who,))
            assert app.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == seen
            assert app.execute(f"UPDATE {table} SET state_version = state_version").rowcount == seen
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
            app.execute(f"INSERT INTO {table} VALUES ('t-other', 1, NULL)")


# --- the owner's switch ---

def test_every_write_makes_the_state_the_owner_saw_out_of_date(live, box):
    assert box.send("GET", MODE).json() == {"mode": "off", "halted_reason": None, "halted_at": None, "updated_at": None,
                                            "halt_id": None, "state_version": 0}
    first = box.send("POST", MODE, body("off", "off")).json()
    assert first == box.send("GET", MODE).json() == box.send("GET", "/api/v1/improvements/candidates").json()["control_state"]
    live.store.set_mode(live.tenant, M.OFF, actor=Actor.LOOP, reason=first["halted_reason"])  # looks the same
    second = box.send("GET", MODE).json()
    assert (first["state_version"], second["state_version"]) == (1, 2) and first["halt_id"] != second["halt_id"]
    answer = box.send("POST", MODE, body("observe", "off", 1, acknowledge_halt=True, expected_halted_reason=first["halted_reason"]))
    assert (answer.status_code, answer.json()["reasons"]) == (409, ["state_version_mismatch"])
    assert len(live.history()) == 1 and box.send("GET", MODE).json() == second


def test_the_switch_is_404_when_the_server_is_off_and_closed_to_everyone_else(no_database):  # noqa: F811
    closed = inbox()
    assert {closed.send("POST", MODE, body("observe", "off"), email=email).status_code for email in (OWNER, None)} == {404}
    opened, asked = inbox(improvement_mode="propose"), body("observe", "off")
    foreign = make_service(tenant_id="other")[0].open_manage_session(OWNER).session
    for expected_status, options in (
        (401, {"email": None}), (403, {"email": "colleague@example.com"}),
        (401, {"email": None, "headers": {"Authorization": f"Bearer {foreign}"}}),
        (403, {"headers": {"Origin": "https://evil.example"}}), (403, {"headers": {"Sec-Fetch-Site": "cross-site"}}),
        (415, {"headers": {"Content-Type": "text/plain"}}),
    ):
        assert opened.send("POST", MODE, asked, **options).status_code == expected_status, options
    for wrong in ({"reason": ""}, {"reason": " \n"}, {"reason": "\u200b"}, {"reason": "password=hunter2"}, {"reason": "x" * 501},
                  {"target_mode": "apply"}, {"acknowledge_halt": "true"}, {"tenant": "other"}, {"expected_current_mode": None}, {"expected_state_version": None},
                  {"expected_state_version": "0"}, {"expected_state_version": True}, {"expected_state_version": -1}):
        answer = opened.send("POST", MODE, {**asked, **wrong})
        assert answer.status_code == 422 and "hunter2" not in answer.text, wrong
    del asked["expected_state_version"]
    assert opened.send("POST", MODE, asked).status_code == 422
    assert [app.send("GET", MODE, email=email).status_code for app, email in (
        (closed, OWNER), (opened, None), (opened, "colleague@example.com"))] == [404, 401, 403]
    opened.client.cookies.set(BROWSER_SESSION_COOKIE, "synthetic")
    assert opened.send("POST", MODE, asked, email=None, headers={"Origin": URL}).status_code == 403  # not from our page
    assert no_database == []


def test_nobody_goes_above_the_server_or_past_a_state_they_did_not_see(live, box):
    low = inbox(live.dsn, live.tenant, improvement_mode="observe", applier=None)
    try:
        for app, asked, reason in ((low, body("propose", "off"), "above_server_setting"), (box, body("propose", "observe"), "mode_changed")):
            answer = app.send("POST", MODE, asked)
            assert (answer.status_code, answer.json()["reasons"]) == (409, [reason])
        assert live.state() == ("off", None) and live.history() == []
        assert low.send("POST", MODE, body("observe", "off")).status_code == 200
    finally:
        low.app.state.repo.close()


def test_a_halt_is_lifted_only_by_naming_it(live, box):
    halt = "rollback_in_progress:c1:" + uuid4().hex
    live.store.set_mode(live.tenant, M.OFF, actor=Actor.LOOP, reason=halt)
    for changes, reason in (({}, "halt_not_acknowledged"), ({"expected_halted_reason": halt}, "halt_not_acknowledged"),
                            ({"acknowledge_halt": True}, "halted_reason_mismatch"),
                            ({"acknowledge_halt": True, "expected_halted_reason": halt[:-1]}, "halted_reason_mismatch")):
        answer = box.send("POST", MODE, body("observe", "off", 1, **changes))
        assert (answer.status_code, answer.json()["reasons"]) == (409, [reason]), changes
    assert live.state() == ("off", halt) and live.history() == []
    answer = box.send("POST", MODE, body("observe", "off", 1, acknowledge_halt=True, expected_halted_reason=halt))
    assert (answer.status_code, live.state()) == (200, ("observe", None))
    assert live.history() == [("mode:off", "mode:observe", "owner", ["canary", f"halt:{halt}"])]


def test_the_switch_and_its_record_are_saved_together(live, monkeypatch):
    monkeypatch.setattr("knowgate.improve.store.POLICY_VERSION", None)  # the history refuses the row
    with pytest.raises(psycopg.errors.NotNullViolation):
        live.store.switch_mode(live.tenant, M.OBSERVE, expected=M.OFF, expected_version=0, ceiling=M.PROPOSE,
                               reason="canary")
    assert live.store.get_versioned_state(live.tenant)["state_version"] == 0
    assert live.state() == ("off", None) and live.history() == []


@pytest.mark.parametrize("copied", [False, True], ids=["own_reason", "token_as_reason"])
def test_a_rollback_in_progress_does_not_undo_the_owners_off(live, box, capsys, monkeypatch, copied):
    live.ran("fix the parser")
    live.ran("move the cache")
    live.store.set_mode(live.tenant, M.PROPOSE, actor=Actor.OWNER)
    [found] = live.once(capsys)[1]["candidates"]
    made = live.store.get_candidate(live.tenant, found["candidate_id"])
    assert box.post("approve", expected(made), made.candidate_id).status_code == 200
    version = live.value("SELECT applied_version FROM public.improvement_candidates WHERE tenant_id = %s")
    real = PostgresImprovementStore._halt_for_rollback

    def interrupted(*args):
        before = real(*args)
        token = live.state()[1]
        assert token.startswith("rollback_in_progress:")
        assert box.send("POST", MODE, body("off", "off", live.version(), reason=token if copied else "stop")).status_code == 200
        return before
    monkeypatch.setattr(PostgresImprovementStore, "_halt_for_rollback", interrupted)
    answer = box.post("rollback", {"expected_applied_version": version}, made.candidate_id)
    mode, reason = live.state()
    assert live.version() == 3  # on, the halt of the rollback, the owner's
    assert (answer.json()["to_status"], mode) == ("rolled_back", "off") and reason.startswith("owner_off:")


def test_the_command_follows_the_same_rules(live, capsys, monkeypatch):
    def switch(target, current, *more, server="propose", version=None):
        version = live.version() if version is None else version
        code = cli.main(["improve", "mode", "--tenant", live.tenant, "--set", target, "--expected-mode", current, "--reason", "canary",
                         "--expected-state-version", str(version), "--json", *more], live.settings(server))
        out = capsys.readouterr().out
        return code, json.loads(out)["refused"] if out else None
    assert switch("propose", "off", server="observe") == (1, ["above_server_setting"])
    assert switch("observe", "propose") == (1, ["mode_changed"])
    assert switch("observe", "off") == (0, []) and switch("off", "observe") == (0, [])
    halt = live.state()[1]
    assert halt.startswith("owner_off:")
    before = live.history()
    assert cli.main(["improve", "state", "--tenant", live.tenant, "--json"], live.settings()) == 0
    shown = json.loads(capsys.readouterr().out)
    assert (shown["mode"], shown["halted_reason"], shown["state_version"], shown["refused"]) == ("off", halt, 2, [])
    assert switch("off", "off", version=1) == (1, ["state_version_mismatch"]) and live.history() == before
    assert switch("observe", "off") == (1, ["halt_not_acknowledged"])
    assert switch("observe", "off", "--ack-halt", "else") == (1, ["halted_reason_mismatch"])
    assert switch("observe", "off", "--ack-halt", halt) == (0, [])
    assert [row[:3] for row in live.history()] == [("mode:off", "mode:observe", "owner"), ("mode:observe", "mode:off", "owner"),
                                                   ("mode:off", "mode:observe", "owner")]
    assert switch("off", "observe", "--reason", " ") == (2, None)
    monkeypatch.setattr(cli, "PostgresKnowledgeRepository", lambda *_, **__: pytest.fail("opened the database"))
    assert switch("off", "observe", server="off", version=3) == (2, None)
    asked = ["mode", "--tenant", "t", "--set", "off", "--expected-mode", "off", "--reason", "x"]
    for wrong in (["improve"], ["improve", *asked], ["improve", "--once", *asked, "--expected-state-version", "0"],
                  ["improve", "--once", "state", "--tenant", "t"]):
        with pytest.raises(SystemExit):
            cli.main(wrong, live.settings())


def test_the_record_of_plans_follows_the_server_setting(live):
    for mode in ("off", "observe"):
        cfg = SimpleNamespace(execution_cycle_enabled=True, knowgate_default_tenant=live.tenant, knowgate_jev_profile="personal",
                              improvement_mode=mode)
        host = live.process(cycle=False)
        assert type(live.host.cycle).from_settings(cfg, host.repo, host.runner, host.hub).record_plans is (mode != "off")
