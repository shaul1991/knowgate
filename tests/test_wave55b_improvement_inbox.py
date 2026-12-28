"""The owner's inbox for improvement candidates through the real app, mostly attempts to get around the owner.

The tests with `tenant` need KNOWGATE_LIVE_PG_ADMIN_URL, as test_wave53b_improve_store.py does.
"""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest
from auth_helpers import PEPPER, make_service
from fastapi.testclient import TestClient
from test_wave53b_improve_store import Tenant, pg, tenant  # noqa: F401 - fixtures

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.api.app import create_app
from knowgate.approvals import (
    ApprovalCreateRequest,
    ApprovalRelayService,
    InMemoryApprovalStore,
)
from knowgate.approvals.inbox_login import SESSION as INBOX_COOKIE
from knowgate.auth.web_guard import BROWSER_SESSION_COOKIE
from knowgate.config import Settings
from knowgate.improve.types import (
    POLICY_VERSION,
    Actor,
)
from knowgate.improve.types import CandidateStatus as S
from knowgate.improve.types import ImprovementMode as M
from knowgate.improve.types import RollbackResult as R

URL, OWNER, API_TOKEN = "https://kg.example.com", "owner@example.com", "agent-token-synthetic-0123456789abcdef"
PATH = "/api/v1/improvements/candidates"
UNUSED = "SELECT count(*) FROM public.improvement_approvals WHERE tenant_id = %s AND consumed_at IS NULL"
ROUTES = [("GET", PATH), *(("POST", f"{PATH}/c1/{action}") for action in ("approve", "reject", "rollback"))]


class Applier:
    """Changes public.target of test_wave53b_improve_store.py. rollback is (version it writes, what it returns)."""

    def __init__(self):
        self.applied_to, self.rollback, self.fails = "v2", ("v3", R.SUCCEEDED), None

    def read_version(self, cur, tenant_id, target_key):
        assert target_key == "rule:retry"
        return cur.execute("SELECT version FROM public.target WHERE tenant_id = %s FOR UPDATE", (tenant_id,)).fetchone()["version"]

    def write(self, cur, tenant_id, version):
        cur.execute("UPDATE public.target SET version = %s WHERE tenant_id = %s", (version, tenant_id))

    def apply_in_tx(self, cur, tenant_id, candidate):
        self.write(cur, tenant_id, self.applied_to)
        if self.fails:
            raise self.fails

    def rollback_in_tx(self, cur, tenant_id, target_key, applied_version):
        assert (target_key, applied_version) == ("rule:retry", self.applied_to)
        version, result = self.rollback
        self.write(cur, tenant_id, version)
        if isinstance(result, Exception):
            raise result
        return result


def inbox(dsn="postgresql://nobody@127.0.0.1:1/none", tenant_id="acme", *, applier=True, relay=None, **changes):
    """The app of one tenant with a session for its owner. The database is only reached by a request that needs it."""
    auth, *_ = make_service(tenant_id=tenant_id)
    values = {
        "knowgate_storage_backend": "postgres", "knowgate_database_url": dsn, "knowgate_auth_mode": "token",
        "knowgate_api_tokens": json.dumps({API_TOKEN: {
            "user_id": OWNER, "tenant_id": tenant_id, "roles": ["sec_admin"], "allow_approvals": True}}),
        "knowgate_default_tenant": tenant_id, "knowgate_auth_email_enabled": True, "knowgate_auth_email_domains": "example.com",
        "knowgate_auth_pepper": PEPPER, "knowgate_smtp_host": "smtp.example.com", "knowgate_smtp_from": "kg@example.com",
        "knowgate_public_base_url": URL, "approval_owner_tenant": tenant_id, "approval_owner_email": OWNER, **changes}
    applier = Applier() if applier is True else applier
    app = create_app(Settings(_env_file=None, **values), email_auth=auth, improvement_applier=applier, approval_relay=relay)
    client = TestClient(app, base_url=URL)

    def send(method, path, body=None, *, email=OWNER, headers=None):
        session = {"Authorization": f"Bearer {auth.open_manage_session(email).session}"} if email else {}
        given = {"json": {} if body is None else body} if method == "POST" else {}
        return client.request(method, path, headers={**session, **(headers or {})}, **given)
    return SimpleNamespace(app=app, auth=auth, client=client, applier=applier, send=send,
                           post=lambda action, body=None, name="c1", **kw: send("POST", f"{PATH}/{name}/{action}", body, **kw))


def expected(made, **changes):
    return {"expected_content_digest": made.content_digest, "expected_evidence_digest": made.evidence_digest,
            "expected_target_version": made.target_version, "expected_policy_version": POLICY_VERSION, **changes}


@pytest.fixture
def box(tenant):  # noqa: F811
    made = inbox(tenant.pg.dsn, tenant.id, improvement_mode="propose")
    yield made
    made.app.state.repo.close()


@pytest.fixture
def no_database(monkeypatch):
    calls = []

    def refuse(self):
        calls.append("connect")
        raise AssertionError("the database was used")
    for name in ("_connect", "_ensure_pool"):
        monkeypatch.setattr(PostgresKnowledgeRepository, name, refuse)
    return calls


# --- closed unless everything is there ---

@pytest.mark.parametrize("changes", [
    {}, {"applier": None},
    {"improvement_mode": "propose", "approval_owner_email": ""},
    {"improvement_mode": "propose", "approval_owner_tenant": " "},
    {"improvement_mode": "propose", "knowgate_storage_backend": "memory"},
], ids=["default", "default_without_applier", "no_owner", "no_tenant", "no_postgres"])
def test_every_route_is_404_without_touching_the_database(no_database, changes):
    closed = inbox(**changes)
    for method, path in ROUTES:
        for email in (OWNER, None):
            assert closed.send(method, path, email=email).status_code == 404, (method, path)
    assert no_database == []


def test_nobody_but_the_owner_gets_in_and_nothing_is_read_for_them(no_database):
    opened = inbox(improvement_mode="observe")
    other_tenant = make_service(tenant_id="other")[0].open_manage_session(OWNER).session
    for method, path in ROUTES:
        assert opened.send(method, path, email="colleague@example.com").status_code == 403
        assert opened.send(method, path, email=None).status_code == 401
        for token in (API_TOKEN, other_tenant, "kgmobile_" + "a" * 43):  # an agent may hold the first, with every right
            assert opened.send(method, path, email=None, headers={"Authorization": f"Bearer {token}"}).status_code == 401
    assert no_database == []


def test_an_owner_of_another_tenant_is_refused(no_database):
    opened = inbox(improvement_mode="propose", approval_owner_tenant="elsewhere")
    assert {opened.send(method, path).status_code for method, path in ROUTES} == {403}
    assert no_database == []


@pytest.mark.parametrize(("headers", "status"), [
    ({"Origin": "https://evil.example"}, 403), ({"Origin": "null"}, 403), ({"Sec-Fetch-Site": "cross-site"}, 403),
    ({"Sec-Fetch-Site": "same-site"}, 403), ({"Content-Type": "text/plain"}, 415),
])
def test_another_site_cannot_decide_for_the_owner(no_database, headers, status):
    opened = inbox(improvement_mode="propose")
    for _, path in ROUTES[1:]:
        assert opened.send("POST", path, headers=headers).status_code == status
    assert no_database == []


def test_a_body_that_does_not_say_what_the_owner_saw_is_refused(no_database):
    opened = inbox(improvement_mode="propose")
    digest = "sha256:" + "0" * 64
    full = {"expected_content_digest": digest, "expected_evidence_digest": digest, "expected_target_version": "v1",
            "expected_policy_version": POLICY_VERSION}
    bodies = [*({k: v for k, v in full.items() if k != name} for name in full), {**full, "approval_id": "a1"},
              {**full, "expected_content_digest": "x"}, {**full, "expected_target_version": 1}, [full], "x"]
    assert {opened.post("approve", body).status_code for body in bodies} == {422}
    assert {opened.post("rollback", body).status_code for body in ({}, {"expected_applied_version": None})} == {422}
    assert no_database == []


def test_a_browser_session_needs_the_header_that_only_our_pages_send(box, tenant):  # noqa: F811
    made = tenant.waiting()
    session = box.auth.open_browser_session(box.auth.open_manage_session(OWNER), None)
    box.client.cookies.set(BROWSER_SESSION_COOKIE, session.session)
    before = tenant.state()
    assert box.post("approve", expected(made), email=None).status_code == 403
    assert tenant.state() == before
    ours = {"X-KnowGate-Browser": "1", "Origin": URL, "Sec-Fetch-Site": "same-origin"}
    assert box.post("approve", expected(made), email=None, headers=ours).status_code == 200


# --- the owner decides ---

def test_the_list_shows_what_an_approval_has_to_repeat(box, tenant):  # noqa: F811
    made = tenant.waiting()
    answer = box.send("GET", PATH)
    assert answer.status_code == 200 and answer.headers["cache-control"] == "no-store"
    seen = answer.json()
    assert (seen["policy_version"], seen["control_state"]["mode"], seen["control_state"]["halted_reason"]) == (POLICY_VERSION, "propose", None)
    [item] = seen["candidates"]
    assert expected(made) == {**{f"expected_{name}": item[name] for name in ("content_digest", "evidence_digest", "target_version")},
                              "expected_policy_version": seen["policy_version"]}
    assert (item["status"], item["content"], item["applied_version"]) == ("awaiting_owner", made.content, None)
    assert [e["evidence_id"] for e in item["evidence"]] == ["e1", "e2"] and all(check["passed"] for check in item["checks"])


def test_waiting_candidates_come_before_newer_history(box, tenant):  # noqa: F811
    tenant.waiting("c1")
    tenant.waiting("c2", target_key="rule:other")
    assert box.post("reject", name="c2").status_code == 200
    assert [item["candidate_id"] for item in box.send("GET", PATH).json()["candidates"]] == ["c1", "c2"]


def test_another_tenants_candidates_do_not_exist_here(pg, box):  # noqa: F811
    other = Tenant(pg)
    made = other.waiting("theirs")
    before = other.state()
    assert box.send("GET", PATH).json()["candidates"] == []
    for name in ("theirs", "nul%00byte", "%ED%95%9C"):
        for action, body in (("approve", expected(made)), ("reject", None), ("rollback", {"expected_applied_version": "v2"})):
            answer = box.post(action, body, name)
            assert (answer.status_code, answer.json()) == (404, {"detail": "unknown candidate"}), (name, action)
    assert other.state() == before


@pytest.mark.parametrize("field", ["content_digest", "evidence_digest", "target_version", "policy_version"])
def test_approving_something_else_than_what_was_shown_is_a_conflict(box, tenant, field):  # noqa: F811
    made, before = tenant.waiting(), tenant.state()
    wrong = "sha256:" + "0" * 64 if field.endswith("digest") else "v9"
    answer = box.post("approve", expected(made, **{f"expected_{field}": wrong}))
    assert (answer.status_code, answer.json()["reasons"]) == (409, [f"{field}_mismatch"])
    assert tenant.state() == before
    assert tenant.one("SELECT count(*) FROM public.improvement_approvals WHERE tenant_id = %s") == 0


def test_an_approved_candidate_is_applied_once_and_can_be_rolled_back(box, tenant):  # noqa: F811
    made = tenant.waiting()
    answer = box.post("approve", expected(made))
    assert (answer.status_code, answer.json()["to_status"]) == (200, "applied")
    assert tenant.state()[:4] == ("v2", ["proposed", "verified", "awaiting_owner", "applied"], ["applied"], 1)
    assert tenant.one("SELECT purpose || ' ' || owner_id || ' ' || (expires_at - created_at)::text"
                      " FROM public.improvement_approvals WHERE tenant_id = %s") == f"improvement_approval {OWNER} 00:01:00"
    before = tenant.state()
    again = box.post("approve", expected(made))
    assert (again.status_code, again.json()["reasons"][0]) == (409, "not_awaiting_owner")
    assert box.post("reject").status_code == 409
    wrong = box.post("rollback", {"expected_applied_version": "v1"})
    assert (wrong.status_code, wrong.json()["reasons"]) == (409, ["applied_version_mismatch"])
    assert tenant.state() == before

    [item] = box.send("GET", PATH).json()["candidates"]
    back = {"expected_applied_version": item["applied_version"]}
    answer = box.post("rollback", back)
    assert (answer.status_code, answer.json()["to_status"], answer.json()["force_mode"]) == (200, "rolled_back", None)
    assert tenant.state()[0] == "v3" and tenant.store.is_proposal_blocked(tenant.id, made.proposal_digest)
    assert tenant.one("SELECT actor FROM public.improvement_events WHERE tenant_id = %s AND to_status = 'rolled_back'") == "owner"
    assert (box.post("rollback", back).status_code, tenant.state()[0]) == (409, "v3")


def test_two_approvals_at_the_same_time_apply_once(box, tenant):  # noqa: F811
    made = tenant.waiting()
    with ThreadPoolExecutor(2) as pool:
        answers = list(pool.map(lambda _: box.post("approve", expected(made)).status_code, range(2)))
    assert sorted(answers) == [200, 409] and tenant.events().count("applied") == 1
    assert tenant.one(UNUSED) == 0


def test_observe_shows_the_list_and_only_undoes(tenant):  # noqa: F811
    """The switch in the database is still on propose. The setting of the server is the lower one."""
    waiting = tenant.waiting()
    observing = inbox(tenant.pg.dsn, tenant.id, improvement_mode="observe")
    try:
        before = tenant.state()
        for action, body in (("approve", expected(waiting)), ("approve", {}), ("reject", None)):
            answer = observing.post(action, body)
            assert (answer.status_code, answer.json()["reasons"]) == (409, ["observe_only"])
        assert tenant.state() == before and tenant.one(UNUSED) == 0
        assert [item["status"] for item in observing.send("GET", PATH).json()["candidates"]] == ["awaiting_owner"]
        tenant.apply(tenant.store.issue_approval(tenant.id, "c1", owner_id="owner-1"))
        assert observing.post("rollback", {"expected_applied_version": "v2"}).json()["to_status"] == "rolled_back"
    finally:
        observing.app.state.repo.close()


def test_a_change_that_fails_leaves_the_candidate_waiting(box, tenant):  # noqa: F811
    made, before = tenant.waiting(), tenant.state()
    box.applier.fails = OSError("secret path")
    answer = box.post("approve", expected(made))
    assert answer.status_code == 503 and "secret" not in answer.text
    assert tenant.state() == before and tenant.one(UNUSED) == 0
    box.applier.fails = None
    assert box.post("approve", expected(made)).status_code == 200


def test_a_target_that_changed_since_the_proposal_is_not_overwritten(box, tenant):  # noqa: F811
    made = tenant.waiting()
    tenant.admin.execute("UPDATE public.target SET version = 'edited' WHERE tenant_id = %s", (tenant.id,))
    before = tenant.state()
    answer = box.post("approve", expected(made))
    assert (answer.status_code, answer.json()["reasons"]) == (409, ["target_version_mismatch"])
    assert tenant.state() == before


def test_a_halted_loop_applies_nothing_but_the_owner_may_still_reject(box, tenant):  # noqa: F811
    made = tenant.waiting()
    tenant.store.set_mode(tenant.id, M.OFF, actor=Actor.LOOP, reason="budget")
    answer = box.post("approve", expected(made))
    assert (answer.status_code, answer.json()["reasons"]) == (409, ["mode_not_propose"])
    assert box.send("GET", PATH).json()["control_state"]["halted_reason"] == "budget"
    assert box.post("reject").status_code == 200


def test_a_rejected_idea_stays_blocked(box, tenant):  # noqa: F811
    made = tenant.waiting()
    answer = box.post("reject")
    assert (answer.status_code, answer.json()["to_status"]) == (200, "rejected")
    assert tenant.store.is_proposal_blocked(tenant.id, made.proposal_digest)
    assert (tenant.state()[0], tenant.events()[-1]) == ("v1", "rejected")
    assert box.post("reject").status_code == box.post("approve", expected(made)).status_code == 409


def test_a_persons_edit_is_not_rolled_back(box, tenant):  # noqa: F811
    tenant.applied()
    tenant.admin.execute("UPDATE public.target SET version = 'edited' WHERE tenant_id = %s", (tenant.id,))
    before = tenant.state()
    answer = box.post("rollback", {"expected_applied_version": "v2"})
    assert (answer.status_code, answer.json()["reasons"]) == (409, ["version_changed", "owner_rejected"])
    assert tenant.state() == before


@pytest.mark.parametrize("result", [R.FAILED, R.UNKNOWN, None, OSError("secret")])
def test_an_unclear_rollback_stops_the_loop(box, tenant, result):  # noqa: F811
    tenant.applied()
    box.applier.rollback = ("v3", result)
    answer = box.post("rollback", {"expected_applied_version": "v2"})
    assert (answer.status_code, answer.json()["to_status"], answer.json()["force_mode"]) == (200, "rollback_failed_halt", "off")
    assert "secret" not in answer.text and tenant.state()[0] == "v2"  # what it wrote was undone
    state = box.send("GET", PATH).json()["control_state"]
    assert state["mode"] == "off" and state["halted_reason"].endswith("owner_rejected")


def test_a_credential_approval_is_worth_nothing_here(tenant):  # noqa: F811
    made = tenant.waiting()
    relay = ApprovalRelayService(store=InMemoryApprovalStore(), notifiers=[], public_base_url=URL, token_pepper=PEPPER)
    record, _ = relay.create_approval(tenant_id=tenant.id, user_id=OWNER, req=ApprovalCreateRequest(
        item_name="item", requester="agent", target="example.com", mode="cli"))
    both = inbox(tenant.pg.dsn, tenant.id, improvement_mode="propose", relay=relay)
    before = tenant.state()
    try:
        assert both.post("approve", expected(made), str(record.id)).status_code == 404
        assert both.post("approve", expected(made, approval_id=str(record.id))).status_code == 422
        both.client.cookies.set(INBOX_COOKIE, "synthetic")
        for headers in ({"X-KnowGate-Browser": "1"}, {"Authorization": f"Bearer {API_TOKEN}"}, {"Authorization": f"Bearer {record.id}"}):
            assert both.post("approve", expected(made), email=None, headers=headers).status_code == 401
    finally:
        both.app.state.repo.close()
    assert tenant.state() == before and tenant.store.get_candidate(tenant.id, "c1").status is S.AWAITING_OWNER
    assert relay.store.get_for_owner(tenant_id=tenant.id, user_id=OWNER, approval_id=record.id).status == "pending"
