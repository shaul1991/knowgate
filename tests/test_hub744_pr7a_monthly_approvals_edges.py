"""HUB-744 PR 7A edge cases beyond the contract: writers at the same time, the budget guard behind the store, limits of
the amount, and what the HTTP routes refuse. PG16 tests need the live PG env."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from decimal import Decimal as D
from types import SimpleNamespace
from uuid import uuid4

import psycopg
import pytest
from cycle_pg import apply_migrations
from test_hub744_pr7a_monthly_approvals_contract import (
    APPROVALS_PATH,
    HOUR,
    MIGRATION_049_NAME,
    NOW,
    OWNER,
    TABLE_NAME,
    URL,
    _build_inbox_app,
    _build_memory_web_app,
    _ensure_049_applied,
    _fresh_tenant,
    _open_store,
    _revoke_path,
    _row_count,
    backend,  # noqa: F401
    no_database,  # noqa: F401
    pg_admin_url,  # noqa: F401
    pg_base,  # noqa: F401
)

from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
from knowgate.domain import budget as core
from knowgate.improve.budget import (
    MemoryBudgetStore,
    MonthlyBudgetGuard,
    PostgresBudgetStore,
)
from knowgate.improve.monthly_approval import (
    InMemoryMonthlyApprovalStore,
    PostgresMonthlyApprovalStore,
)
from knowgate.metabolism.apply import InMemoryMetabolismApplier
from knowgate.metabolism.ledger import InMemoryMetabolismLedger, MetabolismMode

SECRET = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
MONTH = "2026-12"


@pytest.fixture
def box(backend, request):  # noqa: F811
    opened = _open_store(backend, request)
    opened.tenant = _fresh_tenant("edge7a")
    return opened


@pytest.fixture
def web():
    tenant, store = _fresh_tenant("edge7a-web"), InMemoryMonthlyApprovalStore()
    applier = InMemoryMetabolismApplier(
        InMemoryKnowledgeRepository(), InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE), mode=MetabolismMode.PROPOSE)
    built = _build_memory_web_app(tenant, applier=applier, monthly_approvals=store)
    return SimpleNamespace(**vars(built), tenant=tenant, store=store)


def issue(store, tenant, *, month=MONTH, cap=D(2000), reason="cleanup", now=NOW):
    return store.issue_approval(tenant, month_kst=month, cap_krw=cap, actor=OWNER, reason=reason, now=now)


def revoke(store, tenant, approval_id, *, now=NOW + HOUR):
    return store.revoke_approval(tenant, approval_id, actor=OWNER, reason="stop", now=now)


def at_once(*calls):
    """The outcome of each call: its result, or the type of the error it raised."""
    barrier = threading.Barrier(len(calls))

    def run(call):
        barrier.wait(timeout=10)
        try:
            return call()
        except core.BudgetError as refused:
            return type(refused)

    with ThreadPoolExecutor(len(calls)) as pool:
        return list(pool.map(run, calls))


def reserve(guard, tenant, approval, krw=D(500)):
    return guard.reserve(core.BudgetReservationRequest(
        tenant_id=tenant, caller_path="metabolism_compost", model_id="gemini-test", max_estimated_krw=krw,
        is_automatic=True, approval_id=approval and approval.approval_id, request_id=uuid4().hex,
        budget_scope=core.BudgetScope.METABOLISM, monthly_approval=approval))


def test_only_one_of_many_issues_at_once_succeeds(box):
    outcomes = at_once(*[lambda: issue(box.store, box.tenant)] * 6)
    assert outcomes.count(core.MonthlyApprovalConflictError) == 5
    assert _row_count(box, box.tenant) == 1


def test_only_one_of_many_revocations_at_once_succeeds(box):
    issued = issue(box.store, box.tenant)
    outcomes = at_once(*[lambda: revoke(box.store, box.tenant, issued.approval_id)] * 6)
    assert outcomes.count(core.MonthlyApprovalConflictError) == 5
    assert _row_count(box, box.tenant) == 2


def test_tenants_and_months_do_not_refuse_each_other_at_once(box):
    tenants = [_fresh_tenant("edge7a-many") for _ in range(3)]
    outcomes = at_once(*[lambda t=t, m=m: issue(box.store, t, month=m) for t in tenants for m in (MONTH, "2027-01")])
    assert all(isinstance(item, core.MonthlyApprovalRecord) for item in outcomes)
    for tenant in tenants:
        assert [item.month_kst for item in box.store.list_approvals(tenant)].count(MONTH) == 1
        assert box.store.get_active_approval(tenant, MONTH).tenant_id == tenant


def test_issue_waits_for_an_open_writer_of_the_tenant_and_then_sees_its_approval(pg_base):  # noqa: F811
    _ensure_049_applied(pg_base)
    store, tenant = PostgresMonthlyApprovalStore(pg_base.repo), _fresh_tenant("edge7a-wait")
    record = issue(InMemoryMonthlyApprovalStore(), tenant)
    with ThreadPoolExecutor(1) as pool:
        with store._transaction(tenant, write=True) as rows:
            rows.append(record)
            waiting = pool.submit(issue, store, tenant)
            with pytest.raises(TimeoutError):
                waiting.result(timeout=0.5)
            assert issue(store, _fresh_tenant("edge7a-free"))  # another tenant does not wait
        with pytest.raises(core.MonthlyApprovalConflictError):
            waiting.result(timeout=10)


def test_writes_are_refused_when_a_snapshot_could_be_older_than_the_lock(pg_base):  # noqa: F811
    _ensure_049_applied(pg_base)

    class RepeatableRead:
        @contextmanager
        def _connect(self):
            with pg_base.repo._connect() as conn:
                conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                yield conn

    tenant = _fresh_tenant("edge7a-iso")
    with pytest.raises(RuntimeError, match="read committed"):
        issue(PostgresMonthlyApprovalStore(RepeatableRead()), tenant)
    assert PostgresMonthlyApprovalStore(pg_base.repo).list_approvals(tenant) == ()


def test_guard_allows_calls_only_between_issue_and_revocation(box):
    if box.repo is None:
        budget, month = MemoryBudgetStore(clock=lambda: NOW), MONTH
    else:  # the time of this store is the database's
        budget = PostgresBudgetStore(box.repo)
        month = core.kst_month_key(box.admin.execute("SELECT now()").fetchone()[0])
    guard = MonthlyBudgetGuard(budget, box.tenant)

    def call(krw=D(500)):
        return reserve(guard, box.tenant, box.store.get_active_approval(box.tenant, month), krw)

    with pytest.raises(core.ApprovalRequiredError):
        call()
    issued = issue(box.store, box.tenant, month=month)
    assert call().may_call
    with pytest.raises(core.MonthlyCapExceededError):
        call(D(1501))
    revoke(box.store, box.tenant, issued.approval_id)
    with pytest.raises(core.ApprovalRequiredError):
        call()
    issue(box.store, box.tenant, month=month, cap=D(600), now=NOW + 2 * HOUR)
    with pytest.raises(core.MonthlyCapExceededError):  # what the revoked approval allowed was used all the same
        call(D(101))
    assert call(D(100)).may_call


def test_guard_refuses_the_approval_of_another_month_or_tenant(box):
    other = _fresh_tenant("edge7a-other")
    issue(box.store, box.tenant, month="2027-01")
    issue(box.store, other)
    assert box.store.get_active_approval(box.tenant, MONTH) is None
    guard = MonthlyBudgetGuard(MemoryBudgetStore(clock=lambda: NOW), box.tenant)
    for approval in (box.store.get_active_approval(box.tenant, "2027-01"), box.store.get_active_approval(other, MONTH)):
        with pytest.raises(core.ApprovalRequiredError):
            reserve(guard, box.tenant, approval)
    assert [item.month_kst for item in box.store.list_approvals(box.tenant)] == ["2027-01"]


@pytest.mark.parametrize("cap", [D("0.01"), D("0.000001"), D(30000), D(50000)])
def test_amount_within_the_limit_is_kept_exactly(box, cap):
    assert issue(box.store, box.tenant, cap=cap).cap_krw == cap
    assert box.store.get_active_approval(box.tenant, MONTH).cap_krw == cap
    assert box.store.list_approvals(box.tenant)[0].cap_krw == cap


@pytest.mark.parametrize("cap", [
    D("50000.01"), D(0), D("-0.01"), D("0.0000001"), D("NaN"), D("sNaN"), D("Infinity"), D("-Infinity"),
    True, False, 2000, 2000.0, "2000", None], ids=repr)
def test_amount_outside_the_limit_or_of_another_type_is_refused(box, cap):
    with pytest.raises(ValueError):
        issue(box.store, box.tenant, cap=cap)
    assert _row_count(box, box.tenant) == 0


def test_secret_in_a_reason_is_refused_and_not_repeated_in_the_error(box):
    issued = issue(box.store, box.tenant)
    for call in (lambda: issue(box.store, box.tenant, month="2027-01", reason=f"key {SECRET}"),
                 lambda: box.store.revoke_approval(box.tenant, issued.approval_id, actor=OWNER, reason=SECRET, now=NOW)):
        with pytest.raises(ValueError) as refused:
            call()
        assert SECRET not in str(refused.value)
    assert _row_count(box, box.tenant) == 1


def test_records_are_the_same_when_read_back(box):
    first = revoke(box.store, box.tenant, issue(box.store, box.tenant, reason="  12월 정리  ").approval_id)
    second = issue(box.store, box.tenant, now=NOW + 2 * HOUR)
    assert first.reason == "12월 정리"
    assert box.store.list_approvals(box.tenant) == (first, second)


def test_postgres_store_does_not_connect_when_it_is_made(no_database):  # noqa: F811
    PostgresMonthlyApprovalStore(SimpleNamespace())
    _build_inbox_app(metabolism_mode="propose")
    assert no_database == []


def test_049_again_keeps_rows_and_the_app_role_cannot_change_them(pg_base):  # noqa: F811
    _ensure_049_applied(pg_base)
    store, tenant = PostgresMonthlyApprovalStore(pg_base.repo), _fresh_tenant("edge7a-again")
    issued = issue(store, tenant)
    apply_migrations(pg_base.admin_url, pg_base.dsn, MIGRATION_049_NAME, MIGRATION_049_NAME)
    with psycopg.connect(pg_base.dsn, autocommit=True) as app:
        app.execute("SELECT set_config('app.tenant_id', %s, false)", (tenant,))
        for statement in (f"UPDATE public.{TABLE_NAME} SET cap_krw = 50000", f"DELETE FROM public.{TABLE_NAME}",
                          f"TRUNCATE public.{TABLE_NAME}"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                app.execute(statement)
        with pytest.raises(psycopg.errors.UniqueViolation):  # not a second time, also not past the store
            app.execute(f"INSERT INTO public.{TABLE_NAME} SELECT * FROM public.{TABLE_NAME}")
    assert store.list_approvals(tenant) == (issued,)


@pytest.mark.parametrize("headers", [
    [("Referer", URL.replace("https:", "http:") + "/metabolism")],
    [("Referer", URL + ".evil.example/")],
    [("Referer", "")],
    [("Origin", URL), ("Origin", URL)],
    [("Referer", URL + "/a"), ("Referer", URL + "/b")],
    [("Origin", URL), ("Referer", URL + "/a"), ("Referer", URL + "/b")],
], ids=["other scheme", "longer host", "empty", "origin twice", "referer twice", "origin and referer twice"])
def test_http_refuses_a_doubtful_origin_before_anything_is_written(web, headers):
    issued = issue(web.store, web.tenant)
    session = ("Authorization", f"Bearer {web.auth.open_manage_session(OWNER).session}")
    for path in (APPROVALS_PATH, _revoke_path(issued.approval_id)):
        assert web.client.post(path, json={"reason": "forged"}, headers=[session, *headers]).status_code == 403
    assert web.store.list_approvals(web.tenant) == (issued,)


def test_http_accepts_amounts_at_the_limit_and_refuses_those_beyond(web):
    for month, cap in (("2028-01", 0.01), ("2028-02", 30000), ("2028-03", 50000), ("2028-04", "1234.5")):
        answer = web.send("POST", APPROVALS_PATH, body={"month_kst": month, "cap_krw": cap, "reason": "limit"})
        assert (answer.status_code, D(answer.json()["cap_krw"])) == (200, D(str(cap)))
    session = {"Authorization": f"Bearer {web.auth.open_manage_session(OWNER).session}", "Content-Type": "application/json"}
    for cap in ("50000.01", "0.0000001", "NaN", "Infinity", "-Infinity", "1e999", "true", "null"):
        body = f'{{"month_kst": "2028-05", "reason": "limit", "cap_krw": {cap}}}'
        assert web.client.post(APPROVALS_PATH, content=body, headers=session).status_code == 422, cap
    assert len(web.store.list_approvals(web.tenant)) == 4


def test_http_refusals_name_the_reason_but_not_the_secret(web):
    refused = web.send("POST", APPROVALS_PATH, body={"reason": SECRET})
    assert refused.status_code == 422 and SECRET not in refused.text
    issued = web.send("POST", APPROVALS_PATH, body={"reason": "first"}).json()
    again = web.send("POST", APPROVALS_PATH, body={"reason": "second"})
    assert (again.status_code, again.json()["reasons"]) == (409, ["monthly_approval_already_active"])
    path = _revoke_path(issued["approval_id"])
    assert web.send("POST", path, body={"reason": "stop"}).status_code == 200
    again = web.send("POST", path, body={"reason": "stop"})
    assert (again.status_code, again.json()["reasons"]) == (409, ["monthly_approval_already_revoked"])


@pytest.mark.parametrize("query", [
    "month_kst=", "month_kst=2026-12%0A", "month_kst=2026-12&month_kst=2027-01", "month=2026-12"])
def test_http_list_refuses_a_filter_it_would_not_apply(web, query):
    assert web.send("GET", f"{APPROVALS_PATH}?{query}").status_code == 422


@pytest.mark.parametrize("approval_id", ["%00", "%ED%95%9C%EA%B8%80", "%20", "x" * 3000])
def test_http_revoking_an_id_that_cannot_exist_is_not_found(pg_base, approval_id):  # noqa: F811
    _ensure_049_applied(pg_base)
    inbox = _build_inbox_app(pg_base.dsn, _fresh_tenant("edge7a-id"), metabolism_mode="propose")
    try:
        assert inbox.send("POST", _revoke_path(approval_id), body={"reason": "stop"}).status_code == 404
    finally:
        inbox.app.state.repo.close()
