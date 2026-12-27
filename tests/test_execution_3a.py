"""Jira 대조와 관리 대상 완료의 복구(tasks/reconcile.py) 계약.

Jira는 HTTP 경계에서만 흉내 낸다. 서비스, 러너, 게이트, 원장은 실제 것이고 PostgreSQL은 비특권 앱 롤로 쓴다(tests/cycle_pg.py).
프로세스가 죽는 상황은 Exception이 아닌 Killed로 만든다. 그래야 Task Hub가 지역 단계를 커밋하지 않고 트랜잭션이 되돌려진다.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace
from datetime import timedelta
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4, uuid5

import httpx
import pytest
from cycle_pg import cycle_dsn  # noqa: F401 - fixture다
from psycopg import errors
from test_execution_1d import OTHER_SHA, SHA, race, session
from test_execution_2c import Env, _add_pending_node, _expire_lease, _move_head
from test_execution_2e import answer, bound, enforcing, finish, step, work
from test_task_hub import FakeJiraTracker

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.tasks import InMemoryTaskStateStore, JiraClient, PostgresTaskStateStore, TaskHubService
from knowgate.tasks import reconcile as rc
from knowgate.tasks.completion import CompletionRefused
from knowgate.tasks.cycle_types import ClaimRef
from knowgate.tasks.execution_store import PostgresExecutionStore
from knowgate.tasks.jira_client import MAX_COMMENTS, JiraCommentsIncomplete
from knowgate.tasks.models import ClaimTaskInput, CompleteTaskInput, CreateTaskInput, FollowupSpec, HandoffTaskInput
from knowgate.tasks.reconcile import ReconcileReason as R
from knowgate.tasks.runner import ExecutionRunner, PlanBinding

O = rc.ReconcileOutcome
STATUSES = {"할 일": "new", "진행 중": "indeterminate", "완료": "done", "보류": "indeterminate"}
MARKER = "[TaskHub Receipt "


class Killed(BaseException):
    """그 순간 프로세스가 죽은 것."""


class Jira:
    """HTTP로만 말하는 Jira 대역. `hooks`는 쓰기가 반영되기 전이나 후에 한 번 불린다. 예외를 던지면 응답이 사라진 것이다."""

    def __init__(self) -> None:
        self.issues: dict[str, dict[str, Any]] = {}
        self.moved: dict[str, str] = {}
        self.writes: Counter[str] = Counter()
        self.hooks: dict[str, Callable[[], Any]] = {}
        self.page: Callable[[dict[str, Any]], Any] = lambda page: page
        self.hidden = self.down = False
        self.client = JiraClient("https://jira.invalid", "fixture", "fixture", client=httpx.Client(transport=httpx.MockTransport(self.route)))

    def text(self, key: str) -> list[str]:
        return [comment.body for comment in self.client.read_comments(key)]

    def say(self, key: str, body: dict[str, Any] | str) -> dict[str, Any]:
        issue = self.issues[key]
        if isinstance(body, str):
            body = {"type": "doc", "version": 1, "content": [{"type": "paragraph", "content": [{"type": "text", "text": body}]}]}
        issue["comments"].append({"id": str(9000 + sum(len(i["comments"]) for i in self.issues.values())), "body": body, "created": "2026-01-01"})
        issue["version"] += 1
        return issue["comments"][-1]

    def write(self, kind: str, apply: Callable[[], Any]) -> httpx.Response:
        for moment in ("before", "after"):
            if moment == "after":
                self.writes[kind] += 1
                apply()
            hook = self.hooks.pop(f"{moment}_{kind}", None)
            if hook is not None and (answered := hook()) is not None:
                return answered
        return httpx.Response(204)

    def raw(self, key: str) -> dict[str, Any]:
        issue = self.issues[key]
        category = issue.get("category", STATUSES.get(issue["status"]))
        status = {"name": issue["status"]} | ({"statusCategory": {"key": category}} if category else {})
        return {"id": issue["id"], "key": key, "fields": {
            **issue["fields"], "status": status, "updated": str(issue["version"]), "comment": {"comments": issue["comments"]},
        }}

    def route(self, request: httpx.Request) -> httpx.Response:
        path, data = request.url.path.removeprefix("/rest/api/3"), json.loads(request.content or b"{}")
        if self.down:
            raise httpx.ConnectTimeout("down")
        if path == "/search/jql":
            label = re.search(r'labels = "([^"]+)"', data["jql"]).group(1)
            found = [] if self.hidden else [self.raw(key) for key, i in self.issues.items() if label in i["fields"].get("labels", [])]
            return httpx.Response(200, json={"issues": found})
        if path == "/issue":
            key = f"{data['fields']['project']['key']}-{len(self.issues) + 1}"
            made = {"id": str(100 + len(self.issues)), "status": "할 일", "fields": data["fields"], "comments": [], "version": 1}
            answered = self.write("create", lambda: self.issues.update({key: made}))
            return httpx.Response(201, json={"key": key}) if answered.status_code == 204 else answered
        name, _, rest = path.removeprefix("/issue/").partition("/")
        key = next((k for k, i in self.issues.items() if i["id"] == name), self.moved.get(name, name))
        if key not in self.issues:
            return httpx.Response(404, json={})
        issue = self.issues[key]
        if not rest:
            return httpx.Response(200, json=self.raw(key))
        if rest == "comment" and request.method == "GET":
            start, size = (int(request.url.params[name]) for name in ("startAt", "maxResults"))
            page = {"startAt": start, "total": len(issue["comments"]), "comments": issue["comments"][start:start + size]}
            return httpx.Response(200, json=self.page(page))
        if rest == "comment":
            kind = "comment" if MARKER in str(data) else "claim_comment"
            return self.write(kind, lambda: self.say(key, data["body"]))
        assert rest == "transitions"
        if request.method == "GET":
            return httpx.Response(200, json={"transitions": [{"id": str(n), "name": s, "to": {"name": s}} for n, s in enumerate(STATUSES)]})
        target = list(STATUSES)[int(data["transition"]["id"])]
        return self.write("move" if target == "완료" else "other_move", lambda: issue.update(status=target, version=issue["version"] + 1))


class Guard:
    """호출을 적고, 시킨 순번에 시킨 일을 하는 가드. 트랜잭션 안의 진짜 커서를 받는지도 확인한다."""

    def __init__(self, *acts: Any) -> None:
        self.acts, self.calls = list(acts), 0

    def check(self, cur: Any, claim: Any, run_or_none: Any, *, operation: str) -> None:
        assert run_or_none is None and operation == "finish" and cur.execute("SELECT 1 AS n").fetchone()["n"] == 1
        self.calls += 1
        act = self.acts.pop(0) if self.acts else None
        if isinstance(act, BaseException):
            raise act
        if act is not None:
            act()


@dataclass
class Cycle:
    env: Env
    jira: Jira
    plan: PlanBinding
    runner: ExecutionRunner
    claim: ClaimRef
    params: CompleteTaskInput
    repos: list[Any] = field(default_factory=list)

    @property
    def key(self) -> str:
        return self.env.key

    def resume(self, *acts: Any, **changes: Any) -> rc.ReconcileResult:
        given = {"hub": self.env.hub, "principal": self.env.owner, "claim": self.claim, "binding": self.plan,
                 "params": self.params, "guard": Guard(*acts)} | changes
        return rc.resume_completion(**given)

    def inspect(self) -> rc.ReconcileResult:
        """읽기 전용이다. 원장, 영수증, 선점, Jira 어느 것도 바뀌지 않아야 한다."""
        before = self.kept()
        found = rc.inspect_jira(self.env.hub, self.env.owner, self.claim, self.plan)
        assert self.kept() == before
        return found

    def rows(self, sql: str) -> list[dict[str, Any]]:
        with session(self.env.dsn, self.env.tenant) as conn:
            return conn.execute(sql).fetchall()

    def intents(self) -> dict[str, dict[str, Any]]:
        return {row["phase"]: row for row in self.rows("SELECT * FROM public.task_execution_jira_intents")}

    def receipts(self) -> dict[UUID, dict[str, Any]]:
        return {row["request_id"]: row for row in self.rows("SELECT * FROM public.task_hub_create_requests")}

    def kept(self) -> tuple[Any, ...]:
        effects = self.rows("SELECT * FROM public.task_execution_effects")
        return self.intents(), self.receipts(), self.rows("SELECT * FROM public.task_hub_state"), effects, self.sent(), json.dumps(self.jira.issues)

    def sent(self) -> tuple[int, int]:
        return self.jira.writes["move"], self.jira.writes["comment"]

    @property
    def request_id(self) -> UUID:
        return next(iter(self.intents().values()))["request_id"]

    def lose_pass(self) -> None:
        """이동 뒤 커밋 전에 죽어 통과 영수증이 되돌려진 것과 같은 상태."""
        self.env.sql("DELETE FROM public.task_hub_create_requests WHERE request_id = %s", uuid5(self.request_id, "completion-gate"))

    def restarted(self) -> Cycle:
        """다른 프로세스. 같은 계획과 입력으로 저장소, 서비스, 러너를 새로 만든다."""
        repo = PostgresKnowledgeRepository(self.env.dsn, pool_max_size=1, pool_timeout=10)
        self.repos.append(repo)
        env = replace(self.env, hub=TaskHubService(self.jira.client, PostgresTaskStateStore(repo)), ledger=PostgresExecutionStore(repo))
        runner = enforcing(env)
        runner.register(self.plan)
        return replace(self, env=env, runner=runner)

    def held(self, reason: R, *acts: Any, outcome: Any = O.NEEDS_REVIEW, **changes: Any) -> None:
        """끝내지 못하고, Jira 쓰기도 완료 기록도 늘지 않는다."""
        before = self.sent()
        result = self.resume(*acts, **changes)
        assert (result.outcome, result.reason, result.task) == (outcome, reason, None)
        assert self.sent() == before and all(row["completion"] is None for row in self.rows("SELECT * FROM public.task_hub_state"))

    def completed(self, result: rc.ReconcileResult, sent: tuple[int, int] = (1, 1)) -> None:
        assert (result.outcome, result.reason) == (O.CONSISTENT, R.COMPLETED), result
        assert result.task["completed"] and result.task["completion"]["asserted_by"] == "trusted_evidence"
        assert self.sent() == sent and sum(MARKER in body for body in self.jira.text(self.key)) == 1
        receipts, intents = self.receipts(), self.intents()
        assert set(intents) >= {"comment"} and receipts[self.request_id]["issue_key"] == self.key
        assert receipts[self.request_id]["jira_context"]["comment_digest"] == intents["comment"]["comment_digest"]
        state = self.env.hub.state_store.get_state(self.env.tenant, self.key)
        assert state.lease_id is None and state.completion.asserted_by == "trusted_evidence"


@pytest.fixture
def make(cycle_dsn: str) -> Iterator[Callable[..., Cycle]]:  # noqa: F811
    repos: list[Any] = []

    def build(*, old_key: bool = False, ready: bool = True) -> Cycle:
        repo = PostgresKnowledgeRepository(cycle_dsn, pool_max_size=1, pool_timeout=10)
        repos.append(repo)
        jira = Jira()
        env = Env(TaskHubService(jira.client, PostgresTaskStateStore(repo)), jira.client, PostgresExecutionStore(repo), cycle_dsn)
        env.task()
        runner, plan = enforcing(env), bound(env, step("n1", "file_edit"), repo=f"org/{env.key.lower()}")
        if old_key:  # 옮겨지기 전의 키로 세운 계획
            plan = replace(plan, task_key=f"OLD-{uuid4().int % 10**8}")
            jira.moved[plan.task_key] = env.key
        runner.register(plan)
        if ready:
            finish(runner, plan, work(runner, plan, "n1"))
        claim = ClaimRef(env.tenant, env.key, env.owner.user_id, "fixture", "codex", env.claim["lease_id"])
        params = CompleteTaskInput(**env.claim, summary="Done\n\nchecked twice", artifacts=["docs/a.md"])
        return Cycle(env, jira, plan, runner, claim, params, repos)

    yield build
    for repo in repos:
        repo.close()


def lost() -> None:
    raise httpx.ReadTimeout("the answer was lost")


def kill() -> None:
    raise Killed


def test_cycle_pg_3a(make: Callable[..., Cycle]) -> None:
    """두 단계의 의도, 통과 영수증, 완료가 한 테넌트 안에 남고, 재시도는 아무것도 다시 쓰지 않는다."""
    cycle, other = make(), make()
    assert (cycle.inspect().outcome, cycle.inspect().reason) == (O.RESUME_MOVE, R.READY)
    seen: list[Any] = []
    cycle.jira.hooks["before_move"] = lambda: seen.append((cycle.intents(), cycle.receipts()))
    cycle.jira.hooks["before_comment"] = lambda: seen.append((cycle.intents(), cycle.receipts()))
    result = cycle.resume()
    cycle.completed(result)
    # 각 쓰기가 나가기 전에 그 단계의 의도가 이미 커밋돼 있다. 이동 중에는 통과가 아직 커밋되지 않았다.
    gate = uuid5(cycle.request_id, "completion-gate")
    assert [set(intents) for intents, _ in seen] == [{"move"}, {"move", "comment"}]
    assert [gate in receipts for _, receipts in seen] == [False, True] and cycle.request_id not in seen[1][1]
    intents = cycle.intents()
    assert (intents["move"]["expected_status"], intents["comment"]["expected_status"]) == ("진행 중", "완료")
    assert {(row["plan_digest"], row["policy_digest"]) for row in intents.values()} == {
        (cycle.rows("SELECT depends_on[1] AS d FROM public.task_execution_nodes WHERE node_id = '@plan'")[0]["d"], cycle.runner.policy_digest)}

    kept = cycle.kept()
    replay = cycle.restarted().resume()  # 마지막 커밋 뒤 응답만 잃었다
    assert replay.task["replayed"] and replay.task["completion"] == result.task["completion"] and cycle.kept() == kept
    cycle.completed(replay)
    assert (cycle.inspect().outcome, cycle.inspect().reason) == (O.CONSISTENT, R.COMPLETED)
    assert cycle.resume(params=cycle.params.model_copy(update={"summary": "Other"})).reason is R.INPUTS_MISMATCH
    assert cycle.kept() == kept

    assert other.intents() == {} == other.receipts() and other.sent() == (0, 0)
    mixed = replace(cycle.claim, tenant_id=other.env.tenant)
    assert cycle.resume(claim=mixed).reason is R.INPUTS_MISMATCH and other.intents() == {}
    # 다른 테넌트의 주체는 이 작업을 보지 못한다
    assert rc.inspect_jira(cycle.env.hub, other.env.owner, mixed, replace(cycle.plan, tenant_id=other.env.tenant)).reason is R.NOT_ENROLLED


# 죽었다 다시 시작하기


def test_killed_after_the_move_was_reserved_is_never_sent_again(make: Callable[..., Cycle]) -> None:
    cycle = make()
    with pytest.raises(Killed):
        cycle.resume(None, None, Killed())  # 예약의 앞과 뒤, 그다음이 보내기 직전이다
    assert set(cycle.intents()) == {"move"} and cycle.receipts() == {} and cycle.sent() == (0, 0)
    again = cycle.restarted()
    assert again.inspect().reason is R.MOVE_UNCONFIRMED
    again.held(R.MOVE_UNCONFIRMED)
    again.held(R.INTENT_MISMATCH, params=again.params.model_copy(update={"summary": "Other"}))
    with pytest.raises(CompletionRefused, match="managed completion under way"):  # 일반 완료로도 다시 보내지 못한다
        again.env.hub.complete_task(again.env.owner, again.params)
    assert again.sent() == (0, 0) and again.receipts() == {}


@pytest.mark.parametrize("node", ["intact", "evidence_lost"])
def test_killed_after_the_transition_needs_a_fresh_pass_and_moves_once(make: Callable[..., Cycle], node: str) -> None:
    cycle = make()
    cycle.jira.hooks["after_move"] = kill
    with pytest.raises(Killed):
        cycle.resume()
    assert cycle.sent() == (1, 0) and cycle.receipts() == {}  # 통과는 이동과 함께 되돌려졌다
    again = cycle.restarted()
    assert (again.inspect().outcome, again.inspect().reason) == (O.RESUME_COMMENT, R.COMMENT_MISSING)
    if node == "evidence_lost":  # 의도는 통과를 대신하지 못한다
        again.env.sql(_move_head(again.key))
        again.held(R.GATE_REFUSED)
        assert set(again.intents()) == {"move"} and again.receipts() == {}
        again.env.sql(f"UPDATE public.task_execution_nodes SET head_sha = '{SHA}' WHERE node_id = 'n1'")
    again.completed(again.resume())


@pytest.mark.parametrize("lost_pass", [False, True])
def test_killed_after_the_comment_is_repaired_without_posting(make: Callable[..., Cycle], lost_pass: bool) -> None:
    cycle = make()
    cycle.jira.hooks["after_comment"] = kill
    with pytest.raises(Killed):
        cycle.resume()
    assert cycle.sent() == (1, 1) and cycle.request_id not in cycle.receipts()  # 032 예약은 되돌려졌고 041만 남았다
    for number in range(120):  # get_issue가 보여 주는 열 개 밖으로 밀려난다
        cycle.jira.say(cycle.key, f"later {number}")
    if lost_pass:
        cycle.lose_pass()
    else:
        cycle.env.sql(_expire_lease(cycle.key))  # 저장된 통과는 노드 상태를 다시 묻지 않는다
        cycle.env.sql(_move_head(cycle.key))
    again = cycle.restarted()
    assert (again.inspect().outcome, again.inspect().reason) == (O.RECOVER_RECEIPT, R.COMMENT_CONFIRMED)
    again.completed(again.resume())


def test_a_repair_with_other_evidence_does_not_match_the_posted_body(make: Callable[..., Cycle]) -> None:
    cycle = make()
    cycle.jira.hooks["after_comment"] = kill
    with pytest.raises(Killed):
        cycle.resume()
    cycle.lose_pass()
    node = cycle.env.ledger.get_node(cycle.env.tenant, cycle.key, "n1")
    first = cycle.rows("SELECT * FROM public.task_execution_evidence")[0]
    cycle.env.verify(node, run_id="run-2", base_sha=OTHER_SHA, contract_digest=first["contract_digest"], policy_digest=first["policy_digest"])
    cycle.held(R.BODY_MISMATCH)
    assert cycle.request_id not in cycle.receipts() and uuid5(cycle.request_id, "completion-gate") not in cycle.receipts()


@pytest.mark.parametrize("phase", ["move", "comment"])
def test_lost_answers_are_settled_by_reading_jira(make: Callable[..., Cycle], phase: str) -> None:
    cycle = make()
    cycle.jira.hooks[f"after_{phase}"] = lost
    cycle.completed(cycle.resume())


@pytest.mark.parametrize(("phase", "reason", "sent"), [("move", R.MOVE_UNCONFIRMED, (0, 0)), ("comment", R.COMMENT_UNCONFIRMED, (1, 0))])
def test_a_request_that_may_have_been_lost_on_the_way_is_held(make: Callable[..., Cycle], phase: str, reason: R, sent: Any) -> None:
    cycle = make()
    cycle.jira.hooks[f"before_{phase}"] = lost
    for run in (cycle, cycle, cycle.restarted()):
        result = run.resume()
        assert (result.outcome, result.reason) == (O.NEEDS_REVIEW, reason) and run.sent() == sent
    assert cycle.inspect().reason is reason
    if phase == "comment":
        assert cycle.receipts()[cycle.request_id]["issue_key"] is None


@pytest.mark.parametrize(("phase", "reason", "sent"), [("move", R.MOVE_REJECTED, (0, 0)), ("comment", R.COMMENT_REJECTED, (1, 0))])
def test_a_rejected_write_drops_the_pass_but_not_the_reservation(make: Callable[..., Cycle], phase: str, reason: R, sent: Any) -> None:
    cycle = make()
    cycle.jira.hooks[f"before_{phase}"] = lambda: httpx.Response(400, json={"errorMessages": ["no"]})
    result = cycle.resume()
    assert (result.outcome, result.reason) == (O.NEEDS_REVIEW, reason) and cycle.sent() == sent
    assert cycle.receipts() == {} and phase in cycle.intents()
    assert cycle.resume().outcome is O.NEEDS_REVIEW and cycle.sent() == sent

    # 새 선점은 새 완료다. 이슈를 다시 진행 중으로 옮기고, 옛 선점으로는 더 끝낼 수 없다.
    cycle.env.sql("UPDATE public.task_hub_state SET lease_until = clock_timestamp() - interval '1 second'")
    cycle.held(R.CLAIM_LOST)
    lease = uuid4()
    cycle.env.hub.claim_task(cycle.env.owner, ClaimTaskInput(task_key=cycle.key, device="fixture", agent="codex", lease_id=lease))
    fresh = replace(cycle, claim=replace(cycle.claim, hub_lease_id=lease), params=cycle.params.model_copy(update={"lease_id": lease}))
    cycle.held(R.CLAIM_LOST)
    assert fresh.resume().reason is R.COMPLETED and fresh.sent() == (sent[0] + 1, 1)


# 댓글과 상태


def reserved_comment(make: Callable[..., Cycle]) -> tuple[Cycle, dict[str, Any]]:
    cycle = make()
    cycle.jira.hooks["after_comment"] = kill
    with pytest.raises(Killed):
        cycle.resume()
    return cycle, cycle.jira.issues[cycle.key]


def _duplicate(cycle: Cycle, issue: dict[str, Any]) -> None:
    cycle.jira.say(cycle.key, issue["comments"][-1]["body"])


def _edit(cycle: Cycle, issue: dict[str, Any]) -> None:
    issue["comments"][-1]["body"]["content"][2]["content"][0]["text"] += "!"


def _overlong(cycle: Cycle, issue: dict[str, Any]) -> None:
    cycle.jira.page = lambda page: page | {"total": MAX_COMMENTS + 1}


@pytest.mark.parametrize(("change", "reason"), [
    (_duplicate, R.COMMENT_DUPLICATED), (_edit, R.COMMENT_EDITED), (_overlong, R.COMMENTS_INCOMPLETE),
    (lambda cycle, issue: issue["comments"].pop(), R.COMMENT_UNCONFIRMED),
    (lambda cycle, issue: issue.update(status="보류"), R.STATUS_CHANGED),
    (lambda cycle, issue: issue.update(status="Released", category="done"), R.STATUS_CHANGED),
    (lambda cycle, issue: issue.update(category="indeterminate"), R.STATUS_UNKNOWN),  # 이름은 '완료'다
    (lambda cycle, issue: issue.update(category=None), R.STATUS_UNKNOWN),
    (lambda cycle, issue: cycle.jira.moved.update({cycle.key: "NEW-1"}) or cycle.jira.issues.update({"NEW-1": cycle.jira.issues.pop(cycle.key)}), R.MOVED_KEY),
    (lambda cycle, issue: cycle.jira.issues.clear(), R.ISSUE_MISSING),
])
def test_a_reserved_comment_is_repaired_only_from_one_intact_copy(make: Callable[..., Cycle], change: Callable[..., Any], reason: R) -> None:
    cycle, issue = reserved_comment(make)
    change(cycle, issue)
    assert cycle.inspect().reason is reason
    cycle.held(reason)


def test_blank_paragraphs_do_not_change_the_comment_and_an_outage_is_not_an_answer(make: Callable[..., Cycle]) -> None:
    cycle, issue = reserved_comment(make)
    issue["comments"][-1]["body"]["content"].insert(1, {"type": "paragraph", "content": []})
    cycle.jira.down = True
    assert (cycle.inspect().outcome, cycle.inspect().reason) == (O.UNAVAILABLE, R.JIRA_UNAVAILABLE)
    cycle.held(R.JIRA_UNAVAILABLE, outcome=O.UNAVAILABLE)
    cycle.jira.down = False
    cycle.completed(cycle.resume())


def test_another_receipt_for_the_same_comment_is_a_mismatch(make: Callable[..., Cycle]) -> None:
    cycle, _ = reserved_comment(make)
    context = json.dumps({"status": "완료", "followups": [], "comment_digest": "f" * 64})
    cycle.env.sql(
        """INSERT INTO public.task_hub_create_requests (tenant_id, user_id, request_id, fingerprint, jira_context)
           SELECT tenant_id, user_id, request_id, fingerprint, %s::jsonb FROM public.task_execution_jira_intents WHERE phase = 'comment'""", context)
    cycle.held(R.INTENT_MISMATCH)


def _pages(change: Callable[[dict[str, Any]], Any]) -> Jira:
    jira = Jira()
    jira.client.create_issue(project_key="PAGE", summary="Work")
    for number in range(250):
        jira.say("PAGE-1", f"c{number}")
    jira.page = change
    return jira


def test_comment_pages_are_read_to_the_end_or_not_at_all() -> None:
    assert _pages(lambda page: page).text("PAGE-1") == [f"c{number}" for number in range(250)]

    def grows(page: dict[str, Any]) -> dict[str, Any]:
        jira.issues["PAGE-1"]["version"] += 1
        return page

    for change in (
        lambda page: page | {"comments": page["comments"][:-1] if page["startAt"] < 200 else []},  # 빠진 댓글
        lambda page: page | {"total": 250 + page["startAt"]}, lambda page: page | {"startAt": 0}, lambda page: page | {"total": True},
        lambda page: page | {"comments": page["comments"][:1] * 2}, lambda page: page | {"comments": [{"body": "no id"}]},
        lambda page: page | {"total": MAX_COMMENTS + 1}, lambda page: {}, lambda page: [], grows,
    ):
        jira = _pages(change)
        with pytest.raises(JiraCommentsIncomplete):
            jira.client.read_comments("PAGE-1")
    jira = _pages(lambda page: page)
    jira.moved["OLD-1"] = "PAGE-1"
    with pytest.raises(JiraCommentsIncomplete, match="identify"):
        jira.client.read_comments("OLD-1")


# 입력, 선점, 원장


def test_only_the_original_typed_request_is_accepted(make: Callable[..., Cycle]) -> None:
    cycle = make()
    p, c = cycle.params, cycle.claim
    for changes in (
        {"force": True}, {"followups": [FollowupSpec(title="Next")]}, {"device": "other"}, {"agent": "other"}, {"lease_id": uuid4()},
    ):
        cycle.held(R.INPUTS_MISMATCH, params=p.model_copy(update=changes))
    cycle.held(R.INPUTS_MISMATCH, claim=replace(c, user_id="someone-else"))
    cycle.held(R.CLAIM_LOST, claim=replace(c, device="other"), params=p.model_copy(update={"device": "other"}))
    cycle.held(R.PLAN_MISMATCH, binding=replace(cycle.plan, labels=("area:infra",)))
    cycle.held(R.NOT_ENROLLED, hub=TaskHubService(cycle.jira.client, cycle.env.hub.state_store))  # 정책을 모르는 게이트
    for bad in ({"guard": None}, {"guard": SimpleNamespace()}, {"params": p.model_dump()}, {"claim": None}, {"binding": object()}, {"hub": object()}):
        with pytest.raises(TypeError):
            cycle.resume(**bad)
    cycle.held(R.LEDGER_UNAVAILABLE, outcome=O.UNAVAILABLE, hub=TaskHubService(cycle.jira.client, InMemoryTaskStateStore()))
    assert cycle.intents() == {}
    cycle.completed(cycle.resume())


def test_a_refusal_before_the_send_does_not_use_the_reservation_up(make: Callable[..., Cycle]) -> None:
    cycle = make(ready=False)
    assert (cycle.inspect().outcome, cycle.inspect().reason) == (O.CONSISTENT, R.IN_PROGRESS)
    cycle.held(R.NODES_UNFINISHED)
    grant = work(cycle.runner, cycle.plan, "n1")
    cycle.held(R.NODES_UNFINISHED)  # 독립 검증을 통과했어도 아직 도는 노드다
    finish(cycle.runner, cycle.plan, grant)
    cycle.held(R.GUARD_REFUSED, RuntimeError("stopped"))
    assert cycle.intents() == {} == cycle.receipts()  # 통과도 의도도 남지 않는다
    cycle.completed(cycle.resume())


def test_faults_effects_and_a_changed_policy_hold_the_completion(make: Callable[..., Cycle]) -> None:
    cycle = make()
    fault = """INSERT INTO public.task_execution_faults (tenant_id, task_key, node_id, seq, attempt, lease_id, user_id, plan_digest, severity, code)
               SELECT tenant_id, task_key, node_id, %s, %s, lease_id, 'u', repeat('a', 64), %s, %s FROM public.task_execution_nodes WHERE node_id = 'n1'"""
    effect = """INSERT INTO public.task_execution_effects (tenant_id, effect_key, task_key, node_id, action, target, target_version, intent_digest, lease_id)
                SELECT tenant_id, 'pending', task_key, node_id, 'deploy', 't', 'v', 'd', lease_id FROM public.task_execution_nodes WHERE node_id = 'n1'"""
    pending = make()
    pending.env.sql(effect)
    assert pending.inspect().refs == ("pending",)
    pending.held(R.EFFECT_PENDING)
    for seq in (1, 2, 3):
        cycle.env.sql(fault, seq, seq, "P1", "timeout")
    assert cycle.inspect().reason is R.READY
    _on_next_read(cycle, lambda: cycle.env.sql(fault, 4, 4, "P1", "timeout"))  # 원장을 읽은 뒤에 생긴 정지도 잠금 안에서 본다
    cycle.held(R.STOPPED)
    assert cycle.intents() == {}
    changed, _ = reserved_comment(make)
    changed.runner.kill("deploy")
    changed.held(R.POLICY_CHANGED)


def test_jira_changed_by_someone_else(make: Callable[..., Cycle]) -> None:
    early = make(ready=False)
    early.jira.issues[early.key]["status"] = "완료"
    assert early.inspect().reason is R.DONE_EARLY
    waiting = make()
    waiting.jira.issues[waiting.key]["status"] = "할 일"
    waiting.held(R.NOT_IN_PROGRESS)
    between = make()
    between.held(R.STATUS_CHANGED, lambda: between.jira.issues[between.key].update(status="보류"))
    assert set(between.intents()) == {"move"}
    reopened = make()
    reopened.completed(reopened.resume())
    reopened.jira.issues[reopened.key]["status"] = "진행 중"
    kept = reopened.kept()
    assert (reopened.inspect().reason, reopened.resume().reason) == (R.REOPENED, R.REOPENED) and reopened.kept() == kept
    reopened.jira.issues[reopened.key]["status"] = "완료"
    reopened.env.sql("UPDATE public.task_hub_state SET worklog_attempt = clock_timestamp()")
    assert reopened.inspect().reason is R.WORKLOG_UNCONFIRMED


def test_the_worklog_is_written_once(make: Callable[..., Cycle], monkeypatch: pytest.MonkeyPatch) -> None:
    cycle = make()
    written: list[str] = []
    cycle.env.hub.knowledge_service = object()
    monkeypatch.setattr(cycle.env.hub, "_index_completed_worklog", lambda **given: written.append(given["issue"].key) or "doc-1")
    first, second = cycle.resume(), cycle.resume()
    assert written == [cycle.key] and first.task["knowledge_document_id"] == second.task["knowledge_document_id"] == "doc-1"
    assert cycle.resume(allowed_workspaces=[]).task["knowledge_document_id"] is None


# 옛 키


@pytest.mark.parametrize("lost_at", ["after_move", "after_comment"])
def test_a_plan_under_an_earlier_key_is_the_same_completion(make: Callable[..., Cycle], lost_at: str) -> None:
    cycle = make(old_key=True)
    cycle.jira.hooks[lost_at] = kill
    with pytest.raises(Killed):
        cycle.resume(params=cycle.params.model_copy(update={"task_key": cycle.plan.task_key}))
    request_id = cycle.request_id
    assert {row["task_key"] for row in cycle.intents().values()} == {cycle.plan.task_key}
    cycle.completed(cycle.restarted().resume())  # 이번에는 지금 키로 부른다
    assert cycle.request_id == request_id


@pytest.mark.parametrize("alias", [False, True])
def test_a_node_added_during_the_recovery_stops_it(make: Callable[..., Cycle], alias: bool) -> None:
    cycle = make()
    cycle.jira.hooks["after_move"] = kill
    with pytest.raises(Killed):
        cycle.resume()
    if alias:
        old = f"OLD-{uuid4().int % 10**8}"
        cycle.jira.moved[old] = cycle.key
        cycle.env.ledger.add_node(cycle.env.tenant, old, "n2", repo="org/old", write_paths=["b.py"])
    else:
        cycle.env.sql(_add_pending_node(cycle.key))
    cycle.held(R.GATE_REFUSED if alias else R.PLAN_MISMATCH)


@pytest.mark.parametrize("stage", ["after_move", "after_comment", "recover"])
def test_no_node_can_be_added_until_the_outer_commit(make: Callable[..., Cycle], stage: str, monkeypatch: pytest.MonkeyPatch) -> None:
    cycle = make()
    blocked: list[str] = []

    def add_a_node() -> None:
        with session(cycle.env.dsn, cycle.env.tenant) as conn, pytest.raises(errors.LockNotAvailable):
            conn.execute("SET lock_timeout = '200ms'")
            conn.execute(_add_pending_node(cycle.key))
        blocked.append(stage)

    if stage == "recover":
        cycle.jira.hooks["after_comment"] = kill
        with pytest.raises(Killed):
            cycle.resume()
        store, record = cycle.env.hub.state_store, cycle.env.hub.state_store.complete
        # 영수증을 확정한 savepoint가 끝난 뒤, 완료를 기록하는 순간에도 잠겨 있다
        monkeypatch.setattr(store, "complete", lambda **given: (record(**given), add_a_node())[0])
    else:
        cycle.jira.hooks[stage] = add_a_node
    cycle.completed(cycle.resume())
    assert blocked == [stage]
    cycle.env.sql(_add_pending_node(cycle.key))


# 동시 실행


@pytest.mark.parametrize("start", ["nothing", "moved", "commented"])
def test_two_reconcilers_send_each_write_once(make: Callable[..., Cycle], start: str) -> None:
    for _ in range(4):
        cycle = make()
        if start != "nothing":
            cycle.jira.hooks["after_move" if start == "moved" else "after_comment"] = kill
            with pytest.raises(Killed):
                cycle.resume()
        results = race(cycle.restarted().resume, cycle.restarted().resume)
        assert all(isinstance(result, rc.ReconcileResult) for result in results), results
        assert any(result.reason is R.COMPLETED for result in results), results
        cycle.completed(cycle.resume())


def test_a_takeover_between_the_phases_releases_nothing(make: Callable[..., Cycle]) -> None:
    cycle = make()
    lease = uuid4()

    def taken() -> None:
        cycle.env.sql("UPDATE public.task_hub_state SET lease_id = %s, claimed_by_agent = 'other', updated_at = clock_timestamp()", lease)

    _on_next_read(cycle, taken, when=cycle.intents)  # 예약이 커밋된 뒤, 보내기 전에
    cycle.held(R.GATE_REFUSED)  # 보내기 직전의 게이트가 선점을 다시 본다
    assert cycle.resume().reason is R.CLAIM_LOST
    state = cycle.env.hub.state_store.get_state(cycle.env.tenant, cycle.key)
    assert (state.lease_id, state.claimed_by_agent) == (lease, "other") and cycle.sent() == (0, 0)


def _on_next_read(cycle: Cycle, act: Callable[[], None], when: Callable[[], Any] = lambda: True) -> None:
    """`when`이 참이 된 뒤 처음으로 Jira에서 이슈를 읽을 때 한 번 끼어든다."""
    read, calls = cycle.jira.client.get_issue, []

    def get_issue(key: str) -> Any:
        if not calls and when():
            calls.append(act())
        return read(key)

    cycle.jira.client.get_issue = get_issue  # type: ignore[method-assign]


# 기존 경로는 그대로


def test_ordinary_tasks_and_simple_trackers_are_untouched(make: Callable[..., Cycle]) -> None:
    cycle = make()
    plain = replace(cycle.env, claim=None)
    plain.task()  # 같은 테넌트의, 원장에 노드가 없는 작업
    done = plain.hub.complete_task(plain.owner, CompleteTaskInput(**plain.claim, summary="Done"))
    assert done["completion"]["asserted_by"] == "caller" and plain.hub.complete_task(plain.owner, CompleteTaskInput(**plain.claim, summary="Done"))["replayed"]
    assert cycle.intents() == {} and not hasattr(FakeJiraTracker(), "read_comments")
    # 의도가 없으면 관리 대상 작업의 일반 완료도 전과 같고, 관리 경로는 그 기록을 그대로 돌려준다
    kept = cycle.env.hub.complete_task(cycle.env.owner, cycle.params)
    replay = cycle.resume()
    assert replay.task["replayed"] and replay.task["completion"] == kept["completion"] and cycle.intents() == {}
    simple, _ = reserved_comment(make)
    simple.jira.client = simple.env.hub.tracker = SimpleNamespace(get_issue=simple.jira.client.get_issue)
    simple.held(R.COMMENTS_INCOMPLETE)


# 인계와 생성 알림


@pytest.mark.parametrize("target", [None, "보류"])
def test_a_lost_handoff_is_finished_without_another_write(make: Callable[..., Cycle], target: str | None) -> None:
    cycle = make()
    hub, owner = cycle.env.hub, cycle.env.owner
    params = HandoffTaskInput(**cycle.env.claim, summary="Half done", next_step="Go on", target_status=target)
    resume = lambda **changes: rc.resume_handoff(hub, owner, cycle.claim, params.model_copy(update=changes))  # noqa: E731
    assert resume().reason is R.HANDOFF_UNCONFIRMED  # 예약된 댓글이 없으면 새로 쓰지 않는다
    assert resume(force=True).reason is R.INPUTS_MISMATCH
    cycle.jira.hooks["after_comment"] = lost
    with pytest.raises(ValueError):
        hub.handoff_task(owner, params)
    writes, issue = Counter(cycle.jira.writes), cycle.jira.issues[cycle.key]
    assert resume(summary="Other").reason is R.INPUTS_MISMATCH
    status, issue["status"] = issue["status"], "완료"
    assert resume().reason is R.STATUS_CHANGED
    issue["status"] = status
    body = issue["comments"].pop()
    assert resume().reason is R.COMMENT_UNCONFIRMED
    issue["comments"].append(body)
    assert hub.state_store.get_state(owner.tenant_id, cycle.key).lease_id == cycle.claim.hub_lease_id
    for _ in range(2):
        assert (resume().outcome, resume().reason) == (O.CONSISTENT, R.HANDED_OFF)
    assert cycle.jira.writes == writes and hub.state_store.get_state(owner.tenant_id, cycle.key).next_step == "Go on"


def followup(cycle: Cycle, **changes: Any) -> tuple[CreateTaskInput, rc.FollowupEffect]:
    """승인된 external_message 효과를 의도까지만 기록한다. 실제 생성은 테스트가 한다."""
    controller = make_controller(cycle)
    params = CreateTaskInput(project_key="NEXT", title="Look into it", area="infra", oversight="hitl", request_id=uuid4())
    payload = params.model_dump(mode="json")
    target = f"NEXT:{params.request_id}"
    token = cycle.runner.issue_decision(controller, "c1", target=target, head_sha=SHA, answer=answer(), ttl=timedelta(minutes=5))
    grant = work(cycle.runner, controller, "c1", tokens=[token])
    with pytest.raises(httpx.ReadTimeout):
        cycle.runner.perform_effect(controller, grant, target=target, payload=payload, base_sha=OTHER_SHA, token=token, call=lambda intent: lost())
    terms = {"task_key": controller.task_key, "node_id": "c1", "target": target, "target_version": SHA, "payload": payload, "decision_id": token.decision_id}
    return params, rc.FollowupEffect(**terms | changes)


def make_controller(cycle: Cycle) -> PlanBinding:
    plan = replace(bound(cycle.env, step("c1", "external_message"), repo="org/controller"), task_key="CTRL-1", effects={"c1": ("external_send",)})
    cycle.runner.register(plan)
    return plan


def test_a_followup_effect_is_confirmed_only_from_the_one_marked_issue(make: Callable[..., Cycle]) -> None:
    cycle = make()
    hub, owner, jira = cycle.env.hub, cycle.env.owner, cycle.jira
    params, effect = followup(cycle)
    confirm = lambda **changes: rc.confirm_followup(hub, owner, params, replace(effect, **changes))  # noqa: E731
    status = lambda: cycle.rows("SELECT status FROM public.task_execution_effects")[0]["status"]  # noqa: E731
    assert confirm().reason is R.CREATION_UNCONFIRMED and jira.writes["create"] == 1  # 예약조차 없었다. 만들지 않는다
    jira.hooks["after_create"] = lost
    with pytest.raises(ValueError):
        hub.create_task(owner, params)
    jira.hidden = True  # 검색이 늦게 따라온다: 0건
    assert confirm().reason is R.CREATION_UNCONFIRMED
    jira.hidden = False
    child = next(key for key in jira.issues if key.startswith("NEXT-"))
    jira.issues["NEXT-99"] = jira.issues[child] | {"id": "999"}  # 2건
    assert confirm().reason is R.CREATION_UNCONFIRMED
    del jira.issues["NEXT-99"]
    assert rc.confirm_followup(hub, owner, params.model_copy(update={"title": "Else"}), effect).reason is R.INPUTS_MISMATCH
    for wrong in ({"payload": {}}, {"decision_id": uuid4()}, {"target": "NEXT:x"}, {"target_version": OTHER_SHA}):
        assert confirm(**wrong).reason is R.EFFECT_MISMATCH and status() == "intended"
    jira.down = True
    assert confirm().outcome is O.UNAVAILABLE
    jira.down = False
    for _ in range(2):
        found = confirm()
        assert (found.outcome, found.reason, found.refs[1]) == (O.CONSISTENT, R.CONFIRMED, child)
    row = cycle.rows("SELECT * FROM public.task_execution_effects")[0]
    assert row["status"] == "confirmed" and row["receipt"] == {"request_id": str(params.request_id), "issue_key": child}
    assert jira.writes["create"] == 2 and cycle.rows("SELECT count(*) AS n FROM public.task_execution_decisions")[0]["n"] == 1


def test_another_request_cannot_confirm_the_original_followup(make: Callable[..., Cycle]) -> None:
    cycle = make()
    hub, owner = cycle.env.hub, cycle.env.owner
    params, effect = followup(cycle)
    for changes in ({"request_id": uuid4()}, {"request_id": uuid4(), "title": "Something else"}):
        other = params.model_copy(update=changes)
        hub.create_task(owner, other)  # 실제로 만들어진 다른 요청의 티켓
        for terms in (effect, replace(effect, payload=other.model_dump(mode="json")), replace(effect, target=f"NEXT:{other.request_id}")):
            assert rc.confirm_followup(hub, owner, other, terms).reason is R.EFFECT_MISMATCH
    [row] = cycle.rows("SELECT status, receipt FROM public.task_execution_effects")
    assert row == {"status": "intended", "receipt": None}
    hub.create_task(owner, params)
    assert rc.confirm_followup(hub, owner, params, effect).reason is R.CONFIRMED


def test_another_receipt_or_an_unused_decision_is_a_contradiction(make: Callable[..., Cycle]) -> None:
    cycle = make()
    params, effect = followup(cycle)
    cycle.env.hub.create_task(cycle.env.owner, params)
    key = cycle.rows("SELECT effect_key FROM public.task_execution_effects")[0]["effect_key"]
    cycle.env.ledger.confirm_effect(cycle.env.tenant, key, {"issue_key": "ELSE-1"})
    assert rc.confirm_followup(cycle.env.hub, cycle.env.owner, params, effect).reason is R.EFFECT_MISMATCH
    with pytest.raises(TypeError):
        rc.confirm_followup(cycle.env.hub, cycle.env.owner, params.model_copy(update={"request_id": None}), effect)
