"""실행 사이클의 죽음과 유실에서의 회복: 잃어버린 상태 이동, 잃어버린 댓글, 옛 키와 선점 교체의 경합.

원장과 Task Hub는 실제 PostgreSQL 16이고 Jira만 HTTP 경계의 대역이다(tests/cycle_harness.py). 죽음은 Exception이 아닌
Killed로 만들어 진행 중이던 트랜잭션이 실제로 되돌려진다. 재시작은 새 저장소, 서비스, 러너를 만드는 것이다.
4c의 세 고정 시험은 이름을 바꾸거나 매개변수를 달지 않는다.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from typing import Any
from uuid import uuid4

import pytest
from cycle_harness import BASE, HEAD, REPO, External, Process, Task, World, cycle_dsn, world  # noqa: F401 - fixture를 포함한다
from psycopg import errors
from test_execution_1d import race, session
from test_execution_2e import step
from test_execution_3a import MARKER, Killed, kill, lost

from knowgate.tasks.completion import CompletionRefused
from knowgate.tasks.cycle import CycleResult
from knowgate.tasks.cycle_types import CycleOutcome
from knowgate.tasks.jira_client import MAX_COMMENTS
from knowgate.tasks.models import ClaimTaskInput
from knowgate.tasks.store import TaskClaimConflict

COMPLETED, WAITING, HELD, STOPPED, REPLAYED = CycleOutcome  # 선언한 순서
ADD_NODE = "INSERT INTO public.task_execution_nodes (tenant_id, task_key, node_id, repo) VALUES (%s, %s, 'late', %s)"
PUSH = {"target": "org/app@wip", "payload": {"branch": "wip"}}


# 준비와 확인


def pushing(world: World, process: Process) -> Task:  # noqa: F811
    """외부 효과가 있는 노드 하나짜리 작업. 회복하면서 일도 효과도 되풀이하지 않는지 센다."""
    return world.task(process, (step("n1", "private_push"), PUSH | {"call": External()}), effects={"n1": ("private_remote",)})


def killed(world: World, moment: str) -> Task:  # noqa: F811
    """`moment`에 프로세스가 죽은 작업."""
    process = world.process()
    task = pushing(world, process)
    world.jira.hooks[moment] = kill
    with pytest.raises(Killed):
        process.run(task)
    return task


def called(task: Task, key: str) -> Task:
    """같은 요청을 다른 키로 부른 것."""
    return replace(task, extra=task.extra | {"completion": task.completion.model_copy(update={"task_key": key})})


def alias(world: World, task: Task) -> str:  # noqa: F811
    """이슈가 옮겨지기 전의 키. Jira는 지금 키의 이슈로 답한다."""
    old = f"OLD-{uuid4().int % 10**8}"
    world.jira.moved[old] = task.key
    return old


def sent(world: World) -> tuple[int, int]:  # noqa: F811
    return world.jira.writes["move"], world.jira.writes["comment"]


def intents(world: World, task: Task) -> dict[str, dict[str, Any]]:  # noqa: F811
    found = world.query("SELECT * FROM public.task_execution_jira_intents WHERE task_key = %s", task.key)
    return {f"{row['phase']}@{row['hub_lease_id']}": row for row in found}


def reserved(world: World, task: Task) -> set[str]:  # noqa: F811
    return {row["phase"] for row in intents(world, task).values() if row["hub_lease_id"] == task.claim.hub_lease_id}


def receipts(world: World) -> list[dict[str, Any]]:  # noqa: F811
    """통과 기록과 댓글 영수증. 테스트마다 테넌트가 달라 다른 테스트의 것은 보이지 않는다."""
    return world.query("SELECT * FROM public.task_hub_create_requests ORDER BY request_id")


def state(world: World, task: Task) -> dict[str, Any]:  # noqa: F811
    return world.query("SELECT * FROM public.task_hub_state WHERE task_key = %s", task.key)[0]


def kept(world: World, task: Task) -> tuple[Any, ...]:  # noqa: F811
    """멈춘 호출이 바꾸면 안 되는 것 모두."""
    return world.ledger(), intents(world, task), len(task.steps["n1"].grants), len(task.nodes["n1"].call.sent)  # type: ignore[union-attr]


def held(world: World, task: Task, *reasons: str, process: Process | None = None) -> None:  # noqa: F811
    """끝내지 못하고 멈춘다. 원장, 영수증, 선점, Jira 어느 것도 바뀌지 않는다."""
    before = kept(world, task)
    result = (process or world.process()).run(task)
    assert (result.status, result.reason in reasons, result.task) == (HELD, True, None), result
    assert kept(world, task) == before
    assert state(world, task)["completion"] is None


def finished(world: World, task: Task, result: CycleResult, writes: tuple[int, int] = (1, 1)) -> None:  # noqa: F811
    """한 번의 완료. 일과 효과는 한 번뿐이고, 표시가 있는 댓글은 하나이며, 다시 부르면 아무것도 쓰지 않는다."""
    assert result.status in (COMPLETED, REPLAYED), result
    assert result.task["completion"]["asserted_by"] == "trusted_evidence" and sent(world) == writes
    assert (len(task.steps["n1"].grants), len(task.nodes["n1"].call.sent), world.nodes(task.key)) == (1, 1, {"n1": ("done", 1)})  # type: ignore[union-attr]
    assert len([body for body in world.jira.text(task.key) if body.startswith("[TaskHub Completed]") and MARKER in body]) == 1
    assert world.jira.issues[task.key]["status"] == "완료" and reserved(world, task) >= {"comment"}
    now = state(world, task)
    [proof] = world.rows("evidence", task.key)
    assert now["lease_id"] is None and now["completion"]["verification"]["evidence_digests"] == [proof["evidence_digest"]]
    before = kept(world, task)
    assert world.process().run(task).status is REPLAYED and kept(world, task) == before


def set_head(world: World, task: Task, head: str) -> None:  # noqa: F811
    world.query("UPDATE public.task_execution_nodes SET head_sha = %s WHERE task_key = %s AND node_id = 'n1'", head, task.key)


# 4J


def test_lost_transition(world: World) -> None:  # noqa: F811
    """Jira는 이동을 받아들였는데 이쪽은 되돌려졌다. 다시 시작해 범주를 대조하고 증거를 새로 확인하며, 다시 옮기지 않는다."""
    process, seen = world.process(), []
    task = pushing(world, process)

    def die() -> None:
        seen.append((reserved(world, task), receipts(world), world.jira.issues[task.key]["status"]))
        raise Killed

    world.jira.hooks["after_move"] = die
    with pytest.raises(Killed):
        process.run(task)
    # 예약은 이동 전에 이미 커밋돼 있었고, 통과 기록은 이동과 함께 되돌려졌다. 선점은 그대로다.
    assert seen == [({"move"}, [], "완료")] and reserved(world, task) == {"move"} and receipts(world) == []
    assert sent(world) == (1, 0) and state(world, task)["lease_id"] == task.claim.hub_lease_id
    with pytest.raises(CompletionRefused):  # 계획을 모르는 새 프로세스의 보통 완료로는 이어 갈 수 없다
        world.process().hub.complete_task(task.owner, task.completion)

    # 이름이 '완료'라도 범주가 다르거나 없으면 끝난 것으로 치지 않는다. 되돌아간 이슈를 다시 옮기지도 않는다.
    issue = world.jira.issues[task.key]
    for change, reason in (
        ({"category": "indeterminate"}, "status_unknown"), ({"category": None}, "status_unknown"),
        ({"category": "surprise"}, "status_unknown"), ({"status": "진행 중"}, "move_unconfirmed"), ({"status": "할 일"}, "move_unconfirmed"),
    ):
        issue.update(change)
        held(world, task, reason)
        issue.pop("category", None)
        issue["status"] = "완료"

    # 예약은 통과를 대신하지 못한다. 증거가 지금 커밋이나 정책의 것이 아니면 다시 확인할 때까지 멈춘다.
    set_head(world, task, BASE)
    held(world, task, "effect_missing")  # 외부 효과도 지금 커밋의 것이 아니다
    set_head(world, task, HEAD)
    other = world.process()
    other.runner.kill("payment")
    held(world, task, "policy_changed", process=other)
    assert receipts(world) == [] and reserved(world, task) == {"move"}

    done = world.process().run(task)
    assert done.status is COMPLETED, done
    [proof] = world.rows("evidence", task.key)
    passes = [row["jira_context"] for row in receipts(world) if "evidence_digests" in row["jira_context"]]
    assert [found["evidence_digests"] for found in passes] == [[proof["evidence_digest"]]]  # 새로 확인한 통과가 남았다
    finished(world, task, done)


@pytest.mark.parametrize(("moment", "status", "writes"), [("after_move", COMPLETED, (1, 1)), ("before_move", HELD, (0, 0))])
def test_a_lost_answer_to_the_transition_is_never_sent_again(world: World, moment: str, status: Any, writes: Any) -> None:  # noqa: F811
    """프로세스는 살아 있고 응답만 잃었다. 반영됐으면 읽어서 확인하고, 반영되지 않았으면 사람이 볼 때까지 멈춘다."""
    process = world.process()
    task = pushing(world, process)
    world.jira.hooks[moment] = lost
    result = process.run(task)
    assert (result.status, sent(world)) == (status, writes), result
    if status is COMPLETED:
        finished(world, task, result)
    else:
        for one in (process, world.process(), world.process()):
            held(world, task, "move_unconfirmed", process=one)
        assert sent(world) == (0, 0) and reserved(world, task) == {"move"}


# 4K


def test_lost_comment(world: World) -> None:  # noqa: F811
    """댓글은 달렸는데 이쪽 기록은 되돌려졌다. 모든 쪽을 읽어 똑같은 댓글 하나를 찾으면 그것으로 한 번만 마무리한다."""
    process, seen = world.process(), []
    task = pushing(world, process)
    world.jira.hooks["before_comment"] = lambda: seen.append((reserved(world, task), len(receipts(world))))
    world.jira.hooks["after_comment"] = kill
    with pytest.raises(Killed):
        process.run(task)
    # 댓글을 보내기 전에 그 예약이 커밋돼 있었다. 남은 영수증은 관문의 통과 기록 하나다.
    assert seen == [({"move", "comment"}, 1)] and reserved(world, task) == {"move", "comment"}
    [stored] = receipts(world)
    assert "evidence_digests" in stored["jira_context"] and sent(world) == (1, 1)
    intent = intents(world, task)[f"comment@{task.claim.hub_lease_id}"]
    assert intent["expected_status"] == "완료" and len(intent["comment_digest"]) == 64

    # 댓글이 첫 쪽 밖으로 밀려나고, 같은 표시를 문장 안에서 인용한 댓글도 생겼다.
    marker, issue = f"{MARKER}{intent['request_id']}]", world.jira.issues[task.key]
    [posted] = [comment for comment in issue["comments"] if marker in str(comment["body"])]
    for number in range(230):
        world.jira.say(task.key, f"later {number}: see {marker}")
    issue["comments"].remove(posted)
    issue["comments"].append(posted)

    # 고친 댓글은 우리가 남긴 그 댓글이 아니다.
    line = posted["body"]["content"][2]["content"][0]
    original = line["text"]
    line["text"] += " and more"
    for _ in range(2):
        held(world, task, "comment_edited")
    line["text"] = original

    # 통과 기록도 잃고 증거도 지금 커밋의 것이 아니면, 댓글이 온전해도 완료로 적지 않는다.
    world.query("DELETE FROM public.task_hub_create_requests WHERE request_id = %s", stored["request_id"])
    set_head(world, task, BASE)
    held(world, task, "effect_missing")  # 외부 효과도 지금 커밋의 것이 아니다
    assert receipts(world) == []
    set_head(world, task, HEAD)

    starts: list[int] = []

    def page(found: dict[str, Any]) -> dict[str, Any]:
        starts.append(found["startAt"])
        return found

    world.jira.page = page
    done = world.process().run(task)
    assert done.status is COMPLETED and {0, 100, 200} <= set(starts), (done, starts)
    receipt = next(row for row in receipts(world) if row["request_id"] == intent["request_id"])
    assert (receipt["issue_key"], receipt["jira_context"]["comment_digest"]) == (task.key, intent["comment_digest"])
    finished(world, task, done)


@pytest.mark.parametrize(("reason", "change"), [
    ("comment_duplicated", lambda one, issue: issue["comments"].append(issue["comments"][-1] | {"id": "77"})),
    ("comment_unconfirmed", lambda one, issue: issue["comments"].pop()),
    ("comments_incomplete", lambda one, issue: setattr(one.jira, "page", lambda page: page | {"total": page["total"] + 1})),
    ("comments_incomplete", lambda one, issue: setattr(one.jira, "page", lambda page: page | {"total": MAX_COMMENTS + 1})),
    ("status_changed", lambda one, issue: issue.update(status="보류")),
    ("jira_unavailable", lambda one, issue: setattr(one.jira, "down", True)),
])
def test_a_reserved_comment_that_cannot_be_matched_is_held(world: World, reason: str, change: Callable[..., Any]) -> None:  # noqa: F811
    task = killed(world, "after_comment")
    change(world, world.jira.issues[task.key])
    for _ in range(2):
        held(world, task, reason)
    assert sent(world) == (1, 1) and state(world, task)["lease_id"] == task.claim.hub_lease_id


# 4L


def take_over(world: World, task: Task, key: str, **how: Any) -> Task:  # noqa: F811
    """다른 세션이 같은 이슈를 `key`로 선점한 뒤의 작업. 같은 계획을 이어받는다."""
    taken = {"device": "elsewhere", "agent": "other", "lease_id": uuid4()}
    world.process(cycle=False).hub.claim_task(task.owner, ClaimTaskInput(task_key=key, **taken, **how))
    claim = replace(task.claim, device=taken["device"], agent=taken["agent"], hub_lease_id=taken["lease_id"])
    return replace(task, claim=claim, extra={name: value for name, value in task.extra.items() if name != "completion"})


def test_alias_race(world: World) -> None:  # noqa: F811
    """같은 이슈의 두 키로 다시 부르고, 그 사이 노드가 끼어들고, 선점이 넘어간다. 낡은 호출은 남의 선점을 풀지 못한다."""
    # 지금 키와 옛 키로 동시에 불러도, 어디서 끊겼든 일과 이동과 댓글은 한 번씩이다.
    total = 0
    for moment in (None, "after_move", "after_comment") * 2:
        task = killed(world, moment) if moment else pushing(world, world.process())
        calls = [(world.process(), called(task, key)) for key in (task.key, alias(world, task))]
        results = race(*(lambda one=one, by=by: one.run(by) for one, by in calls))
        assert all(isinstance(result, CycleResult) for result in results), results
        assert {result.status for result in results} in ({COMPLETED}, {COMPLETED, HELD}, {COMPLETED, REPLAYED}), results
        total += 1
        for one, by in calls:
            finished(world, task, one.run(by), (total, total))

    # 완료가 Jira에 쓰는 동안에는 어느 키로도 노드가 끼어들지 못한다.
    task = pushing(world, world.process())
    keys, blocked = (task.key, alias(world, task)), []

    def insert() -> None:
        for key in keys:
            with session(world.dsn, world.tenant) as conn, pytest.raises(errors.LockNotAvailable):
                conn.execute("SET lock_timeout = '200ms'")
                conn.execute(ADD_NODE, (world.tenant, key, REPO))
            blocked.append(key)

    world.jira.hooks |= {"after_move": insert, "after_comment": insert}
    result, total = world.process().run(called(task, keys[1])), total + 1
    assert blocked == [*keys, *keys]
    finished(world, task, result, (total, total))

    # 끊긴 사이에 끼어든 노드는 완료를 멈춘다. 옛 키로 들어와도 마찬가지이고 선점은 풀리지 않는다.
    for by_alias, reason in ((False, "plan_mismatch"), (True, "gate_refused")):
        task = killed(world, "after_move")
        total, old = total + 1, alias(world, task)
        world.query(ADD_NODE, world.tenant, old if by_alias else task.key, REPO)
        for key in (task.key, old):
            held(world, called(task, key), reason)
        assert state(world, task)["lease_id"] == task.claim.hub_lease_id
    moves, comments = sent(world)
    assert (moves, comments) == (total, total - 2)

    # 죽은 세션의 선점이 지나고 다른 세션이 옛 키로 이어받았다. 낡은 호출은 어느 키로도 아무것도 하지 못한다.
    for moment in ("after_move", "after_comment"):
        task = killed(world, moment)
        old = alias(world, task)
        world.query("UPDATE public.task_hub_state SET lease_until = clock_timestamp() - interval '1 second' WHERE task_key = %s", task.key)
        heir = take_over(world, task, old)
        stale(world, task, old, heir)
        writes = sent(world)
        done = world.process().run(called(heir, old))  # 새 선점은 새 완료다. 이슈는 다시 진행 중이었다
        assert done.status is COMPLETED and sent(world) == (writes[0] + 1, writes[1] + 1), done
        assert state(world, task)["completion"] is not None and reserved(world, heir) == {"move", "comment"}
        before = kept(world, task)
        for key in (task.key, old):  # 끝난 뒤에도 옛 선점의 완료로 둔갑하지 않는다
            assert (late := world.process().run(called(task, key))).status is HELD and late.reason == "claim_lost", late
        assert kept(world, task) == before and len(task.nodes["n1"].call.sent) == 1  # type: ignore[union-attr]


def stale(world: World, task: Task, old: str, heir: Task) -> None:  # noqa: F811
    for key in (task.key, old):
        held(world, called(task, key), "claim_lost")
        process = world.process()
        process.runner.register(task.plan)
        with pytest.raises((CompletionRefused, TaskClaimConflict)):
            process.hub.complete_task(task.owner, called(task, key).extra["completion"])
    now = state(world, task)
    assert (now["lease_id"], now["claimed_by_agent"], now["completion"]) == (heir.claim.hub_lease_id, "other", None)


@pytest.mark.parametrize("moment", ["after_move", "after_comment"])
def test_a_forced_takeover_during_the_retries_keeps_its_lease(world: World, moment: str) -> None:  # noqa: F811
    """선점을 빼앗는 호출과 두 키의 재시도가 정말로 겹친다. 누가 먼저든 성공한 새 선점은 남는다."""
    for _ in range(4):
        task = killed(world, moment)
        old = alias(world, task)
        retries = [(world.process(), called(task, key)) for key in (task.key, old)]
        *results, taken = race(
            *(lambda one=one, by=by: one.run(by) for one, by in retries), lambda: take_over(world, task, old, force=True))  # noqa: B023
        assert all(isinstance(result, CycleResult) for result in results), results
        now = state(world, task)
        if isinstance(taken, Task):
            assert (now["lease_id"], now["claimed_by_agent"]) == (taken.claim.hub_lease_id, "other")
        else:  # 완료가 진행 중이어서 선점하지 못했다
            assert isinstance(taken, TaskClaimConflict), taken
            assert now["lease_id"] in (None, task.claim.hub_lease_id)
        # 옛 선점으로는 많아야 한 번 이동하고 한 번 적는다.
        assert len([body for body in world.jira.text(task.key) if MARKER in body]) <= 1 and reserved(world, task) <= {"move", "comment"}
