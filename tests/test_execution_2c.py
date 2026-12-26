"""관리 대상 작업의 완료 게이트(tasks/completion.py) 계약.

실행 원장(038)에 노드가 있는 작업은 호출자의 Task Hub 선점, 유효한 lease, 신뢰된 독립 통과 증거가 모두 있어야
complete_task가 Jira를 건드린다. 원장에 노드가 없는 작업은 이전과 똑같이 끝난다.
PostgreSQL 준비 규칙은 test_execution_1d와 같다. 연결 풀은 일부러 1개로 둔다. 게이트가 연결을 따로 빌리면 멈춘다.
테스트마다 테넌트가 다르다. 게이트는 테넌트의 다른 원장 키가 이 이슈의 옛 키인지 Jira에 묻기 때문이다.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4, uuid5

import httpx
import pytest
from hub_pg import task_hub_pg_dsn  # noqa: F401 - 원장 테이블이 없는 데이터베이스
from psycopg import errors
from psycopg.conninfo import make_conninfo
from pydantic import ValidationError
from test_execution_1d import behind_lock, dsn, expire, session  # noqa: F401 - dsn은 모듈 범위 fixture다
from test_task_hub import OWNER, FakeJiraTracker, _mcp_call

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.api.app import create_app
from knowgate.config import Settings
from knowgate.domain.models import Principal
from knowgate.tasks import (
    InMemoryTaskStateStore,
    JiraClient,
    JiraClientError,
    PostgresTaskStateStore,
    TaskHubService,
)
from knowgate.tasks.completion import CompletionRefused, _source
from knowgate.tasks.evidence import EvidenceSource
from knowgate.tasks.execution_store import PostgresExecutionStore, StaleLease
from knowgate.tasks.jira_client import JiraWriteRejected
from knowgate.tasks.models import ClaimTaskInput, CompleteTaskInput
from knowgate.tasks.service import TaskNotFinished
from knowgate.tasks.store import ReleaseGuard

SHA, OTHER_SHA = "a" * 40, "b" * 40
CONTRACT, POLICY, ARTIFACT = "c" * 64, "d" * 64, "e" * 64
RECEIPT = {"result": "passed", "check": "pytest", "references": ["local run 1"]}


@dataclass
class Env:
    hub: TaskHubService
    tracker: FakeJiraTracker
    ledger: PostgresExecutionStore
    dsn: str
    key: str = ""
    claim: dict[str, Any] | None = None
    owner: Principal = field(default_factory=lambda: Principal(user_id=OWNER.user_id, roles=[], tenant_id=f"t-{uuid4().hex[:12]}", workspace_id="main"))

    @property
    def tenant(self) -> str:
        return self.owner.tenant_id

    def receipt_id(self) -> UUID:
        """게이트가 통과 기록을 남기는 영수증의 request_id. 서비스와 같은 방법으로 구한다."""
        state = self.hub.state_store.get_state(self.tenant, self.key)
        guard = ReleaseGuard(state.updated_at, self.claim.get("lease_id"))
        scope, _ = self.hub._finish_receipt_key(self.owner, self.key, "completion", guard, CompleteTaskInput(**self.claim, summary="Done"))
        return uuid5(scope[2], "completion-gate")

    def task(self, *, claimed: bool = True, session_lease: bool = True) -> str:
        """In Progress로 선점된 새 티켓. 원장에는 아직 아무것도 없다."""
        self.key = self.tracker.create_issue(project_key="EXE" + uuid4().hex[:7].upper(), summary="Work").key
        self.claim = {"task_key": self.key, "device": "fixture", "agent": "codex"} | ({"lease_id": uuid4()} if session_lease else {})
        if claimed:
            self.hub.claim_task(self.owner, ClaimTaskInput(**self.claim))
        return self.key

    def moved_from(self) -> str:
        """이 티켓이 옮겨지기 전의 키. Jira는 옛 키로 물어도 같은 이슈를 지금 키로 답한다."""
        old = f"OLD-{uuid4().int % 10**8}"
        self.tracker.issues[old] = self.tracker.get_issue(self.key)
        return old

    def sql(self, statement: str, *args: Any) -> None:
        with session(self.dsn, self.tenant) as conn:
            conn.execute(statement, args)

    def node(self, node_id: str = "n1", *, head_sha: str | None = SHA, tenant: str = "", key: str = "") -> dict[str, Any]:
        """구현자가 lease를 잡고 head_sha를 기록한 실행 노드."""
        key, tenant = key or self.key, tenant or self.tenant
        self.ledger.add_node(tenant, key, node_id, repo=f"org/{key.lower()}", write_paths=[f"src/{node_id}.py"])
        node = self.ledger.claim_node(tenant, key, node_id, holder="implementer")
        if head_sha is None:
            return node
        return self.ledger.checkpoint(tenant, key, node_id, node["lease_id"], last_step="built", next_action="verify", head_sha=head_sha)

    def verify(self, node: dict[str, Any], **changes: Any) -> dict[str, Any]:
        terms = {
            "attempt": node["attempt"], "lease_id": node["lease_id"], "base_sha": OTHER_SHA, "head_sha": SHA,
            "contract_digest": CONTRACT, "policy_digest": POLICY, "verifier": "verifier", "run_id": "run-1",
            "source": "trusted_ci", "result": "pass", "artifact_digest": ARTIFACT,
        } | changes
        return self.ledger.record_evidence(node["tenant_id"], node["task_key"], node["node_id"], **terms)

    def complete(self, by: Principal | None = None, **extra: Any) -> dict[str, Any]:
        assert self.claim is not None
        return self.hub.complete_task(by or self.owner, CompleteTaskInput(**self.claim, summary="Done", **extra))

    def observed(self) -> tuple[Any, ...]:
        """거부된 호출이 바꾸면 안 되는 것: Jira 상태와 댓글, Task Hub 선점과 완료 기록."""
        issue = self.tracker.get_issue(self.key)
        state = self.hub.state_store.get_state(self.tenant, self.key)
        hub = (state.lease_id, state.lease_until, state.completion, state.updated_at) if state else (None,) * 4
        return issue.status, [c.body for c in issue.comments], *hub

    def refused(self, call: Callable[[], Any] | None = None, match: str | None = None) -> None:
        before = self.observed()
        with pytest.raises(CompletionRefused, match=match):
            (call or self.complete)()
        assert self.observed() == before
        assert before[0] in ("진행 중", "할 일") and before[2] == self.claim.get("lease_id")


@pytest.fixture
def env(dsn: str) -> Iterator[Env]:  # noqa: F811
    with PostgresKnowledgeRepository(dsn, pool_max_size=1, pool_timeout=5) as repo:
        tracker = FakeJiraTracker()  # 원장을 넘기지 않는다. PostgreSQL 상태 저장소면 게이트가 켜져 있어야 한다
        yield Env(TaskHubService(tracker, PostgresTaskStateStore(repo)), tracker, PostgresExecutionStore(repo), dsn)


def test_unmanaged_task_completes_as_before(env: Env) -> None:
    env.task()
    env.node(tenant="other-tenant")  # 다른 테넌트의 원장은 이 작업을 관리 대상으로 만들지 않는다
    done = env.complete(verification=RECEIPT)
    assert done["completed"] and done["status"] == "완료"
    assert done["completion"]["asserted_by"] == "caller" and done["completion"]["verification"] == RECEIPT
    assert env.complete(verification=RECEIPT)["replayed"]


def test_in_memory_store_has_no_ledger_and_refuses_one_it_cannot_share_a_transaction_with(env: Env) -> None:
    env.hub = TaskHubService(env.tracker, InMemoryTaskStateStore())
    env.task()
    env.node()
    assert env.complete()["completion"]["asserted_by"] == "caller"
    with pytest.raises(ValueError, match="same PostgreSQL repository"):
        TaskHubService(env.tracker, InMemoryTaskStateStore(), execution_store=env.ledger)


def test_database_without_ledger_tables_is_unmanaged(task_hub_pg_dsn: str) -> None:  # noqa: F811
    with PostgresKnowledgeRepository(task_hub_pg_dsn, pool_max_size=1, pool_timeout=5) as repo:
        tracker = FakeJiraTracker()
        hub = TaskHubService(tracker, PostgresTaskStateStore(repo))
        key = tracker.create_issue(project_key="EXE" + uuid4().hex[:7].upper(), summary="Work").key
        assert hub.complete_task(OWNER, CompleteTaskInput(task_key=key, summary="Done"))["status"] == "완료"


def test_one_pooled_connection_serves_the_whole_completion(env: Env) -> None:
    assert env.hub.state_store.repo._pool_max_size == 1
    env.task()
    assert env.complete()["completed"]  # 비관리
    env.task()
    env.verify(env.node())
    assert env.complete()["completion"]["asserted_by"] == "trusted_evidence"  # 관리
    env.task()
    env.node()
    env.refused()


@pytest.mark.parametrize(("stored", "read"), [
    ("trusted_ci", EvidenceSource.TRUSTED_CI), ("trusted_isolated_verifier", EvidenceSource.TRUSTED_ISOLATED_VERIFIER),
    ("external_url", EvidenceSource.EXTERNAL_URL), ("ci", EvidenceSource.CALLER_ASSERTED),
    ("TRUSTED_CI", EvidenceSource.CALLER_ASSERTED), ("", EvidenceSource.CALLER_ASSERTED),
])
def test_ledger_source_is_parsed_by_value(stored: str, read: EvidenceSource) -> None:
    assert _source(stored) is read  # Python 3.11에서 `str in Enum`은 TypeError다


@pytest.mark.parametrize("extra", [{}, {"force": True}, {"verification": RECEIPT}, {"artifacts": [SHA, "sha256:" + ARTIFACT]}])
def test_managed_task_without_evidence_is_refused_before_jira(env: Env, extra: dict[str, Any]) -> None:
    env.task()
    env.node()
    env.refused(lambda: env.complete(**extra), match="independent_verification")


def test_mcp_complete_task_cannot_bypass_or_declare_unmanaged(env: Env) -> None:
    cfg = Settings(knowgate_storage_backend="memory", knowgate_auth_mode="demo", knowgate_auto_seed=False,
                   knowgate_default_tenant=OWNER.tenant_id, knowgate_default_workspace="main", knowgate_default_user=OWNER.user_id,
                   knowgate_default_roles="", knowgate_embed_provider="deterministic", knowgate_chat_provider="deterministic")
    adapter = create_app(cfg, task_hub=env.hub, serve_http=False).state.mcp_adapter
    env.owner = OWNER  # _mcp_call이 쓰는 테넌트다. 이 테넌트의 원장에는 이 테스트의 작업만 있다
    env.task()
    env.node()
    before = env.observed()
    payload = {**env.claim, "lease_id": str(env.claim["lease_id"]), "summary": "Done", "verification": RECEIPT}
    for arguments in (payload, {**payload, "managed": False}, {**payload, "force": True}):
        error, text = _mcp_call(adapter, "complete_task", arguments)
        assert error and ("Extra inputs" if "managed" in arguments else "managed task") in text, text
        assert env.observed() == before
    with pytest.raises(ValidationError):
        CompleteTaskInput(task_key=env.key, summary="Done", managed=False)


def _self_verified(env: Env, node: dict[str, Any]) -> None:
    env.verify(node, verifier="Implementer")  # 원장은 글자 그대로만 비교한다


def _stale_sha(env: Env, node: dict[str, Any]) -> None:
    env.verify(node)
    env.ledger.checkpoint(env.tenant, env.key, "n1", node["lease_id"], last_step="fixed", next_action="verify", head_sha=OTHER_SHA)


def _stale_attempt(env: Env, node: dict[str, Any]) -> None:
    env.verify(node)
    expire(env.dsn, env.tenant, "n1")
    env.ledger.claim_node(env.tenant, env.key, "n1", holder="implementer")


def _expired_lease(env: Env, node: dict[str, Any]) -> None:
    env.verify(node)
    expire(env.dsn, env.tenant, "n1")


def _failed_node(env: Env, node: dict[str, Any]) -> None:
    env.verify(node)
    env.ledger.finish_node(env.tenant, env.key, "n1", node["lease_id"], status="failed")


def _trusted_failure(env: Env, node: dict[str, Any]) -> None:
    env.verify(node)
    env.verify(node, run_id="run-2", result="fail")


def _unverified_sibling(env: Env, node: dict[str, Any]) -> None:
    env.verify(node)
    env.node("n2")


def _conflicting_context(env: Env, node: dict[str, Any]) -> None:
    env.verify(node)
    env.verify(node, run_id="run-2", contract_digest="f" * 64)


@pytest.mark.parametrize(("arrange", "reason"), [
    (_self_verified, "self_verification"),
    (_stale_sha, "binding_mismatch:head_sha"),
    (_stale_attempt, "binding_mismatch:attempt"),
    (_expired_lease, "lease"),
    (_failed_node, "lease"),
    (_trusted_failure, "blocked:independent_verification"),
    (_unverified_sibling, "n2"),
    (_conflicting_context, "disagrees"),
    (lambda env, node: env.verify(node, source="caller_asserted"), "untrusted_source"),
    (lambda env, node: env.verify(node, source="ci"), "untrusted_source"),
    (lambda env, node: env.verify(node, result="error"), "outcome_not_passed"),
    (lambda env, node: env.verify(node, artifact_digest="not-a-digest"), "artifact_digest_invalid"),
    (lambda env, node: env.verify(node, run_id="run 1"), "unreadable"),
])
def test_managed_task_is_refused_on_untrusted_or_stale_evidence(env: Env, arrange: Callable[..., None], reason: str) -> None:
    env.task()
    arrange(env, env.node())
    env.refused(lambda: env.complete(verification=RECEIPT), match=reason)


def test_evidence_without_a_recorded_head_sha_is_refused(env: Env) -> None:
    env.task()
    env.verify(env.node(head_sha=None))
    env.refused(match="head_sha")


def test_evidence_under_another_policy_is_refused(env: Env) -> None:
    env.hub = TaskHubService(env.tracker, env.hub.state_store, execution_store=env.ledger, execution_policy_digest="9" * 64)
    assert env.hub.completion_gate.policy_digest == "sha256:" + "9" * 64
    env.task()
    env.verify(env.node())
    env.refused(match="binding_mismatch:policy_digest")


def test_unreadable_ledger_refuses(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    env.task()
    env.verify(env.node())

    def broken(tenant_id: str) -> Any:
        raise RuntimeError("postgresql://user:secret@host/db is down")

    monkeypatch.setattr(env.hub.completion_gate, "check", lambda *args, **kwargs: broken(""))
    before = env.observed()
    with pytest.raises(CompletionRefused) as caught:
        env.complete()
    assert "secret" not in str(caught.value) and env.observed() == before


@pytest.mark.parametrize("asked_by_old_key", [False, True])
def test_nodes_planned_under_an_earlier_key_still_gate_a_moved_issue(env: Env, asked_by_old_key: bool) -> None:
    env.task()
    old = env.moved_from()
    node = env.node(key=old)
    if asked_by_old_key:
        env.claim["task_key"] = old
    env.refused(match=f"{old}/n1: missing:independent_verification")
    env.verify(node)
    assert env.complete()["completion"]["verification"]["nodes"] == {f"{old}/n1": SHA}


def test_jira_failing_to_resolve_a_possible_earlier_key_refuses(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    env.task()
    old = env.moved_from()
    env.node(key=old)
    get_issue = env.tracker.get_issue

    def flaky(key: str) -> Any:
        if key == old:
            raise JiraClientError("Jira is unavailable")
        return get_issue(key)

    monkeypatch.setattr(env.tracker, "get_issue", flaky)
    env.refused(match="earlier key")


def test_reopened_issue_is_still_gated_through_its_earlier_key(env: Env) -> None:
    env.task()
    old = env.moved_from()
    env.node(key=old)
    env.sql(  # 옮겨지기 전에 한 번 완료됐던 기록. 다시 열린 작업도 원장의 노드를 따라야 한다
        "INSERT INTO public.task_hub_state (tenant_id, task_key, completion) VALUES (%s, %s, %s::jsonb)",
        env.tenant, old, '{"recorded_at": "2026-01-01T00:00:00+00:00"}',
    )
    env.refused(match=f"{old}/n1: missing:independent_verification")


def test_ledger_key_that_jira_cannot_resolve_refuses(env: Env) -> None:
    env.task()
    env.node(key="GONE-1")  # 이 이슈의 옛 키일 수 있는데 Jira가 답하지 않는다
    env.refused(match="earlier key")


def _all_done(env: Env) -> None:
    node = env.node()
    env.verify(node)
    env.ledger.finish_node(env.tenant, env.key, "n1", node["lease_id"], status="done")


@pytest.mark.parametrize("claim", ["never", "expired_legacy", "expired_session", "forced_over_another"])
def test_managed_task_needs_a_live_claim_even_when_every_node_is_done(env: Env, claim: str) -> None:
    env.task(claimed=claim != "never", session_lease=claim == "expired_session")
    _all_done(env)
    if claim.startswith("expired"):
        env.sql("UPDATE public.task_hub_state SET lease_until = clock_timestamp() - interval '1 second' WHERE task_key = %s", env.key)
    if claim == "forced_over_another":
        env.claim |= {"device": "other", "force": True}
    before = env.observed()
    # 만료된 세션 선점은 게이트에 닿기 전에 기존 선점 검사가 막는다. 나머지는 게이트가 막는다.
    with pytest.raises(ValueError, match="No matching active session lease" if claim == "expired_session" else "no active Task Hub claim"):
        env.complete()
    assert env.observed() == before and before[0] in ("진행 중", "할 일")


def test_same_project_ledger_keys_are_asked_about_too(env: Env) -> None:
    env.task()
    env.node(key=f"{env.key.split('-')[0]}-999")  # 나갔다 돌아온 이슈는 같은 프로젝트에 옛 키를 남길 수 있다
    env.refused(match="earlier key")


def _expire_lease(key: str) -> str:
    return f"UPDATE public.task_execution_nodes SET lease_expires_at = clock_timestamp() - interval '1 second' WHERE task_key = '{key}'"


def _move_head(key: str) -> str:
    return f"UPDATE public.task_execution_nodes SET head_sha = '{OTHER_SHA}' WHERE task_key = '{key}'"


def _add_pending_node(key: str) -> str:
    return f"""INSERT INTO public.task_execution_nodes (tenant_id, task_key, node_id, repo)
               SELECT tenant_id, task_key, 'n2', repo FROM public.task_execution_nodes WHERE task_key = '{key}' AND node_id = 'n1'"""


def _record_trusted_failure(key: str) -> str:
    copied = "tenant_id, task_key, node_id, attempt, lease_id, repo, base_sha, head_sha, contract_digest, policy_digest, verifier, source, artifact_digest"
    return f"""INSERT INTO public.task_execution_evidence ({copied}, run_id, result, evidence_digest)
               SELECT {copied}, 'run-late', 'fail', 'late-' || evidence_digest FROM public.task_execution_evidence WHERE task_key = '{key}'"""


def _holding(env: Env, lock: str, change: str) -> str:
    """다른 세션이 change를 커밋할 때까지 게이트가 기다리게 될 행을 함께 잡는 SQL."""
    if lock == "node" and change.startswith("UPDATE public.task_execution_nodes"):
        return change  # 바꾸는 행이 곧 잡는 행이다
    if lock == "paths":  # 경로 예약을 읽는 문장이 기다린다. 앱 롤은 DELETE 권한이 있어 이 잠금을 잡을 수 있다
        return "LOCK TABLE public.task_execution_path_locks IN ACCESS EXCLUSIVE MODE"
    held = {
        "node": f"UPDATE public.task_execution_nodes SET updated_at = updated_at WHERE task_key = '{env.key}' AND node_id = 'n1'",
        "claim": f"UPDATE public.task_hub_state SET updated_at = updated_at WHERE task_key = '{env.key}'",
        "receipt": f"""INSERT INTO public.task_hub_create_requests (tenant_id, user_id, request_id, fingerprint)
                       VALUES ('{env.tenant}', '{env.owner.user_id}', '{env.receipt_id()}', 'held')""",
    }[lock]
    return f"WITH held AS ({held} RETURNING 1) {change}"


@pytest.mark.parametrize("lock", ["node", "claim", "receipt"])
@pytest.mark.parametrize(("change", "reason"), [
    (_expire_lease, "no valid lease"), (_move_head, "binding_mismatch:head_sha"), (_add_pending_node, "n2: no valid lease"),
    (_record_trusted_failure, "blocked:independent_verification"),
])
def test_change_committed_during_any_lock_wait_is_seen(env: Env, lock: str, change: Callable[[str], str], reason: str) -> None:
    env.task()
    env.verify(env.node())
    before = env.observed()
    [outcome] = behind_lock(env.dsn, env.tenant, _holding(env, lock, change(env.key)), lambda: env.complete(), commit=True)
    assert isinstance(outcome, CompletionRefused) and reason in str(outcome), outcome
    assert env.observed() == before


@pytest.mark.parametrize(("expiring", "lock", "reason"), [
    ("task_hub_state SET lease_until", "node", "claim"), ("task_hub_state SET lease_until", "receipt", "claim"),
    ("task_execution_nodes SET lease_expires_at", "claim", "no valid lease"),
    ("task_execution_nodes SET lease_expires_at", "receipt", "no valid lease"),
    ("task_hub_state SET lease_until", "paths", "claim"), ("task_execution_nodes SET lease_expires_at", "paths", "lease ran out"),
])
def test_lease_running_out_during_a_lock_wait_is_seen(env: Env, expiring: str, lock: str, reason: str) -> None:
    env.task()
    env.verify(env.node())
    env.sql(f"UPDATE public.{expiring} = clock_timestamp() + interval '700 milliseconds' WHERE task_key = %s", env.key)
    before = env.observed()
    [outcome] = behind_lock(env.dsn, env.tenant, _holding(env, lock, "SELECT 1"), lambda: env.complete(), hold=1.2)
    # 느린 기기에서는 선점이 호출 전에 끝나 기존 선점 검사가 먼저 막는다. 어느 쪽이든 Jira는 그대로다.
    assert isinstance(outcome, ValueError) and (reason in str(outcome) or "session lease" in str(outcome)), outcome
    assert env.observed() == before


def test_holder_replaced_during_the_wait_for_the_claim_is_refused(env: Env) -> None:
    env.task(session_lease=False)
    env.verify(env.node())
    replace = f"UPDATE public.task_hub_state SET claimed_by_user = 'someone-else' WHERE task_key = '{env.key}'"
    [outcome] = behind_lock(env.dsn, env.tenant, replace, lambda: env.complete(), commit=True)
    assert isinstance(outcome, CompletionRefused) and "no active Task Hub claim" in str(outcome), outcome
    issue = env.tracker.get_issue(env.key)
    assert issue.status == "진행 중" and len(issue.comments) == 1


def test_another_user_with_the_same_device_and_agent_is_not_the_holder(env: Env) -> None:
    env.task(session_lease=False)
    env.verify(env.node())
    other = Principal(user_id="someone-else", roles=[], tenant_id=env.tenant, workspace_id="main")
    env.refused(lambda: env.complete(by=other), match="no active Task Hub claim")
    assert env.complete()["completed"]


@pytest.mark.parametrize("tampered", ["missing", "another_path"])
def test_lease_without_its_exact_write_path_reservations_is_refused(env: Env, tampered: str) -> None:
    env.task()
    node = env.node()
    env.verify(node)
    env.sql("DELETE FROM public.task_execution_path_locks WHERE task_key = %s", env.key)
    if tampered == "another_path":
        env.sql(
            "INSERT INTO public.task_execution_path_locks (tenant_id, repo, normalized_path, task_key, node_id, lease_id)"
            " VALUES (%s, %s, 'src/other.py', %s, 'n1', %s)", env.tenant, node["repo"], env.key, node["lease_id"],
        )
    with pytest.raises(StaleLease):  # 원장 자신도 이 lease로는 쓰지 못하게 한다
        env.ledger.checkpoint(env.tenant, env.key, "n1", node["lease_id"], last_step="built", next_action="verify")
    env.refused(match="write paths")


def test_ledger_cannot_change_between_the_check_and_the_jira_write(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    env.task()
    env.verify(env.node())
    transition, blocked = env.tracker.transition_issue, []

    def during_the_jira_write(*args: Any) -> Any:
        key = env.key  # 노드 추가는 행 잠금이 아니라 원장 전체의 잠금이 막아야 한다
        for statement in (_move_head(key), _expire_lease(key), _holding(env, "node", _record_trusted_failure(key)), _add_pending_node(key)):
            with session(env.dsn, env.tenant) as other, pytest.raises(errors.LockNotAvailable):
                other.execute("SET lock_timeout = '200ms'")
                other.execute(statement)
            blocked.append(statement)
        return transition(*args)

    monkeypatch.setattr(env.tracker, "transition_issue", during_the_jira_write)
    assert env.complete()["completion"]["verification"]["nodes"] == {f"{env.key}/n1": SHA}
    assert len(blocked) == 4
    env.sql(_add_pending_node(env.key))  # 호출이 끝나면 잠금도 풀린다


@pytest.mark.parametrize("lost", ["transition_response", "state_write"])
def test_retry_after_a_lost_response_keeps_the_verified_evidence(env: Env, lost: str, monkeypatch: pytest.MonkeyPatch) -> None:
    env.task()
    digest = env.verify(env.node())["evidence_digest"]
    with monkeypatch.context() as patch:
        if lost == "transition_response":
            transition = env.tracker.transition_issue

            def moved_then_timed_out(*args: Any) -> Any:
                transition(*args)
                raise JiraClientError("Jira timed out")

            patch.setattr(env.tracker, "transition_issue", moved_then_timed_out)
        else:
            patch.setattr(env.hub.state_store, "complete", lambda **kwargs: (_ for _ in ()).throw(RuntimeError("write lost")))
        with pytest.raises(TaskNotFinished):
            env.complete(verification=RECEIPT)
    issue = env.tracker.get_issue(env.key)
    assert issue.status == "완료" and len(issue.comments) == (2 if lost == "state_write" else 1)

    # 그 사이 lease가 끝나고 커밋이 바뀌어도, 이미 검증하고 기록한 완료는 같은 입력으로 마저 끝난다.
    env.sql(_expire_lease(env.key))
    env.sql(_move_head(env.key))
    monkeypatch.setattr(env.tracker, "transition_issue", lambda *args: pytest.fail("Jira was moved twice"))
    done = env.complete(verification=RECEIPT)
    assert done["completed"] and done["completion"]["asserted_by"] == "trusted_evidence"
    assert done["completion"]["verification"] == {
        "sources": ["trusted_ci"], "evidence_digests": [digest], "nodes": {f"{env.key}/n1": SHA}, "caller": RECEIPT,
    }
    assert len(issue.comments) == 2 and sum("[TaskHub Completed]" in c.body for c in issue.comments) == 1


def test_expired_legacy_claim_cannot_resume_a_stored_pass(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    env.task(session_lease=False)
    env.verify(env.node())
    with monkeypatch.context() as patch:
        patch.setattr(env.hub.state_store, "complete", lambda **kwargs: (_ for _ in ()).throw(RuntimeError("write lost")))
        with pytest.raises(TaskNotFinished):
            env.complete()
    env.sql("UPDATE public.task_hub_state SET lease_until = clock_timestamp() - interval '1 second' WHERE task_key = %s", env.key)
    before = env.observed()
    with pytest.raises(ValueError, match="no active Task Hub claim"):
        env.complete()
    assert env.observed() == before and before[4] is None  # 완료 기록은 남지 않았다


@pytest.mark.parametrize("rejection", ["no_such_transition", "client_error", "comment_rejected"])
def test_definite_jira_rejection_discards_the_stored_pass(env: Env, rejection: str, monkeypatch: pytest.MonkeyPatch) -> None:
    env.task()
    env.verify(env.node())
    with monkeypatch.context() as patch:
        if rejection == "no_such_transition":
            patch.setattr(env.tracker, "no_transitions", True)
        elif rejection == "client_error":
            patch.setattr(env.tracker, "transition_issue", lambda *args: (_ for _ in ()).throw(JiraWriteRejected("Jira API 400")))
        else:
            patch.setattr(env.tracker, "comment_error", JiraWriteRejected("Jira API 403"))
        with pytest.raises(TaskNotFinished):
            env.complete()
    # 나중에 Jira가 Done이 되어도, 거부된 시도의 통과 기록으로는 끝낼 수 없다. 게이트를 다시 거친다.
    env.tracker.get_issue(env.key).status = "완료"
    env.sql(_move_head(env.key))
    before = env.observed()
    with pytest.raises(CompletionRefused, match="binding_mismatch:head_sha"):
        env.complete()
    assert env.observed() == before


def test_retry_after_a_rejected_jira_write_is_a_new_completion_and_is_checked_again(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    env.task()
    env.verify(env.node())
    with monkeypatch.context() as patch:
        patch.setattr(env.tracker, "no_transitions", True)
        with pytest.raises(TaskNotFinished):
            env.complete()
    env.sql(_move_head(env.key))
    env.refused(match="binding_mismatch:head_sha")
    env.sql(f"UPDATE public.task_execution_nodes SET head_sha = '{SHA}' WHERE task_key = %s", env.key)
    assert env.complete()["completion"]["verification"]["nodes"] == {f"{env.key}/n1": SHA}


@pytest.mark.parametrize("finished", [False, True])
def test_valid_lease_and_trusted_evidence_complete_and_are_recorded(env: Env, finished: bool) -> None:
    env.task()
    first, second = env.node(), env.node("n2")
    digests = sorted([
        env.verify(first)["evidence_digest"],
        env.verify(second, source="trusted_isolated_verifier", contract_digest="sha256:" + CONTRACT)["evidence_digest"],
        env.verify(second, run_id="noise", source="caller_asserted", result="fail")["evidence_digest"],
    ][:2])
    if finished:
        env.ledger.finish_node(env.tenant, env.key, "n1", first["lease_id"], status="done")

    done = env.complete(verification=RECEIPT)

    trusted = {
        "sources": ["trusted_ci", "trusted_isolated_verifier"], "evidence_digests": digests,
        "nodes": {f"{env.key}/n1": SHA, f"{env.key}/n2": SHA}, "caller": RECEIPT,
    }
    assert done["completed"] and done["status"] == "완료" and not done["hub_state"]["active"]
    assert done["completion"]["asserted_by"] == "trusted_evidence" and done["completion"]["verification"] == trusted
    stored = env.hub.state_store.get_state(env.tenant, env.key).completion
    assert stored.asserted_by == "trusted_evidence" and stored.verification.model_dump() == trusted
    comment = env.tracker.get_issue(env.key).comments[-1].body
    assert all(digest in comment for digest in digests) and "trusted_ci" in comment

    expire(env.dsn, env.tenant, "n2")  # 끝난 뒤의 같은 입력 재시도는 원장 상태와 무관하게 영수증을 돌려준다
    replay = env.complete(verification=RECEIPT)
    assert replay["replayed"] and replay["completion"]["verification"] == trusted


@pytest.mark.parametrize("lock", ["claim", "receipt"])
def test_node_committed_under_an_earlier_key_during_a_lock_wait_is_not_left_out(env: Env, lock: str) -> None:
    env.task()
    env.verify(env.node())
    old = env.moved_from()  # 호출이 시작될 때 이 키에는 원장 노드가 없다
    added = f"INSERT INTO public.task_execution_nodes (tenant_id, task_key, node_id, repo) VALUES ('{env.tenant}', '{old}', 'n2', 'org/moved')"
    before = env.observed()
    [outcome] = behind_lock(env.dsn, env.tenant, _holding(env, lock, added), lambda: env.complete(), commit=True)
    assert isinstance(outcome, CompletionRefused) and "appeared during the check" in str(outcome), outcome
    assert env.observed() == before
    env.refused(match=f"{old}/n2: no valid lease")  # 다시 부르면 그 노드까지 본다


@pytest.mark.parametrize("answer", [{}, None, "EXE-1", {"key": "EXE-1"}, SimpleNamespace(key=""), SimpleNamespace(key=None), SimpleNamespace(key=" "), SimpleNamespace(key=7)])
def test_unusable_answer_about_a_possible_earlier_key_refuses(env: Env, answer: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    env.task()
    env.node(key="ELSE-1")
    get_issue = env.tracker.get_issue
    monkeypatch.setattr(env.tracker, "get_issue", lambda key: answer if key == "ELSE-1" else get_issue(key))
    env.refused(match="earlier key")


def test_empty_jira_reply_about_a_possible_earlier_key_refuses(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    env.task()
    env.node(key="ELSE-1")
    get_issue = env.tracker.get_issue
    with httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200, json={}))) as transport:
        jira = JiraClient("https://jira.invalid", "fixture", "fixture", client=transport)
        monkeypatch.setattr(env.tracker, "get_issue", lambda key: jira.get_issue(key) if key == "ELSE-1" else get_issue(key))
        env.refused(match="earlier key")


def test_add_node_waits_while_a_stored_pass_is_resumed(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    env.task()
    env.verify(env.node())
    transition = env.tracker.transition_issue

    def moved_then_timed_out(*args: Any) -> Any:
        transition(*args)
        raise JiraClientError("Jira network error on POST /rest/api/3/issue/X/transitions: ReadTimeout")

    with monkeypatch.context() as patch:
        patch.setattr(env.tracker, "transition_issue", moved_then_timed_out)
        with pytest.raises(TaskNotFinished):
            env.complete()
    comment, blocked = env.tracker.add_comment, []

    def during_the_recovery_comment(*args: Any) -> Any:
        with session(env.dsn, env.tenant) as other, pytest.raises(errors.LockNotAvailable):
            other.execute("SET lock_timeout = '200ms'")
            other.execute(_add_pending_node(env.key))
        blocked.append(True)
        return comment(*args)

    monkeypatch.setattr(env.tracker, "add_comment", during_the_recovery_comment)
    assert env.complete()["completion"]["asserted_by"] == "trusted_evidence" and blocked == [True]
    env.sql(_add_pending_node(env.key))


def _stale_retry_is_refused(env: Env) -> None:
    """Jira가 나중에 Done이 되고 커밋이 바뀐 뒤의 재시도. 남은 통과 기록이 있으면 그대로 끝나 버린다."""
    env.tracker.get_issue(env.key).status = "완료"
    env.sql(_move_head(env.key))
    before = env.observed()
    with pytest.raises(CompletionRefused, match="binding_mismatch:head_sha"):
        env.complete()
    assert env.observed() == before


@pytest.mark.parametrize("status", [403, 500, None])
def test_failure_before_the_transition_is_sent_discards_the_stored_pass(env: Env, status: int | None, monkeypatch: pytest.MonkeyPatch) -> None:
    env.task()
    env.verify(env.node())
    posts: list[str] = []

    def jira_api(request: httpx.Request) -> httpx.Response:
        if request.method != "GET":
            posts.append(request.url.path)
        if status is None:
            raise httpx.ConnectTimeout("no route")
        return httpx.Response(status, json={"errorMessages": ["transitions are not readable"]})

    with httpx.Client(transport=httpx.MockTransport(jira_api)) as transport, monkeypatch.context() as patch:
        jira = JiraClient("https://jira.invalid", "fixture", "fixture", client=transport)
        patch.setattr(env.tracker, "transition_issue", jira.transition_issue)  # GET /transitions에서 멈춘다
        with pytest.raises(TaskNotFinished):
            env.complete()
    assert posts == []  # Jira에 쓴 것이 없다
    _stale_retry_is_refused(env)


def test_clean_unfinished_status_after_the_transition_discards_the_stored_pass(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    env.task()
    env.verify(env.node())
    with monkeypatch.context() as patch:
        patch.setattr(env.tracker, "transition_issue", lambda *args: "In Review")
        patch.setattr(env.tracker.get_issue(env.key), "status_category", "indeterminate")  # Jira가 끝나지 않았다고 확인해 준다
        with pytest.raises(TaskNotFinished):
            env.complete()
    _stale_retry_is_refused(env)


def test_confirmation_timeout_after_a_custom_done_transition_keeps_the_stored_pass(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    env.task()
    digest = env.verify(env.node())["evidence_digest"]
    issue, get_issue = env.tracker.get_issue(env.key), env.tracker.get_issue
    sent: list[str] = []

    def custom_done(*args: Any) -> str:
        sent.append("transition")
        issue.status, issue.status_category = "Released", "done"
        return "Released"

    def confirmation_times_out(key: str) -> Any:
        if sent:
            raise JiraClientError("Jira network error on GET /rest/api/3/issue/X: ReadTimeout")
        return get_issue(key)

    with monkeypatch.context() as patch:
        patch.setattr(env.tracker, "transition_issue", custom_done)
        patch.setattr(env.tracker, "get_issue", confirmation_times_out)
        with pytest.raises(TaskNotFinished):
            env.complete()
    env.sql(_expire_lease(env.key))  # 통과 기록이 남아 있지 않으면 이 재시도는 lease 때문에 거부된다
    monkeypatch.setattr(env.tracker, "transition_issue", lambda *args: pytest.fail("Jira was moved twice"))
    done = env.complete()
    assert done["completed"] and done["completion"]["verification"]["evidence_digests"] == [digest]
    assert sent == ["transition"] and sum("[TaskHub Completed]" in c.body for c in issue.comments) == 1


@pytest.mark.parametrize("failure", ["post_500_quoting_a_get", "confirmation_without_a_category"])
def test_unclear_outcome_of_a_sent_transition_keeps_the_stored_pass(env: Env, failure: str, monkeypatch: pytest.MonkeyPatch) -> None:
    env.task()
    digest = env.verify(env.node())["evidence_digest"]
    issue = env.tracker.get_issue(env.key)

    def sent(*args: Any) -> str:
        issue.status = "Released"  # 범주는 아직 비어 있다. 확인 응답이 상태 범주를 싣지 않은 것과 같다
        if failure == "post_500_quoting_a_get":
            raise JiraClientError("Jira API 500 on POST /rest/api/3/issue/X/transitions: proxy: Jira API 403 on GET /rest/api/3/x")
        return "Released"

    with monkeypatch.context() as patch:
        patch.setattr(env.tracker, "transition_issue", sent)
        with pytest.raises(TaskNotFinished):
            env.complete()
    issue.status_category = "done"
    env.sql(_expire_lease(env.key))  # 통과 기록이 지워졌다면 이 재시도는 lease 때문에 거부된다
    monkeypatch.setattr(env.tracker, "transition_issue", lambda *args: pytest.fail("Jira was moved twice"))
    assert env.complete()["completion"]["verification"]["evidence_digests"] == [digest]


def test_lost_comment_is_not_confirmed_for_a_caller_whose_claim_ran_out(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    env.task(session_lease=False)
    env.verify(env.node())
    comment = env.tracker.add_comment

    def posted_then_timed_out(*args: Any) -> None:
        comment(*args)
        raise JiraClientError("Jira network error on POST /rest/api/3/issue/X/comment: ReadTimeout")

    with monkeypatch.context() as patch:
        patch.setattr(env.tracker, "add_comment", posted_then_timed_out)
        with pytest.raises(TaskNotFinished):
            env.complete()
    env.sql("UPDATE public.task_hub_state SET lease_until = clock_timestamp() - interval '1 second' WHERE task_key = %s", env.key)
    confirmed = "SELECT count(*) AS n FROM public.task_hub_create_requests WHERE issue_key IS NOT NULL"
    before = env.observed()
    with pytest.raises(CompletionRefused, match="no active Task Hub claim"):
        env.complete()
    with session(env.dsn, env.tenant) as conn:
        assert conn.execute(confirmed).fetchone()["n"] == 0  # 댓글 영수증은 확정되지 않은 채로 남는다
    assert env.observed() == before and before[4] is None

    env.sql("UPDATE public.task_hub_state SET lease_until = clock_timestamp() + interval '5 minutes' WHERE task_key = %s", env.key)
    assert env.complete()["completion"]["asserted_by"] == "trusted_evidence"  # 선점이 살아 있으면 같은 입력으로 마저 끝난다
    with session(env.dsn, env.tenant) as conn:
        assert conn.execute(confirmed).fetchone()["n"] == 1


@pytest.mark.parametrize("alias", [False, True])
def test_lost_comment_of_an_unmanaged_task_is_not_confirmed_once_the_ledger_manages_it(
    env: Env, monkeypatch: pytest.MonkeyPatch, alias: bool,
) -> None:
    env.task(session_lease=False)  # 원장에 노드가 없어 통과 영수증 없이 끝내기 시작한다
    comment = env.tracker.add_comment

    def posted_then_timed_out(*args: Any) -> None:
        comment(*args)
        raise JiraClientError("Jira network error on POST /rest/api/3/issue/X/comment: ReadTimeout")

    with monkeypatch.context() as patch:
        patch.setattr(env.tracker, "add_comment", posted_then_timed_out)
        with pytest.raises(TaskNotFinished):
            env.complete()
    env.node(key=env.moved_from() if alias else "")  # 증거 없는 첫 노드가 그 뒤에 생긴다
    env.sql("UPDATE public.task_hub_state SET lease_until = clock_timestamp() - interval '1 second' WHERE task_key = %s", env.key)
    before = env.observed()
    with pytest.raises(CompletionRefused, match="managed task"):
        env.complete()
    with session(env.dsn, env.tenant) as conn:
        assert conn.execute("SELECT count(*) AS n FROM public.task_hub_create_requests WHERE issue_key IS NOT NULL").fetchone()["n"] == 0
    assert env.observed() == before and before[4] is None

    env.sql("UPDATE public.task_hub_state SET lease_until = clock_timestamp() + interval '5 minutes' WHERE task_key = %s", env.key)
    before = env.observed()
    with pytest.raises(CompletionRefused, match="no stored pass"):  # 선점이 살아 있어도 통과 없이 이어 끝내지 못한다
        env.complete()
    assert env.observed() == before and before[4] is None


@pytest.mark.parametrize("alias", [False, True])
def test_no_node_is_planned_before_an_unmanaged_recovery_has_ended(env: Env, monkeypatch: pytest.MonkeyPatch, alias: bool) -> None:
    env.task(session_lease=False)
    comment = env.tracker.add_comment

    def posted_then_timed_out(*args: Any) -> None:
        comment(*args)
        raise JiraClientError("Jira network error on POST /rest/api/3/issue/X/comment: ReadTimeout")

    with monkeypatch.context() as patch:
        patch.setattr(env.tracker, "add_comment", posted_then_timed_out)
        with pytest.raises(TaskNotFinished):
            env.complete()
    key, done, planned = env.moved_from() if alias else env.key, [], []
    receipts = "SELECT issue_key FROM public.task_hub_create_requests"
    with PostgresKnowledgeRepository(env.dsn, pool_max_size=1, pool_timeout=5) as other, session(env.dsn, env.tenant) as blocker:
        blocker.execute("BEGIN")
        blocker.execute(f"{receipts} FOR UPDATE")  # 댓글 영수증을 확정하는 UPDATE가 이 행 잠금을 기다린다
        finishing = threading.Thread(target=lambda: done.append(env.complete()))
        planning = threading.Thread(target=lambda: planned.append(
            PostgresExecutionStore(other).add_node(env.tenant, key, "n1", repo="org/app", write_paths=["src/n1.py"]),
        ))
        finishing.start()
        finishing.join(timeout=0.6)  # 게이트는 지났고 영수증 확정에서 멈춰 있다
        planning.start()
        planning.join(timeout=0.6)
        assert finishing.is_alive() and planning.is_alive() and not planned, "the first node did not wait for the completion"
        blocker.execute("ROLLBACK")
        finishing.join(timeout=30)
        planning.join(timeout=30)
    assert done[0]["completed"] and done[0]["completion"]["asserted_by"] == "caller"
    assert planned  # 완료가 커밋된 뒤에야 계획된다
    with session(env.dsn, env.tenant) as conn:
        assert [row["issue_key"] for row in conn.execute(receipts).fetchall()] == [env.key]  # 빈 통과 영수증은 남지 않는다


@pytest.mark.parametrize("isolation", ["repeatable read", "serializable"])
@pytest.mark.parametrize("managed", [False, True])
def test_snapshot_isolation_refuses_before_the_task_can_be_called_unmanaged(env: Env, isolation: str, managed: bool) -> None:
    env.task()
    if managed:
        env.verify(env.node())
    else:
        env.node(key="ELSE-1")  # 원장에는 다른 이슈의 노드만 있다. 읽은 것만으로는 이 작업이 비관리다
        env.tracker.get_issue = lambda key, known=env.tracker.get_issue: SimpleNamespace(key=key) if key == "ELSE-1" else known(key)
    options = f"-c default_transaction_isolation={isolation.replace(' ', chr(92) + ' ')}"
    with PostgresKnowledgeRepository(make_conninfo(env.dsn, options=options), pool_max_size=1, pool_timeout=5) as repo:
        env.hub = TaskHubService(env.tracker, PostgresTaskStateStore(repo))
        env.refused(match="read committed")
