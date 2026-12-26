"""관리 대상 작업의 완료 게이트(tasks/completion.py) 계약.

실행 원장(038)에 노드가 있는 작업은 유효한 lease와 신뢰된 독립 통과 증거가 모두 있어야 complete_task가
Jira를 건드린다. 원장에 노드가 없는 작업은 이전과 똑같이 끝난다. PostgreSQL 준비 규칙은 test_execution_1d와 같다.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

import pytest
from pydantic import ValidationError
from test_execution_1d import dsn, expire, session  # noqa: F401 - dsn은 모듈 범위 fixture다
from test_task_hub import OWNER, FakeJiraTracker, _mcp_call

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.api.app import create_app
from knowgate.config import Settings
from knowgate.tasks import PostgresTaskStateStore, TaskHubService
from knowgate.tasks.completion import CompletionRefused
from knowgate.tasks.execution_store import PostgresExecutionStore
from knowgate.tasks.models import ClaimTaskInput, CompleteTaskInput

TENANT = OWNER.tenant_id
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

    def task(self) -> str:
        """In Progress로 선점된 새 티켓. 원장에는 아직 아무것도 없다."""
        self.key = self.tracker.create_issue(project_key="EXE" + uuid4().hex[:7].upper(), summary="Work").key
        self.claim = {"task_key": self.key, "device": "fixture", "agent": "codex", "lease_id": uuid4()}
        self.hub.claim_task(OWNER, ClaimTaskInput(**self.claim))
        return self.key

    def node(self, node_id: str = "n1", *, head_sha: str | None = SHA, tenant: str = TENANT, key: str = "") -> dict[str, Any]:
        """구현자가 lease를 잡고 head_sha를 기록한 실행 노드."""
        key = key or self.key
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

    def complete(self, **extra: Any) -> dict[str, Any]:
        assert self.claim is not None
        return self.hub.complete_task(OWNER, CompleteTaskInput(**self.claim, summary="Done", **extra))

    def observed(self) -> tuple[Any, ...]:
        """거부된 호출이 바꾸면 안 되는 것: Jira 상태와 댓글, Task Hub 선점과 완료 기록."""
        issue = self.tracker.get_issue(self.key)
        state = self.hub.state_store.get_state(TENANT, self.key)
        return issue.status, [c.body for c in issue.comments], state.lease_id, state.lease_until, state.completion, state.updated_at

    def refused(self, call: Callable[[], Any] | None = None, match: str = "") -> None:
        before = self.observed()
        with pytest.raises(CompletionRefused, match=match):
            (call or self.complete)()
        assert self.observed() == before
        assert before[0] == "진행 중" and before[2] == self.claim["lease_id"]


@pytest.fixture
def env(dsn: str) -> Iterator[Env]:  # noqa: F811
    with PostgresKnowledgeRepository(dsn, pool_max_size=4) as repo:
        tracker, ledger = FakeJiraTracker(), PostgresExecutionStore(repo)
        yield Env(TaskHubService(tracker, PostgresTaskStateStore(repo), execution_store=ledger), tracker, ledger, dsn)


def test_unmanaged_task_completes_as_before(env: Env) -> None:
    env.task()
    env.node(tenant="other-tenant")  # 다른 테넌트의 원장은 이 작업을 관리 대상으로 만들지 않는다
    done = env.complete(verification=RECEIPT)
    assert done["completed"] and done["status"] == "완료"
    assert done["completion"]["asserted_by"] == "caller" and done["completion"]["verification"] == RECEIPT
    assert env.complete(verification=RECEIPT)["replayed"]


def test_service_without_ledger_keeps_the_old_behaviour(env: Env) -> None:
    env.hub = TaskHubService(env.tracker, env.hub.state_store)
    env.task()
    env.node()
    assert env.complete()["completion"]["asserted_by"] == "caller"


@pytest.mark.parametrize("extra", [{}, {"force": True}, {"verification": RECEIPT}, {"artifacts": [SHA, "sha256:" + ARTIFACT]}])
def test_managed_task_without_evidence_is_refused_before_jira(env: Env, extra: dict[str, Any]) -> None:
    env.task()
    env.node()
    env.refused(lambda: env.complete(**extra), match="independent_verification")


def test_mcp_complete_task_cannot_bypass_or_declare_unmanaged(env: Env) -> None:
    cfg = Settings(knowgate_storage_backend="memory", knowgate_auth_mode="demo", knowgate_auto_seed=False,
                   knowgate_default_tenant=TENANT, knowgate_default_workspace="main", knowgate_default_user=OWNER.user_id,
                   knowgate_default_roles="", knowgate_embed_provider="deterministic", knowgate_chat_provider="deterministic")
    adapter = create_app(cfg, task_hub=env.hub, serve_http=False).state.mcp_adapter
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
    env.ledger.checkpoint(TENANT, env.key, "n1", node["lease_id"], last_step="fixed", next_action="verify", head_sha=OTHER_SHA)


def _stale_attempt(env: Env, node: dict[str, Any]) -> None:
    env.verify(node)
    expire(env.dsn, TENANT, "n1")
    env.ledger.claim_node(TENANT, env.key, "n1", holder="implementer")


def _expired_lease(env: Env, node: dict[str, Any]) -> None:
    env.verify(node)
    expire(env.dsn, TENANT, "n1")


def _failed_node(env: Env, node: dict[str, Any]) -> None:
    env.verify(node)
    env.ledger.finish_node(TENANT, env.key, "n1", node["lease_id"], status="failed")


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
    env.task()
    env.verify(env.node())
    env.refused(match="binding_mismatch:policy_digest")


def test_unreadable_ledger_refuses(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    env.task()
    env.verify(env.node())

    def broken(tenant_id: str) -> Any:
        raise RuntimeError("postgresql://user:secret@host/db is down")

    monkeypatch.setattr(env.ledger, "_tx", broken)
    before = env.observed()
    with pytest.raises(CompletionRefused) as caught:
        env.complete()
    assert "secret" not in str(caught.value) and env.observed() == before


def test_node_planned_under_the_requested_key_still_gates_a_moved_issue(env: Env) -> None:
    env.task()
    old = "OLD-" + env.key.split("-")[1]
    env.tracker.issues[old] = env.tracker.get_issue(env.key)  # Jira는 옮겨진 이슈의 옛 키에도 답한다
    env.node(key=old)
    env.claim["task_key"] = old
    env.refused(match="independent_verification")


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
        env.ledger.finish_node(TENANT, env.key, "n1", first["lease_id"], status="done")

    done = env.complete(verification=RECEIPT)

    trusted = {
        "sources": ["trusted_ci", "trusted_isolated_verifier"], "evidence_digests": digests,
        "nodes": {f"{env.key}/n1": SHA, f"{env.key}/n2": SHA}, "caller": RECEIPT,
    }
    assert done["completed"] and done["status"] == "완료" and not done["hub_state"]["active"]
    assert done["completion"]["asserted_by"] == "trusted_evidence" and done["completion"]["verification"] == trusted
    stored = env.hub.state_store.get_state(TENANT, env.key).completion
    assert stored.asserted_by == "trusted_evidence" and stored.verification.model_dump() == trusted
    comment = env.tracker.get_issue(env.key).comments[-1].body
    assert all(digest in comment for digest in digests) and "trusted_ci" in comment

    expire(env.dsn, TENANT, "n2")  # 끝난 뒤의 같은 입력 재시도는 원장 상태와 무관하게 영수증을 돌려준다
    replay = env.complete(verification=RECEIPT)
    assert replay["replayed"] and replay["completion"]["verification"] == trusted
