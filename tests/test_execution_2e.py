"""격리 실행 러너(tasks/runner.py)와 설정·앱·MCP 연결의 계약.

기본값은 off다. off에서는 설정, create_app, MCP 도구 목록이 이전과 같고 러너는 모든 호출을 거부한다.
observe는 계획·정책·증거를 평가해 관찰 결과만 남기고 원장, Jira, 외부 호출에 아무것도 쓰지 않는다.
enforce는 계획 등록부터 관리 대상 작업 완료까지 Wave 1·2 게이트를 모두 거친다.
PostgreSQL 준비 규칙과 픽스처는 tests/test_execution_1d.py, tests/test_execution_2c.py와 같다.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from collections.abc import Callable
from datetime import timedelta
from typing import Any
from uuid import uuid4

import pytest
from pydantic import ValidationError
from test_execution_1d import OTHER_SHA, SHA, count, dsn, expire, session  # noqa: F401 - dsn은 모듈 범위 fixture다
from test_execution_2c import Env, env  # noqa: F401 - env는 fixture다
from test_task_hub import OWNER, _mcp_call

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.api.app import create_app
from knowgate.config import ExecutionConfigError, Settings
from knowgate.tasks import (
    InMemoryTaskStateStore,
    PostgresTaskStateStore,
    TaskHubService,
)
from knowgate.tasks.collect import CollectError, store_evidence
from knowgate.tasks.completion import CHECK, CompletionGate
from knowgate.tasks.decision import (
    ApprovalAnswer,
    DecisionService,
    DecisionToken,
    UntrustedApproval,
)
from knowgate.tasks.dispatch import AwaitingDecision, ExecutionGrant, PolicyDenied
from knowgate.tasks.effects import EffectBlocked
from knowgate.tasks.evidence import EvidenceOutcome, EvidenceRecord, EvidenceSource
from knowgate.tasks.execution_store import (
    DecisionRejected,
    ExecutionError,
    NodeNotReady,
    PostgresExecutionStore,
    StaleLease,
)
from knowgate.tasks.models import CompleteTaskInput
from knowgate.tasks.plan import ExecutionPlan, InvalidPlanError, PlanNode
from knowgate.tasks.policy import DEFAULT_TABLE, ActionPolicyTable, Approval, decide
from knowgate.tasks.runner import ExecutionRunner, PlanBinding, RunnerRefused
from knowgate.tasks.scheduler import PLAN_NODE, NodeState

KEY_HEX = hashlib.sha256(b"2e issuer").hexdigest()
KEY, OTHER_KEY = bytes.fromhex(KEY_HEX), hashlib.sha256(b"another issuer").digest()
TARGET = "org/app@production"
TABLES = ("nodes", "path_locks", "evidence", "decisions", "effects")
APP = {
    "knowgate_storage_backend": "memory", "knowgate_auth_mode": "demo", "knowgate_auto_seed": False,
    "knowgate_default_tenant": OWNER.tenant_id, "knowgate_default_workspace": "main", "knowgate_default_user": OWNER.user_id,
    "knowgate_default_roles": "", "knowgate_embed_provider": "deterministic", "knowgate_chat_provider": "deterministic",
}


def step(node_id: str, action: str, *, depends_on: tuple[str, ...] = (), path: str = "") -> PlanNode:
    return PlanNode(node_id, f"do {node_id}", ("nothing else",), ("pytest",), action, (path or f"src/{node_id}.py",), 50, depends_on)


def bound(env_or_tenant: Any, *nodes: PlanNode, **extra: Any) -> PlanBinding:
    tenant, key = (env_or_tenant.tenant, env_or_tenant.key) if isinstance(env_or_tenant, Env) else (env_or_tenant, "T-1")
    return PlanBinding(tenant, key, extra.pop("repo", "org/app"), ExecutionPlan("plan-2e", nodes), **extra)


def answer(source: str = "user_direct", text: str = "배포해도 됩니다") -> ApprovalAnswer:
    return ApprovalAnswer(source=source, verdict="approved", text=text, text_sha256=hashlib.sha256(text.encode()).hexdigest())


def proof(runner: ExecutionRunner, plan: PlanBinding, grant: ExecutionGrant, **changes: Any) -> EvidenceRecord:
    fields = {
        "binding": runner.evidence_binding(plan, grant, base_sha=OTHER_SHA), "check_name": CHECK,
        "outcome": EvidenceOutcome.PASSED, "source": EvidenceSource.TRUSTED_CI, "run_id": "run-1", "verifier": "verifier",
        "artifact_digest": "sha256:" + "e" * 64,
    } | changes
    return EvidenceRecord(**fields)


def work(runner: ExecutionRunner, plan: PlanBinding, node_id: str, **dispatch: Any) -> ExecutionGrant:
    """노드를 받아 커밋을 기록하고 독립 검증 증거까지 남긴다. 완료 보고는 호출한 쪽이 한다."""
    grant = runner.dispatch(plan, node_id, holder="executor-1", **dispatch)
    runner.checkpoint(plan, grant, last_step="built", next_action="verify", head_sha=SHA)
    runner.record_evidence(plan, grant, proof(runner, plan, grant))
    return grant


def finish(runner: ExecutionRunner, plan: PlanBinding, grant: ExecutionGrant, **extra: Any) -> dict[str, Any]:
    return runner.complete_node(plan, grant, head_sha=SHA, changed_paths=[f"src/{grant.node_id}.py"], added_lines=3, deleted_lines=1, **extra)


def rows(env: Env) -> dict[str, int]:  # noqa: F811
    with session(env.dsn, env.tenant) as conn:
        return {table: count(conn, table) for table in TABLES}


def done(env: Env) -> CompleteTaskInput:  # noqa: F811
    return CompleteTaskInput(**env.claim, summary="Done")


class External:
    """외부 시스템 대역. 호출될 때마다 기록한다."""

    def __init__(self) -> None:
        self.calls: list[Any] = []

    def __call__(self, intent: Any) -> dict[str, Any]:
        self.calls.append(intent)
        return {"deployment": "d-1"}


# 기본값 off와 설정


def test_default_is_off_and_app_and_mcp_are_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("EXECUTION_MODE", "EXECUTION_SIGNING_KEY", "EXECUTION_POLICY_KILL_SWITCHES"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv("KNOWGATE_" + name, raising=False)
    cfg = Settings(_env_file=None)
    assert (cfg.execution_mode, cfg.execution_signing_key, cfg.execution_policy_kill_switches) == ("off", None, ())
    assert cfg.execution_signing_key_bytes() is None
    off = create_app(Settings(_env_file=None, **APP), serve_http=False)
    watching = create_app(Settings(_env_file=None, **APP, execution_mode="observe"), serve_http=False)
    assert off.state.execution_runner is None and off.state.mcp_adapter.execution_runner is None
    assert watching.state.execution_runner.mode == "observe"
    listed = [app.state.mcp_adapter.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) for app in (off, watching)]
    assert listed[0] == listed[1] and off.state.mcp_adapter.tools_hash == watching.state.mcp_adapter.tools_hash
    assert {tool["name"] for tool in listed[0]["result"]["tools"]} == {
        "ask_knowgate", "list_knowgate_documents", "verify_knowgate_document", "report_knowgate_wrong_answer",
    }
    assert [route.path for route in off.routes] == [route.path for route in watching.routes]


def test_settings_read_mode_key_and_kill_switches_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KNOWGATE_EXECUTION_MODE", "enforce")
    monkeypatch.setenv("EXECUTION_SIGNING_KEY", "hex:" + KEY_HEX)
    monkeypatch.setenv("EXECUTION_POLICY_KILL_SWITCHES", "deploy, payment")
    cfg = Settings(_env_file=None)
    assert (cfg.execution_mode, cfg.execution_policy_kill_switches) == ("enforce", ("deploy", "payment"))
    assert cfg.execution_signing_key_bytes() == KEY
    assert KEY_HEX not in repr(cfg) and KEY_HEX not in str(cfg.model_dump())
    for name in ("EXECUTION_POLICY_KILL_SWITCHES", "KNOWGATE_EXECUTION_POLICY_KILL_SWITCHES"):
        monkeypatch.setenv(name, '["deploy", "payment"]')
        assert Settings(_env_file=None).execution_policy_kill_switches == ("deploy", "payment")
        monkeypatch.setenv(name, "null")  # 명시한 null은 "스위치 없음"이 아니다
        with pytest.raises(ExecutionConfigError):
            Settings(_env_file=None)
        monkeypatch.delenv(name)
    plain = Settings(_env_file=None, execution_signing_key="k" * 32, execution_policy_kill_switches=["deploy"])
    assert plain.execution_signing_key_bytes() == b"k" * 32 and plain.execution_policy_kill_switches == ("deploy",)


@pytest.mark.parametrize("given", [
    {"execution_mode": "bogus"}, {"execution_mode": "ENFORCE "}, {"execution_mode": True},
    {"execution_mode": "enforce"},  # 서명 키 없음
    {"execution_mode": "enforce", "execution_signing_key": "s3cret-too-short"},
    {"execution_mode": "enforce", "execution_signing_key": "hex:" + KEY_HEX[:62]},
    {"execution_mode": "enforce", "execution_signing_key": "hex:not-hex-" + KEY_HEX},
    {"execution_mode": "observe", "execution_signing_key": "base64:s3cret-not-base64!"},
    {"execution_policy_kill_switches": "Deploy!"}, {"execution_policy_kill_switches": ["deploy", "배포"]},
    {"execution_policy_kill_switches": ["de ploy"]}, {"execution_policy_kill_switches": [""]},
])
def test_invalid_execution_settings_fail_closed_without_showing_the_key(given: dict[str, Any]) -> None:
    with pytest.raises((ValidationError, RuntimeError)) as caught:
        Settings(_env_file=None, **given)
    key = str(given.get("execution_signing_key", KEY_HEX)).removeprefix("hex:").removeprefix("base64:")
    assert key not in str(caught.value) and key not in repr(caught.value)


@pytest.mark.parametrize("given", [
    *({"execution_policy_kill_switches": value} for value in (",", " , ", "read,,write", "a,", ",a", ["deploy", None], None, 7, "null", " NULL ", "None", '["deploy", null]', "{}")),
    *({"execution_signing_key": value} for value in (
        1234567890123, b"s3cret-bytes-0123456789abcdef0123456789", ["s3cret-list"], {"k": "s3cret-dict"}, True, "s3cret-short",
    )),
])
def test_malformed_kill_switches_and_keys_raise_a_config_error_that_shows_no_value(given: dict[str, Any]) -> None:
    with pytest.raises(ExecutionConfigError) as caught:
        Settings(_env_file=None, **{"execution_mode": "enforce", "execution_signing_key": "hex:" + KEY_HEX} | given)
    shown = str(caught.value) + repr(caught.value) + repr(caught.value.__cause__)
    assert "s3cret" not in shown and "1234567890123" not in shown and caught.value.__cause__ is None


def test_enforce_without_a_postgres_ledger_refuses_to_start() -> None:
    cfg = Settings(_env_file=None, **APP, execution_mode="enforce", execution_signing_key="hex:" + KEY_HEX)
    with pytest.raises(RuntimeError, match="PostgreSQL") as caught:
        create_app(cfg, serve_http=False)
    assert KEY_HEX not in str(caught.value)


@pytest.mark.parametrize(("given", "error"), [
    ({"mode": "bogus"}, ValueError), ({"mode": None}, ValueError), ({"mode": "enforce"}, ValueError),
    ({"mode": "enforce", "signing_key": KEY[:31]}, ValueError), ({"mode": "enforce", "signing_key": KEY_HEX}, ValueError),
    ({"mode": "observe", "signing_key": b"short"}, ValueError),
    ({"mode": "enforce", "signing_key": KEY}, ValueError),  # 원장 없음
    ({"mode": "observe", "kill_switches": ["Deploy!"]}, ValueError), ({"mode": "observe", "kill_switches": "deploy"}, TypeError),
    ({"mode": "observe", "table": ActionPolicyTable(version=DEFAULT_TABLE.version, actions={}, mode="observe_only")}, ValueError),
])
def test_runner_refuses_an_invalid_configuration(given: dict[str, Any], error: type[Exception]) -> None:
    with pytest.raises(error) as caught:
        ExecutionRunner(None, **given)
    assert KEY_HEX not in str(caught.value) and repr(KEY) not in str(caught.value)


def test_signing_key_never_shows_in_repr_status_or_logs(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    runner = ExecutionRunner(None, mode="observe", signing_key=KEY, kill_switches=["payment"])
    runner.observe(bound("tenant-a", step("n1", "deploy")))
    with pytest.raises(RunnerRefused):
        runner.issue_decision(bound("tenant-a", step("n1", "deploy")), "n1", target=TARGET, head_sha=SHA, answer=answer(), ttl=timedelta(minutes=5))
    shown = repr(runner) + str(runner.status()) + json.dumps([seen.to_dict() for seen in runner.observations]) + caplog.text
    assert KEY_HEX not in shown and repr(KEY) not in shown and str(KEY) not in shown
    assert runner.status() == {
        "mode": "observe", "kill_switches": ["payment"], "policy_version": "1.0", "policy_digest": runner.policy_digest,
        "signing_key": "set", "ledger": False, "task_hub": False, "observations": 1,
    }
    assert not hasattr(runner, "__dict__")  # 인스턴스에 메서드를 바꿔 끼울 수 없다


# off와 observe: 쓰기 0건


def refusals(runner: ExecutionRunner, plan: PlanBinding, grant: ExecutionGrant, env: Env, call: External) -> None:  # noqa: F811
    """실행 호출마다 RunnerRefused여야 하고, 그동안 원장·Jira·외부 호출에 아무 변화가 없어야 한다."""
    before, ledger = env.observed(), rows(env)
    for attempt in (
        lambda: runner.register(plan),
        lambda: runner.views(plan),
        lambda: runner.dispatch(plan, "n1", holder="executor-1"),
        lambda: runner.checkpoint(plan, grant, last_step="built", next_action="verify", head_sha=SHA),
        lambda: runner.evidence_binding(plan, grant, base_sha=OTHER_SHA),
        lambda: runner.issue_decision(plan, "n1", target=TARGET, head_sha=SHA, answer=answer(), ttl=timedelta(minutes=5)),
        lambda: runner.perform_effect(plan, grant, target=TARGET, payload={"ref": "main"}, base_sha=OTHER_SHA, call=call),
        lambda: finish(runner, plan, grant),
        lambda: runner.complete_task(env.owner, done(env)),
        lambda: runner.attach(env.hub),
    ):
        with pytest.raises(RunnerRefused):
            attempt()
    assert (env.observed(), rows(env), call.calls) == (before, ledger, [])
    assert type(env.hub.completion_gate) is CompletionGate and env.hub.completion_gate.policy_digest is None


def a_grant(plan: PlanBinding) -> ExecutionGrant:
    return ExecutionGrant(plan.tenant_id, plan.task_key, "n1", uuid4(), 1, "executor-1", None, "0" * 64, "0" * 64, "1.0", plan.repo, "deploy", 50, ("src/n1.py",))


def test_off_runner_refuses_every_call_with_zero_writes(env: Env) -> None:  # noqa: F811
    env.task()
    runner, plan, call = ExecutionRunner(env.ledger, mode="off", signing_key=KEY), bound(env, step("n1", "deploy")), External()
    refusals(runner, plan, a_grant(plan), env, call)
    with pytest.raises(RunnerRefused):
        runner.observe(plan)
    assert rows(env) == dict.fromkeys(TABLES, 0) and not runner.observations


def test_observe_reports_what_enforcement_would_do_and_writes_nothing(env: Env) -> None:  # noqa: F811
    env.task()
    runner, call = ExecutionRunner(env.ledger, mode="observe", signing_key=KEY, kill_switches=["payment"]), External()
    plan = bound(
        env, step("read", "ci_test"), step("edit", "file_edit", depends_on=("read",)), step("n1", "deploy", depends_on=("edit",)),
        step("leak", "secret_commit"), step("pay", "payment"), step("push", "private_push"),
        effects={"push": ["public_remote"]},
    )
    grant = a_grant(plan)
    current = runner.evidence_binding(plan, grant, base_sha=OTHER_SHA, head_sha=SHA)
    passed = EvidenceRecord(
        binding=current, check_name=CHECK, outcome=EvidenceOutcome.PASSED, source=EvidenceSource.TRUSTED_CI, run_id="run-1",
        verifier="verifier", artifact_digest="sha256:" + "e" * 64,
    )
    seen = runner.observe(plan, evidence={
        "read": (current.model_copy(update={"node_id": "read"}), "executor-1", [passed.model_copy(update={"binding": current.model_copy(update={"node_id": "read"})})]),
        "edit": (current.model_copy(update={"node_id": "edit"}), "executor-1", [passed.model_copy(update={"source": EvidenceSource.CALLER_ASSERTED})]),
    })
    by_node = {node.node_id: node for node in seen.nodes}
    assert {name: (node.required, node.outcome, node.would_dispatch, node.effect_gate) for name, node in by_node.items()} == {
        "read": ("HOOTL", "allow", True, None), "edit": ("HOTL", "allow_and_report", True, None),
        "n1": ("HITL", "await_approval", False, "approval"), "leak": ("DENY", "deny", False, "policy"),
        "pay": ("DENY", "deny", False, "policy"), "push": ("HITL", "await_approval", False, "approval"),
    }
    assert (by_node["read"].evidence, by_node["edit"].evidence, by_node["n1"].evidence) == ("satisfied", "unsatisfied", "not_given")
    assert seen.plan_digest and seen.waves[0] == ("leak", "pay", "push", "read") and not seen.violations
    assert seen.mode == "observe" and seen.policy_digest == runner.policy_digest
    assert [text.split(":")[0] for text in seen.differences] == ["edit", "leak", "leak", "n1", "n1", "pay", "pay", "push", "push"]
    # 유효한 승인과 콜백을 줘도 관찰일 뿐이다.
    approved = runner.observe(plan, approvals={"n1": [Approval("deploy", "user_direct")], "leak": [Approval("secret_commit", "user_direct")]})
    assert {node.node_id: node.would_dispatch for node in approved.nodes if node.node_id in ("n1", "leak")} == {"n1": True, "leak": False}
    broken = runner.observe(bound(env, step("n1", "deploy", depends_on=("missing",))))
    assert broken.violations == ("unknown_dependency",) and not broken.nodes and broken.plan_digest is None
    assert list(runner.observations) == [seen, approved, broken] and json.dumps(seen.to_dict())
    refusals(runner, plan, grant, env, call)
    assert rows(env) == dict.fromkeys(TABLES, 0)
    with pytest.raises(TypeError):
        runner.observe(plan, approvals={"n1": [{"action": "deploy", "source": "user_direct"}]})
    with pytest.raises(TypeError):
        runner.observe(ExecutionPlan("plan-2e", (step("n1", "deploy"),)))


@pytest.mark.parametrize("given", [
    {"tenant_id": 1}, {"task_key": " "}, {"repo": b"org/app"}, {"labels": "oversight:hitl"}, {"labels": [1]},
    {"effects": {"n1": "public_remote"}}, {"effects": {1: ["public_remote"]}}, {"effects": ["n1"]},
])
def test_plan_binding_takes_exact_types_and_reads_each_input_once(given: dict[str, Any]) -> None:
    fields = {"tenant_id": "tenant-a", "task_key": "T-1", "repo": "org/app", "plan": ExecutionPlan("plan-2e", (step("n1", "deploy"),))} | given
    with pytest.raises((TypeError, ValueError)):
        PlanBinding(**fields)
    once = PlanBinding("tenant-a", "T-1", "org/app", ExecutionPlan("p", iter([step("n1", "deploy")])), labels=iter(["oversight:hitl"]), effects={"n1": iter(["spend"])})
    assert (once.labels, dict(once.effects), len(once.plan.nodes)) == (("oversight:hitl",), {"n1": ("spend",)}, 1)
    with pytest.raises(InvalidPlanError):
        PlanBinding("tenant-a", "T-1", "org/app", {"plan_id": "p", "nodes": []})


# enforce


def enforcing(env: Env, **extra: Any) -> ExecutionRunner:  # noqa: F811
    runner = ExecutionRunner(env.ledger, mode="enforce", signing_key=KEY, **extra)
    runner.attach(env.hub)
    return runner


def test_enforce_runs_a_plan_to_a_managed_completion(env: Env) -> None:  # noqa: F811
    env.task()
    runner = enforcing(env)
    plan = bound(env, step("n1", "file_edit"), step("n2", "ci_test", depends_on=("n1",)))
    assert [row["node_id"] for row in runner.register(plan)] == ["n1", "n2"] and runner.register(plan)
    with pytest.raises(NodeNotReady, match="waits on n1"):
        runner.dispatch(plan, "n2", holder="executor-2")
    grant = runner.dispatch(plan, "n1", holder="executor-1")
    assert runner.views(plan)["n1"].state is NodeState.RUNNING
    with pytest.raises(ValueError, match="separate executor"):
        runner.dispatch(plan, "n2", holder=runner.coordinator)
    runner.checkpoint(plan, grant, last_step="built", next_action="verify", head_sha=SHA)
    env.refused(lambda: runner.complete_task(env.owner, done(env)), match="independent_verification")
    for bad, code in (
        ({"source": EvidenceSource.CALLER_ASSERTED}, "source_untrusted"),
        ({"check_name": "lint"}, "check_name"), ({"check_name": ""}, "check_name"),  # 다른 검사가 필수 검사로 둔갑하지 못한다
        ({"binding": runner.evidence_binding(plan, grant, base_sha=OTHER_SHA).model_copy(update={"contract_digest": "sha256:" + "f" * 64})}, "binding_mismatch"),
        ({"binding": runner.evidence_binding(plan, grant, base_sha=OTHER_SHA).model_copy(update={"policy_digest": "sha256:" + "f" * 64})}, "binding_mismatch"),
    ):
        with pytest.raises(CollectError, match=code):
            runner.record_evidence(plan, grant, proof(runner, plan, grant, **bad))
    lint = type("Lint", (str,), {"__ne__": lambda self, other: False, "__eq__": lambda self, other: True, "__hash__": str.__hash__})("lint")
    with pytest.raises(CollectError, match="check_name"):  # 비교를 바꿔 끼운 str 하위형도 필수 검사 이름이 되지 못한다
        runner.record_evidence(plan, grant, proof(runner, plan, grant).model_copy(update={"check_name": lint}))
    assert rows(env)["evidence"] == 0
    runner.record_evidence(plan, grant, proof(runner, plan, grant))
    assert finish(runner, plan, grant)["status"] == "done"
    env.refused(lambda: runner.complete_task(env.owner, done(env)), match="n2")  # 남은 노드에는 lease도 증거도 없다
    assert finish(runner, plan, work(runner, plan, "n2"))["status"] == "done"
    completed = runner.complete_task(env.owner, done(env))
    assert completed["completed"] and completed["completion"]["asserted_by"] == "trusted_evidence"
    assert runner.complete_task(env.owner, done(env))["replayed"]
    assert rows(env) == {"nodes": 3, "path_locks": 0, "evidence": 2, "decisions": 0, "effects": 0}


def test_hitl_node_waits_for_a_signed_decision_and_its_effect_runs_once(env: Env) -> None:  # noqa: F811
    env.task()
    runner, call = enforcing(env), External()
    plan = bound(env, step("n1", "deploy"), step("n2", "deploy"))
    runner.register(plan)
    for _ in range(2):  # 다시 물어도 같은 자리에서 기다린다
        with pytest.raises(AwaitingDecision, match="HITL"):
            runner.dispatch(plan, "n1", holder="executor-1")
    assert runner.views(plan)["n1"].state is NodeState.WAITING_DECISION and rows(env)["path_locks"] == 0
    with pytest.raises(TypeError):  # 호출자가 만든 승인 객체는 받지 않는다
        runner.dispatch(plan, "n1", holder="executor-1", tokens=[Approval("deploy", "user_direct")])
    with pytest.raises(UntrustedApproval, match="user_direct"):
        runner.issue_decision(plan, "n1", target=TARGET, head_sha=SHA, answer=answer("ticket_comment"), ttl=timedelta(minutes=5))
    forged = DecisionService(env.ledger, OTHER_KEY).issue(
        env.tenant, env.key, "n1", policy=decide(DEFAULT_TABLE, "deploy"), target=TARGET, head_sha=SHA, answer=answer(), ttl=timedelta(minutes=5),
    )
    with pytest.raises(UntrustedApproval, match="proof"):
        runner.dispatch(plan, "n1", holder="executor-1", tokens=[forged])
    token = runner.issue_decision(plan, "n1", target=TARGET, head_sha=SHA, answer=answer(), ttl=timedelta(minutes=5))
    assert type(token) is DecisionToken and KEY_HEX not in repr(token)
    with pytest.raises(DecisionRejected, match="node_id"):
        runner.dispatch(plan, "n2", holder="executor-1", tokens=[token])
    grant = work(runner, plan, "n1", tokens=[token])
    effect = {"target": TARGET, "payload": {"ref": "main"}, "base_sha": OTHER_SHA, "call": call}
    with pytest.raises(EffectBlocked, match="approval"):
        runner.perform_effect(plan, grant, **effect)
    with pytest.raises(UntrustedApproval, match="proof"):
        runner.perform_effect(plan, grant, **effect, token=forged)
    with pytest.raises(DecisionRejected, match="target"):
        runner.perform_effect(plan, grant, **effect | {"target": "org/app@staging"}, token=token)
    assert (call.calls, rows(env)["effects"]) == ([], 0)
    confirmed = runner.perform_effect(plan, grant, **effect, token=token)
    assert confirmed["status"] == "confirmed" and confirmed["receipt"] == {"deployment": "d-1"} and len(call.calls) == 1
    assert runner.perform_effect(plan, grant, **effect, token=token) == confirmed and len(call.calls) == 1  # 재실행은 영수증만 돌려준다
    assert rows(env) | {"nodes": 0} == {"nodes": 0, "path_locks": 1, "evidence": 1, "decisions": 2, "effects": 1}
    with pytest.raises(DecisionRejected):  # 쓴 증표로는 다른 실행을 시작할 수 없다
        runner.dispatch(plan, "n1", holder="executor-2", tokens=[token], retry=True)
    assert finish(runner, plan, grant, tokens=[token])["status"] == "done"
    # 증표 없이 결과를 보고하면 노드는 다시 결정을 기다리고, 작업 완료도 닫힌다.
    second = runner.issue_decision(plan, "n2", target=TARGET, head_sha=SHA, answer=answer(), ttl=timedelta(minutes=5))
    waiting = work(runner, plan, "n2", tokens=[second])
    with pytest.raises(AwaitingDecision):
        finish(runner, plan, waiting)
    assert runner.views(plan)["n2"].state is NodeState.WAITING_DECISION
    env.refused(lambda: runner.complete_task(env.owner, done(env)), match="n2")


def test_effect_needs_ledger_evidence_for_the_current_commit(env: Env) -> None:  # noqa: F811
    env.task()
    runner, call = enforcing(env), External()
    plan = bound(env, step("n1", "private_push"))
    runner.register(plan)
    grant = runner.dispatch(plan, "n1", holder="executor-1")
    effect = {"target": "org/app@wip", "payload": {"ref": "wip"}, "base_sha": OTHER_SHA, "call": call}
    with pytest.raises(EffectBlocked, match="checkpoint"):
        runner.perform_effect(plan, grant, **effect)
    runner.checkpoint(plan, grant, last_step="built", next_action="verify", head_sha=SHA)
    with pytest.raises(EffectBlocked, match="evidence"):
        runner.perform_effect(plan, grant, **effect)
    runner.record_evidence(plan, grant, proof(runner, plan, grant))
    with pytest.raises(TypeError):
        runner.perform_effect(plan, grant, **effect | {"call": None})
    assert call.calls == []
    assert runner.perform_effect(plan, grant, **effect)["status"] == "confirmed" and len(call.calls) == 1
    runner.checkpoint(plan, grant, last_step="amended", next_action="verify", head_sha=OTHER_SHA)
    with pytest.raises(EffectBlocked, match="evidence"):  # 커밋이 바뀌면 이전 증거로는 나가지 못한다
        runner.perform_effect(plan, grant, **effect)
    assert len(call.calls) == 1


def test_kill_switch_and_stop_take_effect_at_once(env: Env) -> None:  # noqa: F811
    env.task()
    runner, call = enforcing(env, kill_switches=["deploy"]), External()
    plan = bound(env, step("n1", "private_push"), step("n2", "deploy"), step("n3", "file_edit"))
    runner.register(plan)
    with pytest.raises(PolicyDenied, match="kill_switch:deploy"):
        runner.dispatch(plan, "n2", holder="executor-1")
    with pytest.raises(DecisionRejected, match="denied"):
        runner.issue_decision(plan, "n2", target=TARGET, head_sha=SHA, answer=answer(), ttl=timedelta(minutes=5))
    grant = work(runner, plan, "n1")
    before = env.hub.completion_gate.policy_digest
    assert before == "sha256:" + runner.policy_digest
    runner.kill("private_push")
    assert runner.status()["kill_switches"] == ["deploy", "private_push"]
    assert env.hub.completion_gate.policy_digest == "sha256:" + runner.policy_digest != before
    effect = {"target": "org/app@wip", "payload": {"ref": "wip"}, "base_sha": OTHER_SHA, "call": call}
    with pytest.raises(EffectBlocked, match="denied"):
        runner.perform_effect(plan, grant, **effect)
    with pytest.raises(ValueError):
        runner.kill("Not A Name")
    held = runner.dispatch(plan, "n3", holder="executor-3")
    ledger = rows(env)
    runner.stop()
    assert runner.mode == "off"
    for attempt in (
        lambda: runner.dispatch(plan, "n3", holder="executor-3", retry=True),
        lambda: runner.checkpoint(plan, held, last_step="built", next_action="verify", head_sha=SHA),
        lambda: runner.perform_effect(plan, grant, **effect),
        lambda: runner.complete_task(env.owner, done(env)),
    ):
        with pytest.raises(RunnerRefused):
            attempt()
    assert (call.calls, rows(env)) == ([], ledger)
    env.refused()  # 러너가 꺼져도 관리 대상 작업의 직접 완료는 계속 닫혀 있다


def before_lock(monkeypatch: pytest.MonkeyPatch, method: str, act: Callable[[], Any]) -> None:
    """원장이 method로 잠금을 잡으러 가는 첫 순간에 act를 실행한다. 잠금을 기다리는 동안 일어난 일의 대역이다."""
    original, pending = getattr(PostgresExecutionStore, method), [act]

    def waited(*args: Any) -> Any:
        if pending:
            pending.pop()()
        return original(*args)

    static = isinstance(PostgresExecutionStore.__dict__[method], staticmethod)
    monkeypatch.setattr(PostgresExecutionStore, method, staticmethod(waited) if static else waited)


@pytest.mark.parametrize("call", ["dispatch", "complete_node"])
def test_token_that_expires_while_the_lock_is_waited_for_opens_nothing(env: Env, monkeypatch: pytest.MonkeyPatch, call: str) -> None:  # noqa: F811
    env.task()
    runner, plan = enforcing(env), bound(env, step("n1", "deploy"))
    runner.register(plan)

    def issue(seconds: int) -> DecisionToken:
        return runner.issue_decision(plan, "n1", target=TARGET, head_sha=SHA, answer=answer(), ttl=timedelta(seconds=seconds))

    grant = work(runner, plan, "n1", tokens=[issue(300)]) if call == "complete_node" else None
    token = issue(1)
    before_lock(monkeypatch, "_locked_node", lambda: time.sleep(1.1))
    with pytest.raises(DecisionRejected):
        finish(runner, plan, grant, tokens=[token]) if grant else runner.dispatch(plan, "n1", holder="executor-1", tokens=[token])
    assert runner.views(plan)["n1"].state is (NodeState.RUNNING if grant else NodeState.WAITING_DECISION)
    assert rows(env)["path_locks"] == (1 if grant else 0)


@pytest.mark.parametrize("own", [True, False])
def test_expired_token_reports_a_result_only_if_this_attempts_own_effect_used_it(env: Env, own: bool) -> None:  # noqa: F811
    env.task()
    runner, plan = enforcing(env), bound(env, step("n1", "deploy"))
    runner.register(plan)
    terms = {"target": TARGET, "head_sha": SHA}
    grant = work(runner, plan, "n1", tokens=[runner.issue_decision(plan, "n1", **terms, answer=answer(), ttl=timedelta(minutes=5))])
    token = runner.issue_decision(plan, "n1", **terms, answer=answer(), ttl=timedelta(seconds=2))
    if own:
        runner.perform_effect(plan, grant, target=TARGET, payload={"ref": "main"}, base_sha=OTHER_SHA, call=External(), token=token)
    else:  # 다른 세션이 무관한 키로 써 버린 증표
        DecisionService(env.ledger, KEY).consume(
            token, used_by="elsewhere", tenant_id=env.tenant, task_key=env.key, node_id="n1", policy=decide(DEFAULT_TABLE, "deploy"), **terms,
        )
    time.sleep(2.1)
    if own:
        assert finish(runner, plan, grant, tokens=[token])["status"] == "done"
    else:
        with pytest.raises(DecisionRejected):
            finish(runner, plan, grant, tokens=[token])
    assert runner.views(plan)["n1"].state is (NodeState.DONE if own else NodeState.RUNNING)
    assert rows(env) | {"nodes": 0, "evidence": 0, "decisions": 0} == dict.fromkeys(TABLES, 0) | {"path_locks": 0 if own else 1, "effects": int(own)}


@pytest.mark.parametrize("plan_id", ["", "   "])
def test_blank_plan_id_is_refused_in_observe_and_enforce(env: Env, plan_id: str) -> None:  # noqa: F811
    env.task()
    plan = PlanBinding(env.tenant, env.key, "org/app", ExecutionPlan(plan_id, (step("n1", "ci_test"),)))
    seen = ExecutionRunner(env.ledger, mode="observe", signing_key=KEY).observe(plan)
    assert seen.violations == ("missing_plan_id",) and seen.plan_digest is None and not seen.nodes
    with pytest.raises(InvalidPlanError, match="plan_id"):
        enforcing(env).register(plan)
    assert rows(env)["nodes"] == 0


@pytest.mark.parametrize(("method", "event", "intents"), [
    ("_held", "failure", 0), ("_held", "kill", 0), ("_held", "stop", 0),  # 잠금을 기다리는 동안: 의도도 남지 않는다
    ("_still_held", "kill", 1), ("_still_held", "stop", 1),  # 의도가 커밋되는 사이: 결과를 모르는 의도만 남는다
    ("list_evidence", "kill", 1), ("list_evidence", "stop", 1),  # 호출 직전 마지막 증거 읽기를 기다리는 사이
    ("list_evidence", "expiry", 1), ("list_evidence", "takeover", 1),  # 그 사이 리스가 끝나거나 다른 실행자가 새 커밋을 올린다
])
def test_failure_kill_or_stop_while_an_effect_waits_makes_no_external_call(
    env: Env, monkeypatch: pytest.MonkeyPatch, method: str, event: str, intents: int,  # noqa: F811
) -> None:
    env.task()
    runner, call, plan = enforcing(env), External(), bound(env, step("n1", "private_push"))
    runner.register(plan)
    grant = work(runner, plan, "n1")
    failed = proof(runner, plan, grant, run_id="run-2", outcome=EvidenceOutcome.FAILED)

    def takeover() -> None:
        expire(env.dsn, env.tenant, "n1")
        runner.checkpoint(plan, runner.dispatch(plan, "n1", holder="executor-2"), last_step="rebuilt", next_action="verify", head_sha=OTHER_SHA)

    with PostgresKnowledgeRepository(env.dsn, pool_max_size=1) as other:
        before_lock(monkeypatch, method, {
            "failure": lambda: store_evidence(PostgresExecutionStore(other), failed), "kill": lambda: runner.kill("ci_test"),
            "stop": runner.stop, "expiry": lambda: expire(env.dsn, env.tenant, "n1"), "takeover": takeover,
        }[event])
        with pytest.raises((EffectBlocked, RunnerRefused, StaleLease)):
            runner.perform_effect(plan, grant, target="org/app@wip", payload={}, base_sha=OTHER_SHA, call=call)
    with session(env.dsn, env.tenant) as conn:
        assert call.calls == [] and (count(conn, "effects"), count(conn, "effects", "status = 'confirmed'")) == (intents, 0)


def test_directory_over_guarded_paths_needs_the_token_for_its_effect_too(env: Env) -> None:  # noqa: F811
    env.task()
    runner, call, plan = enforcing(env), External(), bound(env, step("n1", "file_edit", path="db"))
    runner.register(plan)
    with pytest.raises(AwaitingDecision, match="HITL"):  # db 아래에는 db/migrations/* 규칙이 걸린다
        runner.dispatch(plan, "n1", holder="executor-1")
    token = runner.issue_decision(plan, "n1", target=TARGET, head_sha=SHA, answer=answer(), ttl=timedelta(minutes=5))
    grant = work(runner, plan, "n1", tokens=[token])
    effect = {"target": TARGET, "payload": {}, "base_sha": OTHER_SHA, "call": call}
    with pytest.raises(EffectBlocked, match="approval"):
        runner.perform_effect(plan, grant, **effect)
    assert call.calls == []
    assert runner.perform_effect(plan, grant, **effect, token=token)["status"] == "confirmed" and len(call.calls) == 1


@pytest.mark.parametrize("case", ["fake", "alias", "partial", "leased", "leased alias"])
def test_plan_row_without_a_complete_registered_plan_always_closes_completion(env: Env, case: str) -> None:  # noqa: F811
    env.task()
    runner = enforcing(env)
    plan = bound(env, step("n1", "file_edit"), step("n2", "ci_test"), repo=f"org/{env.key.lower()}")
    key = env.moved_from() if "alias" in case else env.key  # alias: 이슈의 옛 키 아래에 그 행만 있다
    if case == "partial":  # 등록이 n2를 넣기 전에 끊겼다: 계획 행과 n1만 있다
        add = env.ledger.add_node
        env.ledger.add_node = lambda *args, **terms: add(*args, **terms) if args[2] != "n2" else 1 / 0
        with pytest.raises(ZeroDivisionError):
            runner.register(plan)
        assert rows(env)["nodes"] == 2
    elif "leased" in case:  # 계획 행 이름으로 lease와 검증 증거까지 갖춘 행: 작업 노드로 쳐 주지 않는다
        env.verify(env.node(PLAN_NODE, key=key), policy_digest=runner.policy_digest)
    else:  # 러너가 등록한 적 없는 계획 행
        env.ledger.add_node(env.tenant, key, PLAN_NODE, repo=plan.repo, write_paths=(), depends_on=[runner.policy_digest])
    env.verify(env.node(), policy_digest=runner.policy_digest)  # n1만 보면 완료할 수 있는 상태다
    env.refused(match="@plan")


@pytest.mark.parametrize("strict", [{"labels": ["oversight:hitl"]}, {"effects": {"n1": ["public_remote"]}}, {"delegation": "hitl"}])
def test_policy_inputs_are_fixed_by_the_first_registration(env: Env, strict: dict[str, Any]) -> None:  # noqa: F811
    env.task()
    runner, call = enforcing(env), External()
    plan, weaker = bound(env, step("n1", "private_push"), **strict), bound(env, step("n1", "private_push"))
    runner.register(plan)
    token = runner.issue_decision(plan, "n1", target=TARGET, head_sha=SHA, answer=answer(), ttl=timedelta(minutes=5))
    grant = work(runner, plan, "n1", tokens=[token])
    for attempt in (  # 라벨·효과·위임을 뺀 바인딩으로는 같은 작업에 아무것도 하지 못한다
        lambda: runner.register(weaker),
        lambda: runner.dispatch(weaker, "n1", holder="executor-2", retry=True),
        lambda: runner.perform_effect(weaker, grant, target="org/app@other", payload={}, base_sha=OTHER_SHA, call=call),
        lambda: finish(runner, weaker, grant),
    ):
        with pytest.raises(ExecutionError, match="different plan"):
            attempt()
    with pytest.raises(EffectBlocked, match="approval"):
        runner.perform_effect(plan, grant, target="org/app@other", payload={}, base_sha=OTHER_SHA, call=call)
    assert call.calls == [] and runner.register(plan) and runner.views(plan)["n1"].state is NodeState.RUNNING


@pytest.mark.parametrize("hub", ["memory", "other_repo", "not_a_hub"])
def test_attach_needs_a_task_hub_on_the_same_postgres_ledger(env: Env, hub: str) -> None:  # noqa: F811
    runner = ExecutionRunner(env.ledger, mode="enforce", signing_key=KEY)
    with PostgresKnowledgeRepository(env.dsn, pool_max_size=1) as other:
        given = {
            "memory": TaskHubService(env.tracker, InMemoryTaskStateStore()),
            "other_repo": TaskHubService(env.tracker, PostgresTaskStateStore(other)), "not_a_hub": object(),
        }[hub]
        with pytest.raises((TypeError, ValueError)):
            runner.attach(given)
    assert runner.status()["task_hub"] is False
    with pytest.raises(RunnerRefused, match="Task Hub"):
        runner.complete_task(env.owner, CompleteTaskInput(task_key="EXE-1", summary="Done"))


# 앱과 MCP 연결


def test_mcp_complete_task_stays_gated_for_managed_tasks_and_open_for_unmanaged(env: Env) -> None:  # noqa: F811
    cfg = Settings(_env_file=None, **APP, execution_mode="enforce", execution_signing_key="hex:" + KEY_HEX, execution_policy_kill_switches="payment")
    app = create_app(cfg, task_hub=env.hub, serve_http=False)
    runner, adapter = app.state.execution_runner, app.state.mcp_adapter
    assert runner.mode == "enforce" and adapter.execution_runner is runner and runner.status()["task_hub"]
    assert runner.status()["kill_switches"] == ["payment"] and runner.store.repo is env.hub.state_store.repo
    plain = create_app(Settings(_env_file=None, **APP), task_hub=env.hub, serve_http=False).state.mcp_adapter
    listing = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    assert adapter.handle_jsonrpc(listing) == plain.handle_jsonrpc(listing) and adapter.tools_hash == plain.tools_hash
    env.owner = OWNER  # _mcp_call이 쓰는 테넌트다

    def call(**changes: Any) -> tuple[bool, Any]:
        return _mcp_call(adapter, "complete_task", {**env.claim, "lease_id": str(env.claim["lease_id"]), "summary": "Done"} | changes)

    env.task()  # 원장에 없는 작업은 이전처럼 호출자의 말로 끝난다
    error, result = call()
    assert not error and result["completed"] and result["completion"]["asserted_by"] == "caller"
    env.task()
    plan = bound(env, step("n1", "file_edit"))
    runner.register(plan)
    grant = runner.dispatch(plan, "n1", holder="executor-1")
    runner.checkpoint(plan, grant, last_step="built", next_action="verify", head_sha=SHA)
    before = env.observed()
    for changes in ({}, {"force": True}, {"verification": {"result": "passed", "check": "pytest", "references": ["run 1"]}}, {"lease_id": str(uuid4())}):
        error, text = call(**changes)
        assert error and ("managed task" in text or "lease" in text), text
        assert env.observed() == before  # Jira에 쓰기 전에 거부된다
    runner.record_evidence(plan, grant, proof(runner, plan, grant))
    finish(runner, plan, grant)
    error, result = call()
    assert not error and result["completion"]["asserted_by"] == "trusted_evidence"
    noted = [seen.outcome for seen in runner.observations]
    assert noted[:2] == ["completed:caller", "refused:CompletionRefused"] and noted[-1] == "completed:trusted_evidence"
