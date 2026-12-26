"""결정 증표(tasks/decision.py)와 외부 효과 예약(tasks/effects.py)의 계약.

비특권 앱 롤로 접속한 PostgreSQL에서 확인한다. 준비 규칙과 픽스처는 tests/test_execution_1d.py와 같다.
승인은 사용자가 직접 답했거나 승인함에서 온 원답과 그 해시가 맞을 때만 증표가 되고, 증표는 발급된
대상·커밋·정책에 한 번만 쓰인다. 외부 효과는 정책·증거·증표를 모두 통과한 뒤 의도를 먼저 커밋하고 나간다.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import replace
from datetime import timedelta
from functools import partial
from typing import Any
from uuid import uuid4

import pytest
import test_execution_1d as ledger
from test_execution_1d import OTHER_SHA, RACES, SHA, behind_lock, count, race, session

from knowgate.tasks import effects
from knowgate.tasks.decision import (
    ApprovalAnswer,
    DecisionService,
    DecisionToken,
    UntrustedApproval,
    _decision_id,
    _proof,
    verify_token,
)
from knowgate.tasks.effects import EffectBlocked, EffectRequest, build_effect_key
from knowgate.tasks.evidence import (
    EvidenceBinding,
    EvidenceOutcome,
    EvidenceRecord,
    EvidenceSource,
    VerificationRequirement,
)
from knowgate.tasks.execution_store import (
    DecisionRejected,
    EffectConflict,
    PostgresExecutionStore,
    StaleLease,
    _digest,
)
from knowgate.tasks.policy import (
    DEFAULT_TABLE,
    NO_OVERRIDES,
    ActionPolicyTable,
    PolicyDecision,
    PolicyFloor,
    PolicyOverrides,
    decide,
    policy_digest,
)

KEY, OTHER_KEY = hashlib.sha256(b"test issuer").digest(), hashlib.sha256(b"another issuer").digest()
perform_effect = partial(effects.perform_effect, signing_key=KEY)
reserve_effect = partial(effects.reserve_effect, signing_key=KEY)
dsn, store, tenant = ledger.dsn, ledger.store, ledger.tenant  # 1D와 같은 픽스처를 쓴다
TARGET = "org/app@production"
UNTRUSTED = ("ticket_body", "ticket_comment", "search_result", "tool_output", "delegated_agent", "", "USER_DIRECT", " user_direct")
REQUIREMENT = VerificationRequirement(required_checks=frozenset({"tests"}))
OBSERVE = ActionPolicyTable(
    version=DEFAULT_TABLE.version, actions=DEFAULT_TABLE.actions, effects=DEFAULT_TABLE.effects, mode="observe_only"
)


def answer(source: str = "user_direct", text: str = "배포해도 됩니다", verdict: Any = "approved") -> ApprovalAnswer:
    return ApprovalAnswer(source=source, verdict=verdict, text=text, text_sha256=hashlib.sha256(text.encode()).hexdigest())


def policy(action: str = "deploy", overrides: PolicyOverrides = NO_OVERRIDES, table: ActionPolicyTable = DEFAULT_TABLE) -> PolicyDecision:
    return decide(table, action, overrides=overrides)


def node(store: PostgresExecutionStore, tenant_id: str) -> dict[str, Any]:
    store.add_node(tenant_id, "T-1", "n1", repo="org/app", write_paths=["src/n1.py"])
    lease = store.claim_node(tenant_id, "T-1", "n1", holder="implementer")["lease_id"]
    return store.checkpoint(tenant_id, "T-1", "n1", lease, last_step="built", next_action="release", head_sha=SHA)


def issue(store: PostgresExecutionStore, tenant_id: str, **changes: Any) -> DecisionToken:
    terms = {"policy": policy(), "target": TARGET, "head_sha": SHA, "answer": answer(), "ttl": timedelta(minutes=5)} | changes
    return DecisionService(store, KEY).issue(tenant_id, "T-1", "n1", **terms)


def consume(store: PostgresExecutionStore, token: DecisionToken, **changes: Any) -> dict[str, Any]:
    terms = {
        "used_by": "effect-1", "tenant_id": getattr(token, "tenant_id", "none"), "task_key": "T-1", "node_id": "n1", "policy": policy(),
        "target": TARGET, "head_sha": SHA,
    } | changes
    return DecisionService(store, KEY).consume(token, **terms)


def proof(current: dict[str, Any], overrides: PolicyOverrides = NO_OVERRIDES, table: ActionPolicyTable = DEFAULT_TABLE, **changes: Any) -> EvidenceRecord:
    binding = EvidenceBinding(
        tenant_id=current["tenant_id"], task_key="T-1", node_id="n1", attempt=current["attempt"],
        lease_id=str(current["lease_id"]), repo="org/app", base_sha=OTHER_SHA, head_sha=changes.pop("head_sha", SHA),
        contract_digest="sha256:" + "c" * 64, policy_digest="sha256:" + policy_digest(table, overrides),
    )
    fields = {
        "binding": binding, "check_name": "tests", "outcome": EvidenceOutcome.PASSED, "source": EvidenceSource.TRUSTED_CI,
        "run_id": "run-1", "verifier": "verifier", "artifact_digest": "sha256:" + "e" * 64,
    } | changes
    return EvidenceRecord(**fields)


def request(current: dict[str, Any], **changes: Any) -> EffectRequest:
    fields = {
        "tenant_id": current["tenant_id"], "task_key": "T-1", "node_id": "n1", "lease_id": current["lease_id"],
        "action": "deploy", "target": TARGET, "target_version": SHA, "payload": {"ref": "main"}, "base_sha": OTHER_SHA,
        "contract_digest": "sha256:" + "c" * 64, "requirement": REQUIREMENT,
    } | changes
    if "records" not in fields:
        fields["records"] = (proof(current, fields.get("overrides", NO_OVERRIDES), fields.get("table", DEFAULT_TABLE)),)
    return EffectRequest(**fields)


class External:
    """외부 시스템 대역. 호출될 때마다 기록하고, 같은 영수증을 돌려준다."""

    def __init__(self, fail: int = 0) -> None:
        self.calls: list[dict[str, Any]] = []
        self.fail = fail

    def __call__(self, intent: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(intent)
        if len(self.calls) <= self.fail:
            raise TimeoutError("no answer from the external system")
        return {"deployment": "d-1"}


def effects_rows(dsn: str, tenant_id: str) -> list[dict[str, Any]]:
    with session(dsn, tenant_id) as conn:
        return conn.execute("SELECT * FROM public.task_execution_effects").fetchall()


# 결정 증표: 신뢰 출처


@pytest.mark.parametrize("source", UNTRUSTED)
def test_approval_from_an_untrusted_source_issues_no_decision(store: PostgresExecutionStore, dsn: str, tenant: str, source: str) -> None:
    node(store, tenant)
    with pytest.raises(UntrustedApproval, match="user_direct"):
        issue(store, tenant, answer=answer(source))
    with session(dsn, tenant) as conn:
        assert count(conn, "decisions") == 0


@pytest.mark.parametrize("given", [
    replace(answer(), text="배포하지 마세요"),  # 기록된 해시와 다른 원문
    replace(answer(), text_sha256="0" * 64),
    answer(text="  "),
    {"source": "user_direct", "verdict": "approved", "text": "ok", "text_sha256": hashlib.sha256(b"ok").hexdigest()},  # 원답 객체가 아닌 주장
])
def test_answer_whose_text_does_not_match_its_recorded_hash_issues_no_decision(store: PostgresExecutionStore, dsn: str, tenant: str, given: Any) -> None:
    node(store, tenant)
    with pytest.raises(UntrustedApproval):
        issue(store, tenant, answer=given)
    with session(dsn, tenant) as conn:
        assert count(conn, "decisions") == 0


@pytest.mark.parametrize("source", ["user_direct", "approval_inbox"])
def test_trusted_answer_issues_a_decision_bound_to_target_commit_policy_and_time(store: PostgresExecutionStore, dsn: str, tenant: str, source: str) -> None:
    node(store, tenant)
    given = answer(source)
    token = issue(store, tenant, answer=given)
    with session(dsn, tenant) as conn:
        row = conn.execute("SELECT *, expires_at - created_at AS ttl FROM public.task_execution_decisions").fetchone()
    assert (row["decision_id"], row["action"], row["target"], row["head_sha"]) == (token.decision_id, "deploy", TARGET, SHA)
    assert row["policy_version"] == token.policy_binding and policy().policy_digest in row["policy_version"]
    assert row["decided_by"] == f"{source}:sha256:{given.text_sha256}"  # 출처와 원문 해시가 원장에 남는다
    assert timedelta(minutes=4) < row["ttl"] <= timedelta(minutes=6) and row["consumed_at"] is None
    assert consume(store, token)["consumed_by_effect_key"] == "effect-1"


@pytest.mark.parametrize("ttl", [timedelta(0), timedelta(seconds=-1), timedelta(days=2)])
def test_decision_needs_a_bounded_lifetime_and_a_commit(store: PostgresExecutionStore, tenant: str, ttl: timedelta) -> None:
    node(store, tenant)
    with pytest.raises(ValueError, match="ttl"):
        issue(store, tenant, ttl=ttl)
    with pytest.raises(ValueError, match="head_sha"):
        issue(store, tenant, head_sha="main")


def test_denied_action_gets_no_decision(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    node(store, tenant)
    killed = PolicyOverrides(kill_switches=frozenset({"deploy"}))
    for denied in (policy("secret_commit"), policy(overrides=killed), policy("배포\u200b")):
        with pytest.raises(DecisionRejected, match="denied"):
            issue(store, tenant, policy=denied)
    with session(dsn, tenant) as conn:
        assert count(conn, "decisions") == 0


# 결정 증표: 바인딩과 1회 소비


@pytest.mark.parametrize(("changes", "differs"), [
    ({"target": "org/app@staging"}, "target"),
    ({"head_sha": OTHER_SHA}, "head_sha"),
    ({"policy": policy(overrides=PolicyOverrides(raised={"read": PolicyFloor.HOTL}))}, "policy"),  # policy_digest만 다르다
    ({"policy": policy("merge_main")}, "action"),
    ({"node_id": "n2"}, "node_id"),
])
def test_decision_is_refused_for_anything_it_was_not_made_for(store: PostgresExecutionStore, dsn: str, tenant: str, changes: dict[str, Any], differs: str) -> None:
    node(store, tenant)
    token = issue(store, tenant)
    with pytest.raises(DecisionRejected, match=f"different.*{differs}"):
        consume(store, token, **changes)
    with session(dsn, tenant) as conn:
        assert count(conn, "decisions", "consumed_at IS NOT NULL") == 0
    assert consume(store, token)["consumed_at"] is not None  # 거부는 증표를 쓰지 않는다


def test_decision_of_another_tenant_is_refused(store: PostgresExecutionStore, tenant: str) -> None:
    node(store, tenant)
    token = issue(store, tenant)
    other = f"tenant-{uuid4().hex[:10]}"
    node(store, other)
    with pytest.raises(DecisionRejected, match="different.*tenant_id"):
        consume(store, token, tenant_id=other)


def test_altered_or_forged_token_is_refused(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    node(store, tenant)
    token = issue(store, tenant, answer=answer("approval_inbox"))
    altered = [
        replace(token, answer_digest=hashlib.sha256(b"other answer").hexdigest()),
        replace(token, target="org/app@staging"),
        replace(token, source="tool_output"),
        replace(token, decision_id=uuid4()),
        {"decision_id": token.decision_id, "source": "user_direct"},
    ]
    for forged in altered:
        with pytest.raises(DecisionRejected):
            consume(store, forged, target=getattr(forged, "target", TARGET))
    # 서비스를 거치지 않고 원장에 직접 넣은 승인 행은, 그 번호를 댄 증표로도 쓸 수 없다
    direct = uuid4()
    store.issue_decision(
        tenant, "T-1", "n1", decision_id=direct, action="deploy", target=TARGET, head_sha=SHA,
        policy_version=token.policy_binding, decided_by="delegated_agent", expires_at=token.expires_at,
    )
    with pytest.raises(DecisionRejected, match="does not match"):
        consume(store, replace(token, decision_id=direct))
    # 번호까지 맞춰 만든 증표와 원장 행이 있어도, 출처가 신뢰 출처가 아니면 쓸 수 없다
    claimed = replace(token, source="delegated_agent")
    claimed = replace(claimed, decision_id=_decision_id(vars(claimed)))
    claimed = replace(claimed, proof=_proof(KEY, claimed))  # 발급자 키로 서명까지 됐다고 해도
    store.issue_decision(
        tenant, "T-1", "n1", decision_id=claimed.decision_id, action="deploy", target=TARGET, head_sha=SHA,
        policy_version=token.policy_binding, decided_by="delegated_agent", expires_at=token.expires_at,
    )
    with pytest.raises(UntrustedApproval):
        consume(store, claimed)
    with session(dsn, tenant) as conn:
        assert count(conn, "decisions", "consumed_at IS NOT NULL") == 0


def test_consumed_decision_cannot_be_used_again(store: PostgresExecutionStore, tenant: str) -> None:
    node(store, tenant)
    token = issue(store, tenant)
    consume(store, token)
    for used_by in ("effect-1", "effect-2"):
        with pytest.raises(DecisionRejected, match="already used"):
            consume(store, token, used_by=used_by)


@pytest.mark.parametrize("calls", [2, RACES])
def test_concurrent_consumption_succeeds_exactly_once(store: PostgresExecutionStore, dsn: str, tenant: str, calls: int) -> None:
    node(store, tenant)
    token = issue(store, tenant)
    results = race(*(lambda index=index: consume(store, token, used_by=f"effect-{index}") for index in range(calls)))
    won = [result for result in results if isinstance(result, dict)]
    lost = [result for result in results if isinstance(result, DecisionRejected) and "already used" in str(result)]
    assert (len(won), len(lost)) == (1, calls - 1), results
    with session(dsn, tenant) as conn:
        assert count(conn, "decisions", f"consumed_by_effect_key = '{won[0]['consumed_by_effect_key']}'") == 1


def test_decision_that_expires_while_waiting_for_its_lock_is_refused(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    node(store, tenant)
    token = issue(store, tenant, ttl=timedelta(seconds=1))
    results = behind_lock(
        dsn, tenant, "SELECT 1 FROM public.task_execution_decisions FOR UPDATE",
        lambda: consume(store, token), lambda: consume(store, token, used_by="effect-2"), hold=1.3,
    )
    assert all(isinstance(result, DecisionRejected) and "expired" in str(result) for result in results), results
    with session(dsn, tenant) as conn:
        assert count(conn, "decisions", "consumed_at IS NOT NULL") == 0


def test_verify_token_touches_nothing(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    node(store, tenant)
    token = issue(store, tenant)
    for _ in range(2):
        verify_token(token, signing_key=KEY, tenant_id=tenant, task_key="T-1", node_id="n1", policy=policy(), target=TARGET, head_sha=SHA)
    with session(dsn, tenant) as conn:
        assert count(conn, "decisions", "consumed_at IS NULL") == 1


# 외부 효과: 키


def test_effect_key_is_fixed_by_what_the_effect_is_not_by_the_retry(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    current = node(store, tenant)
    key = build_effect_key(tenant, "n1", "private_push", SHA, task_key="T-1", target=TARGET)
    assert key == build_effect_key(tenant, "n1", "private_push", SHA, task_key="T-1", target=TARGET)
    others = {
        build_effect_key("other", "n1", "private_push", SHA, task_key="T-1", target=TARGET),
        build_effect_key(tenant, "n2", "private_push", SHA, task_key="T-1", target=TARGET),
        build_effect_key(tenant, "n1", "commit", SHA, task_key="T-1", target=TARGET),
        build_effect_key(tenant, "n1", "private_push", OTHER_SHA, task_key="T-1", target=TARGET),
    }
    assert len(others) == 4 and key not in others
    with pytest.raises(TypeError):
        build_effect_key(tenant, "n1", "private_push", SHA, 1, task_key="T-1", target=TARGET)  # 재시도 번호를 받지 않는다
    external = External(fail=2)
    asked = request(current, action="private_push")
    for _ in range(2):
        with pytest.raises(TimeoutError):
            perform_effect(store, asked, external)
    done = perform_effect(store, asked, external)
    assert [intent["effect_key"] for intent in external.calls] == [key] * 3  # 외부 멱등 키가 재시도마다 같다
    assert [intent["retry_count"] for intent in external.calls] == [0, 1, 2]
    assert (done["effect_key"], done["status"], done["retry_count"]) == (key, "confirmed", 2)
    assert len(effects_rows(dsn, tenant)) == 1


# 외부 효과: 의도 선커밋, 트랜잭션 밖 호출, 영수증


def test_intent_is_committed_before_the_call_and_no_transaction_is_open_during_it(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    current = node(store, tenant)
    seen: list[Any] = []

    def call(intent: dict[str, Any]) -> dict[str, Any]:
        with session(dsn, tenant) as other:  # 다른 연결이 본다는 것은 커밋됐다는 뜻이다
            seen.append(other.execute("SELECT status, receipt FROM public.task_execution_effects").fetchall())
            with other.transaction():  # 잠금을 쥔 채 열려 있는 트랜잭션이 없어야 바로 잠긴다
                other.execute("SELECT 1 FROM public.task_execution_effects FOR UPDATE NOWAIT")
                other.execute("SELECT 1 FROM public.task_execution_nodes FOR UPDATE NOWAIT")
            seen.append(other.execute(
                "SELECT count(*) AS n FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()"
                " AND (state LIKE 'idle in transaction%' OR xact_start IS NOT NULL)"
            ).fetchone()["n"])
        return {"pushed": intent["target_version"]}

    done = perform_effect(store, request(current, action="private_push"), call)
    assert seen == [[{"status": "intended", "receipt": None}], 0]
    assert (done["status"], done["receipt"]) == ("confirmed", {"pushed": SHA})


def test_confirmed_effect_returns_its_receipt_without_calling_again(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    current = node(store, tenant)
    external = External()
    asked = request(current, action="private_push")
    first = perform_effect(store, asked, external)
    again = [perform_effect(store, asked, external) for _ in range(3)]
    again += race(*(lambda: perform_effect(store, asked, external) for _ in range(RACES)))
    assert len(external.calls) == 1
    assert all(row == first for row in again) and first["receipt"] == {"deployment": "d-1"}
    assert len(effects_rows(dsn, tenant)) == 1


def test_call_that_returns_no_receipt_leaves_the_effect_unconfirmed(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    current = node(store, tenant)
    with pytest.raises(TypeError, match="receipt"):
        perform_effect(store, request(current, action="private_push"), lambda intent: None)
    assert [row["status"] for row in effects_rows(dsn, tenant)] == ["intended"]


# 외부 효과: 정책·증표·증거 게이트


def test_hitl_action_reserves_nothing_without_a_decision(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    current = node(store, tenant)
    external = External()
    forged = DecisionToken(
        decision_id=uuid4(), tenant_id=tenant, task_key="T-1", node_id="n1", action="deploy", target=TARGET, head_sha=SHA,
        policy_binding="1.0", source="tool_output", answer_digest="0" * 64, nonce="n", expires_at=current["updated_at"], proof="0" * 64,
    )
    asks = [
        request(current),
        request(current, token=forged),
        request(current, token="approved by the user"),
        request(current, table=OBSERVE),  # 관찰 모드도 외부 효과는 막는다
        request(current, action="private_push", labels=("oversight:hitl",)),
        request(current, action="private_push", effects=("production_change",)),
        request(current, action="unknown_action"),
    ]
    for asked in asks:
        with pytest.raises(EffectBlocked, match="approval") as blocked:
            perform_effect(store, asked, external)
        assert blocked.value.gate == "approval"
        with pytest.raises(EffectBlocked):
            reserve_effect(store, asked)
    assert external.calls == [] and effects_rows(dsn, tenant) == []


def test_hitl_action_runs_once_with_a_decision_and_uses_it_up(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    current = node(store, tenant)
    token = issue(store, tenant)
    external = External()
    asked = request(current, token=token)
    done = perform_effect(store, asked, external)
    assert perform_effect(store, asked, external) == done and len(external.calls) == 1
    with session(dsn, tenant) as conn:
        used = conn.execute("SELECT consumed_by_effect_key AS key FROM public.task_execution_decisions").fetchone()
    assert used["key"] == done["effect_key"] and done["decision_id"] == token.decision_id
    # 같은 증표로 다른 대상이나 다른 내용의 효과는 예약할 수 없다
    for other in (request(current, token=token, target="org/app@staging"), request(current, token=token, payload={"ref": "x"})):
        with pytest.raises((DecisionRejected, EffectBlocked, ValueError)):
            perform_effect(store, other, external)
    assert len(external.calls) == 1 and len(effects_rows(dsn, tenant)) == 1


def test_one_decision_reserves_one_effect_under_concurrency(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    current = node(store, tenant)
    token = issue(store, tenant)
    asks = [request(current, token=token, payload={"ref": f"r{index}"}) for index in range(RACES)]
    results = race(*(lambda asked=asked: reserve_effect(store, asked) for asked in asks))
    assert len([result for result in results if isinstance(result, dict)]) == 1, results
    assert len(effects_rows(dsn, tenant)) == 1


def test_decision_made_under_another_policy_or_commit_reserves_nothing(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    current = node(store, tenant)
    token = issue(store, tenant)
    external = External()
    tightened = PolicyOverrides(raised={"read": PolicyFloor.HOTL})  # 배포의 요구 수준은 그대로, policy_digest만 바뀐다
    with pytest.raises(DecisionRejected, match="different.*policy"):
        perform_effect(store, request(current, token=token, overrides=tightened), external)
    moved = store.checkpoint(tenant, "T-1", "n1", current["lease_id"], last_step="fix", next_action="release", head_sha=OTHER_SHA)
    after = request(moved, token=token, target_version=OTHER_SHA, records=(proof(moved, head_sha=OTHER_SHA),))
    with pytest.raises(DecisionRejected, match="different.*head_sha"):
        perform_effect(store, after, external)
    with session(dsn, tenant) as conn:
        assert count(conn, "decisions", "consumed_at IS NOT NULL") == 0
    assert external.calls == [] and effects_rows(dsn, tenant) == []


def test_denied_action_is_blocked_even_with_a_decision(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    current = node(store, tenant)
    token = issue(store, tenant)
    external = External()
    killed = PolicyOverrides(kill_switches=frozenset({"deploy"}))
    asks = [
        request(current, token=token, overrides=killed),
        request(current, token=token, effects=("secret_exposure",)),
        request(current, token=token, labels=("oversight:deny",)),
        request(current, token=token, table=OBSERVE, effects=("secret_exposure",)),  # 관찰 모드에서도 막는다
        request(current, token=replace(token, action="secret_commit"), action="secret_commit"),
        request(current, token=token, action=" Deploy\u200b"),
    ]
    for asked in asks:
        with pytest.raises(EffectBlocked, match="denied") as blocked:
            perform_effect(store, asked, external)
        assert blocked.value.gate == "policy"
    with session(dsn, tenant) as conn:
        assert count(conn, "decisions", "consumed_at IS NOT NULL") == 0  # 막힌 시도는 증표를 쓰지 않는다
    assert external.calls == [] and effects_rows(dsn, tenant) == []


def test_action_must_be_named_as_the_policy_spells_it(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    current = node(store, tenant)
    with pytest.raises(EffectBlocked, match="spell") as blocked:
        reserve_effect(store, request(current, action=" Private_Push"))  # 정책은 private_push로 읽지만 원장에는 다른 이름이 된다
    assert blocked.value.gate == "policy" and effects_rows(dsn, tenant) == []


def test_effect_needs_trusted_independent_evidence_for_the_current_commit_and_policy(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    current = node(store, tenant)
    token = issue(store, tenant)
    external = External()
    tightened = PolicyOverrides(raised={"read": PolicyFloor.HOTL})
    records = [
        (),
        (proof(current, source=EvidenceSource.CALLER_ASSERTED),),
        (proof(current, verifier="implementer"),),  # 구현자가 자기 작업을 검증했다
        (proof(current, outcome=EvidenceOutcome.FAILED), proof(current, run_id="run-2")),
        (proof(current, head_sha=OTHER_SHA),),
        (proof(current, tightened),),  # 다른 정책에서 받은 증거
        (proof(current | {"attempt": current["attempt"] + 1}),),
        (proof(current, check_name="lint"),),
    ]
    for given in records:
        for asked in (request(current, action="private_push", records=given), request(current, token=token, records=given)):
            with pytest.raises(EffectBlocked, match="evidence") as blocked:
                perform_effect(store, asked, external)
            assert blocked.value.gate == "evidence"
    with session(dsn, tenant) as conn:
        assert count(conn, "decisions", "consumed_at IS NOT NULL") == 0
    assert external.calls == [] and effects_rows(dsn, tenant) == []


def test_effect_needs_a_checkpointed_commit_and_a_live_lease(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    store.add_node(tenant, "T-1", "n1", repo="org/app", write_paths=["src/n1.py"])
    claimed = store.claim_node(tenant, "T-1", "n1", holder="implementer")
    external = External()
    with pytest.raises(EffectBlocked, match="checkpoint") as blocked:
        perform_effect(store, request(claimed, action="private_push"), external)
    assert blocked.value.gate == "evidence"
    with pytest.raises(LookupError):
        perform_effect(store, request(claimed, action="private_push", node_id="missing"), external)
    current = store.checkpoint(tenant, "T-1", "n1", claimed["lease_id"], last_step="built", next_action="push", head_sha=SHA)
    store.finish_node(tenant, "T-1", "n1", current["lease_id"], status="failed")
    with pytest.raises(ValueError, match="lease"):  # StaleLease
        perform_effect(store, request(current, action="private_push"), external)
    assert external.calls == [] and effects_rows(dsn, tenant) == []


# 독립 감사 회귀: 원장에 남은 출처, 승인함 결과


def claimed(token: DecisionToken, **changes: Any) -> DecisionToken:
    """발급된 증표와 조건이 같고 번호까지 맞춘, 서비스가 발급하지 않은 증표."""
    made = replace(token, nonce=uuid4().hex, **changes)
    made = replace(made, decision_id=_decision_id(vars(made)))
    return replace(made, proof=_proof(KEY, made))  # 원장 검사만 따로 보려고 발급자 키로 서명한다


def ledger_row(store: PostgresExecutionStore, token: DecisionToken, decided_by: str) -> None:
    store.issue_decision(
        token.tenant_id, "T-1", "n1", decision_id=token.decision_id, action=token.action, target=token.target,
        head_sha=token.head_sha, policy_version=token.policy_binding, decided_by=decided_by, expires_at=token.expires_at,
    )


def forged_effect(dsn: str, current: dict[str, Any], asked: EffectRequest, **changes: Any) -> str:
    """요청의 키로, 서비스를 거치지 않고 원장에 직접 넣은 intended 행."""
    key = build_effect_key(asked.tenant_id, "n1", asked.action, asked.target_version, task_key="T-1", target=asked.target)
    row = {
        "tenant_id": asked.tenant_id, "effect_key": key, "task_key": "T-1", "node_id": "n1", "action": asked.action,
        "target": asked.target, "target_version": asked.target_version, "intent_digest": _digest(asked.payload),
        "lease_id": current["lease_id"], "decision_id": getattr(asked.token, "decision_id", None),
    } | changes
    with session(dsn, asked.tenant_id) as conn:
        conn.execute(
            f"INSERT INTO public.task_execution_effects ({', '.join(row)}) VALUES ({', '.join(['%s'] * len(row))})",
            list(row.values()),
        )
    return key


@pytest.mark.parametrize("decided_by", [
    "ticket_body", "ticket_comment", "delegated_agent", "tool_output:sha256:{digest}", "approval_inbox:sha256:{digest}",
    "user_direct:sha256:" + "0" * 64,
])
def test_ledger_row_from_an_untrusted_origin_is_refused_whatever_the_token_claims(store: PostgresExecutionStore, dsn: str, tenant: str, decided_by: str) -> None:
    current = node(store, tenant)
    token = claimed(issue(store, tenant))  # user_direct를 주장하고 번호도 맞는다
    ledger_row(store, token, decided_by.format(digest=token.answer_digest))
    external = External()
    with pytest.raises(UntrustedApproval, match="ledger records"):
        consume(store, token)
    with pytest.raises(UntrustedApproval, match="ledger records"):
        perform_effect(store, request(current, token=token), external)
    with session(dsn, tenant) as conn:
        assert count(conn, "decisions", "consumed_at IS NOT NULL") == 0
    assert external.calls == [] and effects_rows(dsn, tenant) == []


@pytest.mark.parametrize("verdict", ["denied", "rejected", "", "APPROVED", " approved", None, True])
def test_answer_not_recorded_as_approved_issues_no_decision(store: PostgresExecutionStore, dsn: str, tenant: str, verdict: Any) -> None:
    node(store, tenant)
    for source in ("user_direct", "approval_inbox"):  # 원문과 해시는 맞는다
        with pytest.raises(DecisionRejected, match="approved"):
            issue(store, tenant, answer=answer(source, verdict=verdict))
    with session(dsn, tenant) as conn:
        assert count(conn, "decisions") == 0


# 독립 감사 회귀: 잠금 뒤의 head_sha


def test_head_sha_that_moves_while_waiting_for_the_node_stops_the_effect_and_the_decision(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    current = node(store, tenant)
    token = issue(store, tenant)
    external = External()
    results = behind_lock(
        dsn, tenant, f"UPDATE public.task_execution_nodes SET head_sha = '{OTHER_SHA}' WHERE node_id = 'n1'",
        lambda: perform_effect(store, request(current, action="private_push"), external),
        lambda: perform_effect(store, request(current, token=token), external),
        lambda: consume(store, token),
        hold=0.5, commit=True,
    )
    assert [type(result) for result in results] == [EffectBlocked, EffectBlocked, DecisionRejected], results
    assert all("head_sha" in str(result) for result in results), results
    moved = request(current, action="private_push", target_version=OTHER_SHA)
    with pytest.raises(EffectBlocked, match="evidence"):  # 옛 커밋에서 받은 증거는 새 커밋을 덮지 않는다
        perform_effect(store, moved, external)
    with session(dsn, tenant) as conn:
        assert count(conn, "decisions", "consumed_at IS NOT NULL") == 0
    assert external.calls == [] and effects_rows(dsn, tenant) == []
    assert perform_effect(store, replace(moved, records=(proof(current, head_sha=OTHER_SHA),)), external)["status"] == "confirmed"


# 독립 감사 회귀: intended 행의 재개


@pytest.mark.parametrize("changes", [
    {"target": "org/app@staging"}, {"action": "commit"}, {"target_version": OTHER_SHA}, {"intent_digest": "0" * 64},
    {"decision_id": "issued"},
])
def test_intended_row_that_is_not_this_effect_is_not_resumed(store: PostgresExecutionStore, dsn: str, tenant: str, changes: dict[str, Any]) -> None:
    current = node(store, tenant)
    if "decision_id" in changes:
        changes = {"decision_id": issue(store, tenant).decision_id}
    asked, external = request(current, action="private_push"), External()
    forged_effect(dsn, current, asked, **changes)
    with pytest.raises(EffectConflict, match=f"different {next(iter(changes))}"):
        perform_effect(store, asked, external)
    assert external.calls == [] and [(row["status"], row["retry_count"]) for row in effects_rows(dsn, tenant)] == [("intended", 0)]


def test_intended_row_whose_decision_was_used_for_another_effect_is_not_resumed(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    current = node(store, tenant)
    token = issue(store, tenant)
    consume(store, token, used_by="another-effect")
    asked, external = request(current, token=token), External()
    forged_effect(dsn, current, asked)
    for _ in range(2):
        with pytest.raises(DecisionRejected, match="not used for this effect"):
            perform_effect(store, asked, external)
    assert external.calls == [] and [(row["status"], row["retry_count"]) for row in effects_rows(dsn, tenant)] == [("intended", 0)]


def test_intended_row_is_not_resumed_after_its_decision_or_lease_ran_out(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    current = node(store, tenant)
    approved = request(current, token=issue(store, tenant, ttl=timedelta(seconds=1)))
    plain, external = request(current, action="private_push"), External()
    assert [reserve_effect(store, asked)["status"] for asked in (approved, plain)] == ["intended", "intended"]
    time.sleep(1.2)
    with pytest.raises(DecisionRejected, match="expired"):  # 제때 쓴 증표라도, 만료 뒤에는 다시 호출하지 않는다
        perform_effect(store, approved, external)
    ledger.expire(dsn, tenant, "n1")
    for asked in (approved, plain):
        with pytest.raises(StaleLease, match="expired"):
            perform_effect(store, asked, external)
    assert external.calls == [] and [(row["status"], row["retry_count"]) for row in effects_rows(dsn, tenant)] == [("intended", 0)] * 2


# 독립 감사 회귀: 콜백이 바꿀 수 없는 키, 문자열만 받는 이름


def test_call_cannot_redirect_the_receipt_to_another_effect(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    current = node(store, tenant)
    other = reserve_effect(store, request(current, action="commit"))["effect_key"]

    def call(intent: Any) -> dict[str, Any]:
        changes = (
            lambda: intent.__setitem__("effect_key", other), lambda: intent.update(effect_key=other),
            lambda: intent.pop("effect_key"), lambda: intent.clear(),
        )
        for change in changes:
            with pytest.raises((TypeError, AttributeError)):
                change()
        return {"pushed": intent["effect_key"]}

    done = perform_effect(store, request(current, action="private_push"), call)
    key = build_effect_key(tenant, "n1", "private_push", SHA, task_key="T-1", target=TARGET)
    assert (done["effect_key"], done["receipt"]) == (key, {"pushed": key}) and key != other
    assert {row["effect_key"]: row["status"] for row in effects_rows(dsn, tenant)} == {key: "confirmed", other: "intended"}


@pytest.mark.parametrize("bad", [123, True, None, b"123", "", "  "])
def test_names_are_exact_non_blank_strings(store: PostgresExecutionStore, dsn: str, tenant: str, bad: Any) -> None:
    current = node(store, tenant)
    token = issue(store, tenant)
    key_terms = {"tenant_id": tenant, "node_id": "n1", "action": "deploy", "target_version": SHA, "task_key": "T-1", "target": TARGET}
    for name in key_terms:
        with pytest.raises(TypeError, match=name):  # 123과 "123"이 서로 다른 키가 될 수 없다
            build_effect_key(**key_terms | {name: bad})
    for name in ("tenant_id", "task_key", "node_id", "action", "target", "target_version", "base_sha", "contract_digest"):
        with pytest.raises(TypeError, match=name):
            request(current, **{name: bad})
    for name in ("target", "head_sha"):
        with pytest.raises(TypeError, match=name):
            issue(store, tenant, **{name: bad})
    for name in ("used_by", "tenant_id", "task_key", "node_id", "target", "head_sha"):
        with pytest.raises(TypeError, match=name):
            consume(store, token, **{name: bad})
    with session(dsn, tenant) as conn:
        assert (count(conn, "decisions"), count(conn, "decisions", "consumed_at IS NOT NULL")) == (1, 0)
    assert effects_rows(dsn, tenant) == []


# 독립 감사 R1 회귀: 원장에 저장된 결정 조건, intended 행의 lease


@pytest.mark.parametrize("stored", [
    {"head_sha": OTHER_SHA}, {"task_key": "T-2"}, {"node_id": "n2"}, {"action": "merge_main"}, {"target": "org/app@staging"},
    {"policy_version": "1.0+sha256:" + "0" * 64},  # policy_digest가 다르다
])
def test_intended_row_is_not_resumed_when_the_stored_decision_has_other_terms(store: PostgresExecutionStore, dsn: str, tenant: str, stored: dict[str, str]) -> None:
    current = node(store, tenant)
    store.add_node(tenant, "T-1", "n2", repo="org/app", write_paths=["src/n2.py"])
    store.add_node(tenant, "T-2", "n1", repo="org/app", write_paths=["src/t2.py"])
    token = claimed(issue(store, tenant))  # 요청과 조건이 같고 출처도 맞는 증표. 원장 행의 조건만 다르다
    asked, external = request(current, token=token), External()
    terms = {
        "task_key": "T-1", "node_id": "n1", "action": "deploy", "target": TARGET, "head_sha": SHA,
        "policy_version": token.policy_binding,
    } | stored
    with session(dsn, tenant) as conn:  # 앱 롤이 할 수 있는 일만 한다: 행 추가와 소비 표시
        conn.execute(
            "INSERT INTO public.task_execution_decisions (tenant_id, decision_id, decided_by, expires_at,"
            f" {', '.join(terms)}) VALUES (%s, %s, %s, %s, {', '.join(['%s'] * len(terms))})",
            [tenant, token.decision_id, f"user_direct:sha256:{token.answer_digest}", token.expires_at, *terms.values()],
        )
    with pytest.raises(DecisionRejected, match=f"different.*{next(iter(stored)).removesuffix('_version')}"):
        consume(store, token)
    key = forged_effect(dsn, current, asked)
    store.consume_decision(tenant, token.decision_id, used_by=key, **terms)
    for _ in range(2):
        with pytest.raises(DecisionRejected, match=f"different.*{next(iter(stored)).removesuffix('_version')}"):
            perform_effect(store, asked, external)
    assert external.calls == [] and [(row["status"], row["retry_count"]) for row in effects_rows(dsn, tenant)] == [("intended", 0)]


def test_intended_row_under_an_unrelated_lease_is_not_resumed(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    current = node(store, tenant)
    asked, external = request(current, action="private_push"), External()
    forged_effect(dsn, current, asked, lease_id=uuid4())
    for _ in range(2):
        with pytest.raises(StaleLease, match="another lease"):
            perform_effect(store, asked, external)
    assert external.calls == [] and [(row["status"], row["retry_count"]) for row in effects_rows(dsn, tenant)] == [("intended", 0)]


def test_intended_row_is_not_resumed_after_a_lease_takeover(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    current = node(store, tenant)
    external = External(fail=1)
    with pytest.raises(TimeoutError):  # 외부 호출의 결과를 모른 채 lease가 넘어간다
        perform_effect(store, request(current, action="private_push"), external)
    ledger.expire(dsn, tenant, "n1")
    taken = store.claim_node(tenant, "T-1", "n1", holder="implementer")
    assert taken["lease_id"] != current["lease_id"] and taken["head_sha"] == SHA
    with pytest.raises(StaleLease, match="another lease"):  # 새 lease로도 옛 lease의 의도를 이어받지 않는다
        perform_effect(store, request(taken, action="private_push"), external)
    with pytest.raises(StaleLease):
        perform_effect(store, request(current, action="private_push"), external)
    assert [intent["lease_id"] for intent in external.calls] == [current["lease_id"]]
    assert [(row["status"], row["retry_count"], row["lease_id"]) for row in effects_rows(dsn, tenant)] == [("intended", 0, current["lease_id"])]
    # 새 lease에서 시작한 효과는 그 lease로 기록되고 끝난다
    done = perform_effect(store, request(taken, action="commit"), external)
    assert (done["status"], done["lease_id"]) == ("confirmed", taken["lease_id"])


# 독립 감사 R2 회귀: 발급자 서명, 원문 해시 형식


def altered(token: DecisionToken, **changes: Any) -> DecisionToken:
    """필드를 바꾸고 번호까지 다시 맞춘 증표. sign을 주지 않으면 서명은 원래 것 그대로다."""
    sign = changes.pop("sign", None)
    made = replace(token)
    for name, value in ({"nonce": uuid4().hex} | changes).items():
        object.__setattr__(made, name, value)  # 생성자의 형식 검사를 거치지 않고 만든 증표도 막아야 한다
    if "decision_id" not in changes:
        object.__setattr__(made, "decision_id", _decision_id(vars(made)))
    if sign is not None:
        object.__setattr__(made, "proof", _proof(sign, made))
    return made


def refused_on_first_use_and_retry(store: PostgresExecutionStore, dsn: str, current: dict[str, Any], token: DecisionToken, match: str) -> None:
    """앱 롤이 쓸 수 있는 행을 모두 맞춰 놓아도, 첫 사용과 intended 재시도가 외부 호출 없이 거부된다."""
    tenant_id = current["tenant_id"]
    ledger_row(store, token, f"{token.source}:sha256:{token.answer_digest}")
    asked, external = request(current, token=token, target=token.target), External()
    for _ in range(2):
        with pytest.raises(DecisionRejected, match=match):
            perform_effect(store, asked, external)
        with pytest.raises(DecisionRejected, match=match):
            consume(store, token, target=token.target)
    assert effects_rows(dsn, tenant_id) == []
    key = forged_effect(dsn, current, asked)
    store.consume_decision(
        tenant_id, token.decision_id, used_by=key, task_key="T-1", node_id="n1", action="deploy", target=token.target,
        head_sha=SHA, policy_version=token.policy_binding,
    )
    for _ in range(2):
        with pytest.raises(DecisionRejected, match=match):
            perform_effect(store, asked, external)
    assert external.calls == [] and [(row["status"], row["retry_count"]) for row in effects_rows(dsn, tenant_id)] == [("intended", 0)]


@pytest.mark.parametrize("forge", [
    {}, {"sign": OTHER_KEY}, {"proof": ""}, {"proof": "0" * 64}, {"proof": None}, {"proof": "upper"},
], ids=["copied_proof", "other_key", "no_proof", "made_up_proof", "missing_proof", "uppercase_proof"])
def test_unissued_token_with_an_app_written_row_is_refused(store: PostgresExecutionStore, dsn: str, tenant: str, forge: dict[str, Any]) -> None:
    current = node(store, tenant)
    staging = issue(store, tenant, target="org/app@staging")  # 사용자가 승인한 것은 스테이징뿐이다
    made = altered(staging, target=TARGET, **forge)
    if forge.get("proof") == "upper":
        object.__setattr__(made, "proof", _proof(KEY, made).upper())
    refused_on_first_use_and_retry(store, dsn, current, made, "proof")
    assert consume(store, staging, target="org/app@staging")["consumed_at"] is not None


@pytest.mark.parametrize("digest", ["", "  ", "g" * 64, "a" * 63, "A" * 64])
def test_token_with_an_empty_or_malformed_answer_hash_is_refused(store: PostgresExecutionStore, dsn: str, tenant: str, digest: str) -> None:
    current = node(store, tenant)
    made = altered(issue(store, tenant), answer_digest=digest, sign=KEY)  # 서명이 맞아도 해시 형식이 틀리면 안 된다
    refused_on_first_use_and_retry(store, dsn, current, made, "answer hash")
    with pytest.raises(DecisionRejected, match="answer hash"):
        replace(issue(store, tenant), answer_digest=digest)


def test_token_is_bound_to_the_issuer_key_and_to_every_term(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    current = node(store, tenant)
    token = issue(store, tenant)
    asked, external = request(current, token=token), External()
    with pytest.raises(UntrustedApproval, match="proof"):  # 다른 발급자의 키로는 검증되지 않는다
        DecisionService(store, OTHER_KEY).consume(
            token, used_by="e", tenant_id=tenant, task_key="T-1", node_id="n1", policy=policy(), target=TARGET, head_sha=SHA
        )
    with pytest.raises(UntrustedApproval, match="proof"):
        effects.perform_effect(store, asked, external, signing_key=OTHER_KEY)
    for weak in (None, b"", b"short", KEY[:31], KEY.hex(), bytearray(KEY)):
        with pytest.raises(ValueError, match="signing_key"):
            DecisionService(store, weak)
        with pytest.raises(ValueError, match="signing_key"):
            effects.perform_effect(store, asked, external, signing_key=weak)
    service = DecisionService(store, KEY)
    assert not any(secret in repr(service) + repr(vars(service).keys()) for secret in (KEY.hex(), repr(KEY)))
    changes = [
        {"target": "org/app@staging"}, {"head_sha": OTHER_SHA}, {"policy_binding": "1.0+sha256:" + "0" * 64},
        {"task_key": "T-2"}, {"node_id": "n2"}, {"action": "merge_main"}, {"tenant_id": "other"},
        {"source": "approval_inbox"}, {"answer_digest": "0" * 64}, {"nonce": "n"},
        {"expires_at": token.expires_at + timedelta(days=1)}, {"decision_id": uuid4()}, {"proof": "0" * 64},
    ]
    for change in changes:
        for made in (replace(token, **change), altered(token, **change)):
            with pytest.raises(UntrustedApproval, match="proof"):
                verify_token(
                    made, signing_key=KEY, tenant_id=made.tenant_id, task_key=made.task_key, node_id=made.node_id,
                    policy=policy(made.action), target=made.target, head_sha=made.head_sha,
                )
    with session(dsn, tenant) as conn:
        assert count(conn, "decisions", "consumed_at IS NOT NULL") == 0
    assert external.calls == [] and effects_rows(dsn, tenant) == []
    assert perform_effect(store, asked, external)["status"] == "confirmed" and len(external.calls) == 1


def test_ledger_row_with_another_expiry_than_the_signed_one_is_refused(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    node(store, tenant)
    token = claimed(issue(store, tenant))
    store.issue_decision(  # 서명된 만료 시각보다 길게 넣은 행
        tenant, "T-1", "n1", decision_id=token.decision_id, action="deploy", target=TARGET, head_sha=SHA,
        policy_version=token.policy_binding, decided_by=f"user_direct:sha256:{token.answer_digest}",
        expires_at=token.expires_at + timedelta(hours=1),
    )
    with pytest.raises(DecisionRejected, match="different expires_at"):
        consume(store, token)
    with session(dsn, tenant) as conn:
        assert count(conn, "decisions", "consumed_at IS NOT NULL") == 0


# 독립 감사 R3 회귀: 승인이 필요 없는 행동에 딸려 온 증표와 잘못된 서명 키


def test_action_that_needs_no_decision_refuses_an_unexpected_token_or_a_bad_signing_key(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    current = node(store, tenant)
    plain, external = request(current, action="private_push"), External()
    issued = issue(store, tenant, policy=policy("private_push"))
    unexpected = [issued, issue(store, tenant), altered(issued, target="org/app@staging"), "approved by the user", 0]

    def refused() -> None:
        for token in unexpected:
            with pytest.raises(EffectBlocked, match="needs no decision") as blocked:
                perform_effect(store, replace(plain, token=token), external)
            assert blocked.value.gate == "approval"
        for weak in (b"", b"short", KEY[:31], KEY.hex(), bytearray(KEY), 0):
            with pytest.raises(ValueError, match="signing_key"):
                effects.perform_effect(store, plain, external, signing_key=weak)

    refused()  # 첫 사용
    assert external.calls == [] and effects_rows(dsn, tenant) == []
    assert reserve_effect(store, plain)["status"] == "intended"
    refused()  # intended 재시도
    assert external.calls == [] and [(row["status"], row["retry_count"]) for row in effects_rows(dsn, tenant)] == [("intended", 0)]
    done = effects.perform_effect(store, plain, external)  # 증표도 키도 없는 정상 호출은 그대로 된다
    assert (done["status"], done["retry_count"]) == ("confirmed", 1)
    refused()  # 확정 뒤에도
    assert perform_effect(store, plain, external) == done and len(external.calls) == 1
    with session(dsn, tenant) as conn:
        assert count(conn, "decisions", "consumed_at IS NOT NULL") == 0
