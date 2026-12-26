"""Reserving and performing external effects (push, deploy, message) behind three gates.

An effect is reserved only when all of these hold, in this order:

1. Policy (policy.py): the action's required floor is not DENY. Nothing lifts a DENY, a decision
   token included. Unlike `PolicyDecision.blocks`, this also holds in observe_only mode: an
   external effect cannot be observed without happening.
2. Approval (decision.py): an action that needs HITL carries a token from a trusted answer, with
   the issuer's proof for exactly this effect. The proof is checked with `signing_key` before
   anything is read from the ledger, on first use and on every retry.
3. Evidence (evidence.py): trusted independent checks passed for the node's current attempt,
   lease, checkpointed commit and policy digest. The binding is built from the ledger row.

Gates 2 and 3 are judged in the transaction that records the intent, after it holds the node's
locks: the lease is live by the database clock, and target_version, the evidence and the token all
name the head_sha the node has at that moment. The token is used up in that same transaction. A
retry finds the same row, because the key holds no retry number, and resumes it only when the row
is this very effect, intended under the caller's own live lease, its stored decision still has every
term of the token and was used for this key, and neither lease nor decision has run out. An effect
left 'intended' by a lease that was taken over is not resumed: nobody knows whether it happened.

Then the external call is made with no database transaction open, and the receipt is committed
under the key fixed before the call; the call sees a read-only copy of the intent. A confirmed
effect returns its receipt without another call. An unconfirmed one (outcome unknown) calls again
with the same key, which the external system should take as its idempotency key.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Literal
from uuid import UUID

from knowgate.tasks.decision import (
    DecisionToken,
    consume_locked,
    ledger_decision,
    require_text,
    verify_token,
)
from knowgate.tasks.decision import _signing_key as check_signing_key
from knowgate.tasks.evidence import (
    EvidenceBinding,
    EvidenceRecord,
    VerificationRequirement,
    evaluate_evidence,
)
from knowgate.tasks.execution_store import (
    DecisionRejected,
    EffectConflict,
    ExecutionError,
    PostgresExecutionStore,
    Row,
    StaleLease,
    _digest,
    effect_key,
)
from knowgate.tasks.policy import (
    DEFAULT_TABLE,
    NO_OVERRIDES,
    ActionPolicyTable,
    Approval,
    PolicyFloor,
    PolicyOverrides,
    decide,
)

Gate = Literal["policy", "approval", "evidence"]
_NAMES = ("tenant_id", "task_key", "node_id", "action", "target", "target_version", "base_sha", "contract_digest")
_SAME = ("task_key", "node_id", "action", "target", "target_version")


class EffectBlocked(ExecutionError):
    """A gate refused the effect. Nothing was recorded, used up or called."""

    def __init__(self, gate: Gate, message: str) -> None:
        super().__init__(message)
        self.gate = gate


@dataclass(frozen=True)
class EffectRequest:
    tenant_id: str
    task_key: str
    node_id: str
    lease_id: UUID
    action: str
    target: str
    target_version: str
    payload: Any
    base_sha: str
    contract_digest: str
    requirement: VerificationRequirement
    records: tuple[EvidenceRecord, ...] = ()
    effects: tuple[str, ...] = ()  # what the action really does and changes, for the policy
    paths: tuple[str, ...] = ()
    labels: tuple[str, ...] = ()
    delegation: object = None
    table: ActionPolicyTable = DEFAULT_TABLE
    overrides: PolicyOverrides = NO_OVERRIDES
    token: DecisionToken | None = None

    def __post_init__(self) -> None:
        require_text(**{name: getattr(self, name) for name in _NAMES})


def build_effect_key(tenant_id: str, node_id: str, action: str, target_version: str, *, task_key: str, target: str) -> str:
    """The ledger key of one effect. The same effect always gets the same key, whatever the attempt.

    A node is identified by task_key and node_id, and an action by what it acts on, so both are
    part of the key; a retry number is not, and there is no way to pass one.
    """
    require_text(tenant_id=tenant_id, node_id=node_id, action=action, target_version=target_version, task_key=task_key, target=target)
    return effect_key(tenant_id, task_key, node_id, action, target, target_version)


def reserve_effect(store: PostgresExecutionStore, request: EffectRequest, signing_key: bytes | None = None) -> Row:
    """Pass the gates and commit the intent. Returns the ledger row; 'confirmed' means it already happened.

    `signing_key` is the decision issuer's key; an action that needs a decision cannot pass without it.
    """
    if signing_key is not None:
        check_signing_key(signing_key)  # a bad key is refused even when this action turns out to need none
    token = request.token
    gate = decide(
        request.table, request.action, effects=request.effects, paths=request.paths, labels=request.labels,
        delegation=request.delegation, overrides=request.overrides,
        approvals=[Approval(request.action, token.source)] if type(token) is DecisionToken else [],
    )
    if gate.required is PolicyFloor.DENY:
        raise EffectBlocked("policy", f"{request.action!r} is denied ({', '.join(gate.reasons)}); no decision allows it.")
    if gate.action != request.action:
        raise EffectBlocked("policy", f"The action must be spelled {gate.action!r}, as the policy reads it.")
    needs_decision = gate.required is PolicyFloor.HITL
    if needs_decision and not gate.approved:
        raise EffectBlocked("approval", f"{gate.action} needs the user's approval ({', '.join(gate.reasons)}) and has no trusted decision.")

    if not needs_decision and token is not None:
        raise EffectBlocked("approval", f"{gate.action} needs no decision here; a token that nothing checks is refused, not ignored.")
    if needs_decision:  # target_version is compared with the node's head_sha below, under its locks
        verify_token(
            token, signing_key=signing_key, tenant_id=request.tenant_id, task_key=request.task_key, node_id=request.node_id,
            policy=gate, target=request.target, head_sha=request.target_version,
        )
    key = build_effect_key(request.tenant_id, request.node_id, gate.action, request.target_version, task_key=request.task_key, target=request.target)
    intent = _digest(request.payload)
    with store._tx(request.tenant_id) as cur:
        # From here the node cannot change: its repo and row are locked and the lease is live.
        node = store._held(cur, request.tenant_id, request.task_key, request.node_id, request.lease_id)
        if node["head_sha"] is None:
            raise EffectBlocked("evidence", "The node has no checkpointed commit, so no evidence can cover it; checkpoint first.")
        if request.target_version != node["head_sha"]:
            raise EffectBlocked("evidence", f"target_version {request.target_version} is not the node's current head_sha {node['head_sha']}; the evidence does not cover it.")
        verdict = evaluate_evidence(
            requirement=request.requirement, implementer=node["holder"], records=request.records,
            current=EvidenceBinding(
                tenant_id=request.tenant_id, task_key=request.task_key, node_id=request.node_id, attempt=node["attempt"],
                lease_id=str(node["lease_id"]), repo=node["repo"], base_sha=request.base_sha, head_sha=node["head_sha"],
                contract_digest=request.contract_digest, policy_digest=f"sha256:{gate.policy_digest}",
            ),
        )
        if not verdict.satisfied:
            raise EffectBlocked(
                "evidence",
                f"{gate.action} lacks trusted evidence for the current attempt: missing {list(verdict.missing_checks)},"
                f" blocked {list(verdict.blocked_checks)}, problems {list(verdict.problems)}.",
            )
        existing = store._locked_effect(cur, request.tenant_id, key)
        decision_id = decision = None
        if needs_decision:
            decision_id, decision = token.decision_id, ledger_decision(cur, token)
        if existing is None:
            if needs_decision:
                consume_locked(cur, store, token, key, node)
            store._still_held(cur, request.tenant_id, request.task_key, request.node_id, request.lease_id)
            return cur.execute(
                """INSERT INTO public.task_execution_effects
                   (tenant_id, effect_key, task_key, node_id, action, target, target_version, intent_digest, lease_id,
                    decision_id)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING *""",
                (request.tenant_id, key, request.task_key, request.node_id, gate.action, request.target,
                 request.target_version, intent, request.lease_id, decision_id),
            ).fetchone()
        # A row under this key must be this very effect, whoever wrote it.
        wanted = {name: getattr(request, name) for name in _SAME} | {"intent_digest": intent, "decision_id": decision_id}
        differs = sorted(name for name, value in wanted.items() if existing[name] != value)
        if differs:
            raise EffectConflict(f"Effect {key} is recorded with a different {', '.join(differs)}.")
        if decision is not None and decision["consumed_by_effect_key"] != key:
            raise DecisionRejected(f"Decision {decision_id} was not used for this effect.")
        if existing["status"] == "confirmed":
            return existing
        if existing["lease_id"] != node["lease_id"]:  # _held made node["lease_id"] the caller's live lease
            raise StaleLease(
                f"Effect {key} was intended under another lease; its outcome is unknown and this lease does not resume it."
            )
        if decision is not None and decision["expired"]:
            raise DecisionRejected(f"Decision {decision_id} expired at {decision['expires_at']}; the effect is not called again.")
        store._still_held(cur, request.tenant_id, request.task_key, request.node_id, request.lease_id)
        return cur.execute(
            "UPDATE public.task_execution_effects SET retry_count = retry_count + 1 WHERE tenant_id = %s AND effect_key = %s RETURNING *",
            (request.tenant_id, key),
        ).fetchone()


def perform_effect(
    store: PostgresExecutionStore, request: EffectRequest, call: Callable[[Mapping[str, Any]], dict[str, Any]],
    signing_key: bytes | None = None,
) -> Row:
    """Reserve the effect, make the external call, store its receipt. Returns the confirmed ledger row.

    `call` gets a read-only copy of the committed intent row and returns the receipt as a JSON
    object. It runs between two transactions, never inside one, right after the transaction that
    checked the gates, the lease and the decision. If it raises, the intent stays 'intended' and
    the error goes to the caller, who may retry with the same request.
    """
    intent = reserve_effect(store, request, signing_key)
    if intent["status"] == "confirmed":
        return intent
    key: str = intent["effect_key"]  # fixed before the call; nothing the call does can change what is confirmed
    receipt = call(MappingProxyType(dict(intent)))
    if not isinstance(receipt, dict):
        raise TypeError(f"The external call must return its receipt as a dict, not {type(receipt).__name__}")
    return store.confirm_effect(request.tenant_id, key, receipt)
