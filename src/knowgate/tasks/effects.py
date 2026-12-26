"""Reserving and performing external effects (push, deploy, message) behind three gates.

An effect is reserved only when all of these hold, in this order:

1. Policy (policy.py): the action's required floor is not DENY. Nothing lifts a DENY, a decision
   token included. Unlike `PolicyDecision.blocks`, this also holds in observe_only mode: an
   external effect cannot be observed without happening.
2. Approval (decision.py): an action that needs HITL carries a token from a trusted answer.
3. Evidence (evidence.py): trusted independent checks passed for the node's current attempt,
   lease, checkpointed commit and policy digest. The binding is built from the ledger row.

Then the intent is committed, the external call is made with no database transaction open, and the
receipt is committed. The ledger uses the token up in the same transaction that records the intent.
The effect key does not contain a retry number, so a retry finds the same row: a confirmed effect
returns its receipt without another call, and an unconfirmed one (outcome unknown) calls again with
the same key, which the external system should take as its idempotency key.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal
from uuid import UUID

from knowgate.tasks.decision import DecisionToken, verify_token
from knowgate.tasks.evidence import (
    EvidenceBinding,
    EvidenceRecord,
    VerificationRequirement,
    evaluate_evidence,
)
from knowgate.tasks.execution_store import (
    ExecutionError,
    PostgresExecutionStore,
    Row,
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


def build_effect_key(tenant_id: str, node_id: str, action: str, target_version: str, *, task_key: str, target: str) -> str:
    """The ledger key of one effect. The same effect always gets the same key, whatever the attempt.

    A node is identified by task_key and node_id, and an action by what it acts on, so both are
    part of the key; a retry number is not, and there is no way to pass one.
    """
    return effect_key(tenant_id, task_key, node_id, action, target, target_version)


def reserve_effect(store: PostgresExecutionStore, request: EffectRequest) -> Row:
    """Pass the gates and commit the intent. Returns the ledger row; 'confirmed' means it already happened."""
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

    node = store.get_node(request.tenant_id, request.task_key, request.node_id)
    if node is None:
        raise LookupError(f"Unknown execution node {request.task_key}/{request.node_id}")
    if node["head_sha"] is None:
        raise EffectBlocked("evidence", "The node has no checkpointed commit, so no evidence can cover it; checkpoint first.")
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

    decision_id = binding = None
    if needs_decision:
        verify_token(
            token, tenant_id=request.tenant_id, task_key=request.task_key, node_id=request.node_id, policy=gate,
            target=request.target, head_sha=node["head_sha"],
        )
        decision_id, binding = token.decision_id, token.policy_binding
    # The ledger checks the lease, the head_sha and the token again under its locks, in one transaction.
    return store.record_intent(
        request.tenant_id, request.task_key, request.node_id, request.lease_id, action=gate.action, target=request.target,
        target_version=request.target_version, payload=request.payload, decision_id=decision_id, policy_version=binding,
    )


def perform_effect(store: PostgresExecutionStore, request: EffectRequest, call: Callable[[Row], dict[str, Any]]) -> Row:
    """Reserve the effect, make the external call, store its receipt. Returns the confirmed ledger row.

    `call` gets the committed intent row and returns the receipt as a JSON object. It runs between
    two transactions, never inside one. If it raises, the intent stays 'intended' and the error
    goes to the caller, who may retry with the same request.
    """
    intent = reserve_effect(store, request)
    if intent["status"] == "confirmed":
        return intent
    receipt = call(intent)
    if not isinstance(receipt, dict):
        raise TypeError(f"The external call must return its receipt as a dict, not {type(receipt).__name__}")
    return store.confirm_effect(request.tenant_id, intent["effect_key"], receipt)
