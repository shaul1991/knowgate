"""Single-use decision tokens: the user's approval of one action on one target at one commit.

A token is issued only from the user's own answer, as the channel that received it recorded it:
`ApprovalAnswer.source` is `user_direct` or `approval_inbox` and the answer text still has the hash
recorded on arrival. `source` is set by the server path the answer came in on, never from its text;
"approved" in a ticket, comment, search result, tool output or another agent's message is no answer.

The token is bound to tenant, task, node, action, target, head_sha and the policy it was decided
under (version and digest), and its decision_id is derived from those terms together with the
source and the answer hash. Changing any of them, or naming a ledger row that was not issued here,
no longer matches the id. The ledger (execution_store.py) holds the row, the expiry and the single
use: consumption is one transaction that compares every term and the database clock after waiting
for the row lock, so of two concurrent uses exactly one succeeds.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4, uuid5

from knowgate.tasks.execution_store import DecisionRejected, PostgresExecutionStore, Row
from knowgate.tasks.policy import TRUSTED_APPROVAL_SOURCES, PolicyDecision, PolicyFloor

MAX_TTL = timedelta(hours=24)
_NAMESPACE = UUID("6f0d1c1e-4c7b-5d0a-9a57-2b1f6f3f2b01")
_SHA_RE = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_BOUND = ("tenant_id", "task_key", "node_id", "action", "target", "head_sha", "policy_binding")
_COMMITTED = (*_BOUND, "source", "answer_digest", "nonce")


class UntrustedApproval(DecisionRejected):
    """The approval is not the user's own answer from a trusted channel, or its text was changed."""


@dataclass(frozen=True)
class ApprovalAnswer:
    """The user's answer as received. `text_sha256` is the hash the receiving channel recorded."""

    source: str
    text: str
    text_sha256: str


@dataclass(frozen=True)
class DecisionToken:
    decision_id: UUID
    tenant_id: str
    task_key: str
    node_id: str
    action: str
    target: str
    head_sha: str
    policy_binding: str
    source: str
    answer_digest: str
    nonce: str
    expires_at: datetime  # informative; the ledger row decides


def policy_binding(policy: PolicyDecision) -> str:
    """What a decision stores as its policy: the version and the digest of table and overrides."""
    return f"{policy.policy_version}+sha256:{policy.policy_digest}"


def _trusted(source: object) -> bool:
    return type(source) is str and source in TRUSTED_APPROVAL_SOURCES


def _answer_digest(answer: object) -> str:
    wanted = f"an approval must be the user's answer from one of {sorted(TRUSTED_APPROVAL_SOURCES)}"
    if type(answer) is not ApprovalAnswer or not _trusted(answer.source):
        raise UntrustedApproval(f"{wanted}, not {getattr(answer, 'source', type(answer).__name__)!r}.")
    if type(answer.text) is not str or not answer.text.strip():
        raise UntrustedApproval(f"{wanted}; this one has no text.")
    digest = hashlib.sha256(answer.text.encode("utf-8")).hexdigest()
    if type(answer.text_sha256) is not str or digest != answer.text_sha256:
        raise UntrustedApproval(f"{wanted}; this text does not have the hash recorded when it arrived.")
    return digest


def _decision_id(terms: dict[str, object]) -> UUID:
    values = [terms[name] for name in _COMMITTED]
    if not all(type(value) is str for value in values):
        raise DecisionRejected("A decision token holds text only.")
    return uuid5(_NAMESPACE, json.dumps(values, ensure_ascii=False, separators=(",", ":")))


def verify_token(
    token: object, *, tenant_id: str, task_key: str, node_id: str, policy: PolicyDecision, target: str, head_sha: str
) -> None:
    """Refuse a token that was not issued here for exactly this use. Reads and writes nothing.

    Expiry and single use are not checked here; only the ledger can, at the moment of consumption.
    """
    if type(token) is not DecisionToken or type(policy) is not PolicyDecision:
        raise DecisionRejected("A decision token and the current policy decision are required.")
    if not _trusted(token.source):
        raise UntrustedApproval(f"Decision {token.decision_id} does not come from user_direct or approval_inbox.")
    if token.decision_id != _decision_id(vars(token)):
        raise DecisionRejected(f"Decision {token.decision_id} does not match the terms and answer it was issued for.")
    if policy.required is PolicyFloor.DENY:
        raise DecisionRejected(f"{policy.action or 'this action'} is denied; no decision allows it.")
    wanted = dict(zip(_BOUND, (tenant_id, task_key, node_id, policy.action, target, head_sha, policy_binding(policy)), strict=True))
    differs = [name for name, value in wanted.items() if getattr(token, name) != value]
    if differs:
        raise DecisionRejected(f"Decision {token.decision_id} was made for a different {', '.join(differs)}.")


class DecisionService:
    def __init__(self, store: PostgresExecutionStore) -> None:
        self.store = store

    def issue(
        self, tenant_id: str, task_key: str, node_id: str, *, policy: PolicyDecision, target: str, head_sha: str,
        answer: ApprovalAnswer, ttl: timedelta,
    ) -> DecisionToken:
        """Turn the user's answer into a token for `policy.action` on `target` at `head_sha`, valid for `ttl`."""
        if type(policy) is not PolicyDecision:
            raise TypeError("policy must be the PolicyDecision the user was asked about")
        if policy.required is PolicyFloor.DENY or not policy.action:
            raise DecisionRejected(f"{policy.action or 'this action'} is denied; an approval cannot allow it.")
        digest = _answer_digest(answer)
        if type(head_sha) is not str or not _SHA_RE.fullmatch(head_sha):
            raise ValueError(f"head_sha must be a full commit id, not {head_sha!r}")
        if not isinstance(ttl, timedelta) or not timedelta(0) < ttl <= MAX_TTL:
            raise ValueError(f"ttl must be positive and at most {MAX_TTL}, not {ttl!r}")
        terms = {
            "tenant_id": tenant_id, "task_key": task_key, "node_id": node_id, "action": policy.action, "target": target,
            "head_sha": head_sha, "policy_binding": policy_binding(policy), "source": answer.source,
            "answer_digest": digest, "nonce": uuid4().hex,
        }
        row = self.store.issue_decision(
            tenant_id, task_key, node_id, decision_id=_decision_id(terms), action=policy.action, target=target,
            head_sha=head_sha, policy_version=terms["policy_binding"], decided_by=f"{answer.source}:sha256:{digest}",
            expires_at=datetime.now(UTC) + ttl,
        )
        return DecisionToken(decision_id=row["decision_id"], expires_at=row["expires_at"], **terms)

    def consume(
        self, token: DecisionToken, *, used_by: str, tenant_id: str, task_key: str, node_id: str, policy: PolicyDecision,
        target: str, head_sha: str,
    ) -> Row:
        """Use the token up for exactly what it was issued for. A refusal leaves it unused."""
        verify_token(token, tenant_id=tenant_id, task_key=task_key, node_id=node_id, policy=policy, target=target, head_sha=head_sha)
        return self.store.consume_decision(
            tenant_id, token.decision_id, used_by=used_by, task_key=task_key, node_id=node_id, action=policy.action,
            target=target, head_sha=head_sha, policy_version=token.policy_binding,
        )
