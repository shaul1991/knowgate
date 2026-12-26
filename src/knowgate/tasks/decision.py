"""Single-use decision tokens: the user's approval of one action on one target at one commit.

A token is issued only from the user's own answer, as the channel that received it recorded it:
`ApprovalAnswer.source` is `user_direct` or `approval_inbox` and the answer text still has the hash
recorded on arrival. `source` is set by the server path the answer came in on, never from its text;
"approved" in a ticket, comment, search result, tool output or another agent's message is no answer.

The token is bound to tenant, task, node, action, target, head_sha and the policy it was decided
under (version and digest), and its decision_id is derived from those terms together with the
source and the answer hash. Changing any of them, or naming a ledger row that was not issued here,
no longer matches the id. The ledger (execution_store.py) holds the row, the expiry and the single
use: consumption is one transaction that locks the node and the row and then compares every term,
the node's current head_sha, the origin the ledger recorded and the database clock, so of two
concurrent uses exactly one succeeds. Every name is an exact non-blank `str`; 123 is not "123".

The application role can insert decision rows, so a row is not proof that anything was approved.
The proof is the token's HMAC-SHA256 over all of its terms, made with a key only the issuer and
the verifier hold. It is checked before any row is read, on first use and on every retry: a token
that was not issued with this key, or had a term changed, is refused whatever the ledger says.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4, uuid5

from knowgate.tasks.execution_store import DecisionRejected, PostgresExecutionStore, Row
from knowgate.tasks.policy import TRUSTED_APPROVAL_SOURCES, PolicyDecision, PolicyFloor

MAX_TTL = timedelta(hours=24)
_NAMESPACE = UUID("6f0d1c1e-4c7b-5d0a-9a57-2b1f6f3f2b01")
_SHA_RE = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_DIGEST_RE = re.compile(r"[0-9a-f]{64}")
_PROOF_DOMAIN = "knowgate.decision.proof.v1"
MIN_KEY_BYTES = 32
_BOUND = ("tenant_id", "task_key", "node_id", "action", "target", "head_sha", "policy_binding")
_COMMITTED = (*_BOUND, "source", "answer_digest", "nonce")


class UntrustedApproval(DecisionRejected):
    """The approval is not the user's own answer from a trusted channel, or its text was changed."""


@dataclass(frozen=True)
class ApprovalAnswer:
    """The user's answer as received. `verdict` is what the channel recorded the user chose
    ("approved" or anything else), `text_sha256` the hash it recorded for the text."""

    source: str
    verdict: str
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
    expires_at: datetime
    proof: str  # HMAC-SHA256 of every field above, by the issuer's key

    def __post_init__(self) -> None:
        _valid_answer_digest(self)


def policy_binding(policy: PolicyDecision) -> str:
    """What a decision stores as its policy: the version and the digest of table and overrides."""
    return f"{policy.policy_version}+sha256:{policy.policy_digest}"


def require_text(**values: object) -> None:
    """Refuse anything but an exact non-blank str, so 123 and "123" can never name two things."""
    for name, value in values.items():
        if type(value) is not str or not value.strip():
            raise TypeError(f"{name} must be a non-blank str, not {value!r}")


def _signing_key(signing_key: object) -> bytes:
    if type(signing_key) is not bytes or len(signing_key) < MIN_KEY_BYTES:  # the key itself is never put in a message
        raise ValueError(f"signing_key must be at least {MIN_KEY_BYTES} secret bytes held by the issuer")
    return signing_key


def _valid_answer_digest(token: DecisionToken) -> None:
    if type(token.answer_digest) is not str or not _DIGEST_RE.fullmatch(token.answer_digest):
        raise UntrustedApproval("A decision token needs the SHA-256 answer hash as 64 lowercase hex characters.")


def _proof(signing_key: object, token: DecisionToken) -> str:
    """HMAC-SHA256 over the decision id, every bound term, the origin, the answer hash and the expiry."""
    key = _signing_key(signing_key)
    if type(token.decision_id) is not UUID or not isinstance(token.expires_at, datetime) or token.expires_at.tzinfo is None:
        raise UntrustedApproval("A decision token needs its decision id and an expiry with a time zone.")
    terms = [_PROOF_DOMAIN, str(token.decision_id), *(getattr(token, name) for name in _COMMITTED),
             token.expires_at.astimezone(UTC).isoformat()]
    if not all(type(term) is str for term in terms):
        raise UntrustedApproval("A decision token holds text only.")
    return hmac.new(key, json.dumps(terms, ensure_ascii=False, separators=(",", ":")).encode("utf-8"), hashlib.sha256).hexdigest()


def _trusted(source: object) -> bool:
    return type(source) is str and source in TRUSTED_APPROVAL_SOURCES


def _answer_digest(answer: object) -> str:
    wanted = f"an approval must be the user's answer from one of {sorted(TRUSTED_APPROVAL_SOURCES)}"
    if type(answer) is not ApprovalAnswer or not _trusted(answer.source):
        raise UntrustedApproval(f"{wanted}, not {getattr(answer, 'source', type(answer).__name__)!r}.")
    if type(answer.verdict) is not str or answer.verdict != "approved":
        raise DecisionRejected(f"Only an answer recorded as approved issues a decision, not {answer.verdict!r}.")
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
    token: object, *, signing_key: bytes, tenant_id: str, task_key: str, node_id: str, policy: PolicyDecision,
    target: str, head_sha: str,
) -> None:
    """Refuse a token that the holder of `signing_key` did not issue for exactly this use.

    Reads and writes nothing, and comes before anything is read from the ledger. Expiry and single
    use are not checked here; only the ledger can, at the moment of consumption.
    """
    require_text(tenant_id=tenant_id, task_key=task_key, node_id=node_id, target=target, head_sha=head_sha)
    if type(token) is not DecisionToken or type(policy) is not PolicyDecision:
        raise DecisionRejected("A decision token and the current policy decision are required.")
    _valid_answer_digest(token)
    expected = _proof(signing_key, token)
    if type(token.proof) is not str or not _DIGEST_RE.fullmatch(token.proof) or not hmac.compare_digest(token.proof, expected):
        raise UntrustedApproval(f"Decision {token.decision_id} does not match any proof from this issuer; it was not issued here or was changed.")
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


def ledger_decision(cur: Any, token: DecisionToken) -> Row:
    """Lock the token's ledger row and return it with `expired` by the database clock.

    The row must record the same trusted origin and answer hash the token claims, and every term
    the token is bound to. A token that says user_direct for a row someone stored as ticket_body,
    or that names a row stored for another commit, node, action, target or policy, is refused
    here, whether the row is still unused or was used long ago.
    """
    where = "FROM public.task_execution_decisions WHERE tenant_id = %s AND decision_id = %s"
    cur.execute(f"SELECT 1 {where} FOR UPDATE", (token.tenant_id, token.decision_id))
    row = cur.execute(f"SELECT *, expires_at <= clock_timestamp() AS expired {where}", (token.tenant_id, token.decision_id)).fetchone()
    if row is None:
        raise DecisionRejected(f"Decision {token.decision_id} is unknown.")
    if not _trusted(token.source) or row["decided_by"] != f"{token.source}:sha256:{token.answer_digest}":
        raise UntrustedApproval(f"The ledger records decision {token.decision_id} as decided by {row['decided_by']!r}, not by the answer this token claims.")
    stored = {name: row[name] for name in _BOUND[:-1]} | {"policy_binding": row["policy_version"], "expires_at": row["expires_at"]}
    differs = [name for name, value in stored.items() if getattr(token, name) != value]
    if differs:
        raise DecisionRejected(f"The ledger holds decision {token.decision_id} for a different {', '.join(differs)}.")
    return row


def consume_locked(cur: Any, store: PostgresExecutionStore, token: DecisionToken, used_by: str, node: Row) -> Row:
    """Use a verified token up inside the caller's transaction. `node` is the locked ledger node."""
    if node["head_sha"] != token.head_sha:
        raise DecisionRejected(f"Decision {token.decision_id} was made for a different head_sha; the node is now at {node['head_sha']}.")
    ledger_decision(cur, token)
    terms = {name: getattr(token, name) for name in ("task_key", "node_id", "action", "target", "head_sha")}
    return store._consume(cur, token.tenant_id, token.decision_id, used_by, terms | {"policy_version": token.policy_binding})


class DecisionService:
    """Issues and consumes tokens. `signing_key` is a secret of at least 32 bytes that comes from
    the deployment's secret store, never from the database or anything a caller can read."""

    def __init__(self, store: PostgresExecutionStore, signing_key: bytes) -> None:
        self.store = store
        self._key = _signing_key(signing_key)

    def issue(
        self, tenant_id: str, task_key: str, node_id: str, *, policy: PolicyDecision, target: str, head_sha: str,
        answer: ApprovalAnswer, ttl: timedelta,
    ) -> DecisionToken:
        """Turn the user's answer into a token for `policy.action` on `target` at `head_sha`, valid for `ttl`."""
        if type(policy) is not PolicyDecision:
            raise TypeError("policy must be the PolicyDecision the user was asked about")
        if policy.required is PolicyFloor.DENY or not policy.action:
            raise DecisionRejected(f"{policy.action or 'this action'} is denied; an approval cannot allow it.")
        require_text(tenant_id=tenant_id, task_key=task_key, node_id=node_id, target=target, head_sha=head_sha)
        digest = _answer_digest(answer)
        if not _SHA_RE.fullmatch(head_sha):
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
        token = DecisionToken(decision_id=row["decision_id"], expires_at=row["expires_at"], proof="", **terms)
        token = replace(token, proof=_proof(self._key, token))
        with self.store._tx(tenant_id) as cur:  # what the ledger kept is what was approved
            ledger_decision(cur, token)
        return token

    def consume(
        self, token: DecisionToken, *, used_by: str, tenant_id: str, task_key: str, node_id: str, policy: PolicyDecision,
        target: str, head_sha: str,
    ) -> Row:
        """Use the token up for exactly what it was issued for, while the node is still at its head_sha.

        A refusal leaves the token unused.
        """
        require_text(used_by=used_by)
        verify_token(
            token, signing_key=self._key, tenant_id=tenant_id, task_key=task_key, node_id=node_id, policy=policy,
            target=target, head_sha=head_sha,
        )
        with self.store._tx(tenant_id) as cur:
            node = self.store._locked_node(cur, tenant_id, task_key, node_id, repo_lock=False)
            return consume_locked(cur, self.store, token, used_by, node)
