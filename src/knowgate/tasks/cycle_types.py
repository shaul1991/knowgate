"""Contracts shared by the parts of one execution cycle: who holds the task, which run, which fault.

The parts import this module and never each other. A reference only identifies something the caller already
read from the ledger; holding one authorizes nothing. Every field is checked for its exact type on creation,
so a reference that exists is well formed. Each part keeps its own result model and uses the outcome names below.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Literal, Protocol, get_args
from uuid import NAMESPACE_URL, UUID, uuid5

from knowgate.tasks.models import TASK_KEY_RE
from knowgate.tasks.plan import NODE_ID_RE

MAX_FAULTS = 4  # the first attempt and three retries
_COMMIT_RE = re.compile(r"(?!0+\Z)(?:[0-9a-f]{40}|[0-9a-f]{64})")  # Git writes "no commit" as all zeros
_DIGEST_RE = re.compile(r"[0-9a-f]{64}")  # without the "sha256:" that the evidence API adds
_PATTERNS = {
    "task_key": TASK_KEY_RE, "node_id": NODE_ID_RE, "base_sha": _COMMIT_RE, "head_sha": _COMMIT_RE,
    "plan_digest": _DIGEST_RE, "policy_digest": _DIGEST_RE,
}
_HIGHEST = {"attempt": 2**31 - 1, "seq": MAX_FAULTS}
_LEASES = ("hub_lease_id", "lease_id")
_FOLLOWUP_PREFIX = "knowgate:cycle:followup:v1:"

CycleOperation = Literal["refresh", "dispatch", "effect", "finish", "followup"]
CYCLE_OPERATIONS: tuple[str, ...] = get_args(CycleOperation)


class FaultSeverity(StrEnum):
    P0 = "P0"  # stops the task at once: integrity, scope, unsafe
    P1 = "P1"  # may be retried up to the limit: timeout, unavailable


class FaultCode(StrEnum):
    INTEGRITY = "integrity"
    SCOPE = "scope"
    UNSAFE = "unsafe"
    TIMEOUT = "timeout"
    UNAVAILABLE = "unavailable"


class ReconcileOutcome(StrEnum):
    CONSISTENT = "consistent"
    RESUME_MOVE = "resume_move"
    RESUME_COMMENT = "resume_comment"
    RECOVER_RECEIPT = "recover_receipt"
    NEEDS_REVIEW = "needs_review"
    UNAVAILABLE = "unavailable"


class DriftOutcome(StrEnum):
    FRESH = "fresh"
    NO_MATCH = "no_match"
    REFRESHABLE = "refreshable"
    REVIEW = "review"
    STALE_INPUT = "stale_input"


class FollowupOutcome(StrEnum):
    PENDING_APPROVAL = "pending_approval"
    PENDING_RECONCILIATION = "pending_reconciliation"
    CONFIRMED = "confirmed"


class CycleOutcome(StrEnum):
    COMPLETED = "completed"
    WAITING_APPROVAL = "waiting_approval"
    HELD = "held"
    STOPPED = "stopped"
    REPLAYED = "replayed"


def cycle_operation(value: object) -> CycleOperation:
    """Return a known operation unchanged. A guard calls this first, so an unknown name is refused."""
    if type(value) is not str or value not in CYCLE_OPERATIONS:
        raise ValueError(f"operation must be one of {', '.join(CYCLE_OPERATIONS)}, not {value!r}")
    return value  # type: ignore[return-value]


def _validate(ref: Any) -> None:
    """Check every field of a reference. The rule follows from the field's name, so no field is left out."""
    for name in ref.__slots__:
        value = getattr(ref, name)
        expected = UUID if name in _LEASES else int if name in _HIGHEST else str
        if type(value) is not expected:  # exact: True is an int, and a str subclass could compare as something else
            raise TypeError(f"{name} must be a plain {expected.__name__}, not {value!r}")
        if expected is UUID:
            valid = value.int != 0
        elif expected is int:
            valid = 1 <= value <= _HIGHEST[name]
        elif name in _PATTERNS:
            valid = _PATTERNS[name].fullmatch(value) is not None
        else:  # PostgreSQL text holds neither NUL nor a lone surrogate
            valid = bool(value.strip()) and not re.search("[\0\ud800-\udfff]", value)
        if not valid:
            raise ValueError(f"{name} is malformed: {value!r}")


@dataclass(frozen=True, slots=True)
class ClaimRef:
    """The live Task Hub claim: the authenticated user, the canonical key and the session lease."""

    tenant_id: str
    task_key: str
    user_id: str
    device: str
    agent: str
    hub_lease_id: UUID

    __post_init__ = _validate


@dataclass(frozen=True, slots=True)
class RunRef:
    """One attempt at a work node and its checkpoint. lease_id is the node's lease, not the Task Hub one."""

    tenant_id: str
    task_key: str
    node_id: str
    repo: str
    attempt: int
    lease_id: UUID
    base_sha: str
    head_sha: str
    plan_digest: str
    policy_digest: str

    __post_init__ = _validate


@dataclass(frozen=True, slots=True)
class FaultRef:
    """The committed fault that stopped a task, under the user whose attempt failed."""

    tenant_id: str
    task_key: str
    node_id: str
    plan_digest: str
    seq: int
    user_id: str

    __post_init__ = _validate


def followup_id(ref: FaultRef) -> UUID:
    """The request id of the one follow-up for this fault. Every process and every retry gets the same id."""
    if type(ref) is not FaultRef:  # another object with these fields has not been checked
        raise TypeError("followup_id needs a FaultRef")
    terms = [ref.tenant_id, ref.task_key, ref.node_id, ref.plan_digest, ref.seq, ref.user_id]
    return uuid5(NAMESPACE_URL, _FOLLOWUP_PREFIX + json.dumps(terms, ensure_ascii=False, separators=(",", ":")))


class CycleGuard(Protocol):
    def check(self, cur: Any, claim: ClaimRef, run_or_none: RunRef | None, *, operation: CycleOperation) -> None:
        """Return only if the operation may go on now; otherwise raise.

        It runs on the caller's cursor, inside the caller's transaction, and compares leases with the database
        clock after every lock wait. Anything unknown or missing is a refusal. The host has to supply a guard:
        there is no default that allows.
        """


class CycleReadPort(Protocol):
    """Read-only views of one tenant. The implementation defines what it returns."""

    def counts(self, tenant_id: str) -> object: ...

    def waiting(self, tenant_id: str, user_id: str) -> Sequence[object]: ...
