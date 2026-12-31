"""Contracts of self-healing: what a probe may report, what may be done about it, and what is recorded.

Everything here is pure: the caller passes the facts and the time. Codes and ids only: the title or text of a document
and the message of an exception do not belong in any field.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Mapping
from contextlib import AbstractContextManager
from enum import StrEnum
from typing import Annotated, Protocol, Self, runtime_checkable
from uuid import UUID

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    model_validator,
)

from knowgate.domain.metabolism import Count, Moment, Name
from knowgate.domain.secret_text import has_any_secret


def _one_line_without_secret(value: str) -> str:
    """Logs and the ledger show it as it is. The errors must not repeat it."""
    if any(unicodedata.category(char) in ("Cc", "Cf", "Zl", "Zp") for char in value):
        raise ValueError("it holds a line break or a character that does not show")
    if has_any_secret(value):
        raise ValueError("it holds a secret")
    return value


Code = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
TargetKey = Annotated[str, StringConstraints(pattern=r"\S", max_length=200), AfterValidator(_one_line_without_secret)]
Note = Annotated[str, StringConstraints(max_length=500)]


class HealingMode(StrEnum):
    OFF = "off"
    OBSERVE = "observe"  # plans, but writes nothing
    HEAL = "heal"


class AnomalyKind(StrEnum):
    BUDGET_PENDING_STALE = "budget_pending_stale"
    LEDGER_DOCUMENT_UNRECORDED = "ledger_document_unrecorded"
    LEDGER_STATE_BEHIND = "ledger_state_behind"
    BUDGET_UNSETTLED = "budget_unsettled"
    LEDGER_DRIFT_UNSAFE = "ledger_drift_unsafe"
    ROOM2_GUARD_MISALIGNED = "room2_guard_misaligned"
    EMBEDDING_GAP = "embedding_gap"
    MEMORY_PUBLISH_DEFERRED = "memory_publish_deferred"
    EXECUTION_STUCK = "execution_stuck"
    IMPROVE_STALLED = "improve_stalled"


class HealingActionKind(StrEnum):
    """Everything that may be done without a person."""

    QUARANTINE_STALE_RESERVATION = "quarantine_stale_reservation"
    BACKFILL_LEDGER_DOCUMENTS = "backfill_ledger_documents"


# What may be done about a kind without a person. A kind that is missing here always goes to one.
AUTOMATIC_ACTIONS: Mapping[AnomalyKind, HealingActionKind] = {
    AnomalyKind.BUDGET_PENDING_STALE: HealingActionKind.QUARANTINE_STALE_RESERVATION,
    AnomalyKind.LEDGER_DOCUMENT_UNRECORDED: HealingActionKind.BACKFILL_LEDGER_DOCUMENTS,
    AnomalyKind.LEDGER_STATE_BEHIND: HealingActionKind.BACKFILL_LEDGER_DOCUMENTS,
}


class HealingEventKind(StrEnum):
    STARTED = "started"
    HEALED = "healed"
    CONTAINED = "contained"  # it can do no more harm, but a person has to finish it
    FAILED = "failed"
    SKIPPED = "skipped"
    BREAKER_RESET = "breaker_reset"


class HealingActor(StrEnum):
    LOOP = "loop"
    OWNER = "owner"


class ProbeStatus(StrEnum):
    OK = "ok"
    ANOMALOUS = "anomalous"
    UNAVAILABLE = "unavailable"  # it could not look, which is not the same as finding nothing


class HealingVerdict(StrEnum):
    HEAL = "heal"
    ESCALATE = "escalate"
    COOLDOWN = "cooldown"
    BLOCKED = "blocked"


class HealingOutcomeStatus(StrEnum):
    PLANNED = "planned"
    HEALED = "healed"
    CONTAINED = "contained"
    FAILED = "failed"
    SKIPPED = "skipped"


class _Frozen(BaseModel):
    # hide_input_in_errors: what a field refuses may be a secret or the text of a document
    model_config = ConfigDict(
        frozen=True, extra="forbid", strict=True, revalidate_instances="always", hide_input_in_errors=True)


class Anomaly(_Frozen):
    kind: AnomalyKind
    target_key: TargetKey
    detail_code: Code
    observed_at: Moment
    count: Annotated[int, Field(ge=1)] = 1  # how many it stands for, if one alarm is enough for all of them

    @model_validator(mode="after")
    def _what_may_be_healed_stands_for_itself(self) -> Self:
        if self.count > 1 and self.kind in AUTOMATIC_ACTIONS:  # it would count as one towards the limit of the action
            raise ValueError("only an anomaly that goes to a person may stand for more than one")
        return self


class HealthProbeResult(_Frozen):
    probe: Name
    status: ProbeStatus
    anomalies: tuple[Anomaly, ...]
    truncated: bool = False  # there are more anomalies than listed
    examined: Count | None = None  # how many it looked at, also without a finding; None if it does not say

    @model_validator(mode="after")
    def _status_agrees_with_anomalies(self) -> Self:
        if (self.status is ProbeStatus.ANOMALOUS) != bool(self.anomalies):
            raise ValueError("a probe lists anomalies if, and only if, its status is anomalous")
        return self


class HealingDecision(_Frozen):
    anomaly: Anomaly
    verdict: HealingVerdict
    action: HealingActionKind | None
    reason_code: Code

    @model_validator(mode="after")
    def _heal_names_its_action(self) -> Self:
        if self.verdict is HealingVerdict.HEAL and self.action is None:
            raise ValueError("a decision to heal needs an action")
        return self


class HealingPlan(_Frozen):
    """A probe that was unavailable leaves no trace here, so an empty plan does not mean that all is well."""

    run_id: UUID
    tenant_id: Name
    decisions: tuple[HealingDecision, ...]


class HealingOutcome(_Frozen):
    decision: HealingDecision
    status: HealingOutcomeStatus
    verified: bool

    @model_validator(mode="after")
    def _success_is_verified(self) -> Self:
        if self.status in (HealingOutcomeStatus.HEALED, HealingOutcomeStatus.CONTAINED) and not self.verified:
            raise ValueError("success needs a verification")
        return self


class CircuitBreakerState(_Frozen):
    action: HealingActionKind
    target_key: TargetKey
    consecutive_failures: Count
    open: bool  # only the owner closes it
    retry_after: Moment | None


class HealingEvent(_Frozen):
    tenant_id: Name
    event_id: UUID
    run_id: UUID
    attempt_id: UUID  # shared by `started` and the event that ends the attempt
    event_kind: HealingEventKind
    action_kind: HealingActionKind
    target_key: TargetKey
    reason_code: Code
    actor: HealingActor
    note: Note | None = None
    occurred_at: Moment

    @model_validator(mode="after")
    def _only_the_owner_resets_and_may_say_why(self) -> Self:
        is_reset = self.event_kind is HealingEventKind.BREAKER_RESET
        if is_reset != (self.actor is HealingActor.OWNER):
            raise ValueError("the owner resets breakers and does nothing else; the loop never resets one")
        if self.note is not None:
            if not is_reset:
                raise ValueError("only a reset has a note")
            if has_any_secret(self.note):
                raise ValueError("the note holds a secret")
        return self


class TargetChangedError(Exception):
    """The target no longer needs the action, or is gone. Nothing was changed, and it is no failure of the action."""


@runtime_checkable
class HealthProbePort(Protocol):
    name: str

    def probe(self, tenant_id: str) -> HealthProbeResult: ...


@runtime_checkable
class HealingExecutorPort(Protocol):
    action: HealingActionKind

    def execute(self, tenant_id: str, target_key: str) -> None:
        """Check again, in the transaction that writes, that the target still needs the action.

        TargetChangedError if it does not. Any other error means that the action failed.
        """

    def verify(self, tenant_id: str, target_key: str) -> bool:
        """Read the target anew and say whether the action worked."""


@runtime_checkable
class HealingLedgerPort(Protocol):
    def run_lock(self, tenant_id: str) -> AbstractContextManager[bool]:
        """Yields False if another run of the tenant holds the lock."""

    def breakers(self, tenant_id: str) -> Mapping[tuple[HealingActionKind, str], CircuitBreakerState]: ...
    def append(self, event: HealingEvent) -> None: ...
