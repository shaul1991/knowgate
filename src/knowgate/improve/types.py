"""Values of the closed improvement loop. Nothing here reads a database, the clock or the network.

Every model is frozen and strict. Trust and digests are computed from the other fields, so a caller cannot state
them. `model_copy(update=...)` and `model_construct()` skip validation, so policy.py validates again what it gets.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from datetime import UTC, date, datetime, timedelta
from enum import StrEnum
from typing import Annotated, Literal, Self

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    model_validator,
)

from knowgate.domain.models import DocumentStatus
from knowgate.tasks.models import TASK_KEY_RE

POLICY_VERSION = "improve.v1"  # change it with any rule in policy.py: approvals given under the old rules then lapse

Name = Annotated[str, StringConstraints(pattern=r"^[\x21-\x7e]{1,200}$")]  # printable ASCII without spaces
Digest = Annotated[str, StringConstraints(pattern=r"^sha256:[0-9a-f]{64}$")]
Count = Annotated[int, Field(ge=0)]


def to_utc(moment: datetime) -> datetime:
    """The same moment in UTC. Python compares two times of one zone by the clock on the wall and ignores `fold`,
    which is an hour off around a daylight saving change."""
    if not isinstance(moment, datetime) or moment.utcoffset() is None:
        raise ValueError("a time needs a time zone")
    return moment.astimezone(UTC)


Moment = Annotated[AwareDatetime, AfterValidator(to_utc)]
# Unicode's Default_Ignorable_Code_Point, and the blank braille cell: characters that show as nothing.
_INVISIBLE = re.compile(
    "[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u2800\u3164"
    "\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufff8\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0000-\U000e0fff]")


def _plain(text: str) -> str:
    """The words of a text without differences that a reader cannot see: form, case, spacing, hidden characters."""
    shown = "".join(char for char in _INVISIBLE.sub("", text)
                    if char.isspace() or unicodedata.category(char) not in ("Cc", "Cf"))
    folded = unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", shown).casefold())
    return " ".join(folded.split())


def _harmless(text: str) -> str:
    # Imported here, because the contracts load with nothing but the models.
    from knowgate.domain.secret_text import has_any_secret

    if not _plain(text) or has_any_secret(text) or any(unicodedata.category(char) in ("Cc", "Cs") for char in text):
        raise ValueError("a reason is one line of visible text without a secret")
    return text


Reason = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500), AfterValidator(_harmless)]


class ImprovementMode(StrEnum):
    """How far the loop may go. No mode applies a change without the owner."""

    OFF = "off"
    OBSERVE = "observe"  # collect signals, create nothing
    PROPOSE = "propose"  # create and verify candidates, then wait for the owner


class Actor(StrEnum):
    LOOP = "loop"
    OWNER = "owner"  # set by the host from an authenticated session, never from text


class CandidateKind(StrEnum):
    LEARNED_RULE = "learned_rule"
    SKILL = "skill"
    KNOWLEDGE = "knowledge"
    EVAL_CASE = "eval_case"


class CandidateStatus(StrEnum):
    PROPOSED = "proposed"
    VERIFICATION_FAILED = "verification_failed"
    VERIFIED = "verified"
    AWAITING_OWNER = "awaiting_owner"
    APPLIED = "applied"  # under observation
    KEPT = "kept"
    ROLLED_BACK = "rolled_back"
    OWNER_MODIFIED = "owner_modified"  # a person changed the target afterwards; the loop leaves it alone
    ROLLBACK_FAILED_HALT = "rollback_failed_halt"  # quarantined, and the loop is off
    REJECTED = "rejected"
    EXPIRED = "expired"


class TrustLevel(StrEnum):
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


class EvidenceSource(StrEnum):
    """Where evidence came from, set by the server path that received it."""

    LEDGER = "ledger"
    CI = "ci"
    OWNER = "owner"
    USER_TEXT = "user_text"
    DOCUMENT = "document"
    TOOL_OUTPUT = "tool_output"
    TICKET = "ticket"
    UNKNOWN = "unknown"


TRUSTED_SOURCES = frozenset({EvidenceSource.LEDGER, EvidenceSource.CI, EvidenceSource.OWNER})


class TaskRelation(StrEnum):
    """What the observed task is to its origin task. Only ORIGIN counts as an occurrence of its own."""

    ORIGIN = "origin"
    RERUN = "rerun"
    FOLLOWUP = "followup"
    UNKNOWN = "unknown"


class ContentOrigin(StrEnum):
    """How the proposed text was made."""

    TEMPLATE = "template"  # filled in by fixed code
    FREE_TEXT = "free_text"
    LLM_OUTPUT = "llm_output"
    MIXED = "mixed"


class ObservationOutcome(StrEnum):
    CONTINUE = "continue"
    KEPT = "no_regression_observed"  # says no more than that: the loop does not measure an improvement
    AUTO_ROLLBACK = "auto_rollback"  # roll back now, comparing the version again in the same transaction
    ROLLED_BACK = "rolled_back"
    BLOCK_MANUAL_EDIT = "block_manual_edit"
    ROLLBACK_FAILED_HALT = "rollback_failed_halt"


class RollbackResult(StrEnum):
    NOT_ATTEMPTED = "not_attempted"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    UNKNOWN = "unknown"


class LimitedAction(StrEnum):
    CREATE = "create"
    VERIFY = "verify"
    SUBMIT = "submit"  # ask the owner; no daily limit of its own
    APPLY = "apply"


class ForbiddenTransition(PermissionError):
    """The policy does not allow this status change. `reasons` holds one code for each rule that refused."""

    def __init__(self, source: CandidateStatus | None, target: object, reasons: tuple[str, ...]) -> None:
        self.source, self.target, self.reasons = source, target, reasons
        super().__init__(f"{source or 'new'} -> {target}: {', '.join(reasons)}")


class RuleApplyConflictError(ForbiddenTransition):
    """The rules of today do not take an approved change: a policy is off, the text is there already, the rule moved on."""

    def __init__(self, *reasons: str) -> None:
        super().__init__(CandidateStatus.AWAITING_OWNER, CandidateStatus.APPLIED, reasons)


def _digest(domain: str, payload: object) -> str:
    text = json.dumps([f"knowgate.improve.{domain}.v1", payload], sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(text.encode("ascii")).hexdigest()


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)


class AccessScope(_Frozen):
    """Who may see the material. It is part of every digest, so a change of access needs a new approval."""

    tenant_id: Name
    workspace_id: Name
    acl_signature: Name
    status: DocumentStatus
    effective_date: date | None


class EvidenceRef(_Frozen):
    """One observation behind a candidate. A rerun or follow-up names the task it goes back to as its origin."""

    evidence_id: Name
    source: EvidenceSource
    scope: AccessScope
    content_digest: Digest
    task_key: str
    origin_task_key: str
    relation: TaskRelation
    origin_candidate_id: Name | None  # the candidate whose work produced this task, if any
    observed_at: Moment

    @model_validator(mode="after")
    def _lineage(self) -> Self:
        if not (TASK_KEY_RE.fullmatch(self.task_key) and TASK_KEY_RE.fullmatch(self.origin_task_key)):
            raise ValueError("task_key and origin_task_key must be task keys such as HUB-1")
        if self.relation is TaskRelation.ORIGIN and self.task_key != self.origin_task_key:
            raise ValueError("a task with another origin is not an origin itself")
        return self

    @property
    def trust_level(self) -> TrustLevel:
        return TrustLevel.TRUSTED if self.source in TRUSTED_SOURCES else TrustLevel.UNTRUSTED


class ImprovementCandidate(_Frozen):
    """A proposed change of one version of one target."""

    candidate_id: Name
    kind: CandidateKind
    status: CandidateStatus
    target_key: Name
    target_version: Name
    content: Annotated[str, StringConstraints(min_length=1, max_length=20_000)]
    content_origin: ContentOrigin
    scope: AccessScope
    evidence: Annotated[tuple[EvidenceRef, ...], Field(min_length=1, max_length=100)]

    @model_validator(mode="after")
    def _distinct_evidence(self) -> Self:
        if len({item.evidence_id for item in self.evidence}) != len(self.evidence):
            raise ValueError("the same evidence is listed twice")
        if not _plain(self.content):
            raise ValueError("content is blank")
        return self

    @property
    def content_digest(self) -> str:
        """Everything the owner approves, except the evidence. The status is left out because it moves on."""
        return _digest("content", self.model_dump(mode="json", exclude={"status", "evidence"}))

    @property
    def evidence_digest(self) -> str:
        items = sorted((item.model_dump(mode="json") for item in self.evidence), key=lambda item: item["evidence_id"])
        return _digest("evidence", [self.scope.model_dump(mode="json"), items])

    @property
    def proposal_digest(self) -> str:
        """The same idea for the same target, whatever its id, version, evidence, access or invisible differences.

        A refusal is remembered by this one. content_digest would let the idea back in with the next version.
        """
        return _digest("proposal", [self.scope.tenant_id, self.target_key, _plain(self.content)])


class ApprovalBinding(_Frozen):
    """The receipt for applying one candidate once, as the caller presents it. By itself it proves nothing.

    An approval to use a credential is another type with another purpose. The purpose has no default, so a
    row that lacks it does not become one of these.
    """

    purpose: Literal["improvement_approval"]
    approval_id: Name
    owner_id: Name
    tenant_id: Name
    candidate_id: Name
    target_key: Name
    target_version: Name
    content_digest: Digest
    evidence_digest: Digest
    policy_version: Name
    expires_at: Moment


class IssuedApprovalRecord(ApprovalBinding):
    """The approval as the server issued it. Read and lock the row in the transaction that applies the change and
    sets consumed_at; otherwise one approval can be used twice. Never build it from what the caller sent."""

    consumed_at: Moment | None


class ApprovalContext(_Frozen):
    """What the server knows when a receipt is used, read in the same transaction."""

    owner_id: Name  # the authenticated owner of the tenant, not the one named in the receipt
    tenant_id: Name
    current_target_version: Name


class VerificationCheck(_Frozen):
    name: Name
    passed: bool


class VerificationReport(_Frozen):
    candidate_id: Name
    content_digest: Digest
    evidence_digest: Digest
    policy_version: Name
    checks: Annotated[tuple[VerificationCheck, ...], Field(min_length=1)]
    paid_model_calls: Count

    @property
    def passed(self) -> bool:
        return all(check.passed for check in self.checks)


class LoopLimits(_Frozen):
    """Limits of the loop. The defaults are also the loosest values allowed: configuration can only tighten them."""

    daily_created: int = Field(default=5, ge=0, le=5)
    daily_verified: int = Field(default=10, ge=0, le=10)
    daily_applied: int = Field(default=1, ge=0, le=1)
    max_active_observations: int = Field(default=1, ge=0, le=1)
    max_verification_retries: int = Field(default=2, ge=0, le=2)
    min_distinct_origin_tasks: int = Field(default=2, ge=2)
    recurrence_for_rollback: int = Field(default=2, ge=1, le=2)
    target_cooldown: timedelta = Field(default=timedelta(days=7), ge=timedelta(days=7))
    observation_window: timedelta = Field(default=timedelta(days=14), ge=timedelta(days=14))


class BudgetSnapshot(_Frozen):
    """Counts for one candidate and its target, read in the transaction that acts on them."""

    tenant_id: Name
    candidate_id: Name
    target_key: Name
    mode: ImprovementMode
    created_today: Count
    verified_today: Count
    applied_today: Count
    active_observations: Count
    verification_attempts: Count  # finished attempts at this candidate; the first one is not a retry
    target_last_applied_at: Moment | None
    blocked_proposal_digests: frozenset[Digest]  # every candidate of the tenant in policy.BLOCKING_STATUSES


class ObservationSnapshot(_Frozen):
    """What was seen since a candidate was applied, read in the transaction that acts on it.

    A version that could not be read is None. That is always accepted here, so that an unclear rollback reaches
    the policy and stops the loop instead of failing on the way.
    """

    tenant_id: Name
    candidate_id: Name
    applied_at: Moment
    applied_version: Name
    version_before_rollback: Name | None  # the current version, as long as no rollback was attempted
    version_after_rollback: Name | None
    owner_modified_after_apply: bool
    same_signal_recurrence: Count
    safety_gate_failed: bool | None  # None: the gate has not run, so nothing can be said to be fine
    p0_incident: bool
    owner_rejected: bool
    rollback_result: RollbackResult


class ObservationDecision(_Frozen):
    outcome: ObservationOutcome
    reasons: tuple[str, ...]
    force_mode: ImprovementMode | None = None  # the mode to set in the same transaction


class ImprovementEvent(_Frozen):
    """The record of one allowed status change. policy.py creates it; the store saves it with the new status."""

    tenant_id: Name
    candidate_id: Name
    from_status: CandidateStatus | None  # None: the candidate is new
    to_status: CandidateStatus
    actor: Actor
    occurred_at: Moment
    content_digest: Digest
    evidence_digest: Digest
    trust_level: TrustLevel
    policy_version: Name
    approval_id: Name | None = None
    reasons: tuple[str, ...] = ()
    force_mode: ImprovementMode | None = None
