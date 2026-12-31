"""Contracts of the three-room knowledge metabolism: what may be demoted, composted or burned, and on what proof.

Room 1 is the append-only ledger, room 2 the view that search reads and that is rebuilt from room 1, room 3 the
grace period before a body is deleted. Everything here is pure: the caller passes the facts and the time.
evaluate_document only proposes. A change needs the owner's approval, and burning needs one of its own.

The functions validate the models they get again, because `model_copy(update=...)` skips validation.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Collection, Sequence
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Annotated, Literal, Self

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_serializer,
    model_validator,
)

from knowgate.domain.models import (
    DocumentRecord,
    DocumentStatus,
    DriftStatus,
    KnowledgeTier,
    Principal,
)

POLICY_VERSION = "metabolism.v2"  # change it with any rule below: approvals given under the old rules then lapse
EPHEMERAL_HALF_LIFE_MIN_DAYS = 14
EPHEMERAL_HALF_LIFE_MAX_DAYS = 30
DEFAULT_EPHEMERAL_HALF_LIFE_DAYS = 21
DEFAULT_WORKING_GRACE_DAYS = 14
INCINERATION_GRACE_DAYS = 30
MIN_WRONG_ANSWER_QUERIES = 2
MIN_CORROBORATING_SIGNALS = 1
# The other sources keep their text elsewhere, as a Git folder does. A second copy would fill a small database.
SOURCES_WITH_BODY = frozenset({"mcp_memory", "upload"})
_EVERGREEN_LABELS = frozenset({"ssot", "research", "career_note"})
_RETIRED, _REINSTATED = "retired:", "reinstated:"
ACCESS_IS_WIDER = "access_is_wider"  # the code of a document that more people can read than the ledger says


def _to_utc(moment: datetime) -> datetime:
    # Python compares two times of one zone by the clock on the wall, which is an hour off around a DST change.
    if moment.utcoffset() is None:
        raise ValueError("a time needs a time zone")
    return moment.astimezone(UTC)


def _distinct(items: tuple[str, ...]) -> tuple[str, ...]:
    if len(set(items)) != len(items):
        raise ValueError("the same item is listed twice")
    return items


def _one_line(text: str) -> str:
    if len(text.splitlines()) != 1:
        raise ValueError("a summary line has no line break")
    return text


Moment = Annotated[AwareDatetime, AfterValidator(_to_utc)]
Digest = Annotated[str, StringConstraints(pattern=r"^sha256:[0-9a-f]{64}$")]
Name = Annotated[str, StringConstraints(pattern=r"\S")]  # not blank, and kept as it is: trimming could merge two ids
Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
Count = Annotated[int, Field(ge=0)]
DistinctNames = Annotated[tuple[Name, ...], Field(min_length=1), AfterValidator(_distinct)]


class KnowledgeRoom(StrEnum):
    LEDGER = "room1_ledger"
    ACTIVE_VIEW = "room2_active_view"
    INCINERATION = "room3_incineration"


class KnowledgeKind(StrEnum):
    EVERGREEN = "evergreen"  # age never counts against it
    EPHEMERAL = "ephemeral"
    WORKING = "working"  # notes of a task, composted some time after it is completed


class Room2Status(StrEnum):
    ACTIVE = "active"
    QUARANTINE = "quarantine"
    COLD_ARCHIVE = "cold_archive"
    COMPOSTED = "composted"


class Room3Status(StrEnum):
    GRACE_PENDING = "grace_pending"
    INCINERATED = "incinerated"


class LedgerEventKind(StrEnum):
    RECORDED = "recorded"
    REVERIFIED = "reverified"
    STATUS_CHANGED = "status_changed"
    COMPOST_PROMOTED = "compost_promoted"
    INCINERATION_REQUESTED = "incineration_requested"
    INCINERATED = "incinerated"


class MetabolismAction(StrEnum):
    KEEP = "keep"
    DEMOTE_QUARANTINE = "demote_quarantine"
    DEMOTE_COLD_ARCHIVE = "demote_cold_archive"
    COMPOST = "compost"
    INCINERATE = "incinerate"


class SignalKind(StrEnum):
    WRONG_ANSWER_REPORT = "wrong_answer_report"
    EXPLICIT_CONTRADICTION = "explicit_contradiction"
    EXPLICIT_SUPERSESSION = "explicit_supersession"
    EXPLICIT_DEPRECATION = "explicit_deprecation"
    CODE_DRIFT = "code_drift"
    ABLATION_HARM = "ablation_harm"
    STALE_UNVERIFIED = "stale_unverified"


# The actions a batch approval can cover. INCINERATE is missing because it takes an IncinerationApproval.
_TARGET_STATUS = {
    MetabolismAction.DEMOTE_QUARANTINE: Room2Status.QUARANTINE,
    MetabolismAction.DEMOTE_COLD_ARCHIVE: Room2Status.COLD_ARCHIVE,
    MetabolismAction.COMPOST: Room2Status.COMPOSTED,
}
_EXPLICIT = frozenset({
    SignalKind.EXPLICIT_CONTRADICTION, SignalKind.EXPLICIT_SUPERSESSION, SignalKind.EXPLICIT_DEPRECATION})
_CORROBORATING = frozenset({SignalKind.CODE_DRIFT, SignalKind.ABLATION_HARM, SignalKind.STALE_UNVERIFIED})
_NEEDS_APPROVAL = frozenset({
    LedgerEventKind.STATUS_CHANGED, LedgerEventKind.COMPOST_PROMOTED, LedgerEventKind.INCINERATED})


class _Refusal(PermissionError):
    """`reasons` holds one code for each rule that refused."""

    def __init__(self, *reasons: str) -> None:
        self.reasons = reasons
        super().__init__(", ".join(reasons))


class AclViolationError(_Refusal):
    """A summary would mix sources of different access, or be visible to more people than its sources."""


class MetabolismForbiddenTransition(_Refusal):
    """The owner's approval or the grace period for this change is missing or does not match."""


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True, revalidate_instances="always")


class HalfLifePolicy(_Frozen):
    ephemeral_half_life: timedelta = Field(
        default=timedelta(days=DEFAULT_EPHEMERAL_HALF_LIFE_DAYS),
        ge=timedelta(days=EPHEMERAL_HALF_LIFE_MIN_DAYS), le=timedelta(days=EPHEMERAL_HALF_LIFE_MAX_DAYS))
    working_grace_period: timedelta = Field(
        default=timedelta(days=DEFAULT_WORKING_GRACE_DAYS), ge=timedelta(days=1))
    incineration_grace_period: timedelta = Field(
        default=timedelta(days=INCINERATION_GRACE_DAYS), ge=timedelta(days=INCINERATION_GRACE_DAYS))
    min_distinct_wrong_answer_queries: int = Field(default=MIN_WRONG_ANSWER_QUERIES, ge=MIN_WRONG_ANSWER_QUERIES)
    min_corroborating_signals: int = Field(default=MIN_CORROBORATING_SIGNALS, ge=MIN_CORROBORATING_SIGNALS)


class AccessEnvelope(_Frozen):
    """Who may read a document, with the fields and the meaning of the row-level security of document_chunks."""

    tenant_id: Name
    workspace_id: Name
    tier: KnowledgeTier
    owner_id: Name
    allowed_roles: Annotated[tuple[Name, ...], AfterValidator(lambda roles: tuple(sorted(set(roles))))] = ()
    scope_labels: Annotated[
        tuple[tuple[Name, str], ...], AfterValidator(lambda labels: tuple(sorted(set(labels))))] = ()

    def allows(self, principal: Principal) -> bool:
        if (principal.tenant_id, principal.workspace_id) != (self.tenant_id, self.workspace_id):
            return False
        if any(principal.context.get(key) != value for key, value in self.scope_labels):
            return False
        if self.tier is KnowledgeTier.PERSONAL:
            return principal.user_id == self.owner_id
        return self.tier is KnowledgeTier.COMPANY or not set(self.allowed_roles).isdisjoint(principal.roles)


class LedgerEvent(_Frozen):
    """One entry of room 1. It points to the body and never holds it, so the body can be burned and the entry stay.

    A document that was archived, replaced or deleted without a batch approval is retired: `recorded` with the target
    cold_archive and a reason that starts with "retired:". The target active and "reinstated:" take that back.
    """

    event_id: Name
    sequence: int = Field(ge=1)
    kind: LedgerEventKind
    document_id: Name
    content_fingerprint: Digest
    body_ref: Name | None = None
    knowledge_kind: KnowledgeKind
    access: AccessEnvelope
    occurred_at: Moment
    completed_at: Moment | None = None  # when the task of a working document was completed
    target_status: Room2Status | None = None
    source_document_ids: tuple[Name, ...] = ()
    approval_id: Name | None = None
    reason: Text | None = None

    @model_validator(mode="after")
    def _complete(self) -> Self:
        if self.kind in _NEEDS_APPROVAL and self.approval_id is None:
            raise ValueError(f"{self.kind} needs an approval_id")
        if self.kind is LedgerEventKind.INCINERATED and self.reason is None:
            raise ValueError("incinerated needs a reason")
        if self.kind is LedgerEventKind.STATUS_CHANGED and self.target_status is None:
            raise ValueError("status_changed needs a target_status")
        if self.kind is LedgerEventKind.COMPOST_PROMOTED and not self.source_document_ids:
            raise ValueError("compost_promoted needs its source documents")
        return self


class Room2Record(_Frozen):
    document_id: Name
    content_fingerprint: Digest
    knowledge_kind: KnowledgeKind
    status: Room2Status
    access: AccessEnvelope
    last_verified_at: Moment
    completed_at: Moment | None = None
    incineration_requested_at: Moment | None = None
    room3_status: Room3Status | None = None
    retired: bool = False  # not active for an everyday reason; without it, an approved batch demoted the document


class MetabolismSignal(_Frozen):
    signal_id: Name
    document_id: Name
    kind: SignalKind
    observed_at: Moment
    query_id: Text | None = None
    detail: str = ""

    @model_validator(mode="after")
    def _report_names_its_query(self) -> Self:
        if self.kind is SignalKind.WRONG_ANSWER_REPORT and self.query_id is None:
            raise ValueError("a wrong answer report needs a query_id")
        return self


class MetabolismProposal(_Frozen):
    proposal_id: Name
    tenant_id: Name
    document_id: Name
    content_fingerprint: Digest
    current_status: Room2Status
    recommended_action: MetabolismAction
    target_status: Room2Status | None
    reasons: tuple[str, ...]
    requires_owner_approval: Literal[True] = True
    applied: Literal[False] = False
    policy_version: Name = POLICY_VERSION

    @model_validator(mode="after")
    def _target_follows_action(self) -> Self:
        if self.target_status is not _TARGET_STATUS.get(self.recommended_action):
            raise ValueError("target_status does not belong to recommended_action")
        return self


class CompostSummary(_Frozen):
    summary_lines: Annotated[
        tuple[Annotated[Text, AfterValidator(_one_line)], ...], Field(min_length=1, max_length=2)]
    source_document_ids: DistinctNames
    access: AccessEnvelope


class _Approval(_Frozen):
    """An approval as the server issued it, never as a caller states it. Set consumed_at in the transaction that
    applies the change; otherwise one approval can be used twice."""

    approval_id: Name
    owner_id: Name
    tenant_id: Name
    approved_at: Moment
    expires_at: Moment
    consumed_at: Moment | None = None

    @model_validator(mode="after")
    def _expires_later(self) -> Self:
        if self.expires_at <= self.approved_at:
            raise ValueError("expires_at must be after approved_at")
        return self


class BatchApproval(_Approval):
    purpose: Literal["metabolism_batch_approval"]
    proposal_ids: DistinctNames
    policy_version: Name


class BatchApplyDecision(_Frozen):
    approval_id: Name
    authorized_proposal_ids: tuple[Name, ...]
    authorized_at: Moment
    policy_version: Name


class BatchOutcome(_Frozen):
    batch_id: Name
    applied_count: Count
    rolled_back_count: Count

    @model_validator(mode="after")
    def _rolled_back_was_applied(self) -> Self:
        if self.rolled_back_count > self.applied_count:
            raise ValueError("more changes rolled back than applied")
        return self


class RollbackRateReport(_Frozen):
    total_applied: Count
    total_rolled_back: Count
    rollback_rate: float
    batch_count: Count


class IncinerationApproval(_Approval):
    purpose: Literal["metabolism_incineration_approval"]
    document_id: Name
    content_fingerprint: Digest
    reason: Text


class IncinerationTombstone(_Frozen):
    """All that is left of burned content. The fingerprint keeps the same content from coming back."""

    document_id: Name
    content_fingerprint: Digest
    reason: Text
    incinerated_at: Moment
    approval_id: Name


class IncinerationDirective(_Frozen):
    document_id: Name
    content_fingerprint: Digest
    delete_body: Literal[True] = True
    tombstone: IncinerationTombstone


class RebuiltRoom2State(_Frozen):
    records: tuple[Room2Record, ...]
    tombstones: tuple[IncinerationTombstone, ...]
    incinerated_fingerprints: frozenset[Digest]

    @field_serializer("incinerated_fingerprints")
    def _in_order(self, fingerprints: frozenset[str]) -> list[str]:
        return sorted(fingerprints)  # the order of a set of strings differs between processes


def fingerprint_content(raw_content: str) -> str:
    return "sha256:" + hashlib.sha256(raw_content.encode("utf-8")).hexdigest()


def access_of(doc: DocumentRecord) -> AccessEnvelope:
    return AccessEnvelope(
        tenant_id=doc.tenant_id, workspace_id=doc.workspace_id, tier=doc.tier, owner_id=doc.owner_id,
        allowed_roles=tuple(doc.allowed_roles), scope_labels=tuple(doc.scope_labels.items()))


def access_widens(current: AccessEnvelope, candidate: AccessEnvelope) -> bool:
    """Whether candidate could show the document to somebody who cannot read it with current.

    Both must belong to the same tenant: the tenants are not compared.
    """
    if current.workspace_id != candidate.workspace_id or not set(current.scope_labels) <= set(candidate.scope_labels):
        return True
    if current.tier is KnowledgeTier.COMPANY:
        return False
    if current.tier is not candidate.tier:  # also from a group to its owner, who need not be in the group
        return True
    if current.tier is KnowledgeTier.PERSONAL:
        return current.owner_id != candidate.owner_id
    return not set(candidate.allowed_roles) <= set(current.allowed_roles)


def access_is_wider(recorded: AccessEnvelope, current: AccessEnvelope) -> bool:
    """Whether a document with the access `current` is open to somebody whom the ledger does not let in."""
    return recorded.tenant_id != current.tenant_id or access_widens(recorded, current)


def recordable_access(
    recorded: AccessEnvelope, current: AccessEnvelope, requested: Collection[str] = (),
) -> AccessEnvelope:
    """What may be recorded without a person: current, unless it is wider. Then it is what was recorded, with only the
    `requested` fields of current. A difference stays, so that LedgerHealthProbe keeps reporting it."""
    if not access_is_wider(recorded, current):
        return current
    return recorded.model_copy(update={name: getattr(current, name) for name in requested})


def body_ref_of(doc: DocumentRecord, content_fingerprint: str) -> str:
    if doc.source_type in SOURCES_WITH_BODY:
        return f"body:{doc.id}/{content_fingerprint}"
    return f"{doc.source_type}:{'/'.join(filter(None, (doc.linked_repo, doc.source_filename)))}"


def default_knowledge_kind(doc: DocumentRecord) -> KnowledgeKind:
    """Never ephemeral: age alone must not count against a document that nobody classified."""
    labels = {*doc.tags, *doc.source_filename.lower().split("/")}
    return KnowledgeKind.WORKING if labels.isdisjoint(_EVERGREEN_LABELS) else KnowledgeKind.EVERGREEN


def evaluate_document(
    record: Room2Record, signals: Sequence[MetabolismSignal], *, now: datetime, policy: HalfLifePolicy | None = None,
) -> MetabolismProposal:
    """Propose what to do with one document. The same finding always gets the same proposal_id."""
    record = Room2Record.model_validate(record)
    signals = [MetabolismSignal.model_validate(signal) for signal in signals]
    if any(signal.document_id != record.document_id for signal in signals):
        raise ValueError("a signal belongs to another document")
    action, reasons = _judge(record, signals, _to_utc(now), HalfLifePolicy.model_validate(policy or HalfLifePolicy()))
    finding = [POLICY_VERSION, record.access.tenant_id, record.document_id, record.content_fingerprint,
               record.status, action, reasons]
    return MetabolismProposal(
        proposal_id=fingerprint_content(json.dumps(finding)),
        tenant_id=record.access.tenant_id,
        document_id=record.document_id,
        content_fingerprint=record.content_fingerprint,
        current_status=record.status,
        recommended_action=action,
        target_status=_TARGET_STATUS.get(action),
        reasons=reasons,
    )


def _judge(
    record: Room2Record, signals: Sequence[MetabolismSignal], now: datetime, policy: HalfLifePolicy,
) -> tuple[MetabolismAction, tuple[str, ...]]:
    if record.status is not Room2Status.ACTIVE:
        return MetabolismAction.KEEP, ("not_active",)
    # A verification settles what was observed before it.
    signals = [signal for signal in signals if record.last_verified_at <= signal.observed_at <= now]
    explicit = {signal.kind.value for signal in signals if signal.kind in _EXPLICIT}
    if explicit:
        return MetabolismAction.DEMOTE_QUARANTINE, tuple(sorted(explicit))
    if record.knowledge_kind is KnowledgeKind.EVERGREEN:
        return MetabolismAction.KEEP, ("evergreen_without_explicit_signal",)

    queries = {signal.query_id for signal in signals if signal.kind is SignalKind.WRONG_ANSWER_REPORT}
    corroborating = {signal.signal_id: signal.kind.value for signal in signals if signal.kind in _CORROBORATING}
    if (len(queries) >= policy.min_distinct_wrong_answer_queries
            and len(corroborating) >= policy.min_corroborating_signals):
        return MetabolismAction.DEMOTE_QUARANTINE, ("wrong_answer_reports", *sorted(set(corroborating.values())))

    if record.knowledge_kind is KnowledgeKind.EPHEMERAL:
        if now - record.last_verified_at > policy.ephemeral_half_life:
            return MetabolismAction.DEMOTE_COLD_ARCHIVE, ("ephemeral_half_life_exceeded",)
    elif record.completed_at is not None and now - record.completed_at > policy.working_grace_period:
        return MetabolismAction.COMPOST, ("working_grace_period_exceeded",)
    return MetabolismAction.KEEP, ("no_sufficient_reason",)


def validate_compost_access(sources: Sequence[AccessEnvelope], target: AccessEnvelope) -> AccessEnvelope:
    """Return target if its summary is visible to nobody who cannot read every source; raise otherwise."""
    if not sources:
        raise AclViolationError("no_sources")
    first, *others = [AccessEnvelope.model_validate(source) for source in sources]
    target = AccessEnvelope.model_validate(target)
    refused = [f"sources_mix_{field}"
               for field in ("tenant_id", "workspace_id", "tier", "allowed_roles", "scope_labels")
               if any(getattr(other, field) != getattr(first, field) for other in others)]
    refused += [f"target_changes_{field}" for field in ("tenant_id", "workspace_id", "tier")
                if getattr(target, field) != getattr(first, field)]
    if first.tier is KnowledgeTier.PERSONAL and {first.owner_id} != {item.owner_id for item in (*others, target)}:
        refused.append("personal_owner_differs")
    if not set(target.allowed_roles) <= set(first.allowed_roles) or (first.allowed_roles and not target.allowed_roles):
        refused.append("target_widens_allowed_roles")
    if not set(target.scope_labels) >= set(first.scope_labels):
        refused.append("target_widens_scope_labels")
    if refused:
        raise AclViolationError(*refused)
    return target


def _approval_problems(approval: _Approval, tenant_id: str, owner_id: str, now: datetime) -> list[str]:
    return [reason for reason, refused in (
        ("approval_of_another_tenant", approval.tenant_id != tenant_id),
        ("approval_of_another_owner", approval.owner_id != owner_id),
        ("approval_not_valid_yet", now < approval.approved_at),
        ("approval_expired", now >= approval.expires_at),
        ("approval_consumed", approval.consumed_at is not None),
    ) if refused]


def authorize_batch_apply(
    proposals: Sequence[MetabolismProposal], approval: BatchApproval | None, *,
    tenant_id: str, owner_id: str, now: datetime,
) -> BatchApplyDecision:
    """Authorize the proposals, all or none. tenant_id and owner_id come from the authenticated session."""
    if not isinstance(approval, BatchApproval):
        raise MetabolismForbiddenTransition("approval_missing")
    approval, now = BatchApproval.model_validate(approval), _to_utc(now)
    proposals = [MetabolismProposal.model_validate(proposal) for proposal in proposals]
    ids = tuple(proposal.proposal_id for proposal in proposals)
    refused = _approval_problems(approval, tenant_id, owner_id, now)
    refused += [reason for reason, wrong in (
        ("no_proposals", not proposals),
        ("duplicate_proposal", len(set(ids)) != len(ids)),
        ("proposal_not_approved", not set(ids) <= set(approval.proposal_ids)),
        ("proposal_of_another_tenant", any(proposal.tenant_id != tenant_id for proposal in proposals)),
        ("proposal_not_applicable", any(proposal.recommended_action not in _TARGET_STATUS for proposal in proposals)),
        ("policy_version_differs",
         {approval.policy_version, *(proposal.policy_version for proposal in proposals)} != {POLICY_VERSION}),
    ) if wrong]
    if refused:
        raise MetabolismForbiddenTransition(*refused)
    return BatchApplyDecision(
        approval_id=approval.approval_id, authorized_proposal_ids=ids, authorized_at=now, policy_version=POLICY_VERSION)


def compute_rollback_rate(outcomes: Sequence[BatchOutcome]) -> RollbackRateReport:
    outcomes = [BatchOutcome.model_validate(outcome) for outcome in outcomes]
    applied = sum(outcome.applied_count for outcome in outcomes)
    rolled_back = sum(outcome.rolled_back_count for outcome in outcomes)
    return RollbackRateReport(
        total_applied=applied, total_rolled_back=rolled_back,
        rollback_rate=rolled_back / applied if applied else 0.0, batch_count=len(outcomes))


def authorize_incineration(
    record: Room2Record, approval: IncinerationApproval | None, *,
    owner_id: str, now: datetime, policy: HalfLifePolicy | None = None,
) -> IncinerationDirective:
    """Authorize deleting one body after its grace period. owner_id comes from the authenticated session."""
    if not isinstance(approval, IncinerationApproval):
        raise MetabolismForbiddenTransition("approval_missing")
    record, now = Room2Record.model_validate(record), _to_utc(now)
    approval = IncinerationApproval.model_validate(approval)
    policy = HalfLifePolicy.model_validate(policy or HalfLifePolicy())
    refused = _approval_problems(approval, record.access.tenant_id, owner_id, now)
    if (approval.document_id, approval.content_fingerprint) != (record.document_id, record.content_fingerprint):
        refused.append("approval_of_other_content")
    if record.incineration_requested_at is None or record.room3_status is not Room3Status.GRACE_PENDING:
        refused.append("grace_period_not_started")
    elif now - record.incineration_requested_at < policy.incineration_grace_period:
        refused.append("grace_period_not_over")
    if refused:
        raise MetabolismForbiddenTransition(*refused)
    return IncinerationDirective(
        document_id=record.document_id,
        content_fingerprint=record.content_fingerprint,
        tombstone=IncinerationTombstone(
            document_id=record.document_id, content_fingerprint=record.content_fingerprint,
            reason=approval.reason, incinerated_at=now, approval_id=approval.approval_id),
    )


def rebuild_room2_state(events: Sequence[LedgerEvent]) -> RebuiltRoom2State:
    """Replay the ledger of one tenant in the order of its sequence numbers.

    A ledger that contradicts itself raises, because skipping an event could bring a demoted document back.
    """
    records, tombstones = _fold(events)
    burned = frozenset(fingerprint for fingerprint, _ in tombstones)
    return RebuiltRoom2State(
        records=tuple(record for _, record in sorted(records.items()) if record.content_fingerprint not in burned),
        tombstones=tuple(tombstone for _, tombstone in sorted(tombstones.items())),
        incinerated_fingerprints=burned,
    )


def replay_document_events(events: Sequence[LedgerEvent]) -> Room2Record | None:
    """Replay the events of one document. None if there are none or its content was burned.

    The events of its sources are not among them, so a summary is not checked against its sources, and a source does
    not know that it was composted. Only rebuild_room2_state sees both.
    """
    record, burned = _replay_document(events)
    return None if record is None or record.content_fingerprint in burned else record


def plan_ledger_events(
    doc: DocumentRecord,
    existing_events: Sequence[LedgerEvent],
    *,
    raw_content: str | None = None,
    knowledge_kind: KnowledgeKind | None = None,
    occurred_at: datetime | None = None,
    completed_at: datetime | None = None,
    retire_reason: str = "archived",
    reinstate_reason: str = "unarchived",
    next_sequence: int | None = None,
    requested: Collection[str] | None = None,
) -> tuple[LedgerEvent, ...]:
    """The events that bring the ledger up to date with doc: none if it is, so planning again adds nothing.

    existing_events are those of this document. A demotion belongs to its approved batch, so nothing is planned for a
    demoted document. next_sequence has to be given when other documents of the tenant are in the ledger.

    Without `requested`, the access of doc is recorded as it is, which is for a person to decide. With it, also if it is
    empty, a wider access is recorded only in these fields, as recordable_access says.
    """
    if doc.metabolism_status is not None:
        return ()
    current, burned = _replay_document(existing_events)
    document_id, access = str(doc.id), access_of(doc)
    if any((event.document_id, event.access.tenant_id) != (document_id, doc.tenant_id) for event in existing_events):
        raise ValueError("an event belongs to another document")
    if current is not None and _demoted(current):
        return ()
    if current is not None and requested is not None:
        access = recordable_access(current.access, access, requested)
    content = doc.raw_content if raw_content is None else raw_content
    if content is not None:
        fingerprint = fingerprint_content(content)
    elif current is not None:
        fingerprint = current.content_fingerprint
    else:
        raise ValueError("the content is needed for its fingerprint")
    if fingerprint in burned:  # recording it again would change nothing, however often it is planned
        return ()

    active = doc.status is DocumentStatus.ACTIVE
    if current is not None and (current.content_fingerprint, current.access, current.retired) == (
            fingerprint, access, not active) and completed_at in (None, current.completed_at):
        return ()
    target_status = reason = None
    if not active:
        target_status, reason = Room2Status.COLD_ARCHIVE, _RETIRED + retire_reason
    elif current is not None and current.retired:
        target_status, reason = Room2Status.ACTIVE, _REINSTATED + reinstate_reason
    # The update of a drifting document may be the drift itself, so it does not count as a verification.
    seen_at = doc.updated_at if doc.drift_status is DriftStatus.SYNCED else doc.created_at
    event = LedgerEvent(
        event_id="planned",
        sequence=next_sequence or max((event.sequence for event in existing_events), default=0) + 1,
        kind=LedgerEventKind.RECORDED, document_id=document_id, content_fingerprint=fingerprint,
        body_ref=body_ref_of(doc, fingerprint),
        knowledge_kind=current.knowledge_kind if current else knowledge_kind or default_knowledge_kind(doc),
        access=access, occurred_at=occurred_at or seen_at, completed_at=completed_at,
        target_status=target_status, reason=reason)
    return (event.model_copy(update={"event_id": fingerprint_content(event.model_dump_json())}),)


def _demoted(record: Room2Record) -> bool:
    return record.status is not Room2Status.ACTIVE and not record.retired


def _replay_document(events: Sequence[LedgerEvent]) -> tuple[Room2Record | None, set[str]]:
    """The record, also if its content was burned, and the burned fingerprints."""
    if len({event.document_id for event in events}) > 1:
        raise ValueError("the events belong to more than one document")
    records, tombstones = _fold(events, with_sources=False)
    return next(iter(records.values()), None), {fingerprint for fingerprint, _ in tombstones}


def _fold(
    events: Sequence[LedgerEvent], *, with_sources: bool = True,
) -> tuple[dict[str, Room2Record], dict[tuple[str, str], IncinerationTombstone]]:
    by_sequence = {event.sequence: LedgerEvent.model_validate(event) for event in events}
    if len(by_sequence) != len(events):
        raise ValueError("two events have the same sequence")
    ordered = [by_sequence[number] for number in sorted(by_sequence)]
    if len({event.access.tenant_id for event in ordered}) > 1:
        raise ValueError("the events belong to more than one tenant")

    records: dict[str, Room2Record] = {}
    tombstones: dict[tuple[str, str], IncinerationTombstone] = {}
    burned_so_far: set[str] = set()
    for event in ordered:
        if event.kind is LedgerEventKind.INCINERATED:
            tombstones.setdefault((event.content_fingerprint, event.document_id), IncinerationTombstone(
                document_id=event.document_id, content_fingerprint=event.content_fingerprint,
                reason=event.reason, incinerated_at=event.occurred_at, approval_id=event.approval_id))
            burned_so_far.add(event.content_fingerprint)
        else:
            _replay(records, event, burned_so_far, with_sources)
    return records, tombstones


# A restored document starts a new grace period next time.
_RESTORED: dict[str, object] = {
    "status": Room2Status.ACTIVE, "retired": False, "incineration_requested_at": None, "room3_status": None}


def _transition(event: LedgerEvent) -> Room2Status | None:
    """COLD_ARCHIVE if the event retires its document, ACTIVE if it reinstates it."""
    if event.kind is LedgerEventKind.RECORDED and event.approval_id is None:
        for status, prefix in ((Room2Status.COLD_ARCHIVE, _RETIRED), (Room2Status.ACTIVE, _REINSTATED)):
            if event.target_status is status and (event.reason or "").startswith(prefix):
                return status
    return None


def _replay(
    records: dict[str, Room2Record], event: LedgerEvent, burned_so_far: set[str], with_sources: bool,
) -> None:
    current, transition = records.get(event.document_id), _transition(event)
    same_content = current is not None and current.content_fingerprint == event.content_fingerprint
    changes: dict[str, object]
    if event.kind is LedgerEventKind.RECORDED and same_content:
        # A sync records the same content again. That may change its access, but neither verifies, revives nor
        # reclassifies it.
        changes = {"access": event.access}
        if transition is Room2Status.COLD_ARCHIVE and current.status is Room2Status.ACTIVE:
            changes |= {"status": transition, "retired": True}
        elif transition is Room2Status.ACTIVE and current.retired:  # what a batch demoted needs an approval
            changes |= _RESTORED
        if event.completed_at is not None:  # a sync that does not know the time leaves it as it is
            changes["completed_at"] = event.completed_at
    elif event.kind in (LedgerEventKind.RECORDED, LedgerEventKind.COMPOST_PROMOTED):
        if event.kind is LedgerEventKind.COMPOST_PROMOTED and with_sources:
            if not records.keys() >= set(event.source_document_ids):
                raise ValueError(f"event {event.sequence} composts a document that was never recorded")
            if any(records[source].content_fingerprint in burned_so_far for source in event.source_document_ids):
                raise ValueError(f"event {event.sequence} composts content that was already burned")
            validate_compost_access([records[source].access for source in event.source_document_ids], event.access)
            for source in event.source_document_ids:
                records[source] = records[source].model_copy(
                    update={"status": Room2Status.COMPOSTED, "retired": False})
        status, retired = transition or Room2Status.ACTIVE, transition is Room2Status.COLD_ARCHIVE
        if transition and current is not None and _demoted(current):  # nor does it lift a demotion with other content
            status, retired = current.status, False
        records[event.document_id] = Room2Record(
            document_id=event.document_id, content_fingerprint=event.content_fingerprint,
            knowledge_kind=event.knowledge_kind, status=status, access=event.access,
            last_verified_at=event.occurred_at, completed_at=event.completed_at, retired=retired)
        return
    elif not same_content:
        raise ValueError(f"event {event.sequence} is about content that is not the current one of its document")
    elif event.kind is LedgerEventKind.REVERIFIED:
        changes = {"last_verified_at": event.occurred_at}
    elif event.kind is LedgerEventKind.INCINERATION_REQUESTED:
        changes = {"incineration_requested_at": event.occurred_at, "room3_status": Room3Status.GRACE_PENDING}
    else:
        restored = event.target_status is Room2Status.ACTIVE
        changes = _RESTORED if restored else {"status": event.target_status, "retired": False}
    records[event.document_id] = current.model_copy(update=changes)
