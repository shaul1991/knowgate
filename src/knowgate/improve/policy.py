"""Rules of the closed improvement loop: which status change is allowed, and on what proof.

Pure and deterministic: the caller passes the facts and the time, and gets an answer or ForbiddenTransition.
The loop goes no further than awaiting_owner by itself. Applying takes the owner and an ApprovalBinding for exactly
that candidate that equals the approval the server issued; no mode, trust level or actor replaces it. A check
returns a tuple of reason codes; empty means it passed. Malformed input raises pydantic's ValidationError or
TypeError, so it never counts as passed.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import TypeVar

from pydantic import BaseModel, ValidationError

from knowgate.domain.models import DocumentStatus
from knowgate.improve.types import (
    POLICY_VERSION,
    Actor,
    ApprovalBinding,
    ApprovalContext,
    BudgetSnapshot,
    CandidateKind,
    CandidateStatus,
    ContentOrigin,
    EvidenceRef,
    ForbiddenTransition,
    ImprovementCandidate,
    ImprovementEvent,
    ImprovementMode,
    IssuedApprovalRecord,
    LimitedAction,
    LoopLimits,
    ObservationDecision,
    ObservationOutcome,
    ObservationSnapshot,
    RollbackResult,
    TaskRelation,
    TrustLevel,
    VerificationReport,
    to_utc,
)

_S, _O = CandidateStatus, ObservationOutcome
_BOTH, _OWNER = frozenset(Actor), frozenset({Actor.OWNER})
# Who may make each status change. What is not listed is forbidden for everyone.
TRANSITIONS: dict[tuple[CandidateStatus, CandidateStatus], frozenset[Actor]] = {
    (_S.PROPOSED, _S.VERIFIED): _BOTH,
    (_S.PROPOSED, _S.VERIFICATION_FAILED): _BOTH,
    (_S.VERIFICATION_FAILED, _S.PROPOSED): _BOTH,  # try the same candidate again
    (_S.VERIFIED, _S.AWAITING_OWNER): _BOTH,
    (_S.AWAITING_OWNER, _S.APPLIED): _OWNER,
    (_S.APPLIED, _S.KEPT): _BOTH,
    (_S.APPLIED, _S.ROLLED_BACK): _BOTH,
    (_S.APPLIED, _S.OWNER_MODIFIED): _BOTH,
    (_S.APPLIED, _S.ROLLBACK_FAILED_HALT): _BOTH,
    **{(source, _S.REJECTED): _OWNER
       for source in (_S.PROPOSED, _S.VERIFICATION_FAILED, _S.VERIFIED, _S.AWAITING_OWNER)},
    **{(source, _S.EXPIRED): _BOTH
       for source in (_S.PROPOSED, _S.VERIFICATION_FAILED, _S.VERIFIED, _S.AWAITING_OWNER)},
}
# A candidate that ended this way is never proposed again; the store keeps its proposal_digest for the budget.
BLOCKING_STATUSES = frozenset({_S.REJECTED, _S.ROLLED_BACK, _S.ROLLBACK_FAILED_HALT})
_OBSERVED = {  # the only observation outcome that leads to each end of an applied candidate
    _S.KEPT: _O.KEPT, _S.ROLLED_BACK: _O.ROLLED_BACK, _S.OWNER_MODIFIED: _O.BLOCK_MANUAL_EDIT,
    _S.ROLLBACK_FAILED_HALT: _O.ROLLBACK_FAILED_HALT,
}
_LIMITED = {  # the limits that a change to this status has to pass; PROPOSED is reached here only by a retry
    _S.PROPOSED: LimitedAction.VERIFY, _S.VERIFIED: LimitedAction.VERIFY, _S.VERIFICATION_FAILED: LimitedAction.VERIFY,
    _S.AWAITING_OWNER: LimitedAction.SUBMIT, _S.APPLIED: LimitedAction.APPLY,
}
# The checks that each kind has to pass; gates.py runs them.
_COMMON = frozenset({"eng_ops_exact_80", "provenance_and_acl", "blocked_history"})
_SOURCED = _COMMON | {"source_sha_binding", "no_untrusted_auto_promote"}
REQUIRED_CHECKS_BY_KIND: Mapping[CandidateKind, frozenset[str]] = MappingProxyType({
    CandidateKind.LEARNED_RULE: _COMMON | {"learned_rule_schema", "duplicate_guidance"},
    CandidateKind.EVAL_CASE: _COMMON | {"private_suite_isolation", "baseline_repro_failure"},
    CandidateKind.KNOWLEDGE: _SOURCED,
    CandidateKind.SKILL: _SOURCED,
})
Reasons = tuple[str, ...]
_Model = TypeVar("_Model", bound=BaseModel)


def _checked(cls: type[_Model], value: object) -> _Model:
    """Validate again from the fields, because a changed copy has not been validated."""
    if type(value) is not cls:
        raise TypeError(f"expected {cls.__name__}, got {type(value).__name__}")
    return cls.model_validate(value.model_dump(warnings=False))


def _failed(**rules: bool) -> tuple[str, ...]:
    """The names of the rules that are broken."""
    return tuple(name for name, broken in rules.items() if broken)


def min_trust_level(evidence: Iterable[EvidenceRef]) -> TrustLevel:
    """The lowest trust among the evidence. One untrusted item, or no evidence, makes the whole untrusted."""
    levels = {_checked(EvidenceRef, item).trust_level for item in evidence}
    return TrustLevel.TRUSTED if levels == {TrustLevel.TRUSTED} else TrustLevel.UNTRUSTED


def auto_promotion_blocks(candidate: ImprovementCandidate) -> tuple[str, ...]:
    """Why a candidate may not be applied without the owner. Never empty: the first reason holds for all.

    The other two are permanent. They stay even if the owner later decides to drop the first.
    """
    candidate = _checked(ImprovementCandidate, candidate)
    return _failed(
        owner_approval_required=True,
        untrusted_evidence=min_trust_level(candidate.evidence) is not TrustLevel.TRUSTED,
        untrusted_content=candidate.content_origin is not ContentOrigin.TEMPLATE,
    )


def validate_evidence_eligibility(
    candidate: ImprovementCandidate, limits: LoopLimits = LoopLimits()  # noqa: B008 - frozen
) -> tuple[str, ...]:
    """Enough independent occurrences, and access no wider than that of any evidence.

    Reruns, follow-ups, tasks of unknown lineage and tasks that came out of an improvement candidate do not count.
    An ACL signature cannot be compared for width, so it has to be the same everywhere.
    """
    candidate, limits = _checked(ImprovementCandidate, candidate), _checked(LoopLimits, limits)
    scope, scopes = candidate.scope, [item.scope for item in candidate.evidence]
    origins = {item.origin_task_key for item in candidate.evidence
               if item.relation is TaskRelation.ORIGIN and item.origin_candidate_id is None}
    latest = max((item.effective_date for item in scopes if item.effective_date), default=None)
    return _failed(
        too_few_distinct_origin_tasks=len(origins) < limits.min_distinct_origin_tasks,
        tenant_mismatch=any(item.tenant_id != scope.tenant_id for item in scopes),
        workspace_mismatch=any(item.workspace_id != scope.workspace_id for item in scopes),
        acl_mismatch=any(item.acl_signature != scope.acl_signature for item in scopes),
        inactive_material=any(item.status is not DocumentStatus.ACTIVE for item in (scope, *scopes)),
        effective_before_evidence=latest is not None and (scope.effective_date is None or scope.effective_date < latest),
    )


def validate_approval_binding(
    binding: object, issued: object, candidate: ImprovementCandidate, context: ApprovalContext, *, now: datetime
) -> tuple[str, ...]:
    """Does this receipt allow applying exactly this candidate now?

    It has to equal the approval the server issued in every field, and that one has to be unused.
    """
    candidate, context = _checked(ImprovementCandidate, candidate), _checked(ApprovalContext, context)
    now = to_utc(now)
    if type(binding) is not ApprovalBinding:
        return ("not_an_improvement_approval",)
    if type(issued) is not IssuedApprovalRecord:
        return ("approval_not_issued",)
    try:
        binding, issued = _checked(ApprovalBinding, binding), _checked(IssuedApprovalRecord, issued)
    except ValidationError:
        return ("malformed_approval",)
    return _failed(
        differs_from_issued_approval=binding.model_dump() != issued.model_dump(exclude={"consumed_at"}),
        approval_already_used=issued.consumed_at is not None,
        owner_mismatch=binding.owner_id != context.owner_id,
        tenant_mismatch=not binding.tenant_id == context.tenant_id == candidate.scope.tenant_id,
        candidate_mismatch=binding.candidate_id != candidate.candidate_id,
        target_mismatch=binding.target_key != candidate.target_key,
        target_version_mismatch=not (
            binding.target_version == candidate.target_version == context.current_target_version),
        content_mismatch=binding.content_digest != candidate.content_digest,
        evidence_mismatch=binding.evidence_digest != candidate.evidence_digest,
        policy_version_mismatch=binding.policy_version != POLICY_VERSION,
        approval_expired=now >= binding.expires_at,
    )


def evaluate_limits(
    action: LimitedAction, candidate: ImprovementCandidate, budget: BudgetSnapshot,
    limits: LoopLimits = LoopLimits(), *, now: datetime,  # noqa: B008 - frozen
) -> tuple[str, ...]:
    """Which limits stop this action. They hold for the owner too."""
    action, candidate = LimitedAction(action), _checked(ImprovementCandidate, candidate)
    budget, limits, now = _checked(BudgetSnapshot, budget), _checked(LoopLimits, limits), to_utc(now)
    used, cap = {
        LimitedAction.CREATE: (budget.created_today, limits.daily_created),
        LimitedAction.VERIFY: (budget.verified_today, limits.daily_verified),
        LimitedAction.SUBMIT: (0, 1),
        LimitedAction.APPLY: (budget.applied_today, limits.daily_applied),
    }[action]
    last = budget.target_last_applied_at
    return _failed(
        budget_of_another_candidate=(budget.tenant_id, budget.candidate_id, budget.target_key)
        != (candidate.scope.tenant_id, candidate.candidate_id, candidate.target_key),
        mode_not_propose=budget.mode is not ImprovementMode.PROPOSE,
        previously_refused=candidate.proposal_digest in budget.blocked_proposal_digests,
        daily_limit=used >= cap,
        verification_retry_limit=action is LimitedAction.VERIFY
        and budget.verification_attempts > limits.max_verification_retries,
        target_cooldown=action in (LimitedAction.CREATE, LimitedAction.APPLY)
        and last is not None and now - last < limits.target_cooldown,
        observation_limit=action is LimitedAction.APPLY
        and budget.active_observations >= limits.max_active_observations,
    )


def evaluate_observation(
    seen: ObservationSnapshot, limits: LoopLimits = LoopLimits(), *, now: datetime  # noqa: B008 - frozen
) -> ObservationDecision:
    """What to do with an applied candidate. A failed or unclear rollback comes first, then a person's edit."""
    seen, limits, now = _checked(ObservationSnapshot, seen), _checked(LoopLimits, limits), to_utc(now)
    before, after = seen.version_before_rollback, seen.version_after_rollback
    triggers = _failed(
        same_signal_recurrence=seen.same_signal_recurrence >= limits.recurrence_for_rollback,
        safety_gate_failed=seen.safety_gate_failed is True,
        p0_incident=seen.p0_incident,
        owner_rejected=seen.owner_rejected,
    )
    edited = _failed(
        owner_modified_after_apply=seen.owner_modified_after_apply,
        version_changed=before is not None and before != seen.applied_version,
    )
    if seen.rollback_result is RollbackResult.SUCCEEDED:
        # It must have had a reason, replaced exactly the applied version, and led to another one.
        broken = _failed(
            rollback_without_trigger=not triggers,
            rollback_over_manual_edit=seen.owner_modified_after_apply,
            rollback_from_unproven_version=before != seen.applied_version,
            rollback_result_unproven=after is None or after == seen.applied_version,
        )
        return _halt(*broken, *triggers) if broken else ObservationDecision(outcome=_O.ROLLED_BACK, reasons=triggers)
    if seen.rollback_result is not RollbackResult.NOT_ATTEMPTED:
        return _halt(f"rollback_{seen.rollback_result.value}", *triggers)
    if after is not None:
        return _halt("rollback_not_reported", *triggers)
    if now < seen.applied_at:  # after the halts, so that a wrong clock cannot hold them up
        raise ValueError("now is before the candidate was applied")
    if edited:
        return ObservationDecision(outcome=_O.BLOCK_MANUAL_EDIT, reasons=(*edited, *triggers))
    if triggers and before is None:
        return _halt("version_unknown", *triggers)
    if triggers:
        return ObservationDecision(outcome=_O.AUTO_ROLLBACK, reasons=triggers)
    waiting = _failed(
        window_open=now - seen.applied_at < limits.observation_window,
        safety_gate_not_run=seen.safety_gate_failed is None,
        version_unknown=before is None,
    )
    return ObservationDecision(outcome=_O.CONTINUE if waiting else _O.KEPT, reasons=waiting)


def _halt(*reasons: str) -> ObservationDecision:
    return ObservationDecision(outcome=_O.ROLLBACK_FAILED_HALT, reasons=reasons, force_mode=ImprovementMode.OFF)


def can_transition_mode(current: ImprovementMode, target: ImprovementMode, actor: Actor) -> bool:
    """The loop may only switch itself off. Every other change of mode is the owner's."""
    if not (type(current) is type(target) is ImprovementMode and type(actor) is Actor):
        return False
    return actor is Actor.OWNER or target is ImprovementMode.OFF


def validate_mode_switch(
    current: ImprovementMode, halted_reason: str | None, target: ImprovementMode, *, expected: ImprovementMode,
    version: int, expected_version: int, ceiling: ImprovementMode, acknowledge_halt: bool, expected_halted_reason: str | None,
) -> tuple[str, ...]:
    """Why the owner may not switch now. `ceiling` is the setting of the server.

    Every 'off' has a reason. To leave it the owner has to name exactly that one, so a halt nobody looked at stays.
    """
    order, on = list(ImprovementMode), target is not ImprovementMode.OFF
    return _failed(
        above_server_setting=order.index(target) > order.index(ceiling),
        mode_changed=current is not expected,
        state_version_mismatch=version != expected_version,
        halt_not_acknowledged=on and halted_reason is not None and acknowledge_halt is not True,
        halted_reason_mismatch=on and acknowledge_halt is True and expected_halted_reason != halted_reason,
    )


def validate_verification(report: VerificationReport, candidate: ImprovementCandidate) -> tuple[str, ...]:
    """Is this report about exactly this candidate, under these rules and without a paid call? Not whether it passed."""
    report, candidate = _checked(VerificationReport, report), _checked(ImprovementCandidate, candidate)
    return _failed(
        report_of_another_candidate=report.candidate_id != candidate.candidate_id,
        content_mismatch=report.content_digest != candidate.content_digest,
        evidence_mismatch=report.evidence_digest != candidate.evidence_digest,
        policy_version_mismatch=report.policy_version != POLICY_VERSION,
        paid_model_calls=report.paid_model_calls > 0,
    )


@dataclass(frozen=True)
class ReportCompleteness:
    missing: Reasons
    failed: Reasons
    paid_model_calls: int

    @property
    def passed(self) -> bool:
        return not (self.missing or self.failed or self.paid_model_calls)


def verify_report_completeness(kind: CandidateKind, report: VerificationReport) -> ReportCompleteness:
    """Did every check that this kind needs run and pass? `report.passed` alone is true for any single check."""
    report = _checked(VerificationReport, report)
    return ReportCompleteness(
        missing=tuple(sorted(REQUIRED_CHECKS_BY_KIND[CandidateKind(kind)] - {check.name for check in report.checks})),
        failed=tuple(sorted({check.name for check in report.checks if not check.passed})),
        paid_model_calls=report.paid_model_calls,
    )


def authorize_proposal(
    candidate: ImprovementCandidate, budget: BudgetSnapshot, limits: LoopLimits = LoopLimits(), *,  # noqa: B008 - frozen
    actor: Actor = Actor.LOOP, now: datetime,
) -> ImprovementEvent:
    """Allow a new candidate, or raise ForbiddenTransition."""
    candidate, actor = _checked(ImprovementCandidate, candidate), Actor(actor)
    reasons = (
        *_failed(not_proposed=candidate.status is not _S.PROPOSED),
        *validate_evidence_eligibility(candidate, limits),
        *evaluate_limits(LimitedAction.CREATE, candidate, budget, limits, now=now),
    )
    if reasons:
        raise ForbiddenTransition(None, candidate.status, reasons)
    return _event(candidate, None, _S.PROPOSED, actor, now)


def authorize_transition(
    candidate: ImprovementCandidate, target: CandidateStatus, *, actor: Actor, now: datetime,
    limits: LoopLimits = LoopLimits(), budget: BudgetSnapshot | None = None,  # noqa: B008 - frozen
    report: VerificationReport | None = None, approval: ApprovalBinding | None = None,
    issued: IssuedApprovalRecord | None = None, context: ApprovalContext | None = None,
    seen: ObservationSnapshot | None = None,
) -> ImprovementEvent:
    """Allow one status change and return its record, or raise ForbiddenTransition with every reason.

    Proof that the change needs and the caller left out is a reason too. The store must save the event and the
    new status in one transaction, and only if the status is still the one given here.
    """
    candidate, target, actor, now = _checked(ImprovementCandidate, candidate), _S(target), Actor(actor), to_utc(now)
    source = candidate.status
    allowed = TRANSITIONS.get((source, target))
    if allowed is None:
        raise ForbiddenTransition(source, target, ("not_a_transition",))
    if actor not in allowed:
        raise ForbiddenTransition(source, target, ("owner_only",))

    reasons: list[str] = []
    decision = None
    if target in (_S.VERIFIED, _S.VERIFICATION_FAILED, _S.AWAITING_OWNER, _S.APPLIED):
        if report is None:
            reasons.append("report_missing")
        else:
            reasons += validate_verification(report, candidate)
            if report.passed is (target is _S.VERIFICATION_FAILED):
                reasons.append("report_says_otherwise")
    if target in (_S.VERIFIED, _S.AWAITING_OWNER, _S.APPLIED):
        if report is not None:
            missing = verify_report_completeness(candidate.kind, report).missing
            reasons += _failed(required_check_missing=bool(missing))
        reasons += validate_evidence_eligibility(candidate, limits)
    if action := _LIMITED.get(target):
        reasons += ("budget_missing",) if budget is None else evaluate_limits(action, candidate, budget, limits, now=now)
    if target is _S.APPLIED:
        reasons += (("approval_missing",) if approval is None or context is None
                    else validate_approval_binding(approval, issued, candidate, context, now=now))
    if target in _OBSERVED:
        if seen is None:
            reasons.append("observation_missing")
        else:
            decision = evaluate_observation(seen, limits, now=now)
            reasons += _failed(
                observation_of_another_candidate=(seen.tenant_id, seen.candidate_id)
                != (candidate.scope.tenant_id, candidate.candidate_id),
                observation_says_otherwise=decision.outcome is not _OBSERVED[target],
            )
    if reasons:
        raise ForbiddenTransition(source, target, tuple(dict.fromkeys(reasons)))
    return _event(candidate, source, target, actor, now, decision,
                  approval.approval_id if target is _S.APPLIED and approval else None)


def _event(
    candidate: ImprovementCandidate, source: CandidateStatus | None, target: CandidateStatus, actor: Actor,
    now: datetime, decision: ObservationDecision | None = None, approval_id: str | None = None,
) -> ImprovementEvent:
    return ImprovementEvent(
        tenant_id=candidate.scope.tenant_id, candidate_id=candidate.candidate_id, from_status=source, to_status=target,
        actor=actor, occurred_at=now, content_digest=candidate.content_digest,
        evidence_digest=candidate.evidence_digest, trust_level=min_trust_level(candidate.evidence),
        policy_version=POLICY_VERSION, approval_id=approval_id,
        reasons=decision.reasons if decision else (), force_mode=decision.force_mode if decision else None,
    )
