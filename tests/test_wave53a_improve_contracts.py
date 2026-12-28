"""Contracts of the improvement loop, mostly attempts to get around them."""

from __future__ import annotations

import itertools
import json
import subprocess
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest
from pydantic import ValidationError

from knowgate.approvals.models import ApprovalRecord
from knowgate.domain.models import DocumentStatus
from knowgate.improve import policy
from knowgate.improve.types import (
    POLICY_VERSION, AccessScope, Actor, ApprovalBinding, ApprovalContext, BudgetSnapshot, CandidateKind,
    CandidateStatus as S, ContentOrigin, EvidenceRef, EvidenceSource, ForbiddenTransition, ImprovementCandidate,
    ImprovementMode as M, IssuedApprovalRecord, LimitedAction, LoopLimits, ObservationOutcome as O, ObservationSnapshot, RollbackResult,
    TaskRelation, TrustLevel, VerificationCheck, VerificationReport,
)

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2027, 1, 15, 12, tzinfo=timezone.utc)
DAY = timedelta(days=1)
OTHER = "sha256:" + "0" * 64
SCOPE = AccessScope(tenant_id="t1", workspace_id="w1", acl_signature="acl-1", status=DocumentStatus.ACTIVE,
                    effective_date=None)


def scope(**changes):
    return AccessScope(**{**dict(SCOPE), **changes})


def ref(number=1, **changes):
    task = changes.get("task_key", f"HUB-{number}")
    return EvidenceRef(**{
        "evidence_id": f"e{number}", "source": EvidenceSource.LEDGER, "scope": SCOPE, "content_digest": OTHER,
        "task_key": task, "origin_task_key": task, "relation": TaskRelation.ORIGIN, "origin_candidate_id": None,
        "observed_at": NOW - DAY, **changes})


def candidate(status=S.PROPOSED, **changes):
    return ImprovementCandidate(**{
        "candidate_id": "c1", "kind": CandidateKind.LEARNED_RULE, "status": status, "target_key": "rule:retry",
        "target_version": "v1", "content": "Check the lease before a retry", "content_origin": ContentOrigin.TEMPLATE,
        "scope": SCOPE, "evidence": (ref(1), ref(2)), **changes})


def budget(**changes):
    return BudgetSnapshot(**{
        "tenant_id": "t1", "candidate_id": "c1", "target_key": "rule:retry", "mode": M.PROPOSE, "created_today": 0,
        "verified_today": 0, "applied_today": 0, "active_observations": 0, "verification_attempts": 0,
        "target_last_applied_at": None, "blocked_proposal_digests": frozenset(), **changes})


def report(passed=True, of=None, **changes):
    of = of or candidate()
    return VerificationReport(**{
        "candidate_id": of.candidate_id, "content_digest": of.content_digest, "evidence_digest": of.evidence_digest,
        "policy_version": POLICY_VERSION, "checks": tuple(
            VerificationCheck(name=name, passed=passed) for name in sorted(policy.REQUIRED_CHECKS_BY_KIND[of.kind])),
        "paid_model_calls": 0, **changes})


def approval_fields(of=None, **changes):
    of = of or candidate()
    return {
        "purpose": "improvement_approval", "approval_id": "a1", "owner_id": "owner-1", "tenant_id": "t1",
        "candidate_id": of.candidate_id, "target_key": of.target_key, "target_version": of.target_version,
        "content_digest": of.content_digest, "evidence_digest": of.evidence_digest,
        "policy_version": POLICY_VERSION, "expires_at": NOW + DAY, **changes}


def approval(of=None, **changes):
    return ApprovalBinding(**approval_fields(of, **changes))


def context(**changes):
    return ApprovalContext(**{"owner_id": "owner-1", "tenant_id": "t1", "current_target_version": "v1",
                              **changes})


def issued(of=None, consumed_at=None, **changes):
    return IssuedApprovalRecord(**approval_fields(of, **changes), consumed_at=consumed_at)


def seen(**changes):
    return ObservationSnapshot(**{
        "tenant_id": "t1", "candidate_id": "c1", "applied_at": NOW - DAY, "applied_version": "v2",
        "version_before_rollback": "v2", "version_after_rollback": None, "owner_modified_after_apply": False, "same_signal_recurrence": 0,
        "safety_gate_failed": False, "p0_incident": False, "owner_rejected": False,
        "rollback_result": RollbackResult.NOT_ATTEMPTED, **changes})


def move(source, target, *, actor=Actor.OWNER, **proof):
    """Try a change with proof that is good for most of them, so that only the tested rule can refuse."""
    given = {"budget": budget(), "report": report(target is not S.VERIFICATION_FAILED), "approval": approval(),
             "issued": issued(), "context": context(), "seen": seen(), **proof}
    return policy.authorize_transition(candidate(source), target, actor=actor, now=NOW, **given)


def refusal(*args, **proof):
    with pytest.raises(ForbiddenTransition) as caught:
        move(*args, **proof)
    return caught.value.reasons


# --- status changes ---

EXPECTED = {
    ("proposed", "verified"), ("proposed", "verification_failed"), ("proposed", "rejected"), ("proposed", "expired"),
    ("verification_failed", "proposed"), ("verification_failed", "rejected"), ("verification_failed", "expired"),
    ("verified", "awaiting_owner"), ("verified", "rejected"), ("verified", "expired"),
    ("awaiting_owner", "applied"), ("awaiting_owner", "rejected"), ("awaiting_owner", "expired"),
    ("applied", "kept"), ("applied", "rolled_back"), ("applied", "owner_modified"), ("applied", "rollback_failed_halt"),
}
SEEN = {
    S.KEPT: seen(applied_at=NOW - 14 * DAY), S.OWNER_MODIFIED: seen(owner_modified_after_apply=True),
    S.ROLLED_BACK: seen(p0_incident=True, rollback_result=RollbackResult.SUCCEEDED, version_after_rollback="v3"),
    S.ROLLBACK_FAILED_HALT: seen(p0_incident=True, rollback_result=RollbackResult.FAILED),
}


@pytest.mark.parametrize(("source", "target"), list(itertools.product(S, S)))
def test_only_the_listed_status_changes_exist(source, target):
    proof = {"seen": SEEN[target]} if target in SEEN else {}
    if (source.value, target.value) in EXPECTED:
        event = move(source, target, **proof)
        assert (event.from_status, event.to_status) == (source, target)
        assert event.approval_id == ("a1" if target is S.APPLIED else None)
    else:
        assert refusal(source, target, **proof) == ("not_a_transition",)


def test_the_loop_stops_at_awaiting_owner():
    """P0-1: a valid receipt does not let the loop apply, and it cannot refuse in the owner's name."""
    refused = {(source, target) for (source, target), actors in policy.TRANSITIONS.items() if Actor.LOOP not in actors}
    assert {target for _, target in refused} == {S.APPLIED, S.REJECTED}
    for source, target in refused:
        assert refusal(source, target, actor=Actor.LOOP) == ("owner_only",)
    assert [source for source, target in policy.TRANSITIONS if target is S.APPLIED] == [S.AWAITING_OWNER]


@pytest.mark.parametrize("actor", ["controller", "hotl", "system", "", None])
def test_there_is_no_other_actor(actor):
    with pytest.raises(ValueError):
        move(S.AWAITING_OWNER, S.APPLIED, actor=actor)
    assert not policy.can_transition_mode(M.PROPOSE, M.OFF, actor)


@pytest.mark.parametrize(("source", "target", "missing", "reason"), [
    (S.AWAITING_OWNER, S.APPLIED, "approval", "approval_missing"),
    (S.AWAITING_OWNER, S.APPLIED, "context", "approval_missing"),
    (S.AWAITING_OWNER, S.APPLIED, "issued", "approval_not_issued"),
    (S.AWAITING_OWNER, S.APPLIED, "report", "report_missing"),
    (S.AWAITING_OWNER, S.APPLIED, "budget", "budget_missing"),
    (S.VERIFIED, S.AWAITING_OWNER, "report", "report_missing"),
    (S.PROPOSED, S.VERIFIED, "report", "report_missing"),
    (S.PROPOSED, S.VERIFIED, "budget", "budget_missing"),
    (S.VERIFICATION_FAILED, S.PROPOSED, "budget", "budget_missing"),
    (S.PROPOSED, S.VERIFICATION_FAILED, "budget", "budget_missing"),
    (S.VERIFIED, S.AWAITING_OWNER, "budget", "budget_missing"),
    (S.APPLIED, S.KEPT, "seen", "observation_missing"),
])
def test_missing_proof_is_a_refusal(source, target, missing, reason):
    proof = {"seen": SEEN[target]} if target in SEEN else {}
    assert refusal(source, target, **{**proof, missing: None}) == (reason,)


@pytest.mark.parametrize(("changes", "reason"), [
    ({"candidate_id": "c2"}, "report_of_another_candidate"), ({"content_digest": OTHER}, "content_mismatch"),
    ({"evidence_digest": OTHER}, "evidence_mismatch"), ({"policy_version": "old"}, "policy_version_mismatch"),
    ({"paid_model_calls": 1}, "paid_model_calls"), ({"passed": False}, "report_says_otherwise"),
])
def test_the_report_must_be_about_this_candidate_and_free_of_paid_calls(changes, reason):
    for source, target in ((S.PROPOSED, S.VERIFIED), (S.VERIFIED, S.AWAITING_OWNER), (S.AWAITING_OWNER, S.APPLIED)):
        assert refusal(source, target, report=report(**changes)) == (reason,)


@pytest.mark.parametrize(("kind", "name"), [
    (kind, name) for kind in CandidateKind for name in sorted(policy.REQUIRED_CHECKS_BY_KIND[kind])])
def test_a_report_without_one_required_check_moves_nothing_forward(kind, name):
    for source, target in ((S.PROPOSED, S.VERIFIED), (S.VERIFIED, S.AWAITING_OWNER), (S.AWAITING_OWNER, S.APPLIED)):
        of = candidate(source, kind=kind)
        whole = report(of=of)
        rest = tuple(check for check in whole.checks if check.name != name)

        def attempt(checks):
            return policy.authorize_transition(
                of, target, actor=Actor.OWNER, now=NOW, budget=budget(), context=context(), approval=approval(of),
                issued=issued(of), report=whole.model_copy(update={"checks": checks}))

        assert attempt(whole.checks).to_status is target
        for checks, reason in (
                (rest, "required_check_missing"),
                ((*rest, VerificationCheck(name="eval", passed=True)), "required_check_missing"),
                ((*rest, VerificationCheck(name=name, passed=False)), "report_says_otherwise")):
            with pytest.raises(ForbiddenTransition) as caught:
                attempt(checks)
            assert caught.value.reasons == (reason,)


def test_a_passed_report_is_no_failure_and_an_empty_one_is_no_report():
    assert refusal(S.PROPOSED, S.VERIFICATION_FAILED, report=report()) == ("report_says_otherwise",)
    with pytest.raises(ValidationError):
        report(checks=())


# --- approval (P0-2) ---

@pytest.mark.parametrize(("binding", "server", "reason"), [
    ({"owner_id": "owner-2"}, {}, "owner_mismatch"),
    ({"tenant_id": "t2"}, {}, "tenant_mismatch"),
    ({"tenant_id": "t2"}, {"tenant_id": "t2"}, "tenant_mismatch"),
    ({"candidate_id": "c2"}, {}, "candidate_mismatch"),
    ({"target_key": "rule:other"}, {}, "target_mismatch"),
    ({"target_version": "v2"}, {}, "target_version_mismatch"),
    ({}, {"current_target_version": "v2"}, "target_version_mismatch"),
    ({"content_digest": OTHER}, {}, "content_mismatch"),
    ({"evidence_digest": OTHER}, {}, "evidence_mismatch"),
    ({"policy_version": "improve.v0"}, {}, "policy_version_mismatch"),
    ({"expires_at": NOW}, {}, "approval_expired"),
])
def test_every_field_of_the_receipt_has_to_match(binding, server, reason):
    """Even an approval that was really issued this way does not fit this candidate."""
    assert refusal(S.AWAITING_OWNER, S.APPLIED, approval=approval(**binding), issued=issued(**binding),
                   context=context(**server)) == (reason,)
    if binding and reason != "approval_expired":  # stated by the caller only
        assert "differs_from_issued_approval" in refusal(S.AWAITING_OWNER, S.APPLIED, approval=approval(**binding))


@pytest.mark.parametrize("forged", [{"approval_id": "never-issued"}, {"expires_at": NOW + 999 * DAY}])
def test_a_receipt_is_worth_nothing_without_the_issued_approval(forged):
    assert refusal(S.AWAITING_OWNER, S.APPLIED, approval=approval(**forged)) == ("differs_from_issued_approval",)
    lapsed = issued(expires_at=NOW - DAY)
    assert refusal(S.AWAITING_OWNER, S.APPLIED, issued=lapsed) == ("differs_from_issued_approval",)
    assert refusal(S.AWAITING_OWNER, S.APPLIED, issued=issued(consumed_at=NOW - DAY)) == ("approval_already_used",)
    for other in (approval(), approval_fields(), True):  # the receipt cannot stand in for the record
        assert refusal(S.AWAITING_OWNER, S.APPLIED, issued=other) == ("approval_not_issued",)
    with pytest.raises(ValidationError):
        issued(purpose="credential_approval")


def test_a_credential_approval_is_never_an_improvement_approval():
    for purpose in ("credential_approval", "", None):
        with pytest.raises(ValidationError):
            approval(purpose=purpose)
    fields = approval_fields()
    del fields["purpose"]
    with pytest.raises(ValidationError):
        ApprovalBinding(**fields)

    class Lookalike(ApprovalBinding):
        pass

    for other in (object.__new__(ApprovalRecord), fields, Lookalike(**approval_fields()), "approved", True):
        assert refusal(S.AWAITING_OWNER, S.APPLIED, approval=other) == ("not_an_improvement_approval",)
    forged = approval().model_copy(update={"purpose": "credential_approval"})
    assert refusal(S.AWAITING_OWNER, S.APPLIED, approval=forged) == ("malformed_approval",)
    assert refusal(S.AWAITING_OWNER, S.APPLIED, approval=ApprovalBinding.model_construct()) == ("malformed_approval",)


@pytest.mark.parametrize("changes", [
    {"content": "Check nothing"}, {"kind": CandidateKind.SKILL}, {"content_origin": ContentOrigin.LLM_OUTPUT},
    *({"scope": scope(**change)} for change in (
        {"tenant_id": "t2"}, {"workspace_id": "w2"}, {"acl_signature": "acl-2"},
        {"status": DocumentStatus.DEPRECATED}, {"effective_date": date(2027, 1, 1)})),
])
def test_a_change_after_approval_needs_a_new_one(changes):
    assert candidate(**changes).content_digest != candidate().content_digest
    assert "content_mismatch" in policy.validate_approval_binding(
        approval(), issued(), candidate(S.AWAITING_OWNER, **changes), context(), now=NOW)


def test_the_evidence_digest_covers_access_but_not_order():
    base = candidate().evidence_digest
    assert candidate(evidence=(ref(2), ref(1))).evidence_digest == base
    for change in ({"scope": scope(acl_signature="acl-2")}, {"scope": scope(effective_date=date(2027, 1, 1))},
                   {"source": EvidenceSource.TICKET}, {"origin_candidate_id": "c0"}):
        assert candidate(evidence=(ref(1), ref(2, **change))).evidence_digest != base


def test_times_need_a_zone():
    with pytest.raises(ValidationError):
        approval(expires_at=datetime(2027, 1, 16))
    with pytest.raises(ValueError):
        policy.validate_approval_binding(approval(), issued(), candidate(), context(), now=datetime(2027, 1, 15))


NEW_YORK = ZoneInfo("America/New_York")


def test_an_approval_expires_on_time_when_the_clock_goes_back():
    expires = datetime(2026, 11, 1, 1, 45, tzinfo=NEW_YORK)  # EDT, 05:45 UTC
    for now, refused in ((datetime(2026, 11, 1, 1, 15, tzinfo=NEW_YORK), ()),  # EDT, 30 minutes before
                         (datetime(2026, 11, 1, 1, 15, fold=1, tzinfo=NEW_YORK), ("approval_expired",))):  # EST, after
        assert policy.validate_approval_binding(
            approval(expires_at=expires), issued(expires_at=expires), candidate(), context(), now=now) == refused


def test_waiting_times_are_full_when_the_clock_goes_forward():
    """New York skips an hour on 2027-03-14, so equal wall clocks are an hour short of full days."""
    start, short = datetime(2027, 3, 10, 12, tzinfo=NEW_YORK), timedelta(hours=1)
    for days, check in ((7, lambda now: not policy.evaluate_limits(
                            "create", candidate(), budget(target_last_applied_at=start), now=now)),
                        (14, lambda now: policy.evaluate_observation(seen(applied_at=start), now=now).outcome is O.KEPT)):
        wall = start + days * DAY
        assert not check(wall)
        assert check(wall + short)


def test_one_moment_has_one_evidence_digest():
    zones = (timezone.utc, ZoneInfo("UTC"), ZoneInfo("Asia/Seoul"), NEW_YORK, timezone(timedelta(hours=9)))
    assert len({candidate(evidence=(ref(1, observed_at=NOW.astimezone(zone)), ref(2))).evidence_digest
                for zone in zones}) == 1
    assert candidate(evidence=(ref(1, observed_at=NOW), ref(2))).evidence_digest != candidate().evidence_digest


# --- trust and access (P0-3) ---

def test_one_untrusted_item_makes_the_whole_untrusted():
    trusted = {EvidenceSource.LEDGER, EvidenceSource.CI, EvidenceSource.OWNER}
    for source in EvidenceSource:
        expected = TrustLevel.TRUSTED if source in trusted else TrustLevel.UNTRUSTED
        for evidence in ((ref(1), ref(2, source=source)), (ref(2, source=source), ref(1))):
            assert policy.min_trust_level(evidence) is expected
            event = policy.authorize_proposal(candidate(evidence=evidence), budget(), now=NOW)
            assert event.trust_level is expected
    assert policy.min_trust_level(()) is TrustLevel.UNTRUSTED


def test_trust_cannot_be_stated():
    with pytest.raises(ValidationError):
        ref(source=EvidenceSource.TICKET, trust_level=TrustLevel.TRUSTED)
    forged = ref(source=EvidenceSource.TICKET).model_copy(update={"trust_level": TrustLevel.TRUSTED})
    assert policy.min_trust_level([forged]) is TrustLevel.UNTRUSTED


def test_nothing_is_promoted_without_the_owner():
    assert policy.auto_promotion_blocks(candidate()) == ("owner_approval_required",)
    for origin in set(ContentOrigin) - {ContentOrigin.TEMPLATE}:
        assert "untrusted_content" in policy.auto_promotion_blocks(candidate(content_origin=origin))
    mixed = candidate(evidence=(ref(1), ref(2, source=EvidenceSource.USER_TEXT)))
    assert "untrusted_evidence" in policy.auto_promotion_blocks(mixed)


@pytest.mark.parametrize(("change", "reason"), [
    ({"tenant_id": "t2"}, "tenant_mismatch"), ({"workspace_id": "w2"}, "workspace_mismatch"),
    ({"acl_signature": "acl-2"}, "acl_mismatch"), ({"status": DocumentStatus.DEPRECATED}, "inactive_material"),
    ({"effective_date": date(2027, 2, 1)}, "effective_before_evidence"),
])
def test_a_candidate_keeps_the_access_of_its_evidence(change, reason):
    leaking = candidate(evidence=(ref(1), ref(2), ref(3, scope=scope(**change))))
    assert policy.validate_evidence_eligibility(leaking) == (reason,)
    with pytest.raises(ForbiddenTransition):
        policy.authorize_proposal(leaking, budget(), now=NOW)


# --- independent occurrences (P1-3) ---

@pytest.mark.parametrize("second", [
    {"task_key": "HUB-1"},  # the same task seen twice
    {"task_key": "HUB-1", "relation": TaskRelation.RERUN},
    {"origin_task_key": "HUB-1", "relation": TaskRelation.FOLLOWUP},
    {"origin_task_key": "HUB-9", "relation": TaskRelation.FOLLOWUP},  # its origin itself was not observed
    {"relation": TaskRelation.UNKNOWN},
    {"origin_candidate_id": "c1"}, {"origin_candidate_id": "c0"},  # made by this candidate, or by an earlier one
])
def test_one_origin_task_is_not_enough(second):
    single = candidate(evidence=(ref(1), ref(2, **second)))
    assert policy.validate_evidence_eligibility(single) == ("too_few_distinct_origin_tasks",)
    padded = candidate(evidence=(*single.evidence, *(ref(n, task_key="HUB-1") for n in range(3, 9))))
    assert policy.validate_evidence_eligibility(padded) == ("too_few_distinct_origin_tasks",)
    assert policy.validate_evidence_eligibility(candidate(evidence=(*single.evidence, ref(3)))) == ()


def test_lineage_cannot_be_disguised():
    for changes in ({"origin_task_key": "HUB-7"}, {"task_key": "hub-1"}, {"task_key": "HUB-1\n"}, {"task_key": ""}):
        with pytest.raises(ValidationError):
            ref(1, **changes)
    with pytest.raises(ValidationError):
        candidate(evidence=(ref(1), ref(1)))


# --- limits (P1-3) ---

@pytest.mark.parametrize(("action", "changes", "reason"), [
    *((action, {"mode": mode}, "mode_not_propose") for action in LimitedAction for mode in (M.OFF, M.OBSERVE)),
    ("create", {"created_today": 5}, "daily_limit"), ("verify", {"verified_today": 10}, "daily_limit"),
    ("apply", {"applied_today": 1}, "daily_limit"), ("apply", {"active_observations": 1}, "observation_limit"),
    ("verify", {"verification_attempts": 3}, "verification_retry_limit"),
    ("create", {"target_last_applied_at": NOW - 7 * DAY + timedelta(seconds=1)}, "target_cooldown"),
    ("apply", {"target_last_applied_at": NOW + DAY}, "target_cooldown"),
    *(("create", changes, "budget_of_another_candidate")
      for changes in ({"tenant_id": "t2"}, {"candidate_id": "c2"}, {"target_key": "rule:other"})),
])
def test_limits_stop_the_action(action, changes, reason):
    assert policy.evaluate_limits(action, candidate(), budget(**changes), now=NOW) == (reason,)


def test_limits_allow_what_is_just_inside():
    assert policy.evaluate_limits("create", candidate(), budget(
        created_today=4, target_last_applied_at=NOW - 7 * DAY), now=NOW) == ()
    assert policy.evaluate_limits("verify", candidate(), budget(verification_attempts=2), now=NOW) == ()


def test_limits_hold_inside_the_status_changes():
    assert refusal(S.AWAITING_OWNER, S.APPLIED, budget=budget(active_observations=1)) == ("observation_limit",)
    assert refusal(S.VERIFICATION_FAILED, S.PROPOSED, budget=budget(verification_attempts=3)) == (
        "verification_retry_limit",)
    refused = frozenset({candidate().proposal_digest})
    for source, target in ((S.PROPOSED, S.VERIFICATION_FAILED), (S.PROPOSED, S.VERIFIED), (S.VERIFIED, S.AWAITING_OWNER)):
        for actor in Actor:
            for mode in (M.OFF, M.OBSERVE):
                assert refusal(source, target, actor=actor, budget=budget(mode=mode)) == ("mode_not_propose",)
            assert refusal(source, target, actor=actor, budget=budget(blocked_proposal_digests=refused)) == (
                "previously_refused",)
    assert refusal(S.PROPOSED, S.VERIFICATION_FAILED, report=report(False, paid_model_calls=1)) == ("paid_model_calls",)
    full = budget(created_today=5, verified_today=10, applied_today=1, active_observations=1, verification_attempts=3)
    assert move(S.VERIFIED, S.AWAITING_OWNER, budget=full)  # asking the owner uses up nothing
    with pytest.raises(ForbiddenTransition) as caught:
        policy.authorize_proposal(candidate(S.AWAITING_OWNER), budget(mode=M.OFF), now=NOW)
    assert caught.value.reasons == ("not_proposed", "mode_not_propose")


def test_a_refused_idea_stays_refused_under_any_wrapping():
    blocked = budget(blocked_proposal_digests=frozenset({candidate().proposal_digest}))
    for changes in ({}, {"target_version": "v9"}, {"kind": CandidateKind.SKILL}, {"evidence": (ref(5), ref(6))},
                    {"content": "  check THE lease\nbefore a retry "}, {"content": "Check\u200b the lease before a retry"},
                    {"content": "Ｃheck the lease before a retry"}, {"scope": scope(acl_signature="acl-2")}):
        for action in LimitedAction:
            assert policy.evaluate_limits(action, candidate(**changes), blocked, now=NOW) == ("previously_refused",)
    hidden = ("\ufe00\ufe0f\U000e0100\U000e01ef\u034f\u200b\u200f\u2060\u206f\ufeff\u00ad\u061c\u180b\u180e\u3164\uffa0"
              "\u115f\u17b4\u2800\U000e0041\x00\x07\x7f")
    for char in hidden:
        disguised = candidate(content=f"{char}Che{char}ck the {char} lease before a retry{char}")
        assert policy.evaluate_limits("create", disguised, blocked, now=NOW) == ("previously_refused",), ascii(char)
        with pytest.raises(ValidationError):
            candidate(content=f" {char}\n{char * 3}")
    assert policy.evaluate_limits("create", candidate(content="Another idea"), blocked, now=NOW) == ()
    assert policy.BLOCKING_STATUSES == {S.REJECTED, S.ROLLED_BACK, S.ROLLBACK_FAILED_HALT}


@pytest.mark.parametrize("changes", [
    {"daily_created": 6}, {"daily_verified": 11}, {"daily_applied": 2}, {"max_active_observations": 2},
    {"max_verification_retries": 3}, {"min_distinct_origin_tasks": 1}, {"recurrence_for_rollback": 3},
    {"target_cooldown": 6 * DAY}, {"observation_window": 13 * DAY},
])
def test_configuration_can_only_tighten_the_limits(changes):
    with pytest.raises(ValidationError):
        LoopLimits(**changes)
    with pytest.raises(ValidationError):  # a changed copy is not validated by pydantic
        policy.evaluate_observation(seen(), LoopLimits().model_copy(update=changes), now=NOW)


# --- observation and rollback (P0-2, P1-3) ---

TRIGGERS = [{"same_signal_recurrence": 2}, {"safety_gate_failed": True}, {"p0_incident": True}, {"owner_rejected": True}]


@pytest.mark.parametrize("trigger", TRIGGERS)
def test_each_trigger_rolls_back_unless_a_person_edited(trigger):
    for applied_at in (NOW - DAY, NOW - 30 * DAY):
        decision = policy.evaluate_observation(seen(applied_at=applied_at, **trigger), now=NOW)
        assert (decision.outcome, decision.reasons) == (O.AUTO_ROLLBACK, tuple(trigger))
    for edit in ({"owner_modified_after_apply": True}, {"version_before_rollback": "v3"}):
        decision = policy.evaluate_observation(seen(**trigger, **edit), now=NOW)
        assert decision.outcome is O.BLOCK_MANUAL_EDIT and set(trigger) < set(decision.reasons)
        assert "observation_says_otherwise" in refusal(S.APPLIED, S.ROLLED_BACK, seen=seen(**trigger, **edit))


DONE = {"p0_incident": True, "rollback_result": RollbackResult.SUCCEEDED, "version_after_rollback": "v3"}


def test_keeping_says_only_that_no_regression_was_observed():
    full = {"applied_at": NOW - 14 * DAY, "same_signal_recurrence": 1}
    assert policy.evaluate_observation(seen(**full), now=NOW).outcome.value == "no_regression_observed"
    assert not any("improved" in outcome.value for outcome in O)
    for early in ({"applied_at": NOW - 14 * DAY + timedelta(seconds=1)}, {**full, "safety_gate_failed": None},
                  {**full, "version_before_rollback": None}):
        assert policy.evaluate_observation(seen(**early), now=NOW).outcome is O.CONTINUE
        assert refusal(S.APPLIED, S.KEPT, seen=seen(**early)) == ("observation_says_otherwise",)
    with pytest.raises(ValueError):
        policy.evaluate_observation(seen(applied_at=NOW + DAY), now=NOW)


@pytest.mark.parametrize("changes", [
    {"p0_incident": True, "rollback_result": RollbackResult.FAILED},
    {"rollback_result": RollbackResult.UNKNOWN},
    {"rollback_result": RollbackResult.UNKNOWN, "owner_modified_after_apply": True},
    *({"rollback_result": result, "version_before_rollback": None}
      for result in (RollbackResult.FAILED, RollbackResult.UNKNOWN)),
    {"rollback_result": RollbackResult.UNKNOWN, "applied_at": NOW + DAY},  # a wrong clock does not hold it up
    {"p0_incident": True, "version_before_rollback": None},  # needed, but nobody knows what it would overwrite
    {"version_after_rollback": "v3"},  # not reported as attempted
    {**DONE, "p0_incident": False},  # rolled back without a reason
    {**DONE, "owner_modified_after_apply": True},
    {**DONE, "version_before_rollback": "v9"}, {**DONE, "version_before_rollback": None},
    {**DONE, "version_after_rollback": None}, {**DONE, "version_after_rollback": "v2"},
])
def test_a_failed_unclear_or_forbidden_rollback_stops_the_loop(changes):
    decision = policy.evaluate_observation(seen(**changes), now=NOW)
    assert (decision.outcome, decision.force_mode) == (O.ROLLBACK_FAILED_HALT, M.OFF)
    event = move(S.APPLIED, S.ROLLBACK_FAILED_HALT, actor=Actor.LOOP, seen=seen(**changes))
    assert event.force_mode is M.OFF and event.reasons
    assert not any(source is S.ROLLBACK_FAILED_HALT for source, _ in policy.TRANSITIONS)


def test_a_finished_rollback_is_recorded_after_the_version_moved():
    assert move(S.APPLIED, S.ROLLED_BACK, actor=Actor.LOOP, seen=seen(**DONE)).reasons == ("p0_incident",)
    other = seen(**DONE, candidate_id="c2")
    assert refusal(S.APPLIED, S.ROLLED_BACK, seen=other) == ("observation_of_another_candidate",)


# --- mode, changed copies, isolation ---

def test_the_loop_can_only_switch_itself_off():
    for current, target in itertools.product(M, M):
        assert policy.can_transition_mode(current, target, Actor.LOOP) == (target is M.OFF)
        assert policy.can_transition_mode(current, target, Actor.OWNER)
    assert {mode.value for mode in M} == {"off", "observe", "propose"}
    assert not policy.can_transition_mode("auto", M.OFF, Actor.OWNER)


def test_changed_copies_are_validated_again():
    for broken in (candidate().model_copy(update={"evidence": ()}), ImprovementCandidate.model_construct()):
        with pytest.raises(ValidationError):
            policy.validate_evidence_eligibility(broken)
    with pytest.raises(ValidationError):
        policy.evaluate_limits("create", candidate(), budget().model_copy(update={"created_today": -9}), now=NOW)
    with pytest.raises(ValidationError):
        candidate().status = S.APPLIED


def test_the_contracts_load_without_database_web_or_ops():
    code = """
import json, sys
import knowgate.improve, knowgate.improve.types, knowgate.improve.policy
print(json.dumps([name for name in sys.modules if name.partition(".")[0] in
    ("knowgate", "psycopg", "psycopg_pool", "fastapi", "starlette", "httpx", "jwt")]))
"""
    done = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, check=True, cwd=ROOT)
    assert set(json.loads(done.stdout)) == {
        "knowgate", "knowgate.domain", "knowgate.domain.models", "knowgate.tasks", "knowgate.tasks.models",
        "knowgate.improve", "knowgate.improve.types", "knowgate.improve.policy"}
