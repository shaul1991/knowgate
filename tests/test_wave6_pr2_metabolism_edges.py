"""Cases of `knowgate.domain.metabolism` next to its frozen contract tests: approvals of the wrong kind and ledgers
in which a careless replay would bring a document back or widen who may read it."""

from __future__ import annotations

import subprocess
import sys
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from knowgate.domain import metabolism as m
from knowgate.domain.models import KnowledgeTier, Principal

NOW = datetime(2027, 4, 15, 12, 0, tzinfo=UTC)
DAY = timedelta(days=1)
FP_A, FP_B = ("sha256:" + char * 64 for char in "ab")
ACCESS = m.AccessEnvelope(
    tenant_id="t1", workspace_id="w1", tier=KnowledgeTier.GROUP, owner_id="owner-1", allowed_roles=("dev",))
Kind, Status = m.LedgerEventKind, m.Room2Status


def event(sequence: int, kind: m.LedgerEventKind = Kind.RECORDED, **fields) -> m.LedgerEvent:
    return m.LedgerEvent(**{
        "event_id": f"e{sequence}", "sequence": sequence, "kind": kind, "document_id": "doc-1",
        "content_fingerprint": FP_A, "knowledge_kind": m.KnowledgeKind.EPHEMERAL, "access": ACCESS,
        "occurred_at": NOW + sequence * DAY, "approval_id": "a1", "reason": "checked", **fields})


def proposal(**fields) -> m.MetabolismProposal:
    return m.MetabolismProposal(**{
        "proposal_id": "p1", "tenant_id": "t1", "document_id": "doc-1", "content_fingerprint": FP_A,
        "current_status": Status.ACTIVE, "recommended_action": m.MetabolismAction.DEMOTE_QUARANTINE,
        "target_status": Status.QUARANTINE, "reasons": ("explicit_contradiction",), **fields})


def authorize(*proposals: m.MetabolismProposal, **fields) -> m.BatchApplyDecision:
    approval = m.BatchApproval(**{
        "purpose": "metabolism_batch_approval", "approval_id": "a1", "owner_id": "owner-1", "tenant_id": "t1",
        "proposal_ids": ("p1",), "policy_version": m.POLICY_VERSION, "approved_at": NOW, "expires_at": NOW + DAY,
        **fields})
    return m.authorize_batch_apply(proposals, approval, tenant_id="t1", owner_id="owner-1", now=NOW)


def test_batch_approval_does_not_cover_burning_repeats_old_policies_or_a_later_start():
    assert authorize(proposal()).authorized_proposal_ids == ("p1",)
    burn = proposal(recommended_action=m.MetabolismAction.INCINERATE, target_status=None)
    for refused, reason in (
        (lambda: authorize(burn), "proposal_not_applicable"),
        (lambda: authorize(proposal(), proposal()), "duplicate_proposal"),
        (lambda: authorize(proposal(policy_version="metabolism.v0")), "policy_version_differs"),
        (lambda: authorize(proposal(), approved_at=NOW + timedelta(seconds=1)), "approval_not_valid_yet"),
    ):
        with pytest.raises(m.MetabolismForbiddenTransition) as caught:
            refused()
        assert caught.value.reasons == (reason,)


def test_proposal_target_must_follow_its_action_even_after_model_copy():
    with pytest.raises(ValidationError):
        proposal(target_status=Status.ACTIVE)
    with pytest.raises(ValidationError):
        authorize(proposal().model_copy(update={"target_status": Status.COMPOSTED}))


def test_same_finding_keeps_its_proposal_id():
    record = m.rebuild_room2_state([event(1)]).records[0]
    first, later = (m.evaluate_document(record, (), now=NOW + days * DAY) for days in (40, 41))
    assert first == later
    assert first.proposal_id != m.evaluate_document(record, (), now=NOW + DAY).proposal_id


def test_conflicting_scope_labels_match_nobody():
    access = ACCESS.model_copy(update={"scope_labels": (("env", "dev"), ("env", "prod"))})
    for env in ("dev", "prod"):
        assert not access.allows(
            Principal(user_id="u", roles=["dev"], tenant_id="t1", workspace_id="w1", context={"env": env}))


def test_recording_the_same_content_again_does_not_revive_or_verify_it():
    narrower = ACCESS.model_copy(update={"scope_labels": (("env", "prod"),)})
    demoted = [event(1), event(2, Kind.STATUS_CHANGED, target_status=Status.QUARANTINE)]
    record, = m.rebuild_room2_state([*demoted, event(3, access=narrower)]).records
    assert (record.status, record.last_verified_at) == (Status.QUARANTINE, NOW + DAY)
    assert record.access == narrower
    record, = m.rebuild_room2_state([*demoted, event(3, content_fingerprint=FP_B)]).records
    assert (record.status, record.content_fingerprint) == (Status.ACTIVE, FP_B)


def test_restoring_a_document_ends_its_grace_period():
    requested = [event(1), event(2, Kind.INCINERATION_REQUESTED)]
    record, = m.rebuild_room2_state(requested).records
    assert (record.incineration_requested_at, record.room3_status) == (NOW + 2 * DAY, m.Room3Status.GRACE_PENDING)
    record, = m.rebuild_room2_state([*requested, event(3, Kind.STATUS_CHANGED, target_status=Status.ACTIVE)]).records
    assert (record.incineration_requested_at, record.room3_status) == (None, None)


def test_burning_an_old_version_keeps_the_current_one():
    state = m.rebuild_room2_state([event(1), event(2, content_fingerprint=FP_B), event(3, Kind.INCINERATED)])
    assert [record.content_fingerprint for record in state.records] == [FP_B]
    assert state.incinerated_fingerprints == {FP_A}


@pytest.mark.parametrize("events", [
    [event(1, Kind.REVERIFIED)],
    [event(1), event(2, Kind.STATUS_CHANGED, content_fingerprint=FP_B, target_status=Status.QUARANTINE)],
    [event(1, Kind.COMPOST_PROMOTED, source_document_ids=("unknown",))],
    [event(1), event(2, document_id="doc-2", access=ACCESS.model_copy(update={"tenant_id": "t2"}))],
], ids=["never-recorded", "other-content", "unknown-source", "two-tenants"])
def test_rebuild_rejects_a_ledger_that_contradicts_itself(events):
    with pytest.raises(ValueError):
        m.rebuild_room2_state(events)


def test_rebuild_rejects_a_summary_with_wider_access_than_its_source():
    wider = ACCESS.model_copy(update={"allowed_roles": ("dev", "ops")})
    with pytest.raises(m.AclViolationError):
        m.rebuild_room2_state([event(1), event(
            2, Kind.COMPOST_PROMOTED, document_id="sum", content_fingerprint=FP_B, access=wider,
            source_document_ids=("doc-1",))])


@pytest.mark.parametrize("events", [
    [event(1, knowledge_kind=m.KnowledgeKind.WORKING, completed_at=NOW)],
    [event(1, knowledge_kind=m.KnowledgeKind.WORKING),
     event(2, knowledge_kind=m.KnowledgeKind.WORKING, completed_at=NOW),
     event(3, knowledge_kind=m.KnowledgeKind.WORKING)],
], ids=["recorded-completed", "completed-by-a-later-sync"])
def test_completed_working_document_is_a_compost_candidate_after_a_rebuild(events):
    record, = m.rebuild_room2_state(events).records
    assert record.completed_at == NOW
    kept, composted = (m.evaluate_document(record, (), now=NOW + age) for age in (14 * DAY, 15 * DAY))
    assert kept.recommended_action is m.MetabolismAction.KEEP
    assert composted.recommended_action is m.MetabolismAction.COMPOST


@pytest.mark.parametrize("knowledge_kind", list(m.KnowledgeKind))
@pytest.mark.parametrize("kinds", [
    ("explicit_contradiction",), ("wrong_answer_report", "wrong_answer_report", "code_drift")])
def test_only_signals_between_the_last_verification_and_now_count(knowledge_kind, kinds):
    record = m.Room2Record(
        document_id="doc-1", content_fingerprint=FP_A, knowledge_kind=knowledge_kind, status=Status.ACTIVE,
        access=ACCESS, last_verified_at=NOW)
    now, second = NOW + DAY, timedelta(seconds=1)

    def action(observed_at: datetime) -> m.MetabolismAction:
        signals = [m.MetabolismSignal(signal_id=f"s{i}", document_id="doc-1", kind=m.SignalKind(kind),
                                      observed_at=observed_at, query_id=f"q{i}") for i, kind in enumerate(kinds)]
        return m.evaluate_document(record, signals, now=now).recommended_action

    assert action(NOW - second) is action(now + second) is m.MetabolismAction.KEEP
    demotes = knowledge_kind is not m.KnowledgeKind.EVERGREEN or len(kinds) == 1
    expected = m.MetabolismAction.DEMOTE_QUARANTINE if demotes else m.MetabolismAction.KEEP
    assert action(NOW) is action(now) is expected


def promote(sequence: int, source: str) -> m.LedgerEvent:
    return event(sequence, Kind.COMPOST_PROMOTED, document_id="sum", content_fingerprint=FP_B,
                 source_document_ids=(source,))


@pytest.mark.parametrize("events", [
    [event(1), event(2, Kind.INCINERATED), promote(3, "doc-1")],
    [event(1), event(2, Kind.INCINERATED), event(3, document_id="again"), promote(4, "again")],
], ids=["burned-document", "burned-content-uploaded-again"])
def test_burned_content_cannot_be_composted(events):
    with pytest.raises(ValueError, match="already burned"):
        m.rebuild_room2_state(events)


def test_burning_a_source_after_composting_keeps_the_summary():
    state = m.rebuild_room2_state([event(1), promote(2, "doc-1"), event(3, Kind.INCINERATED)])
    assert [(record.document_id, record.status) for record in state.records] == [("sum", Status.ACTIVE)]
    assert state.incinerated_fingerprints == {FP_A}


def test_rebuilt_state_serializes_the_same_in_every_process():
    code = ("from knowgate.domain.metabolism import RebuiltRoom2State as S;"
            "print(S(records=(), tombstones=(), incinerated_fingerprints=frozenset("
            "'sha256:' + c * 64 for c in '0123456789abcdef')).model_dump_json())")
    first, second = (subprocess.run([sys.executable, "-c", code], env={"PYTHONHASHSEED": seed}, check=True,
                                    capture_output=True, text=True).stdout for seed in ("1", "2"))
    assert first == second
