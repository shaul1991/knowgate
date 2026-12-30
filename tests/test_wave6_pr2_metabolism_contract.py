"""Wave 6 PR 2 contract tests: pure domain contracts for 3-Room Knowledge Metabolism (`knowgate.domain.metabolism`).

Owner-confirmed HUB-713 decisions encoded as executable domain contracts:
- Decision 3: All demotions, compost promotions, and replacements require explicit batch owner approval
  (engine only outputs proposals; rollback rate is tracked purely from batch outcomes).
- Decision 4B: Incineration requires a 30-day Room 3 grace period plus explicit owner approval, deletes
  the content body, and preserves only an immutable tombstone (fingerprint, reason, timestamp, approval_id).
- Room separation: Room 1 immutable append-only ledger events hold fingerprints/body_ref only (no raw body);
  Room 2 active view (`active`, `quarantine`, `cold_archive`, `composted`) is deterministically rebuilt from
  Room 1 while excluding any tombstoned fingerprint.
- Core purity: `src/knowgate/domain/metabolism.py` has zero dependencies on ops, adapters, api, improve,
  databases, web frameworks, or external SDKs.
"""

from __future__ import annotations

import ast
import importlib
import re
import sys
import tomllib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest
from pydantic import ValidationError

from knowgate.domain.models import KnowledgeTier, Principal
from knowgate.domain.secret_text import has_any_secret_in_full

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "src" / "knowgate" / "domain" / "metabolism.py"
BLOCKS_TOML_PATH = ROOT / "tools" / "boundaries" / "blocks.toml"

NOW = datetime(2027, 4, 15, 12, 0, tzinfo=UTC)
DAY = timedelta(days=1)
NEW_YORK = ZoneInfo("America/New_York")
SEOUL = ZoneInfo("Asia/Seoul")

FP_A = "sha256:" + "a" * 64
FP_B = "sha256:" + "b" * 64
FP_C = "sha256:" + "c" * 64
FP_SUMMARY = "sha256:" + "f" * 64


@pytest.fixture
def m():
    """Load the target pure domain module dynamically so every contract test is collected."""
    return importlib.import_module("knowgate.domain.metabolism")


def make_access(m, **overrides):
    defaults = {
        "tenant_id": "tenant-alpha",
        "workspace_id": "ws-core",
        "tier": KnowledgeTier.GROUP,
        "owner_id": "owner-1",
        "allowed_roles": ("dev", "ops"),
        "scope_labels": (("env", "prod"),),
    }
    defaults.update(overrides)
    return m.AccessEnvelope(**defaults)


def make_record(m, **overrides):
    defaults = {
        "document_id": "doc-1",
        "content_fingerprint": FP_A,
        "knowledge_kind": m.KnowledgeKind.EPHEMERAL,
        "status": m.Room2Status.ACTIVE,
        "access": make_access(m),
        "last_verified_at": NOW - 5 * DAY,
        "completed_at": None,
        "incineration_requested_at": None,
        "room3_status": None,
    }
    defaults.update(overrides)
    return m.Room2Record(**defaults)


def make_signal(m, index: int = 1, **overrides):
    defaults = {
        "signal_id": f"sig-{index}",
        "document_id": "doc-1",
        "kind": m.SignalKind.WRONG_ANSWER_REPORT,
        "observed_at": NOW - DAY,
        "query_id": f"q-{index}",
        "detail": "reported mismatch",
    }
    defaults.update(overrides)
    return m.MetabolismSignal(**defaults)


def make_batch_approval(m, proposal_ids=("prop-1",), **overrides):
    defaults = {
        "purpose": "metabolism_batch_approval",
        "approval_id": "batch-appr-1",
        "owner_id": "owner-1",
        "tenant_id": "tenant-alpha",
        "proposal_ids": tuple(proposal_ids),
        "policy_version": m.POLICY_VERSION,
        "approved_at": NOW - timedelta(hours=1),
        "expires_at": NOW + DAY,
        "consumed_at": None,
    }
    defaults.update(overrides)
    return m.BatchApproval(**defaults)


def make_incineration_approval(m, **overrides):
    defaults = {
        "purpose": "metabolism_incineration_approval",
        "approval_id": "incin-appr-1",
        "owner_id": "owner-1",
        "tenant_id": "tenant-alpha",
        "document_id": "doc-1",
        "content_fingerprint": FP_A,
        "reason": "verified obsolete hallucination",
        "approved_at": NOW - timedelta(hours=1),
        "expires_at": NOW + DAY,
        "consumed_at": None,
    }
    defaults.update(overrides)
    return m.IncinerationApproval(**defaults)


def make_event(m, sequence: int, kind, **overrides):
    defaults = {
        "event_id": f"evt-{sequence}",
        "sequence": sequence,
        "kind": kind,
        "document_id": "doc-1",
        "content_fingerprint": FP_A,
        "body_ref": "body://vault/doc-1/v1",
        "knowledge_kind": m.KnowledgeKind.EPHEMERAL,
        "access": make_access(m),
        "occurred_at": NOW - (40 - sequence) * DAY,
        "target_status": None,
        "source_document_ids": (),
        "approval_id": None,
        "reason": None,
    }
    defaults.update(overrides)
    return m.LedgerEvent(**defaults)


# ---------------------------------------------------------------------------
# 1. Three-Room Model, Lifecycle Enums, Body Separation & Policy Invariants
# ---------------------------------------------------------------------------


def test_three_room_enums_and_policy_constants(m):
    assert m.POLICY_VERSION == "metabolism.v1"
    assert {r.value for r in m.KnowledgeRoom} == {
        "room1_ledger",
        "room2_active_view",
        "room3_incineration",
    }
    assert {k.value for k in m.KnowledgeKind} == {"evergreen", "ephemeral", "working"}
    assert {s.value for s in m.Room2Status} == {"active", "quarantine", "cold_archive", "composted"}
    assert {s.value for s in m.Room3Status} == {"grace_pending", "incinerated"}
    assert {k.value for k in m.LedgerEventKind} == {
        "recorded",
        "reverified",
        "status_changed",
        "compost_promoted",
        "incineration_requested",
        "incinerated",
    }
    assert {a.value for a in m.MetabolismAction} == {
        "keep",
        "demote_quarantine",
        "demote_cold_archive",
        "compost",
        "incinerate",
    }
    assert 14 <= m.DEFAULT_EPHEMERAL_HALF_LIFE_DAYS <= 30
    assert m.EPHEMERAL_HALF_LIFE_MIN_DAYS == 14
    assert m.EPHEMERAL_HALF_LIFE_MAX_DAYS == 30
    assert m.INCINERATION_GRACE_DAYS == 30
    assert m.MIN_WRONG_ANSWER_QUERIES == 2
    assert m.MIN_CORROBORATING_SIGNALS == 1


def test_fingerprint_content_is_deterministic_sha256(m):
    fp1 = m.fingerprint_content("alpha runbook body")
    fp2 = m.fingerprint_content("alpha runbook body")
    fp3 = m.fingerprint_content("alpha runbook body ")
    assert fp1 == fp2
    assert fp1 != fp3
    assert re.fullmatch(r"^sha256:[0-9a-f]{64}$", fp1)


def test_room1_ledger_event_forbids_raw_body_and_enforces_approval_on_mutations(m):
    # Room 1 event stores fingerprint + optional body_ref, never raw document body.
    valid = make_event(m, 1, m.LedgerEventKind.RECORDED)
    assert valid.content_fingerprint == FP_A
    assert valid.body_ref == "body://vault/doc-1/v1"

    for forbidden_field in ("raw_content", "body", "content", "text"):
        with pytest.raises(ValidationError):
            make_event(m, 2, m.LedgerEventKind.RECORDED, **{forbidden_field: "raw body text"})

    # Mutating ledger events require an explicit approval_id.
    for mutating_kind in (
        m.LedgerEventKind.STATUS_CHANGED,
        m.LedgerEventKind.COMPOST_PROMOTED,
        m.LedgerEventKind.INCINERATED,
    ):
        with pytest.raises(ValidationError):
            make_event(
                m,
                3,
                mutating_kind,
                target_status=m.Room2Status.QUARANTINE,
                approval_id=None,
                reason="needs approval",
            )

    # Incinerated ledger events require a non-empty reason for tombstone preservation.
    with pytest.raises(ValidationError):
        make_event(
            m,
            4,
            m.LedgerEventKind.INCINERATED,
            approval_id="incin-appr-1",
            reason=None,
        )


def test_models_are_frozen_and_require_timezone_aware_timestamps(m):
    rec = make_record(m)
    with pytest.raises(ValidationError):
        rec.status = m.Room2Status.QUARANTINE  # type: ignore[misc]

    naive = datetime(2027, 4, 15, 12, 0)
    with pytest.raises(ValidationError):
        make_record(m, last_verified_at=naive)
    with pytest.raises(ValidationError):
        make_signal(m, observed_at=naive)
    with pytest.raises(ValidationError):
        make_event(m, 1, m.LedgerEventKind.RECORDED, occurred_at=naive)

    # Non-UTC timezone-aware instants normalize cleanly to UTC.
    seoul_rec = make_record(m, last_verified_at=NOW.astimezone(SEOUL))
    assert seoul_rec.last_verified_at.utcoffset() == timedelta(0)
    assert seoul_rec.last_verified_at == NOW


@pytest.mark.parametrize(
    "bad_policy",
    [
        {"ephemeral_half_life": timedelta(days=13)},
        {"ephemeral_half_life": timedelta(days=31)},
        {"working_grace_period": timedelta(seconds=0)},
        {"incineration_grace_period": timedelta(days=29)},
        {"min_distinct_wrong_answer_queries": 1},
        {"min_corroborating_signals": 0},
    ],
)
def test_half_life_policy_cannot_weaken_safety_bounds(m, bad_policy):
    with pytest.raises(ValidationError):
        m.HalfLifePolicy(**bad_policy)


# ---------------------------------------------------------------------------
# 2. Differential Half-Life by Knowledge Kind (evergreen / ephemeral / working)
# ---------------------------------------------------------------------------


def test_evergreen_never_demotes_from_elapsed_time_alone(m):
    ancient = make_record(
        m,
        knowledge_kind=m.KnowledgeKind.EVERGREEN,
        last_verified_at=NOW - 3650 * DAY,  # 10 years without re-verification
    )
    proposal = m.evaluate_document(ancient, (), now=NOW)
    assert proposal.recommended_action is m.MetabolismAction.KEEP
    assert proposal.target_status is None
    assert proposal.applied is False
    assert proposal.requires_owner_approval is True


def test_evergreen_demotes_only_with_explicit_contradiction_supersession_or_deprecation(m):
    ancient = make_record(
        m,
        knowledge_kind=m.KnowledgeKind.EVERGREEN,
        last_verified_at=NOW - 365 * DAY,
    )
    # Even 2 distinct wrong-answer reports + code drift without explicit override do NOT demote evergreen.
    non_explicit_signals = (
        make_signal(m, 1, kind=m.SignalKind.WRONG_ANSWER_REPORT, query_id="q-1"),
        make_signal(m, 2, kind=m.SignalKind.WRONG_ANSWER_REPORT, query_id="q-2"),
        make_signal(m, 3, kind=m.SignalKind.CODE_DRIFT, query_id=None),
    )
    kept = m.evaluate_document(ancient, non_explicit_signals, now=NOW)
    assert kept.recommended_action is m.MetabolismAction.KEEP
    assert kept.target_status is None

    # Explicit contradiction, supersession, or deprecation DOES create a demotion candidate.
    for kind in (
        m.SignalKind.EXPLICIT_CONTRADICTION,
        m.SignalKind.EXPLICIT_SUPERSESSION,
        m.SignalKind.EXPLICIT_DEPRECATION,
    ):
        sig = make_signal(m, 10, kind=kind, query_id=None, detail="explicitly superseded by v2")
        proposal = m.evaluate_document(ancient, (sig,), now=NOW)
        assert proposal.recommended_action is m.MetabolismAction.DEMOTE_QUARANTINE
        assert proposal.target_status is m.Room2Status.QUARANTINE
        assert proposal.requires_owner_approval is True
        assert proposal.applied is False
        assert proposal.reasons


def test_ephemeral_half_life_boundary_and_demotion_candidate(m):
    policy = m.HalfLifePolicy(ephemeral_half_life=timedelta(days=21))

    # Exactly at half-life boundary (21d) -> still kept.
    at_boundary = make_record(
        m,
        knowledge_kind=m.KnowledgeKind.EPHEMERAL,
        last_verified_at=NOW - 21 * DAY,
    )
    kept = m.evaluate_document(at_boundary, (), now=NOW, policy=policy)
    assert kept.recommended_action is m.MetabolismAction.KEEP
    assert kept.target_status is None

    # 1 second past half-life -> cold_archive demotion candidate.
    stale = make_record(
        m,
        knowledge_kind=m.KnowledgeKind.EPHEMERAL,
        last_verified_at=NOW - 21 * DAY - timedelta(seconds=1),
    )
    demote = m.evaluate_document(stale, (), now=NOW, policy=policy)
    assert demote.recommended_action is m.MetabolismAction.DEMOTE_COLD_ARCHIVE
    assert demote.target_status is m.Room2Status.COLD_ARCHIVE
    assert demote.requires_owner_approval is True
    assert demote.applied is False
    assert demote.reasons


def test_ephemeral_half_life_respects_utc_elapsed_time_across_dst_spring_forward(m):
    """America/New_York skips an hour on 2027-03-14, so 21 wall-clock days is only 20d 23h UTC."""
    policy = m.HalfLifePolicy(ephemeral_half_life=timedelta(days=21))
    start = datetime(2027, 3, 1, 12, 0, tzinfo=NEW_YORK)
    wall_21d = datetime(2027, 3, 22, 12, 0, tzinfo=NEW_YORK)  # 20d 23h actual UTC elapsed
    real_past = wall_21d + timedelta(hours=1, seconds=1)

    rec = make_record(m, knowledge_kind=m.KnowledgeKind.EPHEMERAL, last_verified_at=start)
    assert m.evaluate_document(rec, (), now=wall_21d, policy=policy).recommended_action is m.MetabolismAction.KEEP
    assert (
        m.evaluate_document(rec, (), now=real_past, policy=policy).recommended_action
        is m.MetabolismAction.DEMOTE_COLD_ARCHIVE
    )


def test_working_knowledge_compost_candidate_requires_completion_and_grace_period(m):
    policy = m.HalfLifePolicy(working_grace_period=timedelta(days=14))

    # In-progress working doc (completed_at is None) is NEVER composted by age alone.
    in_progress = make_record(
        m,
        knowledge_kind=m.KnowledgeKind.WORKING,
        last_verified_at=NOW - 120 * DAY,
        completed_at=None,
    )
    assert m.evaluate_document(in_progress, (), now=NOW, policy=policy).recommended_action is m.MetabolismAction.KEEP

    # Completed within grace period -> kept.
    within_grace = make_record(
        m,
        knowledge_kind=m.KnowledgeKind.WORKING,
        last_verified_at=NOW - 30 * DAY,
        completed_at=NOW - 14 * DAY,
    )
    assert m.evaluate_document(within_grace, (), now=NOW, policy=policy).recommended_action is m.MetabolismAction.KEEP

    # Completed and past grace period -> compost candidate.
    past_grace = make_record(
        m,
        knowledge_kind=m.KnowledgeKind.WORKING,
        last_verified_at=NOW - 30 * DAY,
        completed_at=NOW - 14 * DAY - timedelta(seconds=1),
    )
    proposal = m.evaluate_document(past_grace, (), now=NOW, policy=policy)
    assert proposal.recommended_action is m.MetabolismAction.COMPOST
    assert proposal.target_status is m.Room2Status.COMPOSTED
    assert proposal.requires_owner_approval is True
    assert proposal.applied is False
    assert proposal.reasons


def test_evaluate_document_rejects_naive_now_and_mismatched_signal_document(m):
    rec = make_record(m)
    with pytest.raises(ValueError):
        m.evaluate_document(rec, (), now=datetime(2027, 4, 15, 12, 0))

    other_doc_signal = make_signal(m, 1, document_id="doc-other")
    with pytest.raises(ValueError):
        m.evaluate_document(rec, (other_doc_signal,), now=NOW)


@pytest.mark.parametrize("status_name", ["QUARANTINE", "COLD_ARCHIVE", "COMPOSTED"])
def test_non_active_records_do_not_generate_duplicate_demotion_proposals(m, status_name):
    rec = make_record(
        m,
        status=getattr(m.Room2Status, status_name),
        last_verified_at=NOW - 90 * DAY,
    )
    sig = make_signal(m, 1, kind=m.SignalKind.EXPLICIT_CONTRADICTION, query_id=None)
    proposal = m.evaluate_document(rec, (sig,), now=NOW)
    assert proposal.recommended_action is m.MetabolismAction.KEEP
    assert proposal.target_status is None


# ---------------------------------------------------------------------------
# 3. Single Wrong-Answer Report Non-Demotion Invariant
# ---------------------------------------------------------------------------


def test_wrong_answer_signal_requires_non_empty_query_id(m):
    for bad_query_id in (None, "", "   "):
        with pytest.raises(ValidationError):
            make_signal(m, 1, kind=m.SignalKind.WRONG_ANSWER_REPORT, query_id=bad_query_id)


def test_single_wrong_answer_report_never_demotes_or_quarantines(m):
    fresh = make_record(m, knowledge_kind=m.KnowledgeKind.EPHEMERAL, last_verified_at=NOW - 2 * DAY)

    # 1 unverified wrong-answer report alone -> KEEP.
    one_report = (make_signal(m, 1, kind=m.SignalKind.WRONG_ANSWER_REPORT, query_id="q-1"),)
    assert m.evaluate_document(fresh, one_report, now=NOW).recommended_action is m.MetabolismAction.KEEP

    # 1 wrong-answer report + 1 corroborating signal -> still KEEP (needs >= 2 distinct queries).
    one_plus_drift = (
        make_signal(m, 1, kind=m.SignalKind.WRONG_ANSWER_REPORT, query_id="q-1"),
        make_signal(m, 2, kind=m.SignalKind.CODE_DRIFT, query_id=None),
    )
    assert m.evaluate_document(fresh, one_plus_drift, now=NOW).recommended_action is m.MetabolismAction.KEEP

    # 2 wrong-answer reports for the SAME query_id + corroborating signal -> still KEEP.
    same_query_twice = (
        make_signal(m, 1, kind=m.SignalKind.WRONG_ANSWER_REPORT, query_id="q-same"),
        make_signal(m, 2, kind=m.SignalKind.WRONG_ANSWER_REPORT, query_id="q-same"),
        make_signal(m, 3, kind=m.SignalKind.ABLATION_HARM, query_id=None),
    )
    assert m.evaluate_document(fresh, same_query_twice, now=NOW).recommended_action is m.MetabolismAction.KEEP

    # 2 distinct wrong-answer queries WITHOUT any corroborating signal -> still KEEP.
    two_without_corroboration = (
        make_signal(m, 1, kind=m.SignalKind.WRONG_ANSWER_REPORT, query_id="q-1"),
        make_signal(m, 2, kind=m.SignalKind.WRONG_ANSWER_REPORT, query_id="q-2"),
    )
    assert (
        m.evaluate_document(fresh, two_without_corroboration, now=NOW).recommended_action
        is m.MetabolismAction.KEEP
    )


@pytest.mark.parametrize("corroborator_name", ["CODE_DRIFT", "ABLATION_HARM", "STALE_UNVERIFIED"])
def test_two_distinct_wrong_answer_queries_plus_corroboration_triggers_quarantine_proposal(m, corroborator_name):
    fresh = make_record(m, knowledge_kind=m.KnowledgeKind.EPHEMERAL, last_verified_at=NOW - 2 * DAY)
    signals = (
        make_signal(m, 1, kind=m.SignalKind.WRONG_ANSWER_REPORT, query_id="q-101"),
        make_signal(m, 2, kind=m.SignalKind.WRONG_ANSWER_REPORT, query_id="q-202"),
        make_signal(m, 3, kind=getattr(m.SignalKind, corroborator_name), query_id=None),
    )
    proposal = m.evaluate_document(fresh, signals, now=NOW)
    assert proposal.recommended_action is m.MetabolismAction.DEMOTE_QUARANTINE
    assert proposal.target_status is m.Room2Status.QUARANTINE
    assert proposal.requires_owner_approval is True
    assert proposal.applied is False
    assert proposal.reasons


@pytest.mark.parametrize("override_name", ["EXPLICIT_CONTRADICTION", "EXPLICIT_SUPERSESSION"])
def test_explicit_contradiction_or_supersession_triggers_quarantine_proposal_without_two_reports(m, override_name):
    fresh = make_record(m, knowledge_kind=m.KnowledgeKind.WORKING, last_verified_at=NOW - DAY)
    signals = (make_signal(m, 1, kind=getattr(m.SignalKind, override_name), query_id=None),)
    proposal = m.evaluate_document(fresh, signals, now=NOW)
    assert proposal.recommended_action is m.MetabolismAction.DEMOTE_QUARANTINE
    assert proposal.target_status is m.Room2Status.QUARANTINE
    assert proposal.requires_owner_approval is True


# ---------------------------------------------------------------------------
# 4. ACL / Isolation Non-Expansion Invariant (Compost / Consolidate)
# ---------------------------------------------------------------------------


def test_compost_promotion_allows_equal_or_narrower_acl_within_same_isolation_boundary(m):
    s1 = make_access(m, owner_id="u-1", allowed_roles=("ops", "dev"), scope_labels=(("env", "prod"),))
    s2 = make_access(m, owner_id="u-2", allowed_roles=("dev", "ops", "dev"), scope_labels=(("env", "prod"),))
    assert s1.allowed_roles == ("dev", "ops")
    assert s2.allowed_roles == ("dev", "ops")

    # Equal ACL passes.
    exact = make_access(m, owner_id="u-1", allowed_roles=("dev", "ops"), scope_labels=(("env", "prod"),))
    assert m.validate_compost_access((s1, s2), exact) == exact

    # Narrower roles subset + stricter scope_labels passes (never expands visibility).
    narrower = make_access(
        m,
        owner_id="u-1",
        allowed_roles=("dev",),
        scope_labels=(("env", "prod"), ("region", "kr")),
    )
    assert m.validate_compost_access((s1, s2), narrower) == narrower


def test_compost_promotion_fails_closed_on_empty_sources(m):
    target = make_access(m)
    with pytest.raises(m.AclViolationError) as exc_info:
        m.validate_compost_access((), target)
    assert exc_info.value.reasons


@pytest.mark.parametrize(
    ("second_source_overrides", "target_overrides"),
    [
        # Mixing different tenants across sources
        ({"tenant_id": "tenant-beta"}, {}),
        # Mixing different workspaces across sources
        ({"workspace_id": "ws-other"}, {}),
        # Mixing different tiers across sources (GROUP + COMPANY, PERSONAL + GROUP)
        ({"tier": KnowledgeTier.COMPANY, "allowed_roles": ()}, {}),
        ({"tier": KnowledgeTier.PERSONAL, "allowed_roles": ()}, {}),
        # Mixing different allowed_roles across sources
        ({"allowed_roles": ("dev", "sec")}, {"allowed_roles": ("dev",)}),
        # Mixing different scope_labels across sources
        ({"scope_labels": (("env", "staging"),)}, {"scope_labels": (("env", "prod"),)}),
        ({"scope_labels": ()}, {"scope_labels": (("env", "prod"),)}),
        # Target expanding tenant or workspace
        ({}, {"tenant_id": "tenant-beta"}),
        ({}, {"workspace_id": "ws-other"}),
        # Target widening tier (GROUP -> COMPANY)
        ({}, {"tier": KnowledgeTier.COMPANY, "allowed_roles": ()}),
        # Target widening roles beyond source intersection
        ({}, {"allowed_roles": ("dev", "ops", "sec")}),
        ({}, {"allowed_roles": ("sec",)}),
        ({}, {"allowed_roles": ()}),
        # Target dropping or altering scope_labels (widens visibility)
        ({}, {"scope_labels": ()}),
        ({}, {"scope_labels": (("env", "staging"),)}),
    ],
)
def test_compost_promotion_rejects_any_acl_mixing_or_widening_fail_closed(
    m, second_source_overrides, target_overrides
):
    s1 = make_access(m)
    s2 = make_access(m, **second_source_overrides)
    target = make_access(m, **target_overrides)

    with pytest.raises(m.AclViolationError) as exc_info:
        m.validate_compost_access((s1, s2), target)
    assert exc_info.value.reasons


def test_personal_tier_compost_rejects_cross_owner_mixing_and_tier_escalation(m):
    p1 = make_access(m, tier=KnowledgeTier.PERSONAL, owner_id="alice", allowed_roles=(), scope_labels=())
    p2_other_owner = make_access(m, tier=KnowledgeTier.PERSONAL, owner_id="bob", allowed_roles=(), scope_labels=())
    p1_same = make_access(m, tier=KnowledgeTier.PERSONAL, owner_id="alice", allowed_roles=(), scope_labels=())

    # Same owner -> allowed.
    assert m.validate_compost_access((p1, p1_same), p1_same) == p1_same

    # Cross-owner mixing -> Fail-Closed.
    with pytest.raises(m.AclViolationError):
        m.validate_compost_access((p1, p2_other_owner), p1)

    # Target changing personal owner -> Fail-Closed.
    with pytest.raises(m.AclViolationError):
        m.validate_compost_access((p1, p1_same), p2_other_owner)

    # Target escalating PERSONAL -> GROUP or COMPANY -> Fail-Closed.
    for escalated in (
        make_access(m, tier=KnowledgeTier.GROUP, owner_id="alice", allowed_roles=("dev",), scope_labels=()),
        make_access(m, tier=KnowledgeTier.COMPANY, owner_id="alice", allowed_roles=(), scope_labels=()),
    ):
        with pytest.raises(m.AclViolationError):
            m.validate_compost_access((p1, p1_same), escalated)


def test_access_envelope_allows_matches_knowgate_rls_semantics(m):
    group_env = make_access(
        m,
        tenant_id="t1",
        workspace_id="w1",
        tier=KnowledgeTier.GROUP,
        owner_id="alice",
        allowed_roles=("dev",),
        scope_labels=(("env", "prod"),),
    )
    assert group_env.allows(
        Principal(user_id="bob", roles=["dev"], tenant_id="t1", workspace_id="w1", context={"env": "prod"})
    )
    assert not group_env.allows(
        Principal(user_id="bob", roles=["ops"], tenant_id="t1", workspace_id="w1", context={"env": "prod"})
    )
    assert not group_env.allows(
        Principal(user_id="bob", roles=["dev"], tenant_id="t1", workspace_id="w1", context={"env": "dev"})
    )
    assert not group_env.allows(
        Principal(user_id="bob", roles=["dev"], tenant_id="t2", workspace_id="w1", context={"env": "prod"})
    )


def test_compost_summary_enforces_one_to_two_lines_and_distinct_sources(m):
    env = make_access(m)
    ok_one = m.CompostSummary(
        summary_lines=("Use idempotency keys on payment retries.",),
        source_document_ids=("doc-1", "doc-2"),
        access=env,
    )
    assert len(ok_one.summary_lines) == 1

    ok_two = m.CompostSummary(
        summary_lines=("Line one lesson.", "Line two caveat."),
        source_document_ids=("doc-1", "doc-2"),
        access=env,
    )
    assert len(ok_two.summary_lines) == 2

    # 0 lines, >=3 lines, blank line, embedded newline, or duplicate sources -> ValidationError.
    for bad in (
        {"summary_lines": ()},
        {"summary_lines": ("l1", "l2", "l3")},
        {"summary_lines": ("   ",)},
        {"summary_lines": ("line1\nline2",)},
        {"source_document_ids": ()},
        {"source_document_ids": ("doc-1", "doc-1")},
    ):
        kwargs = {
            "summary_lines": ("Valid summary line.",),
            "source_document_ids": ("doc-1", "doc-2"),
            "access": env,
            **bad,
        }
        with pytest.raises(ValidationError):
            m.CompostSummary(**kwargs)


# ---------------------------------------------------------------------------
# 5. Batch Approval (Decision 3) & Rollback Rate Tracking
# ---------------------------------------------------------------------------


def _sample_actionable_proposal(m, proposal_id: str = "prop-1", tenant_id: str = "tenant-alpha"):
    return m.MetabolismProposal(
        proposal_id=proposal_id,
        tenant_id=tenant_id,
        document_id=f"doc-{proposal_id}",
        content_fingerprint=FP_A,
        current_status=m.Room2Status.ACTIVE,
        recommended_action=m.MetabolismAction.DEMOTE_COLD_ARCHIVE,
        target_status=m.Room2Status.COLD_ARCHIVE,
        reasons=("ephemeral_half_life_exceeded",),
    )


def test_batch_apply_succeeds_only_with_valid_owner_batch_approval(m):
    p1 = _sample_actionable_proposal(m, "prop-1")
    p2 = _sample_actionable_proposal(m, "prop-2")
    approval = make_batch_approval(m, proposal_ids=("prop-1", "prop-2"))

    decision = m.authorize_batch_apply(
        (p1, p2),
        approval,
        tenant_id="tenant-alpha",
        owner_id="owner-1",
        now=NOW,
    )
    assert decision.approval_id == "batch-appr-1"
    assert decision.authorized_proposal_ids == ("prop-1", "prop-2")
    assert decision.authorized_at == NOW
    assert decision.policy_version == m.POLICY_VERSION


def test_batch_apply_rejects_missing_forged_expired_consumed_or_mismatched_approval(m):
    p1 = _sample_actionable_proposal(m, "prop-1")
    p2 = _sample_actionable_proposal(m, "prop-2")

    # Missing approval or non-BatchApproval object -> rejected.
    for bad_approval in (None, "approved", True, {"approval_id": "x"}):
        with pytest.raises(m.MetabolismForbiddenTransition) as exc_info:
            m.authorize_batch_apply((p1,), bad_approval, tenant_id="tenant-alpha", owner_id="owner-1", now=NOW)
        assert exc_info.value.reasons

    # Wrong purpose cannot even construct a BatchApproval.
    with pytest.raises(ValidationError):
        make_batch_approval(m, purpose="improvement_approval")

    # Mismatched fields, expired, consumed, or unapproved proposal smuggling -> rejected.
    cases = [
        ((p1,), make_batch_approval(m, tenant_id="tenant-other"), "tenant-alpha", "owner-1", NOW),
        ((p1,), make_batch_approval(m, owner_id="owner-other"), "tenant-alpha", "owner-1", NOW),
        ((p1,), make_batch_approval(m, policy_version="metabolism.v0"), "tenant-alpha", "owner-1", NOW),
        ((p1,), make_batch_approval(m, expires_at=NOW), "tenant-alpha", "owner-1", NOW),
        ((p1,), make_batch_approval(m, consumed_at=NOW - timedelta(minutes=5)), "tenant-alpha", "owner-1", NOW),
        # p2 is smuggled alongside approved p1!
        ((p1, p2), make_batch_approval(m, proposal_ids=("prop-1",)), "tenant-alpha", "owner-1", NOW),
        # Proposal from another tenant smuggled into batch!
        (
            (_sample_actionable_proposal(m, "prop-1", tenant_id="tenant-other"),),
            make_batch_approval(m, proposal_ids=("prop-1",)),
            "tenant-alpha",
            "owner-1",
            NOW,
        ),
        # Empty proposals list!
        ((), make_batch_approval(m, proposal_ids=("prop-1",)), "tenant-alpha", "owner-1", NOW),
    ]
    for proposals, appr, tenant, owner, now_ts in cases:
        with pytest.raises(m.MetabolismForbiddenTransition) as exc_info:
            m.authorize_batch_apply(proposals, appr, tenant_id=tenant, owner_id=owner, now=now_ts)
        assert exc_info.value.reasons

    # Non-actionable KEEP proposal cannot be applied via batch approval.
    keep_prop = m.MetabolismProposal(
        proposal_id="prop-keep",
        tenant_id="tenant-alpha",
        document_id="doc-keep",
        content_fingerprint=FP_A,
        current_status=m.Room2Status.ACTIVE,
        recommended_action=m.MetabolismAction.KEEP,
        target_status=None,
        reasons=("within_half_life",),
    )
    with pytest.raises(m.MetabolismForbiddenTransition):
        m.authorize_batch_apply(
            (keep_prop,),
            make_batch_approval(m, proposal_ids=("prop-keep",)),
            tenant_id="tenant-alpha",
            owner_id="owner-1",
            now=NOW,
        )


def test_batch_approval_expiration_handles_dst_fall_back_accurately(m):
    p1 = _sample_actionable_proposal(m, "prop-1")
    approved = datetime(2026, 11, 1, 0, 30, tzinfo=NEW_YORK)  # EDT, 04:30 UTC
    expires = datetime(2026, 11, 1, 1, 45, tzinfo=NEW_YORK)  # EDT, 05:45 UTC
    appr = make_batch_approval(m, proposal_ids=("prop-1",), approved_at=approved, expires_at=expires)

    before = datetime(2026, 11, 1, 1, 15, fold=0, tzinfo=NEW_YORK)  # EDT, 05:15 UTC (still valid)
    after = datetime(2026, 11, 1, 1, 15, fold=1, tzinfo=NEW_YORK)  # EST, 06:15 UTC (expired)

    assert m.authorize_batch_apply((p1,), appr, tenant_id="tenant-alpha", owner_id="owner-1", now=before)
    with pytest.raises(m.MetabolismForbiddenTransition):
        m.authorize_batch_apply((p1,), appr, tenant_id="tenant-alpha", owner_id="owner-1", now=after)


def test_compute_rollback_rate_is_pure_and_accurate(m):
    empty = m.compute_rollback_rate(())
    assert empty.total_applied == 0
    assert empty.total_rolled_back == 0
    assert empty.rollback_rate == 0.0
    assert empty.batch_count == 0

    zero_applied = m.compute_rollback_rate((m.BatchOutcome(batch_id="b0", applied_count=0, rolled_back_count=0),))
    assert zero_applied.rollback_rate == 0.0
    assert zero_applied.batch_count == 1

    outcomes = (
        m.BatchOutcome(batch_id="b1", applied_count=10, rolled_back_count=1),
        m.BatchOutcome(batch_id="b2", applied_count=15, rolled_back_count=4),
        m.BatchOutcome(batch_id="b3", applied_count=25, rolled_back_count=0),
    )
    report = m.compute_rollback_rate(outcomes)
    assert report.total_applied == 50
    assert report.total_rolled_back == 5
    assert report.rollback_rate == pytest.approx(0.10)
    assert report.batch_count == 3

    # Invalid outcomes (rolled_back > applied or negative) are rejected even via model_copy.
    with pytest.raises(ValidationError):
        m.BatchOutcome(batch_id="bad", applied_count=3, rolled_back_count=4)
    with pytest.raises(ValidationError):
        m.BatchOutcome(batch_id="bad", applied_count=-1, rolled_back_count=0)

    corrupted = m.BatchOutcome(batch_id="b1", applied_count=5, rolled_back_count=1).model_copy(
        update={"rolled_back_count": 9}
    )
    with pytest.raises(ValidationError):
        m.compute_rollback_rate((corrupted,))


# ---------------------------------------------------------------------------
# 6. Incineration vs Immutable Ledger (Decision 4B) & Deterministic Rebuild
# ---------------------------------------------------------------------------


def test_incineration_rejected_before_30_day_grace_or_without_owner_approval(m):
    # Grace period not started -> rejected.
    no_grace = make_record(m, status=m.Room2Status.COLD_ARCHIVE, incineration_requested_at=None)
    with pytest.raises(m.MetabolismForbiddenTransition) as exc_info:
        m.authorize_incineration(no_grace, make_incineration_approval(m), owner_id="owner-1", now=NOW)
    assert exc_info.value.reasons

    # 1 second short of 30 days -> rejected.
    almost_30d = make_record(
        m,
        status=m.Room2Status.COLD_ARCHIVE,
        incineration_requested_at=NOW - 30 * DAY + timedelta(seconds=1),
        room3_status=m.Room3Status.GRACE_PENDING,
    )
    with pytest.raises(m.MetabolismForbiddenTransition) as exc_info:
        m.authorize_incineration(almost_30d, make_incineration_approval(m), owner_id="owner-1", now=NOW)
    assert exc_info.value.reasons

    # Full 30 days elapsed, but missing/mismatched/expired/consumed approval -> rejected.
    ready = make_record(
        m,
        status=m.Room2Status.COLD_ARCHIVE,
        incineration_requested_at=NOW - 30 * DAY,
        room3_status=m.Room3Status.GRACE_PENDING,
    )
    bad_approvals = [
        None,
        make_incineration_approval(m, owner_id="other-owner"),
        make_incineration_approval(m, tenant_id="tenant-other"),
        make_incineration_approval(m, document_id="doc-other"),
        make_incineration_approval(m, content_fingerprint=FP_B),
        make_incineration_approval(m, expires_at=NOW),
        make_incineration_approval(m, consumed_at=NOW - timedelta(minutes=1)),
    ]
    for appr in bad_approvals:
        with pytest.raises(m.MetabolismForbiddenTransition) as exc_info:
            m.authorize_incineration(ready, appr, owner_id="owner-1", now=NOW)
        assert exc_info.value.reasons


def test_incineration_30_day_grace_respects_utc_elapsed_time_across_dst(m):
    start = datetime(2027, 3, 1, 12, 0, tzinfo=NEW_YORK)
    wall_30d = datetime(2027, 3, 31, 12, 0, tzinfo=NEW_YORK)  # 29d 23h UTC due to spring-forward
    full_30d = wall_30d + timedelta(hours=1)

    rec = make_record(
        m,
        status=m.Room2Status.COLD_ARCHIVE,
        incineration_requested_at=start,
        room3_status=m.Room3Status.GRACE_PENDING,
    )
    appr = make_incineration_approval(
        m,
        approved_at=full_30d - timedelta(hours=2),
        expires_at=full_30d + DAY,
    )
    with pytest.raises(m.MetabolismForbiddenTransition):
        m.authorize_incineration(rec, appr, owner_id="owner-1", now=wall_30d)
    directive = m.authorize_incineration(rec, appr, owner_id="owner-1", now=full_30d)
    assert directive.delete_body is True
    assert directive.tombstone.incinerated_at == full_30d.astimezone(UTC)


def test_approved_incineration_outputs_delete_directive_and_bodyless_tombstone(m):
    ready = make_record(
        m,
        status=m.Room2Status.COLD_ARCHIVE,
        incineration_requested_at=NOW - 30 * DAY,
        room3_status=m.Room3Status.GRACE_PENDING,
    )
    appr = make_incineration_approval(m, reason="superseded wrong runbook")
    directive = m.authorize_incineration(ready, appr, owner_id="owner-1", now=NOW)

    assert directive.delete_body is True
    assert directive.document_id == "doc-1"
    assert directive.content_fingerprint == FP_A
    tomb = directive.tombstone
    assert tomb.document_id == "doc-1"
    assert tomb.content_fingerprint == FP_A
    assert tomb.reason == "superseded wrong runbook"
    assert tomb.incinerated_at == NOW
    assert tomb.approval_id == "incin-appr-1"

    # Tombstone must never hold raw content / body / title.
    for forbidden in ("raw_content", "body", "content", "title"):
        assert not hasattr(tomb, forbidden)
        with pytest.raises(ValidationError):
            m.IncinerationTombstone(
                document_id="doc-1",
                content_fingerprint=FP_A,
                reason="wrong",
                incinerated_at=NOW,
                approval_id="incin-appr-1",
                **{forbidden: "secret body"},
            )


def test_rebuild_room2_state_excludes_tombstoned_fingerprints_and_is_100_percent_deterministic(m):
    env = make_access(m)
    events = (
        make_event(
            m,
            1,
            m.LedgerEventKind.RECORDED,
            document_id="doc-1",
            content_fingerprint=FP_A,
            knowledge_kind=m.KnowledgeKind.EPHEMERAL,
            access=env,
        ),
        make_event(
            m,
            2,
            m.LedgerEventKind.RECORDED,
            document_id="doc-2",
            content_fingerprint=FP_B,
            knowledge_kind=m.KnowledgeKind.WORKING,
            access=env,
        ),
        make_event(
            m,
            3,
            m.LedgerEventKind.RECORDED,
            document_id="doc-3",
            content_fingerprint=FP_C,
            knowledge_kind=m.KnowledgeKind.EVERGREEN,
            access=env,
        ),
        make_event(
            m,
            4,
            m.LedgerEventKind.REVERIFIED,
            document_id="doc-3",
            content_fingerprint=FP_C,
            knowledge_kind=m.KnowledgeKind.EVERGREEN,
            access=env,
            occurred_at=NOW - 2 * DAY,
        ),
        make_event(
            m,
            5,
            m.LedgerEventKind.STATUS_CHANGED,
            document_id="doc-1",
            content_fingerprint=FP_A,
            target_status=m.Room2Status.QUARANTINE,
            approval_id="batch-appr-1",
            reason="two wrong reports + drift",
        ),
        make_event(
            m,
            6,
            m.LedgerEventKind.INCINERATION_REQUESTED,
            document_id="doc-1",
            content_fingerprint=FP_A,
            occurred_at=NOW - 31 * DAY,
            reason="scheduled for incineration",
        ),
        make_event(
            m,
            7,
            m.LedgerEventKind.INCINERATED,
            document_id="doc-1",
            content_fingerprint=FP_A,
            body_ref=None,
            occurred_at=NOW - DAY,
            approval_id="incin-appr-1",
            reason="confirmed hallucination",
        ),
        # Re-ingestion attempt of the exact same incinerated fingerprint under a NEW document_id!
        make_event(
            m,
            8,
            m.LedgerEventKind.RECORDED,
            document_id="doc-1-reupload",
            content_fingerprint=FP_A,
            occurred_at=NOW,
        ),
        # Compost promotion: doc-2 -> doc-summary
        make_event(
            m,
            9,
            m.LedgerEventKind.COMPOST_PROMOTED,
            document_id="doc-summary",
            content_fingerprint=FP_SUMMARY,
            knowledge_kind=m.KnowledgeKind.EVERGREEN,
            access=env,
            occurred_at=NOW,
            source_document_ids=("doc-2",),
            approval_id="batch-appr-2",
            reason="composted completed working note",
        ),
    )

    first = m.rebuild_room2_state(events)
    second = m.rebuild_room2_state(events)
    shuffled = m.rebuild_room2_state(tuple(reversed(events)))

    # 100% deterministic identical projection across repeated and reordered replays.
    assert first == second == shuffled
    assert first.model_dump_json() == second.model_dump_json() == shuffled.model_dump_json()

    # Incinerated fingerprint (both doc-1 and re-uploaded doc-1-reupload) MUST be excluded from Room 2.
    by_id = {rec.document_id: rec for rec in first.records}
    assert "doc-1" not in by_id
    assert "doc-1-reupload" not in by_id
    assert FP_A in first.incinerated_fingerprints
    assert len(first.tombstones) == 1
    assert first.tombstones[0].content_fingerprint == FP_A
    assert first.tombstones[0].reason == "confirmed hallucination"

    # Surviving documents reflect exact Room 2 states.
    assert by_id["doc-2"].status is m.Room2Status.COMPOSTED
    assert by_id["doc-3"].status is m.Room2Status.ACTIVE
    assert by_id["doc-3"].last_verified_at == NOW - 2 * DAY
    assert by_id["doc-summary"].status is m.Room2Status.ACTIVE
    assert by_id["doc-summary"].content_fingerprint == FP_SUMMARY


def test_rebuild_room2_state_handles_empty_stream_and_rejects_duplicate_sequences(m):
    empty = m.rebuild_room2_state(())
    assert empty.records == ()
    assert empty.tombstones == ()
    assert empty.incinerated_fingerprints == frozenset()

    dup = (
        make_event(m, 1, m.LedgerEventKind.RECORDED, event_id="e1", document_id="doc-1"),
        make_event(m, 1, m.LedgerEventKind.RECORDED, event_id="e2", document_id="doc-2"),
    )
    with pytest.raises(ValueError):
        m.rebuild_room2_state(dup)


# ---------------------------------------------------------------------------
# 7. Core Zero-Dependency Boundary (AST) & Public Repo Hygiene
# ---------------------------------------------------------------------------


ALLOWED_CORE_THIRD_PARTY = frozenset({"pydantic"})
FORBIDDEN_TOP_LEVEL_PACKAGES = frozenset(
    {
        "psycopg",
        "psycopg_pool",
        "sqlalchemy",
        "sqlite3",
        "asyncpg",
        "fastapi",
        "uvicorn",
        "starlette",
        "httpx",
        "requests",
        "aiohttp",
        "jwt",
        "webauthn",
        "pywebpush",
        "pdfplumber",
        "markdown_it",
        "google",
        "openai",
        "anthropic",
        "boto3",
        "redis",
        "yaml",
        "pydantic_settings",
    }
)
FORBIDDEN_KNOWGATE_PREFIXES = (
    "knowgate.ops",
    "knowgate.adapters",
    "knowgate.api",
    "knowgate.improve",
    "knowgate.tasks",
    "knowgate.approvals",
    "knowgate.status",
    "knowgate.skills",
    "knowgate.auth",
    "knowgate.mcp",
    "knowgate.services",
    "knowgate.config",
    "knowgate.cli",
    "knowgate.metabolism",
    "knowgate.wiki",
    "knowgate.live_tools",
    "knowgate.integrations",
    "knowgate.eval",
    "knowgate.demo",
    "knowgate.security",
)


def _extract_imported_modules(tree: ast.AST) -> set[str]:
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                if node.level > 1:
                    imported.add(f"<relative-parent-level-{node.level}>")
                elif node.module:
                    imported.add(f"knowgate.domain.{node.module}")
            elif node.module:
                imported.add(node.module)
        elif isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                func_name = node.func.attr
            if func_name in {"import_module", "__import__"}:
                if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    imported.add(node.args[0].value)
                else:
                    imported.add("<dynamic-import>")
    return imported


def test_core_module_ast_has_zero_non_core_or_external_dependencies():
    assert MODULE_PATH.is_file(), f"Missing target core module: {MODULE_PATH}"
    source = MODULE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(MODULE_PATH))
    imported = _extract_imported_modules(tree)

    violations: list[str] = []
    for mod in sorted(imported):
        if mod.startswith("<"):
            violations.append(f"disallowed relative/dynamic import: {mod}")
            continue
        top = mod.partition(".")[0]
        if top in FORBIDDEN_TOP_LEVEL_PACKAGES:
            violations.append(f"forbidden external package: {mod}")
        elif top == "knowgate":
            if any(mod == prefix or mod.startswith(prefix + ".") for prefix in FORBIDDEN_KNOWGATE_PREFIXES):
                violations.append(f"forbidden non-core knowgate import: {mod}")
            elif not (mod == "knowgate.domain" or mod.startswith("knowgate.domain.")):
                violations.append(f"core domain module must import only knowgate.domain.*: {mod}")
        elif top not in sys.stdlib_module_names and top not in ALLOWED_CORE_THIRD_PARTY:
            violations.append(f"unexpected third-party package in core: {mod}")

    assert violations == [], f"Core boundary violations in {MODULE_PATH.name}: {violations}"


def test_metabolism_module_is_registered_in_core_block_of_blocks_toml():
    assert BLOCKS_TOML_PATH.is_file()
    data = tomllib.loads(BLOCKS_TOML_PATH.read_text(encoding="utf-8"))
    core_block = data["blocks"]["core"]
    assert core_block["layer"] == "core"
    assert "knowgate.domain.metabolism" in core_block["modules"]


def test_metabolism_module_and_contract_tests_pass_hygiene_checks():
    assert MODULE_PATH.is_file(), f"Missing target core module: {MODULE_PATH}"
    local_home_re = re.compile(r"(?:/Users" + r"/|/home" + r"/|[A-Za-z]:\\\\Users\\\\)")
    email_re = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

    for target in (MODULE_PATH, Path(__file__)):
        text = target.read_text(encoding="utf-8")
        assert not has_any_secret_in_full(text), f"secret pattern detected in {target.name}"
        assert not local_home_re.search(text), f"local filesystem path detected in {target.name}"
        assert not email_re.search(text), f"email address detected in {target.name}"
