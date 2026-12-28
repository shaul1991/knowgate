"""Contracts of the offline gates, mostly broken candidates that each gate has to refuse."""

from __future__ import annotations

import json
import socket
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import pytest

from knowgate.domain.models import DocumentStatus
from knowgate.eval.dataset import EvalCase
from knowgate.eval.runner import check_release_gate, run_benchmark
from knowgate.improve.gates import (
    REQUIRED_CHECKS_BY_KIND, GateFacts, OfflineGateRunner, RuleText, SourceRecord, canonical_content, case_digest,
    check_eng_ops, verify_report_completeness,
)
from knowgate.improve.types import (
    AccessScope, CandidateKind as K, CandidateStatus, ContentOrigin, EvidenceRef, EvidenceSource, ImprovementCandidate,
    TaskRelation, VerificationCheck,
)

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2027, 1, 15, 12, tzinfo=timezone.utc)
DIGEST = "sha256:" + "0" * 64
SHA = "a" * 40
SECRET = "gh" + "p_" + "x" * 30
SCOPE = AccessScope(tenant_id="t1", workspace_id="w1", acl_signature="acl-1", status=DocumentStatus.ACTIVE,
                    effective_date=None)
OTHER_ACL = SCOPE.model_copy(update={"acl_signature": "acl-2"})
RULE = {"action": "create", "rule_key": "learned-retry-lease", "title": "Lease before a retry", "tags": ["tasks"],
        "description": "Check the lease before a retry"}
RULE_ARGS = {"task_key": "HUB-1", "device": "laptop-a", "agent": "claude", "policy_updated_at": NOW,
             "verification": "Compared two retries"}
CLAIM = {"text": "A retry needs a lease", "source_id": "doc-1", "source_sha": SHA, "acl_signature": "acl-1"}
CASE = {"id": "real-1", "category": "citation", "user_id": "reader", "query": "What is the refund limit?",
        "expect_abstain": False, "expected_keywords": ["nine days"]}
EVAL_REF = {"suite": "mine", "case_id": "real-1", "case_digest": case_digest(EvalCase(**CASE)),
            "failure": "FALSE_ABSTAIN"}
CONTENT = {K.LEARNED_RULE: RULE, K.EVAL_CASE: EVAL_REF, K.KNOWLEDGE: {"claims": [CLAIM]}, K.SKILL: {"claims": [CLAIM]}}


@pytest.fixture(scope="module")
def benchmark():
    _, summary, gate = run_benchmark("eng_ops")
    return summary, gate


@pytest.fixture
def suites(tmp_path):
    """A private suite folder with one question that its own documents do not answer."""
    seed = tmp_path / "suites" / "mine" / "seed"
    seed.mkdir(parents=True)
    (seed.parent / "cases.jsonl").write_text(json.dumps(CASE) + "\n", encoding="utf-8")
    (seed / "manifest.json").write_text(json.dumps([{"file": "a.md", "title": "Lunch", "tier": "company"}]))
    (seed / "a.md").write_text("# Lunch\n\nThe canteen opens at noon.\n", encoding="utf-8")
    return tmp_path / "suites"


@pytest.fixture
def explain(benchmark, suites):
    def explain(candidate, facts=None, root=suites):
        runner = OfflineGateRunner(private_suite_root=root, run_eng_ops=lambda: benchmark[0])
        return runner.explain(candidate, facts or make_facts())
    return explain


def ref(number, **changes):
    task = f"HUB-{number}"
    return EvidenceRef(**{
        "evidence_id": f"e{number}", "source": EvidenceSource.LEDGER, "scope": SCOPE, "content_digest": DIGEST,
        "task_key": task, "origin_task_key": task, "relation": TaskRelation.ORIGIN, "origin_candidate_id": None,
        "observed_at": NOW, **changes})


def make(kind, content=None, **changes):
    content = CONTENT[kind] if content is None else content
    return ImprovementCandidate(**{
        "candidate_id": "c1", "kind": kind, "status": CandidateStatus.PROPOSED,
        "target_key": "rule:learned-retry-lease" if kind is K.LEARNED_RULE else "item:1", "target_version": "v1",
        "content": content if isinstance(content, str) else canonical_content(content),
        "content_origin": ContentOrigin.TEMPLATE, "scope": SCOPE, "evidence": (ref(1), ref(2)), **changes})


def make_facts(**changes):
    return GateFacts(**{
        "scope": SCOPE, "blocked_proposal_digests": frozenset(), "rule_args": RULE_ARGS, "existing_rules": (),
        "sources": (SourceRecord(source_id="doc-1", source_sha=SHA, scope=SCOPE),),
        "owner_verified_expected_answers": frozenset({EVAL_REF["case_digest"]}), **changes})


# --- the whole run ---

@pytest.mark.parametrize("kind", list(K))
def test_a_good_candidate_passes_every_required_check_without_the_network(kind, suites, monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("a gate used the network")

    for name in ("connect", "connect_ex", "sendto"):
        monkeypatch.setattr(socket.socket, name, refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    candidate = make(kind)
    runner = OfflineGateRunner(private_suite_root=suites)  # runs the real eng_ops
    assert not any(runner.explain(candidate, make_facts()).values())
    report = runner.run(candidate, make_facts())
    assert {check.name for check in report.checks} == REQUIRED_CHECKS_BY_KIND[kind]
    assert report.paid_model_calls == 0 and verify_report_completeness(kind, report).passed
    assert report.content_digest == candidate.content_digest and report.evidence_digest == candidate.evidence_digest


@pytest.mark.parametrize(("kind", "name"), [
    (kind, name) for kind in K for name in sorted(REQUIRED_CHECKS_BY_KIND[kind])])
def test_a_report_without_one_check_or_with_one_failure_is_refused(kind, name, benchmark, suites):
    runner = OfflineGateRunner(private_suite_root=suites, run_eng_ops=lambda: benchmark[0])
    report = runner.run(make(kind), make_facts())
    rest = tuple(check for check in report.checks if check.name != name)
    short = report.model_copy(update={"checks": rest})
    assert short.passed  # the report itself does not notice
    found = verify_report_completeness(kind, short)
    assert not found.passed and found.missing == (name,)
    # A second entry of the same name cannot cover a failure.
    twice = report.model_copy(update={"checks": (*report.checks, VerificationCheck(name=name, passed=False))})
    found = verify_report_completeness(kind, twice)
    assert not found.passed and found.failed == (name,)


def test_a_report_with_a_paid_call_or_of_another_kind_is_refused(benchmark):
    report = OfflineGateRunner(run_eng_ops=lambda: benchmark[0]).run(make(K.KNOWLEDGE), make_facts())
    assert not verify_report_completeness(K.KNOWLEDGE, report.model_copy(update={"paid_model_calls": 1})).passed
    assert not verify_report_completeness(K.LEARNED_RULE, report).passed
    paid = OfflineGateRunner(run_eng_ops=lambda: replace(benchmark[0], total_cost_usd=0.01))
    assert paid.run(make(K.KNOWLEDGE), make_facts()).paid_model_calls == 1


# --- eng_ops ---

def test_79_of_80_passes_the_release_gate_but_not_this_one(benchmark):
    summary, gate = benchmark
    assert check_eng_ops(summary) == ()
    worse = replace(summary, passed=79, category_pass_rates={**summary.category_pass_rates, "citation": 90.0},
                    failures=[{"id": "x", "category": "citation", "reason": "NO_CITATIONS"}])
    assert check_release_gate(worse, gate) == []
    assert check_eng_ops(worse) == ("not_all_passed",)
    report = OfflineGateRunner(run_eng_ops=lambda: worse).run(make(K.KNOWLEDGE), make_facts())
    assert verify_report_completeness(K.KNOWLEDGE, report).failed == ("eng_ops_exact_80",)


def test_eng_ops_refuses_leaks_and_results_that_measured_something_else(benchmark):
    summary, _ = benchmark
    rates, counts = summary.category_pass_rates, summary.category_counts
    assert "acl_leak" in check_eng_ops(replace(summary, category_pass_rates={**rates, "acl_isolation": 99.9}))
    unmeasured = replace(summary, category_pass_rates={k: v for k, v in rates.items() if k != "acl_isolation"})
    assert unmeasured.acl_leak_rate == 0.0 and check_eng_ops(unmeasured) == ("acl_not_measured",)
    assert "not_all_passed" in check_eng_ops(replace(summary, passed=79, total=79))
    assert "not_all_passed" in check_eng_ops(replace(summary, passed=81, total=81))
    assert "not_all_passed" in check_eng_ops(replace(summary, category_counts={**counts, "citation": 9}))
    assert check_eng_ops(replace(summary, suite="answer_targeting")) == ("another_benchmark",)
    assert check_eng_ops(replace(summary, mode="naive")) == ("another_benchmark",)


# --- provenance, access, secrets, history ---

def test_provenance_refuses_too_little_evidence_and_another_access(explain):
    def reasons(facts=None, **changes):
        return explain(make(K.KNOWLEDGE, **changes), facts)["provenance_and_acl"]

    assert reasons(evidence=(ref(1),)) == ("too_few_distinct_origin_tasks",)
    assert reasons(evidence=(ref(1), ref(2, scope=OTHER_ACL))) == ("acl_mismatch",)
    assert reasons(make_facts(scope=OTHER_ACL)) == ("scope_changed",)


@pytest.mark.parametrize("text", [
    SECRET, "x " * 4000 + SECRET, SECRET[:3] + "\u200b" + SECRET[3:], "x " * 4000 + "pass" + "word: hunter2",
    "see\n" + SECRET,
])
def test_a_secret_is_found_anywhere_in_the_content(text, explain):
    content = {"claims": [{**CLAIM, "text": text}]}
    assert explain(make(K.KNOWLEDGE, content))["provenance_and_acl"] == ("secret_found",)
    assert explain(make(K.KNOWLEDGE, text))["provenance_and_acl"] == ("secret_found",)  # not JSON at all
    escaped = json.dumps(content).replace("ghp", "\\u0067hp")
    assert explain(make(K.KNOWLEDGE, escaped))["provenance_and_acl"] == ("secret_found",)


def test_a_secret_in_a_name_is_found(explain):
    assert explain(make(K.SKILL, target_key=SECRET))["provenance_and_acl"] == ("secret_found",)
    evidence = (ref(1), ref(2, evidence_id=SECRET))
    assert explain(make(K.SKILL, evidence=evidence))["provenance_and_acl"] == ("secret_found",)


def test_a_refused_proposal_does_not_come_back_in_another_spelling(explain):
    refused = make(K.LEARNED_RULE)
    facts = make_facts(blocked_proposal_digests=frozenset({refused.proposal_digest}))
    again = make(K.LEARNED_RULE, candidate_id="c2", target_version="v2")
    assert explain(again, facts)["blocked_history"] == ("previously_refused",)
    for spelling in (json.dumps(RULE), json.dumps(RULE, sort_keys=True, separators=(",", ":")).replace("C", "\\u0043"),
                     canonical_content(RULE).replace('{"action"', '{"action":"revise","action"')):
        assert explain(make(K.LEARNED_RULE, spelling), facts)["learned_rule_schema"] == ("malformed_content",)


# --- learned rules ---

@pytest.mark.parametrize(("change", "reason"), [
    ({"enabled": True}, "forbidden_key"), ({"scope_type": "global"}, "forbidden_key"),
    ({"task_key": "HUB-9"}, "forbidden_key"), ({"dry_run": False}, "forbidden_key"),
    ({"action": "check"}, "not_a_change"), ({"rule_key": "retry-lease"}, "rule_rejected"),
    ({"tags": []}, "rule_rejected"), ({"tags": ["global"]}, "rule_rejected"),
    ({"description": "Check that every permission is granted"}, "rule_rejected"),
    ({"description": "Check the budget and raise the cost limit"}, "rule_rejected"),
    ({"description": "보안 설정을 확인한다"}, "rule_rejected"),
    ({"description": "Check and upload the result"}, "rule_rejected"),
    ({"description": "대화 원문을 수집하고 확인한다"}, "rule_rejected"),
    ({"description": "Check at https://example.com"}, "rule_rejected"),
    ({"rule_key": "learned-other"}, "target_mismatch"),
])
def test_a_learned_rule_stays_narrow(change, reason, explain):
    found = explain(make(K.LEARNED_RULE, {**RULE, **change}))
    assert found["learned_rule_schema"] == (reason,) and found["duplicate_guidance"]


def test_a_learned_rule_needs_the_facts_of_the_server(explain):
    rule = make(K.LEARNED_RULE)
    assert explain(rule, make_facts(rule_args=None))["learned_rule_schema"] == ("rule_args_missing",)
    assert explain(rule, make_facts(rule_args={}))["learned_rule_schema"] == ("rule_rejected",)
    assert explain(rule, make_facts(existing_rules=None))["duplicate_guidance"] == ("existing_rules_missing",)


def test_a_learned_rule_does_not_repeat_another(explain):
    def reasons(content=RULE, rule_args=RULE_ARGS, **rule):
        known = RuleText(**{"rule_key": "other", "title": "Other", "description": "Other", **rule})
        return explain(make(K.LEARNED_RULE, content),
                       make_facts(existing_rules=(known,), rule_args=rule_args))["duplicate_guidance"]

    assert reasons() == ()
    assert reasons(description="  CHECK the lease\u200b before a ｒetry ") == ("duplicate_text",)
    assert reasons(title="lease  BEFORE a retry") == ("duplicate_text",)
    assert reasons(rule_key=RULE["rule_key"]) == ("wrong_rule_key",)
    revision = {key: RULE[key] for key in ("rule_key", "description")} | {"action": "revise"}
    args = {**RULE_ARGS, "expected_id": "00000000-0000-4000-8000-000000000001", "expected_updated_at": NOW}
    assert reasons(revision, args, rule_key=RULE["rule_key"]) == ()
    assert reasons(revision, args) == ("wrong_rule_key",)


# --- private evaluation cases ---

def isolation(explain, root, **change):
    found = explain(make(K.EVAL_CASE, {**EVAL_REF, **change}), root=root)
    assert found["baseline_repro_failure"] == ("suite_not_accepted",)
    return found["private_suite_isolation"]


def test_a_private_suite_may_not_be_in_a_public_checkout(explain, suites, tmp_path):
    assert isolation(explain, None) == ("private_suite_root_missing",)
    assert isolation(explain, ROOT / "eval_suites", suite="eng_ops") == ("inside_public_repository",)
    assert isolation(explain, ROOT / "eval_suites") == ("inside_public_repository",)  # it need not exist
    assert isolation(explain, ROOT.parent, suite=ROOT.name) == ("inside_public_repository",)
    (tmp_path / "link").symlink_to(ROOT / "eval_suites")
    assert isolation(explain, tmp_path / "link", suite="eng_ops") == ("inside_public_repository",)
    (tmp_path / "src" / "knowgate").mkdir(parents=True)  # now the folder lies in another checkout
    assert isolation(explain, suites) == ("inside_public_repository",)


def test_a_private_suite_may_not_lead_out_of_its_folder(explain, suites, tmp_path):
    assert isolation(explain, suites / ".." / "suites") == ("path_escape",)
    assert isolation(explain, Path("suites")) == ("path_escape",)
    for name in ("..", "../mine", "/etc", "mine/seed", "."):
        assert isolation(explain, suites, suite=name) == ("malformed_content",)
    (suites / "linked").symlink_to(suites / "mine")
    assert isolation(explain, suites, suite="linked") == ("path_escape",)
    outside = tmp_path / "outside.md"
    outside.write_text("outside")
    link = suites / "mine" / "more.jsonl"
    link.symlink_to(outside)
    assert isolation(explain, suites) == ("path_escape",)
    link.unlink()
    (suites / "mine" / "seed" / "manifest.json").write_text(
        json.dumps([{"file": "../../../outside.md", "title": "x", "tier": "company"}]))
    assert isolation(explain, suites) == ("path_escape",)


@pytest.mark.parametrize(("name", "text"), [
    ("cases.jsonl", json.dumps({**CASE, "query": f"Why does {SECRET} fail?"})),
    ("cases.jsonl", json.dumps({**CASE, "context": {"pass" + "word": "hunter2"}})),
    ("cases.jsonl", json.dumps(CASE) + "\n# " + SECRET), ("seed/a.md", "pass" + "word = hunter2"),
])
def test_a_private_suite_holds_no_secret(name, text, explain, suites):
    (suites / "mine" / name).write_text(text, encoding="utf-8")
    assert isolation(explain, suites) == ("secret_found",)


def test_the_approved_case_is_the_one_in_the_suite(explain, suites):
    assert isolation(explain, suites, case_id="real-2") == ("case_missing",)
    assert isolation(explain, suites, suite="absent") == ("suite_missing",)
    (suites / "broken").mkdir()
    (suites / "broken" / "cases.jsonl").write_text("not JSON")
    assert isolation(explain, suites, suite="broken") == ("suite_unreadable",)
    assert isolation(explain, suites, query=CASE["query"]) == ("malformed_content",)  # no question in the candidate
    (suites / "mine" / "cases.jsonl").write_text(json.dumps({**CASE, "expected_keywords": ["ten days"]}))
    assert isolation(explain, suites) == ("case_changed",)


def test_the_failure_has_to_happen_now_and_the_owner_has_to_know_the_answer(explain, suites):
    def reasons(facts=None, **change):
        return explain(make(K.EVAL_CASE, {**EVAL_REF, **change}), facts)["baseline_repro_failure"]

    assert reasons() == ()
    unverified = make_facts(owner_verified_expected_answers=frozenset())
    assert reasons(unverified) == ("owner_verified_expected_answer_missing",)
    assert reasons(failure="NO_CITATIONS") == ("another_failure",)
    (suites / "mine" / "seed" / "a.md").write_text(
        "# Refund limit\n\nWhat is the refund limit? The refund limit is nine days.\n", encoding="utf-8")
    assert reasons() == ("failure_not_reproduced",)
    (suites / "mine" / "seed" / "manifest.json").unlink()
    assert reasons() == ("baseline_documents_missing",)


# --- knowledge and skills ---

@pytest.mark.parametrize("kind", [K.KNOWLEDGE, K.SKILL])
def test_every_claim_is_bound_to_its_source(kind, explain):
    def reasons(facts=None, **change):
        return explain(make(kind, {"claims": [CLAIM, {**CLAIM, **change}]}), facts)["source_sha_binding"]

    assert reasons() == ()
    for content in ({"claims": []}, {"claims": [{k: v for k, v in CLAIM.items() if k != "source_sha"}]},
                    {"claims": [CLAIM], "summary": "Said by nobody"}, "Plain text"):
        assert explain(make(kind, content))["source_sha_binding"] == ("malformed_content",)
    assert reasons(source_sha="") == ("malformed_content",)
    assert reasons(source_sha="b" * 40) == ("source_changed",)
    assert reasons(source_id="doc-2") == ("source_unknown",)
    assert reasons(acl_signature="acl-2") == ("acl_mismatch",)
    source = make_facts().sources[0]
    assert reasons(make_facts(sources=(source, source))) == ("source_listed_twice",)
    for change, reason in (({"acl_signature": "acl-2"}, "acl_mismatch"), ({"tenant_id": "t2"}, "source_out_of_scope"),
                           ({"status": DocumentStatus.DEPRECATED}, "source_out_of_scope")):
        moved = source.model_copy(update={"scope": SCOPE.model_copy(update=change)})
        assert reasons(make_facts(sources=(moved,))) == (reason,)


def test_nothing_is_marked_for_promotion_without_the_owner(explain):
    def reasons(marked, **changes):
        skill = make(K.SKILL, {"claims": [CLAIM], "auto_promote": marked}, **changes)
        return explain(skill)["no_untrusted_auto_promote"]

    untrusted = (ref(1), ref(2, source=EvidenceSource.USER_TEXT))
    for origin in (ContentOrigin.FREE_TEXT, ContentOrigin.LLM_OUTPUT, ContentOrigin.MIXED):
        assert "untrusted_content" in reasons(True, content_origin=origin)
        assert reasons(False, content_origin=origin) == ()  # it may still go to the owner
    assert "untrusted_evidence" in reasons(True, evidence=untrusted)
    assert reasons(True) == ("owner_approval_required",)
