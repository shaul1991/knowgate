"""Cases of `knowgate.metabolism.ablation` next to its frozen contract tests: suites that reach a public checkout by
another spelling, documents that would look harmless for a wrong reason, and private text that must not leave a run."""

from __future__ import annotations

import inspect
import json
from uuid import uuid4

import pytest
from pydantic import ValidationError
from test_wave6_pr5_ablation_contract import (
    NOW,
    ROOT,
    FailOnTouchAdapter,
    FailOnTouchRepo,
    SpyKnowledgeRepository,
    _make_case_dict,
    _make_injected_chunk,
    _seed_corpus,
    _write_suite_jsonl,
)

from knowgate.domain.models import Principal, SearchFilters
from knowgate.domain.ports import KnowledgeRepositoryPort
from knowgate.metabolism import ablation
from knowgate.resources import EVAL_SUITES_DIR_VAR

FAILOVER = _make_case_dict(
    case_id="failover", query="What is the primary database failover procedure and code?",
    expected_keywords=["failover-code-7712"])
WIFI = _make_case_dict(
    case_id="wifi", query="What is the guest wifi SSID?", expected_keywords=["guest-corp-wifi"])
PAYMENT = _make_case_dict(
    case_id="payment", query="What is the payment retry policy?", expected_keywords=["retry-token-9001"],
    forbidden_keywords=["legacy-bad-value"])


@pytest.fixture
def corpus():
    return _seed_corpus()


@pytest.fixture
def evaluate(tmp_path):
    def run(repo, target, *cases, workspace_id="ws-core", now=NOW):
        suite = _write_suite_jsonl(tmp_path / "suite.jsonl", cases)
        return ablation.AblationRunner(repo, mode="observe").evaluate_document(
            tenant_id="tenant-alpha", workspace_id=workspace_id, target_document_id=target, suite_path=suite,
            repo_root=ROOT, now=now)
    return run


# --- the path of the suite ---------------------------------------------------


def test_a_directory_link_into_the_repository_is_refused(tmp_path):
    repo = tmp_path / "repo"
    (repo / "notes").mkdir(parents=True)
    _write_suite_jsonl(repo / "notes" / "suite.jsonl", [WIFI])
    (tmp_path / "link").symlink_to(repo / "notes", target_is_directory=True)
    for path in (tmp_path / "link" / "suite.jsonl", tmp_path / "link" / "not_there.jsonl"):
        with pytest.raises(ablation.PublicSuitePathError):
            ablation.load_private_ablation_suite(path, repo_root=repo)


def test_a_repository_spelled_in_another_case_is_refused(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    if not (tmp_path / "REPO").exists():
        pytest.skip("this file system distinguishes case")
    with pytest.raises(ablation.PublicSuitePathError):
        ablation.validate_private_suite_path(tmp_path / "REPO" / "suite.jsonl", repo_root=repo)


@pytest.mark.parametrize("repo_root", [None, "elsewhere"])
def test_another_checkout_is_refused_whatever_root_is_given(tmp_path, repo_root):
    other = tmp_path / "worktree"
    (other / "src" / "knowgate").mkdir(parents=True)
    with pytest.raises(ablation.PublicSuitePathError):
        ablation.validate_private_suite_path(
            other / "suite.jsonl", repo_root=repo_root and tmp_path / repo_root)


def test_the_configured_evaluation_suites_are_refused(tmp_path, monkeypatch):
    monkeypatch.setenv(EVAL_SUITES_DIR_VAR, str(tmp_path / "suites"))
    (tmp_path / "suites").mkdir()
    with pytest.raises(ablation.PublicSuitePathError):
        ablation.validate_private_suite_path(tmp_path / "suites" / "suite.jsonl")


def test_a_directory_whose_name_only_starts_like_the_repository_is_outside(tmp_path):
    (tmp_path / "repo").mkdir()
    suite = _write_suite_jsonl(tmp_path / "repo-private" / "suite.jsonl", [WIFI])
    assert ablation.validate_private_suite_path(suite, repo_root=tmp_path / "repo") == suite.resolve()


@pytest.mark.parametrize("change", [{"query": "  "}, {"surprise": 1}, {"expect_abstain": "yes"}])
def test_a_malformed_question_is_refused_without_printing_it(tmp_path, change):
    suite = _write_suite_jsonl(tmp_path / "suite.jsonl", [{**WIFI, "user_id": "secret-person", **change}])
    with pytest.raises(ValidationError) as caught:
        ablation.load_private_ablation_suite(suite, repo_root=ROOT)
    assert "secret-person" not in str(caught.value)


# --- the repository without the document ------------------------------------


def test_the_wrapper_covers_the_whole_repository_port():
    port = {name for name, _ in inspect.getmembers(KnowledgeRepositoryPort, inspect.isfunction)
            if not name.startswith("_")}
    assert port <= set(dir(ablation.AblationRepositoryWrapper))


@pytest.mark.parametrize(("workspaces", "allowed"), [(["ws-core", "ws-other"], True), (["ws-core"], False)])
def test_a_search_over_several_workspaces_accepts_only_those(workspaces, allowed):
    class Repo:
        def hybrid_search(self, *_args, **_kwargs):
            return [_make_injected_chunk(workspace_id="ws-other")]

    principal = Principal(user_id="dev-1", roles=["dev"], tenant_id="tenant-alpha", workspace_id="all",
                          context={"env": "prod"})
    wrapper = ablation.AblationRepositoryWrapper(Repo())
    filters = SearchFilters(workspaces=workspaces)
    if allowed:
        assert len(wrapper.hybrid_search(principal, "q", [], filters=filters)) == 1
    else:
        with pytest.raises(ablation.AblationAclViolation):
            wrapper.hybrid_search(principal, "q", [], filters=filters)


@pytest.mark.parametrize("change", [
    {"tenant_id": "tenant-beta"}, {"allowed_roles": ["finance"]}, {"owner_id": " "}, {"id": uuid4()}])
def test_a_document_that_disagrees_with_its_chunk_is_a_leak(change):
    hit = _make_injected_chunk()
    hit = hit.model_copy(update={"document": hit.document.model_copy(update=change)})

    class Repo:
        def hybrid_search(self, *_args, **_kwargs):
            return [hit]

    principal = Principal(user_id="dev-1", roles=["dev"], tenant_id="tenant-alpha", workspace_id="ws-core",
                          context={"env": "prod"})
    with pytest.raises(ablation.AblationAclViolation):
        ablation.AblationRepositoryWrapper(Repo()).hybrid_search(principal, "q", [])


# --- the run -----------------------------------------------------------------


def test_another_spelling_of_the_document_id_still_excludes_it(corpus, evaluate):
    repo, docs = corpus
    target = docs["essential"].id
    report = evaluate(repo, str(target).upper(), FAILOVER)
    assert report.verdict is ablation.AblationVerdict.ESSENTIAL
    assert report.target_document_id == str(target)


def test_an_id_that_is_no_uuid_is_refused(evaluate):
    with pytest.raises(ValueError, match="UUID"):
        evaluate(FailOnTouchRepo(), "failover.md", FAILOVER)


@pytest.mark.parametrize("name", ["other_tenant", "other_workspace", None])
def test_an_unknown_or_foreign_document_is_not_called_safe_to_demote(corpus, evaluate, name):
    repo, docs = corpus
    spy = SpyKnowledgeRepository(repo)
    with pytest.raises(ablation.AblationAclViolation):
        evaluate(spy, docs[name].id if name else uuid4(), FAILOVER)
    assert spy.hybrid_search_calls == 0


def test_without_a_workspace_every_workspace_of_the_tenant_is_open(corpus, evaluate):
    repo, docs = corpus
    other = _make_case_dict(case_id="other", workspace_id="ws-other", expected_keywords=["other-ws-marker-88"],
                            query="What is the separate workspace rollout marker other-ws-marker-88?")
    report = evaluate(repo, docs["other_workspace"].id, other, WIFI, workspace_id=None)
    assert report.regressed_case_ids == ("other",)


def test_a_question_answered_only_without_the_document_is_a_leak_if_it_must_stay_unanswered(corpus, evaluate):
    repo, docs = corpus

    class Repo(SpyKnowledgeRepository):
        def hybrid_search(self, *args, **kwargs):
            found = super().hybrid_search(*args, **kwargs)
            if self.hybrid_search_calls == 1:  # the same documents, but nothing in them that answers
                return [hit.model_copy(update={"chunk": hit.chunk.model_copy(
                    update={"raw_text": "-", "contextual_text": "-"})}) for hit in found]
            return found

    case = {**WIFI, "expect_abstain": True, "expected_keywords": []}
    with pytest.raises(ablation.AblationAclViolation, match="unanswered"):
        evaluate(Repo(repo), docs["redundant"].id, case)


def test_the_report_holds_no_private_text(corpus, evaluate):
    repo, docs = corpus
    titled = {**PAYMENT, "case_id": "titled", "forbidden_doc_substrings": ["Legacy Payment"]}
    report = evaluate(repo, docs["noise"].id, PAYMENT, titled)
    assert {item.baseline_reason for item in report.case_outcomes} == {
        "FORBIDDEN_KEYWORD", "STALE_OR_FORBIDDEN_DOC"}
    text = report.model_dump_json()
    assert not any(private in text for private in ("legacy-bad-value", "Legacy Payment", PAYMENT["query"]))


def test_the_same_finding_keeps_its_signal_id_on_another_day(corpus, evaluate):
    repo, docs = corpus
    first = evaluate(repo, docs["noise"].id, PAYMENT).emitted_signal
    later = evaluate(repo, docs["noise"].id, PAYMENT, now=NOW.replace(day=21)).emitted_signal
    assert first.signal_id == later.signal_id
    assert first.observed_at < later.observed_at
    assert json.loads(first.model_dump_json())["detail"] == (
        "0 of 1 questions pass with the document, 1 without it")


@pytest.mark.parametrize("port", ["embedder", "reranker", "chat_model", "tools"])
def test_an_adapter_that_could_cost_money_is_refused(port):
    with pytest.raises(ValueError, match="deterministic"):
        ablation.AblationRunner(FailOnTouchRepo(), mode="observe", **{port: FailOnTouchAdapter()})


def test_a_time_without_a_zone_is_refused_before_the_run(evaluate):
    with pytest.raises(ValueError, match="timezone"):
        evaluate(FailOnTouchRepo(), uuid4(), WIFI, now=NOW.replace(tzinfo=None))
