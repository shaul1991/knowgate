"""Offline checks that an improvement candidate has to pass before the owner sees it.

Everything runs on this machine with the deterministic adapters: no network, no paid model, no database. The host
reads the facts and passes them in; what a candidate says about itself is never used as a fact. A missing fact
fails its check. The content of a candidate is canonical JSON in one of these shapes:

    learned_rule      action, rule_key, title, tags, description; target_key is "rule:<rule_key>"
    eval_case         EvalCaseRef; the case itself, a real question, stays in the private suite folder
    knowledge, skill  SourcedContent; every sentence is a claim with its source
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from types import MappingProxyType
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from knowgate.adapters.ai.deterministic import (
    DeterministicChatAdapter,
    DeterministicEmbeddingAdapter,
    DeterministicRerankerAdapter,
)
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
from knowgate.adapters.tools.empty_registry import EmptyToolRegistry
from knowgate.domain.models import AskResponse, DocumentStatus, Principal
from knowgate.domain.secret_text import contains_secret, has_any_secret
from knowgate.eval.dataset import EvalCase, load_eval_suite
from knowgate.eval.runner import EvalSummary, evaluate_answer, run_benchmark
from knowgate.improve.policy import _checked, _failed, auto_promotion_blocks, validate_evidence_eligibility
from knowgate.improve.types import (
    _INVISIBLE,
    POLICY_VERSION,
    AccessScope,
    CandidateKind,
    Digest,
    ImprovementCandidate,
    LoopLimits,
    Name,
    VerificationCheck,
    VerificationReport,
)
from knowgate.resources import eval_suites_dir
from knowgate.services.ask_service import AskService
from knowgate.services.knowledge_service import KnowledgeService
from knowgate.services.seed_loader import load_seed_pack
from knowgate.status.learned import LearnedRuleInput, duplicate_guidance

ENG_OPS_CASES = 80
_COMMON = frozenset({"eng_ops_exact_80", "provenance_and_acl", "blocked_history"})
_SOURCED = _COMMON | {"source_sha_binding", "no_untrusted_auto_promote"}
REQUIRED_CHECKS_BY_KIND: Mapping[CandidateKind, frozenset[str]] = MappingProxyType({
    CandidateKind.LEARNED_RULE: _COMMON | {"learned_rule_schema", "duplicate_guidance"},
    CandidateKind.EVAL_CASE: _COMMON | {"private_suite_isolation", "baseline_repro_failure"},
    CandidateKind.KNOWLEDGE: _SOURCED,
    CandidateKind.SKILL: _SOURCED,
})
# The rest of LearnedRuleInput (task, device, agent, policy version, verification) comes from the server.
_RULE_FIELDS = frozenset({"action", "rule_key", "title", "tags", "description"})
_SCHEMA_KEYS = frozenset({"rule_key", "expected_keywords", "forbidden_keywords"})  # field names, not names of keys
_WINDOW = 2048  # has_any_secret reads no further

SourceSha = Annotated[str, StringConstraints(pattern=r"^(?:[0-9a-f]{40}|(?:sha256:)?[0-9a-f]{64})$")]
Reasons = tuple[str, ...]


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)


class EvalCaseRef(_Frozen):
    suite: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")]
    case_id: Name
    case_digest: Digest  # case_digest() of the case, so that the approval covers its text
    failure: Name  # the code evaluate_answer gives today, such as FALSE_ABSTAIN


class Claim(_Frozen):
    text: Annotated[str, StringConstraints(min_length=1)]
    source_id: Name
    source_sha: SourceSha
    acl_signature: Name


class SourcedContent(_Frozen):
    claims: Annotated[tuple[Claim, ...], Field(min_length=1)]
    auto_promote: bool = False


class SourceRecord(_Frozen):
    """A source as it is stored now."""

    source_id: Name
    source_sha: SourceSha
    scope: AccessScope


class RuleText(_Frozen):
    rule_key: Name
    title: str
    description: str


class GateFacts(_Frozen):
    """What the server knows, read for this candidate. None means it was not read."""

    scope: AccessScope  # the access of the target now
    blocked_proposal_digests: frozenset[Digest]  # as in BudgetSnapshot
    rule_args: dict[str, Any] | None = None  # the server's part of LearnedRuleInput
    existing_rules: tuple[RuleText, ...] | None = None  # also those that are off or deleted
    sources: tuple[SourceRecord, ...] = ()
    owner_verified_expected_answers: frozenset[Digest] = frozenset()  # case digests the owner confirmed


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


def canonical_content(payload: Mapping[str, Any]) -> str:
    """The only spelling a gate accepts. Otherwise a refused proposal would come back with other spaces or escapes."""
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def case_digest(case: EvalCase) -> str:
    return "sha256:" + sha256(canonical_content(case.model_dump(mode="json")).encode()).hexdigest()


def check_eng_ops(summary: EvalSummary) -> Reasons:
    """All 80 cases, stricter than gate.json, which lets one citation case in ten fail."""
    rates = summary.category_pass_rates
    return _failed(
        another_benchmark=(summary.suite, summary.mode) != ("eng_ops", "knowgate"),
        not_all_passed=not summary.passed == summary.total == sum(summary.category_counts.values()) == ENG_OPS_CASES
        or bool(summary.failures) or any(rate != 100.0 for rate in rates.values()),
        # acl_leak_rate is also 0.0 when no ACL case ran.
        acl_not_measured="acl_isolation" not in rates or not summary.category_counts.get("acl_isolation"),
        acl_leak=summary.acl_leak_rate != 0.0,
        paid_model_calls=summary.total_cost_usd != 0,
    )


def _payload(content: str) -> dict[str, Any] | None:
    try:
        value = json.loads(content)
        return value if isinstance(value, dict) and canonical_content(value) == content else None
    except (ValueError, RecursionError):
        return None


def _parse(model: type[_Frozen], candidate: ImprovementCandidate) -> Any:
    try:
        return model.model_validate_json(candidate.content) if _payload(candidate.content) is not None else None
    except ValidationError:
        return None


def _text_has_secret(text: str) -> bool:
    shown = unicodedata.normalize("NFKC", "".join(
        char for char in _INVISIBLE.sub("", text) if char.isspace() or unicodedata.category(char) not in ("Cc", "Cf")))
    return any(contains_secret(form) or any(has_any_secret(form[start:start + _WINDOW])
                                            for start in range(0, len(form), _WINDOW // 2))
               for form in (text, shown))


def _has_secret(text: str) -> bool:
    """Look into JSON value by value: escapes hide a secret, and field names such as rule_key look like one."""
    try:
        stack = [("", json.loads(text))]
    except (ValueError, RecursionError):
        return _text_has_secret(text)
    while stack:
        key, value = stack.pop()
        if isinstance(value, dict):
            stack += [("", name) for name in value]
            stack += value.items()
        elif isinstance(value, list):
            stack += [(key, item) for item in value]
        elif value is not None and not isinstance(value, bool):
            if _text_has_secret(str(value)) or (
                    key and key not in _SCHEMA_KEYS and _text_has_secret(f"{key}: {value}")):
                return True
    return contains_secret(text)  # a repeated key is lost when JSON is read


def _provenance(candidate: ImprovementCandidate, facts: GateFacts, limits: LoopLimits) -> Reasons:
    ours, now = candidate.scope, facts.scope
    names = candidate.model_dump(mode="json", exclude={"content"})
    return (
        *validate_evidence_eligibility(candidate, limits),
        *_failed(
            scope_changed=(ours.tenant_id, ours.workspace_id, ours.acl_signature, ours.status)
            != (now.tenant_id, now.workspace_id, now.acl_signature, now.status),
            secret_found=_has_secret(candidate.content) or any(
                _text_has_secret(text) for item in (names, *names["evidence"]) for text in item.values()
                if isinstance(text, str)),
        ),
    )


def _learned_rule(candidate: ImprovementCandidate, facts: GateFacts) -> dict[str, Reasons]:
    def both(reason: str) -> dict[str, Reasons]:
        return {"learned_rule_schema": (reason,), "duplicate_guidance": ("rule_not_valid",)}

    payload = _payload(candidate.content)
    if payload is None:
        return both("malformed_content")
    if payload.keys() - _RULE_FIELDS:
        return both("forbidden_key")
    if facts.rule_args is None:
        return both("rule_args_missing")
    if payload.get("action") not in ("create", "revise"):
        return both("not_a_change")
    try:
        rule = LearnedRuleInput.parse({**facts.rule_args, **payload})
    except ValueError:
        return both("rule_rejected")
    if candidate.target_key != f"rule:{rule.rule_key}":
        return both("target_mismatch")
    if facts.existing_rules is None:
        return {"learned_rule_schema": (), "duplicate_guidance": ("existing_rules_missing",)}

    def visible(item: LearnedRuleInput | RuleText) -> dict[str, str]:
        return {"title": _INVISIBLE.sub("", item.title), "description": _INVISIBLE.sub("", item.description)}

    shown = rule.model_copy(update=visible(rule))
    return {"learned_rule_schema": (), "duplicate_guidance": _failed(
        duplicate_text=any(duplicate_guidance(shown, visible(item)) for item in facts.existing_rules),
        wrong_rule_key=(rule.action == "create") is (rule.rule_key in {item.rule_key for item in facts.existing_rules}),
    )}


def _in_public_repository(folder: Path) -> bool:
    """Inside any checkout of this project, not only the running one, or inside the installed suites.

    It asks the file system, because on macOS one folder has more than one spelling.
    """
    public = eval_suites_dir()
    return any(parent.is_dir() and ((parent / "src" / "knowgate").is_dir() or parent.samefile(public))
               for parent in (folder, *folder.parents))


def _open_private_suite(root: Path | None, name: str) -> tuple[Reasons, Path | None, list[EvalCase]]:
    """The cases of one suite outside the repository, or why it may not be read."""
    if root is None:
        return ("private_suite_root_missing",), None, []
    if not root.is_absolute() or ".." in root.parts:
        return ("path_escape",), None, []
    try:
        base = root.resolve(strict=True)
        folder = base / name
        if _in_public_repository(folder):
            return ("inside_public_repository",), None, []
        if not folder.is_dir():
            return ("suite_missing",), None, []
        entries = [folder, *folder.rglob("*")]
        if any(item.is_symlink() or not (item.is_file() or item.is_dir()) for item in entries):
            return ("path_escape",), None, []
        manifest = folder / "seed" / "manifest.json"
        listed = json.loads(manifest.read_text(encoding="utf-8")) if manifest.exists() else []
        if any(not (manifest.parent / item["file"]).resolve().is_relative_to(folder) for item in listed):
            return ("path_escape",), None, []
        for path in filter(Path.is_file, entries):
            text = path.read_text(encoding="utf-8")
            if any(map(_has_secret, text.splitlines() if path.suffix == ".jsonl" else [text])):
                return ("secret_found",), None, []
        return (), folder, load_eval_suite(name, root=base)[0]
    except (OSError, ValueError, TypeError, KeyError):
        return ("suite_unreadable",), None, []


def _answer_offline(case: EvalCase, seed: Path) -> AskResponse | None:
    """What the current pipeline answers from the suite's own documents. None: there are no documents."""
    repo, embedder = InMemoryKnowledgeRepository(), DeterministicEmbeddingAdapter()
    knowledge = KnowledgeService(
        repo=repo, connector=MarkdownFileConnector(), embedder=embedder, freshness=GitHashFreshnessAdapter())
    if not load_seed_pack(knowledge, seed):
        return None
    ask = AskService(repo=repo, embedder=embedder, reranker=DeterministicRerankerAdapter(),
                     chat_model=DeterministicChatAdapter(), tools=EmptyToolRegistry())
    return ask.ask(Principal(user_id=case.user_id, roles=case.roles, context=case.context), case.query)


def _reproduce(ref: EvalCaseRef, case: EvalCase, seed: Path, facts: GateFacts) -> Reasons:
    unverified = _failed(
        owner_verified_expected_answer_missing=ref.case_digest not in facts.owner_verified_expected_answers,
        no_expected_answer=not (case.expect_abstain or case.expected_keywords or case.expected_doc_substrings),
    )
    try:
        answer = _answer_offline(case, seed)
    except (OSError, ValueError, TypeError, KeyError):
        return (*unverified, "baseline_unreadable")
    if answer is None:  # with nothing to search, every question would "fail"
        return (*unverified, "baseline_documents_missing")
    passed, reason = evaluate_answer(case, answer)
    code = re.split(r"[: ]", reason or "", maxsplit=1)[0]
    return (*unverified, *_failed(failure_not_reproduced=passed, another_failure=not passed and code != ref.failure))


def _eval_case(candidate: ImprovementCandidate, facts: GateFacts, root: Path | None) -> dict[str, Reasons]:
    ref = _parse(EvalCaseRef, candidate)
    if ref is None:
        reasons, folder, cases = ("malformed_content",), None, []
    else:
        reasons, folder, cases = _open_private_suite(root, ref.suite)
    case = next((item for item in cases if item.id == ref.case_id), None)
    if not reasons:
        reasons = _failed(case_missing=case is None,
                          case_changed=case is not None and case_digest(case) != ref.case_digest)
    if reasons:
        return {"private_suite_isolation": reasons, "baseline_repro_failure": ("suite_not_accepted",)}
    return {"private_suite_isolation": (), "baseline_repro_failure": _reproduce(ref, case, folder / "seed", facts)}


def _sourced(candidate: ImprovementCandidate, facts: GateFacts) -> dict[str, Reasons]:
    content = _parse(SourcedContent, candidate)
    if content is None:
        return dict.fromkeys(("source_sha_binding", "no_untrusted_auto_promote"), ("malformed_content",))
    stored = {item.source_id: item for item in facts.sources}
    pairs = [(claim, stored.get(claim.source_id)) for claim in content.claims]
    known = [(claim, source) for claim, source in pairs if source]
    ours = candidate.scope
    return {
        "source_sha_binding": _failed(
            source_listed_twice=len(stored) != len(facts.sources),
            source_unknown=len(known) != len(pairs),
            source_changed=any(claim.source_sha != source.source_sha for claim, source in known),
            acl_mismatch=any(not claim.acl_signature == source.scope.acl_signature == ours.acl_signature
                             for claim, source in known),
            source_out_of_scope=any(
                (source.scope.tenant_id, source.scope.workspace_id, source.scope.status)
                != (ours.tenant_id, ours.workspace_id, DocumentStatus.ACTIVE) for _, source in known),
        ),
        # Never empty for a marked candidate: the policy lets nothing through without the owner.
        "no_untrusted_auto_promote": auto_promotion_blocks(candidate) if content.auto_promote else (),
    }


class OfflineGateRunner:
    def __init__(
        self, *, private_suite_root: Path | None = None, limits: LoopLimits = LoopLimits(),
        run_eng_ops: Callable[[], EvalSummary] = lambda: run_benchmark("eng_ops")[1],
    ) -> None:
        self._private_suite_root, self._limits, self._run_eng_ops = private_suite_root, limits, run_eng_ops

    def explain(self, candidate: ImprovementCandidate, facts: GateFacts) -> dict[str, Reasons]:
        """The reasons against the candidate for each required check; empty means it passed."""
        candidate, facts = _checked(ImprovementCandidate, candidate), _checked(GateFacts, facts)
        if candidate.kind is CandidateKind.LEARNED_RULE:
            own = _learned_rule(candidate, facts)
        elif candidate.kind is CandidateKind.EVAL_CASE:
            own = _eval_case(candidate, facts, self._private_suite_root)
        else:
            own = _sourced(candidate, facts)
        return {
            "eng_ops_exact_80": check_eng_ops(self._run_eng_ops()),
            "provenance_and_acl": _provenance(candidate, facts, self._limits),
            "blocked_history": _failed(
                previously_refused=candidate.proposal_digest in facts.blocked_proposal_digests),
            **own,
        }

    def run(self, candidate: ImprovementCandidate, facts: GateFacts) -> VerificationReport:
        results = self.explain(candidate, facts)
        return VerificationReport(
            candidate_id=candidate.candidate_id, content_digest=candidate.content_digest,
            evidence_digest=candidate.evidence_digest, policy_version=POLICY_VERSION,
            checks=tuple(VerificationCheck(name=name, passed=not reasons) for name, reasons in results.items()),
            paid_model_calls=int("paid_model_calls" in results["eng_ops_exact_80"]),  # at least one
        )
