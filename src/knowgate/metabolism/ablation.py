"""Measures what one document is worth: asks a private question suite with it and without it, and compares the scores.

AskService runs unchanged behind a repository that hides the document, keeps query traces out of the store and refuses
every write. The suite holds private questions, so a file inside a KnowGate checkout, which is public, is refused.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Literal, NoReturn
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from knowgate.adapters.ai.deterministic import (
    DeterministicChatAdapter,
    DeterministicEmbeddingAdapter,
    DeterministicRerankerAdapter,
)
from knowgate.adapters.tools.empty_registry import EmptyToolRegistry
from knowgate.domain.metabolism import (
    AccessEnvelope,
    Count,
    Digest,
    MetabolismSignal,
    Moment,
    Name,
    SignalKind,
    Text,
    fingerprint_content,
)
from knowgate.domain.models import (
    ChunkRecord,
    DocumentRecord,
    DocumentStatus,
    Principal,
    QueryTrace,
    RetrievedChunk,
    SearchFilters,
)
from knowgate.domain.ports import (
    ChatModelPort,
    EmbeddingPort,
    KnowledgeRepositoryPort,
    RerankerPort,
    ToolRegistryPort,
)
from knowgate.eval.dataset import EvalCase
from knowgate.eval.runner import evaluate_answer
from knowgate.metabolism.ledger import MetabolismMode, resolve_metabolism_mode
from knowgate.resources import ResourceNotInstalledError, eval_suites_dir
from knowgate.services.ask_service import AskService


class PublicSuitePathError(PermissionError):
    """The question suite lies in a public repository."""


class AblationAclViolation(PermissionError):
    """Something outside the evaluated tenant, workspace or access rights turned up. Nothing of the run is used."""


class AblationWriteBlockedError(PermissionError):
    """An ablation run tried to change the knowledge store."""


class AblationVerdict(StrEnum):
    ESSENTIAL = "essential"
    SAFE_TO_DEMOTE = "safe_to_demote"
    IMPROVES_WITHOUT = "improves_without"
    SKIPPED_OFF = "skipped_off"


class _Value(BaseModel):
    # The input stays out of error messages: the questions are private.
    model_config = ConfigDict(
        frozen=True, extra="forbid", strict=True, revalidate_instances="always", hide_input_in_errors=True)


class AblationCase(_Value):
    case_id: Name
    tenant_id: Name
    workspace_id: Name
    user_id: Name
    roles: tuple[Name, ...] = ()
    context: dict[str, str] = Field(default_factory=dict)
    query: Text
    expect_abstain: bool = False
    expected_keywords: tuple[str, ...] = ()
    forbidden_keywords: tuple[str, ...] = ()
    expected_doc_substrings: tuple[str, ...] = ()
    forbidden_doc_substrings: tuple[str, ...] = ()
    expected_abstain_reason: str | None = None
    category: Name = "private"


class PrivateAblationSuite(_Value):
    suite_path: Name
    suite_fingerprint: Digest
    cases: Annotated[tuple[AblationCase, ...], Field(min_length=1)]


class AblationCaseOutcome(_Value):
    case_id: Name
    baseline_passed: bool
    ablated_passed: bool
    baseline_abstained: bool
    ablated_abstained: bool
    baseline_doc_ids: tuple[Name, ...]  # every document the search returned, not only the cited ones
    ablated_doc_ids: tuple[Name, ...]
    baseline_reason: str | None = None  # the code of the failure; its keyword or title would reveal private text
    ablated_reason: str | None = None


class AblationReport(_Value):
    mode: MetabolismMode
    tenant_id: Name
    workspace_id: Name | None = None
    target_document_id: Name
    suite_fingerprint: Digest | None = None
    evaluated_at: Moment
    db_touched: bool
    cases_evaluated: Count
    baseline_passed: Count
    ablated_passed: Count
    baseline_score: float
    ablated_score: float
    delta_score: float
    verdict: AblationVerdict
    preserve: bool
    emitted_signal: MetabolismSignal | None = None
    regressed_case_ids: tuple[Name, ...] = ()
    improved_case_ids: tuple[Name, ...] = ()
    case_outcomes: tuple[AblationCaseOutcome, ...] = ()
    acl_invariant_held: Literal[True] = True
    suppressed_trace_count: Count = 0
    trace_writes: Literal[0] = 0
    writes_performed: Literal[0] = 0
    paid_calls: Literal[0] = 0


def _is_inside(path: Path, root: Path) -> bool:
    # samefile also catches a path spelled in another case on a file system that ignores case.
    return any(parent == root or (root.exists() and parent.exists() and parent.samefile(root))
               for parent in (path, *path.parents))


def _public_roots(repo_root: Path | str | None) -> Iterator[Path]:
    if repo_root is not None:
        yield Path(repo_root).resolve()
    try:
        yield eval_suites_dir().resolve()
    except ResourceNotInstalledError:
        pass


def validate_private_suite_path(suite_path: Path | str, *, repo_root: Path | str | None = None) -> Path:
    """Return the resolved path. Neither the path as written nor its target may be in repo_root, in the installed
    evaluation suites or in any KnowGate checkout, such as another worktree."""
    resolved = Path(suite_path).resolve()
    roots = tuple(_public_roots(repo_root))
    for path in (Path(os.path.abspath(suite_path)), resolved):
        if (any(_is_inside(path, root) for root in roots)
                or any((parent / "src" / "knowgate").is_dir() for parent in path.parents)):
            raise PublicSuitePathError("a private question suite must be outside the public repository")
    return resolved


def load_private_ablation_suite(
    suite_path: Path | str, *, repo_root: Path | str | None = None,
) -> PrivateAblationSuite:
    path = validate_private_suite_path(suite_path, repo_root=repo_root)
    raw_text = path.read_text(encoding="utf-8")
    cases: dict[str, AblationCase] = {}
    for number, line in enumerate(raw_text.split("\n"), start=1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        case = AblationCase.model_validate_json(line)
        if case.case_id in cases:
            raise ValueError(f"line {number} repeats a case_id")
        cases[case.case_id] = case
    return PrivateAblationSuite(
        suite_path=str(path), suite_fingerprint=fingerprint_content(raw_text), cases=tuple(cases.values()))


def _may_read(record: ChunkRecord | DocumentRecord, principal: Principal, workspaces: list[str]) -> bool:
    if record.workspace_id not in workspaces:
        return False
    try:
        access = AccessEnvelope(
            tenant_id=record.tenant_id, workspace_id=record.workspace_id, tier=record.tier, owner_id=record.owner_id,
            allowed_roles=tuple(record.allowed_roles), scope_labels=tuple(record.scope_labels.items()))
    except ValidationError:
        return False
    return access.allows(principal.model_copy(update={"workspace_id": record.workspace_id}))


class AblationRepositoryWrapper:
    """A KnowledgeRepositoryPort without one document, or with all of them when none is excluded.

    The search is not refilled: without the document it returns fewer hits, never one that the full search did not.
    """

    def __init__(self, repo: KnowledgeRepositoryPort, *, excluded_document_id: str | UUID | None = None) -> None:
        self._repo = repo
        self._excluded = None if excluded_document_id is None else UUID(str(excluded_document_id))
        self._suppressed_traces = 0
        self._retrieved: set[str] = set()

    @property
    def excluded_document_id(self) -> str | None:
        return None if self._excluded is None else str(self._excluded)

    @property
    def suppressed_trace_count(self) -> int:
        return self._suppressed_traces

    @property
    def retrieved_document_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._retrieved))

    def hybrid_search(
        self, principal: Principal, query_text: str, query_embedding: list[float],
        embedding_model: str | None = None, top_k: int = 20, filters: SearchFilters | None = None,
    ) -> list[RetrievedChunk]:
        found = self._repo.hybrid_search(
            principal, query_text, query_embedding, embedding_model=embedding_model, top_k=top_k, filters=filters)
        workspaces = (filters.workspaces if filters else None) or [principal.workspace_id]
        for hit in found:
            if (hit.chunk.document_id != hit.document.id
                    or not hit.chunk.doc_status == hit.document.status == DocumentStatus.ACTIVE
                    or not all(_may_read(record, principal, workspaces) for record in (hit.chunk, hit.document))):
                raise AblationAclViolation("the search returned a document that the user may not read")
        kept = [hit for hit in found if hit.document.id != self._excluded]
        self._retrieved.update(str(hit.document.id) for hit in kept)
        return kept

    def get_document(self, doc_id: UUID) -> DocumentRecord | None:
        return None if doc_id == self._excluded else self._repo.get_document(doc_id)

    def list_documents(self, tenant_id: str = "default", workspace_id: str = "eng-ops") -> list[DocumentRecord]:
        return [doc for doc in self._repo.list_documents(tenant_id=tenant_id, workspace_id=workspace_id)
                if doc.id != self._excluded]

    def document_embedding_models(self, doc_ids: list[UUID]) -> dict[UUID, set[str]]:
        return self._repo.document_embedding_models([doc_id for doc_id in doc_ids if doc_id != self._excluded])

    def count_acl_blocked_hits(self, principal: Principal, query_text: str) -> int:
        return self._repo.count_acl_blocked_hits(principal, query_text)

    def get_trace(self, trace_id: UUID) -> QueryTrace | None:
        return self._repo.get_trace(trace_id)

    def list_traces(self, limit: int = 50) -> list[QueryTrace]:
        return self._repo.list_traces(limit=limit)

    def save_trace(self, trace: QueryTrace) -> QueryTrace:
        self._suppressed_traces += 1
        return trace

    def _refuse_write(self, *_args: object, **_kwargs: object) -> NoReturn:
        raise AblationWriteBlockedError("an ablation run may not change the knowledge store")

    save_document = patch_document = restore_archived_documents = _refuse_write
    mark_drift = verify_document = update_feedback = _refuse_write


class AblationRunner:
    """Accepts only the local deterministic adapters, because it reports that nothing was paid for."""

    def __init__(
        self, repo: KnowledgeRepositoryPort, *, mode: MetabolismMode | str | None = None,
        embedder: EmbeddingPort | None = None, reranker: RerankerPort | None = None,
        chat_model: ChatModelPort | None = None, tools: ToolRegistryPort | None = None,
        rerank_threshold: float = 0.28, top_k: int = 5,
    ) -> None:
        self._repo, self._mode = repo, resolve_metabolism_mode(mode)
        self._ports = {
            "embedder": embedder or DeterministicEmbeddingAdapter(),
            "reranker": reranker or DeterministicRerankerAdapter(),
            "chat_model": chat_model or DeterministicChatAdapter(),
            "tools": tools or EmptyToolRegistry(),
        }
        self._settings = {"rerank_threshold": rerank_threshold, "top_k": top_k}
        free = (DeterministicEmbeddingAdapter, DeterministicRerankerAdapter, DeterministicChatAdapter,
                EmptyToolRegistry)
        if self._mode is not MetabolismMode.OFF and not all(
                isinstance(port, kind) for port, kind in zip(self._ports.values(), free, strict=True)):
            raise ValueError("an ablation run takes only the local deterministic adapters")

    @property
    def mode(self) -> MetabolismMode:
        return self._mode

    def evaluate_document(
        self, *, tenant_id: str, target_document_id: str | UUID, suite_path: Path | str,
        workspace_id: str | None = None, repo_root: Path | str | None = None, now: datetime | None = None,
    ) -> AblationReport:
        target = UUID(str(target_document_id))  # another spelling of the id would match nothing and look harmless
        # Also the check of the arguments: a blank tenant or workspace and a time without zone raise ValueError.
        skipped = AblationReport(
            mode=self._mode, tenant_id=tenant_id, workspace_id=workspace_id, target_document_id=str(target),
            evaluated_at=now or datetime.now(UTC), db_touched=False, cases_evaluated=0, baseline_passed=0,
            ablated_passed=0, baseline_score=0.0, ablated_score=0.0, delta_score=0.0,
            verdict=AblationVerdict.SKIPPED_OFF, preserve=True)
        if self._mode is MetabolismMode.OFF:
            return skipped

        suite = load_private_ablation_suite(suite_path, repo_root=repo_root)
        if any(case.tenant_id != tenant_id or workspace_id not in (None, case.workspace_id) for case in suite.cases):
            raise AblationAclViolation("a question is outside the requested tenant or workspace")
        document = self._repo.get_document(target)
        if (document is None or document.tenant_id != tenant_id
                or workspace_id not in (None, document.workspace_id)):
            raise AblationAclViolation("the document is not in the requested tenant or workspace")

        compared = [self._compare(case, target) for case in sorted(suite.cases, key=lambda case: case.case_id)]
        outcomes = tuple(outcome for outcome, _ in compared)
        total = len(outcomes)
        baseline = sum(outcome.baseline_passed for outcome in outcomes)
        ablated = sum(outcome.ablated_passed for outcome in outcomes)
        regressed = tuple(item.case_id for item in outcomes if item.baseline_passed and not item.ablated_passed)
        improved = tuple(item.case_id for item in outcomes if item.ablated_passed and not item.baseline_passed)
        signal = None
        if ablated > baseline:
            verdict = AblationVerdict.IMPROVES_WITHOUT
            finding = json.dumps([tenant_id, workspace_id, str(target), total, regressed, improved])
            signal = MetabolismSignal(
                signal_id=f"ablation:{target}:{fingerprint_content(finding)}", document_id=str(target),
                kind=SignalKind.ABLATION_HARM, observed_at=skipped.evaluated_at,
                detail=f"{baseline} of {total} questions pass with the document, {ablated} without it")
        else:
            verdict = AblationVerdict.ESSENTIAL if ablated < baseline else AblationVerdict.SAFE_TO_DEMOTE
        return AblationReport(
            mode=self._mode, tenant_id=tenant_id, workspace_id=workspace_id, target_document_id=str(target),
            suite_fingerprint=suite.suite_fingerprint, evaluated_at=skipped.evaluated_at, db_touched=True,
            cases_evaluated=total, baseline_passed=baseline, ablated_passed=ablated,
            baseline_score=baseline / total, ablated_score=ablated / total,
            delta_score=round(ablated / total - baseline / total, 6), verdict=verdict,
            preserve=verdict is AblationVerdict.ESSENTIAL, emitted_signal=signal, regressed_case_ids=regressed,
            improved_case_ids=improved, case_outcomes=outcomes,
            suppressed_trace_count=sum(suppressed for _, suppressed in compared))

    def _compare(self, case: AblationCase, target: UUID) -> tuple[AblationCaseOutcome, int]:
        """The outcome and the number of query traces that were kept out of the store."""
        full = AblationRepositoryWrapper(self._repo)
        without = AblationRepositoryWrapper(self._repo, excluded_document_id=target)
        baseline, ablated = self._ask(case, full), self._ask(case, without)
        if not set(ablated["doc_ids"]) <= set(baseline["doc_ids"]) - {str(target)}:
            raise AblationAclViolation("the search without the document returned one that the full search did not")
        if case.expect_abstain and baseline["abstained"] and not ablated["abstained"]:
            raise AblationAclViolation("a question that must stay unanswered was answered without the document")
        outcome = AblationCaseOutcome(
            case_id=case.case_id, **{f"baseline_{key}": value for key, value in baseline.items()},
            **{f"ablated_{key}": value for key, value in ablated.items()})
        return outcome, full.suppressed_trace_count + without.suppressed_trace_count

    def _ask(self, case: AblationCase, repo: AblationRepositoryWrapper) -> dict[str, object]:
        principal = Principal(
            user_id=case.user_id, roles=list(case.roles), tenant_id=case.tenant_id, workspace_id=case.workspace_id,
            context=case.context)
        response = AskService(repo=repo, **self._ports, **self._settings).ask(principal, case.query)
        question = case.model_dump(mode="json", exclude={"case_id", "tenant_id", "workspace_id"})
        passed, reason = evaluate_answer(EvalCase(id=case.case_id, **question), response)
        return {"passed": passed, "abstained": response.abstained, "doc_ids": repo.retrieved_document_ids,
                "reason": reason and reason.split(":")[0].split(" ")[0]}
