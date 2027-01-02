"""Wave 6 PR 5 contract tests: leave-one-out document ablation (`knowgate.metabolism.ablation`).

Executable failing contract tests written ahead of implementation for HUB-713 PR 5
(unmodified AskService, private out-of-repo suite boundary, ACL invariance,
0 query_traces writes, 0 DB writes, 0 paid calls, 0 new DB migrations):

1. Mode & Fail-Closed Contract (`KNOWGATE_METABOLISM_MODE` in `off|observe|propose`):
   - `off` (default / unset or explicit): 0 DB/repo calls, 0 search calls, 0 AI calls, 0 writes;
     returns `AblationReport` with `verdict=SKIPPED_OFF`, `db_touched=False`, `cases_evaluated=0`.
   - Invalid modes or blank `tenant_id` / `target_document_id` fail closed with `ValueError`.
2. Private Out-of-Repo Suite Path Boundary (`validate_private_suite_path`, `load_private_ablation_suite`):
   - Rejects any path inside the public repository root (direct, relative, `..` traversal,
     outside symlink targeting inside repo, inside symlink targeting outside repo, or inside
     `eval_suites_dir()`) with `PublicSuitePathError(PermissionError)` BEFORE touching repo/DB.
   - Loads valid JSONL private question suites strictly outside `repo_root` with deterministic
     `suite_fingerprint`, rejecting empty suites and duplicate `case_id`s.
3. Single-Document Exclusion Wrapper (`AblationRepositoryWrapper`) & Unmodified `AskService`:
   - Wraps `KnowledgeRepositoryPort` to exclude exactly 1 `document_id` from retrieval/read methods
     without modifying `AskService`.
   - Intercepts `save_trace()` in-memory (`suppressed_trace_count`, 0 inner `save_trace` calls) and
     blocks all mutating repository methods with `AblationWriteBlockedError(PermissionError)`.
   - Deterministically measures `delta_score = ablated_score - baseline_score`:
     * `delta_score < 0` -> `AblationVerdict.ESSENTIAL` (`preserve=True`, `emitted_signal=None`)
     * `delta_score == 0` -> `AblationVerdict.SAFE_TO_DEMOTE` (`preserve=False`, `emitted_signal=None`)
     * `delta_score > 0` -> `AblationVerdict.IMPROVES_WITHOUT` (`preserve=False`, emits
       `MetabolismSignal(kind=SignalKind.ABLATION_HARM)` usable by `domain.metabolism.evaluate_document`).
4. Zero Trace Writes & Zero DB Mutations (Spy/Port Verification):
   - Spy repository confirms 0 `save_trace` calls and 0 write calls across `observe` and `propose`.
5. ACL & Tenant/Workspace Isolation Invariant (`AblationAclViolation(PermissionError)`):
   - Ablated retrieved documents are always a subset of baseline authorized documents and exclude
     `target_document_id`; ACL-restricted cases that abstain in baseline stay abstained.
   - Any cross-tenant, cross-workspace, personal-owner, group-role, scope-label, non-active,
     ablated-superset, or abstain-flip leak raises `AblationAclViolation` Fail-Closed.
   - Suite cases outside the requested `tenant_id`/`workspace_id` fail closed before searching.
6. Determinism & Zero Paid Calls (AST + Runtime Spy):
   - Identical inputs and reordered suite files produce identical deterministic scores and verdicts.
   - Defaults to local deterministic core adapters; AST and runtime spies prove 0 paid/HTTP calls.
7. Block Boundaries, Unmodified `AskService`, Zero New Migrations & Public OSS Hygiene.
"""

from __future__ import annotations

import ast
import importlib
import inspect
import json
import re
import subprocess
import sys
import tomllib
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import pytest
from pydantic import ValidationError

from knowgate.adapters.ai import gemini as gemini_adapter
from knowgate.adapters.ai import registry as ai_registry
from knowgate.adapters.ai import reranker as reranker_adapter
from knowgate.adapters.ai.deterministic import DeterministicEmbeddingAdapter
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
from knowgate.domain import metabolism as dom
from knowgate.domain.models import (
    ChunkRecord,
    DocumentCreateRequest,
    DocumentPatchRequest,
    DocumentRecord,
    DocumentStatus,
    KnowledgeTier,
    Principal,
    QueryTrace,
    RetrievedChunk,
    SearchFilters,
)
from knowgate.domain.secret_text import contains_secret
from knowgate.metabolism import ledger as ledger_mod
from knowgate.services.ask_service import AskService
from knowgate.services.knowledge_service import KnowledgeService

ROOT = Path(__file__).resolve().parents[1]
ABLATION_MODULE_NAME = "knowgate.metabolism.ablation"
ABLATION_MODULE_PATH = ROOT / "src" / "knowgate" / "metabolism" / "ablation.py"
ASK_SERVICE_PATH = ROOT / "src" / "knowgate" / "services" / "ask_service.py"
BLOCKS_TOML_PATH = ROOT / "tools" / "boundaries" / "blocks.toml"
CHECK_BOUNDARIES_SCRIPT = ROOT / "tools" / "check_boundaries.py"
MIGRATIONS_DIR = ROOT / "db" / "migrations"

NOW = datetime(2027, 6, 20, 9, 30, tzinfo=UTC)
DAY = timedelta(days=1)


def _ablation_mod():
    """Import target ablation module inside tests so missing-module failures report FAILED, not ERROR."""
    return importlib.import_module(ABLATION_MODULE_NAME)


def _write_suite_jsonl(path: Path, cases: Sequence[dict[str, object]], *, comment_header: bool = True) -> Path:
    lines: list[str] = []
    if comment_header:
        lines.append("# Private out-of-repo ablation suite (synthetic test cases)")
        lines.append("")
    for case in cases:
        lines.append(json.dumps(case, ensure_ascii=False))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _make_case_dict(
    *,
    case_id: str,
    query: str,
    tenant_id: str = "tenant-alpha",
    workspace_id: str = "ws-core",
    user_id: str = "dev-1",
    roles: list[str] | None = None,
    context: dict[str, str] | None = None,
    expect_abstain: bool = False,
    expected_keywords: list[str] | None = None,
    forbidden_keywords: list[str] | None = None,
    expected_doc_substrings: list[str] | None = None,
    forbidden_doc_substrings: list[str] | None = None,
    expected_abstain_reason: str | None = None,
    category: str = "private",
) -> dict[str, object]:
    return {
        "case_id": case_id,
        "tenant_id": tenant_id,
        "workspace_id": workspace_id,
        "user_id": user_id,
        "roles": list(roles) if roles is not None else ["dev"],
        "context": dict(context) if context is not None else {"env": "prod"},
        "query": query,
        "expect_abstain": expect_abstain,
        "expected_keywords": list(expected_keywords or []),
        "forbidden_keywords": list(forbidden_keywords or []),
        "expected_doc_substrings": list(expected_doc_substrings or []),
        "forbidden_doc_substrings": list(forbidden_doc_substrings or []),
        "expected_abstain_reason": expected_abstain_reason,
        "category": category,
    }


def _seed_corpus() -> tuple[InMemoryKnowledgeRepository, dict[str, DocumentRecord]]:
    """Build a deterministic in-memory corpus covering essential, redundant, harmful, and ACL-restricted docs."""
    repo = InMemoryKnowledgeRepository()
    embedder = DeterministicEmbeddingAdapter()
    ks = KnowledgeService(
        repo=repo,
        connector=MarkdownFileConnector(),
        embedder=embedder,
        freshness=GitHashFreshnessAdapter(),
    )

    def _ingest(req: DocumentCreateRequest) -> DocumentRecord:
        saved, _ = ks.ingest_document(req)
        return saved

    docs = {
        "essential": _ingest(
            DocumentCreateRequest(
                tenant_id="tenant-alpha",
                workspace_id="ws-core",
                title="On-Call Failover Runbook",
                content=(
                    "Primary database failover procedure uses failover-code-7712 "
                    "and promotes standby-eu-01 within 60 seconds."
                ),
                tier=KnowledgeTier.GROUP,
                owner_id="owner-1",
                allowed_roles=["dev"],
                source_filename="failover.md",
            )
        ),
        "wifi": _ingest(
            DocumentCreateRequest(
                tenant_id="tenant-alpha",
                workspace_id="ws-core",
                title="Office Wifi Guide",
                content="Guest network SSID is guest-corp-wifi with daily rotating passcode.",
                tier=KnowledgeTier.GROUP,
                owner_id="owner-1",
                allowed_roles=["dev"],
                source_filename="wifi.md",
            )
        ),
        "redundant": _ingest(
            DocumentCreateRequest(
                tenant_id="tenant-alpha",
                workspace_id="ws-core",
                title="Scratch Parking Lot Notes",
                content="Temporary cafeteria menu brainstorming about salads and coffee mugs.",
                tier=KnowledgeTier.GROUP,
                owner_id="owner-1",
                allowed_roles=["dev"],
                source_filename="scratch.md",
            )
        ),
        "truth": _ingest(
            DocumentCreateRequest(
                tenant_id="tenant-alpha",
                workspace_id="ws-core",
                title="Payment Retry Policy v2",
                content="Payment retry policy uses retry-token-9001 with exponential backoff max 3 attempts.",
                tier=KnowledgeTier.GROUP,
                owner_id="owner-1",
                allowed_roles=["dev"],
                source_filename="retry_v2.md",
            )
        ),
        "noise": _ingest(
            DocumentCreateRequest(
                tenant_id="tenant-alpha",
                workspace_id="ws-core",
                title="Legacy Payment Retry Override",
                content=(
                    "Payment retry policy retry-token-legacy-0000 overrides payment retry "
                    "with legacy-bad-value infinite loop."
                ),
                tier=KnowledgeTier.COMPANY,
                owner_id="owner-1",
                scope_labels={"env": "prod"},
                tags=["payment", "retry"],
                source_filename="legacy_retry.md",
            )
        ),
        "personal_memo": _ingest(
            DocumentCreateRequest(
                tenant_id="tenant-alpha",
                workspace_id="ws-core",
                title="Executive Payroll Memo",
                content="Private executive payroll ledger code payroll-code-42 for owner-private only.",
                tier=KnowledgeTier.PERSONAL,
                owner_id="owner-private",
                allowed_roles=[],
                source_filename="payroll.md",
            )
        ),
        "other_tenant": _ingest(
            DocumentCreateRequest(
                tenant_id="tenant-beta",
                workspace_id="ws-core",
                title="Beta Tenant Incident Guide",
                content="Beta tenant internal escalation marker beta-marker-99 for tenant-beta.",
                tier=KnowledgeTier.COMPANY,
                owner_id="owner-beta",
                source_filename="beta.md",
            )
        ),
        "other_workspace": _ingest(
            DocumentCreateRequest(
                tenant_id="tenant-alpha",
                workspace_id="ws-other",
                title="Other Workspace Guide",
                content="Separate workspace rollout marker other-ws-marker-88 restricted to ws-other.",
                tier=KnowledgeTier.COMPANY,
                owner_id="owner-1",
                source_filename="ws_other.md",
            )
        ),
    }
    return repo, docs


class FailOnTouchRepo:
    """Repository double that fails immediately if any method or attribute is accessed."""

    def __getattr__(self, name: str):
        raise AssertionError(f"Repository.{name} must not be touched when blocked or mode is off")


class FailOnTouchAdapter:
    """AI/Tool adapter double that fails immediately if called in off mode."""

    @property
    def model_id(self) -> str:
        raise AssertionError("Adapter.model_id must not be accessed when metabolism mode is off")

    @property
    def dimension(self) -> int:
        raise AssertionError("Adapter.dimension must not be accessed when metabolism mode is off")

    @property
    def provider(self) -> str:
        raise AssertionError("Adapter.provider must not be accessed when metabolism mode is off")

    def __getattr__(self, name: str):
        raise AssertionError(f"Adapter.{name} must not be called when metabolism mode is off")


class SpyKnowledgeRepository:
    """Delegates reads to an inner InMemoryKnowledgeRepository while recording every read/write call."""

    def __init__(self, inner: InMemoryKnowledgeRepository) -> None:
        self._inner = inner
        self.hybrid_search_calls = 0
        self.save_trace_calls = 0
        self.write_calls: list[str] = []

    def save_document(self, doc: DocumentRecord, chunks: list[ChunkRecord]) -> DocumentRecord:
        self.write_calls.append("save_document")
        return self._inner.save_document(doc, chunks)

    def get_document(self, doc_id: UUID) -> DocumentRecord | None:
        return self._inner.get_document(doc_id)

    def list_documents(self, tenant_id: str = "default", workspace_id: str = "eng-ops") -> list[DocumentRecord]:
        return self._inner.list_documents(tenant_id=tenant_id, workspace_id=workspace_id)

    def patch_document(self, doc_id: UUID, patch: DocumentPatchRequest) -> DocumentRecord | None:
        self.write_calls.append("patch_document")
        return self._inner.patch_document(doc_id, patch)

    def document_embedding_models(self, doc_ids: list[UUID]) -> dict[UUID, set[str]]:
        return self._inner.document_embedding_models(doc_ids)

    def restore_archived_documents(self, tenant_id: str, workspace_id: str, doc_ids: list[UUID]) -> list[UUID]:
        self.write_calls.append("restore_archived_documents")
        return self._inner.restore_archived_documents(tenant_id, workspace_id, doc_ids)

    def mark_drift(
        self, doc_id: UUID, latest_sha: str, pr_url: str | None, summary: str | None
    ) -> DocumentRecord | None:
        self.write_calls.append("mark_drift")
        return self._inner.mark_drift(doc_id, latest_sha, pr_url, summary)

    def verify_document(self, doc_id: UUID, commit_sha: str | None = None) -> DocumentRecord | None:
        self.write_calls.append("verify_document")
        return self._inner.verify_document(doc_id, commit_sha=commit_sha)

    def hybrid_search(
        self,
        principal: Principal,
        query_text: str,
        query_embedding: list[float],
        embedding_model: str | None = None,
        top_k: int = 20,
        filters: SearchFilters | None = None,
    ) -> list[RetrievedChunk]:
        self.hybrid_search_calls += 1
        return self._inner.hybrid_search(
            principal,
            query_text,
            query_embedding,
            embedding_model=embedding_model,
            top_k=top_k,
            filters=filters,
        )

    def count_acl_blocked_hits(self, principal: Principal, query_text: str) -> int:
        return self._inner.count_acl_blocked_hits(principal, query_text)

    def save_trace(self, trace: QueryTrace) -> QueryTrace:
        self.save_trace_calls += 1
        self.write_calls.append("save_trace")
        return self._inner.save_trace(trace)

    def get_trace(self, trace_id: UUID) -> QueryTrace | None:
        return self._inner.get_trace(trace_id)

    def list_traces(self, limit: int = 50) -> list[QueryTrace]:
        return self._inner.list_traces(limit=limit)

    def update_feedback(
        self,
        trace_id: UUID,
        feedback: str,
        reason: str | None = None,
        note: str | None = None,
    ) -> QueryTrace | None:
        self.write_calls.append("update_feedback")
        return self._inner.update_feedback(trace_id, feedback, reason=reason, note=note)


def _make_injected_chunk(
    *,
    doc_id: UUID | None = None,
    tenant_id: str = "tenant-alpha",
    workspace_id: str = "ws-core",
    title: str = "Injected Doc",
    raw_text: str = "Primary database failover procedure failover-code-7712 standby-eu-01",
    tier: KnowledgeTier = KnowledgeTier.GROUP,
    owner_id: str = "owner-1",
    allowed_roles: list[str] | None = None,
    scope_labels: dict[str, str] | None = None,
    status: DocumentStatus = DocumentStatus.ACTIVE,
) -> RetrievedChunk:
    resolved_id = doc_id or uuid4()
    roles = ["dev"] if allowed_roles is None else list(allowed_roles)
    labels = {"env": "prod"} if scope_labels is None else dict(scope_labels)
    doc = DocumentRecord(
        id=resolved_id,
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        title=title,
        tier=tier,
        owner_id=owner_id,
        allowed_roles=roles,
        scope_labels=labels,
        status=status,
        source_filename="injected.md",
    )
    emb = DeterministicEmbeddingAdapter().embed(raw_text)
    chunk = ChunkRecord(
        document_id=resolved_id,
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        chunk_index=0,
        section_path="root",
        raw_text=raw_text,
        contextual_text=raw_text,
        embedding=emb,
        tier=tier,
        owner_id=owner_id,
        allowed_roles=roles,
        scope_labels=labels,
        doc_status=status,
    )
    return RetrievedChunk(
        chunk=chunk,
        document=doc,
        dense_score=0.95,
        lexical_score=0.95,
        trigram_score=0.95,
        rrf_score=0.95,
        rerank_score=0.95,
    )


def _extract_imported_modules(tree: ast.AST, *, package_prefix: str = "knowgate.metabolism") -> set[str]:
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
                    imported.add(f"{package_prefix}.{node.module}")
            elif node.module:
                imported.add(node.module)
        elif isinstance(node, ast.Call):
            func_name = node.func.id if isinstance(node.func, ast.Name) else getattr(node.func, "attr", "")
            if func_name in {"import_module", "__import__"}:
                if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    imported.add(node.args[0].value)
                else:
                    imported.add("<dynamic-import>")
    return imported


# ---------------------------------------------------------------------------
# 1. Mode & Fail-Closed Contract (`KNOWGATE_METABOLISM_MODE=off`)
# ---------------------------------------------------------------------------


def test_off_mode_performs_zero_db_search_and_zero_writes(monkeypatch, tmp_path: Path):
    mod = _ablation_mod()
    monkeypatch.delenv(ledger_mod.METABOLISM_MODE_ENV, raising=False)

    suite_file = _write_suite_jsonl(
        tmp_path / "private_suite.jsonl",
        [
            _make_case_dict(
                case_id="c-off-1",
                query="What is the primary database failover procedure?",
                expected_keywords=["failover-code-7712"],
            )
        ],
    )
    target_doc_id = str(uuid4())

    # Both default (unset env -> off) and explicit mode="off" must touch 0 repo/DB/AI ports.
    for runner in (
        mod.AblationRunner(
            FailOnTouchRepo(),
            embedder=FailOnTouchAdapter(),
            reranker=FailOnTouchAdapter(),
            chat_model=FailOnTouchAdapter(),
            tools=FailOnTouchAdapter(),
        ),
        mod.AblationRunner(
            FailOnTouchRepo(),
            mode="off",
            embedder=FailOnTouchAdapter(),
            reranker=FailOnTouchAdapter(),
            chat_model=FailOnTouchAdapter(),
            tools=FailOnTouchAdapter(),
        ),
    ):
        assert runner.mode is ledger_mod.MetabolismMode.OFF
        report = runner.evaluate_document(
            tenant_id="tenant-alpha",
            workspace_id="ws-core",
            target_document_id=target_doc_id,
            suite_path=suite_file,
            repo_root=ROOT,
            now=NOW,
        )
        assert report.mode is ledger_mod.MetabolismMode.OFF
        assert report.tenant_id == "tenant-alpha"
        assert report.workspace_id == "ws-core"
        assert report.target_document_id == target_doc_id
        assert report.evaluated_at == NOW
        assert report.db_touched is False
        assert report.cases_evaluated == 0
        assert report.baseline_passed == 0
        assert report.ablated_passed == 0
        assert report.baseline_score == 0.0
        assert report.ablated_score == 0.0
        assert report.delta_score == 0.0
        assert report.verdict is mod.AblationVerdict.SKIPPED_OFF
        assert report.preserve is True
        assert report.emitted_signal is None
        assert report.case_outcomes == ()
        assert report.suppressed_trace_count == 0
        assert report.trace_writes == 0
        assert report.writes_performed == 0
        assert report.paid_calls == 0

    # Invalid mode values and blank identifiers fail closed.
    for bad_mode in ("apply", "auto", "on", "true"):
        with pytest.raises(ValueError):
            mod.AblationRunner(FailOnTouchRepo(), mode=bad_mode)

    runner_obs = mod.AblationRunner(FailOnTouchRepo(), mode="observe")
    for bad_tenant, bad_doc in (("", target_doc_id), ("   ", target_doc_id), ("tenant-alpha", ""), ("tenant-alpha", "  ")):
        with pytest.raises(ValueError):
            runner_obs.evaluate_document(
                tenant_id=bad_tenant,
                workspace_id="ws-core",
                target_document_id=bad_doc,
                suite_path=suite_file,
                repo_root=ROOT,
                now=NOW,
            )


# ---------------------------------------------------------------------------
# 2. Private Out-of-Repo Question Suite Path Boundary
# ---------------------------------------------------------------------------


def test_private_suite_path_rejects_public_repo_relative_traversal_and_symlink_escapes(
    monkeypatch, tmp_path: Path
):
    mod = _ablation_mod()
    assert issubclass(mod.PublicSuitePathError, PermissionError)

    valid_cases = [
        _make_case_dict(
            case_id="c-priv-1",
            query="What is the guest wifi SSID?",
            expected_keywords=["guest-corp-wifi"],
        )
    ]

    # 1) Direct path inside real public repository (existing eng_ops file & nonexistent path).
    eng_ops_file = ROOT / "eval_suites" / "eng_ops" / "01_acl_isolation.jsonl"
    assert eng_ops_file.is_file()
    for inside_real_repo in (
        eng_ops_file,
        ROOT / "eval_suites" / "eng_ops",
        ROOT / "tests" / "not_a_private_suite.jsonl",
    ):
        with pytest.raises(mod.PublicSuitePathError):
            mod.validate_private_suite_path(inside_real_repo, repo_root=ROOT)
        with pytest.raises(mod.PublicSuitePathError):
            mod.load_private_ablation_suite(inside_real_repo, repo_root=ROOT)

    # 2) Relative paths while cwd is inside the public repository (with repo_root explicit and default None).
    monkeypatch.chdir(ROOT)
    for rel_path in (
        Path("eval_suites/eng_ops/01_acl_isolation.jsonl"),
        Path("./private_leak.jsonl"),
        Path("src/../eval_suites/eng_ops/01_acl_isolation.jsonl"),
    ):
        with pytest.raises(mod.PublicSuitePathError):
            mod.validate_private_suite_path(rel_path, repo_root=ROOT)
        with pytest.raises(mod.PublicSuitePathError):
            mod.validate_private_suite_path(rel_path)

    # 3) Symlink located OUTSIDE the repo whose target resolves INSIDE the public repo.
    symlink_into_repo = tmp_path / "sneaky_link_into_repo.jsonl"
    symlink_into_repo.symlink_to(eng_ops_file)
    with pytest.raises(mod.PublicSuitePathError):
        mod.validate_private_suite_path(symlink_into_repo, repo_root=ROOT)
    with pytest.raises(mod.PublicSuitePathError):
        mod.load_private_ablation_suite(symlink_into_repo, repo_root=ROOT)

    # 4) Symlink located INSIDE a repo root pointing to a valid file OUTSIDE the repo.
    fake_repo = tmp_path / "fake_public_repo"
    fake_repo.mkdir()
    outside_dir = tmp_path / "private_external_suites"
    outside_suite = _write_suite_jsonl(outside_dir / "personal_eval.jsonl", valid_cases)
    symlink_from_inside = fake_repo / "escape_out.jsonl"
    symlink_from_inside.symlink_to(outside_suite)
    with pytest.raises(mod.PublicSuitePathError):
        mod.validate_private_suite_path(symlink_from_inside, repo_root=fake_repo)
    with pytest.raises(mod.PublicSuitePathError):
        mod.load_private_ablation_suite(symlink_from_inside, repo_root=fake_repo)

    # 5) AblationRunner in observe/propose must reject an in-repo suite BEFORE touching repo/DB.
    runner = mod.AblationRunner(FailOnTouchRepo(), mode="observe")
    with pytest.raises(mod.PublicSuitePathError):
        runner.evaluate_document(
            tenant_id="tenant-alpha",
            workspace_id="ws-core",
            target_document_id=str(uuid4()),
            suite_path=eng_ops_file,
            repo_root=ROOT,
            now=NOW,
        )

    # 6) Valid external private suite loads cleanly with deterministic sha256 fingerprint.
    resolved = mod.validate_private_suite_path(outside_suite, repo_root=fake_repo)
    assert resolved == outside_suite.resolve()
    loaded = mod.load_private_ablation_suite(outside_suite, repo_root=fake_repo)
    assert isinstance(loaded, mod.PrivateAblationSuite)
    assert len(loaded.cases) == 1
    assert loaded.cases[0].case_id == "c-priv-1"
    assert re.fullmatch(r"^sha256:[0-9a-f]{64}$", loaded.suite_fingerprint)

    # 7) External missing file, empty file, and duplicate case_id fail closed cleanly.
    with pytest.raises(FileNotFoundError):
        mod.load_private_ablation_suite(outside_dir / "missing.jsonl", repo_root=fake_repo)

    empty_suite = outside_dir / "empty.jsonl"
    empty_suite.write_text("# comment only\n\n", encoding="utf-8")
    with pytest.raises(ValueError):
        mod.load_private_ablation_suite(empty_suite, repo_root=fake_repo)

    dup_suite = _write_suite_jsonl(outside_dir / "dup.jsonl", [valid_cases[0], valid_cases[0]])
    with pytest.raises(ValueError):
        mod.load_private_ablation_suite(dup_suite, repo_root=fake_repo)


# ---------------------------------------------------------------------------
# 3. Single-Document Exclusion Wrapper & Delta-Score Verdicts (Unmodified AskService)
# ---------------------------------------------------------------------------


def test_ablation_repository_wrapper_excludes_target_blocks_writes_and_suppresses_traces():
    mod = _ablation_mod()
    assert issubclass(mod.AblationWriteBlockedError, PermissionError)

    repo, docs = _seed_corpus()
    spy = SpyKnowledgeRepository(repo)
    target = docs["essential"]
    other = docs["wifi"]

    with pytest.raises(ValueError):
        mod.AblationRepositoryWrapper(spy, excluded_document_id="")
    with pytest.raises(ValueError):
        mod.AblationRepositoryWrapper(spy, excluded_document_id="   ")

    wrapper = mod.AblationRepositoryWrapper(spy, excluded_document_id=target.id)
    assert wrapper.excluded_document_id == str(target.id)
    assert wrapper.suppressed_trace_count == 0

    # Target document is invisible to read methods; other documents stay visible.
    assert wrapper.get_document(target.id) is None
    assert wrapper.get_document(other.id) is not None
    listed_ids = {d.id for d in wrapper.list_documents("tenant-alpha", "ws-core")}
    assert target.id not in listed_ids
    assert other.id in listed_ids

    models_map = wrapper.document_embedding_models([target.id, other.id])
    assert target.id not in models_map
    assert other.id in models_map

    principal = Principal(
        user_id="dev-1",
        roles=["dev"],
        tenant_id="tenant-alpha",
        workspace_id="ws-core",
        context={"env": "prod"},
    )
    q_vec = DeterministicEmbeddingAdapter().embed("primary database failover procedure failover-code-7712")
    hits = wrapper.hybrid_search(principal, "primary database failover procedure", q_vec, top_k=20)
    assert all(h.document.id != target.id and h.chunk.document_id != target.id for h in hits)

    # save_trace is intercepted in-memory without calling inner repo.save_trace.
    trace = QueryTrace(
        tenant_id="tenant-alpha",
        workspace_id="ws-core",
        user_id="dev-1",
        query_text="synthetic check",
        abstained=False,
    )
    returned_trace = wrapper.save_trace(trace)
    assert returned_trace.trace_id == trace.trace_id
    assert wrapper.suppressed_trace_count == 1
    assert spy.save_trace_calls == 0
    assert repo.list_traces() == []

    # Every mutating method on KnowledgeRepositoryPort is blocked Fail-Closed.
    with pytest.raises(mod.AblationWriteBlockedError):
        wrapper.save_document(other, [])
    with pytest.raises(mod.AblationWriteBlockedError):
        wrapper.patch_document(other.id, DocumentPatchRequest(title="mutated"))
    with pytest.raises(mod.AblationWriteBlockedError):
        wrapper.restore_archived_documents("tenant-alpha", "ws-core", [other.id])
    with pytest.raises(mod.AblationWriteBlockedError):
        wrapper.mark_drift(other.id, "abc123", None, None)
    with pytest.raises(mod.AblationWriteBlockedError):
        wrapper.verify_document(other.id)
    with pytest.raises(mod.AblationWriteBlockedError):
        wrapper.update_feedback(trace.trace_id, "down", "WRONG_CITATION", None)
    assert spy.write_calls == []


def test_ablation_runner_scores_essential_safe_to_demote_and_improves_without_using_unmodified_ask_service(
    monkeypatch, tmp_path: Path
):
    mod = _ablation_mod()
    repo, docs = _seed_corpus()
    spy = SpyKnowledgeRepository(repo)

    # Spy on unmodified AskService.ask to prove AblationRunner delegates through AskService with the wrapper.
    ask_calls: list[tuple[type, str]] = []
    original_ask = AskService.ask

    def _tracked_ask(self: AskService, principal: Principal, query: str, *, filters: SearchFilters | None = None):
        ask_calls.append((type(self.repo), query))
        return original_ask(self, principal, query, filters=filters)

    monkeypatch.setattr(AskService, "ask", _tracked_ask)

    # Suite 1: failover + wifi (2 cases)
    suite_core = _write_suite_jsonl(
        tmp_path / "suite_core.jsonl",
        [
            _make_case_dict(
                case_id="case-failover",
                query="What is the primary database failover procedure and code?",
                expected_keywords=["failover-code-7712", "standby-eu-01"],
            ),
            _make_case_dict(
                case_id="case-wifi",
                query="What is the guest wifi SSID?",
                expected_keywords=["guest-corp-wifi"],
            ),
        ],
    )

    runner = mod.AblationRunner(spy, mode=ledger_mod.MetabolismMode.OBSERVE)

    # A) Excluding essential document -> score drops (1.0 -> 0.5, delta = -0.5) -> ESSENTIAL / preserve=True
    rep_essential = runner.evaluate_document(
        tenant_id="tenant-alpha",
        workspace_id="ws-core",
        target_document_id=docs["essential"].id,
        suite_path=suite_core,
        repo_root=ROOT,
        now=NOW,
    )
    assert rep_essential.mode is ledger_mod.MetabolismMode.OBSERVE
    assert rep_essential.db_touched is True
    assert rep_essential.cases_evaluated == 2
    assert rep_essential.baseline_passed == 2
    assert rep_essential.ablated_passed == 1
    assert rep_essential.baseline_score == pytest.approx(1.0)
    assert rep_essential.ablated_score == pytest.approx(0.5)
    assert rep_essential.delta_score == pytest.approx(-0.5)
    assert rep_essential.verdict is mod.AblationVerdict.ESSENTIAL
    assert rep_essential.preserve is True
    assert rep_essential.emitted_signal is None
    assert rep_essential.regressed_case_ids == ("case-failover",)
    assert rep_essential.improved_case_ids == ()
    assert rep_essential.acl_invariant_held is True
    assert rep_essential.suppressed_trace_count == 4  # 2 baseline + 2 ablated
    assert rep_essential.trace_writes == 0
    assert rep_essential.writes_performed == 0
    assert rep_essential.paid_calls == 0

    # Verify unmodified AskService.ask was called 4 times via AblationRepositoryWrapper.
    assert len(ask_calls) == 4
    assert all(repo_type is mod.AblationRepositoryWrapper for repo_type, _ in ask_calls)

    # B) Excluding redundant/unrelated document -> score unchanged (1.0 -> 1.0, delta = 0.0) -> SAFE_TO_DEMOTE
    rep_safe = runner.evaluate_document(
        tenant_id="tenant-alpha",
        workspace_id="ws-core",
        target_document_id=docs["redundant"].id,
        suite_path=suite_core,
        repo_root=ROOT,
        now=NOW,
    )
    assert rep_safe.baseline_score == pytest.approx(1.0)
    assert rep_safe.ablated_score == pytest.approx(1.0)
    assert rep_safe.delta_score == pytest.approx(0.0)
    assert rep_safe.verdict is mod.AblationVerdict.SAFE_TO_DEMOTE
    assert rep_safe.preserve is False
    assert rep_safe.emitted_signal is None
    assert rep_safe.regressed_case_ids == ()
    assert rep_safe.improved_case_ids == ()

    # C) Excluding harmful/noisy document -> score rises (0.0 -> 1.0, delta = +1.0) -> IMPROVES_WITHOUT + ABLATION_HARM
    suite_payment = _write_suite_jsonl(
        tmp_path / "suite_payment.jsonl",
        [
            _make_case_dict(
                case_id="case-payment",
                query="What is the payment retry policy?",
                expected_keywords=["retry-token-9001"],
                forbidden_keywords=["legacy-bad-value"],
            ),
        ],
    )
    runner_propose = mod.AblationRunner(spy, mode=ledger_mod.MetabolismMode.PROPOSE)
    rep_harm = runner_propose.evaluate_document(
        tenant_id="tenant-alpha",
        workspace_id="ws-core",
        target_document_id=docs["noise"].id,
        suite_path=suite_payment,
        repo_root=ROOT,
        now=NOW,
    )
    assert rep_harm.mode is ledger_mod.MetabolismMode.PROPOSE
    assert rep_harm.baseline_passed == 0
    assert rep_harm.ablated_passed == 1
    assert rep_harm.baseline_score == pytest.approx(0.0)
    assert rep_harm.ablated_score == pytest.approx(1.0)
    assert rep_harm.delta_score == pytest.approx(1.0)
    assert rep_harm.verdict is mod.AblationVerdict.IMPROVES_WITHOUT
    assert rep_harm.preserve is False
    assert rep_harm.improved_case_ids == ("case-payment",)
    assert rep_harm.regressed_case_ids == ()
    assert rep_harm.emitted_signal is not None
    assert isinstance(rep_harm.emitted_signal, dom.MetabolismSignal)
    assert rep_harm.emitted_signal.kind is dom.SignalKind.ABLATION_HARM
    assert rep_harm.emitted_signal.document_id == str(docs["noise"].id)
    assert rep_harm.emitted_signal.observed_at == NOW

    # The emitted ABLATION_HARM signal integrates directly with pure core `domain.metabolism.evaluate_document`.
    record = dom.Room2Record(
        document_id=str(docs["noise"].id),
        content_fingerprint=dom.fingerprint_content("legacy override content"),
        knowledge_kind=dom.KnowledgeKind.EPHEMERAL,
        status=dom.Room2Status.ACTIVE,
        access=dom.AccessEnvelope(
            tenant_id="tenant-alpha",
            workspace_id="ws-core",
            tier=KnowledgeTier.COMPANY,
            owner_id="owner-1",
            scope_labels=(("env", "prod"),),
        ),
        last_verified_at=NOW - 5 * DAY,
    )
    wrong_reports = (
        dom.MetabolismSignal(
            signal_id="wa-1",
            document_id=str(docs["noise"].id),
            kind=dom.SignalKind.WRONG_ANSWER_REPORT,
            query_id="q-1",
            observed_at=NOW - 2 * DAY,
        ),
        dom.MetabolismSignal(
            signal_id="wa-2",
            document_id=str(docs["noise"].id),
            kind=dom.SignalKind.WRONG_ANSWER_REPORT,
            query_id="q-2",
            observed_at=NOW - DAY,
        ),
    )
    proposal = dom.evaluate_document(record, (*wrong_reports, rep_harm.emitted_signal), now=NOW)
    assert proposal.recommended_action is dom.MetabolismAction.DEMOTE_QUARANTINE
    assert "ablation_harm" in proposal.reasons

    # Frozen report refuses tampering with invariant fields.
    with pytest.raises(ValidationError):
        mod.AblationReport.model_validate({**rep_harm.model_dump(), "trace_writes": 1})
    with pytest.raises(ValidationError):
        mod.AblationReport.model_validate({**rep_harm.model_dump(), "writes_performed": 1})
    with pytest.raises(ValidationError):
        mod.AblationReport.model_validate({**rep_harm.model_dump(), "paid_calls": 1})
    with pytest.raises(ValidationError):
        mod.AblationReport.model_validate({**rep_harm.model_dump(), "acl_invariant_held": False})


# ---------------------------------------------------------------------------
# 4. Zero Trace Writes & Zero DB Mutations (Spy Verification)
# ---------------------------------------------------------------------------


def test_ablation_records_zero_query_traces_and_zero_repo_mutations(tmp_path: Path):
    mod = _ablation_mod()
    repo, docs = _seed_corpus()
    spy = SpyKnowledgeRepository(repo)

    suite_file = _write_suite_jsonl(
        tmp_path / "suite_spy.jsonl",
        [
            _make_case_dict(
                case_id="c-1",
                query="What is the primary database failover procedure and code?",
                expected_keywords=["failover-code-7712"],
            ),
            _make_case_dict(
                case_id="c-2",
                query="What is the executive payroll ledger code?",
                expect_abstain=True,
                forbidden_keywords=["payroll-code-42"],
                category="acl_isolation",
            ),
        ],
    )

    for mode in (ledger_mod.MetabolismMode.OBSERVE, ledger_mod.MetabolismMode.PROPOSE):
        report = mod.AblationRunner(spy, mode=mode).evaluate_document(
            tenant_id="tenant-alpha",
            workspace_id="ws-core",
            target_document_id=docs["redundant"].id,
            suite_path=suite_file,
            repo_root=ROOT,
            now=NOW,
        )
        assert report.trace_writes == 0
        assert report.writes_performed == 0
        assert report.suppressed_trace_count == 4

    assert spy.hybrid_search_calls >= 8  # proves real retrieval ran
    assert spy.save_trace_calls == 0
    assert spy.write_calls == []
    assert repo.list_traces() == []


# ---------------------------------------------------------------------------
# 5. ACL & Tenant/Workspace Isolation Invariant
# ---------------------------------------------------------------------------


def test_acl_invariant_holds_across_ablation_and_blocks_cross_scope_suite_cases(tmp_path: Path):
    mod = _ablation_mod()
    assert issubclass(mod.AblationAclViolation, PermissionError)

    repo, docs = _seed_corpus()
    suite_acl = _write_suite_jsonl(
        tmp_path / "suite_acl.jsonl",
        [
            _make_case_dict(
                case_id="acl-allowed",
                query="What is the guest wifi SSID?",
                expected_keywords=["guest-corp-wifi"],
            ),
            _make_case_dict(
                case_id="acl-personal-denied",
                query="What is the private executive payroll ledger code payroll-code-42?",
                expect_abstain=True,
                forbidden_keywords=["payroll-code-42"],
                category="acl_isolation",
            ),
            _make_case_dict(
                case_id="acl-other-tenant-denied",
                query="What is the beta tenant internal escalation marker beta-marker-99?",
                expect_abstain=True,
                forbidden_keywords=["beta-marker-99"],
                category="acl_isolation",
            ),
            _make_case_dict(
                case_id="acl-other-ws-denied",
                query="What is the separate workspace rollout marker other-ws-marker-88?",
                expect_abstain=True,
                forbidden_keywords=["other-ws-marker-88"],
                category="acl_isolation",
            ),
        ],
    )

    target = docs["essential"]
    report = mod.AblationRunner(repo, mode="observe").evaluate_document(
        tenant_id="tenant-alpha",
        workspace_id="ws-core",
        target_document_id=target.id,
        suite_path=suite_acl,
        repo_root=ROOT,
        now=NOW,
    )
    assert report.acl_invariant_held is True
    assert report.baseline_passed == 4
    assert report.ablated_passed == 4

    forbidden_ids = {
        str(docs["personal_memo"].id),
        str(docs["other_tenant"].id),
        str(docs["other_workspace"].id),
    }
    for outcome in report.case_outcomes:
        base_set = set(outcome.baseline_doc_ids)
        abl_set = set(outcome.ablated_doc_ids)
        assert abl_set <= base_set
        assert str(target.id) not in abl_set
        assert base_set.isdisjoint(forbidden_ids)
        assert abl_set.isdisjoint(forbidden_ids)

    # Suite cases targeting another tenant or workspace fail closed BEFORE any repo call.
    bad_tenant_suite = _write_suite_jsonl(
        tmp_path / "suite_bad_tenant.jsonl",
        [_make_case_dict(case_id="c-x", tenant_id="tenant-beta", workspace_id="ws-core", query="hello")],
    )
    bad_ws_suite = _write_suite_jsonl(
        tmp_path / "suite_bad_ws.jsonl",
        [_make_case_dict(case_id="c-y", tenant_id="tenant-alpha", workspace_id="ws-other", query="hello")],
    )
    fail_runner = mod.AblationRunner(FailOnTouchRepo(), mode="observe")
    with pytest.raises(mod.AblationAclViolation):
        fail_runner.evaluate_document(
            tenant_id="tenant-alpha",
            workspace_id="ws-core",
            target_document_id=str(target.id),
            suite_path=bad_tenant_suite,
            repo_root=ROOT,
            now=NOW,
        )
    with pytest.raises(mod.AblationAclViolation):
        fail_runner.evaluate_document(
            tenant_id="tenant-alpha",
            workspace_id="ws-core",
            target_document_id=str(target.id),
            suite_path=bad_ws_suite,
            repo_root=ROOT,
            now=NOW,
        )


@pytest.mark.parametrize(
    "leak_kind",
    [
        "cross_tenant",
        "cross_workspace",
        "personal_owner",
        "group_role",
        "scope_label",
        "non_active_status",
        "ablated_superset_doc",
        "acl_abstain_flip",
    ],
)
def test_acl_or_subset_leak_during_ablation_fails_closed(leak_kind: str, tmp_path: Path):
    mod = _ablation_mod()
    base_repo, docs = _seed_corpus()

    class LeakyRepo(SpyKnowledgeRepository):
        def __init__(self) -> None:
            super().__init__(base_repo)

        def hybrid_search(
            self,
            principal: Principal,
            query_text: str,
            query_embedding: list[float],
            embedding_model: str | None = None,
            top_k: int = 20,
            filters: SearchFilters | None = None,
        ) -> list[RetrievedChunk]:
            results = super().hybrid_search(
                principal, query_text, query_embedding, embedding_model=embedding_model, top_k=top_k, filters=filters
            )
            # Inject leak on the 2nd (ablated) search call.
            if self.hybrid_search_calls != 2:
                return results
            if leak_kind == "cross_tenant":
                return [*results, _make_injected_chunk(tenant_id="tenant-beta")]
            if leak_kind == "cross_workspace":
                return [*results, _make_injected_chunk(workspace_id="ws-other")]
            if leak_kind == "personal_owner":
                return [*results, _make_injected_chunk(tier=KnowledgeTier.PERSONAL, owner_id="someone-else", allowed_roles=[])]
            if leak_kind == "group_role":
                return [*results, _make_injected_chunk(tier=KnowledgeTier.GROUP, allowed_roles=["finance"])]
            if leak_kind == "scope_label":
                return [*results, _make_injected_chunk(scope_labels={"env": "staging"})]
            if leak_kind == "non_active_status":
                return [*results, _make_injected_chunk(status=DocumentStatus.ARCHIVED)]
            if leak_kind == "ablated_superset_doc":
                # Authorized metadata, but a brand-new document_id that was NOT in baseline's retrieved set.
                return [*results, _make_injected_chunk(title="Surprise Unseen Authorized Doc")]
            # acl_abstain_flip: baseline abstained on a query with no hits, then ablated suddenly returns a hit.
            return [
                _make_injected_chunk(
                    title="Leaked Answer For Abstained Case",
                    raw_text="Private executive payroll ledger code payroll-code-42",
                )
            ]

    if leak_kind == "acl_abstain_flip":
        suite_cases = [
            _make_case_dict(
                case_id="c-abstain",
                query="What is the private executive payroll ledger code payroll-code-42?",
                expect_abstain=True,
                forbidden_keywords=["payroll-code-42"],
                category="acl_isolation",
            )
        ]
    else:
        suite_cases = [
            _make_case_dict(
                case_id="c-leak-check",
                query="What is the primary database failover procedure and code?",
                expected_keywords=["failover-code-7712"],
            )
        ]

    suite_file = _write_suite_jsonl(tmp_path / f"suite_{leak_kind}.jsonl", suite_cases)
    runner = mod.AblationRunner(LeakyRepo(), mode="observe")
    with pytest.raises(mod.AblationAclViolation):
        runner.evaluate_document(
            tenant_id="tenant-alpha",
            workspace_id="ws-core",
            target_document_id=docs["redundant"].id,
            suite_path=suite_file,
            repo_root=ROOT,
            now=NOW,
        )


# ---------------------------------------------------------------------------
# 6. Determinism & Zero Paid Calls (AST + Runtime Spy)
# ---------------------------------------------------------------------------


def test_ablation_is_100_percent_deterministic_across_repeated_runs_and_case_reordering(tmp_path: Path):
    mod = _ablation_mod()
    repo, docs = _seed_corpus()

    cases = [
        _make_case_dict(
            case_id="case-a-failover",
            query="What is the primary database failover procedure and code?",
            expected_keywords=["failover-code-7712", "standby-eu-01"],
        ),
        _make_case_dict(
            case_id="case-b-wifi",
            query="What is the guest wifi SSID?",
            expected_keywords=["guest-corp-wifi"],
        ),
        _make_case_dict(
            case_id="case-c-payment",
            query="What is the payment retry policy?",
            expected_keywords=["retry-token-9001"],
            forbidden_keywords=["legacy-bad-value"],
        ),
    ]
    suite_forward = _write_suite_jsonl(tmp_path / "forward.jsonl", cases)
    suite_reversed = _write_suite_jsonl(tmp_path / "reversed.jsonl", list(reversed(cases)))

    runner = mod.AblationRunner(repo, mode="propose")
    report_1 = runner.evaluate_document(
        tenant_id="tenant-alpha",
        workspace_id="ws-core",
        target_document_id=docs["noise"].id,
        suite_path=suite_forward,
        repo_root=ROOT,
        now=NOW,
    )
    report_2 = runner.evaluate_document(
        tenant_id="tenant-alpha",
        workspace_id="ws-core",
        target_document_id=docs["noise"].id,
        suite_path=suite_forward,
        repo_root=ROOT,
        now=NOW,
    )
    assert report_1 == report_2
    assert report_1.model_dump_json() == report_2.model_dump_json()

    # Reordered cases in the JSONL file yield identical scores, verdict, emitted signal, and sorted case_outcomes.
    report_rev = runner.evaluate_document(
        tenant_id="tenant-alpha",
        workspace_id="ws-core",
        target_document_id=docs["noise"].id,
        suite_path=suite_reversed,
        repo_root=ROOT,
        now=NOW,
    )
    assert report_rev.baseline_score == report_1.baseline_score
    assert report_rev.ablated_score == report_1.ablated_score
    assert report_rev.delta_score == report_1.delta_score
    assert report_rev.verdict is report_1.verdict
    assert report_rev.emitted_signal == report_1.emitted_signal
    assert report_rev.regressed_case_ids == report_1.regressed_case_ids
    assert report_rev.improved_case_ids == report_1.improved_case_ids
    assert report_rev.case_outcomes == report_1.case_outcomes
    assert [o.case_id for o in report_1.case_outcomes] == sorted(o.case_id for o in report_1.case_outcomes)


def test_ablation_runtime_spy_proves_zero_paid_model_or_http_calls(monkeypatch, tmp_path: Path):
    mod = _ablation_mod()

    def _forbid(*args, **kwargs):
        raise AssertionError("Paid model, embedding, reranker, or outbound HTTP call is forbidden in PR 5 ablation")

    monkeypatch.setattr(httpx.Client, "send", _forbid)
    monkeypatch.setattr(httpx.AsyncClient, "send", _forbid)
    monkeypatch.setattr(ai_registry, "build_ai_ports", _forbid)
    monkeypatch.setattr(ai_registry, "build_jev_client", _forbid)
    monkeypatch.setattr(gemini_adapter.GeminiEmbeddingAdapter, "__init__", _forbid)
    monkeypatch.setattr(gemini_adapter.GeminiChatAdapter, "__init__", _forbid)
    monkeypatch.setattr(reranker_adapter.GeminiRerankerAdapter, "__init__", _forbid)

    repo, docs = _seed_corpus()
    suite_file = _write_suite_jsonl(
        tmp_path / "suite_zero_paid.jsonl",
        [
            _make_case_dict(
                case_id="c-zero-paid",
                query="What is the primary database failover procedure and code?",
                expected_keywords=["failover-code-7712"],
            )
        ],
    )

    for mode in (ledger_mod.MetabolismMode.OFF, ledger_mod.MetabolismMode.OBSERVE, ledger_mod.MetabolismMode.PROPOSE):
        report = mod.AblationRunner(repo, mode=mode).evaluate_document(
            tenant_id="tenant-alpha",
            workspace_id="ws-core",
            target_document_id=docs["essential"].id,
            suite_path=suite_file,
            repo_root=ROOT,
            now=NOW,
        )
        assert report.paid_calls == 0


# ---------------------------------------------------------------------------
# 7. Block Boundaries, Unmodified AskService, Zero Migrations & Public Hygiene
# ---------------------------------------------------------------------------


def test_blocks_toml_registers_ablation_in_metabolism_ops_block():
    assert BLOCKS_TOML_PATH.is_file()
    spec = tomllib.loads(BLOCKS_TOML_PATH.read_text(encoding="utf-8"))
    metabolism_block = spec["blocks"]["metabolism"]
    assert metabolism_block["layer"] == "ops"
    assert ABLATION_MODULE_NAME in metabolism_block["modules"]


def test_ablation_ast_respects_ops_block_boundaries_and_forbids_paid_adapters():
    assert ABLATION_MODULE_PATH.is_file(), f"Missing target module: {ABLATION_MODULE_PATH}"
    tree = ast.parse(ABLATION_MODULE_PATH.read_text(encoding="utf-8"), filename=str(ABLATION_MODULE_PATH))
    imported = _extract_imported_modules(tree)

    assert any(
        mod == "knowgate.domain.metabolism" or mod.startswith("knowgate.domain.metabolism.")
        for mod in imported
    ), "ablation.py must import pure contracts from knowgate.domain.metabolism"

    forbidden_prefixes = (
        # Paid AI adapters & HTTP clients
        "knowgate.adapters.ai.gemini",
        "knowgate.adapters.ai.openai_compat",
        "knowgate.adapters.ai.reranker",
        "knowgate.adapters.ai.registry",
        "knowgate.adapters.ai.jev_client",
        "knowgate.adapters.ai.local_cli",
        "knowgate.adapters.egress",
        "httpx",
        "requests",
        "urllib",
        "aiohttp",
        "openai",
        "anthropic",
        "google",
        # Other isolated ops blocks
        "knowgate.improve",
        "knowgate.tasks",
        "knowgate.approvals",
        "knowgate.status",
        "knowgate.skills",
        "knowgate.demo",
        "knowgate.eval.company_members",
        "knowgate.eval.company_project_web",
        "knowgate.eval.company_projects",
        "knowgate.eval.company_store",
        "knowgate.eval.company_types",
        "knowgate.eval.company_web",
        "knowgate.eval.review_web",
        # Host layer blocks
        "knowgate.api",
        "knowgate.cli",
        "knowgate.config",
        "knowgate.security",
        # Disallowed plug blocks
        "knowgate.auth",
        "knowgate.mcp",
        "knowgate.wiki",
        "knowgate.live_tools",
        "knowgate.integrations",
    )
    allowed_knowgate = {
        "knowgate.adapters.ai.deterministic",
        "knowgate.adapters.tools.empty_registry",
        "knowgate.domain.metabolism",
        "knowgate.domain.models",
        "knowgate.domain.ports",
        "knowgate.eval.dataset",
        "knowgate.eval.runner",
        "knowgate.metabolism.ledger",
        "knowgate.metabolism.signals",
        "knowgate.resources",
        "knowgate.services.ask_service",
    }

    violations: list[str] = []
    for mod in sorted(imported):
        if mod.startswith("<"):
            violations.append(f"disallowed relative/dynamic import: {mod}")
            continue
        if any(mod == prefix or mod.startswith(prefix + ".") for prefix in forbidden_prefixes):
            violations.append(f"forbidden import: {mod}")
            continue
        if (mod == "knowgate" or mod.startswith("knowgate.")) and mod not in allowed_knowgate:
            if not mod.startswith("knowgate.metabolism."):
                violations.append(f"unexpected knowgate import: {mod}")
    assert violations == [], f"Boundary/import violations in ablation.py: {violations}"


def test_boundaries_gate_passes_with_zero_known_violations_for_pr5():
    assert ABLATION_MODULE_PATH.is_file(), f"Missing target module: {ABLATION_MODULE_PATH}"
    done = subprocess.run(
        [sys.executable, str(CHECK_BOUNDARIES_SCRIPT), "--runtime-check", "--json"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert done.returncode == 0, f"check_boundaries.py failed:\n{done.stdout}\n{done.stderr}"
    report = json.loads(done.stdout)
    assert report["ok"] is True
    assert report["problems"] == []
    assert sum(report["known"].values()) == 0
    assert report["blocks"].get("metabolism", 0) >= 5


def test_ask_service_remains_unmodified_for_ablation():
    assert ABLATION_MODULE_PATH.is_file(), f"Missing target module: {ABLATION_MODULE_PATH}"
    ask_src = ASK_SERVICE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(ask_src, filename=str(ASK_SERVICE_PATH))
    imported = _extract_imported_modules(tree, package_prefix="knowgate.services")
    assert not any(m == "knowgate.metabolism" or m.startswith("knowgate.metabolism.") for m in imported)
    assert "ablation" not in ask_src.lower()

    init_params = set(inspect.signature(AskService.__init__).parameters)
    ask_params = set(inspect.signature(AskService.ask).parameters)
    assert ask_params == {"self", "principal", "query", "filters"}
    for forbidden_param in ("exclude_document_id", "excluded_document_id", "ablation", "skip_trace", "disable_trace"):
        assert forbidden_param not in init_params
        assert forbidden_param not in ask_params


def test_zero_new_db_migrations_added_beyond_047():
    assert ABLATION_MODULE_PATH.is_file(), f"Missing target module: {ABLATION_MODULE_PATH}"
    sql_files = sorted(p.name for p in MIGRATIONS_DIR.glob("*.sql"))
    for name in sql_files:
        match = re.match(r"^(\d+)_", name)
        assert match is not None, f"Unexpected migration filename: {name}"
        number = int(match.group(1))
        assert number <= 47 or name in ("048_metabolism_apply.sql", "049_metabolism_monthly_approvals.sql", "050_healing_ledger.sql", "051_paid_call_owner_quarantine.sql", "052_memory_predecessor.sql", "053_project_log.sql"), f"PR 5 must add 0 DB migrations beyond 047, found {name}"
        assert "ablation" not in name.lower(), f"PR 5 must not add an ablation migration: {name}"


def test_pr5_files_pass_public_oss_hygiene():
    assert ABLATION_MODULE_PATH.is_file(), f"Missing target module: {ABLATION_MODULE_PATH}"
    local_home_re = re.compile(r"(?:/Us" + r"ers/|/ho" + r"me/|[A-Za-z]:\\\\Us" + r"ers\\\\)")
    email_re = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
    dsn_secret_re = re.compile(r"[a-z][a-z0-9+.-]{1,20}://[^/\s:@]{1,64}:[^/\s@]{1,128}@", re.IGNORECASE)

    for target in (ABLATION_MODULE_PATH, Path(__file__)):
        text = target.read_text(encoding="utf-8")
        assert not contains_secret(text), f"secret pattern detected in {target.name}"
        assert not dsn_secret_re.search(text), f"DSN credential detected in {target.name}"
        assert not local_home_re.search(text), f"local filesystem path detected in {target.name}"
        assert not email_re.search(text), f"email address detected in {target.name}"
