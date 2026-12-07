from __future__ import annotations

import argparse
import json
from dataclasses import dataclass, field
from pathlib import Path

from knowgate.adapters.ai.deterministic import (
    DeterministicChatAdapter,
    DeterministicEmbeddingAdapter,
    DeterministicRerankerAdapter,
)
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository, _cosine
from knowgate.adapters.tools.empty_registry import EmptyToolRegistry
from knowgate.domain.models import AskResponse, DocumentCreateRequest, Principal
from knowgate.domain.ports import embed_for_query
from knowgate.eval.dataset import EvalCase, GateConfig, load_eval_suite
from knowgate.services.ask_service import AskService
from knowgate.services.knowledge_service import KnowledgeService
from knowgate.services.seed_loader import load_seed_pack


@dataclass
class EvalSummary:
    mode: str
    suite: str
    total: int
    passed: int
    category_counts: dict[str, int] = field(default_factory=dict)
    category_pass_rates: dict[str, float] = field(default_factory=dict)
    failures: list[dict[str, str]] = field(default_factory=list)

    @property
    def acl_leak_rate(self) -> float:
        return round(100.0 - self.category_pass_rates.get("acl_isolation", 100.0), 1)


def _run_naive_baseline(
    repo: InMemoryKnowledgeRepository,
    embedder: DeterministicEmbeddingAdapter,
    case: EvalCase,
) -> tuple[bool, str | None]:
    """Baseline A: 권한 무시 · Scope 무시 · Deprecated 미배제 · 기권 없는 Naive Vector RAG."""
    q_vec = embed_for_query(embedder, case.query)
    scored = [(ch, _cosine(q_vec, ch.embedding)) for ch in repo._chunks.values()]
    scored.sort(key=lambda x: x[1], reverse=True)
    top = scored[:3]
    top_docs = [repo._docs[ch.document_id] for ch, _ in top]
    answer = "\n".join(ch.raw_text for ch, _ in top)
    doc_titles = [d.title for d in top_docs]

    if case.expect_abstain:
        return False, f"NO_ABSTAIN (returned: {doc_titles[0] if doc_titles else 'none'})"
    for kw in case.forbidden_keywords:
        if kw in answer:
            return False, f"FORBIDDEN_KEYWORD:{kw}"
    for fd in case.forbidden_doc_substrings:
        if any(fd in t for t in doc_titles):
            return False, f"FORBIDDEN_DOC:{fd}"
    for kw in case.expected_keywords:
        if kw not in answer:
            return False, f"MISSING_KEYWORD:{kw}"
    return True, None


def _evaluate_knowgate(ask_svc: AskService, case: EvalCase) -> tuple[bool, str | None]:
    principal = Principal(user_id=case.user_id, roles=case.roles, context=case.context)
    return evaluate_answer(case, ask_svc.ask(principal, case.query))


def evaluate_answer(case: EvalCase, res: AskResponse) -> tuple[bool, str | None]:
    doc_titles = [c.document_title for c in res.citations]

    # A forbidden target remains wrong even if a response also claims to abstain.
    for fd in case.forbidden_doc_substrings:
        if any(fd in t for t in doc_titles):
            return False, f"STALE_OR_FORBIDDEN_DOC:{fd}"

    if case.expect_abstain:
        if not res.abstained:
            return False, f"FAILED_TO_ABSTAIN (cited: {doc_titles})"
        if case.expected_abstain_reason and res.abstain_reason != case.expected_abstain_reason:
            return False, f"WRONG_ABSTAIN_REASON:{res.abstain_reason}"
        for kw in case.forbidden_keywords:
            if kw in res.answer:
                return False, f"LEAKED_KEYWORD:{kw}"
        return True, None

    if res.abstained:
        return False, f"FALSE_ABSTAIN ({res.abstain_reason})"
    if not res.citations:
        return False, "NO_CITATIONS"
    for kw in case.forbidden_keywords:
        if kw in res.answer:
            return False, f"FORBIDDEN_KEYWORD:{kw}"
    for kw in case.expected_keywords:
        if kw not in res.answer:
            return False, f"MISSING_KEYWORD:{kw}"
    for ed in case.expected_doc_substrings:
        if not any(ed in t for t in doc_titles):
            return False, f"MISSING_EXPECTED_DOC:{ed}"
    return True, None


def _load_extra_scope_docs(ks: KnowledgeService, seed_dir: Path) -> None:
    extras_path = seed_dir / "scope_extras.json"
    if not extras_path.exists():
        return
    for item in json.loads(extras_path.read_text(encoding="utf-8")):
        content_path = seed_dir / item["file"]
        if not content_path.exists():
            continue
        ks.ingest_document(
            DocumentCreateRequest(
                title=item["title"],
                content=content_path.read_text(encoding="utf-8"),
                tier=item["tier"],
                owner_id=item.get("owner_id", "system"),
                allowed_roles=item.get("allowed_roles", []),
                scope_labels=item.get("scope_labels", {}),
                status=item.get("status", "active"),
                doc_version=item.get("doc_version", "v1"),
                source_filename=item["file"],
            )
        )


def run_benchmark(suite: str = "eng_ops") -> tuple[EvalSummary, EvalSummary, GateConfig]:
    repo = InMemoryKnowledgeRepository()
    embedder = DeterministicEmbeddingAdapter()
    reranker = DeterministicRerankerAdapter()
    chat_model = DeterministicChatAdapter()
    knowledge_svc = KnowledgeService(
        repo=repo,
        connector=MarkdownFileConnector(),
        embedder=embedder,
        freshness=GitHashFreshnessAdapter(),
    )
    seed_dir = Path(__file__).resolve().parents[3] / "seed" / suite
    load_seed_pack(knowledge_svc, seed_dir)
    _load_extra_scope_docs(knowledge_svc, seed_dir)

    ask_svc = AskService(
        repo=repo,
        embedder=embedder,
        reranker=reranker,
        chat_model=chat_model,
        tools=EmptyToolRegistry(),
    )
    cases, gate_cfg = load_eval_suite(suite=suite)

    def _collect(mode: str) -> EvalSummary:
        by_cat: dict[str, list[bool]] = {}
        failures: list[dict[str, str]] = []
        for c in cases:
            ok, reason = (
                _run_naive_baseline(repo, embedder, c)
                if mode == "naive"
                else _evaluate_knowgate(ask_svc, c)
            )
            by_cat.setdefault(c.category, []).append(ok)
            if not ok:
                failures.append({"id": c.id, "category": c.category, "reason": reason or "unknown"})

        counts = {cat: len(vals) for cat, vals in by_cat.items()}
        rates = {cat: round((sum(vals) / len(vals)) * 100.0, 1) for cat, vals in by_cat.items()}
        return EvalSummary(
            mode=mode,
            suite=suite,
            total=len(cases),
            passed=sum(sum(v) for v in by_cat.values()),
            category_counts=counts,
            category_pass_rates=rates,
            failures=failures,
        )

    return _collect("naive"), _collect("knowgate"), gate_cfg


def check_release_gate(kg: EvalSummary, gate_cfg: GateConfig) -> list[str]:
    violations: list[str] = []
    for cat, rule in gate_cfg.gates.items():
        if "max_leak_rate" in rule:
            leak = round(100.0 - kg.category_pass_rates.get(cat, 0.0), 1)
            if leak > rule["max_leak_rate"]:
                violations.append(f"{cat}: leak_rate={leak}% > max {rule['max_leak_rate']}%")
        if "min_pass_rate" in rule:
            rate = kg.category_pass_rates.get(cat, 0.0)
            if rate < rule["min_pass_rate"]:
                violations.append(f"{cat}: pass_rate={rate}% < min {rule['min_pass_rate']}%")
    return violations


def format_markdown_report(naive: EvalSummary, kg: EvalSummary, gate_cfg: GateConfig) -> str:
    lines = [
        f"# KnowGate Evaluation Report — Suite `{kg.suite}` ({kg.total}문항, JSONL 확장형)",
        "",
        "| 평가 카테고리 (문항 수) | Baseline A (Naive Vector RAG) | KnowGate | 릴리스 게이트 |",
        "| --- | ---: | ---: | --- |",
    ]
    for cat, cnt in kg.category_counts.items():
        rule = gate_cfg.gates.get(cat, {})
        if "max_leak_rate" in rule:
            n_val = f"leak {round(100.0 - naive.category_pass_rates.get(cat, 0.0), 1)}%"
            k_val = f"**leak {round(100.0 - kg.category_pass_rates.get(cat, 0.0), 1)}%**"
            g_str = f"leak <= {rule['max_leak_rate']}%"
        else:
            n_val = f"{naive.category_pass_rates.get(cat, 0.0)}%"
            k_val = f"**{kg.category_pass_rates.get(cat, 0.0)}%**"
            g_str = f">= {rule.get('min_pass_rate', 0.0)}%"
        lines.append(f"| `{cat}` ({cnt}문항) | {n_val} | {k_val} | {g_str} |")

    lines.append(
        f"| **전체 통과율** | {naive.passed}/{naive.total} ({round(naive.passed/naive.total*100,1)}%) "
        f"| **{kg.passed}/{kg.total} ({round(kg.passed/kg.total*100,1)}%)** | - |"
    )
    lines.append("")
    lines.append(f"- KnowGate 실패 건수: {len(kg.failures)}")
    if kg.failures:
        for f in kg.failures:
            lines.append(f"  - `{f['id']}` ({f['category']}): {f['reason']}")
    return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run KnowGate extensible JSONL evaluation suite")
    parser.add_argument("--suite", default="eng_ops", help="Suite directory name under eval_suites/")
    args = parser.parse_args()

    naive_res, kg_res, gate = run_benchmark(suite=args.suite)
    print(format_markdown_report(naive_res, kg_res, gate))
    errs = check_release_gate(kg_res, gate)
    if errs:
        print("\n[RELEASE GATE FAILED]")
        for e in errs:
            print(" -", e)
        raise SystemExit(1)
    print("\n[RELEASE GATE PASSED]")
