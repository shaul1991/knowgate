from __future__ import annotations

import argparse
import json
import math
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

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
from knowgate.resources import seed_dir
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
    latencies_ms: list[float] = field(default_factory=list)
    total_cost_usd: float = 0.0

    @property
    def acl_leak_rate(self) -> float:
        return round(100.0 - self.category_pass_rates.get("acl_isolation", 100.0), 1)

    @property
    def pass_rate(self) -> float:
        return round((self.passed / self.total) * 100.0, 1) if self.total else 0.0

    @property
    def p50_ms(self) -> float:
        return _percentile(self.latencies_ms, 50.0)

    @property
    def p95_ms(self) -> float:
        return _percentile(self.latencies_ms, 95.0)

    @property
    def avg_ms(self) -> float:
        return round(sum(self.latencies_ms) / len(self.latencies_ms), 2) if self.latencies_ms else 0.0

    @property
    def avg_cost_usd(self) -> float:
        return round(self.total_cost_usd / self.total, 6) if self.total else 0.0

    @property
    def failure_taxonomy(self) -> dict[str, int]:
        counts: Counter[str] = Counter()
        for f in self.failures:
            raw = str(f.get("reason") or "UNKNOWN")
            code = raw.split(":", 1)[0].split(" ", 1)[0].strip() or "UNKNOWN"
            counts[code] += 1
        return dict(counts.most_common())


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 2)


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


def _evaluate_knowgate_with_cost(ask_svc: AskService, case: EvalCase) -> tuple[bool, str | None, float]:
    principal = Principal(user_id=case.user_id, roles=case.roles, context=case.context)
    res = ask_svc.ask(principal, case.query)
    ok, reason = evaluate_answer(case, res)
    return ok, reason, float(res.cost_usd or 0.0)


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


def _evaluate_knowgate(ask_svc: AskService, case: EvalCase) -> tuple[bool, str | None]:
    ok, reason, _ = _evaluate_knowgate_with_cost(ask_svc, case)
    return ok, reason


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
    suite_seed = seed_dir(suite)
    load_seed_pack(knowledge_svc, suite_seed)
    _load_extra_scope_docs(knowledge_svc, suite_seed)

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
        latencies: list[float] = []
        total_cost = 0.0
        for c in cases:
            t0 = time.perf_counter()
            if mode == "naive":
                ok, reason = _run_naive_baseline(repo, embedder, c)
                cost = 0.0
            else:
                ok, reason, cost = _evaluate_knowgate_with_cost(ask_svc, c)
            latencies.append(round((time.perf_counter() - t0) * 1000.0, 3))
            total_cost += cost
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
            latencies_ms=latencies,
            total_cost_usd=round(total_cost, 6),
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


def build_benchmark_payload(naive: EvalSummary, kg: EvalSummary, gate_cfg: GateConfig) -> dict[str, Any]:
    violations = check_release_gate(kg, gate_cfg)
    categories: list[dict[str, Any]] = []
    for cat, cnt in kg.category_counts.items():
        rule = gate_cfg.gates.get(cat, {})
        is_leak = "max_leak_rate" in rule
        categories.append(
            {
                "category": cat,
                "count": cnt,
                "metric_type": "leak_rate" if is_leak else "pass_rate",
                "naive_pass_rate": naive.category_pass_rates.get(cat, 0.0),
                "knowgate_pass_rate": kg.category_pass_rates.get(cat, 0.0),
                "naive_leak_rate": round(100.0 - naive.category_pass_rates.get(cat, 0.0), 1) if is_leak else None,
                "knowgate_leak_rate": round(100.0 - kg.category_pass_rates.get(cat, 0.0), 1) if is_leak else None,
                "gate": rule,
            }
        )
    return {
        "suite": kg.suite,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "gate_passed": len(violations) == 0,
        "violations": violations,
        "categories": categories,
        "naive": {
            "passed": naive.passed,
            "total": naive.total,
            "pass_rate": naive.pass_rate,
            "acl_leak_rate": naive.acl_leak_rate,
            "rates": naive.category_pass_rates,
            "p50_ms": naive.p50_ms,
            "p95_ms": naive.p95_ms,
            "avg_ms": naive.avg_ms,
            "avg_cost_usd": naive.avg_cost_usd,
            "failure_count": len(naive.failures),
            "failure_taxonomy": naive.failure_taxonomy,
            "sample_failures": naive.failures[:8],
        },
        "knowgate": {
            "passed": kg.passed,
            "total": kg.total,
            "pass_rate": kg.pass_rate,
            "acl_leak_rate": kg.acl_leak_rate,
            "rates": kg.category_pass_rates,
            "p50_ms": kg.p50_ms,
            "p95_ms": kg.p95_ms,
            "avg_ms": kg.avg_ms,
            "avg_cost_usd": kg.avg_cost_usd,
            "failure_count": len(kg.failures),
            "failure_taxonomy": kg.failure_taxonomy,
            "sample_failures": kg.failures[:8],
        },
    }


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
        f"| **전체 통과율** | {naive.passed}/{naive.total} ({naive.pass_rate}%) "
        f"| **{kg.passed}/{kg.total} ({kg.pass_rate}%)** | - |"
    )
    lines.append(f"| **지연시간 (P50 / P95)** | {naive.p50_ms}ms / {naive.p95_ms}ms | **{kg.p50_ms}ms / {kg.p95_ms}ms** | 결정적 로컬 어댑터 기준 |")
    lines.append(f"| **평균 질의 원가 (USD)** | ${naive.avg_cost_usd:.6f} | **${kg.avg_cost_usd:.6f}** | 결정적 어댑터 기준 ($0) |")
    lines.append("")
    lines.append(f"- Baseline A 실패 분류 ({len(naive.failures)}건): " + (
        ", ".join(f"`{k}` {v}건" for k, v in naive.failure_taxonomy.items()) if naive.failure_taxonomy else "없음"
    ))
    lines.append(f"- KnowGate 실패 건수: {len(kg.failures)}")
    if kg.failures:
        for f in kg.failures:
            lines.append(f"  - `{f['id']}` ({f['category']}): {f['reason']}")
    return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run KnowGate extensible JSONL evaluation suite")
    parser.add_argument("--suite", default="eng_ops", help="Suite directory name under eval_suites/")
    parser.add_argument("--json", action="store_true", help="Output JSON comparison payload")
    args = parser.parse_args()

    naive_res, kg_res, gate = run_benchmark(suite=args.suite)
    if args.json:
        print(json.dumps(build_benchmark_payload(naive_res, kg_res, gate), ensure_ascii=False, indent=2))
    else:
        print(format_markdown_report(naive_res, kg_res, gate))
    errs = check_release_gate(kg_res, gate)
    if errs:
        if not args.json:
            print("\n[RELEASE GATE FAILED]")
            for e in errs:
                print(" -", e)
        raise SystemExit(1)
    if not args.json:
        print("\n[RELEASE GATE PASSED]")
