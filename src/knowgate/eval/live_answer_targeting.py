"""Run the public answer-targeting fixtures through PostgreSQL and real model adapters."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from secrets import token_urlsafe
from uuid import uuid4

import psycopg
from fastapi.testclient import TestClient

from knowgate.api.app import create_app
from knowgate.config import Settings, get_settings
from knowgate.domain.models import AbstainReason, AskResponse, ChatRequest, ChatResponse, RetrievedChunk
from knowgate.domain.ports import ChatModelPort, RerankerPort
from knowgate.eval.dataset import EvalCase, load_eval_suite
from knowgate.eval.runner import evaluate_answer
from knowgate.services.seed_loader import load_seed_pack

SUITE = "answer_targeting"
DATABASE_ENV = "KNOWGATE_EVAL_DATABASE_URL"
SEED_DIR = Path(__file__).resolve().parents[3] / "seed" / SUITE


class EvaluationError(RuntimeError):
    """Evaluation setup or transport failure with a message safe for the report."""


def _chunk_summary(item: RetrievedChunk) -> dict:
    return {
        "title": item.document.title,
        "source": item.document.source_filename,
        "section": item.chunk.section_path,
        "dense_score": round(item.dense_score, 4),
        "lexical_score": round(item.lexical_score, 4),
        "rrf_score": round(item.rrf_score, 6),
    }


class RecordingReranker:
    """Snapshot the search results and the top-k reranked context for one serial request."""

    def __init__(self, inner: RerankerPort, top_k: int) -> None:
        self.inner = inner
        self.top_k = top_k
        self.reset()

    def reset(self) -> None:
        self.candidates: list[dict] = []
        self.reranked: list[dict] = []

    def rerank(self, query: str, candidates: list[RetrievedChunk]) -> list[RetrievedChunk]:
        self.candidates = [_chunk_summary(item) for item in candidates]
        ranked = self.inner.rerank(query, candidates)
        self.reranked = [
            {**_chunk_summary(item), "rerank_score": item.rerank_score}
            for item in ranked[: self.top_k]
        ]
        return ranked


class RecordingChatModel:
    def __init__(self, inner: ChatModelPort) -> None:
        self.inner = inner
        self.outcome = "not_called"

    @property
    def provider(self) -> str:
        return self.inner.provider

    @property
    def model_id(self) -> str:
        return self.inner.model_id

    def complete(self, request: ChatRequest) -> ChatResponse:
        self.outcome = "provider_error"
        result = self.inner.complete(request)
        self.outcome = "insufficient_evidence_marker" if "INSUFFICIENT_EVIDENCE" in result.text else "generated"
        return result


def _failure_stage(case: EvalCase, response: AskResponse, recorder: RecordingReranker) -> str:
    if response.abstain_reason in (AbstainReason.OUT_OF_SCOPE.value, AbstainReason.OUT_OF_SCOPE_LIVE.value):
        return "intent_gate"
    for stage, chunks in (("retrieval", recorder.candidates), ("rerank", recorder.reranked)):
        if any(not any(expected in chunk["title"] for chunk in chunks) for expected in case.expected_doc_substrings):
            return stage
    if response.abstain_reason == AbstainReason.LOW_RELEVANCE.value:
        return "relevance_gate"
    return "generation_or_citation"


def _ask(client: TestClient, transport: str, case: EvalCase, token: str) -> AskResponse:
    headers = {"Authorization": f"Bearer {token}"}
    args = {"query": case.query, "context": case.context}
    if transport == "rest":
        response = client.post("/api/v1/ask", headers=headers, json=args)
    else:
        response = client.post("/mcp", headers=headers, json={
            "jsonrpc": "2.0",
            "id": case.id,
            "method": "tools/call",
            "params": {"name": "ask_knowgate", "arguments": args},
        })
    if response.status_code != 200:
        raise EvaluationError(f"HTTP {response.status_code}")
    payload = response.json()
    if transport == "mcp":
        result = payload.get("result")
        if result is None or result.get("isError"):
            raise EvaluationError("MCP tool call failed")
        payload = json.loads(result["content"][0]["text"])
    return AskResponse.model_validate(payload)


def _run_case(
    client: TestClient, transport: str, case: EvalCase, token: str,
    reranker: RecordingReranker, chat: RecordingChatModel,
) -> dict:
    reranker.reset()
    chat.outcome = "not_called"
    row = {"id": case.id, "transport": transport}
    try:
        response = _ask(client, transport, case, token)
    except EvaluationError as exc:
        row.update(passed=False, stage="request_error", reason=str(exc))
    except Exception as exc:
        # Provider errors and validation errors can contain credentials or request bodies.
        row.update(passed=False, stage="request_error", reason=type(exc).__name__)
    else:
        passed, reason = evaluate_answer(case, response)
        row.update(
            passed=passed,
            stage=None if passed else _failure_stage(case, response, reranker),
            reason=reason,
            abstained=response.abstained,
            abstain_reason=response.abstain_reason,
            citations=[{"title": cite.document_title, "section": cite.section_path} for cite in response.citations],
            latency_ms=response.latency_ms,
        )
    return {**row, "candidates": reranker.candidates, "reranked": reranker.reranked, "generation": chat.outcome}


def _database_info(database_url: str) -> dict:
    with psycopg.connect(database_url, connect_timeout=10) as conn:
        postgres, pgvector, forced_rls = conn.execute(
            """SELECT current_setting('server_version'),
                      (SELECT extversion FROM pg_extension WHERE extname = 'vector'),
                      (SELECT relrowsecurity AND relforcerowsecurity FROM pg_class
                       WHERE oid = to_regclass('document_chunks'))"""
        ).fetchone()
    if not pgvector or not forced_rls:
        raise EvaluationError("The evaluation database needs pgvector and Forced RLS on document_chunks.")
    return {"postgres": postgres, "pgvector": pgvector, "forced_rls": forced_rls}


def _evaluation_settings(
    settings: Settings, database_url: str, tenant: str, tokens: dict[str, EvalCase],
) -> Settings:
    """Preserve model credentials, but never route a synthetic run to configured service integrations."""
    return settings.model_copy(update={
        "knowgate_deployment": "local",
        "knowgate_storage_backend": "postgres",
        "knowgate_database_url": database_url,
        "knowgate_auto_seed": False,
        "knowgate_default_tenant": tenant,
        "knowgate_default_workspace": "eng-ops",
        "knowgate_auth_mode": "token",
        "knowgate_authz_mode": "token_roles",
        "knowgate_api_tokens": json.dumps({
            token: {"user_id": case.user_id, "roles": case.roles, "tenant_id": tenant}
            for token, case in tokens.items()
        }),
        "knowgate_auth_email_enabled": False,
        "knowgate_auth_oidc_enabled": False,
        "knowgate_evaluation_enabled": False,
        "knowgate_status_page_enabled": False,
        "knowgate_incidents_enabled": False,
        "knowgate_task_hub_enabled": False,
        "knowgate_memory_write_enabled": False,
        "knowgate_slack_bot_enabled": False,
        "knowgate_teams_bot_enabled": False,
        "knowgate_jev_profile": "company",
        "knowgate_rerank_provider": "deterministic",
        "knowgate_rerank_threshold": 0.28,
        "knowgate_top_k": 5,
        "gemini_embed_task_types": True,
        "jev_api_key": "",
        "typesafe_api_key": "",
    })


def run_live(settings: Settings, database_url: str) -> dict:
    if not database_url.strip():
        raise EvaluationError(f"Set {DATABASE_ENV} to a disposable evaluation database.")
    if settings.knowgate_embed_provider != "gemini":
        raise EvaluationError("Set KNOWGATE_EMBED_PROVIDER=gemini for live embeddings.")
    if settings.knowgate_chat_provider not in {"gemini", "openai_compat", "claude_cli", "agy_cli"}:
        raise EvaluationError("Set KNOWGATE_CHAT_PROVIDER to a real chat adapter.")

    cases, _ = load_eval_suite(SUITE)
    tenant = f"eval-{uuid4().hex}"
    tokens = {token_urlsafe(24): case for case in cases}
    cfg = _evaluation_settings(settings, database_url, tenant, tokens)
    app = create_app(cfg)
    ask = app.state.ask_service
    repo = app.state.repo
    reranker = RecordingReranker(ask.reranker, ask.top_k)
    chat = RecordingChatModel(ask.chat_model)
    ask.reranker = reranker
    ask.chat_model = chat
    with repo, TestClient(app) as client:
        database = _database_info(database_url)
        expected = len(json.loads((SEED_DIR / "manifest.json").read_text(encoding="utf-8")))
        seeded = load_seed_pack(app.state.knowledge_service, SEED_DIR, tenant_id=tenant)
        if not seeded or seeded != expected:
            raise EvaluationError(f"Incomplete synthetic seed: loaded {seeded} of {expected} documents.")
        rows = [
            _run_case(client, transport, case, token, reranker, chat)
            for transport in ("rest", "mcp")
            for token, case in tokens.items()
        ]

    return {
        "suite": SUITE,
        "database": database,
        "seeded_documents": seeded,
        "embed_model": ask.embedder.model_id,
        "chat_provider": chat.provider,
        "chat_model": chat.model_id,
        "reranker": type(reranker.inner).__name__,
        "relevance_threshold": ask.rerank_threshold,
        "top_k": ask.top_k,
        "intent_classifier": "fallback (no external classifier)",
        "passed": sum(row["passed"] for row in rows),
        "total": len(rows),
        "results": rows,
    }


def main() -> int:
    database_url = os.getenv(DATABASE_ENV, "").strip()
    if not database_url:
        print(f"Set {DATABASE_ENV} to a disposable, migrated PostgreSQL database using the app role.", file=sys.stderr)
        return 2
    try:
        report = run_live(get_settings(), database_url)
    except EvaluationError as exc:
        print(f"Evaluation could not start: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"Evaluation setup failed: {type(exc).__name__}. Check database access and model configuration.", file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if any(row["stage"] == "request_error" for row in report["results"]):
        return 2
    return int(report["passed"] != report["total"])


if __name__ == "__main__":
    raise SystemExit(main())
