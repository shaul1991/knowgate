from __future__ import annotations

import logging
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from knowgate.adapters.ai.failure import REASONS, classify
from knowgate.adapters.ai.reranker import GeminiRerankerAdapter
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain.models import (
    ChatRequest,
    ChunkRecord,
    DocumentRecord,
    KnowledgeTier,
    RetrievedChunk,
)
from knowgate.domain.ports import (
    ChatModelPort,
    EmbeddingPort,
    KnowledgeRepositoryPort,
    RerankerPort,
    embed_for_query,
)
from knowgate.services.jev_classifier import KnowGateJevClassifier
from knowgate.status.activity import McpActivityStore, sanitize_client_label, sanitize_summary
from knowgate.status.rules import OperatingRulesStore, summarize_skill_taxonomy
from knowgate.status.skill_catalog import SkillCatalogStore
from knowgate.tasks.service import TaskHubService, extract_oversight

if TYPE_CHECKING:
    from knowgate.config import Settings

logger = logging.getLogger(__name__)

_COMMIT_RE = re.compile(r"^[0-9a-f]{7,40}$")
_SEMVER_RE = re.compile(r"^v?(\d+(?:\.\d+){1,3})")


def _semver_key(raw: str) -> tuple[int, ...] | None:
    m = _SEMVER_RE.match((raw or "").strip())
    if not m:
        return None
    parts = [int(p) for p in m.group(1).split(".")]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def _safe_error(exc: Exception) -> str:
    reason, code = classify(exc)
    return (f"HTTP {code} · " if code else "") + REASONS[reason]


def _read_deployed_commit(cfg: Settings) -> str:
    if cfg.knowgate_deployed_commit.strip():
        return cfg.knowgate_deployed_commit.strip()[:40]
    for candidate in (Path(cfg.knowgate_deployed_commit_file), Path("/opt/knowgate/DEPLOYED_COMMIT")):
        try:
            if candidate.is_file():
                val = candidate.read_text(encoding="utf-8").strip()
                if _COMMIT_RE.match(val):
                    return val[:12]
        except OSError:
            continue
    return "unknown"


class StatusService:
    """KnowGate 개인/운영 인스턴스의 인프라·AI 파이프라인·외부 연동·MCP 도구 종합 상태 점검 서비스."""

    def __init__(
        self,
        *,
        cfg: Settings,
        repo: KnowledgeRepositoryPort,
        embedder: EmbeddingPort,
        reranker: RerankerPort,
        chat_model: ChatModelPort,
        jev_classifier: KnowGateJevClassifier | None,
        task_hub: TaskHubService | None,
        mcp_tools: list[str],
        memory_write_enabled: bool,
        github_sink_enabled: bool,
        personal_workspaces: list[str],
        activity_store: McpActivityStore | None = None,
        rules_store: OperatingRulesStore | None = None,
        skill_catalog_store: SkillCatalogStore | None = None,
        tools_hash: str = "",
        server_version: str = "0.1.0",
        live_cache_ttl: float = 5.0,
    ) -> None:
        self.cfg = cfg
        self.repo = repo
        self.embedder = embedder
        self.reranker = reranker
        self.chat_model = chat_model
        self.jev_classifier = jev_classifier
        self.task_hub = task_hub
        self.mcp_tools = sorted(mcp_tools)
        self.memory_write_enabled = memory_write_enabled
        self.github_sink_enabled = github_sink_enabled
        self.personal_workspaces = list(personal_workspaces)
        self.activity_store = activity_store
        self.rules_store = rules_store
        self.skill_catalog_store = skill_catalog_store
        self.tools_hash = tools_hash.strip()[:24]
        self.server_version = server_version.strip()[:48] or "0.1.0"
        self.live_cache_ttl = live_cache_ttl
        self.approval_problem = ""
        self._lock = threading.Lock()
        self._live_cache: tuple[float, dict[str, Any]] | None = None

    def collect(self, *, live: bool = False) -> dict[str, Any]:
        if live and self.live_cache_ttl > 0:
            with self._lock:
                if self._live_cache is not None and (time.monotonic() - self._live_cache[0]) < self.live_cache_ttl:
                    cached = dict(self._live_cache[1])
                    cached["cached"] = True
                    return cached

        t0 = time.perf_counter()
        db_section = self._check_database()

        if live:
            with ThreadPoolExecutor(max_workers=5) as ex:
                fut_emb = ex.submit(self._check_embedding, True)
                fut_chat = ex.submit(self._check_chat, True)
                fut_rerank = ex.submit(self._check_reranker, True)
                fut_jev = ex.submit(self._check_jev, True)
                fut_jira = ex.submit(self._check_jira, True)
                ai_checks = [fut_emb.result(), fut_chat.result(), fut_rerank.result(), fut_jev.result()]
                jira_check, live_oversight = fut_jira.result()
        else:
            ai_checks = [
                self._check_embedding(False),
                self._check_chat(False),
                self._check_reranker(False),
                self._check_jev(False),
            ]
            jira_check, live_oversight = self._check_jira(False)

        integrations = [
            jira_check,
            {
                "id": "memory_write",
                "name": "MCP Memory Write (save_memory)",
                "status": "ok" if self.memory_write_enabled else "off",
                "detail": (
                    "Enabled (Postgres immediate RAG"
                    + (" + GitHub SSoT write-through)" if self.github_sink_enabled else ")")
                    if self.memory_write_enabled
                    else "Disabled"
                ),
            },
        ]

        if self.approval_problem:
            integrations.append(
                {
                    "id": "approval_inbox",
                    "name": "Approval inbox and relay",
                    "status": "fail",
                    "detail": f"Closed: {self.approval_problem}",
                }
            )

        overall = self._rollup_status(db_section["status"], ai_checks, integrations)
        activity_section = self._collect_activity(live_oversight=live_oversight)
        rules_summary = (
            self.rules_store.summary(self.cfg.knowgate_default_tenant)
            if self.rules_store is not None
            else {"total": 0, "enabled": 0, "disabled": 0}
        )
        deployed_commit = _read_deployed_commit(self.cfg)
        payload: dict[str, Any] = {
            "overall": overall,
            "mode": "live" if live else "passive",
            "cached": False,
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "check_duration_ms": round((time.perf_counter() - t0) * 1000, 1),
            "runtime": {
                "deployment": self.cfg.knowgate_deployment,
                "storage_backend": self.cfg.knowgate_storage_backend,
                "deployed_commit": deployed_commit,
                "server_version": self.server_version,
                "tools_hash": self.tools_hash,
                "tenant_id": self.cfg.knowgate_default_tenant,
                "default_workspace": self.cfg.knowgate_default_workspace,
                "personal_workspaces": self.personal_workspaces,
                "jev_profile": self.cfg.knowgate_jev_profile,
                "rerank_provider": self.cfg.knowgate_rerank_provider,
                "embed_provider": self.cfg.knowgate_embed_provider,
                "chat_provider": self.cfg.knowgate_chat_provider,
                "task_hub_record_to_knowledge": self.cfg.knowgate_task_hub_record_to_knowledge,
            },
            "database": db_section,
            "ai_components": ai_checks,
            "integrations": integrations,
            "mcp": {
                "tool_count": len(self.mcp_tools),
                "tools": self.mcp_tools,
            },
            "activity": activity_section,
            "rules_summary": rules_summary,
            "alm_overview": self._build_alm_overview(
                activity=activity_section,
                rules_summary=rules_summary,
                deployed_commit=deployed_commit,
            ),
        }
        if live and self.live_cache_ttl > 0:
            with self._lock:
                self._live_cache = (time.monotonic(), payload)
        return payload

    def _build_alm_overview(
        self,
        *,
        activity: dict[str, Any],
        rules_summary: dict[str, Any],
        deployed_commit: str,
    ) -> dict[str, Any]:
        tenant_id = self.cfg.knowgate_default_tenant
        catalog_skills: list[str] = []
        if self.skill_catalog_store is not None:
            try:
                catalog_skills = [e.skill_name for e in self.skill_catalog_store.list_catalog(tenant_id)]
            except Exception:  # noqa: BLE001
                catalog_skills = []

        learned_enabled = 0
        if self.rules_store is not None:
            try:
                tax = summarize_skill_taxonomy(self.rules_store.list_rules(tenant_id, enabled_only=False))
                learned_enabled = int(tax.get("learned_enabled", 0))
            except Exception:  # noqa: BLE001
                learned_enabled = 0

        sessions = activity.get("task_sessions") or []
        active_leases = sum(1 for s in sessions if s.get("active_lease"))

        stage_keywords: dict[str, tuple[str, ...]] = {
            "governance": ("alm-lifecycle", "agent-team", "research-standards"),
            "define": ("product-planner", "uiux-design"),
            "build": ("backend-engineering", "frontend-engineering", "modern-cryptography"),
            "verify": ("qa-automation", "ego-browser"),
            "release": ("devops-engineering",),
            "operate": ("growth-marketer",),
        }

        def _match_skills(key: str) -> list[str]:
            kws = stage_keywords[key]
            return [name for name in catalog_skills if any(kw in name for kw in kws)]

        enabled_rules = int(rules_summary.get("enabled", 0))
        total_rules = int(rules_summary.get("total", 0))
        stages = [
            {
                "stage": "0",
                "key": "governance",
                "label": "0. Align & Guard",
                "role_hint": "거버넌스 · 선조회 · 트랙 선택",
                "skills": _match_skills("governance"),
                "metric": f"활성 규칙 {enabled_rules}/{total_rules} · 선점 {active_leases}",
            },
            {
                "stage": "1",
                "key": "define",
                "label": "1. Define & Contract",
                "role_hint": "4대 리스크 · Pre-Mortem · 계약",
                "skills": _match_skills("define"),
                "metric": "Track A·B·D 적용 (maint 생략)",
            },
            {
                "stage": "2",
                "key": "build",
                "label": "2. Build & Loop",
                "role_hint": "수직 슬라이스 · 재현 루프",
                "skills": _match_skills("build"),
                "metric": "격리 worktree · Seam 테스트",
            },
            {
                "stage": "3",
                "key": "verify",
                "label": "3. Verify & Gate",
                "role_hint": "증거 5단계 게이트 · 로직/시각 분리",
                "skills": _match_skills("verify"),
                "metric": "CI · Eval · 브라우저 실측",
            },
            {
                "stage": "4",
                "key": "release",
                "label": "4. Release & Rollback",
                "role_hint": "백업 복원성 · 무중단 · 동기화",
                "skills": _match_skills("release"),
                "metric": f"배포 {deployed_commit[:7] if deployed_commit != 'unknown' else 'n/a'}",
            },
            {
                "stage": "5",
                "key": "operate",
                "label": "5. Operate · Grow · Learn · Retire",
                "role_hint": "관측 · 그로스 · 학습 역류 · 폐기",
                "skills": _match_skills("operate"),
                "metric": f"AI 학습 규칙 {learned_enabled}개",
            },
        ]
        tracks = [
            {"id": "new", "label": "alm:new", "name": "신규 개발", "path": "0→1→2→3→4→5"},
            {"id": "enhance", "label": "alm:enhance", "name": "기능 개선", "path": "0→1(경량)→2→3(부분)→4→5"},
            {"id": "maint", "label": "alm:maint", "name": "유지보수·버그", "path": "0→2→3(회귀)→4→5"},
            {"id": "retire", "label": "alm:retire", "name": "최적화·폐기", "path": "0→1(영향)→2→3(차단)→4→5(정리)"},
        ]
        return {
            "tracks": tracks,
            "stages": stages,
            "active_leases": active_leases,
            "learned_rules": learned_enabled,
            "catalog_skills_total": len(catalog_skills),
            "deployed_commit": deployed_commit,
        }

    @staticmethod
    def _rollup_status(
        db_status: str,
        ai_checks: list[dict[str, Any]],
        integrations: list[dict[str, Any]],
    ) -> str:
        if db_status == "fail":
            return "down"
        statuses = [db_status, *(c["status"] for c in ai_checks), *(c["status"] for c in integrations)]
        if "fail" in statuses or "warn" in statuses:
            return "degraded"
        return "ok"

    def _check_database(self) -> dict[str, Any]:
        t0 = time.perf_counter()
        if isinstance(self.repo, PostgresKnowledgeRepository):
            try:
                with self.repo._connect() as conn, conn.cursor() as cur:
                    cur.execute("SELECT set_config('app.admin_sync', 'on', true)")
                    cur.execute("SELECT 1 AS ok")
                    cur.execute(
                        "SELECT extname, extversion FROM pg_extension WHERE extname IN ('vector', 'pg_trgm') ORDER BY extname"
                    )
                    extensions = {r["extname"]: r["extversion"] for r in cur.fetchall()}
                    cur.execute(
                        "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'document_chunks'"
                    )
                    rls_row = cur.fetchone() or {}
                    cur.execute(
                        """
                        SELECT indexname FROM pg_indexes
                        WHERE tablename IN ('documents', 'document_chunks')
                          AND indexname IN ('idx_documents_tags', 'idx_chunks_tags', 'idx_chunks_trgm', 'idx_chunks_fts', 'idx_chunks_hnsw')
                        ORDER BY indexname
                        """
                    )
                    indexes = [r["indexname"] for r in cur.fetchall()]
                    cur.execute(
                        """
                        SELECT d.workspace_id,
                               count(*) FILTER (WHERE d.status = 'active') AS active_docs,
                               count(*) FILTER (WHERE d.status = 'archived') AS archived_docs,
                               count(*) FILTER (WHERE d.status = 'active' AND cardinality(d.tags) > 0) AS tagged_docs,
                               count(*) FILTER (WHERE d.status = 'active' AND d.effective_date IS NOT NULL) AS dated_docs,
                               max(d.updated_at) FILTER (WHERE d.status = 'active') AS last_updated_at
                        FROM documents d
                        WHERE d.tenant_id = %s
                        GROUP BY d.workspace_id
                        ORDER BY d.workspace_id
                        """,
                        (self.cfg.knowgate_default_tenant,),
                    )
                    ws_rows = cur.fetchall()
                    cur.execute(
                        """
                        SELECT workspace_id, count(*) AS chunk_count
                        FROM document_chunks
                        WHERE tenant_id = %s AND doc_status = 'active'
                        GROUP BY workspace_id
                        """,
                        (self.cfg.knowgate_default_tenant,),
                    )
                    chunk_map = {r["workspace_id"]: int(r["chunk_count"]) for r in cur.fetchall()}
                    cur.execute(
                        """
                        SELECT count(*) AS total_24h,
                               count(*) FILTER (WHERE NOT abstained) AS answered_24h,
                               count(*) FILTER (WHERE abstained) AS abstained_24h,
                               round(avg(NULLIF((latency_breakdown->>'total_ms')::double precision, 0))::numeric, 1) AS avg_ms_24h
                        FROM query_traces
                        WHERE tenant_id = %s AND created_at >= now() - interval '24 hours'
                        """,
                        (self.cfg.knowgate_default_tenant,),
                    )
                    trace_row = cur.fetchone() or {}

                workspaces = [
                    {
                        "workspace_id": r["workspace_id"],
                        "active_docs": int(r["active_docs"]),
                        "archived_docs": int(r["archived_docs"]),
                        "tagged_docs": int(r["tagged_docs"]),
                        "dated_docs": int(r["dated_docs"]),
                        "active_chunks": chunk_map.get(r["workspace_id"], 0),
                        "last_updated_at": r["last_updated_at"].isoformat() if r.get("last_updated_at") else None,
                    }
                    for r in ws_rows
                ]
                forced_rls = bool(rls_row.get("relrowsecurity") and rls_row.get("relforcerowsecurity"))
                has_extensions = "vector" in extensions and "pg_trgm" in extensions
                status = "ok" if (forced_rls and has_extensions) else "warn"
                return {
                    "backend": "postgres",
                    "status": status,
                    "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
                    "extensions": extensions,
                    "forced_rls": forced_rls,
                    "indexes": indexes,
                    "workspaces": workspaces,
                    "traces_24h": {
                        "total": int(trace_row.get("total_24h") or 0),
                        "answered": int(trace_row.get("answered_24h") or 0),
                        "abstained": int(trace_row.get("abstained_24h") or 0),
                        "avg_total_ms": float(trace_row["avg_ms_24h"]) if trace_row.get("avg_ms_24h") is not None else None,
                    },
                }
            except Exception as exc:
                logger.warning("Status DB check failed: %s", type(exc).__name__)
                return {
                    "backend": "postgres",
                    "status": "fail",
                    "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
                    "error": _safe_error(exc),
                    "workspaces": [],
                }

        # InMemory backend summary
        workspaces_out: list[dict[str, Any]] = []
        ws_names = sorted({*self.personal_workspaces, self.cfg.knowgate_default_workspace})
        for ws in ws_names:
            docs = self.repo.list_documents(tenant_id=self.cfg.knowgate_default_tenant, workspace_id=ws)
            active = [d for d in docs if d.status.value == "active"]
            archived = [d for d in docs if d.status.value == "archived"]
            chunks_map = getattr(self.repo, "_chunks", {})
            active_chunks = sum(
                1
                for ch in chunks_map.values()
                if ch.tenant_id == self.cfg.knowgate_default_tenant
                and ch.workspace_id == ws
                and ch.doc_status.value == "active"
            )
            workspaces_out.append(
                {
                    "workspace_id": ws,
                    "active_docs": len(active),
                    "archived_docs": len(archived),
                    "tagged_docs": sum(1 for d in active if d.tags),
                    "dated_docs": sum(1 for d in active if d.effective_date is not None),
                    "active_chunks": active_chunks,
                    "last_updated_at": max((d.updated_at for d in active), default=None).isoformat() if active else None,
                }
            )
        cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
        raw_traces = getattr(self.repo, "_traces", None)
        trace_iter = raw_traces.values() if isinstance(raw_traces, dict) else self.repo.list_traces(limit=10000)
        traces = []
        for t in trace_iter:
            if t.tenant_id != self.cfg.knowgate_default_tenant:
                continue
            ts = t.created_at if t.created_at.tzinfo is not None else t.created_at.replace(tzinfo=timezone.utc)
            if ts >= cutoff:
                traces.append(t)
        total_ms_vals = [
            float(ms)
            for t in traces
            if isinstance((ms := (t.latency_breakdown or {}).get("total_ms")), (int, float)) and float(ms) > 0
        ]
        avg_total_ms = round(sum(total_ms_vals) / len(total_ms_vals), 1) if total_ms_vals else None
        return {
            "backend": "memory",
            "status": "ok",
            "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
            "extensions": {},
            "forced_rls": True,
            "indexes": [],
            "workspaces": workspaces_out,
            "traces_24h": {
                "total": len(traces),
                "answered": sum(1 for t in traces if not t.abstained),
                "abstained": sum(1 for t in traces if t.abstained),
                "avg_total_ms": avg_total_ms,
            },
        }

    def _check_embedding(self, live: bool) -> dict[str, Any]:
        info: dict[str, Any] = {
            "id": "embedding",
            "name": "Embedding Model",
            "provider": self.cfg.knowgate_embed_provider,
            "model": self.embedder.model_id,
            "dimension": self.embedder.dimension,
        }
        if not live:
            return {**info, "status": "configured", "detail": "Passive check (run live probe to verify API)"}
        t0 = time.perf_counter()
        try:
            vec = embed_for_query(self.embedder, "knowgate status health probe")
            ms = round((time.perf_counter() - t0) * 1000, 1)
            ok = isinstance(vec, list) and len(vec) == self.embedder.dimension and any(v != 0.0 for v in vec)
            return {
                **info,
                "status": "ok" if ok else "warn",
                "latency_ms": ms,
                "detail": f"dim={len(vec)}",
            }
        except Exception as exc:
            return {
                **info,
                "status": "fail",
                "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
                "detail": _safe_error(exc),
            }

    def _check_chat(self, live: bool) -> dict[str, Any]:
        info: dict[str, Any] = {
            "id": "chat",
            "name": "Chat / Answer LLM",
            "provider": self.chat_model.provider,
            "model": self.chat_model.model_id,
        }
        if not live:
            return {**info, "status": "configured", "detail": "Passive check (run live probe to verify API)"}
        t0 = time.perf_counter()
        try:
            res = self.chat_model.complete(
                ChatRequest(
                    system_prompt="Health check. Reply with a single word: OK",
                    user_prompt="ping",
                    temperature=0.0,
                    raw_query="ping",
                )
            )
            ms = round((time.perf_counter() - t0) * 1000, 1)
            ok = bool((res.text or "").strip())
            return {
                **info,
                "status": "ok" if ok else "warn",
                "latency_ms": ms,
                "detail": f"reply_chars={len(res.text or '')}",
            }
        except Exception as exc:
            return {
                **info,
                "status": "fail",
                "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
                "detail": _safe_error(exc),
            }

    def _check_reranker(self, live: bool) -> dict[str, Any]:
        is_gemini = isinstance(self.reranker, GeminiRerankerAdapter)
        info: dict[str, Any] = {
            "id": "reranker",
            "name": "Search Reranker",
            "provider": "gemini" if is_gemini else "deterministic",
            "model": self.reranker.model if is_gemini else "local-hybrid-v2",
        }
        if not live:
            return {**info, "status": "configured", "detail": "Passive check (run live probe to verify)"}
        t0 = time.perf_counter()
        try:
            d1 = DocumentRecord(title="Relevant", tier=KnowledgeTier.PERSONAL, owner_id="probe", source_filename="a.md")
            d2 = DocumentRecord(title="Irrelevant", tier=KnowledgeTier.PERSONAL, owner_id="probe", source_filename="b.md")
            c1 = ChunkRecord(
                document_id=d1.id,
                chunk_index=0,
                section_path="s",
                raw_text="PostgreSQL pg_trgm hybrid search configuration guide",
                contextual_text="PostgreSQL pg_trgm hybrid search configuration guide",
                embedding=[],
                tier=KnowledgeTier.PERSONAL,
                owner_id="probe",
            )
            c2 = ChunkRecord(
                document_id=d2.id,
                chunk_index=0,
                section_path="s",
                raw_text="Weekend grocery list for apples and bread",
                contextual_text="Weekend grocery list for apples and bread",
                embedding=[],
                tier=KnowledgeTier.PERSONAL,
                owner_id="probe",
            )
            cands = [
                RetrievedChunk(chunk=c2, document=d2, dense_score=0.5),
                RetrievedChunk(chunk=c1, document=d1, dense_score=0.5),
            ]
            ranked = (
                self.reranker.probe("PostgreSQL hybrid search", cands)
                if is_gemini
                else self.reranker.rerank("PostgreSQL hybrid search", cands)
            )
            ms = round((time.perf_counter() - t0) * 1000, 1)
            top_ok = bool(ranked) and ranked[0].document.title == "Relevant"
            return {
                **info,
                "status": "ok" if top_ok else "warn",
                "latency_ms": ms,
                "detail": f"top={ranked[0].document.title if ranked else '-'} ({ranked[0].rerank_score if ranked else 0})",
            }
        except Exception as exc:
            return {
                **info,
                "status": "fail",
                "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
                "detail": _safe_error(exc),
            }

    def _check_jev(self, live: bool) -> dict[str, Any]:
        has_key = bool(self.jev_classifier is not None and self.jev_classifier.jev_client.api_key)
        info: dict[str, Any] = {
            "id": "jev",
            "name": "Jev System One Classifier",
            "provider": "typesafe-jev",
            "model": self.cfg.jev_model,
            "profile": self.cfg.knowgate_jev_profile,
        }
        if not has_key:
            return {**info, "status": "off", "detail": "JEV_API_KEY not configured (safe fallback active)"}
        if not live:
            return {**info, "status": "configured", "detail": "API key set (run live probe to verify)"}
        t0 = time.perf_counter()
        assert self.jev_classifier is not None
        try:
            if self.cfg.knowgate_jev_profile == "personal":
                res = self.jev_classifier.classify_personal_query(
                    "cloud-server knowgate status check",
                    allowed_workspaces=self.personal_workspaces,
                )
                ms = round((time.perf_counter() - t0) * 1000, 1)
                ok = res.source == "jev"
                return {
                    **info,
                    "status": "ok" if ok else "fail",
                    "latency_ms": ms,
                    "detail": f"source={res.source}, workspace={res.target_workspace}, intent={res.intent.value}",
                }
            res_co = self.jev_classifier.classify_query_intent("deployment runbook check")
            ms = round((time.perf_counter() - t0) * 1000, 1)
            ok = res_co.source == "jev"
            return {
                **info,
                "status": "ok" if ok else "fail",
                "latency_ms": ms,
                "detail": f"source={res_co.source}, intent={res_co.intent.value}",
            }
        except Exception as exc:
            return {
                **info,
                "status": "fail",
                "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
                "detail": _safe_error(exc),
            }

    def _check_jira(self, live: bool) -> tuple[dict[str, Any], dict[str, str | None]]:
        info: dict[str, Any] = {
            "id": "jira_task_hub",
            "name": "Jira Task Hub",
            "project": self.cfg.knowgate_jira_default_project,
        }
        if self.task_hub is None:
            return {**info, "status": "off", "detail": "Task Hub disabled"}, {}
        if not live:
            return {**info, "status": "configured", "detail": f"Project {self.task_hub.default_project} enabled"}, {}
        t0 = time.perf_counter()
        try:
            jql = f'project = "{self.task_hub.default_project}" AND statusCategory != Done ORDER BY updated DESC'
            issues = self.task_hub.tracker.search_issues(jql, max_results=20)
            states = self.task_hub.state_store.get_states(
                self.cfg.knowgate_default_tenant, [i.key for i in issues]
            )
            now = datetime.now(timezone.utc)
            active_leases = sum(
                1 for s in states.values() if s.lease_until is not None and s.lease_until > now
            )
            ms = round((time.perf_counter() - t0) * 1000, 1)
            live_oversight = {i.key: extract_oversight(i.labels) for i in issues}
            return {
                **info,
                "status": "ok",
                "latency_ms": ms,
                "detail": f"open_tasks={len(issues)}, active_leases={active_leases}",
            }, live_oversight
        except Exception as exc:
            return {
                **info,
                "status": "fail",
                "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
                "detail": _safe_error(exc),
            }, {}

    def _annotate_client_versions(self, clients: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        latest_by_agent: dict[str, tuple[tuple[int, ...], str]] = {}
        for row in clients:
            cname = str(row.get("client_name") or "").strip().lower()
            cver = str(row.get("client_version") or "").strip()
            skey = _semver_key(cver)
            if not cname or skey is None:
                continue
            prev = latest_by_agent.get(cname)
            if prev is None or skey > prev[0]:
                latest_by_agent[cname] = (skey, cver)

        enriched: list[dict[str, Any]] = []
        outdated_clients = 0
        stale_schema_clients = 0
        labeled_clients = 0
        unlabeled_clients = 0
        for row in clients:
            item = dict(row)
            if item.get("labeled"):
                labeled_clients += 1
            else:
                unlabeled_clients += 1
            cname = str(item.get("client_name") or "").strip().lower()
            cver = str(item.get("client_version") or "").strip()
            skey = _semver_key(cver)
            ref = latest_by_agent.get(cname)
            if ref is not None and skey is not None:
                item["latest_client_version"] = ref[1]
                if skey < ref[0]:
                    item["version_status"] = "outdated"
                    outdated_clients += 1
                else:
                    item["version_status"] = "latest"
            elif cver:
                item["latest_client_version"] = cver
                item["version_status"] = "latest"
            else:
                item["latest_client_version"] = ref[1] if ref is not None else ""
                item["version_status"] = "unknown"

            schema_hash = str(item.get("last_schema_hash") or "").strip()
            if self.tools_hash and schema_hash == self.tools_hash:
                item["schema_status"] = "current"
            elif self.tools_hash and schema_hash:
                item["schema_status"] = "stale"
                stale_schema_clients += 1
            else:
                item["schema_status"] = "legacy"
            enriched.append(item)

        summary = {
            "total_clients": len(enriched),
            "labeled_clients": labeled_clients,
            "unlabeled_clients": unlabeled_clients,
            "outdated_clients": outdated_clients,
            "stale_schema_clients": stale_schema_clients,
            "latest_by_agent": {k: v[1] for k, v in sorted(latest_by_agent.items())},
        }
        return enriched, summary

    def _collect_activity(self, *, live_oversight: dict[str, str | None] | None = None) -> dict[str, Any]:
        tenant_id = self.cfg.knowgate_default_tenant
        clients_7d: list[dict[str, Any]] = []
        recent_events: list[dict[str, Any]] = []
        if self.activity_store is not None:
            try:
                clients_7d = self.activity_store.summarize_clients(tenant_id, days=7, limit=30)
                recent_events = self.activity_store.recent_events(tenant_id, limit=20)
            except Exception as exc:
                logger.warning("Status activity log query failed: %s", type(exc).__name__)
        clients_7d, version_summary = self._annotate_client_versions(clients_7d)

        task_sessions: list[dict[str, Any]] = []
        if self.task_hub is not None:
            try:
                now = datetime.now(timezone.utc)
                for st in self.task_hub.state_store.list_recent_states(tenant_id, limit=12):
                    lease = st.lease_until
                    if lease is not None and lease.tzinfo is None:
                        lease = lease.replace(tzinfo=timezone.utc)
                    active_lease = bool(lease is not None and lease > now)
                    oversight = (
                        live_oversight[st.task_key]
                        if live_oversight is not None and st.task_key in live_oversight
                        else st.oversight
                    )
                    task_sessions.append(
                        {
                            "task_key": st.task_key,
                            "active_lease": active_lease,
                            "oversight": oversight,
                            "device": sanitize_client_label(st.claimed_by_device),
                            "agent": sanitize_client_label(st.claimed_by_agent),
                            "lease_until": lease.isoformat() if lease is not None else None,
                            "updated_at": st.updated_at.isoformat() if st.updated_at is not None else None,
                            "summary_preview": sanitize_summary(st.handoff_summary, max_len=90),
                        }
                    )
            except Exception as exc:
                logger.warning("Status task_sessions query failed: %s", type(exc).__name__)

        recent_queries: list[dict[str, Any]] = []
        try:
            if isinstance(self.repo, PostgresKnowledgeRepository):
                with self.repo._connect() as conn, conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT created_at, workspace_id, query_text, abstained, abstain_reason,
                               (latency_breakdown->>'total_ms')::double precision AS total_ms
                        FROM query_traces
                        WHERE tenant_id = %s
                        ORDER BY created_at DESC
                        LIMIT 10
                        """,
                        (tenant_id,),
                    )
                    for r in cur.fetchall():
                        recent_queries.append(
                            {
                                "created_at": r["created_at"].isoformat() if r.get("created_at") else None,
                                "workspace_id": str(r.get("workspace_id") or ""),
                                "abstained": bool(r.get("abstained")),
                                "abstain_reason": str(r.get("abstain_reason") or "") if r.get("abstain_reason") else None,
                                "total_ms": round(float(r["total_ms"]), 1) if r.get("total_ms") is not None else None,
                                "query_preview": sanitize_summary(r.get("query_text"), max_len=90),
                            }
                        )
            else:
                raw_traces = getattr(self.repo, "_traces", None)
                trace_iter = list(raw_traces.values()) if isinstance(raw_traces, dict) else self.repo.list_traces(limit=50)
                mine = [t for t in trace_iter if t.tenant_id == tenant_id]
                mine.sort(
                    key=lambda t: t.created_at if t.created_at.tzinfo is not None else t.created_at.replace(tzinfo=timezone.utc),
                    reverse=True,
                )
                for t in mine[:10]:
                    ms = (t.latency_breakdown or {}).get("total_ms")
                    recent_queries.append(
                        {
                            "created_at": t.created_at.isoformat(),
                            "workspace_id": t.workspace_id,
                            "abstained": bool(t.abstained),
                            "abstain_reason": (
                                getattr(t.abstain_reason, "value", str(t.abstain_reason))
                                if t.abstain_reason is not None
                                else None
                            ),
                            "total_ms": round(float(ms), 1) if isinstance(ms, (int, float)) else None,
                            "query_preview": sanitize_summary(t.query_text, max_len=90),
                        }
                    )
        except Exception as exc:
            logger.warning("Status recent_queries query failed: %s", type(exc).__name__)

        return {
            "clients_7d": clients_7d,
            "version_summary": version_summary,
            "recent_events": recent_events,
            "task_sessions": task_sessions,
            "recent_queries": recent_queries,
        }
