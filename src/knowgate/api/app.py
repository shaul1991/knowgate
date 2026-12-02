from __future__ import annotations

from pathlib import Path
from uuid import UUID

from fastapi import FastAPI, File, Form, Header, HTTPException, Response, UploadFile
from pydantic import BaseModel
import json

from knowgate.adapters.ai.registry import build_ai_ports, build_jev_client
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.adapters.tools.empty_registry import EmptyToolRegistry
from knowgate.config import Settings, get_settings
from knowgate.domain.models import (
    AbstainReason,
    AskResponse,
    DocumentCreateRequest,
    DocumentPatchRequest,
    DocumentRecord,
    FeedbackRequest,
    GitSyncSignal,
    KnowledgeTier,
    Principal,
    QueryTrace,
)
from knowgate.mcp.server import KnowGateMCPAdapter
from knowgate.services.ask_service import AskService
from knowgate.services.jev_classifier import (
    DocumentClassificationRecommendation,
    KnowGateJevClassifier,
    QueryIntentResult,
)
from knowgate.services.knowledge_service import KnowledgeService
from knowgate.services.seed_loader import load_seed_pack


class AskRequest(BaseModel):
    query: str
    workspace_id: str = "eng-ops"
    tenant_id: str = "default"
    context: dict[str, str] = {}  # AND Scope 매칭 컨텍스트 (예: {"env":"prod","project":"bigsmile-2026"})


class VerifyRequest(BaseModel):
    commit_sha: str | None = None


class QueryIntentRequest(BaseModel):
    query: str


class DocRecommendRequest(BaseModel):
    title: str
    excerpt: str
    source_hint: str = ""


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or get_settings()

    if cfg.knowgate_storage_backend == "postgres":
        repo = PostgresKnowledgeRepository(cfg.knowgate_database_url)
    else:
        repo = InMemoryKnowledgeRepository()

    embedder, reranker, chat_model = build_ai_ports(cfg)

    connector = MarkdownFileConnector()
    freshness = GitHashFreshnessAdapter()
    tools = EmptyToolRegistry()

    jev_classifier = KnowGateJevClassifier(build_jev_client(cfg))
    knowledge_svc = KnowledgeService(repo=repo, connector=connector, embedder=embedder, freshness=freshness)
    ask_svc = AskService(
        repo=repo,
        embedder=embedder,
        reranker=reranker,
        chat_model=chat_model,
        tools=tools,
        rerank_threshold=cfg.knowgate_rerank_threshold,
        top_k=cfg.knowgate_top_k,
        jev_classifier=jev_classifier,
    )

    if cfg.knowgate_auto_seed and cfg.knowgate_storage_backend == "memory":
        seed_dir = Path(__file__).resolve().parents[3] / "seed" / "eng_ops"
        load_seed_pack(knowledge_svc, seed_dir)

    mcp_adapter = KnowGateMCPAdapter(ask_service=ask_svc, knowledge_service=knowledge_svc)

    app = FastAPI(
        title="KnowGate API",
        version="0.1.0",
        description="Production RAG Support Assistant (Work AI) with Knowledge Tiers, Forced RLS, Citations, Abstention, Git Hash Drift, and MCP Delivery",
    )
    app.state.repo = repo
    app.state.knowledge_service = knowledge_svc
    app.state.ask_service = ask_svc
    app.state.mcp_adapter = mcp_adapter
    app.state.jev_classifier = jev_classifier

    @app.post("/mcp", response_model=None)
    def mcp_endpoint(
        payload: dict,
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default="dev_minsu"),
        x_demo_roles: str = Header(default="dev_general"),
        x_demo_tenant: str = Header(default="default"),
    ) -> dict | Response:
        user_id, roles, tenant_id = _resolve_identity(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        resp = mcp_adapter.handle_jsonrpc(
            payload,
            caller_user=user_id,
            caller_roles=roles,
            caller_tenant=tenant_id,
        )
        if resp is None:
            # JSON-RPC 2.0 Notification 규격: 알림에는 RPC 응답 본문을 반환하지 않음 (HTTP 202 Accepted)
            return Response(status_code=202)
        return resp

    @app.get("/health")
    def health() -> dict[str, str]:
        return {
            "status": "ok",
            "storage": cfg.knowgate_storage_backend,
            "embed_model": embedder.model_id,
            "chat_provider": chat_model.provider,
            "chat_model": chat_model.model_id,
        }

    auth_mode = str(cfg.knowgate_auth_mode).strip().lower()
    token_registry: dict[str, dict] = {}
    if auth_mode != "demo":
        parsed_tokens = json.loads(cfg.knowgate_api_tokens or "{}")
        if isinstance(parsed_tokens, dict):
            token_registry = parsed_tokens

    def _parse_roles(raw_roles: str) -> list[str]:
        return [r.strip() for r in raw_roles.split(",") if r.strip()]

    def _resolve_identity(
        authorization: str | None,
        x_demo_user: str,
        x_demo_roles: str,
        x_demo_tenant: str,
    ) -> tuple[str, list[str], str]:
        """단일 인증 경계(Fail-Closed): 명시적 demo 모드가 아닌 모든 경우 X-Demo-* 무시하고 서버 토큰 바인딩 신원만 신뢰."""
        if auth_mode != "demo":
            if not authorization or not authorization.startswith("Bearer "):
                raise HTTPException(status_code=401, detail="Valid Bearer token required")
            raw_tok = authorization[len("Bearer "):].strip()
            bound = token_registry.get(raw_tok)
            if not isinstance(bound, dict) or not bound.get("user_id"):
                raise HTTPException(status_code=401, detail="Invalid Bearer token")
            return (
                str(bound["user_id"]),
                [str(r) for r in bound.get("roles", [])],
                str(bound.get("tenant_id", "default")),
            )
        return x_demo_user, _parse_roles(x_demo_roles), x_demo_tenant

    def _require_admin(
        authorization: str | None,
        x_demo_user: str,
        x_demo_roles: str,
        x_demo_tenant: str,
    ) -> tuple[str, list[str], str]:
        user_id, roles, tenant_id = _resolve_identity(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        if "sec_admin" not in roles:
            raise HTTPException(status_code=403, detail="Admin role (sec_admin) required")
        return user_id, roles, tenant_id

    def _can_view_doc_meta(
        doc: DocumentRecord,
        user_id: str,
        roles: list[str],
        req_context: dict[str, str],
        caller_tenant: str = "default",
    ) -> bool:
        if doc.tenant_id != caller_tenant:
            return False
        if doc.tier == KnowledgeTier.PERSONAL:
            return doc.owner_id == user_id
        if "sec_admin" in roles:
            return True
        if doc.status.value != "active":
            return False
        if not all(req_context.get(k) == v for k, v in doc.scope_labels.items()):
            return False
        if doc.tier == KnowledgeTier.COMPANY:
            return True
        if doc.tier == KnowledgeTier.GROUP:
            return bool(set(doc.allowed_roles) & set(roles))
        return False

    @app.post("/api/v1/ask", response_model=AskResponse)
    def ask_endpoint(
        req: AskRequest,
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default="dev_minsu"),
        x_demo_roles: str = Header(default="dev_general"),
        x_demo_tenant: str = Header(default="default"),
    ) -> AskResponse:
        user_id, roles, tenant_id = _resolve_identity(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        if req.tenant_id and req.tenant_id != tenant_id:
            raise HTTPException(status_code=403, detail="Cross-tenant access denied")
        principal = Principal(
            user_id=user_id,
            roles=roles,
            tenant_id=tenant_id,
            workspace_id=req.workspace_id,
            context=req.context,
        )
        return ask_svc.ask(principal, req.query)

    @app.post("/api/v1/classify/query-intent", response_model=QueryIntentResult)
    def classify_query_intent_endpoint(
        req: QueryIntentRequest,
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default="dev_minsu"),
        x_demo_roles: str = Header(default="dev_general"),
        x_demo_tenant: str = Header(default="default"),
    ) -> QueryIntentResult:
        _resolve_identity(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        return jev_classifier.classify_query_intent(req.query)

    @app.post("/api/v1/classify/document-recommendation", response_model=DocumentClassificationRecommendation)
    def recommend_document_classification_endpoint(
        req: DocRecommendRequest,
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default="dev_minsu"),
        x_demo_roles: str = Header(default="dev_general"),
        x_demo_tenant: str = Header(default="default"),
    ) -> DocumentClassificationRecommendation:
        _resolve_identity(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        return jev_classifier.recommend_document_classification(
            title=req.title,
            excerpt=req.excerpt,
            source_hint=req.source_hint,
        )

    @app.post("/api/v1/documents")
    def create_document(
        req: DocumentCreateRequest,
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default="dev_minsu"),
        x_demo_roles: str = Header(default="dev_general"),
        x_demo_tenant: str = Header(default="default"),
    ) -> dict:
        user_id, roles, tenant_id = _resolve_identity(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        if req.tenant_id and req.tenant_id != tenant_id:
            raise HTTPException(status_code=403, detail="Cross-tenant write denied")
        req = req.model_copy(update={"tenant_id": tenant_id})
        if req.tier == KnowledgeTier.PERSONAL:
            req = req.model_copy(update={"owner_id": user_id})
        elif "sec_admin" not in roles:
            raise HTTPException(status_code=403, detail="Admin role (sec_admin) required to publish shared documents")
        doc, chunk_count = knowledge_svc.ingest_document(req)
        return {"document": doc, "chunk_count": chunk_count}

    @app.post("/api/v1/documents/upload")
    async def upload_document(
        file: UploadFile = File(...),
        title: str = Form(...),
        tier: str = Form(default="group"),
        owner_id: str = Form(default="system"),
        allowed_roles: str = Form(default="[]"),
        scope_labels: str = Form(default="{}"),
        doc_version: str = Form(default="v1"),
        workspace_id: str = Form(default="eng-ops"),
        recommend_classification: bool = Form(default=True),
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default="dev_minsu"),
        x_demo_roles: str = Header(default="dev_general"),
        x_demo_tenant: str = Header(default="default"),
    ) -> dict:
        user_id, roles, tenant_id = _resolve_identity(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        try:
            parsed_tier = KnowledgeTier(tier)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid tier: {tier}") from exc
        if parsed_tier == KnowledgeTier.PERSONAL:
            owner_id = user_id
        elif "sec_admin" not in roles:
            raise HTTPException(status_code=403, detail="Admin role (sec_admin) required to upload shared documents")
        try:
            parsed_roles = json.loads(allowed_roles)
            parsed_scope = json.loads(scope_labels)
            if not isinstance(parsed_roles, list) or not all(isinstance(r, str) for r in parsed_roles):
                raise ValueError("allowed_roles must be a JSON list of strings")
            if not isinstance(parsed_scope, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in parsed_scope.items()
            ):
                raise ValueError("scope_labels must be a JSON object of string key-values")
        except (json.JSONDecodeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        raw_bytes = await file.read()
        content = raw_bytes.decode("utf-8", errors="replace")
        req = DocumentCreateRequest(
            title=title,
            content=content,
            tier=parsed_tier,
            owner_id=owner_id,
            allowed_roles=parsed_roles,
            scope_labels=parsed_scope,
            doc_version=doc_version,
            workspace_id=workspace_id,
            tenant_id=tenant_id,
            source_type="upload",
            source_filename=file.filename or "upload.md",
        )
        doc, chunk_count = knowledge_svc.ingest_document(req)
        recommendation: DocumentClassificationRecommendation | None = None
        if recommend_classification:
            try:
                recommendation = jev_classifier.recommend_document_classification(
                    title=title,
                    excerpt=content,
                    source_hint=file.filename or "",
                )
            except Exception:
                recommendation = DocumentClassificationRecommendation(
                    source="fallback:classifier_error",
                )
        return {
            "document": doc,
            "chunk_count": chunk_count,
            "classification_recommendation": recommendation,
        }

    @app.get("/api/v1/evals/run")
    def run_eval_endpoint(
        suite: str = "eng_ops",
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default="dev_minsu"),
        x_demo_roles: str = Header(default="dev_general"),
        x_demo_tenant: str = Header(default="default"),
    ) -> dict:
        _require_admin(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        if not suite or "/" in suite or "\\" in suite or ".." in suite:
            raise HTTPException(status_code=400, detail="Invalid eval suite name")
        from knowgate.eval.runner import check_release_gate, run_benchmark

        try:
            naive, kg, gate_cfg = run_benchmark(suite=suite)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=f"Eval suite not found: {suite}") from exc
        violations = check_release_gate(kg, gate_cfg)
        return {
            "suite": suite,
            "gate_passed": len(violations) == 0,
            "violations": violations,
            "naive": {"passed": naive.passed, "total": naive.total, "rates": naive.category_pass_rates},
            "knowgate": {"passed": kg.passed, "total": kg.total, "rates": kg.category_pass_rates},
        }

    @app.get("/api/v1/documents", response_model=list[DocumentRecord])
    def list_documents(
        tenant_id: str | None = None,
        workspace_id: str = "eng-ops",
        context: str = "{}",
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default="dev_minsu"),
        x_demo_roles: str = Header(default="dev_general"),
        x_demo_tenant: str = Header(default="default"),
    ) -> list[DocumentRecord]:
        user_id, roles, caller_tenant = _resolve_identity(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        if tenant_id and tenant_id != caller_tenant:
            raise HTTPException(status_code=403, detail="Cross-tenant access denied")
        try:
            req_context = json.loads(context)
            if not isinstance(req_context, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in req_context.items()
            ):
                raise ValueError("context must be a JSON object of string key-values")
        except (json.JSONDecodeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        docs = knowledge_svc.list_documents(tenant_id=caller_tenant, workspace_id=workspace_id)
        return [d for d in docs if _can_view_doc_meta(d, user_id, roles, req_context, caller_tenant=caller_tenant)]

    @app.patch("/api/v1/documents/{doc_id}", response_model=DocumentRecord)
    def patch_document(
        doc_id: UUID,
        patch: DocumentPatchRequest,
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default="dev_minsu"),
        x_demo_roles: str = Header(default="dev_general"),
        x_demo_tenant: str = Header(default="default"),
    ) -> DocumentRecord:
        user_id, roles, tenant_id = _resolve_identity(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        is_admin = "sec_admin" in roles
        existing = repo.get_document(doc_id)
        if existing and existing.tenant_id != tenant_id:
            existing = None

        if not is_admin:
            if not existing or existing.tier != KnowledgeTier.PERSONAL or existing.owner_id != user_id:
                raise HTTPException(status_code=403, detail="Admin role (sec_admin) required")
            if patch.tier is not None and patch.tier != KnowledgeTier.PERSONAL:
                raise HTTPException(status_code=403, detail="Admin role (sec_admin) required to promote personal document")
        else:
            if not existing or (existing.tier == KnowledgeTier.PERSONAL and existing.owner_id != user_id):
                raise HTTPException(status_code=404, detail="Document not found")

        updated = knowledge_svc.patch_document(doc_id, patch)
        assert updated is not None
        return updated

    @app.post("/api/v1/signals/git-sync")
    def git_sync_signal(
        signal: GitSyncSignal,
        workspace_id: str = "eng-ops",
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default="dev_minsu"),
        x_demo_roles: str = Header(default="dev_general"),
        x_demo_tenant: str = Header(default="default"),
    ) -> dict:
        _, _, tenant_id = _require_admin(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        affected = knowledge_svc.handle_git_sync_signal(signal, tenant_id=tenant_id, workspace_id=workspace_id)
        return {
            "affected_count": len(affected),
            "affected_document_ids": [str(d.id) for d in affected],
            "drift_status": "stale_suspected" if affected else "no_match",
        }

    @app.post("/api/v1/documents/{doc_id}/verify", response_model=DocumentRecord)
    def verify_document(
        doc_id: UUID,
        req: VerifyRequest | None = None,
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default="dev_minsu"),
        x_demo_roles: str = Header(default="dev_general"),
        x_demo_tenant: str = Header(default="default"),
    ) -> DocumentRecord:
        user_id, _, tenant_id = _require_admin(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        existing = repo.get_document(doc_id)
        if not existing or existing.tenant_id != tenant_id or (
            existing.tier == KnowledgeTier.PERSONAL and existing.owner_id != user_id
        ):
            raise HTTPException(status_code=404, detail="Document not found")
        sha = req.commit_sha if req else None
        updated = knowledge_svc.verify_document(doc_id, commit_sha=sha)
        assert updated is not None
        return updated

    @app.get("/api/v1/traces", response_model=list[QueryTrace])
    def list_traces(
        limit: int = 50,
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default="dev_minsu"),
        x_demo_roles: str = Header(default="dev_general"),
        x_demo_tenant: str = Header(default="default"),
    ) -> list[QueryTrace]:
        _, _, tenant_id = _require_admin(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        return [t for t in repo.list_traces(limit=limit) if t.tenant_id == tenant_id]

    def _sanitize_trace(trace: QueryTrace, is_admin: bool) -> QueryTrace:
        if not is_admin and trace.abstain_reason == AbstainReason.DENIED_ACL.value:
            return trace.model_copy(
                update={"abstain_reason": AbstainReason.LOW_RELEVANCE.value, "acl_blocked_count": 0}
            )
        return trace

    @app.get("/api/v1/traces/{trace_id}", response_model=QueryTrace)
    def get_trace(
        trace_id: UUID,
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default="dev_minsu"),
        x_demo_roles: str = Header(default="dev_general"),
        x_demo_tenant: str = Header(default="default"),
    ) -> QueryTrace:
        user_id, roles, tenant_id = _resolve_identity(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        trace = repo.get_trace(trace_id)
        if not trace or trace.tenant_id != tenant_id:
            raise HTTPException(status_code=404, detail="Trace not found")
        is_admin = "sec_admin" in roles
        if not is_admin and trace.user_id != user_id:
            raise HTTPException(status_code=403, detail="Forbidden")
        return _sanitize_trace(trace, is_admin)

    @app.post("/api/v1/traces/{trace_id}/feedback", response_model=QueryTrace)
    def submit_feedback(
        trace_id: UUID,
        req: FeedbackRequest,
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default="dev_minsu"),
        x_demo_roles: str = Header(default="dev_general"),
        x_demo_tenant: str = Header(default="default"),
    ) -> QueryTrace:
        user_id, roles, tenant_id = _resolve_identity(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        trace = repo.get_trace(trace_id)
        if not trace or trace.tenant_id != tenant_id:
            raise HTTPException(status_code=404, detail="Trace not found")
        is_admin = "sec_admin" in roles
        if not is_admin and trace.user_id != user_id:
            raise HTTPException(status_code=403, detail="Forbidden")
        updated = repo.update_feedback(trace_id, req.feedback, req.reason, req.note)
        assert updated is not None
        return _sanitize_trace(updated, is_admin)

    return app


app = create_app()
