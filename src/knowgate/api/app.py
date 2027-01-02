from __future__ import annotations

import inspect
import json
import logging
import re
import threading
import time
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from datetime import date, timedelta
from typing import Any, Literal
from uuid import UUID

from fastapi import (
    FastAPI,
    File,
    Form,
    Header,
    HTTPException,
    Request,
    Response,
    UploadFile,
)
from fastapi.concurrency import run_in_threadpool
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from knowgate.adapters.ai.registry import build_ai_ports, build_jev_client
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
from knowgate.adapters.storage.postgres_repo import (
    PostgresKnowledgeRepository,
    PrivilegedDatabaseRoleError,
)
from knowgate.adapters.tools.empty_registry import EmptyToolRegistry
from knowgate.api.agent_mcp_read import mount_agent_mcp_read
from knowgate.api.agent_read import mount_agent_read
from knowgate.api.rustsso_console import mount_rustsso_console
from knowgate.approvals import (
    ApprovalRelayService,
    ExpoPushNotifier,
    InMemoryApprovalStore,
    PostgresApprovalStore,
    ResendEmailNotifier,
    register_approval_routes,
)
from knowgate.approvals.improvements import (
    ImprovementTargetApplier,
    register_improvement_routes,
)
from knowgate.auth.mcp_oauth import (
    McpOAuthService,
    VerifiedMcpOAuthToken,
    _parse_scopes,
    parse_oauth_clients,
    register_mcp_oauth_routes,
    required_scope_for_mcp_payload,
)
from knowgate.auth.membership import MembershipSnapshot, require_workspace
from knowgate.auth.policy import (
    is_allowed_email,
    normalize_email,
    parse_domains,
    public_base_url_problem,
)
from knowgate.auth.service import EmailAuthService
from knowgate.config import Settings, get_settings, normalize_origin
from knowgate.domain.models import (
    AskResponse,
    DocumentCreateRequest,
    DocumentPatchRequest,
    DocumentRecord,
    FeedbackRequest,
    GitSyncSignal,
    KnowledgeTier,
    Principal,
    QueryTrace,
    SearchFilters,
)
from knowgate.eval.company_members import CompanyMemberStore
from knowgate.eval.company_store import CompanyEvaluationStore, Reviewer
from knowgate.mcp.server import (
    SUPPORTED_PROTOCOL_VERSIONS,
    IdentityDefaults,
    KnowGateMCPAdapter,
)
from knowgate.resources import ResourceNotInstalledError, seed_dir
from knowgate.security import MIN_SERVER_PEPPER_LENGTH, validate_runtime_settings
from knowgate.services.ask_service import AskService
from knowgate.services.jev_classifier import (
    DocumentClassificationRecommendation,
    KnowGateJevClassifier,
    QueryIntentResult,
)
from knowgate.services.knowledge_service import KnowledgeService
from knowgate.services.memory_writer import PersonalMemoryWriter, build_github_sink
from knowgate.services.seed_loader import load_seed_pack
from knowgate.services.trace_service import TraceService
from knowgate.skills.models import SkillContext
from knowgate.skills.store import CompanySkillStore
from knowgate.status import (
    CloudflareAccessVerifier,
    InMemoryMcpActivityStore,
    InMemoryOperatingRulesStore,
    InMemorySkillCatalogStore,
    McpActivityEvent,
    PostgresMcpActivityStore,
    PostgresOperatingRulesStore,
    PostgresSkillCatalogStore,
    StatusService,
    register_status_routes,
)
from knowgate.status.activity import (
    extract_client_ip,
    extract_protocol_version,
    parse_mcp_payload_metadata,
    sanitize_client_label,
)
from knowgate.status.cf_access import parse_allowed_emails
from knowgate.status.project_log import build_project_log
from knowgate.status.service import _read_deployed_commit
from knowgate.status.usage import UsageStore
from knowgate.tasks import (
    InMemoryTaskStateStore,
    JiraClient,
    PostgresTaskStateStore,
    TaskHubService,
)
from knowgate.tasks.cycle import ExecutionCycle
from knowgate.tasks.runner import ExecutionRunner


class AskRequest(BaseModel):
    query: str
    # 생략하면 인스턴스 기본 워크스페이스(KNOWGATE_DEFAULT_WORKSPACE)
    workspace_id: str | None = None
    # 생략하면 인증된 신원의 tenant(토큰 바인딩·demo 헤더). 값을 주면 그 tenant와 같아야 한다(교차 테넌트 403)
    tenant_id: str | None = None
    context: dict[str, str] = {}  # AND Scope 매칭 컨텍스트 (예: {"env":"prod","project":"bigsmile-2026"})
    tags: list[str] = []
    tag_match: Literal["any", "all"] = "any"
    date_from: date | None = None
    date_to: date | None = None


class SkillCatalogItemBody(BaseModel):
    skill_name: str
    kind: str
    refresh_cadence: str = "manual"
    description: str = ""
    source_repo: str = ""
    source_path: str = ""
    source_commit: str = ""
    external: bool = False
    updated_at: str | None = None


class SkillCatalogSyncRequest(BaseModel):
    source_repo: str = ""
    source_commit: str = ""
    prune: bool = True
    skills: list[SkillCatalogItemBody]


class VerifyRequest(BaseModel):
    commit_sha: str | None = None


class QueryIntentRequest(BaseModel):
    query: str


class DocRecommendRequest(BaseModel):
    title: str
    excerpt: str
    source_hint: str = ""


# 401 응답의 WWW-Authenticate(RFC 6750). OAuth 메타데이터는 제공하지 않으므로 resource_metadata는 넣지 않는다.
_WWW_AUTH_REQUIRED = 'Bearer realm="knowgate"'
_WWW_AUTH_INVALID = 'Bearer realm="knowgate", error="invalid_token"'


def _mcp_http_error(status_code: int, message: str) -> JSONResponse:
    """/mcp 전송 계층 거부 응답(JSON-RPC 오류 형식, id 없음)."""
    return JSONResponse(
        status_code=status_code,
        content={"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": message}},
    )


def _route_path(scope: Mapping[str, Any]) -> str:
    """라우팅 기준 경로(root_path를 뗀 경로)를 돌려준다.

    uvicorn --root-path나 리버스 프록시 설정에서는 scope["path"]에 root_path가 붙어 온다(예: /kg/mcp).
    Starlette 라우터는 root_path를 떼고 /mcp 라우트에 연결하므로, /mcp 전송 검사도 같은 기준으로 경로를 비교해야
    검사가 빠지지 않는다. Starlette 내부 함수(starlette._utils.get_route_path)와 같은 규칙이다.
    """
    path = str(scope.get("path", ""))
    root_path = str(scope.get("root_path", "") or "")
    if not root_path or not path.startswith(root_path):
        return path
    if path == root_path:
        return ""
    if path[len(root_path)] == "/":
        return path[len(root_path) :]
    return path


logger = logging.getLogger(__name__)


# psycopg_pool은 이 문구 뒤에 libpq 오류나 연결 객체를 붙인다.
_POOL_DETAIL_PREFIXES = (
    "error connecting", "connection failed check", "error resetting connection", "rollback failed",
    "discarding broken connection", "discarding closed connection", "discarding expired connection",
    "rolling back returned connection", "closing returned connection",
)


def _redact_pool_log(record: logging.LogRecord) -> bool:
    """접속 정보가 든 이벤트는 고정 문구만 남긴다. 포매터가 저장한 예외도 다시 출력되지 않게 한다."""
    message = record.msg if isinstance(record.msg, str) else ""
    # 완성된 한 줄을 그대로 넘긴 경우만 인자를 검사한다. 다른 객체는 미리 포맷하지 않는다.
    match message, record.args:
        case "%s", (str() as line,):
            message = line
        case "%(line)s", {"line": str() as line}:
            message = line
    event = next((prefix for prefix in _POOL_DETAIL_PREFIXES if message.startswith(prefix)), None)
    if event is None or message == event:
        args = record.args.values() if isinstance(record.args, Mapping) else record.args or ()
        task_failed = message.startswith("task run ") and " failed:" in message
        has_exception = record.exc_info or record.exc_text or any(isinstance(arg, BaseException) for arg in args)
        if isinstance(record.msg, str) and not task_failed and not has_exception:
            return True
        event = "connection pool error"
    record.msg = record.message = f"{event} (details redacted)"
    record.args = ()
    record.exc_info = record.exc_text = record.stack_info = None
    return True


def verify_repository_on_startup(repo: object) -> None:
    """server 모드 HTTP 기동 때 DB 접속 롤을 미리 확인한다.

    - 접속 롤(또는 그 롤이 속한 롤)이 SUPERUSER·BYPASSRLS면 PrivilegedDatabaseRoleError를 그대로 올려 기동을 거부한다.
    - 접속 실패 같은 다른 오류는 경고만 남기고 기동을 계속한다(관리형 DB 일시 정지·네트워크 지연에 재시작이 반복되지 않게).
      이때도 저장소는 첫 사용 때 같은 권한 검사를 다시 거치므로 특권 롤로 데이터에 접근하지 않는다.
    """
    open_repo = getattr(repo, "open", None)
    if not callable(open_repo):
        return
    try:
        open_repo()
    except PrivilegedDatabaseRoleError:
        raise
    except RuntimeError as exc:
        logger.warning("기동 시 DB 확인 실패, 첫 사용 때 다시 확인한다: %s", exc)


def _build_postgres_repo(database_url: str, pool_max_size: int) -> PostgresKnowledgeRepository:
    """PostgreSQL 저장소 생성. 풀 크기 인자(pool_max_size)를 받는 저장소 구현에만 넘긴다.

    연결 풀 저장소(A 영역)와 이 변경이 어느 순서로 병합돼도 postgres 백엔드가 TypeError 없이 기동하도록 하는 호환 처리다.
    풀 저장소가 병합된 뒤에는 항상 pool_max_size가 전달된다.
    """
    try:
        params = inspect.signature(PostgresKnowledgeRepository).parameters
    except (TypeError, ValueError):
        params = {}
    accepts_pool_size = "pool_max_size" in params or any(
        p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()
    )
    if accepts_pool_size:
        return PostgresKnowledgeRepository(database_url, pool_max_size=pool_max_size)  # type: ignore[call-arg]
    return PostgresKnowledgeRepository(database_url)


def _load_demo_seed(knowledge_service: KnowledgeService) -> int:
    """데모 문서를 올린다. 데이터가 빠진 설치본은 문서 없이 기동하고, 잘못 지정한 경로는 기동을 막는다."""
    try:
        directory = seed_dir("eng_ops")
    except ResourceNotInstalledError as exc:
        logging.getLogger(__name__).warning("Demo documents were not loaded: %s", exc)
        return 0
    return load_seed_pack(knowledge_service, directory)


def _is_direct_loopback(request: Request) -> bool:
    """프록시를 거치지 않고 같은 호스트(컨테이너)에서 온 요청인지. 프록시 헤더가 하나라도 있으면 아니다."""
    return (
        request.client is not None
        and request.client.host in ("127.0.0.1", "::1")
        and not any(
            name in ("forwarded", "via", "x-real-ip") or name.startswith("x-forwarded-")
            for name in request.headers
        )
    )


def create_app(
    settings: Settings | None = None,
    *,
    email_auth: EmailAuthService | None = None,
    task_hub: TaskHubService | None = None,
    status_verifier: CloudflareAccessVerifier | None = None,
    mcp_oauth: McpOAuthService | None = None,
    approval_relay: ApprovalRelayService | None = None,
    improvement_applier: ImprovementTargetApplier | None = None,
    serve_http: bool = True,
) -> FastAPI:
    """API 앱을 만든다.

    email_auth는 테스트용 주입 지점이다(없으면 설정이 켜졌을 때 설정으로 만든다).
    serve_http=False는 서비스 객체만 쓰는 진입점(stdio)용이다. HTTP 전용 기동 검사와 로그인 경로·발급 토큰 확인을 건너뛴다.
    """
    cfg = settings or get_settings()
    # 요청을 받기 전에 보안 설정을 검사한다(위반 시 위반 목록을 담은 RuntimeError로 기동 거부)
    validate_runtime_settings(cfg, http=serve_http)

    # 인스턴스 신원 기본값: 요청이 tenant·workspace를 생략했을 때와 demo 헤더 기본값에 쓴다
    identity_defaults = IdentityDefaults.from_settings(cfg)
    default_tenant = cfg.knowgate_default_tenant
    default_workspace = cfg.knowgate_default_workspace
    demo_user_default = cfg.knowgate_default_user
    demo_roles_default = cfg.knowgate_default_roles
    demo_tenant_default = cfg.knowgate_default_tenant
    mcp_allowed_origins = frozenset(cfg.mcp_allowed_origins_list())

    if cfg.knowgate_storage_backend == "postgres":
        if serve_http:
            # 풀 워커의 로그가 root나 lastResort에 도달하기 전에 가린다.
            logging.getLogger("psycopg.pool").addFilter(_redact_pool_log)
        repo = _build_postgres_repo(cfg.knowgate_database_url, cfg.knowgate_db_pool_max)
    else:
        repo = InMemoryKnowledgeRepository()

    rules_store = (
        PostgresOperatingRulesStore(repo)
        if isinstance(repo, PostgresKnowledgeRepository)
        else InMemoryOperatingRulesStore()
    )
    skill_catalog_store = (
        PostgresSkillCatalogStore(repo)
        if isinstance(repo, PostgresKnowledgeRepository)
        else InMemorySkillCatalogStore()
    )

    usage_store = UsageStore(cfg, repo)
    recorder = usage_store.record if cfg.knowgate_status_page_enabled else None
    embedder, reranker, chat_model = build_ai_ports(cfg, recorder)

    connector = MarkdownFileConnector()
    freshness = GitHashFreshnessAdapter()
    tools = EmptyToolRegistry()

    personal_workspaces = (
        cfg.personal_workspaces_list()
        if cfg.knowgate_jev_profile == "personal"
        else [default_workspace]
    )
    jev_classifier = KnowGateJevClassifier(build_jev_client(cfg, recorder), profile=cfg.knowgate_jev_profile)
    document_ledger = None
    if cfg.metabolism_mode != "off" and isinstance(repo, PostgresKnowledgeRepository):
        from knowgate.metabolism.recorder import build_document_ledger

        document_ledger = build_document_ledger(repo, mode=cfg.metabolism_mode)
    knowledge_svc = KnowledgeService(
        repo=repo, connector=connector, embedder=embedder, freshness=freshness, ledger=document_ledger
    )
    trace_svc = TraceService(repo)
    ask_svc = AskService(
        repo=repo,
        embedder=embedder,
        reranker=reranker,
        chat_model=chat_model,
        tools=tools,
        rerank_threshold=cfg.knowgate_rerank_threshold,
        top_k=cfg.knowgate_top_k,
        jev_classifier=jev_classifier,
        jev_profile=cfg.knowgate_jev_profile,
        personal_workspaces=personal_workspaces,
        bracket_group_citations_fn=lambda tid: rules_store.is_rule_enabled(
            tid, "quality-citation-abstention", default=True
        ),
    )

    if cfg.knowgate_auto_seed and cfg.knowgate_storage_backend == "memory":
        _load_demo_seed(knowledge_svc)

    evaluation_store: CompanyEvaluationStore | None = None
    member_store: CompanyMemberStore | None = None
    skill_store: CompanySkillStore | None = None
    evaluation_admins: frozenset[str] = frozenset()
    if cfg.knowgate_evaluation_enabled:
        if not isinstance(repo, PostgresKnowledgeRepository) or not cfg.knowgate_auth_email_enabled:
            raise RuntimeError("평가 화면에는 PostgreSQL 및 이메일 인증이 필요합니다.")
        admin_emails = {
            normalize_email(email) for email in cfg.knowgate_evaluation_admin_emails.split(",") if email.strip()
        }
        if cfg.knowgate_auth_mode.strip().lower() != "token" or None in admin_emails:
            raise RuntimeError("평가 화면에는 토큰 모드가 필요하며 지정한 관리자 이메일은 유효해야 합니다.")
        evaluation_admins = frozenset(email for email in admin_emails if email is not None)
        allowed_domains = parse_domains(cfg.knowgate_auth_email_domains)
        if any(not is_allowed_email(email, allowed_domains) for email in evaluation_admins):
            raise RuntimeError("평가 관리자 이메일은 로그인 허용 도메인에 있어야 합니다.")
        evaluation_store = CompanyEvaluationStore(repo)
        skill_store = CompanySkillStore(repo)
        if serve_http:
            member_store = CompanyMemberStore(repo, default_tenant, allowed_domains)

    def record_mcp_response(principal: Principal, response: AskResponse) -> None:
        if evaluation_store is None:
            return
        try:
            evaluation_store.capture(principal, response)
        except Exception:  # noqa: BLE001
            # Keep a successful answer available even if the optional review snapshot fails.
            logging.getLogger(__name__).warning("MCP evaluation snapshot could not be saved")

    def resolve_company_skills(principal: Principal, context: SkillContext) -> dict[str, Any]:
        email = normalize_email(principal.user_id)
        if skill_store is None or email is None or principal.tenant_id != default_tenant:
            raise PermissionError("Company authentication required")
        return skill_store.published(Reviewer(principal.tenant_id, email, False, ()), context)

    task_hub_svc: TaskHubService | None = task_hub
    if task_hub_svc is None and cfg.knowgate_task_hub_enabled:
        jira_token = cfg.knowgate_jira_api_token.get_secret_value()
        if not cfg.knowgate_jira_base_url.strip() or not cfg.knowgate_jira_email.strip() or not jira_token.strip():
            raise RuntimeError(
                "Task Hub 활성화 시 KNOWGATE_JIRA_BASE_URL, KNOWGATE_JIRA_EMAIL, KNOWGATE_JIRA_API_TOKEN이 필요합니다."
            )
        jira_client = JiraClient(
            base_url=cfg.knowgate_jira_base_url,
            email=cfg.knowgate_jira_email,
            api_token=jira_token,
            timeout=cfg.knowgate_jira_timeout,
        )
        task_state_store = (
            PostgresTaskStateStore(repo)
            if isinstance(repo, PostgresKnowledgeRepository)
            else InMemoryTaskStateStore()
        )
        area_field_map: dict[str, str] = {}
        raw_area_map = cfg.knowgate_jira_area_field_map.strip()
        if raw_area_map:
            try:
                parsed_area_map = json.loads(raw_area_map)
            except json.JSONDecodeError as exc:
                raise RuntimeError("KNOWGATE_JIRA_AREA_FIELD_MAP must be a valid JSON object") from exc
            if not isinstance(parsed_area_map, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in parsed_area_map.items()
            ):
                raise RuntimeError("KNOWGATE_JIRA_AREA_FIELD_MAP must map area strings to option value strings")
            area_field_map = parsed_area_map
        task_hub_svc = TaskHubService(
            tracker=jira_client,
            state_store=task_state_store,
            ask_service=ask_svc,
            knowledge_service=knowledge_svc,
            record_to_knowledge=cfg.knowgate_task_hub_record_to_knowledge,
            worklog_workspace=default_workspace,
            default_project=cfg.knowgate_jira_default_project,
            followup_link_type=cfg.knowgate_jira_followup_link_type,
            area_field_id=cfg.knowgate_jira_area_field_id,
            area_field_map=area_field_map,
            allowed_tenant=default_tenant,
        )

    # 기본 off면 None이다. enforce는 PostgreSQL 원장이 없으면 여기서 기동을 거부한다.
    execution_runner = ExecutionRunner.from_settings(cfg, repo, task_hub_svc)
    # 기본 꺼짐이면 None이다. 켰는데 전제가 하나라도 빠지면 여기서 기동을 거부한다.
    execution_cycle = ExecutionCycle.from_settings(cfg, repo, execution_runner, task_hub_svc)

    memory_writer_svc: PersonalMemoryWriter | None = None
    if cfg.knowgate_memory_write_enabled:
        memory_writer_svc = PersonalMemoryWriter(
            knowledge_service=knowledge_svc,
            jev_classifier=jev_classifier if cfg.knowgate_jev_profile == "personal" else None,
            allowed_tenant=default_tenant,
            allowed_workspaces=personal_workspaces,
            default_workspace=default_workspace,
            sink=build_github_sink(cfg),
        )

    deployed_commit = _read_deployed_commit(cfg)
    mcp_server_version = f"0.1.0+{deployed_commit}" if deployed_commit and deployed_commit != "unknown" else "0.1.0"

    auth_mode = str(cfg.knowgate_auth_mode).strip().lower()
    token_registry: dict[str, dict] = {}
    if auth_mode != "demo":
        parsed_tokens = json.loads((cfg.knowgate_api_tokens or "").strip() or "{}")
        if isinstance(parsed_tokens, dict):
            token_registry = parsed_tokens

    # A per-token grant, never a request header label, role, email session or demo identity.
    rule_writers = {
        token for token, binding in token_registry.items()
        if auth_mode == "token" and cfg.knowgate_jev_profile == "personal"
        and cfg.knowgate_task_hub_enabled and cfg.knowgate_status_page_enabled
        and isinstance(binding, dict) and binding.get("allow_learned_rules") is True
        and binding.get("user_id") == cfg.knowgate_default_user
        and binding.get("tenant_id", default_tenant) == default_tenant
        and binding.get("allowed_workspaces") is None
    }
    project_log = build_project_log(cfg, repo)
    mcp_adapter = KnowGateMCPAdapter(
        usage_tenant=usage_store.tenant if recorder is not None else None,
        ask_service=ask_svc,
        knowledge_service=knowledge_svc,
        defaults=identity_defaults,
        capture_answer=record_mcp_response if evaluation_store is not None else None,
        resolve_skills=resolve_company_skills if skill_store is not None else None,
        task_hub=task_hub_svc,
        learned_rules_enabled=bool(rule_writers),
        execution_runner=execution_runner,
        memory_writer=memory_writer_svc,
        record_project_log=project_log.record if project_log is not None else None,
        rules_store=(
            rules_store
            if (cfg.knowgate_status_page_enabled or cfg.knowgate_task_hub_enabled or cfg.knowgate_memory_write_enabled)
            else None
        ),
        personal_workspaces=personal_workspaces,
        allow_multi_workspace=(cfg.knowgate_jev_profile == "personal"),
        server_version=mcp_server_version,
    )

    # server 모드 HTTP 기동: 요청을 받기 전에 DB 접속 롤 권한을 확인한다(특권 롤이면 기동 거부)
    verify_db_on_startup = (
        serve_http and cfg.knowgate_deployment == "server" and cfg.knowgate_storage_backend == "postgres"
    )
    # 로컬 Docker 온보딩(local + demo + default/eng-ops) 전용 멱등 자동 시딩:
    # server 모드나 token 모드, 또는 커스텀 테넌트/워크스페이스에서는 절대 실행하지 않는다.
    should_seed_postgres = (
        serve_http
        and cfg.knowgate_auto_seed
        and cfg.knowgate_storage_backend == "postgres"
        and cfg.knowgate_deployment == "local"
        and str(cfg.knowgate_auth_mode).strip().lower() == "demo"
        and default_tenant == "default"
        and default_workspace == "eng-ops"
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        if verify_db_on_startup:
            await run_in_threadpool(verify_repository_on_startup, repo)
        if should_seed_postgres:
            def _seed_postgres_if_empty() -> None:
                if not repo.list_documents(tenant_id="default", workspace_id="eng-ops"):
                    loaded = _load_demo_seed(knowledge_svc)
                    logging.getLogger(__name__).info(
                        "Auto-seeded %d eng_ops demo documents into PostgreSQL", loaded
                    )

            await run_in_threadpool(_seed_postgres_if_empty)
        if member_store is not None:
            await run_in_threadpool(member_store.initialize, evaluation_admins)
        yield

    # server 모드는 인증 없이 열리는 API 문서(/docs·/redoc·/openapi.json)를 끈다.
    # 스키마의 헤더 기본값에 인스턴스 신원 기본값(사용자·테넌트·워크스페이스)이 드러나기 때문이다.
    docs_enabled = cfg.knowgate_deployment != "server"
    app = FastAPI(
        lifespan=lifespan,
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
        title="KnowGate API",
        version="0.1.0",
        description="Production RAG Support Assistant (Work AI) with Knowledge Tiers, Forced RLS, Citations, Abstention, Git Hash Drift, and MCP Delivery",
    )
    app.state.repo = repo
    app.state.knowledge_service = knowledge_svc
    app.state.ask_service = ask_svc
    app.state.mcp_adapter = mcp_adapter
    app.state.project_log = project_log
    app.state.execution_runner = execution_runner
    if execution_cycle is not None:  # 상태 화면과 승인함은 라우트를 등록할 때 이 읽기 포트를 찾는다
        app.state.execution_cycle = execution_cycle.port
        app.state.execution_cycle_runner = execution_cycle
    app.state.jev_classifier = jev_classifier

    # 이메일 인증 로그인(KNOWGATE_AUTH_EMAIL_ENABLED) 및 옵트인 MIT 무료 OIDC/SSO(KNOWGATE_AUTH_OIDC_ENABLED):
    # 켜졌을 때만 로그인 경로와 발급 토큰 확인을 연결한다(미설정·설정 오류 시 404 fail-closed).
    auth_service: EmailAuthService | None = None
    oidc_service = None
    if (cfg.knowgate_auth_email_enabled or cfg.knowgate_auth_oidc_enabled) and serve_http:
        if cfg.knowgate_auth_email_enabled:
            from knowgate.auth.factory import build_email_auth_service

            auth_service = email_auth or build_email_auth_service(cfg, repository=repo)
        elif cfg.knowgate_auth_oidc_enabled:
            # OIDC 단독 모드(SMTP 미설정): 토큰·브라우저 세션 저장소만 연결한다
            from knowgate.auth.factory import build_token_resolver

            if email_auth is not None:
                auth_service = email_auth
            elif cfg.knowgate_auth_pepper.get_secret_value().strip():
                auth_service = build_token_resolver(cfg, repository=repo)

        if cfg.knowgate_auth_oidc_enabled and auth_service is not None:
            try:
                from knowgate.auth.oidc import OidcSsoService, register_oidc_routes

                oidc_service = OidcSsoService(
                    auth_service=auth_service,
                    pepper=cfg.knowgate_auth_pepper.get_secret_value(),
                    issuer=cfg.knowgate_auth_oidc_issuer,
                    client_id=cfg.knowgate_auth_oidc_client_id,
                    client_secret=cfg.knowgate_auth_oidc_client_secret.get_secret_value(),
                    redirect_uri=cfg.knowgate_auth_oidc_redirect_uri,
                    provider_name=cfg.knowgate_auth_oidc_provider_name,
                    scopes=cfg.knowgate_auth_oidc_scopes,
                    groups_claim=cfg.knowgate_auth_oidc_groups_claim,
                    group_roles_json=cfg.knowgate_auth_oidc_group_roles_json,
                    authorize_url=cfg.knowgate_auth_oidc_authorize_url,
                    token_url=cfg.knowgate_auth_oidc_token_url,
                    jwks_url=cfg.knowgate_auth_oidc_jwks_url,
                    public_base_url=cfg.knowgate_public_base_url,
                    mcp_server_name=cfg.knowgate_mcp_server_name,
                    is_server=(cfg.knowgate_deployment == "server"),
                )
                register_oidc_routes(
                    app,
                    oidc_service,
                    register_verified=member_store.register_verified if member_store is not None else None,
                    register_login_page=(not cfg.knowgate_auth_email_enabled),
                )
                app.state.oidc_service = oidc_service
            except ValueError as exc:
                logger.warning(
                    "OIDC SSO가 활성화되었으나 설정이 미비/유효하지 않아 /auth/oidc/* 라우트를 등록하지 않습니다(404 fail-closed): %s",
                    exc,
                )
                oidc_service = None
                if not cfg.knowgate_auth_email_enabled:
                    auth_service = None

        if cfg.knowgate_auth_email_enabled and auth_service is not None:
            from knowgate.auth.web import register_email_auth_routes

            register_email_auth_routes(
                app,
                auth_service,
                public_base_url=cfg.knowgate_public_base_url,
                mcp_server_name=cfg.knowgate_mcp_server_name,
                register_verified=member_store.register_verified if member_store is not None else None,
                oidc_provider_name=oidc_service.provider_name if oidc_service is not None else None,
            )
    app.state.auth_service = auth_service

    # Opt-in Fail-Closed MCP OAuth 2.1 (RFC 9728 + RFC 8414 + PKCE S256 + RFC 8707):
    # 미설정·demo 모드·설정 오류 시 /.well-known/oauth-* 및 /oauth/* 라우트를 등록하지 않는다(404 fail-closed).
    mcp_oauth_service: McpOAuthService | None = None
    if mcp_oauth is not None and serve_http:
        mcp_oauth_service = mcp_oauth
        register_mcp_oauth_routes(app, mcp_oauth_service)
    elif cfg.knowgate_mcp_oauth_enabled and serve_http:
        if auth_mode != "token":
            logger.warning(
                "MCP OAuth 2.1은 KNOWGATE_AUTH_MODE=token에서만 활성화할 수 있어 OAuth 라우트를 등록하지 않습니다(404 fail-closed)."
            )
        else:
            try:
                oauth_scopes = _parse_scopes(cfg.knowgate_mcp_oauth_scopes)
                oauth_clients = parse_oauth_clients(
                    single_client_id=cfg.knowgate_mcp_oauth_client_id,
                    single_client_secret=cfg.knowgate_mcp_oauth_client_secret.get_secret_value(),
                    single_redirect_uris=cfg.knowgate_mcp_oauth_allowed_redirect_uris,
                    clients_json=cfg.knowgate_mcp_oauth_clients_json,
                    supported_scopes=oauth_scopes,
                    is_server=(cfg.knowgate_deployment == "server"),
                )
                mcp_oauth_service = McpOAuthService(
                    issuer=cfg.knowgate_mcp_oauth_issuer.strip() or cfg.knowgate_public_base_url,
                    signing_secret=cfg.knowgate_mcp_oauth_signing_secret.get_secret_value(),
                    clients=oauth_clients,
                    scopes=oauth_scopes,
                    code_ttl_seconds=cfg.knowgate_mcp_oauth_code_ttl_seconds,
                    access_token_ttl_seconds=cfg.knowgate_mcp_oauth_access_token_ttl_seconds,
                    refresh_token_ttl_seconds=cfg.knowgate_mcp_oauth_refresh_token_ttl_seconds,
                    is_server=(cfg.knowgate_deployment == "server"),
                    auth_service=auth_service,
                    token_registry=token_registry,
                    default_tenant=default_tenant,
                    oidc_provider_name=oidc_service.provider_name if oidc_service is not None else None,
                )
                register_mcp_oauth_routes(app, mcp_oauth_service)
            except ValueError as exc:
                logger.warning(
                    "MCP OAuth 2.1이 활성화되었으나 설정이 미비/유효하지 않아 OAuth 라우트를 등록하지 않습니다(404 fail-closed): %s",
                    exc,
                )
                mcp_oauth_service = None
    app.state.mcp_oauth_service = mcp_oauth_service

    if cfg.knowgate_deployment != "server" and str(cfg.knowgate_auth_mode).strip().lower() == "demo" and serve_http:
        from knowgate.demo import register_demo_routes

        register_demo_routes(app)
    activity_store = (
        PostgresMcpActivityStore(repo)
        if isinstance(repo, PostgresKnowledgeRepository)
        else InMemoryMcpActivityStore()
    )
    app.state.usage_store = usage_store
    app.state.activity_store = activity_store
    app.state.rules_store = rules_store
    app.state.skill_catalog_store = skill_catalog_store
    # initialize 때 전달된 clientInfo(name/version)를 후속 tools/call·tools/list 로그에 이어주기 위한 경량 TTL 캐시
    mcp_client_info_lock = threading.Lock()
    mcp_client_info_cache: dict[tuple[str, str, str, str], tuple[float, str, str]] = {}
    mcp_client_info_ttl_s = 86400.0
    mcp_client_info_max = 512
    if cfg.knowgate_status_page_enabled and serve_http:
        effective_status_verifier = status_verifier
        if effective_status_verifier is None:
            try:
                allowed_status_emails = parse_allowed_emails(cfg.knowgate_status_allowed_emails)
                if (
                    not cfg.knowgate_status_cf_access_team_domain.strip()
                    or not cfg.knowgate_status_cf_access_aud.strip()
                    or not allowed_status_emails
                ):
                    raise ValueError("missing required Cloudflare Access settings")
                effective_status_verifier = CloudflareAccessVerifier(
                    team_domain=cfg.knowgate_status_cf_access_team_domain,
                    aud=cfg.knowgate_status_cf_access_aud,
                    allowed_emails=allowed_status_emails,
                )
            except ValueError as exc:
                logger.warning(
                    "Status 페이지가 활성화되었으나 Cloudflare Access 설정이 미비/유효하지 않아 "
                    "/status 라우트를 등록하지 않습니다(404 fail-closed): %s",
                    exc,
                )
                effective_status_verifier = None
        if effective_status_verifier is not None:
            status_svc = StatusService(
                cfg=cfg,
                repo=repo,
                embedder=embedder,
                reranker=reranker,
                chat_model=chat_model,
                jev_classifier=jev_classifier,
                task_hub=task_hub_svc,
                mcp_tools=[str(t["name"]) for t in mcp_adapter._tools_spec],
                memory_write_enabled=(memory_writer_svc is not None),
                github_sink_enabled=(memory_writer_svc is not None and memory_writer_svc.sink is not None),
                personal_workspaces=personal_workspaces,
                activity_store=activity_store,
                rules_store=rules_store,
                skill_catalog_store=skill_catalog_store,
                tools_hash=mcp_adapter.tools_hash,
                server_version=mcp_adapter.server_version,
            )
            register_status_routes(
                app,
                status_svc,
                verifier=effective_status_verifier,
                usage_store=usage_store,
                rules_store=rules_store,
                skill_catalog_store=skill_catalog_store,
            )
            app.state.status_service = status_svc
    if evaluation_store is not None and auth_service is not None:
        from knowgate.eval.company_projects import CompanyProjectStore
        from knowgate.eval.company_web import register_company_evaluation

        register_company_evaluation(
            app, auth_service, evaluation_store, tenant=default_tenant,
            admins=evaluation_admins, public_url=cfg.knowgate_public_base_url,
            project_store=CompanyProjectStore(evaluation_store.repo),
            member_store=member_store,
            skill_store=skill_store,
        )

    # Opt-in Slack 챗봇 어댑터 (/integrations/slack/commands, /events — 미설정 시 404 fail-closed)
    if cfg.knowgate_slack_bot_enabled:
        slack_secret = cfg.knowgate_slack_signing_secret.get_secret_value().strip()
        if not slack_secret:
            logger.warning(
                "Slack 봇이 활성화되었으나 KNOWGATE_SLACK_SIGNING_SECRET이 비어 있어 "
                "/integrations/slack/* 라우트를 등록하지 않습니다(404 fail-closed)."
            )
        else:
            try:
                from knowgate.integrations.slack import (
                    SlackBotAdapter,
                    register_slack_routes,
                )

                slack_adapter = SlackBotAdapter(
                    ask_service=ask_svc,
                    signing_secret=slack_secret,
                    tenant_id=default_tenant,
                    workspace_id=cfg.knowgate_slack_workspace_id.strip() or default_workspace,
                    bot_token=cfg.knowgate_slack_bot_token.get_secret_value().strip(),
                    api_base_url=cfg.knowgate_slack_api_base_url,
                    user_roles_json=cfg.knowgate_slack_user_roles_json,
                    default_roles=cfg.knowgate_slack_default_roles,
                )
                register_slack_routes(app, slack_adapter)
                app.state.slack_adapter = slack_adapter
            except ValueError as exc:
                logger.warning(
                    "Slack 봇 설정이 유효하지 않아 /integrations/slack/* 라우트를 등록하지 않습니다(404 fail-closed): %s",
                    exc,
                )

    # Opt-in Microsoft Teams 챗봇 어댑터 (/integrations/teams/messages — 미설정 시 404 fail-closed)
    if cfg.knowgate_teams_bot_enabled:
        teams_app_id = cfg.knowgate_teams_app_id.strip()
        if not teams_app_id:
            logger.warning(
                "Teams 봇이 활성화되었으나 KNOWGATE_TEAMS_APP_ID가 비어 있어 "
                "/integrations/teams/messages 라우트를 등록하지 않습니다(404 fail-closed)."
            )
        else:
            try:
                from knowgate.integrations.teams import (
                    TeamsBotAdapter,
                    TeamsTokenVerifier,
                    register_teams_routes,
                )

                teams_verifier = TeamsTokenVerifier(
                    app_id=teams_app_id,
                    jwks_url=cfg.knowgate_teams_jwks_url,
                    issuer=cfg.knowgate_teams_issuer,
                )
                teams_adapter = TeamsBotAdapter(
                    ask_service=ask_svc,
                    verifier=teams_verifier,
                    tenant_id=default_tenant,
                    workspace_id=cfg.knowgate_teams_workspace_id.strip() or default_workspace,
                    user_roles_json=cfg.knowgate_teams_user_roles_json,
                    default_roles=cfg.knowgate_teams_default_roles,
                )
                register_teams_routes(app, teams_adapter)
                app.state.teams_adapter = teams_adapter
            except ValueError as exc:
                logger.warning(
                    "Teams 봇 설정이 유효하지 않아 /integrations/teams/messages 라우트를 등록하지 않습니다(404 fail-closed): %s",
                    exc,
                )

    @app.middleware("http")
    async def mcp_transport_guard(request: Request, call_next):  # type: ignore[no-untyped-def]
        """MCP Streamable HTTP 전송 규격 검사(라우팅·본문 해석 전, 모든 메서드).

        - Origin 헤더가 있으면 KNOWGATE_MCP_ALLOWED_ORIGINS에 있어야 한다(DNS rebinding 방어, 없으면 403).
          Origin을 보내지 않는 CLI·IDE 클라이언트는 그대로 통과한다.
        - MCP-Protocol-Version 헤더가 있으면 지원 버전이어야 한다(아니면 400). 헤더가 없으면 검사하지 않는다.
        """
        # root_path(uvicorn --root-path·프록시 접두어)를 뗀 라우팅 경로로 비교해야 /kg/mcp 같은 요청도 검사된다
        if _route_path(request.scope).rstrip("/") == "/mcp":
            origin = request.headers.get("origin")
            if origin is not None and normalize_origin(origin) not in mcp_allowed_origins:
                return _mcp_http_error(403, "Forbidden: Origin not allowed")
            version = request.headers.get("mcp-protocol-version")
            if version is not None and version.strip() not in SUPPORTED_PROTOCOL_VERSIONS:
                return _mcp_http_error(
                    400,
                    "Bad Request: Unsupported MCP-Protocol-Version (supported: "
                    + ", ".join(SUPPORTED_PROTOCOL_VERSIONS)
                    + ")",
                )
        return await call_next(request)

    def _token_allowed_workspaces(authorization: str | None) -> list[str] | None:
        if auth_mode == "demo" or not authorization or not authorization.startswith("Bearer "):
            return None
        raw_tok = authorization[len("Bearer "):].strip()
        bound = token_registry.get(raw_tok) if raw_tok else None
        if not isinstance(bound, dict) or "allowed_workspaces" not in bound or bound["allowed_workspaces"] is None:
            return None
        raw_ws = bound.get("allowed_workspaces")
        if not isinstance(raw_ws, list):
            return []
        return [str(w).strip() for w in raw_ws if isinstance(w, str) and w.strip()]

    @app.post("/mcp", response_model=None)
    def mcp_endpoint(
        request: Request,
        payload: dict,
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default=demo_user_default),
        x_demo_roles: str = Header(default=demo_roles_default),
        x_demo_tenant: str = Header(default=demo_tenant_default),
    ) -> dict | Response:
        user_id, roles, tenant_id, membership, oauth_token = _resolve_mcp_identity(
            authorization, x_demo_user, x_demo_roles, x_demo_tenant
        )
        if oauth_token is not None:
            req_scope = required_scope_for_mcp_payload(payload)
            if req_scope is not None and req_scope not in oauth_token.scopes:
                assert mcp_oauth_service is not None
                raise HTTPException(
                    status_code=403,
                    detail=f"Insufficient OAuth scope: {req_scope} required",
                    headers={
                        "WWW-Authenticate": mcp_oauth_service.www_authenticate_header(
                            error="insufficient_scope",
                            scope=req_scope,
                        )
                    },
                )
            allowed_ws = list(oauth_token.allowed_workspaces) if oauth_token.allowed_workspaces is not None else None
            allow_learned = False
        else:
            allowed_ws = _token_allowed_workspaces(authorization)
            allow_learned = bool(authorization and authorization.removeprefix("Bearer ").strip() in rule_writers)
        t0 = time.perf_counter()
        resp = mcp_adapter.handle_jsonrpc(
            payload,
            caller_user=user_id,
            caller_roles=roles,
            caller_tenant=tenant_id,
            caller_membership=membership,
            caller_allowed_workspaces=allowed_ws,
            allow_learned_rules=allow_learned,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        method, tool_name, ws_id, c_name, c_ver, summary = parse_mcp_payload_metadata(payload)
        if method in ("initialize", "tools/call", "tools/list"):
            c_label = sanitize_client_label(request.headers.get("x-knowgate-client"))
            if not c_label and oauth_token is not None:
                c_label = sanitize_client_label(f"oauth:{oauth_token.client_id}")
            c_ip = extract_client_ip(
                request.headers,
                request.client.host if request.client else None,
            )
            ua_raw = request.headers.get("user-agent") or ""
            sess_key = (request.headers.get("mcp-session-id") or "").strip()[:64]
            cache_key = (tenant_id, user_id, sess_key or c_label or ua_raw[:80], c_ip)
            now_mono = time.monotonic()
            with mcp_client_info_lock:
                if method == "initialize" and c_name:
                    if len(mcp_client_info_cache) >= mcp_client_info_max:
                        oldest_k = min(mcp_client_info_cache, key=lambda k: mcp_client_info_cache[k][0])
                        mcp_client_info_cache.pop(oldest_k, None)
                    mcp_client_info_cache[cache_key] = (now_mono, c_name, c_ver)
                elif not c_name:
                    cached = mcp_client_info_cache.get(cache_key)
                    if cached and (now_mono - cached[0]) <= mcp_client_info_ttl_s:
                        c_name, c_ver = cached[1], cached[2]
            is_err = isinstance(resp, dict) and (
                "error" in resp
                or (isinstance(resp.get("result"), dict) and bool(resp["result"].get("isError")))
            )
            try:
                activity_store.record(
                    McpActivityEvent(
                        tenant_id=tenant_id,
                        user_id=user_id,
                        mcp_method=method,
                        client_label=c_label,
                        client_name=c_name,
                        client_version=c_ver,
                        protocol_version=extract_protocol_version(
                            payload,
                            request.headers.get("mcp-protocol-version"),
                        ),
                        server_commit=deployed_commit if deployed_commit != "unknown" else "",
                        tools_hash=mcp_adapter.tools_hash,
                        tool_name=tool_name,
                        workspace_id=ws_id,
                        status="error" if is_err else "ok",
                        latency_ms=elapsed_ms,
                        client_ip=c_ip,
                        user_agent=ua_raw,
                        summary=summary,
                    )
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("MCP activity log write failed: %s", type(exc).__name__)
        if resp is None:
            # JSON-RPC 2.0 Notification 규격: 알림에는 RPC 응답 본문을 반환하지 않음 (HTTP 202 Accepted)
            return Response(status_code=202)
        return resp

    @app.get("/health", response_model=None)
    def health(request: Request) -> dict[str, str] | JSONResponse:
        # 승인함의 pepper·핀이 맞지 않으면 컨테이너 안의 healthcheck와 배포 확인에만 실패로 답해 배포를 멈춘다.
        # 프록시를 거친 요청과 다른 주소에서 온 요청에는 평소와 같은 답을 해 설정 상태를 드러내지 않는다.
        if approval_problem and _is_direct_loopback(request):
            return JSONResponse(status_code=503, content={"status": "unavailable"})
        # server 모드의 /health는 인증 없이 외부에 열리므로 상태만 알린다(저장소·모델 구성은 정찰 정보가 된다).
        # 컨테이너 healthcheck는 HTTP 200만 본다.
        if cfg.knowgate_deployment == "server":
            return {"status": "ok"}
        return {
            "status": "ok",
            "storage": cfg.knowgate_storage_backend,
            "embed_model": embedder.model_id,
            "chat_provider": chat_model.provider,
            "chat_model": chat_model.model_id,
        }

    def _parse_roles(raw_roles: str) -> list[str]:
        return [r.strip() for r in raw_roles.split(",") if r.strip()]

    def _authenticate_identity(
        authorization: str | None,
        x_demo_user: str,
        x_demo_roles: str,
        x_demo_tenant: str,
        *,
        is_mcp: bool = False,
    ) -> tuple[str, list[str], str, MembershipSnapshot | None, VerifiedMcpOAuthToken | None]:
        """단일 인증 경계(Fail-Closed): 명시적 demo 모드가 아닌 모든 경우 X-Demo-* 무시하고 서버 토큰 바인딩 신원만 신뢰.

        Bearer 토큰은 정적 토큰(KNOWGATE_API_TOKENS)을 먼저 보고, 없으면(이메일 인증이 켜졌을 때만) 발급 토큰 저장소에서
        (이메일, 역할, tenant)를 확인한다. /mcp에서 MCP OAuth 2.1이 활성화된 경우 audience-bound OAuth access_token도
        함께 검증한다. 회수·만료된 토큰은 401이다.
        """
        if auth_mode != "demo":
            www_required = (
                mcp_oauth_service.www_authenticate_header()
                if (is_mcp and mcp_oauth_service is not None)
                else _WWW_AUTH_REQUIRED
            )
            www_invalid = (
                mcp_oauth_service.www_authenticate_header(error="invalid_token")
                if (is_mcp and mcp_oauth_service is not None)
                else _WWW_AUTH_INVALID
            )
            if not authorization or not authorization.startswith("Bearer "):
                raise HTTPException(
                    status_code=401,
                    detail="Valid Bearer token required",
                    headers={"WWW-Authenticate": www_required},
                )
            raw_tok = authorization[len("Bearer "):].strip()
            bound = token_registry.get(raw_tok) if raw_tok else None
            if not isinstance(bound, dict) or not bound.get("user_id"):
                # 정적 토큰에 없으면 이메일 인증으로 발급한 개인 토큰을 확인한다(회수·만료면 None)
                identity = auth_service.resolve_token(raw_tok) if auth_service is not None and raw_tok else None
                if identity is not None:
                    return identity.user_id, list(identity.roles), identity.tenant_id, identity.membership, None
                if is_mcp and mcp_oauth_service is not None and raw_tok:
                    oauth_tok = mcp_oauth_service.verify_access_token(raw_tok)
                    if oauth_tok is not None:
                        return (
                            oauth_tok.user_id,
                            list(oauth_tok.roles),
                            oauth_tok.tenant_id,
                            oauth_tok.membership,
                            oauth_tok,
                        )
                raise HTTPException(
                    status_code=401,
                    detail="Invalid Bearer token",
                    headers={"WWW-Authenticate": www_invalid},
                )
            user_id = str(bound["user_id"])
            tenant_id = str(bound.get("tenant_id") or default_tenant)
            email = normalize_email(user_id)
            if auth_service is not None and email and is_allowed_email(email, auth_service.policy.allowed_domains):  # noqa: SIM102
                if auth_service.store.employee_access(tenant_id, email).disabled:
                    raise HTTPException(
                        status_code=401,
                        detail="Invalid Bearer token",
                        headers={"WWW-Authenticate": www_invalid},
                    )
            return user_id, [str(r) for r in bound.get("roles", [])], tenant_id, None, None
        return x_demo_user, _parse_roles(x_demo_roles), x_demo_tenant, None, None

    def _resolve_mcp_identity(
        authorization: str | None, x_demo_user: str, x_demo_roles: str, x_demo_tenant: str,
    ) -> tuple[str, list[str], str, MembershipSnapshot | None, VerifiedMcpOAuthToken | None]:
        identity = _authenticate_identity(
            authorization, x_demo_user, x_demo_roles, x_demo_tenant, is_mcp=True
        )
        usage_store.tenant.set(identity[2])
        return identity

    def _resolve_identity(
        authorization: str | None, x_demo_user: str, x_demo_roles: str, x_demo_tenant: str,
    ) -> tuple[str, list[str], str, MembershipSnapshot | None]:
        user_id, roles, tenant_id, membership, _ = _authenticate_identity(
            authorization, x_demo_user, x_demo_roles, x_demo_tenant, is_mcp=False
        )
        # FastAPI 요청 컨텍스트 안에서 인증 후 결정한 테넌트만 사용한다.
        usage_store.tenant.set(tenant_id)
        return user_id, roles, tenant_id, membership

    def _workspace_roles(
        roles: list[str], membership: MembershipSnapshot | None, workspace_id: str,
    ) -> list[str]:
        if membership is None:
            return roles
        try:
            return require_workspace(membership, workspace_id)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail="Workspace access denied") from exc

    @app.exception_handler(RequestValidationError)
    async def _validation_error_after_auth(request: Request, exc: RequestValidationError) -> Response:
        """인증이 필요한 경로는 본문·쿼리 검증 오류(422)보다 인증 실패(401)를 먼저 알린다.

        FastAPI는 엔드포인트 본문을 실행하기 전에 요청을 검증하므로, 토큰이 없거나 틀린 요청도 422와 함께
        요청 스키마(필드 이름·허용 값)를 받게 된다. 인증 경계 밖에는 스키마를 드러내지 않는다.
        """
        if auth_mode != "demo":
            path = _route_path(request.scope).rstrip("/")
            if (
                path == "/mcp"
                or path.startswith(("/api/v1/", "/approvals/devices/"))
                or path in ("/approvals", "/approvals/notice", "/approvals/devices")
                or (path.startswith("/approvals/") and path.endswith("/wait"))
            ):
                resolver = _resolve_mcp_identity if path == "/mcp" else _resolve_identity
                try:
                    if path.startswith("/approvals/devices") or (
                        path == "/approvals" and request.method == "GET"
                    ):
                        await run_in_threadpool(owner_auth, request.headers.get("authorization"))
                    else:
                        await run_in_threadpool(resolver, request.headers.get("authorization"), "", "", "")
                except HTTPException as auth_exc:
                    return JSONResponse(
                        status_code=auth_exc.status_code,
                        content={"detail": auth_exc.detail},
                        headers=auth_exc.headers,
                    )
        if _route_path(request.scope).startswith("/approvals"):
            return JSONResponse(status_code=422, content={"detail": "Invalid approval input"})
        return await request_validation_exception_handler(request, exc)

    def _require_admin(
        authorization: str | None,
        x_demo_user: str,
        x_demo_roles: str,
        x_demo_tenant: str,
    ) -> tuple[str, list[str], str]:
        user_id, roles, tenant_id, _ = _resolve_identity(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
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
        x_demo_user: str = Header(default=demo_user_default),
        x_demo_roles: str = Header(default=demo_roles_default),
        x_demo_tenant: str = Header(default=demo_tenant_default),
    ) -> AskResponse:
        user_id, roles, tenant_id, membership = _resolve_identity(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        # tenant를 명시했을 때만 신원 tenant와 비교한다(생략하면 신원 tenant 사용)
        if req.tenant_id and req.tenant_id != tenant_id:
            raise HTTPException(status_code=403, detail="Cross-tenant access denied")
        allow_auto_default = cfg.knowgate_jev_profile == "personal" and membership is None
        raw_ws = req.workspace_id.strip() if isinstance(req.workspace_id, str) else ""
        workspace_id = raw_ws or ("auto" if allow_auto_default else default_workspace)
        allowed_ws = _token_allowed_workspaces(authorization)
        if workspace_id in ("auto", "all") and not allow_auto_default:
            raise HTTPException(status_code=403, detail="Multi-workspace routing is not enabled")
        if allowed_ws is not None and workspace_id not in ("auto", "all") and workspace_id not in allowed_ws:
            raise HTTPException(status_code=403, detail="Workspace access denied")
        scoped_workspaces: list[str] = []
        if workspace_id in ("auto", "all"):
            scoped_workspaces = [w for w in personal_workspaces if allowed_ws is None or w in allowed_ws]
            if not scoped_workspaces:
                raise HTTPException(status_code=403, detail="Workspace access denied")
        filters: SearchFilters | None = None
        if req.tags or req.date_from is not None or req.date_to is not None or scoped_workspaces:
            filters = SearchFilters(
                tags=[t.strip().lower() for t in req.tags if t.strip()],
                tag_match=req.tag_match,
                date_from=req.date_from,
                date_to=req.date_to,
                workspaces=scoped_workspaces,
            )
        principal = Principal(
            user_id=user_id,
            roles=roles if workspace_id in ("auto", "all") else _workspace_roles(roles, membership, workspace_id),
            tenant_id=tenant_id,
            workspace_id=workspace_id,
            context=req.context,
        )
        return (
            ask_svc.ask(principal, req.query, filters=filters)
            if filters is not None
            else ask_svc.ask(principal, req.query)
        )

    @app.post("/api/v1/classify/query-intent", response_model=QueryIntentResult)
    def classify_query_intent_endpoint(
        req: QueryIntentRequest,
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default=demo_user_default),
        x_demo_roles: str = Header(default=demo_roles_default),
        x_demo_tenant: str = Header(default=demo_tenant_default),
    ) -> QueryIntentResult:
        _resolve_identity(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        return jev_classifier.classify_query_intent(req.query)

    @app.post("/api/v1/classify/document-recommendation", response_model=DocumentClassificationRecommendation)
    def recommend_document_classification_endpoint(
        req: DocRecommendRequest,
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default=demo_user_default),
        x_demo_roles: str = Header(default=demo_roles_default),
        x_demo_tenant: str = Header(default=demo_tenant_default),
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
        x_demo_user: str = Header(default=demo_user_default),
        x_demo_roles: str = Header(default=demo_roles_default),
        x_demo_tenant: str = Header(default=demo_tenant_default),
    ) -> dict:
        user_id, roles, tenant_id, membership = _resolve_identity(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        # 본문에 tenant를 명시했을 때만 비교한다(모델 기본값 "default"는 비기본 tenant 인스턴스에서 오탐을 낸다)
        if "tenant_id" in req.model_fields_set and req.tenant_id and req.tenant_id != tenant_id:
            raise HTTPException(status_code=403, detail="Cross-tenant write denied")
        update: dict[str, str] = {"tenant_id": tenant_id}
        if "workspace_id" not in req.model_fields_set:
            update["workspace_id"] = default_workspace
        req = req.model_copy(update=update)
        allowed_ws = _token_allowed_workspaces(authorization)
        if allowed_ws is not None and req.workspace_id not in allowed_ws:
            raise HTTPException(status_code=403, detail="Workspace access denied")
        roles = _workspace_roles(roles, membership, req.workspace_id)
        if req.tier == KnowledgeTier.PERSONAL:
            req = req.model_copy(update={"owner_id": user_id})
        elif "sec_admin" not in roles:
            raise HTTPException(status_code=403, detail="Admin role (sec_admin) required to publish shared documents")
        doc, chunk_count = knowledge_svc.ingest_document(req)
        return {"document": doc, "chunk_count": chunk_count}

    @app.post("/api/v1/documents/upload")
    async def upload_document(
        file: UploadFile = File(...),  # noqa: B008
        title: str = Form(...),
        tier: str = Form(default="group"),
        owner_id: str = Form(default="system"),
        allowed_roles: str = Form(default="[]"),
        scope_labels: str = Form(default="{}"),
        doc_version: str = Form(default="v1"),
        workspace_id: str = Form(default=default_workspace),
        recommend_classification: bool = Form(default=True),
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default=demo_user_default),
        x_demo_roles: str = Header(default=demo_roles_default),
        x_demo_tenant: str = Header(default=demo_tenant_default),
    ) -> dict:
        user_id, roles, tenant_id, membership = _resolve_identity(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        allowed_ws = _token_allowed_workspaces(authorization)
        if allowed_ws is not None and workspace_id not in allowed_ws:
            raise HTTPException(status_code=403, detail="Workspace access denied")
        roles = _workspace_roles(roles, membership, workspace_id)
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
        from knowgate.adapters.connectors.pdf_parser import (
            DEFAULT_MAX_PDF_BYTES,
            extract_pdf_in_worker,
            is_pdf_payload,
        )

        raw_bytes = await file.read(DEFAULT_MAX_PDF_BYTES + 1)
        if len(raw_bytes) > DEFAULT_MAX_PDF_BYTES:
            raise HTTPException(
                status_code=400,
                detail=f"Upload exceeds maximum size ({DEFAULT_MAX_PDF_BYTES} bytes)",
            )
        pdf_meta: dict[str, object] | None = None

        if is_pdf_payload(file.filename, raw_bytes):
            try:
                parsed_pdf = await extract_pdf_in_worker(raw_bytes)
            except (ValueError, RuntimeError) as exc:
                raise HTTPException(status_code=400, detail=f"Invalid PDF upload: {exc}") from exc
            content = parsed_pdf.markdown
            pdf_meta = {
                "engine": parsed_pdf.engine,
                "page_count": parsed_pdf.page_count,
                "table_count": parsed_pdf.table_count,
            }
        else:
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
        doc, chunk_count = await run_in_threadpool(knowledge_svc.ingest_document, req)
        recommendation: DocumentClassificationRecommendation | None = None
        if recommend_classification:
            try:
                recommendation = await run_in_threadpool(
                    jev_classifier.recommend_document_classification,
                    title=title,
                    excerpt=content,
                    source_hint=file.filename or "",
                )
            except Exception:  # noqa: BLE001
                recommendation = DocumentClassificationRecommendation(
                    source="fallback:classifier_error",
                )
        result: dict[str, object] = {
            "document": doc,
            "chunk_count": chunk_count,
            "classification_recommendation": recommendation,
        }
        if pdf_meta is not None:
            result["pdf_meta"] = pdf_meta
        return result

    eval_cache: dict[str, dict] = {}

    @app.get("/api/v1/evals/run")
    def run_eval_endpoint(
        suite: str = "eng_ops",
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default=demo_user_default),
        x_demo_roles: str = Header(default=demo_roles_default),
        x_demo_tenant: str = Header(default=demo_tenant_default),
    ) -> dict:
        _require_admin(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        if not suite or "/" in suite or "\\" in suite or ".." in suite:
            raise HTTPException(status_code=400, detail="Invalid eval suite name")
        from knowgate.eval.runner import build_benchmark_payload, run_benchmark

        try:
            naive, kg, gate_cfg = run_benchmark(suite=suite)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=f"Eval suite not found: {suite}") from exc
        payload = build_benchmark_payload(naive, kg, gate_cfg)
        eval_cache[suite] = payload
        return payload

    @app.get("/api/v1/evals/latest")
    def latest_eval_endpoint(
        suite: str = "eng_ops",
        refresh: bool = False,
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default=demo_user_default),
        x_demo_roles: str = Header(default=demo_roles_default),
        x_demo_tenant: str = Header(default=demo_tenant_default),
    ) -> dict:
        if cfg.knowgate_deployment == "server" or auth_mode != "demo" or refresh:
            _require_admin(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        else:
            _resolve_identity(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        if not suite or "/" in suite or "\\" in suite or ".." in suite:
            raise HTTPException(status_code=400, detail="Invalid eval suite name")
        if refresh or suite not in eval_cache:
            from knowgate.eval.runner import build_benchmark_payload, run_benchmark

            try:
                naive, kg, gate_cfg = run_benchmark(suite=suite)
            except FileNotFoundError as exc:
                raise HTTPException(status_code=404, detail=f"Eval suite not found: {suite}") from exc
            eval_cache[suite] = build_benchmark_payload(naive, kg, gate_cfg)
        return eval_cache[suite]

    @app.get("/api/v1/documents", response_model=list[DocumentRecord])
    def list_documents(
        tenant_id: str | None = None,
        workspace_id: str = default_workspace,
        context: str = "{}",
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default=demo_user_default),
        x_demo_roles: str = Header(default=demo_roles_default),
        x_demo_tenant: str = Header(default=demo_tenant_default),
    ) -> list[DocumentRecord]:
        user_id, roles, caller_tenant, membership = _resolve_identity(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        if tenant_id and tenant_id != caller_tenant:
            raise HTTPException(status_code=403, detail="Cross-tenant access denied")
        allowed_ws = _token_allowed_workspaces(authorization)
        if allowed_ws is not None and workspace_id not in allowed_ws:
            raise HTTPException(status_code=403, detail="Workspace access denied")
        roles = _workspace_roles(roles, membership, workspace_id)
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
        x_demo_user: str = Header(default=demo_user_default),
        x_demo_roles: str = Header(default=demo_roles_default),
        x_demo_tenant: str = Header(default=demo_tenant_default),
    ) -> DocumentRecord:
        user_id, roles, tenant_id, membership = _resolve_identity(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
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

        allowed_ws = _token_allowed_workspaces(authorization)
        if allowed_ws is not None and existing.workspace_id not in allowed_ws:
            raise HTTPException(status_code=403, detail="Workspace access denied")
        _workspace_roles(roles, membership, existing.workspace_id)
        updated = knowledge_svc.patch_document(doc_id, patch)
        assert updated is not None
        return updated

    @app.post("/api/v1/signals/git-sync")
    def git_sync_signal(
        signal: GitSyncSignal,
        workspace_id: str = default_workspace,
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default=demo_user_default),
        x_demo_roles: str = Header(default=demo_roles_default),
        x_demo_tenant: str = Header(default=demo_tenant_default),
    ) -> dict:
        _, _, tenant_id = _require_admin(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        allowed_ws = _token_allowed_workspaces(authorization)
        if allowed_ws is not None and workspace_id not in allowed_ws:
            raise HTTPException(status_code=403, detail="Workspace access denied")
        if not rules_store.is_rule_enabled(tenant_id, "ci-github-drift-signal", default=True):
            return {
                "affected_count": 0,
                "affected_document_ids": [],
                "drift_status": "disabled_by_rule",
            }
        affected = knowledge_svc.handle_git_sync_signal(signal, tenant_id=tenant_id, workspace_id=workspace_id)
        return {
            "affected_count": len(affected),
            "affected_document_ids": [str(d.id) for d in affected],
            "drift_status": "stale_suspected" if affected else "no_match",
        }

    @app.post("/api/v1/skills/catalog/sync")
    def sync_skill_catalog(
        req: SkillCatalogSyncRequest,
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default=demo_user_default),
        x_demo_roles: str = Header(default=demo_roles_default),
        x_demo_tenant: str = Header(default=demo_tenant_default),
    ) -> dict[str, Any]:
        _, roles, tenant_id, _ = _resolve_identity(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        raw_token = authorization.removeprefix("Bearer ").strip() if authorization else ""
        is_rule_writer = bool(raw_token and raw_token in rule_writers)
        is_personal_owner = cfg.knowgate_jev_profile == "personal" and "owner" in roles
        if "sec_admin" not in roles and not is_rule_writer and not is_personal_owner:
            raise HTTPException(status_code=403, detail="Admin role (sec_admin) required")
        try:
            return skill_catalog_store.replace_catalog(
                tenant_id=tenant_id,
                skills=[item.model_dump() for item in req.skills],
                source_repo=req.source_repo,
                source_commit=req.source_commit,
                prune=req.prune,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/v1/documents/{doc_id}/verify", response_model=DocumentRecord)
    def verify_document(
        doc_id: UUID,
        req: VerifyRequest | None = None,
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default=demo_user_default),
        x_demo_roles: str = Header(default=demo_roles_default),
        x_demo_tenant: str = Header(default=demo_tenant_default),
    ) -> DocumentRecord:
        user_id, _, tenant_id = _require_admin(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        existing = repo.get_document(doc_id)
        if not existing or existing.tenant_id != tenant_id or (
            existing.tier == KnowledgeTier.PERSONAL and existing.owner_id != user_id
        ):
            raise HTTPException(status_code=404, detail="Document not found")
        allowed_ws = _token_allowed_workspaces(authorization)
        if allowed_ws is not None and existing.workspace_id not in allowed_ws:
            raise HTTPException(status_code=403, detail="Workspace access denied")
        sha = req.commit_sha if req else None
        updated = knowledge_svc.verify_document(doc_id, commit_sha=sha)
        assert updated is not None
        return updated

    @app.get("/api/v1/traces", response_model=list[QueryTrace])
    def list_traces(
        limit: int = 50,
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default=demo_user_default),
        x_demo_roles: str = Header(default=demo_roles_default),
        x_demo_tenant: str = Header(default=demo_tenant_default),
    ) -> list[QueryTrace]:
        _, _, tenant_id = _require_admin(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        return [t for t in repo.list_traces(limit=limit) if t.tenant_id == tenant_id]

    @app.get("/api/v1/traces/{trace_id}", response_model=QueryTrace)
    def get_trace(
        trace_id: UUID,
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default=demo_user_default),
        x_demo_roles: str = Header(default=demo_roles_default),
        x_demo_tenant: str = Header(default=demo_tenant_default),
    ) -> QueryTrace:
        user_id, roles, tenant_id, membership = _resolve_identity(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        principal = Principal(user_id=user_id, roles=roles, tenant_id=tenant_id)
        try:
            return trace_svc.get_trace(trace_id, principal, membership=membership)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail="Forbidden") from exc
        except ValueError as exc:
            raise HTTPException(status_code=404, detail="Trace not found") from exc

    @app.post("/api/v1/traces/{trace_id}/feedback", response_model=QueryTrace)
    def submit_feedback(
        trace_id: UUID,
        req: FeedbackRequest,
        authorization: str | None = Header(default=None),
        x_demo_user: str = Header(default=demo_user_default),
        x_demo_roles: str = Header(default=demo_roles_default),
        x_demo_tenant: str = Header(default=demo_tenant_default),
    ) -> QueryTrace:
        user_id, roles, tenant_id, membership = _resolve_identity(authorization, x_demo_user, x_demo_roles, x_demo_tenant)
        principal = Principal(user_id=user_id, roles=roles, tenant_id=tenant_id)
        try:
            return trace_svc.submit_feedback(trace_id, req, principal, membership=membership)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail="Forbidden") from exc
        except ValueError as exc:
            raise HTTPException(status_code=404, detail="Trace not found") from exc

    # Opt-in Fail-Closed Bitwarden Credential Approval Relay (/approvals — 기본 꺼짐: 404 fail-closed)
    approval_token_grants = {
        token
        for token, binding in token_registry.items()
        if auth_mode == "token"
        and isinstance(binding, dict)
        and binding.get("allow_approvals") is True
    }
    approval_allowed_users = frozenset(
        u.strip() for u in cfg.approval_allowed_users.split(",") if u.strip()
    )

    def _authorize_approval_caller(
        authorization: str | None, user_id: str, roles: list[str], tenant_id: str
    ) -> None:
        raw_tok = (
            authorization[len("Bearer ") :].strip()
            if authorization and authorization.startswith("Bearer ")
            else ""
        )
        if cfg.approval_inbox_enabled and not cfg.approval_enrollment and (tenant_id, user_id) != (
            cfg.approval_owner_tenant, cfg.approval_owner_user
        ):
            raise HTTPException(403, "Unmapped approval requester")
        if raw_tok and raw_tok in approval_token_grants:
            return
        if tenant_id != default_tenant:
            raise HTTPException(
                status_code=403,
                detail="Approval Relay access denied: cross-tenant caller rejected",
            )
        if approval_allowed_users:
            if user_id in approval_allowed_users:
                return
            raise HTTPException(
                status_code=403,
                detail="Approval Relay access denied: caller not in APPROVAL_ALLOWED_USERS",
            )
        if "sec_admin" in roles or user_id == cfg.knowgate_default_user:
            return
        raise HTTPException(
            status_code=403,
            detail="Approval Relay access denied: owner or allowlisted grant required",
        )

    approval_problem = ""
    approval_relay_service: ApprovalRelayService | None = None
    if serve_http and (approval_relay is not None or cfg.knowgate_approval_relay_enabled):
        if approval_relay is not None:
            approval_relay_service = approval_relay
        else:
            approval_base_url = (
                cfg.approval_public_base_url.strip() or cfg.knowgate_public_base_url.strip()
            )
            approval_pepper = (
                cfg.approval_token_pepper.get_secret_value().strip()
                or cfg.knowgate_auth_pepper.get_secret_value().strip()
            )
            approval_violations: list[str] = []
            is_server = cfg.knowgate_deployment == "server"
            if is_server:
                if auth_mode != "token":
                    approval_violations.append("KNOWGATE_AUTH_MODE=token is required in server mode")
                url_problem = public_base_url_problem(approval_base_url, require_https=True)
                if url_problem:
                    approval_violations.append(
                        f"APPROVAL_PUBLIC_BASE_URL (or KNOWGATE_PUBLIC_BASE_URL) must be https in server mode: {url_problem}"
                    )
                if len(approval_pepper) < MIN_SERVER_PEPPER_LENGTH:
                    approval_violations.append(
                        f"APPROVAL_TOKEN_PEPPER (or KNOWGATE_AUTH_PEPPER) must be at least {MIN_SERVER_PEPPER_LENGTH} characters in server mode"
                    )
            elif approval_base_url:
                url_problem = public_base_url_problem(approval_base_url, require_https=False)
                if url_problem:
                    approval_violations.append(
                        f"APPROVAL_PUBLIC_BASE_URL (or KNOWGATE_PUBLIC_BASE_URL) is invalid: {url_problem}"
                    )

            if approval_violations:
                logger.warning(
                    "Approval Relay가 활성화되었으나 설정이 미비/유효하지 않아 /approvals 라우트를 등록하지 않습니다(404 fail-closed): %s",
                    "; ".join(approval_violations),
                )
                if cfg.approval_inbox_enabled:
                    approval_problem = "; ".join(approval_violations)
            else:
                approval_store = (
                    PostgresApprovalStore(repo)
                    if isinstance(repo, PostgresKnowledgeRepository)
                    else InMemoryApprovalStore()
                )
                notifiers = [
                    ResendEmailNotifier(
                        api_key=cfg.resend_api_key.get_secret_value(),
                        from_email=cfg.approval_from_email,
                        to_email=cfg.approval_to_email,
                        public_base_url=approval_base_url,
                        timeout=3 if cfg.approval_inbox_enabled else 10,
                    ),
                    ExpoPushNotifier(
                        enabled=cfg.approval_enable_expo_push,
                        timeout=3 if cfg.approval_inbox_enabled else 10,
                    ),
                ]
                approval_relay_service = ApprovalRelayService(
                    store=approval_store,
                    notifiers=notifiers,
                    public_base_url=approval_base_url,
                    token_pepper=approval_pepper,
                )
        if approval_relay_service is not None:
            from knowgate.approvals.inbox import InboxMismatch, configure_inbox

            try:
                owner_auth = configure_inbox(app, cfg, approval_relay_service, token_registry)
            except InboxMismatch as exc:
                approval_problem = str(exc)
                approval_relay_service = None
                logger.error(
                    "승인함 설정이 맞지 않아 승인함과 승인 중계를 닫습니다(404 fail-closed). 나머지 기능은 계속 동작합니다: %s",
                    approval_problem,
                )
            else:
                register_approval_routes(
                    app,
                    approval_relay_service,
                    resolve_identity=_resolve_identity,
                    authorize_caller=_authorize_approval_caller,
                    owner_auth=owner_auth,
                    demo_user_default=demo_user_default,
                    demo_roles_default=demo_roles_default,
                    demo_tenant_default=demo_tenant_default,
                )
    if getattr(app.state, "status_service", None) is not None:
        app.state.status_service.approval_problem = approval_problem
    app.state.approval_relay = approval_relay_service

    # 개선 후보 승인함(/api/v1/improvements/*). 기본 off이거나 전제가 하나라도 빠지면 경로를 걸지 않는다(404 fail-closed).
    if serve_http and cfg.improvement_mode != "off":
        improvement_tenant = cfg.approval_owner_tenant.strip()
        improvement_email = normalize_email(cfg.approval_owner_email)
        if (
            auth_mode == "token" and auth_service is not None and isinstance(repo, PostgresKnowledgeRepository)
            and improvement_tenant and improvement_email
        ):
            from knowgate.improve.apply_rules import LearnedRuleTargetApplier
            from knowgate.improve.store import ObservedSignals, PostgresImprovementStore
            from knowgate.improve.types import ImprovementMode

            register_improvement_routes(
                app, auth=auth_service, repo=repo, store=PostgresImprovementStore(repo),
                applier=improvement_applier or LearnedRuleTargetApplier(),
                owner_rejection=ObservedSignals(
                    same_signal_recurrence=0, safety_gate_failed=None, p0_incident=False, owner_rejected=True,
                    owner_modified_after_apply=False,
                ),
                owner=(improvement_tenant, improvement_email), public_url=cfg.knowgate_public_base_url,
                ceiling=ImprovementMode(cfg.improvement_mode),
            )
        else:
            logger.warning(
                "개선 승인함에는 토큰 모드, 이메일 또는 OIDC 로그인, PostgreSQL, APPROVAL_OWNER_TENANT와 "
                "APPROVAL_OWNER_EMAIL이 모두 필요해 /api/v1/improvements/* 라우트를 등록하지 않습니다(404 fail-closed)."
            )

    # 지식 대사 승인함(/api/v1/metabolism/*). 위와 같은 전제에서만 경로를 건다(404 fail-closed).
    if serve_http and cfg.metabolism_mode != "off":
        metabolism_owner = cfg.approval_owner_tenant.strip(), normalize_email(cfg.approval_owner_email)
        if (
            auth_mode == "token" and auth_service is not None and isinstance(repo, PostgresKnowledgeRepository)
            and all(metabolism_owner)
        ):
            from knowgate.improve.monthly_approval import PostgresMonthlyApprovalStore
            from knowgate.metabolism.apply import PostgresMetabolismApplier
            from knowgate.metabolism.purge import PostgresMetabolismPurger
            from knowgate.metabolism.rebuild import PostgresRoom2Rebuilder
            from knowgate.metabolism.web import register_metabolism_routes

            register_metabolism_routes(
                app, auth=auth_service, owner=metabolism_owner, public_url=cfg.knowgate_public_base_url,
                applier=PostgresMetabolismApplier(
                    repo, mode=cfg.metabolism_mode, connector=connector, embedder=embedder),
                rebuilder=PostgresRoom2Rebuilder(
                    repo, mode=cfg.metabolism_mode, connector=connector, embedder=embedder),
                purger=PostgresMetabolismPurger(repo, mode=cfg.metabolism_mode),
                monthly_approvals=PostgresMonthlyApprovalStore(repo),
            )
        else:
            logger.warning(
                "대사 승인함에는 토큰 모드, 이메일 또는 OIDC 로그인, PostgreSQL, APPROVAL_OWNER_TENANT와 "
                "APPROVAL_OWNER_EMAIL이 모두 필요해 /api/v1/metabolism/* 라우트를 등록하지 않습니다(404 fail-closed)."
            )

    # 자가회복 조회(/api/v1/healing/*, GET만). 위와 같은 전제에서만 경로를 건다(404 fail-closed).
    if serve_http and cfg.healing_mode != "off":
        healing_owner = cfg.approval_owner_tenant.strip(), normalize_email(cfg.approval_owner_email)
        if (
            auth_mode == "token" and auth_service is not None and isinstance(repo, PostgresKnowledgeRepository)
            and all(healing_owner)
            # 예산의 이름 규칙(improve.types.Name). 예약이 있을 수 없는 이름은 예산이 늘 정상으로 보인다
            and re.fullmatch(r"[\x21-\x7e]{1,200}", healing_owner[0])
        ):
            from knowgate.healing.history import PostgresHealingHistory
            from knowgate.healing.web import register_healing_routes
            from knowgate.improve.budget import PostgresBudgetStore
            from knowgate.improve.healing_probe import BudgetHealthProbe

            register_healing_routes(
                app, auth=auth_service, history=PostgresHealingHistory(repo), owner=healing_owner, mode=cfg.healing_mode,
                # 문서나 원장 전체를 읽는 프로브는 넣지 않는다. 요청마다 돈다
                probes=[BudgetHealthProbe(PostgresBudgetStore(repo, statement_timeout=timedelta(seconds=5)))],
            )
        else:
            logger.warning(
                "자가회복 조회에는 토큰 모드, 이메일 또는 OIDC 로그인, PostgreSQL, APPROVAL_OWNER_EMAIL과 공백 없는 ASCII인 "
                "APPROVAL_OWNER_TENANT가 모두 필요해 /api/v1/healing/* 라우트를 등록하지 않습니다(404 fail-closed)."
            )

    if serve_http:
        # 기본 꺼짐이면 아무 경로도 걸지 않는다. 켜면 rustsso NHI 전용 읽기 경로 하나가 열린다.
        mount_agent_read(app, cfg, task_hub_svc)
        # 역시 기본 꺼짐이다. 켜면 읽기 전용 MCP 경로 POST /mcp/nhi 하나가 열린다.
        mount_agent_mcp_read(app, cfg, task_hub_svc)
        # 역시 기본 꺼짐이다. 기존 OIDC 콜백을 감싸므로 그 라우트가 등록된 뒤에 부른다.
        mount_rustsso_console(app, cfg, repo)

    return app


_default_app: FastAPI | None = None


def __getattr__(name: str) -> FastAPI:
    """`uvicorn knowgate.api.app:app`용 모듈 속성 app을 처음 접근할 때 만든다(PEP 562).

    import만으로 환경 설정 기반 앱(DB 풀·보안 검사)을 만들지 않도록 지연한다.
    create_app만 쓰는 stdio MCP·테스트가 환경 설정으로 앱을 한 번 더 만들거나 기동 검사에 걸리지 않는다.
    """
    global _default_app
    if name == "app":
        if _default_app is None:
            _default_app = create_app()
        return _default_app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
