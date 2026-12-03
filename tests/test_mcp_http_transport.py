"""HTTP /mcp 전송 규격(Origin·MCP-Protocol-Version), MCP 버전 협상·ping,
그리고 HTTP·REST·stdio가 인스턴스 신원 기본값(KNOWGATE_DEFAULT_*)을 따르는지 검증한다.
"""

from __future__ import annotations

import io
import json
from typing import Any
from unittest.mock import patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import knowgate.api.app as app_mod
from knowgate.api.app import create_app
from knowgate.config import Settings
from knowgate.domain.models import DocumentCreateRequest, KnowledgeTier
from knowgate.mcp.server import (
    LATEST_PROTOCOL_VERSION,
    SUPPORTED_PROTOCOL_VERSIONS,
    KnowGateMCPAdapter,
    negotiate_protocol_version,
)

_ENV_KEYS = (
    "KNOWGATE_ENV_FILE",
    "KNOWGATE_DEPLOYMENT",
    "KNOWGATE_MCP_ALLOWED_ORIGINS",
    "KNOWGATE_AUTH_MODE",
    "KNOWGATE_API_TOKENS",
    "KNOWGATE_STORAGE_BACKEND",
    "KNOWGATE_DEFAULT_TENANT",
    "KNOWGATE_DEFAULT_WORKSPACE",
    "KNOWGATE_DEFAULT_USER",
    "KNOWGATE_DEFAULT_ROLES",
    "KNOWGATE_STDIO_TOKEN",
)

_TOKENS = {
    "tok_alice": {"user_id": "alice", "roles": ["dev_general"], "tenant_id": "acme"},
    "tok_notenant": {"user_id": "alice", "roles": ["dev_general"]},
    "tok_bob_default": {"user_id": "bob", "roles": ["dev_general"], "tenant_id": "default"},
}
_ACME_DOC = "ACME 배포 동결 가이드"
_OTHER_WS_DOC = "ACME 다른 워크스페이스 문서"
_ASK_QUERY = "ERR_ACME_314 발생 시 조치 방법 알려줘"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in _ENV_KEYS:
        monkeypatch.delenv(key, raising=False)


def _settings(**overrides: Any) -> Settings:
    """비기본 tenant·workspace 인스턴스(acme/main). 기본은 token 모드."""
    base: dict[str, Any] = {
        "_env_file": None,
        "knowgate_storage_backend": "memory",
        "knowgate_embed_provider": "deterministic",
        "knowgate_chat_provider": "deterministic",
        "knowgate_auto_seed": False,
        "knowgate_auth_mode": "token",
        "knowgate_api_tokens": json.dumps(_TOKENS),
        "knowgate_default_tenant": "acme",
        "knowgate_default_workspace": "main",
        "knowgate_default_user": "alice",
        "knowgate_default_roles": "dev_general",
        # 외부 API 호출 차단(셸 환경변수에 키가 있어도 무시)
        "gemini_api_key": "",
        "jev_api_key": "",
        "typesafe_api_key": "",
    }
    base.update(overrides)
    return Settings(**base)


def _seed(app: FastAPI) -> None:
    svc = app.state.knowledge_service
    svc.ingest_document(
        DocumentCreateRequest(
            title=_ACME_DOC,
            content="# 배포 동결\n배포 동결 에러 코드 ERR_ACME_314 발생 시 즉시 이전 버전으로 롤백합니다.",
            tier=KnowledgeTier.COMPANY,
            tenant_id="acme",
            workspace_id="main",
            source_filename="freeze.md",
        )
    )
    svc.ingest_document(
        DocumentCreateRequest(
            title=_OTHER_WS_DOC,
            content="# 다른 공간\n이 문서는 eng-ops 워크스페이스에만 있습니다.",
            tier=KnowledgeTier.COMPANY,
            tenant_id="acme",
            workspace_id="eng-ops",
            source_filename="other.md",
        )
    )


def _client(**overrides: Any) -> TestClient:
    app = create_app(_settings(**overrides))
    _seed(app)
    return TestClient(app)


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _rpc(method: str, params: dict[str, Any] | None = None, req_id: int = 1) -> dict[str, Any]:
    body: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        body["params"] = params
    return body


def _tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return _rpc("tools/call", {"name": name, "arguments": arguments})


def _tool_payload(resp: Any) -> dict[str, Any]:
    assert resp.status_code == 200, resp.text
    result = resp.json()["result"]
    assert result["isError"] is False, result
    return json.loads(result["content"][0]["text"])


def _titles(docs: list[dict[str, Any]]) -> list[str]:
    return [d["title"] for d in docs]


# ---------------------------------------------------------------------------
# HTTP /mcp: 인스턴스 기본값
# ---------------------------------------------------------------------------


def test_http_mcp_token_mode_uses_instance_default_workspace() -> None:
    client = _client()
    payload = _tool_payload(client.post("/mcp", json=_tool("list_knowgate_documents", {}), headers=_bearer("tok_alice")))
    # 인자 없이 호출하면 데모 기본값(eng-ops)이 아니라 설정 기본 워크스페이스(main)를 조회
    assert _titles(payload["documents"]) == [_ACME_DOC]

    explicit = _tool_payload(
        client.post("/mcp", json=_tool("list_knowgate_documents", {"workspace_id": "eng-ops"}), headers=_bearer("tok_alice"))
    )
    assert _titles(explicit["documents"]) == [_OTHER_WS_DOC]


def test_http_mcp_tools_list_reflects_instance_defaults() -> None:
    client = _client()
    resp = client.post("/mcp", json=_rpc("tools/list"), headers=_bearer("tok_alice")).json()
    tools = {t["name"]: t for t in resp["result"]["tools"]}
    assert tools["list_knowgate_documents"]["inputSchema"]["properties"]["workspace_id"]["default"] == "main"


def test_http_mcp_token_without_tenant_uses_default_tenant() -> None:
    client = _client()
    payload = _tool_payload(
        client.post("/mcp", json=_tool("list_knowgate_documents", {}), headers=_bearer("tok_notenant"))
    )
    assert _titles(payload["documents"]) == [_ACME_DOC]

    ask = _tool_payload(client.post("/mcp", json=_tool("ask_knowgate", {"query": _ASK_QUERY}), headers=_bearer("tok_notenant")))
    assert ask["abstained"] is False
    assert "ERR_ACME_314" in ask["answer"]

    # 토큰에 다른 tenant가 묶여 있으면 인스턴스 기본 tenant로 바뀌지 않는다
    other = _tool_payload(
        client.post("/mcp", json=_tool("list_knowgate_documents", {}), headers=_bearer("tok_bob_default"))
    )
    assert other["documents"] == []


def test_rest_token_without_tenant_uses_default_tenant() -> None:
    client = _client()
    resp = client.get("/api/v1/documents", headers=_bearer("tok_notenant"))
    assert resp.status_code == 200
    assert _titles(resp.json()) == [_ACME_DOC]


# ---------------------------------------------------------------------------
# REST: tenant·workspace 생략 시 인스턴스 기본값
# ---------------------------------------------------------------------------


def test_rest_ask_without_tenant_on_non_default_tenant_instance() -> None:
    client = _client()
    resp = client.post("/api/v1/ask", json={"query": _ASK_QUERY}, headers=_bearer("tok_alice"))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["abstained"] is False
    assert "ERR_ACME_314" in body["answer"]

    # 같은 tenant를 명시해도 통과, 다른 tenant를 명시하면 교차 테넌트 403 유지
    same = client.post("/api/v1/ask", json={"query": _ASK_QUERY, "tenant_id": "acme"}, headers=_bearer("tok_alice"))
    assert same.status_code == 200
    cross = client.post("/api/v1/ask", json={"query": _ASK_QUERY, "tenant_id": "default"}, headers=_bearer("tok_alice"))
    assert cross.status_code == 403

    # workspace를 명시하면 그 값을 쓴다(eng-ops에는 해당 문서 없음)
    other_ws = client.post(
        "/api/v1/ask", json={"query": _ASK_QUERY, "workspace_id": "eng-ops"}, headers=_bearer("tok_alice")
    ).json()
    assert "ERR_ACME_314" not in other_ws["answer"]


def test_rest_documents_workspace_defaults_follow_settings() -> None:
    client = _client()
    listed = client.get("/api/v1/documents", headers=_bearer("tok_alice"))
    assert _titles(listed.json()) == [_ACME_DOC]

    # 개인 문서 생성: 본문에 tenant·workspace가 없어도 비기본 tenant 인스턴스에서 403 없이 기본값으로 저장
    created = client.post(
        "/api/v1/documents",
        json={"title": "alice 메모", "content": "# 메모\n개인 메모", "tier": "personal"},
        headers=_bearer("tok_alice"),
    )
    assert created.status_code == 200, created.text
    doc = created.json()["document"]
    assert (doc["tenant_id"], doc["workspace_id"], doc["owner_id"]) == ("acme", "main", "alice")

    cross = client.post(
        "/api/v1/documents",
        json={"title": "x", "content": "# x\nx", "tier": "personal", "tenant_id": "default"},
        headers=_bearer("tok_alice"),
    )
    assert cross.status_code == 403

    uploaded = client.post(
        "/api/v1/documents/upload",
        files={"file": ("note.md", "# 업로드\n업로드 메모".encode("utf-8"), "text/markdown")},
        data={"title": "업로드 메모", "tier": "personal", "recommend_classification": "false"},
        headers=_bearer("tok_alice"),
    )
    assert uploaded.status_code == 200, uploaded.text
    up_doc = uploaded.json()["document"]
    assert (up_doc["tenant_id"], up_doc["workspace_id"]) == ("acme", "main")


def test_demo_header_defaults_follow_settings() -> None:
    client = _client(knowgate_auth_mode="demo", knowgate_api_tokens="{}")
    client.app.state.knowledge_service.ingest_document(  # type: ignore[attr-defined]
        DocumentCreateRequest(
            title="alice 개인 노트",
            content="# 노트\n개인 기록",
            tier=KnowledgeTier.PERSONAL,
            owner_id="alice",
            tenant_id="acme",
            workspace_id="main",
            source_filename="note.md",
        )
    )
    # X-Demo-* 헤더를 생략하면 설정 기본 사용자·tenant(alice/acme)로 처리
    rest = client.get("/api/v1/documents")
    assert sorted(_titles(rest.json())) == sorted([_ACME_DOC, "alice 개인 노트"])
    mcp = _tool_payload(client.post("/mcp", json=_tool("list_knowgate_documents", {})))
    assert sorted(_titles(mcp["documents"])) == sorted([_ACME_DOC, "alice 개인 노트"])
    # 헤더를 주면 헤더가 우선
    bob = client.get("/api/v1/documents", headers={"X-Demo-User": "bob"})
    assert _titles(bob.json()) == [_ACME_DOC]


# ---------------------------------------------------------------------------
# HTTP /mcp 전송 규격: Origin, MCP-Protocol-Version
# ---------------------------------------------------------------------------


def test_mcp_origin_rejected_when_not_allowed() -> None:
    client = _client()
    # 허용 목록이 비어 있으면 Origin을 보낸 요청은 모두 거부(인증보다 먼저 검사)
    resp = client.post("/mcp", json=_rpc("tools/list"), headers={"Origin": "https://evil.example"})
    assert resp.status_code == 403
    assert resp.json()["error"]["code"] == -32000
    assert resp.json()["id"] is None
    # GET 등 다른 메서드도 같은 검사를 받는다
    assert client.get("/mcp", headers={"Origin": "https://evil.example"}).status_code == 403
    # Origin을 보내지 않는 CLI 클라이언트는 영향 없음
    assert client.post("/mcp", json=_rpc("tools/list"), headers=_bearer("tok_alice")).status_code == 200


def test_mcp_allowed_origin_passes() -> None:
    client = _client(knowgate_mcp_allowed_origins="https://app.example.com, http://localhost:6274")
    for origin in ("https://app.example.com", "HTTPS://APP.example.com/", "http://localhost:6274"):
        resp = client.post("/mcp", json=_rpc("tools/list"), headers={**_bearer("tok_alice"), "Origin": origin})
        assert resp.status_code == 200, (origin, resp.text)
    for origin in ("https://app.example.com.evil.example", "http://app.example.com", "null", ""):
        resp = client.post("/mcp", json=_rpc("tools/list"), headers={**_bearer("tok_alice"), "Origin": origin})
        assert resp.status_code == 403, origin


@pytest.mark.parametrize("root_path", ["/kg", "/kg/"])
def test_mcp_transport_guard_applies_under_root_path(root_path: str) -> None:
    # uvicorn --root-path /kg·리버스 프록시: scope path=/kg/mcp, root_path=/kg. 라우터는 /mcp로 연결하므로 검사도 적용돼야 한다
    client = TestClient(create_app(_settings()), root_path=root_path.rstrip("/"))
    prefix = root_path.rstrip("/")
    ok = client.post(f"{prefix}/mcp", json=_rpc("ping"), headers=_bearer("tok_alice"))
    assert ok.status_code == 200, ok.text  # 라우팅이 실제로 /mcp 엔드포인트에 닿는지 확인
    assert ok.json()["result"] == {}
    evil = client.post(f"{prefix}/mcp", json=_rpc("ping"), headers={**_bearer("tok_alice"), "Origin": "https://evil.example"})
    assert evil.status_code == 403
    bad = client.post(f"{prefix}/mcp", json=_rpc("ping"), headers={**_bearer("tok_alice"), "MCP-Protocol-Version": "1999-01-01"})
    assert bad.status_code == 400


def test_route_path_matches_starlette_rules() -> None:
    from knowgate.api.app import _route_path

    assert _route_path({"path": "/mcp", "root_path": ""}) == "/mcp"
    assert _route_path({"path": "/kg/mcp", "root_path": "/kg"}) == "/mcp"
    assert _route_path({"path": "/kg", "root_path": "/kg"}) == ""
    # 접두어가 경로 경계에서 끝나지 않거나 path에 root_path가 없으면 그대로
    assert _route_path({"path": "/kgx/mcp", "root_path": "/kg"}) == "/kgx/mcp"
    assert _route_path({"path": "/mcp", "root_path": "/kg"}) == "/mcp"


def test_origin_check_applies_only_to_mcp() -> None:
    client = _client()
    resp = client.get("/api/v1/documents", headers={**_bearer("tok_alice"), "Origin": "https://evil.example"})
    assert resp.status_code == 200


def test_mcp_protocol_version_header() -> None:
    client = _client()
    for version in SUPPORTED_PROTOCOL_VERSIONS:
        resp = client.post(
            "/mcp", json=_rpc("tools/list"), headers={**_bearer("tok_alice"), "MCP-Protocol-Version": version}
        )
        assert resp.status_code == 200, version
    bad = client.post(
        "/mcp", json=_rpc("tools/list"), headers={**_bearer("tok_alice"), "MCP-Protocol-Version": "1999-01-01"}
    )
    assert bad.status_code == 400
    assert "2025-11-25" in bad.json()["error"]["message"]
    # 인증 없이도 버전 오류가 먼저 400
    assert client.post("/mcp", json=_rpc("ping"), headers={"MCP-Protocol-Version": "2099-12-31"}).status_code == 400
    # 헤더가 없으면 검사하지 않는다
    assert client.post("/mcp", json=_rpc("tools/list"), headers=_bearer("tok_alice")).status_code == 200


# ---------------------------------------------------------------------------
# initialize 버전 협상, ping
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("requested", list(SUPPORTED_PROTOCOL_VERSIONS))
def test_initialize_echoes_supported_version(requested: str) -> None:
    client = _client()
    resp = client.post(
        "/mcp",
        json=_rpc("initialize", {"protocolVersion": requested, "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}),
        headers=_bearer("tok_alice"),
    ).json()
    assert resp["result"]["protocolVersion"] == requested
    assert resp["result"]["serverInfo"]["name"] == "knowgate-mcp"


@pytest.mark.parametrize("params", [{"protocolVersion": "2099-01-01"}, {"protocolVersion": 20250618}, {}, None])
def test_initialize_unsupported_version_falls_back_to_latest(params: dict[str, Any] | None) -> None:
    client = _client()
    resp = client.post("/mcp", json=_rpc("initialize", params), headers=_bearer("tok_alice")).json()
    assert resp["result"]["protocolVersion"] == LATEST_PROTOCOL_VERSION == "2025-11-25"


def test_negotiate_protocol_version() -> None:
    assert SUPPORTED_PROTOCOL_VERSIONS == ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
    assert negotiate_protocol_version("2024-11-05") == "2024-11-05"
    assert negotiate_protocol_version("2026-01-01") == "2025-11-25"
    assert negotiate_protocol_version(None) == "2025-11-25"


def test_ping_returns_empty_result() -> None:
    client = _client()
    resp = client.post("/mcp", json=_rpc("ping", req_id=5), headers=_bearer("tok_alice"))
    assert resp.status_code == 200
    assert resp.json() == {"jsonrpc": "2.0", "id": 5, "result": {}}

    adapter: KnowGateMCPAdapter = client.app.state.mcp_adapter  # type: ignore[attr-defined]
    assert adapter.handle_jsonrpc({"jsonrpc": "2.0", "id": "p1", "method": "ping"}) == {
        "jsonrpc": "2.0",
        "id": "p1",
        "result": {},
    }
    # id 없는 ping은 알림이므로 응답 없음
    assert adapter.handle_jsonrpc({"jsonrpc": "2.0", "method": "ping"}) is None


# ---------------------------------------------------------------------------
# stdio: 토큰에 tenant가 없을 때 기본 tenant
# ---------------------------------------------------------------------------


def test_stdio_token_without_tenant_uses_default_tenant(monkeypatch: pytest.MonkeyPatch) -> None:
    from knowgate.mcp.server import run_stdio

    cfg = _settings()
    monkeypatch.setenv("KNOWGATE_STDIO_TOKEN", "tok_notenant")
    original_create_app = app_mod.create_app

    def _create_and_seed(settings: Settings | None = None) -> FastAPI:
        app = original_create_app(settings)
        _seed(app)
        return app

    out = io.StringIO()
    stdin = "\n".join(
        json.dumps(r)
        for r in (
            _rpc("initialize", {"protocolVersion": "2025-06-18"}, req_id=1),
            _rpc("ping", req_id=2),
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_knowgate_documents", "arguments": {}}},
        )
    )
    with patch("knowgate.config.get_settings", return_value=cfg), patch.object(
        app_mod, "create_app", _create_and_seed
    ), patch("sys.stdin", io.StringIO(stdin + "\n")), patch("sys.stdout", out):
        run_stdio()

    responses = {r["id"]: r for r in (json.loads(line) for line in out.getvalue().splitlines() if line.strip())}
    assert responses[1]["result"]["protocolVersion"] == "2025-06-18"
    assert responses[2]["result"] == {}
    listed = json.loads(responses[3]["result"]["content"][0]["text"])
    assert _titles(listed["documents"]) == [_ACME_DOC]


def test_stdio_rejects_blank_token(monkeypatch: pytest.MonkeyPatch) -> None:
    from knowgate.mcp.server import run_stdio

    # 빈 문자열 키가 등록돼 있어도 빈 KNOWGATE_STDIO_TOKEN으로 인증되지 않는다
    cfg = _settings(knowgate_api_tokens=json.dumps({"": {"user_id": "ghost", "roles": ["sec_admin"]}}))
    monkeypatch.setenv("KNOWGATE_STDIO_TOKEN", "  ")
    with patch("knowgate.config.get_settings", return_value=cfg), patch("sys.stdin", io.StringIO("")):
        with pytest.raises(PermissionError):
            run_stdio()


def test_stdio_checks_token_before_building_app(monkeypatch: pytest.MonkeyPatch) -> None:
    from knowgate.mcp.server import run_stdio

    # 잘못된 토큰이면 앱 생성(DB 풀 열기) 전에 거부한다
    built: list[int] = []

    def _tracking_create_app(settings: Settings | None = None) -> FastAPI:
        built.append(1)
        raise AssertionError("create_app must not run for an invalid stdio token")

    monkeypatch.setenv("KNOWGATE_STDIO_TOKEN", "tok_unknown")
    with patch("knowgate.config.get_settings", return_value=_settings()), patch.object(
        app_mod, "create_app", _tracking_create_app
    ), patch("sys.stdin", io.StringIO("")):
        with pytest.raises(PermissionError):
            run_stdio()
    assert built == []


# ---------------------------------------------------------------------------
# postgres 저장소 생성: 풀 크기 인자 호환
# ---------------------------------------------------------------------------


def test_build_postgres_repo_passes_pool_size_only_when_supported(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, dict[str, Any]]] = []

    class _PooledRepo:
        def __init__(self, database_url: str, *, pool_max_size: int = 5, pool_timeout: float = 10.0) -> None:
            calls.append((database_url, {"pool_max_size": pool_max_size}))

    class _LegacyRepo:
        def __init__(self, database_url: str) -> None:
            calls.append((database_url, {}))

    monkeypatch.setattr(app_mod, "PostgresKnowledgeRepository", _PooledRepo)
    assert isinstance(app_mod._build_postgres_repo("postgresql:///a", 7), _PooledRepo)
    monkeypatch.setattr(app_mod, "PostgresKnowledgeRepository", _LegacyRepo)
    assert isinstance(app_mod._build_postgres_repo("postgresql:///b", 7), _LegacyRepo)
    assert calls == [("postgresql:///a", {"pool_max_size": 7}), ("postgresql:///b", {})]

    # create_app도 설정의 KNOWGATE_DB_POOL_MAX를 그대로 넘긴다(local 모드 + 로컬 DB, 실제 접속 없음)
    calls.clear()
    monkeypatch.setattr(app_mod, "PostgresKnowledgeRepository", _PooledRepo)
    create_app(
        _settings(
            knowgate_storage_backend="postgres",
            knowgate_database_url="postgresql://knowgate_app:knowgate_app@localhost:5432/knowgate",
            knowgate_db_pool_max=3,
        )
    )
    assert calls == [("postgresql://knowgate_app:knowgate_app@localhost:5432/knowgate", {"pool_max_size": 3})]


# ---------------------------------------------------------------------------
# uvicorn 진입점: 모듈 속성 app 지연 생성
# ---------------------------------------------------------------------------


def test_module_app_is_built_lazily(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[int] = []

    def _fake_settings() -> Settings:
        calls.append(1)
        return _settings(knowgate_auth_mode="demo", knowgate_api_tokens="{}")

    monkeypatch.setattr(app_mod, "_default_app", None)
    monkeypatch.setattr(app_mod, "get_settings", _fake_settings)

    from uvicorn.importer import import_from_string

    first = import_from_string("knowgate.api.app:app")
    assert isinstance(first, FastAPI)
    assert app_mod.app is first
    assert calls == [1]  # 한 번만 생성
    with pytest.raises(AttributeError):
        getattr(app_mod, "does_not_exist")
