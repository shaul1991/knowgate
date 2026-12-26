"""HUB-567 Node X2: 격리된 rustsso NHI 전용 읽기 경로(`POST /api/v1/agent-read/list_tasks`)의 계약.

기본값은 꺼짐이다. 꺼져 있으면 설정·create_app·경로 목록이 이전과 같고 이 경로는 404다.
켜면 요청마다 rustsso `/oauth2/introspect`에 토큰을 묻고(Node X1), 표에 있는 NHI가 허용 목록 안의 자기
테넌트·워크스페이스에서 `list_tasks` 하나만 부를 수 있다. 그 밖의 모든 경우는 과제를 한 건도 돌려주지 않는다.
rustsso는 루프백에 띄운 가짜 서버가 대신한다. 실제 HTTP 왕복이므로 기한 초과도 실제로 일어난다.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from test_task_hub import FakeJiraTracker

from knowgate.api.agent_read import ROUTE, register_agent_read_routes
from knowgate.api.app import create_app
from knowgate.auth.agent_identity import (
    AgentAuthConfig,
    AgentPrincipal,
    RustssoIntrospectionClient,
    VerifiedAgent,
)
from knowgate.auth.agent_scope import ToolGrant
from knowgate.config import AgentNhiConfigError, Settings
from knowgate.domain.models import Principal
from knowgate.tasks import InMemoryTaskStateStore, TaskHubService
from knowgate.tasks.models import ClaimTaskInput

REALM = "x2-lab"
AUDIENCE = "api:knowgate-agent-read"
SECRET = "x2-resource-server-credential"
TOKEN = "x2-raw-agent-access-value"
API_TOKEN = "x2-static-knowgate-api-value"
NHI_SUB = "01938a00-0000-7000-8000-0000000000a1"
OTHER_SUB = "01938a00-0000-7000-8000-0000000000a2"
TENANT, WORKSPACE, AGENT = "nhi-lab", "nhi-lab-main", "nhi-agent-1"
PATH = "/api/v1/agent-read/list_tasks"
OTHER_TOOLS = ("claim_task", "complete_task", "create_task", "get_task_context", "handoff_task", "save_memory", "ask_knowgate")
APP = {
    "knowgate_storage_backend": "memory", "knowgate_auth_mode": "demo", "knowgate_auto_seed": False,
    "knowgate_default_tenant": TENANT, "knowgate_default_workspace": WORKSPACE, "knowgate_default_user": "owner_demo",
    "knowgate_default_roles": "", "knowgate_embed_provider": "deterministic", "knowgate_chat_provider": "deterministic",
}


class FakeRustsso:
    """루프백에서 `/oauth2/introspect`만 흉내 낸다. `answer`를 바꿔 다음 응답을 정한다."""

    def __init__(self) -> None:
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                form = parse_qs(self.rfile.read(int(self.headers.get("content-length", "0"))).decode())
                fake.seen.append((self.path, self.headers.get("authorization", ""), form))
                status, payload, delay = fake.answer
                time.sleep(delay)
                body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
                try:
                    self.send_response(status)
                    self.send_header("content-type", "application/json")
                    self.send_header("content-length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:  # 기한을 넘긴 쪽이 먼저 끊었다
                    pass

            def log_message(self, *args: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.issuer = f"http://127.0.0.1:{self.server.server_port}/realms/{REALM}"
        self.url = f"{self.issuer}/oauth2/introspect"
        self.seen: list[tuple[str, str, dict[str, list[str]]]] = []
        self.answer: tuple[int, Any, float] = (200, {"active": False}, 0.0)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def nhi(self, **overrides: Any) -> dict[str, Any]:
        now = int(time.time())
        payload: dict[str, Any] = {
            "active": True, "token_type": "Bearer", "iss": self.issuer, "sub": NHI_SUB, "aud": AUDIENCE,
            "client_id": NHI_SUB, "scope": "list_tasks", "exp": now + 240, "iat": now - 30, "nhi_kind": "ai_agent",
        }
        payload.update(overrides)
        return {key: value for key, value in payload.items() if value is not ...}

    def answers(self, payload: Any = None, *, status: int = 200, delay: float = 0.0, **overrides: Any) -> None:
        self.answer = (status, self.nhi(**overrides) if payload is None else payload, delay)


@pytest.fixture(scope="module")
def rustsso_server() -> Iterator[FakeRustsso]:
    fake = FakeRustsso()
    yield fake
    fake.server.shutdown()
    fake.server.server_close()


@pytest.fixture
def rustsso(rustsso_server: FakeRustsso) -> FakeRustsso:
    rustsso_server.seen.clear()
    rustsso_server.answers()
    return rustsso_server


def subject_map(issuer: str, *entries: dict[str, str]) -> str:
    base = {"iss": issuer, "client_id": NHI_SUB, "sub": NHI_SUB, "tenant_id": TENANT, "workspace_id": WORKSPACE, "principal_id": AGENT}
    return json.dumps([{**base, **entry} for entry in (entries or ({},))])


def nhi_settings(rustsso: FakeRustsso, **overrides: Any) -> Settings:
    values: dict[str, Any] = {
        **APP, "agent_nhi_read_enabled": True, "agent_nhi_introspection_url": rustsso.url,
        "agent_nhi_resource_secret": SECRET, "agent_nhi_expected_issuer": rustsso.issuer,
        "agent_nhi_expected_audience": AUDIENCE, "agent_nhi_allowed_tenants": (TENANT,), "agent_nhi_bound_workspace": WORKSPACE,
        "agent_nhi_subject_map_json": subject_map(rustsso.issuer), "agent_nhi_introspect_timeout_seconds": 2.0,
    }
    return Settings(**{**values, **overrides})


class RecordingHub(TaskHubService):
    """실제 서비스 그대로이고, 불린 메서드와 신원만 적어 둔다."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.calls: list[tuple[str, Principal, Any]] = []

    def __getattribute__(self, name: str) -> Any:
        value = super().__getattribute__(name)
        if name.endswith("_task") or name in ("list_tasks", "get_task_context"):
            def recorded(principal: Principal, params: Any, *args: Any, **kwargs: Any) -> Any:
                self.calls.append((name, principal, params))
                return value(principal, params, *args, **kwargs)
            return recorded
        return value


def lab_hub(allowed_tenant: str | None = TENANT) -> tuple[RecordingHub, FakeJiraTracker]:
    """과제 두 건. HUB-1은 다른 테넌트가 선점하고 있다: 그 선점은 격리 테넌트의 응답에 보이면 안 된다."""
    tracker, store = FakeJiraTracker(), InMemoryTaskStateStore()
    tracker.create_issue(project_key="HUB", summary="Lab task one", labels=["area:oss"])
    tracker.create_issue(project_key="HUB", summary="Lab task two", labels=["area:infra"])
    other = Principal(user_id="owner_demo", roles=[], tenant_id="personal", workspace_id="main")
    TaskHubService(tracker=tracker, state_store=store).claim_task(other, ClaimTaskInput(task_key="HUB-1", device="m1", agent="claude"))
    return RecordingHub(tracker=tracker, state_store=store, default_project="HUB", allowed_tenant=allowed_tenant), tracker


def lab(rustsso: FakeRustsso, **overrides: Any) -> tuple[TestClient, RecordingHub, FakeJiraTracker]:
    hub, tracker = lab_hub()
    return TestClient(create_app(nhi_settings(rustsso, **overrides), task_hub=hub)), hub, tracker


def bearer(token: str = TOKEN) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def assert_refused(response: Any, hub: RecordingHub, *statuses: int) -> None:
    assert response.status_code in (statuses or (401, 403)), response.text
    assert set(response.json()) == {"error"} and "tasks" not in response.text and "HUB-" not in response.text
    assert SECRET not in response.text and TOKEN not in response.text
    assert hub.calls == []


# 1. 기본값은 꺼짐: 설정·경로·기존 인증이 이전과 같다


def test_default_settings_leave_the_experiment_off() -> None:
    cfg = Settings()

    assert cfg.agent_nhi_read_enabled is False and cfg.agent_nhi_auth_config() is None
    assert cfg.agent_nhi_introspection_url is None and cfg.agent_nhi_resource_secret is None
    assert cfg.agent_nhi_expected_issuer is None and cfg.agent_nhi_expected_audience is None
    assert cfg.agent_nhi_allowed_tenants == () and cfg.agent_nhi_subject_map_json is None
    assert cfg.agent_nhi_bound_workspace is None
    assert cfg.agent_nhi_introspect_timeout_seconds == 3.0


def test_route_is_closed_by_default_and_existing_routes_are_unchanged(rustsso: FakeRustsso) -> None:
    hub, _ = lab_hub()
    off = create_app(Settings(**APP), task_hub=hub)
    # 나머지 설정을 다 채워도 스위치가 꺼져 있으면 열리지 않는다.
    filled = create_app(nhi_settings(rustsso, agent_nhi_read_enabled=False), task_hub=hub)
    on = create_app(nhi_settings(rustsso), task_hub=hub)

    def routes(app: FastAPI) -> list[tuple[str, tuple[str, ...]]]:
        return sorted((route.path, tuple(sorted(getattr(route, "methods", None) or ()))) for route in app.routes)

    assert routes(off) == routes(filled) and (ROUTE, ("POST",)) not in routes(off)
    assert sorted([*routes(off), (ROUTE, ("POST",))]) == routes(on)
    rustsso.answers()
    for app in (off, filled):
        client = TestClient(app)
        assert client.post(PATH, headers=bearer(), json={}).status_code == 404
        assert client.get("/health").status_code == 200
    assert rustsso.seen == [] and hub.calls == []


def test_existing_mcp_and_rest_clients_behave_the_same_when_enabled(rustsso: FakeRustsso) -> None:
    hub, _ = lab_hub()
    listing = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_tasks", "arguments": {}}}
    seen = []
    for cfg in (Settings(**APP), nhi_settings(rustsso)):
        client = TestClient(create_app(cfg, task_hub=hub))
        seen.append([client.post("/mcp", json=listing).json(), client.post("/mcp", json=call).json(),
                     client.get("/api/v1/documents").json(), client.get("/health").json()])

    assert seen[0] == seen[1] and seen[0][0]["result"]["tools"]
    assert rustsso.seen == []  # 기존 경로는 rustsso에 묻지 않는다


# 2. 켤 때의 기동 검사: 빠지거나 틀린 값은 비밀값을 드러내지 않고 기동을 막는다


@pytest.mark.parametrize(
    "overrides",
    [
        {"agent_nhi_introspection_url": None},
        {"agent_nhi_introspection_url": ""},
        {"agent_nhi_introspection_url": "not a url"},
        {"agent_nhi_introspection_url": "http://auth.example.com/realms/x2-lab/oauth2/introspect"},
        {"agent_nhi_introspection_url": "https://user:pw@auth.example.com/realms/x2-lab/oauth2/introspect"},
        {"agent_nhi_introspection_url": "https://auth.example.com/oauth2/introspect?next=1"},
        {"agent_nhi_resource_secret": None},
        {"agent_nhi_resource_secret": ""},
        {"agent_nhi_resource_secret": f"{SECRET} with spaces"},
        {"agent_nhi_resource_secret": 12345},
        {"agent_nhi_expected_issuer": None},
        {"agent_nhi_expected_issuer": "https://auth.example.com/no-realm"},
        {"agent_nhi_expected_issuer": "https://auth.example.com/realms/admin"},
        {"agent_nhi_expected_issuer": "auth.example.com/realms/x2-lab"},
        {"agent_nhi_expected_issuer": "ftp://auth.example.com/realms/x2-lab"},
        {"agent_nhi_expected_issuer": "http://auth.example.com/realms/x2-lab"},
        {"agent_nhi_expected_issuer": "https://user:pw@auth.example.com/realms/x2-lab"},
        {"agent_nhi_expected_issuer": "https://auth.example.com/realms/x2-lab?a=1"},
        {"agent_nhi_expected_issuer": "https://auth.example.com/realms/x2-lab#f"},
        {"agent_nhi_expected_issuer": "https:///realms/x2-lab"},
        {"agent_nhi_expected_audience": None},
        {"agent_nhi_expected_audience": "two words"},
        {"agent_nhi_allowed_tenants": ()},
        {"agent_nhi_allowed_tenants": ("other-tenant",)},  # 표의 테넌트가 허용 목록 밖
        {"agent_nhi_allowed_tenants": "nhi-lab,"},
        {"agent_nhi_allowed_tenants": 7},
        {"agent_nhi_allowed_tenants": None},
        {"agent_nhi_allowed_tenants": "null"},
        {"agent_nhi_allowed_tenants": "nhi-lab,NULL"},
        {"agent_nhi_allowed_tenants": ("nhi-lab", "None")},
        {"agent_nhi_allowed_tenants": "nhi-lab, ,spare"},
        {"agent_nhi_bound_workspace": None},
        {"agent_nhi_bound_workspace": ""},
        {"agent_nhi_bound_workspace": "  "},
        {"agent_nhi_bound_workspace": "Null"},
        {"agent_nhi_bound_workspace": "two words"},
        {"agent_nhi_bound_workspace": 3},
        {"agent_nhi_bound_workspace": "another-workspace"},  # 표의 워크스페이스가 묶인 워크스페이스와 다르다
        {"agent_nhi_subject_map_json": None},
        {"agent_nhi_subject_map_json": "{not json"},
        {"agent_nhi_subject_map_json": "{}"},
        {"agent_nhi_subject_map_json": "[]"},
        {"agent_nhi_subject_map_json": '["text"]'},
        {"agent_nhi_introspect_timeout_seconds": 0},
        {"agent_nhi_introspect_timeout_seconds": float("inf")},
        {"agent_nhi_introspect_timeout_seconds": float("nan")},
        {"agent_nhi_introspect_timeout_seconds": 60},
        {"agent_nhi_introspect_timeout_seconds": -1},
        {"agent_nhi_introspect_timeout_seconds": True},
        {"agent_nhi_introspect_timeout_seconds": None},
        {"agent_nhi_introspect_timeout_seconds": "fast"},
        {"agent_nhi_introspect_timeout_seconds": "nan"},
        {"agent_nhi_introspect_timeout_seconds": [1]},
    ],
)
def test_enabling_with_a_missing_or_invalid_setting_refuses_to_start(rustsso: FakeRustsso, overrides: dict[str, Any]) -> None:
    with pytest.raises(AgentNhiConfigError) as caught:
        nhi_settings(rustsso, **overrides)

    error = caught.value
    for text in (str(error), repr(error), repr(error.__cause__), repr(error.__context__)):
        assert SECRET not in text
    # 꺼져 있어도 null 테넌트·깨진 기한 같은 값 자체의 오류는 같은 예외로 알린다(pydantic ValidationError가 아니다).
    (name, value), = overrides.items()
    if "timeout" in name or ("tenants" in name and value not in ((), ("other-tenant",))):
        with pytest.raises(AgentNhiConfigError):
            Settings(**APP, **overrides)


@pytest.mark.parametrize(
    "entry",
    [
        {"iss": "https://elsewhere.example.com/realms/x2-lab"},  # 다른 발급자
        {"tenant_id": "other-tenant"},  # 허용 목록 밖 테넌트
        {"client_id": "another-client"},  # NHI는 client_id가 곧 sub다
        {"workspace_id": ""},
        {"workspace_id": "second-workspace"},  # 허브 하나는 워크스페이스 하나만 연다
        {"principal_id": "has space"},
        {"extra": "field"},
        {"sub": ...},
        {"tenant_id": 5},
    ],
)
def test_a_malformed_subject_map_entry_refuses_to_start(rustsso: FakeRustsso, entry: dict[str, Any]) -> None:
    base = json.loads(subject_map(rustsso.issuer))[0]
    merged = {key: value for key, value in {**base, **entry}.items() if value is not ...}

    with pytest.raises(AgentNhiConfigError):
        nhi_settings(rustsso, agent_nhi_subject_map_json=json.dumps([merged]))
    with pytest.raises(AgentNhiConfigError):  # 같은 신원 두 번, 한 KnowGate 주체에 두 신원
        nhi_settings(rustsso, agent_nhi_subject_map_json=json.dumps([base, base]))
    with pytest.raises(AgentNhiConfigError):
        nhi_settings(rustsso, agent_nhi_subject_map_json=json.dumps([base, {**base, "client_id": OTHER_SUB, "sub": OTHER_SUB}]))


@pytest.mark.parametrize("origin", ["https://:@sso.example.com", "https://@sso.example.com", "https://bad%", "https://-bad.example.com",
                                    "https://sso..example.com", "https://sso_x.example.com", "https://[::zz]", "https://1.2.3.4.5:x"])
def test_a_url_with_userinfo_or_a_malformed_host_refuses_to_start(rustsso: FakeRustsso, origin: str) -> None:
    issuer = f"{origin}/realms/{REALM}"
    matching = {"agent_nhi_expected_issuer": issuer, "agent_nhi_subject_map_json": subject_map(issuer)}  # 표가 맞아도 닫는다
    good = f"https://sso.example.com/realms/{REALM}"
    assert nhi_settings(rustsso, agent_nhi_expected_issuer=good, agent_nhi_subject_map_json=subject_map(good),
                        agent_nhi_introspection_url=f"{good}/oauth2/introspect").agent_nhi_auth_config() is not None
    for overrides in ({**matching, "agent_nhi_introspection_url": f"{good}/oauth2/introspect"},
                      {"agent_nhi_introspection_url": f"{issuer}/oauth2/introspect"}):
        with pytest.raises(AgentNhiConfigError):
            nhi_settings(rustsso, **overrides)


def test_a_host_name_longer_than_253_bytes_refuses_to_start(rustsso: FakeRustsso) -> None:
    def overrides(last_label: int) -> list[dict[str, str]]:
        host = ".".join("a" * size for size in (63, 63, 63, last_label))
        assert len(host) == 192 + last_label
        long, good = f"https://{host}/realms/{REALM}", f"https://sso.example.com/realms/{REALM}"
        return [  # 긴 이름을 발급자에만, 그리고 introspection 주소에만 둔다. 표는 발급자와 맞다
            {"agent_nhi_expected_issuer": long, "agent_nhi_subject_map_json": subject_map(long),
             "agent_nhi_introspection_url": f"{good}/oauth2/introspect"},
            {"agent_nhi_expected_issuer": good, "agent_nhi_subject_map_json": subject_map(good),
             "agent_nhi_introspection_url": f"{long}/oauth2/introspect"},
        ]

    for accepted in overrides(61):  # 253바이트
        assert nhi_settings(rustsso, **accepted).agent_nhi_auth_config() is not None
    for refused in overrides(62):  # 254바이트
        with pytest.raises(AgentNhiConfigError):
            nhi_settings(rustsso, **refused)


def test_secret_never_shows_in_settings_text_and_env_names_work(rustsso: FakeRustsso, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = nhi_settings(rustsso)
    assert SECRET not in repr(cfg) and SECRET not in str(cfg) and SECRET not in repr(cfg.agent_nhi_auth_config())
    assert SECRET not in cfg.model_dump_json()

    env = {
        "AGENT_NHI_READ_ENABLED": "true", "KNOWGATE_AGENT_NHI_INTROSPECTION_URL": rustsso.url,
        "AGENT_NHI_RESOURCE_SECRET": SECRET, "AGENT_NHI_EXPECTED_ISSUER": rustsso.issuer,
        "KNOWGATE_AGENT_NHI_EXPECTED_AUDIENCE": AUDIENCE, "AGENT_NHI_ALLOWED_TENANTS": f"{TENANT}, spare-lab",
        "AGENT_NHI_SUBJECT_MAP_JSON": subject_map(rustsso.issuer), "AGENT_NHI_INTROSPECT_TIMEOUT_SECONDS": "1.5",
        "KNOWGATE_AGENT_NHI_BOUND_WORKSPACE": WORKSPACE,
    }
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    from_env = Settings(_env_file=None)
    config = from_env.agent_nhi_auth_config()

    assert from_env.agent_nhi_allowed_tenants == (TENANT, "spare-lab") and from_env.agent_nhi_bound_workspace == WORKSPACE
    assert isinstance(config, AgentAuthConfig) and config.resource_secret == SECRET and config.timeout_seconds == 1.5
    assert (config.issuer, config.realm, config.audience) == (rustsso.issuer, REALM, AUDIENCE)
    assert dict(config.principals) == {
        (rustsso.issuer, NHI_SUB, NHI_SUB): AgentPrincipal(TENANT, WORKSPACE, AGENT, frozenset({"list_tasks"}))
    }
    monkeypatch.setenv("AGENT_NHI_ALLOWED_TENANTS", '["spare-lab"]')
    with pytest.raises(AgentNhiConfigError):  # JSON 배열도 읽지만, 표의 테넌트가 빠지면 닫는다
        Settings(_env_file=None)
    monkeypatch.setenv("AGENT_NHI_RESOURCE_SECRET", f"{SECRET}\twith-tab")
    with pytest.raises(AgentNhiConfigError) as caught:
        Settings(_env_file=None)
    assert SECRET not in str(caught.value) and SECRET not in repr(caught.value)


def test_enabling_without_the_task_hub_refuses_to_start(rustsso: FakeRustsso) -> None:
    with pytest.raises(RuntimeError, match="Task Hub"):
        create_app(nhi_settings(rustsso))


# 3. 켜진 격리 테넌트: 살아 있는 NHI 토큰은 자기 테넌트·워크스페이스의 list_tasks만 얻는다


def test_valid_nhi_token_lists_only_the_isolated_workspace_tasks(rustsso: FakeRustsso, caplog: pytest.LogCaptureFixture) -> None:
    client, hub, tracker = lab(rustsso)
    before = json.dumps({key: item.model_dump() for key, item in tracker.issues.items()}, sort_keys=True)
    rustsso.answers(scope="list_tasks claim_task complete_task create_task")  # 넓은 스코프도 읽기 하나로 줄어든다

    with caplog.at_level(logging.DEBUG):
        response = client.post(PATH, headers=bearer())

    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    body = response.json()
    assert set(body) == {"tool", "tenant_id", "workspace_id", "project_key", "count", "tasks"}
    assert (body["tool"], body["tenant_id"], body["workspace_id"], body["project_key"]) == ("list_tasks", TENANT, WORKSPACE, "HUB")
    assert [task["key"] for task in body["tasks"]] == ["HUB-1", "HUB-2"] and body["count"] == 2
    assert all(task["hub_state"] is None for task in body["tasks"])  # 다른 테넌트의 선점은 보이지 않는다
    # rustsso에는 리소스 서버 비밀값으로, 토큰 하나만 물었다.
    assert rustsso.seen == [(f"/realms/{REALM}/oauth2/introspect", f"Bearer {SECRET}", {"token": [TOKEN]})]
    # 서비스에는 표가 정한 신원으로 list_tasks 한 번만 갔고, 아무것도 바뀌지 않았다.
    ((name, principal, params),) = hub.calls
    assert name == "list_tasks" and params.project_key is None
    assert (principal.user_id, principal.tenant_id, principal.workspace_id, principal.roles) == (AGENT, TENANT, WORKSPACE, [])
    assert json.dumps({key: item.model_dump() for key, item in tracker.issues.items()}, sort_keys=True) == before
    assert SECRET not in caplog.text and TOKEN not in caplog.text and SECRET not in response.text


def test_read_filters_pass_through_with_exact_types(rustsso: FakeRustsso) -> None:
    client, hub, _ = lab(rustsso)

    response = client.post(PATH, headers=bearer(), json={"area": "infra", "limit": 5, "include_done": True, "status": "할 일"})

    assert response.status_code == 200 and [task["key"] for task in response.json()["tasks"]] == ["HUB-2"]
    assert (hub.calls[0][2].area, hub.calls[0][2].limit, hub.calls[0][2].include_done) == ("infra", 5, True)


def test_every_request_asks_rustsso_again_so_a_revoked_token_stops_at_once(rustsso: FakeRustsso) -> None:
    client, hub, _ = lab(rustsso)
    assert client.post(PATH, headers=bearer()).status_code == 200
    hub.calls.clear()

    rustsso.answers({"active": False})

    assert_refused(client.post(PATH, headers=bearer()), hub, 401)
    assert len(rustsso.seen) == 2


@pytest.mark.parametrize(
    ("case", "status"),
    [
        ({"payload": {"active": False}}, 401),
        ({"active": "true"}, 401),
        ({"exp": 1_000_000_000, "iat": 999_999_900}, 401),  # 만료
        ({"iat": 4_000_000_000, "exp": 4_000_000_100}, 401),  # 아직 발급되지 않음
        ({"exp": int(time.time()) + 3600}, 401),  # NHI 수명 상한 초과
        ({"iss": "https://elsewhere.example.com/realms/x2-lab"}, 401),
        ({"aud": "api:another-service"}, 401),
        ({"aud": [AUDIENCE, "api:another-service"]}, 401),
        ({"token_type": "DPoP"}, 401),
        ({"token_use": "refresh"}, 401),
        ({"scope": ...}, 401),
        ({"status": 500}, 401),
        ({"status": 401}, 401),
        ({"status": 302}, 401),
        ({"payload": b"{not json"}, 401),
        ({"payload": []}, 401),
        ({"delay": 0.8}, 401),  # 기한(0.3초) 초과
        ({"sub": OTHER_SUB, "client_id": OTHER_SUB}, 403),  # 표에 없는 신원
        ({"scope": "claim_task complete_task"}, 403),  # list_tasks 스코프 없음
        ({"scope": "tasks:read"}, 403),
        ({"nhi_kind": "robot"}, 403),
        ({"nhi_kind": ...}, 403),  # 사람의 세션 토큰
        ({"nhi_kind": ..., "act": {"sub": OTHER_SUB, "kind": "ai_agent", "realm": REALM}}, 403),  # 위임(act)
        ({"nhi_kind": ..., "imp_ro": True, "act": {"sub": OTHER_SUB, "kind": "admin_impersonation", "realm": "admin"}}, 403),
        ({"imp_ro": True}, 403),
        ({"act": {"sub": OTHER_SUB, "kind": "ai_agent", "realm": REALM}}, 403),
    ],
)
def test_any_failed_identity_check_returns_no_task_data(rustsso: FakeRustsso, case: dict[str, Any], status: int) -> None:
    # 토큰 모드에 그 토큰이 KnowGate 정적 API 토큰으로도 등록돼 있다: 그래도 기존 인증으로 넘어가지 않는다.
    static = json.dumps({TOKEN: {"user_id": "owner_demo", "roles": [], "tenant_id": TENANT}})
    client, hub, _ = lab(
        rustsso, knowgate_auth_mode="token", knowgate_api_tokens=static, agent_nhi_introspect_timeout_seconds=0.3
    )
    rustsso.answers(**case)

    response = client.post(PATH, headers=bearer())

    assert_refused(response, hub, status)
    assert len(rustsso.seen) == 1
    if status == 401:
        assert response.headers["www-authenticate"] == "Bearer"
    # 같은 토큰이 기존 MCP 경로에서는 계속 통한다: 기존 클라이언트는 영향이 없다.
    listing = client.post("/mcp", headers=bearer(), json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert listing.status_code == 200 and listing.json()["result"]["tools"]


def test_unreachable_rustsso_fails_closed(rustsso: FakeRustsso) -> None:
    dead = "http://127.0.0.1:9/realms/x2-lab"  # 아무도 듣지 않는 포트
    client, hub, _ = lab(
        rustsso, agent_nhi_introspection_url=f"{dead}/oauth2/introspect", agent_nhi_expected_issuer=dead,
        agent_nhi_subject_map_json=subject_map(dead),
    )

    assert_refused(client.post(PATH, headers=bearer()), hub, 401)


@pytest.mark.parametrize(
    "headers",
    [
        [],
        [("Authorization", "")],
        [("Authorization", TOKEN)],
        [("Authorization", f"Basic {TOKEN}")],
        [("Authorization", f"bearer {TOKEN}")],
        [("Authorization", f"Bearer  {TOKEN}")],
        [("Authorization", f"Bearer {TOKEN} extra")],
        [("Authorization", f"Bearer {TOKEN}, Bearer {TOKEN}")],
        [("Authorization", "Bearer " + "a" * 9000)],
        [("Authorization", f'Bearer "{TOKEN}"')],  # 따옴표로 싼 값은 b64token이 아니다
        [("Authorization", f"Bearer '{TOKEN}'")],
        [("Authorization", f"Bearer {TOKEN}%0a")],
        [("Authorization", f"Bearer ={TOKEN}")],
        [("Authorization", f"Bearer {TOKEN}=x")],
        [("Authorization", f"Bearer {TOKEN};a=b")],
        [("Authorization", f"Bearer {TOKEN}\u00e9".encode("latin-1"))],
        [("Authorization", "Bearer \x7f")],
        [("Authorization", f"Bearer {TOKEN}"), ("Authorization", f"Bearer {TOKEN}")],
        [("X-Demo-User", "owner_demo"), ("X-Demo-Tenant", TENANT)],  # demo 신원으로도 넘어가지 않는다
        [("Cookie", "kg_session=anything"), ("X-Api-Key", API_TOKEN)],
        [("Authorization", f"Bearer {API_TOKEN}")],  # KnowGate 정적 API 토큰은 rustsso가 모른다
    ],
)
def test_missing_or_malformed_authorization_is_401_with_no_fallback(rustsso: FakeRustsso, headers: list[tuple[str, Any]]) -> None:
    static = json.dumps({API_TOKEN: {"user_id": "owner_demo", "roles": [], "tenant_id": TENANT}})
    client, hub, _ = lab(rustsso, knowgate_api_tokens=static)
    # 모양이 틀린 헤더는 rustsso가 살아 있다고 답할 값이어도 묻지 않는다. 정적 API 토큰은 rustsso가 모른다.
    if headers == [("Authorization", f"Bearer {API_TOKEN}")]:
        rustsso.answers({"active": False})

    response = client.post(PATH, headers=headers)

    assert_refused(response, hub, 401)
    asked = [form["token"] for _, _, form in rustsso.seen]
    assert asked in ([], [[API_TOKEN]])  # 모양이 틀린 헤더는 rustsso에 묻지도 않는다
    assert bool(asked) == (headers == [("Authorization", f"Bearer {API_TOKEN}")])


# 4. 범위를 넓히려는 요청: 다른 테넌트·워크스페이스·도구는 모두 거부한다


@pytest.mark.parametrize(
    "request_kwargs",
    [
        {"params": {"tenant_id": "personal"}},
        {"params": {"workspace_id": "main"}},
        {"params": [("tenant_id", TENANT), ("tenant_id", "personal")]},
        {"params": {"tool": "claim_task"}},
        {"json": {"tenant_id": "personal"}},
        {"json": {"workspace_id": "main"}},
        {"json": {"tenant_id": TENANT, "workspace_id": "main"}},
        {"json": {"tenant_id": None}},
        {"json": {"workspace_id": [WORKSPACE]}},
        {"json": {"tool": "claim_task"}},
        {"json": {"project_key": "OTHER"}},
        {"headers": {"X-Tenant-Id": "personal"}},
        {"headers": {"X-Workspace-Id": "main"}},
        {"headers": {"X-Demo-Tenant": "personal"}},
        {"headers": {"X-KnowGate-Workspace": "main"}},
        {"headers": {"X-Tenant-Id": TENANT}, "json": {"tenant_id": "personal"}},
        # 자기 값과 같아도 범위 이름은 요청에 올 수 없다: 범위는 표가 정한다.
        {"params": {"tenant_id": TENANT}},
        {"params": {"tool": "list_tasks"}},
        {"json": {"workspace_id": WORKSPACE}},
        {"headers": {"X-Workspace-Id": WORKSPACE}},
        {"params": {"project_key": "OTHER"}},
        {"params": {"device": "m1"}},
        {"json": {"agent": "x2"}},
        {"json": {"device": "m1", "limit": 5}},
        {"headers": {"X-Project-Key": "OTHER"}},
        {"headers": {"X-Tool": "claim_task"}},
        {"headers": {"X-KnowGate-Device": "m1"}},
        {"headers": {"X-Agent": "x2"}},
        {"params": {"limit": "5"}, "json": {"tenant_id": TENANT}},  # 모르는 쿼리(400)보다 범위 이름(403)이 먼저다
        {"params": {"unknown": "1"}, "json": {"project_key": "OTHER"}},
    ],
)
def test_tenant_workspace_or_tool_expansion_is_403(rustsso: FakeRustsso, request_kwargs: dict[str, Any]) -> None:
    client, hub, _ = lab(rustsso)
    headers = {**bearer(), **request_kwargs.pop("headers", {})}

    assert_refused(client.post(PATH, headers=headers, **request_kwargs), hub, 403)


@pytest.mark.parametrize("tool", OTHER_TOOLS)
def test_any_other_tool_name_is_refused_and_nothing_is_written(rustsso: FakeRustsso, tool: str) -> None:
    client, hub, tracker = lab(rustsso)
    before = json.dumps({key: item.model_dump() for key, item in tracker.issues.items()}, sort_keys=True)
    rustsso.answers(scope=f"list_tasks {tool}")
    arguments = {"task_key": "HUB-2", "device": "m1", "agent": "x2", "title": "new", "summary": "done", "artifacts": []}

    response = client.post(f"/api/v1/agent-read/{tool}", headers=bearer(), json=arguments)

    assert_refused(response, hub, 403, 404)
    assert_refused(client.post(PATH, headers=bearer(), json={"tool": tool, **arguments}), hub, 403)
    assert json.dumps({key: item.model_dump() for key, item in tracker.issues.items()}, sort_keys=True) == before
    assert len(tracker.issues) == 2


def test_other_paths_and_methods_under_the_prefix_stay_closed(rustsso: FakeRustsso) -> None:
    client, hub, _ = lab(rustsso)

    assert client.get(PATH, headers=bearer()).status_code == 405
    for method in ("put", "patch", "delete"):
        assert getattr(client, method)(PATH, headers=bearer()).status_code == 405
    assert client.post("/api/v1/agent-read", headers=bearer()).status_code == 404
    assert client.post(f"{PATH}/HUB-1", headers=bearer()).status_code == 404
    assert client.post("/api/v1/agent-read/list_tasks%2F..%2Fclaim_task", headers=bearer()).status_code in (403, 404)
    assert hub.calls == []


@pytest.mark.parametrize(
    ("request_kwargs", "status"),
    [
        ({"params": {"limit": "5"}}, 400),  # 쿼리에는 범위 이름만 올 수 있다
        ({"json": {"capabilities": ["any"]}}, 400),
        ({"json": {"limit": 500}}, 400),
        ({"json": {"area": "not-an-area"}}, 400),
        ({"json": ["list"]}, 400),
        ({"json": {"limit": "5"}}, 400),  # 타입을 바꿔 읽지 않는다
        ({"json": {"limit": True}}, 400),
        ({"json": {"limit": 5.0}}, 400),
        ({"json": {"limit": 0}}, 400),
        ({"json": {"include_done": "true"}}, 400),
        ({"json": {"include_done": 1}}, 400),
        ({"json": {"area": 3}}, 400),
        ({"json": {"status": ""}}, 400),
        ({"json": {"status": " Done"}}, 400),
        ({"json": {"status": "Do\nne"}}, 400),
        ({"json": {"status": ["Done"]}}, 400),
        ({"json": {"area": None}}, 400),
        ({"content": b'{"limit": 5, "limit": 50}'}, 400),  # 같은 이름 두 번
        ({"content": b'{"area": "oss", "area": "infra"}'}, 400),
        ({"content": b'{"limit": NaN}'}, 400),
        ({"content": b'{"limit": Infinity}'}, 400),
        ({"content": b'{"limit": -Infinity}'}, 400),
        ({"content": b"\xff\xfe"}, 400),
        ({"content": b"\x0b"}, 400),  # 비어 있지 않은 본문은 모두 JSON으로 읽는다
        ({"content": b"\x0c"}, 400),
        ({"content": b" \n"}, 400),
        ({"content": b"{not json"}, 400),
        ({"content": b'{"status": "' + b"x" * 5000 + b'"}'}, 400),
    ],
)
def test_malformed_requests_are_refused_without_task_data(rustsso: FakeRustsso, request_kwargs: dict[str, Any], status: int) -> None:
    client, hub, _ = lab(rustsso)

    assert_refused(client.post(PATH, headers=bearer(), **request_kwargs), hub, status)
    # 본문이 깨져 있어도 신원이 먼저다: 토큰이 없으면 401이고 rustsso에 묻지 않는다.
    rustsso.seen.clear()
    assert_refused(client.post(PATH, **request_kwargs), hub, 401)
    assert rustsso.seen == []


def test_a_scope_name_hidden_behind_a_duplicate_key_is_still_refused(rustsso: FakeRustsso) -> None:
    client, hub, _ = lab(rustsso)

    for raw in (b'{"tenant_id": "personal", "tenant_id": "nhi-lab"}', b'{"project_key": "OTHER", "project_key": null}'):
        assert_refused(client.post(PATH, headers=bearer(), content=raw), hub, 400, 403)


# 5. 허용 목록과 서비스 쪽 거부: 표와 허용 목록이 어긋나도 요청에서 다시 닫는다


def bare_app(
    rustsso: FakeRustsso, hub: TaskHubService, *, allowed: tuple[str, ...] = (TENANT,), tenant: str = TENANT,
    workspace: str = WORKSPACE, **route: Any,
) -> TestClient:
    """설정 검사를 거치지 않고 경로만 건다: 표가 허용 목록·묶인 워크스페이스와 어긋난 상태를 만들 수 있다."""
    config = AgentAuthConfig(
        introspection_url=rustsso.url, issuer=rustsso.issuer, realm=REALM, audience=AUDIENCE, resource_secret=SECRET,
        principals={(rustsso.issuer, NHI_SUB, NHI_SUB): AgentPrincipal(tenant, workspace, AGENT, frozenset({"list_tasks"}))},
    )
    app = FastAPI()
    route = {"verifier": RustssoIntrospectionClient(config), "bound_workspace": WORKSPACE, **route}
    register_agent_read_routes(app, task_hub=hub, allowed_tenants=allowed, **route)
    return TestClient(app)


def test_a_second_workspace_on_the_same_hub_never_sees_the_bound_workspace_tasks(rustsso: FakeRustsso) -> None:
    # 허브는 워크스페이스 하나의 과제만 갖는다. 같은 테넌트의 다른 워크스페이스로 대응된 신원에게는 닫는다.
    hub, _ = lab_hub()
    assert bare_app(rustsso, hub).post(PATH, headers=bearer()).status_code == 200
    hub.calls.clear()

    assert_refused(bare_app(rustsso, hub, workspace="second-workspace").post(PATH, headers=bearer()), hub, 403)
    assert_refused(bare_app(rustsso, hub, bound_workspace="second-workspace").post(PATH, headers=bearer()), hub, 403)
    for unbound in ("", None):
        with pytest.raises(ValueError, match="bound workspace"):
            bare_app(rustsso, hub, bound_workspace=unbound)


def test_a_token_that_expires_while_the_request_is_handled_is_401(rustsso: FakeRustsso) -> None:
    hub, _ = lab_hub()
    now = [1_800_000_000.0]

    class Verifier:
        def verify(self, token: object) -> VerifiedAgent:
            now[0] += 5  # 검증하고 본문을 읽는 사이에 시간이 흐른다
            grant = ToolGrant("nhi", TENANT, WORKSPACE, AGENT, frozenset({"list_tasks"}))
            return VerifiedAgent(grant, rustsso.issuer, NHI_SUB, NHI_SUB, expires_at)

    client = bare_app(rustsso, hub, verifier=Verifier(), clock=lambda: now[0])
    expires_at = 1_800_000_006
    assert client.post(PATH, headers=bearer()).status_code == 200  # 검증 뒤(…005)에도 아직 살아 있다
    hub.calls.clear()
    for expires_at in (1_800_000_010, 1_800_000_014):  # 만료 시각과 같아진 순간부터 닫는다
        response = client.post(PATH, headers=bearer())
        assert_refused(response, hub, 401)
        assert response.headers["www-authenticate"] == "Bearer"


def test_a_mapped_tenant_outside_the_allowlist_is_403(rustsso: FakeRustsso) -> None:
    hub, _ = lab_hub(allowed_tenant=None)

    assert bare_app(rustsso, hub, allowed=(TENANT,)).post(PATH, headers=bearer()).status_code == 200
    hub.calls.clear()
    for allowed, tenant in (((), TENANT), (("other-tenant",), TENANT), ((TENANT,), "personal")):
        assert_refused(bare_app(rustsso, hub, allowed=allowed, tenant=tenant).post(PATH, headers=bearer()), hub, 403)


def test_task_hub_refusal_and_tracker_failure_return_no_task_data(rustsso: FakeRustsso, caplog: pytest.LogCaptureFixture) -> None:
    # 서비스가 다른 테넌트에만 열려 있다: 서비스의 거부를 우회하지 않는다.
    foreign_hub, _ = lab_hub(allowed_tenant="personal")
    client = TestClient(create_app(nhi_settings(rustsso), task_hub=foreign_hub))
    response = client.post(PATH, headers=bearer())
    assert response.status_code == 403 and set(response.json()) == {"error"} and "HUB-" not in response.text

    client, _, tracker = lab(rustsso)
    tracker.search_error = RuntimeError(f"Jira API 500 on GET /search: HUB-1 secret body {SECRET}")
    with caplog.at_level(logging.DEBUG):
        response = client.post(PATH, headers=bearer())
    assert response.status_code == 502 and response.json() == {"error": "upstream_unavailable"}
    assert SECRET not in caplog.text and TOKEN not in caplog.text
