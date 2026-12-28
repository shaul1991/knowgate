"""설정 모듈과 auth·models·status 블럭의 분리(Wave 5.1f).

`knowgate.config`는 auth를 읽지 않고도 틀린 NHI 설정을 거부한다. 그래서 같은 규칙이 두 곳에 있고, 여기서 두 판정과 문구를 대조한다.
"""

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import SecretStr

from knowgate import config as config_module
from knowgate.adapters.ai.registry import AiPortSettings, JevSettings, build_ai_ports, build_jev_client
from knowgate.api import agent_read  # noqa: F401 - NHI 조립 함수를 등록한다
from knowgate.auth import agent_identity, agent_mcp_grants
from knowgate.auth.agent_identity import AgentAuthConfig, AgentPrincipal, build_agent_auth_config
from knowgate.auth.agent_mcp_grants import AgentMcpGrant, parse_agent_mcp_grants
from knowgate.config import AgentNhiConfigError, Settings
from knowgate.status.incidents import Incidents
from knowgate.status.instructions import _writers
from knowgate.status.orchestration import _model_rates
from knowgate.status.usage import UsageStore

ROOT = Path(__file__).resolve().parents[1]
ISSUER = "https://sso.example.com/realms/lab"
SECRET = "w51f-resource-server-credential"
SCOPE = "kg:tasks:read"
ENTRY = {"iss": ISSUER, "client_id": "nhi-1", "sub": "nhi-1", "tenant_id": "lab", "workspace_id": "main", "principal_id": "agent-1"}
GRANT = {"principal_id": "agent-1", "nhi_kind": "ai_agent", "project": "LAB", "scopes": [SCOPE]}
NHI: dict[str, Any] = {
    "agent_nhi_introspection_url": f"{ISSUER}/oauth2/introspect", "agent_nhi_resource_secret": SECRET,
    "agent_nhi_expected_issuer": ISSUER, "agent_nhi_expected_audience": "api:lab", "agent_nhi_allowed_tenants": "lab",
    "agent_nhi_bound_workspace": "main", "agent_nhi_subject_map_json": json.dumps([ENTRY]),
}
INVALID = "invalid agent NHI settings: "
URLS = ("AGENT_NHI_EXPECTED_ISSUER and AGENT_NHI_INTROSPECTION_URL must be https URLs (http only on loopback)"
        " with a valid host and no credentials, query or fragment")
DISTINCT = ("each AGENT_NHI_SUBJECT_MAP_JSON entry must be a distinct NHI (client_id equal to sub) of the expected issuer"
            " mapped to a tenant in AGENT_NHI_ALLOWED_TENANTS and to AGENT_NHI_BOUND_WORKSPACE")
NAMES = f"{INVALID}issuer, realm, audience and admin_realm must be non-empty text, with distinct realms"


def settings(**overrides: Any) -> Settings:
    return Settings(_env_file=None, **{**NHI, **overrides})


def subjects(*changes: dict[str, str], **shared: str) -> dict[str, str]:
    return {"agent_nhi_subject_map_json": json.dumps([{**ENTRY, **shared, **change} for change in changes or ({},)])}


def realm(issuer: str) -> dict[str, str]:
    return {"agent_nhi_expected_issuer": issuer, **subjects(iss=issuer)}


# 1. 기동 거부: 문구는 분리하기 전과 같다


@pytest.mark.parametrize("switch", ["agent_nhi_read_enabled", "agent_nhi_mcp_read_enabled"])
@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"agent_nhi_expected_issuer": None}, "{switch} requires AGENT_NHI_EXPECTED_ISSUER"),
        ({"agent_nhi_resource_secret": "", "agent_nhi_expected_audience": ""},
         "{switch} requires AGENT_NHI_RESOURCE_SECRET, AGENT_NHI_EXPECTED_AUDIENCE"),
        ({"agent_nhi_expected_issuer": "http://sso.example.com/realms/lab"}, URLS),
        ({"agent_nhi_introspection_url": "https://user:pw@sso.example.com/introspect"}, URLS),
        (realm("https://sso.example.com/no-realm"), f"{INVALID}issuer must be the issuer of the configured realm"),
        (realm("https://sso.example.com/realms/admin"), NAMES),
        (realm("https://sso.example.com/realms/"), NAMES),
        ({"agent_nhi_expected_audience": "two words"}, NAMES),
        ({"agent_nhi_resource_secret": SecretStr(f"{SECRET} x")}, f"{INVALID}resource_secret must be non-empty text without whitespace"),
        ({"agent_nhi_resource_secret": f"{SECRET} x"}, "invalid agent_nhi_resource_secret: it must be text without whitespace"),
        ({"agent_nhi_allowed_tenants": "other"}, DISTINCT),
        ({"agent_nhi_bound_workspace": "other"}, DISTINCT),
        (subjects({}, {}), DISTINCT),
        (subjects({"sub": "someone-else"}), DISTINCT),
        (subjects({"principal_id": "two words"}), f"{INVALID}tenant, workspace and principal ids must be non-empty text"),
        (subjects({"client_id": "a b", "sub": "a b"}), f"{INVALID}principals must map (iss, client_id, sub) to an AgentPrincipal"),
        (subjects({}, {"client_id": "nhi-2", "sub": "nhi-2"}),
         f"{INVALID}two rustsso identities must not map to the same KnowGate principal"),
    ],
)
def test_a_bad_nhi_setting_is_refused_with_the_same_message(switch: str, overrides: dict[str, Any], message: str) -> None:
    with pytest.raises(AgentNhiConfigError) as caught:
        settings(**{switch: True, "agent_nhi_mcp_grants_json": json.dumps([GRANT]), **overrides})
    assert str(caught.value) == message.format(switch=switch.upper())
    assert SECRET not in repr(caught.value.__context__) and SECRET not in repr(caught.value.__cause__)


@pytest.mark.parametrize(
    "grants",
    [
        "", "[]", "{}", "{broken", "[" * 100_000, '["text"]', json.dumps([GRANT, GRANT]),
        json.dumps([GRANT])[:-2] + ', "project": "OTHER"}]',
        *(json.dumps([{**GRANT, **change}]) for change in (
            {"principal_id": "someone-else"}, {"principal_id": ""}, {"principal_id": None}, {"principal_id": ["agent-1"]},
            {"nhi_kind": "robot"}, {"nhi_kind": ["ai_agent"]}, {"project": "lab"}, {"project": "LAB\n"}, {"project": None},
            {"scopes": []}, {"scopes": SCOPE}, {"scopes": [SCOPE, SCOPE]}, {"scopes": [SCOPE, "kg:tasks:create"]},
            {"scopes": ["list_tasks"]}, {"scopes": [None]}, {"extra": "field"},
        )),
    ],
)
def test_the_grant_check_agrees_with_the_auth_block(grants: str) -> None:
    with pytest.raises(ValueError) as expected:
        parse_agent_mcp_grants(grants, [AgentPrincipal("lab", "main", "agent-1")])
    with pytest.raises(AgentNhiConfigError) as caught:
        settings(agent_nhi_mcp_read_enabled=True, agent_nhi_mcp_grants_json=grants)
    assert str(caught.value) == f"invalid AGENT_NHI_MCP_GRANTS_JSON: {expected.value}"


@pytest.mark.parametrize(
    "change",
    [
        {"realm": "admin", "issuer": "https://sso.example.com/realms/admin"}, {"realm": "a b"}, {"audience": "two words"},
        {"realm": "other"}, {"resource_secret": "two words"}, {"identities": {(ISSUER, "a b", "a b"): ("lab", "main", "agent-1")}},
        {"identities": {(ISSUER, name, name): ("lab", "main", "agent-1") for name in "ab"}},
        {"identities": {(ISSUER, "a", "a"): ("lab", "main", "two words")}},
    ],
)
def test_the_auth_block_still_refuses_what_settings_would_pass_on(monkeypatch: pytest.MonkeyPatch, change: dict[str, Any]) -> None:
    """두 번째 문. 설정 검사가 놓친 값이 있어도 조립할 때 거부하고, 예외 종류도 같다."""
    cfg = settings(agent_nhi_read_enabled=True)
    values = {**cfg._agent_nhi_values("AGENT_NHI_READ_ENABLED"), **change}
    monkeypatch.setattr(Settings, "_agent_nhi_values", lambda self, switch: values)
    with pytest.raises(AgentNhiConfigError, match=f"^{INVALID}"):
        cfg.agent_nhi_auth_config()


def test_the_copied_rules_match_the_auth_block() -> None:
    fields = AgentAuthConfig.__dataclass_fields__
    assert config_module._AGENT_NHI_ADMIN_REALM == fields["admin_realm"].default
    assert config_module._AGENT_NHI_KINDS == agent_identity.NHI_KINDS
    assert config_module._AGENT_NHI_MCP_SCOPES == agent_mcp_grants.SCOPE_TOOLS.keys()
    assert config_module._AGENT_NHI_GRANT_KEYS == agent_mcp_grants._GRANT_KEYS
    assert config_module._AGENT_NHI_PROJECT.pattern == agent_mcp_grants._PROJECT.pattern
    assert agent_identity.MAX_TIMEOUT_SECONDS == 10
    for value in ("a", "", " ", "a b", "a\t", "\x00", "\u00a0", "\u200b", "한글", None, 1, SecretStr("a")):
        assert config_module._is_clean_text(value) == agent_identity.is_clean_text(value)


# 2. 정상 값과 조립 함수


def test_valid_settings_build_the_auth_types() -> None:
    cfg = settings(agent_nhi_read_enabled=True, agent_nhi_mcp_read_enabled=True, agent_nhi_grants_json=json.dumps([GRANT]))
    expected = AgentAuthConfig(
        introspection_url=NHI["agent_nhi_introspection_url"], issuer=ISSUER, realm="lab", audience="api:lab", resource_secret=SECRET,
        principals={(ISSUER, "nhi-1", "nhi-1"): AgentPrincipal("lab", "main", "agent-1", frozenset({"list_tasks"}))}, timeout_seconds=3.0,
    )
    assert cfg.agent_nhi_auth_config() == expected
    config, grants = cfg.agent_nhi_mcp_read_config()
    assert config == expected and dict(grants) == {"agent-1": AgentMcpGrant("agent-1", "ai_agent", "LAB", frozenset({SCOPE}))}


def test_a_missing_builder_closes_the_route(monkeypatch: pytest.MonkeyPatch) -> None:
    assert config_module._agent_nhi_builders == (build_agent_auth_config, parse_agent_mcp_grants)
    cfg = settings(agent_nhi_read_enabled=True, agent_nhi_mcp_read_enabled=True, agent_nhi_mcp_grants_json=json.dumps([GRANT]))
    monkeypatch.setattr(config_module, "_agent_nhi_builders", None)
    for build in (cfg.agent_nhi_auth_config, cfg.agent_nhi_mcp_read_config):
        with pytest.raises(AgentNhiConfigError, match="no NHI builder is registered"):
            build()
    assert settings().agent_nhi_auth_config() is None and settings().agent_nhi_mcp_read_config() is None


def test_settings_alone_refuse_without_loading_other_blocks(tmp_path: Path) -> None:
    """CLI처럼 API를 읽지 않는 프로세스도 같은 설정을 거부하고, 맞는 설정은 그대로 받는다."""
    code = """
import sys
from knowgate.config import AgentNhiConfigError, get_settings
try:
    get_settings()
    print("accepted")
except AgentNhiConfigError as error:
    print(error)
print(sorted(name for name in sys.modules if name.startswith(("knowgate.auth", "knowgate.api", "knowgate.adapters"))))
"""
    base = {name: value for name, value in os.environ.items() if "NHI" not in name and not name.startswith("KNOWGATE_")}
    base |= {name.upper(): value for name, value in NHI.items()}
    base |= {"AGENT_NHI_MCP_READ_ENABLED": "true", "PYTHONPATH": str(ROOT / "src")}

    def run(grants: str) -> list[str]:
        env = {**base, "AGENT_NHI_MCP_GRANTS_JSON": grants}
        done = subprocess.run([sys.executable, "-c", code], env=env, cwd=tmp_path, capture_output=True, text=True, timeout=60)
        assert done.returncode == 0, done.stderr
        return done.stdout.splitlines()

    assert run(json.dumps([GRANT])) == ["accepted", "[]"]
    assert run("[]") == ["invalid AGENT_NHI_MCP_GRANTS_JSON: it must be a non-empty JSON array of grants without duplicate fields", "[]"]


# 3. Settings를 직접 읽지 않는 registry와 status


def test_the_registry_needs_only_the_values_it_declares() -> None:
    cfg = Settings(
        _env_file=None, knowgate_embed_provider="gemini", knowgate_rerank_provider="gemini", knowgate_chat_provider="openai_compat",
        gemini_api_key="g", openai_api_key="o", jev_api_key="", typesafe_api_key="t", knowgate_usage_rates={"openai_compat/gpt-4o-mini": (1.0, 2.0)},
    )
    names = {*AiPortSettings.__annotations__, "knowgate_usage_rates"}
    for provider in ("deterministic", "gemini", "openai_compat", "claude_cli", "agy_cli"):
        cfg.knowgate_chat_provider = provider
        plain = SimpleNamespace(**{name: getattr(cfg, name) for name in names})
        for full, small in zip(build_ai_ports(cfg), build_ai_ports(plain), strict=True):
            assert type(full) is type(small) and full.__dict__.keys() == small.__dict__.keys()
    jev = SimpleNamespace(**{name: getattr(cfg, name) for name in JevSettings.__annotations__})
    assert build_jev_client(jev).api_key == build_jev_client(cfg).api_key == "t"


def test_status_modules_still_take_settings() -> None:
    cfg = Settings(
        _env_file=None, knowgate_default_tenant="lab", knowgate_incidents_enabled=True, knowgate_status_page_enabled=True,
        knowgate_usage_rates={"gemini/x": (1.0, 2.0)},
    )
    usage = UsageStore(cfg, object())
    assert usage.tenant.get() == "lab" and usage._rates == cfg.knowgate_usage_rates
    assert isinstance(usage.incidents, Incidents) and usage.incidents.tenant == "lab"
    assert _writers(cfg) is None and _model_rates(cfg) == {}
