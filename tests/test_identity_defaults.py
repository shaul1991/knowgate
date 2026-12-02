"""인스턴스 신원 기본값(KNOWGATE_DEFAULT_*)과 인스턴스 프로필(KNOWGATE_ENV_FILE) 검증."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

import knowgate.config as config_mod
from knowgate.adapters.ai.deterministic import DeterministicEmbeddingAdapter
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
from knowgate.cli import _build_parser
from knowgate.cli import main as cli_main
from knowgate.config import ENV_FILE_VAR, Settings, get_settings
from knowgate.domain.models import DocumentCreateRequest, KnowledgeTier
from knowgate.mcp.server import TOOLS_SPEC, IdentityDefaults, KnowGateMCPAdapter
from knowgate.services.knowledge_service import KnowledgeService

_IDENTITY_ENV_KEYS = (
    ENV_FILE_VAR,
    "KNOWGATE_DEFAULT_TENANT",
    "KNOWGATE_DEFAULT_WORKSPACE",
    "KNOWGATE_DEFAULT_USER",
    "KNOWGATE_DEFAULT_ROLES",
    "KNOWGATE_DATABASE_URL",
    "KNOWGATE_STORAGE_BACKEND",
)


@pytest.fixture(autouse=True)
def _clean_identity_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in _IDENTITY_ENV_KEYS:
        monkeypatch.delenv(key, raising=False)


def _memory_settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "_env_file": None,
        "knowgate_storage_backend": "memory",
        "knowgate_embed_provider": "deterministic",
        "knowgate_chat_provider": "deterministic",
        "knowgate_auth_mode": "demo",
        "knowgate_auto_seed": False,
    }
    base.update(overrides)
    return Settings(**base)


def _knowledge_svc() -> KnowledgeService:
    return KnowledgeService(
        repo=InMemoryKnowledgeRepository(),
        connector=MarkdownFileConnector(),
        embedder=DeterministicEmbeddingAdapter(),
        freshness=GitHashFreshnessAdapter(),
    )


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


def test_settings_defaults_preserve_demo_identity() -> None:
    cfg = Settings(_env_file=None)
    assert cfg.knowgate_default_tenant == "default"
    assert cfg.knowgate_default_workspace == "eng-ops"
    assert cfg.knowgate_default_user == "dev_minsu"
    assert cfg.default_roles_list() == ["dev_general"]
    # 설정 미지정 시 MCP 기본값과 기존 하드코딩 값이 동일
    assert IdentityDefaults.from_settings(cfg) == IdentityDefaults()


@pytest.mark.parametrize(
    "field", ["knowgate_default_tenant", "knowgate_default_workspace", "knowgate_default_user"]
)
def test_settings_reject_blank_identity(field: str) -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **{field: "   "})


def test_settings_strip_identity_and_normalize_roles() -> None:
    cfg = Settings(
        _env_file=None,
        knowgate_default_user="  alice  ",
        knowgate_default_roles=" ops_oncall , ,sec_admin ",
    )
    assert cfg.knowgate_default_user == "alice"
    assert cfg.default_roles_list() == ["ops_oncall", "sec_admin"]
    assert Settings(_env_file=None, knowgate_default_roles="").default_roles_list() == []


# ---------------------------------------------------------------------------
# KNOWGATE_ENV_FILE 인스턴스 프로필
# ---------------------------------------------------------------------------


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def test_profile_overrides_project_env_and_real_env_wins(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project_env = _write(
        tmp_path / "project.env",
        "KNOWGATE_DATABASE_URL=postgresql://u:p@localhost:5439/dev_db\n"
        "KNOWGATE_DEFAULT_WORKSPACE=base-ws\n"
        "KNOWGATE_TOP_K=9\n",
    )
    profile = _write(
        tmp_path / ".env.personal",
        "KNOWGATE_DATABASE_URL=postgresql://u:p@localhost:5439/personal_db\n"
        "KNOWGATE_DEFAULT_TENANT=personal\n"
        "KNOWGATE_DEFAULT_WORKSPACE=main\n"
        "KNOWGATE_DEFAULT_USER=profile_user\n",
    )
    workdir = tmp_path / "work"
    workdir.mkdir()
    monkeypatch.chdir(workdir)
    monkeypatch.setattr(config_mod, "_PROJECT_ENV_FILE", project_env)
    monkeypatch.setenv(ENV_FILE_VAR, str(profile))
    monkeypatch.setenv("KNOWGATE_DEFAULT_USER", "env_user")

    cfg = get_settings()
    assert cfg.knowgate_database_url.endswith("/personal_db")  # 프로필이 프로젝트 .env를 덮어씀
    assert cfg.knowgate_default_tenant == "personal"
    assert cfg.knowgate_default_workspace == "main"
    assert cfg.knowgate_top_k == 9  # 프로필에 없는 키는 프로젝트 .env 값 유지
    assert cfg.knowgate_default_user == "env_user"  # 실제 환경변수가 최우선


def test_relative_profile_resolves_from_project_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project_root = tmp_path / "proj"
    project_root.mkdir()
    _write(project_root / ".env.personal", "KNOWGATE_DEFAULT_WORKSPACE=main\n")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    monkeypatch.setattr(config_mod, "_PROJECT_ROOT", project_root)
    monkeypatch.setattr(config_mod, "_PROJECT_ENV_FILE", project_root / ".env")
    monkeypatch.setenv(ENV_FILE_VAR, ".env.personal")

    assert get_settings().knowgate_default_workspace == "main"


def test_missing_profile_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(config_mod, "_PROJECT_ROOT", tmp_path)
    monkeypatch.setenv(ENV_FILE_VAR, ".env.missing")

    with pytest.raises(FileNotFoundError):
        get_settings()

    # CLI는 개발용 DB로 조용히 대체하지 않고 종료코드 2로 거부
    assert cli_main(["status", "--json"]) == 2
    captured = capsys.readouterr()
    assert "profile not found" in captured.err
    assert captured.out == ""


def test_blank_profile_var_means_no_profile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(ENV_FILE_VAR, "   ")
    cfg = get_settings()
    assert cfg.knowgate_default_workspace == "eng-ops"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def test_cli_parser_defaults_follow_settings() -> None:
    cfg = _memory_settings(
        knowgate_default_tenant="personal",
        knowgate_default_workspace="main",
        knowgate_default_user="alice",
    )
    args = _build_parser(cfg).parse_args(["sync", "/tmp/notes"])
    assert (args.owner, args.workspace, args.tenant) == ("alice", "main", "personal")

    explicit = _build_parser(cfg).parse_args(
        ["sync", "/tmp/notes", "--owner", "bob", "--workspace", "w2", "--tenant", "t2"]
    )
    assert (explicit.owner, explicit.workspace, explicit.tenant) == ("bob", "w2", "t2")

    st = _build_parser(cfg).parse_args(["status"])
    assert (st.workspace, st.tenant) == ("main", "personal")


def test_cli_parser_defaults_unchanged_without_settings() -> None:
    args = _build_parser(Settings(_env_file=None)).parse_args(["sync", "/tmp/notes"])
    assert (args.owner, args.workspace, args.tenant) == ("dev_minsu", "eng-ops", "default")


def test_cli_help_tolerates_percent_in_identity() -> None:
    cfg = _memory_settings(knowgate_default_workspace="team-100%")
    parser = _build_parser(cfg)
    sub_help = parser._subparsers._group_actions[0].choices["sync"].format_help()  # noqa: SLF001
    assert "team-100%" in sub_help


def test_cli_status_reports_profile_identity(capsys) -> None:
    cfg = _memory_settings(knowgate_default_tenant="personal", knowgate_default_workspace="main")
    assert cli_main(["status", "--json"], settings=cfg) == 0
    out = json.loads(capsys.readouterr().out)
    assert (out["tenant_id"], out["workspace_id"]) == ("personal", "main")


def test_cli_sync_writes_profile_identity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / "note.md").write_text("# 회고\nRLS 설계 메모", encoding="utf-8")
    svc = _knowledge_svc()
    monkeypatch.setattr("knowgate.cli._build_services", lambda cfg: (svc, None))

    cfg = _memory_settings(
        knowgate_default_tenant="personal",
        knowgate_default_workspace="main",
        knowgate_default_user="alice",
    )
    assert cli_main(["sync", str(vault), "--json"], settings=cfg) == 0
    report = json.loads(capsys.readouterr().out)
    assert (report["tenant_id"], report["workspace_id"], report["created"]) == ("personal", "main", 1)

    docs = svc.list_documents(tenant_id="personal", workspace_id="main")
    assert len(docs) == 1
    assert docs[0].owner_id == "alice"
    assert docs[0].tier == KnowledgeTier.PERSONAL
    assert svc.list_documents(tenant_id="default", workspace_id="eng-ops") == []


# ---------------------------------------------------------------------------
# MCP adapter
# ---------------------------------------------------------------------------

_ALICE = IdentityDefaults(tenant_id="personal", workspace_id="main", user_id="alice", roles=())


class _RecordingAskService:
    def __init__(self) -> None:
        self.principals: list[Any] = []

    def ask(self, principal: Any, query: str) -> Any:
        self.principals.append(principal)

        class _Res:
            @staticmethod
            def model_dump(mode: str = "json") -> dict[str, Any]:
                return {"ok": True}

        return _Res()


def _seed_alice_doc(svc: KnowledgeService) -> None:
    svc.ingest_document(
        DocumentCreateRequest(
            title="alice 개인 노트",
            content="# 노트\n개인 기록",
            tier=KnowledgeTier.PERSONAL,
            owner_id="alice",
            tenant_id="personal",
            workspace_id="main",
            source_filename="note.md",
        )
    )


def _call(adapter: KnowGateMCPAdapter, name: str, arguments: dict[str, Any], **caller: Any) -> dict[str, Any]:
    resp = adapter.handle_jsonrpc(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
        **caller,
    )
    assert resp is not None
    result = resp["result"]
    assert result["isError"] is False, result
    return json.loads(result["content"][0]["text"])


def _titles(payload: dict[str, Any]) -> list[str]:
    return [d["title"] for d in payload["documents"]]


def test_mcp_tools_list_reflects_instance_defaults() -> None:
    adapter = KnowGateMCPAdapter(_RecordingAskService(), _knowledge_svc(), defaults=_ALICE)  # type: ignore[arg-type]
    resp = adapter.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert resp is not None
    tools = {t["name"]: t for t in resp["result"]["tools"]}
    ask_props = tools["ask_knowgate"]["inputSchema"]["properties"]
    assert ask_props["user_id"]["default"] == "alice"
    assert ask_props["roles"]["default"] == []
    assert ask_props["workspace_id"]["default"] == "main"
    assert tools["list_knowgate_documents"]["inputSchema"]["properties"]["workspace_id"]["default"] == "main"
    # 모듈 수준 하위 호환 스키마는 데모 기본값 유지(인스턴스 스키마 변경이 원본을 오염시키지 않음)
    assert TOOLS_SPEC[0]["inputSchema"]["properties"]["user_id"]["default"] == "dev_minsu"
    assert TOOLS_SPEC[0]["inputSchema"]["properties"]["workspace_id"]["default"] == "eng-ops"


def test_mcp_list_uses_defaults_and_explicit_args_override() -> None:
    svc = _knowledge_svc()
    _seed_alice_doc(svc)
    adapter = KnowGateMCPAdapter(_RecordingAskService(), svc, defaults=_ALICE)  # type: ignore[arg-type]

    assert _titles(_call(adapter, "list_knowgate_documents", {})) == ["alice 개인 노트"]
    assert _titles(_call(adapter, "list_knowgate_documents", {"workspace_id": "eng-ops"})) == []
    assert _titles(_call(adapter, "list_knowgate_documents", {"user_id": "bob"})) == []


def test_mcp_without_defaults_keeps_demo_identity() -> None:
    svc = _knowledge_svc()
    _seed_alice_doc(svc)
    adapter = KnowGateMCPAdapter(_RecordingAskService(), svc)  # type: ignore[arg-type]
    assert _titles(_call(adapter, "list_knowgate_documents", {})) == []

    ask = _RecordingAskService()
    adapter_ask = KnowGateMCPAdapter(ask, svc)  # type: ignore[arg-type]
    _call(adapter_ask, "ask_knowgate", {"query": "질문"})
    p = ask.principals[0]
    assert (p.user_id, p.roles, p.tenant_id, p.workspace_id) == ("dev_minsu", ["dev_general"], "default", "eng-ops")


def test_mcp_caller_binding_beats_instance_defaults() -> None:
    svc = _knowledge_svc()
    _seed_alice_doc(svc)
    adapter = KnowGateMCPAdapter(_RecordingAskService(), svc, defaults=_ALICE)  # type: ignore[arg-type]

    # 토큰에 묶인 다른 사용자는 인스턴스 기본 사용자(alice)의 개인 문서를 볼 수 없다
    assert _titles(_call(adapter, "list_knowgate_documents", {}, caller_user="bob", caller_tenant="personal")) == []
    # 토큰에 묶인 tenant가 다르면 인스턴스 기본 tenant로 바뀌지 않는다
    assert _titles(_call(adapter, "list_knowgate_documents", {}, caller_user="alice", caller_tenant="default")) == []
    # 인자로 tenant를 올려도 토큰 바인딩이 우선
    assert (
        _titles(
            _call(
                adapter,
                "list_knowgate_documents",
                {"tenant_id": "personal", "user_id": "alice"},
                caller_user="bob",
                caller_tenant="default",
            )
        )
        == []
    )


def test_mcp_ask_principal_uses_defaults_then_args_then_caller() -> None:
    ask = _RecordingAskService()
    adapter = KnowGateMCPAdapter(ask, _knowledge_svc(), defaults=_ALICE)  # type: ignore[arg-type]

    _call(adapter, "ask_knowgate", {"query": "q1"})
    _call(adapter, "ask_knowgate", {"query": "q2", "workspace_id": "w2", "user_id": "carol", "roles": ["r1"]})
    _call(adapter, "ask_knowgate", {"query": "q3", "user_id": "carol"}, caller_user="bob", caller_roles=["x"], caller_tenant="t9")

    p1, p2, p3 = ask.principals
    assert (p1.user_id, p1.roles, p1.tenant_id, p1.workspace_id) == ("alice", [], "personal", "main")
    assert (p2.user_id, p2.roles, p2.tenant_id, p2.workspace_id) == ("carol", ["r1"], "personal", "w2")
    assert (p3.user_id, p3.roles, p3.tenant_id, p3.workspace_id) == ("bob", ["x"], "t9", "main")


def test_identity_defaults_from_settings() -> None:
    cfg = _memory_settings(
        knowgate_default_tenant="personal",
        knowgate_default_workspace="main",
        knowgate_default_user="alice",
        knowgate_default_roles="a, b",
    )
    assert IdentityDefaults.from_settings(cfg) == IdentityDefaults("personal", "main", "alice", ("a", "b"))


def test_stdio_server_applies_profile_identity(tmp_path: Path) -> None:
    profile = _write(
        tmp_path / ".env.personal",
        "KNOWGATE_DEFAULT_TENANT=personal\nKNOWGATE_DEFAULT_WORKSPACE=main\nKNOWGATE_DEFAULT_USER=alice\n"
        "KNOWGATE_DEFAULT_ROLES=\n",
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith(("KNOWGATE_", "GEMINI_", "JEV_", "TYPESAFE_"))}
    env.update(
        {
            ENV_FILE_VAR: str(profile),
            # 실제 환경변수가 프로필·프로젝트 .env보다 우선하므로 외부 호출 없는 메모리 구성으로 고정
            "KNOWGATE_STORAGE_BACKEND": "memory",
            "KNOWGATE_EMBED_PROVIDER": "deterministic",
            "KNOWGATE_CHAT_PROVIDER": "deterministic",
            "KNOWGATE_AUTH_MODE": "demo",
            "KNOWGATE_AUTO_SEED": "false",
            "GEMINI_API_KEY": "",
            "JEV_API_KEY": "",
            "TYPESAFE_API_KEY": "",
        }
    )
    requests = "\n".join(
        json.dumps(r)
        for r in (
            {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "list_knowgate_documents", "arguments": {}},
            },
        )
    )
    proc = subprocess.run(
        [sys.executable, "-m", "knowgate.mcp.server"],
        input=requests + "\n",
        text=True,
        capture_output=True,
        env=env,
        cwd=tmp_path,
        timeout=60,
        check=True,
    )
    responses = {r["id"]: r for r in (json.loads(line) for line in proc.stdout.splitlines() if line.strip())}
    props = responses[2]["result"]["tools"][0]["inputSchema"]["properties"]
    assert props["user_id"]["default"] == "alice"
    assert props["workspace_id"]["default"] == "main"
    assert props["roles"]["default"] == []
    assert json.loads(responses[3]["result"]["content"][0]["text"]) == {"documents": []}


def test_stdio_server_refuses_missing_profile(tmp_path: Path) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith("KNOWGATE_")}
    env[ENV_FILE_VAR] = str(tmp_path / ".env.missing")
    proc = subprocess.run(
        [sys.executable, "-m", "knowgate.mcp.server"],
        input=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}) + "\n",
        text=True,
        capture_output=True,
        env=env,
        cwd=tmp_path,
        timeout=60,
    )
    assert proc.returncode != 0
    assert proc.stdout.strip() == ""
    assert "profile not found" in proc.stderr
