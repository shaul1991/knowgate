"""CLI·정규화 검증. PG 스키마·트랜잭션 검증은 test_live_pg_user_tags.py에서 수행한다."""

import ast
import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock

import psycopg
import pytest

from knowgate.cli import main
from knowgate.config import Settings
from knowgate.user_tags import normalize_tag, normalize_tags, tag_target


def test_tag_normalization_and_deduplication():
    assert normalize_tags([" DEV ", "design", "dev", "Admin", "manager"]) == (
        "admin", "design", "dev", "manager",
    )
    assert normalize_tag("a" * 63) == "a" * 63
    assert normalize_tags([]) == ()
    assert tag_target("personal", " Alice@Example.COM ") == ("personal", "alice@example.com")


@pytest.mark.parametrize("tag", ["", " ", "a" * 64, "-dev", "dev-", "dev--ops", "dev_ops", "dev ops", "개발", "a/b", "a\nadmin"])
def test_bad_slugs_are_rejected(tag):
    with pytest.raises(ValueError):
        normalize_tag(tag)


def test_limits_email_and_tenant_are_validated():
    with pytest.raises(ValueError):
        normalize_tags([f"tag-{i}" for i in range(33)])
    for tenant, email in [("", "a@example.com"), (" other ", "a@example.com"), ("ok", "broken")]:
        with pytest.raises(ValueError):
            tag_target(tenant, email)


@pytest.fixture
def cli_store(monkeypatch):
    store = MagicMock()
    store.set_user_tags.side_effect = lambda tenant, email, tags: tags
    store.list_user_tags.return_value = []
    monkeypatch.setattr("knowgate.cli._build_auth_store", lambda cfg, **kwargs: store)
    # 태그 CLI가 AI·지식 서비스를 구성하면 실패시킨다.
    def no_knowledge(cfg):
        pytest.fail("user-tags must not build knowledge/AI services")
    monkeypatch.setattr("knowgate.cli._build_services", no_knowledge)
    return store


def _cfg(**kwargs):
    return Settings(_env_file=None, knowgate_default_tenant="personal", **kwargs)


def test_set_list_clear_cli_uses_profile_tenant(cli_store, capsys):
    cfg = _cfg()
    assert main(["user-tags", "set", "--email", " Alice@Example.COM ", "--tags", " DEV,admin,dev ", "--json"], cfg) == 0
    assert json.loads(capsys.readouterr().out) == {
        "tenant_id": "personal", "email": "alice@example.com", "tags": ["admin", "dev"],
    }
    cli_store.set_user_tags.assert_called_once_with("personal", "alice@example.com", ("admin", "dev"))
    assert main(["user-tags", "list", "--tag", " DEV ", "--limit", "10", "--after-email", "A@Example.COM", "--json"], cfg) == 0
    assert json.loads(capsys.readouterr().out) == []
    cli_store.list_user_tags.assert_called_once_with(
        "personal", email=None, tag="dev", limit=10, after_email="a@example.com",
    )
    cli_store.list_user_tags.return_value = [{"tenant_id": "personal", "email": "alice@example.com", "tags": ["admin", "dev"]}]
    assert main(["user-tags", "list", "--email", "alice@example.com"], cfg) == 0
    assert "tags=admin,dev" in capsys.readouterr().out
    assert main(["user-tags", "clear", "--email", "alice@example.com", "--json"], cfg) == 0
    assert json.loads(capsys.readouterr().out)["tags"] == []
    cli_store.set_user_tags.assert_called_with("personal", "alice@example.com", ())
    assert cli_store.close.call_count == 4


@pytest.mark.parametrize("args", [
    ["set", "--email", "bad", "--tags", "dev"],
    ["set", "--email", "a@example.com", "--tags", "dev,,admin"],
    ["set", "--email", "a@example.com", "--tags", ""],
    ["list"], ["list", "--email", "a@example.com", "--tag", "dev"],
    ["clear"], ["clear", "--email", "a@example.com", "--tenant", "other"],
    ["set", "--email", "a@example.com", "--tags", "dev", "--roles", "sec_admin"],
])
def test_invalid_cli_never_opens_store(args, cli_store):
    with pytest.raises(SystemExit) as exc:
        main(["user-tags", *args], _cfg())
    assert exc.value.code == 2
    cli_store.open.assert_not_called()


def test_server_domain_policy_reused_before_db_access(cli_store, capsys):
    cfg = _cfg(knowgate_deployment="server", knowgate_auth_email_domains="example.com")
    assert main(["user-tags", "set", "--email", "a@sub.example.com", "--tags", "dev"], cfg) == 2
    assert "허용 도메인" in capsys.readouterr().err
    cli_store.open.assert_not_called()
    assert main(["user-tags", "set", "--email", "A@Example.COM", "--tags", "admin"], cfg) == 0
    cli_store.set_user_tags.assert_called_once_with("personal", "a@example.com", ("admin",))


def test_memory_backend_is_rejected_without_connecting(capsys):
    assert main(["user-tags", "list", "--tag", "dev"], _cfg(knowgate_storage_backend="memory")) == 2
    assert "user-tags 명령은 postgres" in capsys.readouterr().err


@pytest.mark.parametrize("error,message", [
    (psycopg.errors.UndefinedTable(), "004_user_tags.sql"),
    (psycopg.errors.InsufficientPrivilege("denied"), "denied"),
    (RuntimeError("Forced RLS"), "Forced RLS"),
])
def test_db_failures_close_pool_and_report(cli_store, capsys, error, message):
    cli_store.open.side_effect = error
    assert main(["user-tags", "list", "--tag", "dev"], _cfg()) == 2
    assert message in capsys.readouterr().err
    cli_store.close.assert_called_once()


def test_invalid_limit_rejected_before_open(cli_store):
    assert main(["user-tags", "list", "--tag", "dev", "--limit", "0"], _cfg()) == 2
    cli_store.open.assert_not_called()


def test_004_is_accepted_by_deploy_transaction_scanner():
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        ["awk", "-f", str(root / "deploy/lib/check-migration.awk"), str(root / "db/migrations/004_user_tags.sql")],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr


def test_only_admin_management_and_operator_cli_consume_user_tags():
    """관리 기능 밖의 인증·MCP·검색·LLM 경로가 분류 태그를 읽는 것을 방지한다."""
    source = Path(__file__).resolve().parents[1] / "src/knowgate"
    for path in source.rglob("*.py"):
        relative = path.relative_to(source).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module == "knowgate.user_tags":
                assert relative in {"cli.py", "auth/postgres_store.py", "eval/company_project_web.py"}, relative
            if isinstance(node, ast.Attribute) and node.attr in {"set_user_tags", "list_user_tags"}:
                assert relative == "cli.py", relative
