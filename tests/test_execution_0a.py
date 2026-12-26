"""Task Hub PostgreSQL 테스트 14건이 조용히 건너뛰어지지 않는다는 계약.

CI는 전체 pytest 결과를 JUnit XML로 남기고 `python tests/hub_pg.py <xml>`로 14건이 모두 통과했는지 확인한다.
하나라도 건너뛰어지거나, 빠지거나, 실패하면 잡이 실패한다. KNOWGATE_REQUIRE_TASK_HUB_PG=1은 PostgreSQL이
없을 때 건너뛰지 않고 실패하게 한다. 로컬에서 PostgreSQL 없이 돌리면 PostgreSQL이 필요한 계약은 건너뛴다.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import hub_pg
import psycopg
import pytest
import yaml
from hub_pg import TASK_HUB_PG_TESTS, task_hub_pg_dsn  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
PG_ENV = (hub_pg.DSN_ENV, hub_pg.ADMIN_ENV, hub_pg.REQUIRE_ENV)
ONE = hub_pg.RECOVERY + "test_http_create_rejection_allows_retry[postgres]"
SKIP_ONE_PLUGIN = f"""
import pytest

def pytest_collection_modifyitems(items):
    for item in items:
        if item.nodeid == {ONE!r}:
            item.add_marker(pytest.mark.skip(reason="injected"))
"""


def _top_level_run(tmp_path: Path, *args: str, **pg_env: str) -> tuple[list[str], int]:
    """CI처럼 저장소 루트에서 두 모듈 전체를 실행하고 (검증 함수가 찾은 문제, 검증 CLI 종료 코드)를 돌려준다."""
    report = tmp_path / "junit.xml"
    env = {k: v for k, v in os.environ.items() if k not in PG_ENV} | pg_env | {"PYTHONPATH": str(tmp_path)}
    subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={report}", *args,
         "tests/test_task_hub.py", "tests/test_task_hub_receipt_recovery.py"],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=600, check=False,
    )
    cli = subprocess.run([sys.executable, "tests/hub_pg.py", str(report)], cwd=ROOT, capture_output=True, text=True, check=False)
    return hub_pg.task_hub_pg_problems(report), cli.returncode


def _admin_url() -> str:
    if url := os.getenv(hub_pg.ADMIN_ENV):
        return url
    if os.getenv(hub_pg.DSN_ENV):
        pytest.skip(f"Needs {hub_pg.ADMIN_ENV} to create and drop databases and roles")
    hub_pg.missing_postgres()


def _leftovers(admin_url: str, suffix: str) -> set[str]:
    with psycopg.connect(admin_url, autocommit=True) as admin:
        return {name for (name,) in admin.execute(
            "SELECT datname FROM pg_database WHERE datname = %(db)s UNION ALL "
            "SELECT rolname FROM pg_roles WHERE rolname IN (%(role)s, 'knowgate_app')",
            {"db": f"kg_task_hub_{suffix}", "role": f"kg_task_hub_app_{suffix}"},
        )}


def test_ci_verifies_the_top_level_run() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["test"]["steps"]
    index = [i for i, step in enumerate(steps) if "uv run pytest" in step.get("run", "")]
    assert len(index) == 1
    run, verify = steps[index[0]], steps[index[0] + 1]
    assert run["run"] == "uv run pytest -q --junitxml=task-hub-pg-junit.xml"
    assert verify["run"] == "uv run python tests/hub_pg.py task-hub-pg-junit.xml"
    assert not {"if", "continue-on-error"} & (run.keys() | verify.keys())
    assert run["env"][hub_pg.REQUIRE_ENV] == "1"
    assert "job.services.postgres.ports" in run["env"][hub_pg.ADMIN_ENV]
    assert "pg16" in workflow["jobs"]["test"]["services"]["postgres"]["image"]


def test_missing_postgres_fails_only_when_required(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in PG_ENV:
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(pytest.skip.Exception):
        hub_pg.missing_postgres()
    monkeypatch.setenv(hub_pg.REQUIRE_ENV, "1")
    with pytest.raises(pytest.fail.Exception, match=hub_pg.ADMIN_ENV):
        hub_pg.missing_postgres()


@pytest.mark.parametrize(("required", "outcome"), [({}, "skipped"), ({hub_pg.REQUIRE_ENV: "1"}, "error")])
def test_verifier_fails_when_the_shared_fixture_skips_or_fails_in_setup(tmp_path: Path, required: dict, outcome: str) -> None:
    problems, exit_code = _top_level_run(tmp_path, **required)
    assert problems == [f"{node}: {outcome}" for node in sorted(TASK_HUB_PG_TESTS)] and exit_code == 1


def test_verifier_fails_without_a_readable_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "broken.xml").write_text("<testsuites>", encoding="utf-8")
    for argv in ([], [str(tmp_path / "absent.xml")], [str(tmp_path / "broken.xml")]):
        assert hub_pg.main(argv) == 1
        printed = capsys.readouterr()
        assert "passed: 0/14 (cannot read the JUnit report" in printed.err and not printed.out


@pytest.mark.parametrize(
    ("args", "problems"),
    [
        ((), []),
        (("-p", "kg_skip_one"), [f"{ONE}: skipped"]),
        (("-k", "not test_http_create_rejection_allows_retry"), [f"{ONE}: missing"]),
        (("--deselect", ONE), [f"{ONE}: missing"]),
        (("-k", "not postgres"), [f"{node}: missing" for node in sorted(TASK_HUB_PG_TESTS)]),
    ],
    ids=["all-pass", "one-skipped", "one-excluded-by-k", "one-deselected", "all-excluded"],
)
def test_verifier_checks_the_top_level_run(task_hub_pg_dsn: str, tmp_path: Path, args: tuple, problems: list) -> None:  # noqa: F811
    hub_pg.require_unprivileged_role(task_hub_pg_dsn)
    (tmp_path / "kg_skip_one.py").write_text(SKIP_ONE_PLUGIN, encoding="utf-8")
    env = {hub_pg.DSN_ENV: task_hub_pg_dsn, hub_pg.REQUIRE_ENV: "1"}
    assert _top_level_run(tmp_path, *args, **env) == (problems, 1 if problems else 0)


def test_teardown_reconnects_when_the_admin_connection_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    admin_url, suffix = _admin_url(), os.urandom(4).hex()
    before = _leftovers(admin_url, suffix)
    connect, failures = psycopg.connect, []

    def flaky_connect(*args, **kwargs):
        if not failures:
            failures.append(1)
            raise psycopg.OperationalError("synthetic: admin connection expired")
        return connect(*args, **kwargs)

    with hub_pg.provisioned_dsn(admin_url, suffix) as dsn:
        app = connect(dsn)  # 열려 있는 앱 세션이 있어도 지워야 한다
        assert _leftovers(admin_url, suffix) == {f"kg_task_hub_{suffix}", f"kg_task_hub_app_{suffix}", "knowgate_app"}
        with connect(admin_url, autocommit=True) as killer:
            # 준비 단계의 관리자 연결은 이미 닫혀 있다. 이 데이터베이스에 붙은 세션만 끊어 다른 테스트의 연결은 건드리지 않는다.
            killer.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s", (f"kg_task_hub_{suffix}",))
            app = connect(dsn)
        monkeypatch.setattr(hub_pg.psycopg, "connect", flaky_connect)
    monkeypatch.undo()
    app.close()
    assert failures and _leftovers(admin_url, suffix) == before


@pytest.mark.parametrize("collision", ["database", "role"])
def test_name_collision_keeps_resources_it_did_not_create(collision: str) -> None:
    admin_url, suffix = _admin_url(), os.urandom(4).hex()
    database, role = f"kg_task_hub_{suffix}", f"kg_task_hub_app_{suffix}"
    statement, error = {
        "database": (f"CREATE DATABASE {database}", psycopg.errors.DuplicateDatabase),
        "role": (f"CREATE ROLE {role} NOLOGIN", psycopg.errors.DuplicateObject),
    }[collision]
    app_role_before = "knowgate_app" in _leftovers(admin_url, suffix)
    with psycopg.connect(admin_url, autocommit=True) as admin:
        admin.execute(statement)
        try:
            with pytest.raises(error), hub_pg.provisioned_dsn(admin_url, suffix):
                pytest.fail("Provisioning reused a name that already existed")
            survivors = _leftovers(admin_url, suffix)
            assert survivors - {"knowgate_app"} == {database if collision == "database" else role}
            assert ("knowgate_app" in survivors) == app_role_before
        finally:  # 이 테스트가 방금 만든 것 하나만 지운다
            admin.execute(f"DROP DATABASE {database} WITH (FORCE)" if collision == "database" else f"DROP ROLE {role}")


def test_teardown_retry_keeps_same_named_objects_created_after_its_drop(monkeypatch: pytest.MonkeyPatch) -> None:
    """DROP은 됐는데 응답 전에 연결이 끊기고, 그 사이 다른 쪽이 같은 이름으로 새로 만든 경우다."""
    admin_url, suffix = _admin_url(), os.urandom(4).hex()
    database, role = f"kg_task_hub_{suffix}", f"kg_task_hub_app_{suffix}"
    recreate = {"DROP DATABASE": f"CREATE DATABASE {database}", "DROP ROLE": f"CREATE ROLE {role} NOLOGIN"}
    connect, recreated = psycopg.connect, []

    class LosesReplyAfterDrop:
        def __init__(self, conn):
            self.conn = conn

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return self.conn.__exit__(*exc)

        def execute(self, query, params=None):
            result = self.conn.execute(query, params)
            text = query if isinstance(query, str) else query.as_string(self.conn)
            if text.startswith("DROP") and suffix in text:
                with connect(admin_url, autocommit=True) as other:
                    other.execute(recreate[text[: text.index(" ", 5)]])
                recreated.append(text)
                raise psycopg.OperationalError("synthetic: connection lost after the DROP finished")
            return result

    app_role_before = "knowgate_app" in _leftovers(admin_url, suffix)
    with hub_pg.provisioned_dsn(admin_url, suffix):
        monkeypatch.setattr(hub_pg.psycopg, "connect", lambda *a, **k: LosesReplyAfterDrop(connect(*a, **k)))
    monkeypatch.undo()
    try:
        survivors = _leftovers(admin_url, suffix)
        assert len(recreated) == 2, recreated  # 끝난 DROP을 다시 실행하지 않았다
        assert survivors - {"knowgate_app"} == {database, role}
        assert ("knowgate_app" in survivors) == app_role_before
    finally:
        with connect(admin_url, autocommit=True) as admin:
            for text in recreated:  # 이 테스트가 다시 만든 것만 지운다
                admin.execute(text)


@pytest.mark.parametrize("privileged", [True, False])
def test_privileged_role_is_rejected(monkeypatch: pytest.MonkeyPatch, privileged: bool) -> None:
    class Connection:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def execute(self, query):
            assert "rolsuper OR rolbypassrls" in query
            return self

        def fetchone(self):
            return ("synthetic_role", privileged)

    monkeypatch.setattr(hub_pg.psycopg, "connect", lambda dsn: Connection())
    if privileged:
        with pytest.raises(pytest.fail.Exception, match="unprivileged"):
            hub_pg.require_unprivileged_role("synthetic")
    else:
        hub_pg.require_unprivileged_role("synthetic")
