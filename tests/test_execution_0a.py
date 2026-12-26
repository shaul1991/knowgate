"""Task Hub PostgreSQL 테스트 14건이 조용히 건너뛰어지지 않는다는 계약.

CI는 KNOWGATE_REQUIRE_TASK_HUB_PG=1로 실행한다. 이때 PostgreSQL이 없거나, 앱 롤이 특권 롤이거나,
아래 14건 중 하나라도 수집되지 않거나 건너뛰어지면 실패한다. 로컬에서 PostgreSQL 없이 돌리면 건너뛴다.
"""

from __future__ import annotations

import os
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import hub_pg
import pytest
import yaml
from hub_pg import task_hub_pg_dsn  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
RECOVERY = "tests/test_task_hub_receipt_recovery.py::"
TASK_HUB_PG_TESTS = frozenset(
    {
        "tests/test_task_hub.py::test_postgres_serializes_mutations_and_isolates_leases",
        RECOVERY + "test_search_rejection_keeps_reservation_after_http_write_timeout[postgres-False]",
        RECOVERY + "test_search_rejection_keeps_reservation_after_http_write_timeout[postgres-True]",
        RECOVERY + "test_http_create_rejection_allows_retry[postgres]",
        RECOVERY + "test_completion_replay_reuses_worklog_and_failed_attempt_can_retry[postgres]",
        RECOVERY + "test_lost_completion_comment_keeps_followup_on_identical_retry[postgres]",
        RECOVERY + "test_worklog_finishing_after_reclaim_preserves_new_lease[postgres]",
        RECOVERY + "test_alias_handoff_repairs_lost_comment_without_repeating_transition[postgres-timeout]",
        RECOVERY + "test_alias_handoff_repairs_lost_comment_without_repeating_transition[postgres-reject]",
        RECOVERY + "test_alias_handoff_repairs_lost_comment_without_repeating_transition[postgres-external_change]",
        RECOVERY + "test_alias_handoff_repairs_lost_comment_without_repeating_transition[postgres-edited_comment]",
        RECOVERY + "test_changed_completion_stops_before_any_extra_jira_write[postgres]",
        RECOVERY + "test_completion_recovery_requires_current_done_category[postgres-indeterminate]",
        RECOVERY + "test_completion_recovery_requires_current_done_category[postgres-None]",
    }
)
PG_ENV = (hub_pg.DSN_ENV, hub_pg.ADMIN_ENV, hub_pg.REQUIRE_ENV)


def _run_task_hub_pg_tests(report: Path, **pg_env: str) -> dict[str, str]:
    """14건을 별도 pytest로 실행하고 {노드 ID: 결과}를 돌려준다. 수집되지 않은 노드는 결과에 없다."""
    env = {k: v for k, v in os.environ.items() if k not in PG_ENV} | pg_env
    subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={report}", *sorted(TASK_HUB_PG_TESTS)],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=600, check=False,
    )
    outcomes = {}
    for case in ET.parse(report).getroot().iter("testcase"):
        node = f"{case.get('classname', '').replace('.', '/')}.py::{case.get('name')}"
        outcomes[node] = next((child.tag for child in case if child.tag in {"skipped", "failure", "error"}), "passed")
    return outcomes


def _assert_all_ran(outcomes: dict[str, str]) -> None:
    missing = sorted(TASK_HUB_PG_TESTS - outcomes.keys())
    assert not missing, f"Task Hub PG tests were not collected: {missing}"
    not_passed = {node: outcome for node, outcome in outcomes.items() if outcome != "passed"}
    assert not not_passed, f"Task Hub PG tests did not run and pass: {not_passed}"
    assert len(outcomes) == len(TASK_HUB_PG_TESTS) == 14


def test_ci_requires_task_hub_pg() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    steps = [s for s in workflow["jobs"]["test"]["steps"] if "uv run pytest" in s.get("run", "")]
    assert len(steps) == 1
    env = steps[0].get("env", {})
    assert env.get(hub_pg.REQUIRE_ENV) == "1"
    assert "job.services.postgres.ports" in env.get(hub_pg.ADMIN_ENV, "")
    assert "pg16" in workflow["jobs"]["test"]["services"]["postgres"]["image"]


def test_missing_postgres_fails_only_when_required(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in PG_ENV:
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(pytest.skip.Exception):
        hub_pg.missing_postgres()
    monkeypatch.setenv(hub_pg.REQUIRE_ENV, "1")
    with pytest.raises(pytest.fail.Exception, match=hub_pg.ADMIN_ENV):
        hub_pg.missing_postgres()


def test_skipped_or_uncollected_task_hub_pg_tests_are_reported(tmp_path: Path) -> None:
    outcomes = _run_task_hub_pg_tests(tmp_path / "skipped.xml")
    assert set(outcomes) == TASK_HUB_PG_TESTS and set(outcomes.values()) == {"skipped"}
    with pytest.raises(AssertionError, match="did not run and pass"):
        _assert_all_ran(outcomes)
    outcomes.pop(next(iter(outcomes)))
    with pytest.raises(AssertionError, match="not collected"):
        _assert_all_ran(outcomes)


def test_required_run_without_postgres_fails_every_task_hub_pg_test(tmp_path: Path) -> None:
    outcomes = _run_task_hub_pg_tests(tmp_path / "required.xml", **{hub_pg.REQUIRE_ENV: "1"})
    assert set(outcomes) == TASK_HUB_PG_TESTS and "skipped" not in outcomes.values() and "passed" not in outcomes.values()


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


def test_task_hub_pg_tests_all_run_as_unprivileged_role(task_hub_pg_dsn: str, tmp_path: Path) -> None:  # noqa: F811
    hub_pg.require_unprivileged_role(task_hub_pg_dsn)
    _assert_all_ran(_run_task_hub_pg_tests(tmp_path / "run.xml", **{hub_pg.DSN_ENV: task_hub_pg_dsn, hub_pg.REQUIRE_ENV: "1"}))
