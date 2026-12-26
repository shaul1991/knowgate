"""Task Hub PostgreSQL 테스트가 쓸 데이터베이스와 비특권 앱 롤을 준비한다.

- KNOWGATE_TEST_TASK_HUB_PG_DSN이 있으면 그 DSN을 그대로 쓴다(마이그레이션 적용은 호출한 쪽 책임).
- 없으면 KNOWGATE_LIVE_PG_ADMIN_URL(버려도 되는 PG16 pgvector 클러스터의 superuser URL)에 임시 데이터베이스와
  로그인 롤을 만들고 끝나면 지운다.
- 둘 다 없으면 건너뛰고, KNOWGATE_REQUIRE_TASK_HUB_PG=1이면 실패한다.
- `python tests/hub_pg.py <junit.xml>`은 그 pytest 실행에서 14건이 모두 통과했는지 확인하고 아니면 1로 끝난다.

다른 live PG 테스트는 클러스터에 knowgate_app 롤이 있으면 전체를 건너뛴다. 그래서 fixture 범위를 모듈로 두고,
여기서 만든 knowgate_app은 모듈이 끝날 때 지운다. 원래 있던 knowgate_app은 건드리지 않는다.
"""

from __future__ import annotations

import os
import secrets
import sys
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import NoReturn
from uuid import uuid4

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo

DSN_ENV = "KNOWGATE_TEST_TASK_HUB_PG_DSN"
ADMIN_ENV = "KNOWGATE_LIVE_PG_ADMIN_URL"
REQUIRE_ENV = "KNOWGATE_REQUIRE_TASK_HUB_PG"
MIGRATIONS = Path(__file__).resolve().parents[1] / "db" / "migrations"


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


def task_hub_pg_problems(report: str | Path) -> list[str]:
    """저장소 루트에서 실행한 pytest의 JUnit XML에서 14건 중 통과하지 않은 것을 '노드: 결과'로 돌려준다."""
    outcomes: dict[str, str] = {}
    for case in ET.parse(report).getroot().iter("testcase"):
        node = f"{case.get('classname', '').replace('.', '/')}.py::{case.get('name')}"
        outcome = next((child.tag for child in case if child.tag in {"skipped", "failure", "error"}), "passed")
        if outcomes.get(node, "passed") == "passed":  # teardown 오류는 같은 노드의 두 번째 항목으로 온다
            outcomes[node] = outcome
    return [f"{node}: {outcomes.get(node, 'missing')}" for node in sorted(TASK_HUB_PG_TESTS) if outcomes.get(node) != "passed"]


def main(argv: list[str]) -> int:
    total = len(TASK_HUB_PG_TESTS)
    try:
        problems = task_hub_pg_problems(argv[0])
    except (IndexError, OSError, ET.ParseError) as exc:
        print(f"Task Hub PostgreSQL tests passed: 0/{total} (cannot read the JUnit report: {exc!r})", file=sys.stderr)
        return 1
    for problem in problems:
        print(problem, file=sys.stderr)
    print(f"Task Hub PostgreSQL tests passed: {total - len(problems)}/{total}")
    return 1 if problems else 0


def missing_postgres() -> NoReturn:
    reason = f"Task Hub PostgreSQL tests need {DSN_ENV} or {ADMIN_ENV}"
    if os.getenv(REQUIRE_ENV) == "1":
        pytest.fail(f"{reason} ({REQUIRE_ENV}=1 forbids skipping)", pytrace=False)
    pytest.skip(reason)


def require_unprivileged_role(dsn: str) -> None:
    """superuser나 BYPASSRLS 롤은 Forced RLS를 통과하므로 테넌트 격리를 검증하지 못한다."""
    with psycopg.connect(dsn) as conn:
        user, privileged = conn.execute(
            "SELECT current_user, rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user"
        ).fetchone()
    if privileged:
        pytest.fail(f"Task Hub PostgreSQL tests need an unprivileged app role, got {user!r}", pytrace=False)


_CATALOG = {
    "database": ("pg_database", "datname", "DROP DATABASE {} WITH (FORCE)"),
    "role": ("pg_roles", "rolname", "DROP ROLE {}"),
}


def _own(conn: psycopg.Connection, owned: list[tuple[str, str, int]], kind: str, name: str, create: sql.Composable) -> None:
    """만들고, 만든 객체의 OID를 적는다. CREATE가 실패하면 적지 않는다."""
    table, column, _ = _CATALOG[kind]
    conn.execute(create)
    owned.append((kind, name, conn.execute(f"SELECT oid FROM {table} WHERE {column} = %s", (name,)).fetchone()[0]))


def _cleanup(admin_url: str, remaining: list[tuple[str, str, int]]) -> None:
    """직접 만든 객체만 새 관리자 연결로 지운다.

    연결이 끊기면 다시 연결해 남은 것만 이어서 지운다. 지운 것은 바로 목록에서 빼고, 지우기 직전에 이름과 OID가
    만든 것과 같은지 확인한다. 그래서 그 사이에 같은 이름으로 새로 생긴 객체는 지우지 않는다.
    """
    for attempt in range(3):
        try:
            with psycopg.connect(admin_url, autocommit=True) as admin:
                while remaining:
                    kind, name, oid = remaining[0]
                    table, column, drop = _CATALOG[kind]
                    if admin.execute(f"SELECT 1 FROM {table} WHERE {column} = %s AND oid = %s", (name, oid)).fetchone():
                        admin.execute(sql.SQL(drop).format(sql.Identifier(name)))
                    remaining.pop(0)
            return
        except psycopg.OperationalError:
            if attempt == 2:
                raise


@contextmanager
def provisioned_dsn(admin_url: str, suffix: str | None = None) -> Iterator[str]:
    suffix = suffix or uuid4().hex[:8]
    database, role, password = f"kg_task_hub_{suffix}", f"kg_task_hub_app_{suffix}", secrets.token_urlsafe(18)
    owned: list[tuple[str, str, int]] = []
    try:
        with psycopg.connect(admin_url, autocommit=True) as admin:
            _own(admin, owned, "database", database, sql.SQL("CREATE DATABASE {}").format(sql.Identifier(database)))
            if admin.execute("SELECT 1 FROM pg_roles WHERE rolname = 'knowgate_app'").fetchone() is None:
                # 001_init.sql이 만드는 것과 같은 롤이다. 여기서 만들어야 만든 쪽이 누구인지 알 수 있다.
                _own(admin, owned, "role", "knowgate_app", sql.SQL("CREATE ROLE knowgate_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS"))
        with psycopg.connect(make_conninfo(admin_url, dbname=database), autocommit=True) as conn:
            for path in [MIGRATIONS / "001_init.sql", *sorted(MIGRATIONS.glob("*task_hub*.sql"))]:
                conn.execute(path.read_text(encoding="utf-8"))
            # 정책과 권한은 knowgate_app에 걸려 있다. 그 비밀번호를 바꾸지 않도록 멤버 롤로 접속한다.
            _own(conn, owned, "role", role, sql.SQL(
                "CREATE ROLE {} LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE PASSWORD {} IN ROLE knowgate_app"
            ).format(sql.Identifier(role), sql.Literal(password)))
        dsn = make_conninfo(admin_url, dbname=database, user=role, password=password)
        require_unprivileged_role(dsn)
        yield dsn
    finally:
        # 데이터베이스를 먼저 지워야 롤에 걸린 권한이 사라진다. 롤은 만든 순서의 반대로 지운다.
        _cleanup(admin_url, [o for o in owned if o[0] == "database"] + [o for o in reversed(owned) if o[0] == "role"])


@pytest.fixture(scope="module")
def task_hub_pg_dsn() -> Iterator[str]:
    if dsn := os.getenv(DSN_ENV):
        yield dsn
    elif admin_url := os.getenv(ADMIN_ENV):
        with provisioned_dsn(admin_url) as dsn:
            yield dsn
    else:
        missing_postgres()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
