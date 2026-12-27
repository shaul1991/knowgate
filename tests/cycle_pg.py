"""실행 원장(038)과 실행 제어(041)까지 적용한 PostgreSQL을 비특권 앱 롤로 쓰는 fixture.

- KNOWGATE_TEST_TASK_HUB_PG_DSN이 있으면 이미 041까지 적용된 데이터베이스로 보고, 스키마와 권한만 확인한다.
- 없으면 hub_pg.provisioned_dsn이 만든 임시 데이터베이스에 038과 041을 차례로 두 번 적용한다.

클러스터 전역 롤을 만들므로 test_live_pg_hardening의 `live` 모듈과 같은 클러스터에서 동시에 실행하지 않는다.
"""

from __future__ import annotations

import os
from collections.abc import Iterator

import hub_pg
import psycopg
import pytest
from psycopg.conninfo import conninfo_to_dict, make_conninfo

LEDGER, CONTROL = "038_task_execution.sql", "041_task_execution_control.sql"
_SHARED = {"tenant_id", "task_key", "node_id", "user_id", "plan_digest", "recorded_at"}
COLUMNS = {
    "task_execution_jira_intents": _SHARED | {
        "hub_lease_id", "request_id", "phase", "fingerprint", "policy_digest", "expected_status", "comment_digest"},
    "task_execution_faults": _SHARED | {"seq", "attempt", "lease_id", "severity", "code"},
}
LEDGER_TABLES = tuple(f"task_execution_{name}" for name in ("nodes", "path_locks", "evidence", "decisions", "effects"))

PRIVILEGES = ["SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"]


def apply_migrations(admin_url: str, dsn: str, *names: str) -> None:
    """dsn이 가리키는 임시 데이터베이스에만 관리자로 접속해 적용한다."""
    with psycopg.connect(make_conninfo(admin_url, dbname=conninfo_to_dict(dsn)["dbname"]), autocommit=True) as admin:
        for name in names:
            admin.execute((hub_pg.MIGRATIONS / name).read_text(encoding="utf-8"))


def schema_problems(dsn: str) -> list[str]:
    """앱 롤이 본 스키마에서 041까지 적용된 PG16과 다른 점. 비어 있어야 쓸 수 있다."""
    problems = []
    with psycopg.connect(dsn, autocommit=True) as conn:
        if conn.info.server_version // 10000 != 16:
            problems.append(f"PostgreSQL {conn.info.server_version // 10000}, not 16")
        if conn.execute("SELECT 1 FROM pg_extension WHERE extname = 'vector'").fetchone() is None:
            problems.append("no vector extension")
        for table in (*LEDGER_TABLES, *COLUMNS):
            row = conn.execute(
                """SELECT relrowsecurity AND relforcerowsecurity AND pg_get_userbyid(relowner) <> current_user,
                       ARRAY(SELECT attname::text FROM pg_attribute WHERE attrelid = c.oid AND attnum > 0 AND NOT attisdropped),
                       ARRAY(SELECT p FROM unnest(%s::text[]) p WHERE has_table_privilege(c.oid, p)),
                       ARRAY(SELECT policyname || ':' || (qual = with_check AND qual LIKE '%%app.tenant_id%%')
                             FROM pg_policies WHERE schemaname = 'public' AND tablename = c.relname)
                   FROM pg_class c WHERE oid = to_regclass(%s)""", (PRIVILEGES, f"public.{table}"),
            ).fetchone()
            if row is None:
                problems.append(f"no table {table}")
            elif not row[0]:
                problems.append(f"{table} needs forced RLS and an owner other than the app role")
            elif table in COLUMNS and (set(row[1]), row[2:]) != (COLUMNS[table], (["SELECT", "INSERT"], [f"{table}_tenant:true"])):
                problems.append(f"{table} has other columns, privileges or policies: {row[1:]}")
    return problems


@pytest.fixture(scope="module")
def cycle_dsn() -> Iterator[str]:
    if given := os.getenv(hub_pg.DSN_ENV):
        hub_pg.require_unprivileged_role(given)
        if problems := schema_problems(given):
            pytest.fail(f"{hub_pg.DSN_ENV} is not a database with {CONTROL} applied: {problems}", pytrace=False)
        yield given
    elif admin_url := os.getenv(hub_pg.ADMIN_ENV):
        with hub_pg.provisioned_dsn(admin_url) as made:
            apply_migrations(admin_url, made, LEDGER, CONTROL, LEDGER, CONTROL)
            assert schema_problems(made) == []
            yield made
    else:
        hub_pg.missing_postgres()
