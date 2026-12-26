"""Task Hub PostgreSQL 테스트가 쓸 데이터베이스와 비특권 앱 롤을 준비한다.

- KNOWGATE_TEST_TASK_HUB_PG_DSN이 있으면 그 DSN을 그대로 쓴다(마이그레이션 적용은 호출한 쪽 책임).
- 없으면 KNOWGATE_LIVE_PG_ADMIN_URL(버려도 되는 PG16 pgvector 클러스터의 superuser URL)에 임시 데이터베이스와
  로그인 롤을 만들고 끝나면 지운다.
- 둘 다 없으면 건너뛰고, KNOWGATE_REQUIRE_TASK_HUB_PG=1이면 실패한다.

다른 live PG 테스트는 클러스터에 knowgate_app 롤이 있으면 전체를 건너뛴다. 그래서 fixture 범위를 모듈로 두고,
여기서 만든 knowgate_app은 모듈이 끝날 때 지운다. 원래 있던 knowgate_app은 건드리지 않는다.
"""

from __future__ import annotations

import os
import secrets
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


@contextmanager
def provisioned_dsn(admin_url: str) -> Iterator[str]:
    suffix = uuid4().hex[:8]
    database, role, password = f"kg_task_hub_{suffix}", f"kg_task_hub_app_{suffix}", secrets.token_urlsafe(18)
    drop_app_role = False
    with psycopg.connect(admin_url, autocommit=True) as admin:
        try:
            drop_app_role = admin.execute("SELECT 1 FROM pg_roles WHERE rolname = 'knowgate_app'").fetchone() is None
            admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(database)))
            with psycopg.connect(make_conninfo(admin_url, dbname=database), autocommit=True) as conn:
                for path in [MIGRATIONS / "001_init.sql", *sorted(MIGRATIONS.glob("*task_hub*.sql"))]:
                    conn.execute(path.read_text(encoding="utf-8"))
                # 정책과 권한은 knowgate_app에 걸려 있다. 그 비밀번호를 바꾸지 않도록 멤버 롤로 접속한다.
                conn.execute(
                    sql.SQL(
                        "CREATE ROLE {} LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE PASSWORD {} IN ROLE knowgate_app"
                    ).format(sql.Identifier(role), sql.Literal(password))
                )
            dsn = make_conninfo(admin_url, dbname=database, user=role, password=password)
            require_unprivileged_role(dsn)
            yield dsn
        finally:
            admin.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(database)))
            admin.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)))
            if drop_app_role:
                admin.execute("DROP ROLE IF EXISTS knowgate_app")


@pytest.fixture(scope="module")
def task_hub_pg_dsn() -> Iterator[str]:
    if dsn := os.getenv(DSN_ENV):
        yield dsn
    elif admin_url := os.getenv(ADMIN_ENV):
        with provisioned_dsn(admin_url) as dsn:
            yield dsn
    else:
        missing_postgres()
