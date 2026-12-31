"""A disposable PostgreSQL database with every migration, for the tests that run self-healing against real tables."""

from __future__ import annotations

import os
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import hub_pg
import psycopg
import pytest
from cycle_pg import apply_migrations
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository


@pytest.fixture(scope="module")
def pg() -> Iterator[SimpleNamespace]:
    """`repo` and `dsn` are of the unprivileged app role, `admin` is a superuser in the same database."""
    admin_url = os.getenv(hub_pg.ADMIN_ENV) or hub_pg.missing_postgres()
    with hub_pg.provisioned_dsn(admin_url) as dsn:
        apply_migrations(admin_url, dsn, *(path.name for path in sorted(hub_pg.MIGRATIONS.glob("*.sql"))))
        admin_dsn = make_conninfo(admin_url, dbname=conninfo_to_dict(dsn)["dbname"])
        with psycopg.connect(admin_dsn, autocommit=True, row_factory=psycopg.rows.dict_row) as admin, \
                PostgresKnowledgeRepository(dsn) as repo:
            yield SimpleNamespace(dsn=dsn, admin_dsn=admin_dsn, admin=admin, repo=repo)


def rows(pg: SimpleNamespace, table: str, tenant: str, order: str) -> list[dict[str, Any]]:
    return pg.admin.execute(f"SELECT * FROM public.{table} WHERE tenant_id = %s ORDER BY {order}", (tenant,)).fetchall()
