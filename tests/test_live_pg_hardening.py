"""실제 PostgreSQL 검증: 마이그레이션 멱등성, Supabase 하드닝, 앱 롤 RLS, 권한 가드, 보관 문서 정리, 풀 컨텍스트 누출.

KNOWGATE_LIVE_PG_ADMIN_URL을 설정했을 때만 실행한다. 값은 버려도 되는 임시 PostgreSQL(pgvector) 클러스터의
superuser URL이어야 한다(운영·개발 DB 금지). 테스트는 임시 DB 2개와 롤(knowgate_app, anon, authenticated,
service_role, BYPASSRLS 확인용 롤과 그 멤버 롤)을 만들고, 끝나면 자기가 만든 DB·롤만 지운다.
클러스터에 knowgate_app 롤이 이미 있으면 그 비밀번호를 바꾸지 않도록 전체를 건너뛴다.

예) docker run --rm -d --name kgtest -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD=<임의값> pgvector/pgvector:pg16
    KNOWGATE_LIVE_PG_ADMIN_URL=postgresql://postgres:<임의값>@127.0.0.1:55432/postgres pytest tests/test_live_pg_hardening.py
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
import json
import os
import secrets
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo
from psycopg.rows import dict_row

from knowgate.adapters.ai.deterministic import DeterministicEmbeddingAdapter
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.cli import main as cli_main
from knowgate.config import Settings
from knowgate.domain.models import (
    DocumentCreateRequest,
    DocumentPatchRequest,
    DocumentStatus,
    KnowledgeTier,
    Principal,
    SearchFilters,
)
from knowgate.services.knowledge_service import KnowledgeService
from knowgate.services.memory_writer import PersonalMemoryWriter, SaveMemoryInput

ADMIN_URL = os.getenv("KNOWGATE_LIVE_PG_ADMIN_URL", "")

pytestmark = pytest.mark.skipif(
    not ADMIN_URL,
    reason="Set KNOWGATE_LIVE_PG_ADMIN_URL (임시 클러스터 superuser URL) to run live PostgreSQL hardening checks",
)

MIGRATIONS = Path(__file__).resolve().parents[1] / "db" / "migrations"
API_ROLES = ("anon", "authenticated", "service_role")
KG_TABLES = ("documents", "document_chunks", "query_traces", "eval_runs")
SUPABASE_SEARCH_PATH = '"$user", public, extensions'
ALL_TABLE_PRIVS = "SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER"


def _admin(dbname: str | None = None) -> psycopg.Connection[dict[str, Any]]:
    info = make_conninfo(ADMIN_URL, dbname=dbname) if dbname else ADMIN_URL
    return psycopg.connect(info, autocommit=True, row_factory=dict_row)


def _apply(conn: psycopg.Connection[Any], name: str) -> None:
    conn.execute((MIGRATIONS / name).read_text(encoding="utf-8"))


def _apply_all_twice(conn: psycopg.Connection[Any]) -> None:
    order = (
        "001_init.sql",
        "002_supabase_hardening.sql",
        "013_task_hub.sql",
        "014_second_brain_search.sql",
        "015_mcp_activity.sql",
        "016_mcp_activity_versions.sql",
        "017_operating_rules.sql",
        "018_operating_rules_tags.sql",
        "019_llm_token_usage.sql",
        "020_orchestration_usage.sql",
        "021_provider_incidents.sql",
        "022_operating_rule_history.sql",
        "023_ai_rule_observations.sql",
        "025_approval_relay.sql",
        "026_weekly_reports.sql",
        "027_approval_inbox.sql",
        "028_approval_mobile_binding.sql",
        "029_weekly_owner_confirmation.sql",
        "030_task_hub_oversight.sql",
        "031_task_hub_lease_id.sql",
        "032_task_hub_create_requests.sql",
        "033_task_hub_completion_record.sql",
        "034_task_hub_retired_leases.sql",
        "035_task_hub_receipt_hardening.sql",
        "036_task_hub_worklog_receipt.sql",
        "037_task_hub_finish_receipt_context.sql",
        "038_task_execution.sql",
        "040_rustsso_console_sessions.sql",
        "041_task_execution_control.sql",
    )
    for name in order + order:
        _apply(conn, name)


@dataclass
class LiveEnv:
    plain_db: str
    supa_db: str
    bypass_role: str
    member_role: str
    app_password: str = field(repr=False)
    bypass_password: str = field(repr=False)
    member_password: str = field(repr=False)
    api_roles_absent_for_plain: bool = False
    app_password_null_after_init: bool | None = None
    supa_anon_select_before_002: bool | None = None

    def admin_url(self, db: str) -> str:
        return make_conninfo(ADMIN_URL, dbname=db)

    def app_url(self, db: str, **extra: str) -> str:
        return make_conninfo(ADMIN_URL, dbname=db, user="knowgate_app", password=self.app_password, **extra)

    def member_url(self, db: str) -> str:
        return make_conninfo(ADMIN_URL, dbname=db, user=self.member_role, password=self.member_password)

    def bypass_url(self, db: str) -> str:
        return make_conninfo(ADMIN_URL, dbname=db, user=self.bypass_role, password=self.bypass_password)

    def db(self, kind: str) -> str:
        return self.plain_db if kind == "plain" else self.supa_db


@pytest.fixture(scope="module")
def live() -> Iterator[LiveEnv]:
    suffix = uuid4().hex[:8]
    env = LiveEnv(
        plain_db=f"kg_live_plain_{suffix}",
        supa_db=f"kg_live_supa_{suffix}",
        bypass_role=f"kg_live_bypass_{suffix}",
        member_role=f"kg_live_member_{suffix}",
        app_password=secrets.token_urlsafe(18),
        bypass_password=secrets.token_urlsafe(18),
        member_password=secrets.token_urlsafe(18),
    )
    created_roles: list[str] = []
    created_dbs: list[str] = []

    with _admin() as c:
        existing = {
            r["rolname"]
            for r in c.execute(
                "SELECT rolname FROM pg_roles WHERE rolname = ANY(%s)", (["knowgate_app", *API_ROLES],)
            ).fetchall()
        }
    if "knowgate_app" in existing:
        pytest.skip("클러스터에 knowgate_app 롤이 이미 있다. 임시 클러스터에서만 실행한다")
    env.api_roles_absent_for_plain = not (existing & set(API_ROLES))

    try:
        with _admin() as c:
            for db in (env.plain_db, env.supa_db):
                c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(db)))
                created_dbs.append(db)

        # 1) 순정 PostgreSQL: Supabase API 롤이 없는 상태에서 001→002를 두 번씩
        with _admin(env.plain_db) as c:
            _apply(c, "001_init.sql")
            created_roles.append("knowgate_app")
            env.app_password_null_after_init = c.execute(
                "SELECT rolpassword IS NULL AS n FROM pg_authid WHERE rolname = 'knowgate_app'"
            ).fetchone()["n"]
            for name in ("002_supabase_hardening.sql", "001_init.sql", "002_supabase_hardening.sql"):
                _apply(c, name)

        # 2) Supabase 흉내: API 롤 + public 기본 권한 + extensions 스키마의 vector
        with _admin() as c:
            for role in API_ROLES:
                if role not in existing:
                    attrs = "NOLOGIN BYPASSRLS" if role == "service_role" else "NOLOGIN"
                    c.execute(sql.SQL("CREATE ROLE {} " + attrs).format(sql.Identifier(role)))
                    created_roles.append(role)
            c.execute(
                sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER BYPASSRLS PASSWORD {}").format(
                    sql.Identifier(env.bypass_role), sql.Literal(env.bypass_password)
                )
            )
            created_roles.append(env.bypass_role)
            # 롤 자체는 NOBYPASSRLS지만 BYPASSRLS 롤의 멤버라 SET ROLE로 권한을 올릴 수 있는 롤
            c.execute(
                sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD {}").format(
                    sql.Identifier(env.member_role), sql.Literal(env.member_password)
                )
            )
            created_roles.append(env.member_role)
            c.execute(sql.SQL("GRANT {} TO {}").format(sql.Identifier(env.bypass_role), sql.Identifier(env.member_role)))

        with _admin(env.supa_db) as c:
            c.execute(
                """
                CREATE SCHEMA IF NOT EXISTS extensions;
                CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA extensions;
                GRANT USAGE ON SCHEMA public TO anon, authenticated, service_role;
                GRANT USAGE ON SCHEMA extensions TO anon, authenticated, service_role;
                ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO anon, authenticated, service_role;
                ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO anon, authenticated, service_role;
                ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON FUNCTIONS TO anon, authenticated, service_role;
                CREATE SEQUENCE public.kg_live_probe_seq;
                """
            )
            c.execute(f"SET search_path = {SUPABASE_SEARCH_PATH}")
            _apply(c, "001_init.sql")
            # 흉내가 실제로 권한을 열어 두었는지(회수 전) 기록
            env.supa_anon_select_before_002 = c.execute(
                "SELECT has_table_privilege('anon', 'public.documents', 'SELECT') AS p"
            ).fetchone()["p"]
            for name in ("002_supabase_hardening.sql", "001_init.sql", "002_supabase_hardening.sql"):
                _apply(c, name)

        # 3) 앱 롤 비밀번호는 마이그레이션 밖에서 비밀값으로 설정
        with _admin() as c:
            c.execute(sql.SQL("ALTER ROLE knowgate_app PASSWORD {}").format(sql.Literal(env.app_password)))

        yield env
    finally:
        with _admin() as c:
            for db in created_dbs:
                c.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(db)))
            for role in reversed(created_roles):
                c.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)))


def _svc(repo: PostgresKnowledgeRepository) -> KnowledgeService:
    return KnowledgeService(
        repo=repo,
        connector=MarkdownFileConnector(),
        embedder=DeterministicEmbeddingAdapter(dim=768),
        freshness=GitHashFreshnessAdapter(),
    )


def _ingest(
    svc: KnowledgeService,
    title: str,
    body: str,
    *,
    workspace: str,
    tier: KnowledgeTier = KnowledgeTier.COMPANY,
    owner: str = "system",
) -> UUID:
    doc, n = svc.ingest_document(
        DocumentCreateRequest(
            title=title,
            content=f"# {title}\n{body}\n\n## 부록\n{body} 추가 설명",
            tier=tier,
            owner_id=owner,
            workspace_id=workspace,
            tenant_id="default",
            source_filename=f"{title}.md",
        )
    )
    assert n >= 1
    return doc.id


def _search(svc: KnowledgeService, user: str, workspace: str, query: str) -> list[Any]:
    principal = Principal(user_id=user, roles=["dev_general"], tenant_id="default", workspace_id=workspace)
    emb = svc.embedder.embed(query)
    return svc.repo.hybrid_search(principal, query, emb, embedding_model=svc.embedder.model_id, top_k=20)


def _chunk_count(admin_url: str, doc_id: UUID) -> int:
    with psycopg.connect(admin_url, row_factory=dict_row) as c:
        return c.execute("SELECT count(*) AS n FROM document_chunks WHERE document_id = %s", (doc_id,)).fetchone()["n"]


# ---------------------------------------------------------------------------
# 6·7. 마이그레이션
# ---------------------------------------------------------------------------


def test_migrations_are_idempotent_and_app_role_is_unprivileged(live: LiveEnv) -> None:
    # 픽스처에서 이미 001→002→001→002를 적용했다. 한 번 더 두 번씩 적용해도 오류가 없어야 한다.
    with _admin(live.plain_db) as c:
        _apply_all_twice(c)
    with _admin(live.supa_db) as c:
        c.execute(f"SET search_path = {SUPABASE_SEARCH_PATH}")
        _apply_all_twice(c)

    with _admin(live.plain_db) as c:
        role = c.execute(
            "SELECT rolcanlogin, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb "
            "FROM pg_roles WHERE rolname = 'knowgate_app'"
        ).fetchone()
        assert role == {
            "rolcanlogin": True,
            "rolsuper": False,
            "rolbypassrls": False,
            "rolcreaterole": False,
            "rolcreatedb": False,
        }
        settings = c.execute(
            "SELECT s.setconfig FROM pg_db_role_setting s JOIN pg_roles r ON r.oid = s.setrole "
            "WHERE r.rolname = 'knowgate_app' AND s.setdatabase = 0"
        ).fetchone()
        assert "search_path=public, extensions" in settings["setconfig"]
        policies = {
            r["polname"]
            for r in c.execute(
                "SELECT polname FROM pg_policy WHERE polrelid = 'public.document_chunks'::regclass"
            ).fetchall()
        }
        assert policies == {"chunk_select_policy", "chunk_write_policy", "chunk_update_policy", "chunk_delete_policy"}
        rls = c.execute(
            "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = 'public.document_chunks'::regclass"
        ).fetchone()
        assert rls == {"relrowsecurity": True, "relforcerowsecurity": True}

    # 001은 비밀번호 없이 앱 롤을 만든다(비밀번호는 별도 비밀값으로 설정)
    assert live.app_password_null_after_init is True


def test_task_hub_receipt_upgrade_revokes_old_grants_and_retires_expired_ids(live: LiveEnv) -> None:
    from knowgate.tasks.store import PostgresTaskStateStore, TaskClaimConflict

    # Migrations up to 031–032 may have recorded IDs and inherited API-role grants.
    lease_id = uuid4()
    tenant, task_key = "task-hub-upgrade-fixture", "FIXTURE-562"
    with _admin(live.supa_db) as c:
        c.execute(f"SET search_path = {SUPABASE_SEARCH_PATH}")
        _apply_all_twice(c)
        c.execute("GRANT ALL ON TABLE public.task_hub_create_requests TO anon, authenticated, service_role")
        c.execute(
            """INSERT INTO public.task_hub_state
               (tenant_id, task_key, claimed_by_device, claimed_by_agent, claimed_by_user, lease_id, lease_until)
               VALUES (%s, %s, 'demo', 'codex', 'tester', %s, clock_timestamp() - interval '1 minute')""",
            (tenant, task_key, lease_id),
        )
        assert c.execute(
            "SELECT lease_ids FROM public.task_hub_state WHERE tenant_id=%s AND task_key=%s", (tenant, task_key),
        ).fetchone()["lease_ids"] == []
        for _ in range(2):
            _apply(c, "035_task_hub_receipt_hardening.sql")
        assert c.execute(
            "SELECT lease_ids FROM public.task_hub_state WHERE tenant_id=%s AND task_key=%s", (tenant, task_key),
        ).fetchone()["lease_ids"] == [lease_id]
        for role in API_ROLES:
            assert not c.execute(
                "SELECT has_table_privilege(%s, 'public.task_hub_create_requests', %s) AS allowed",
                (role, ALL_TABLE_PRIVS),
            ).fetchone()["allowed"]
    with PostgresKnowledgeRepository(live.app_url(live.supa_db), pool_max_size=1) as repo:
        with pytest.raises(TaskClaimConflict, match="Lease ID already used"):
            PostgresTaskStateStore(repo).claim(
                tenant_id=tenant, task_key=task_key, device="demo", agent="codex",
                user_id="tester", lease_minutes=10, lease_id=lease_id,
            )


def test_task_execution_ledger_reapplies_over_rows_and_keeps_api_roles_out(live: LiveEnv) -> None:
    tables = [f"public.task_execution_{name}" for name in ("nodes", "path_locks", "evidence", "decisions", "effects")]
    tenant, lease_id = f"exec-{uuid4().hex[:8]}", uuid4()
    with _admin(live.supa_db) as c:
        c.execute(f"SET search_path = {SUPABASE_SEARCH_PATH}")
        _apply_all_twice(c)
        c.execute(
            "INSERT INTO public.task_execution_nodes (tenant_id, task_key, node_id, repo) VALUES (%s, 'T-1', 'n1', 'r')",
            (tenant,),
        )
        c.execute(
            "INSERT INTO public.task_execution_path_locks VALUES (%s, 'r', 'src/a.py', 'T-1', 'n1', %s)", (tenant, lease_id)
        )
        # An operator or a Supabase default may have granted more than the migration does.
        c.execute(f"GRANT ALL ON TABLE {', '.join(tables)} TO anon, authenticated, service_role, knowgate_app")
        for _ in range(2):
            _apply(c, "038_task_execution.sql")
        for table in tables:
            flags = c.execute(
                "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = %s::regclass", (table,)
            ).fetchone()
            assert flags == {"relrowsecurity": True, "relforcerowsecurity": True}, table
            for role in API_ROLES:
                assert not c.execute(
                    "SELECT has_table_privilege(%s, %s, %s) AS allowed", (role, table, ALL_TABLE_PRIVS)
                ).fetchone()["allowed"], (role, table)
            assert not c.execute(
                "SELECT has_table_privilege('knowgate_app', %s, 'TRUNCATE, REFERENCES, TRIGGER') AS allowed", (table,)
            ).fetchone()["allowed"], table
        assert not c.execute(
            "SELECT has_table_privilege('knowgate_app', 'public.task_execution_evidence', 'UPDATE, DELETE') AS allowed"
        ).fetchone()["allowed"]
        # A blank tenant is refused twice: by a constraint on every table and by every policy.
        with pytest.raises(psycopg.errors.CheckViolation, match="tenant_id"):
            c.execute("INSERT INTO public.task_execution_nodes (tenant_id, task_key, node_id, repo) VALUES ('  ', 'T', 'n', 'r')")
        assert c.execute(
            "SELECT count(*) AS n FROM pg_constraint WHERE conrelid = ANY(%s::regclass[])"
            " AND pg_get_constraintdef(oid) = 'CHECK ((btrim(tenant_id) <> ''''::text))'", (tables,),
        ).fetchone()["n"] == len(tables)
        policies = c.execute(
            "SELECT policyname, coalesce(qual, '') || coalesce(with_check, '') AS text FROM pg_policies"
            " WHERE tablename LIKE 'task\\_execution\\_%'"
        ).fetchall()
        assert len(policies) == 11  # nine here and one on each table of 041
        for policy in policies:
            assert policy["text"].count("NULLIF(current_setting('app.tenant_id'::text, true), ''::text)") >= 2, policy
    with psycopg.connect(live.app_url(live.supa_db), row_factory=dict_row) as app:
        seen = "SELECT count(*) AS n FROM public.task_execution_path_locks"
        assert app.execute(seen).fetchone()["n"] == 0  # app.tenant_id is not set
        app.execute("SELECT set_config('app.tenant_id', %s, false)", (f"{tenant}-other",))
        assert app.execute(seen).fetchone()["n"] == 0
        app.execute("SELECT set_config('app.tenant_id', %s, false)", (tenant,))
        assert app.execute(seen).fetchone()["n"] == 1  # the rows survived both re-applications


def test_console_session_tables_reapply_over_rows_and_keep_api_roles_out(live: LiveEnv) -> None:
    flows, sessions, jtis = tables = [
        f"public.rustsso_{name}" for name in ("oidc_flows", "console_sessions", "backchannel_jtis")
    ]
    tenant = f"console-{uuid4().hex[:8]}"
    with _admin(live.supa_db) as c:
        c.execute(f"SET search_path = {SUPABASE_SEARCH_PATH}")
        _apply_all_twice(c)
        c.execute(
            f"INSERT INTO {jtis} (tenant_id, issuer, jti_hash, expires_at) VALUES (%s, 'i', repeat('0', 64), now())", (tenant,)
        )
        # An operator or a Supabase default may have granted more than the migration does.
        c.execute(f"GRANT ALL ON TABLE {', '.join(tables)} TO PUBLIC, anon, authenticated, service_role, knowgate_app")
        _apply(c, "040_rustsso_console_sessions.sql")
        for table in tables:
            flags = c.execute(
                "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = %s::regclass", (table,)
            ).fetchone()
            assert flags == {"relrowsecurity": True, "relforcerowsecurity": True}, table
            for role in API_ROLES:
                assert not c.execute(
                    "SELECT has_table_privilege(%s, %s, %s) OR has_any_column_privilege(%s, %s, 'SELECT, INSERT, UPDATE') AS allowed",
                    (role, table, ALL_TABLE_PRIVS, role, table),
                ).fetchone()["allowed"], (role, table)
            assert not c.execute(
                "SELECT has_table_privilege('knowgate_app', %s, 'UPDATE, TRUNCATE, REFERENCES, TRIGGER') AS allowed", (table,)
            ).fetchone()["allowed"], table
        for table in (sessions, jtis):
            assert not c.execute("SELECT has_table_privilege('knowgate_app', %s, 'DELETE') AS allowed", (table,)).fetchone()["allowed"]
        assert c.execute("SELECT has_table_privilege('knowgate_app', %s, 'DELETE') AS allowed", (flows,)).fetchone()["allowed"]
    with psycopg.connect(live.app_url(live.supa_db), row_factory=dict_row) as app:
        seen = f"SELECT count(*) AS n FROM {jtis}"
        assert app.execute(seen).fetchone()["n"] == 0  # app.tenant_id is not set
        app.execute("SELECT set_config('app.tenant_id', %s, false)", (f"{tenant}-other",))
        assert app.execute(seen).fetchone()["n"] == 0
        app.execute("SELECT set_config('app.tenant_id', %s, false)", (tenant,))
        assert app.execute(seen).fetchone()["n"] == 1


def test_task_execution_control_keeps_api_roles_out_and_forces_rls_on_the_owner(live: LiveEnv) -> None:
    tables = ["public.task_execution_jira_intents", "public.task_execution_faults"]
    every, tenant, digest = ALL_TABLE_PRIVS.split(", "), f"control-{uuid4().hex[:8]}", "a" * 64

    def privileges(c: psycopg.Connection[dict[str, Any]], role: str, table: str) -> list[str]:
        check = "SELECT has_table_privilege(%s, %s, %s) AS allowed"
        return [name for name in every if c.execute(check, (role, table, name)).fetchone()["allowed"]]

    with _admin(live.supa_db) as c:
        c.execute(f"SET search_path = {SUPABASE_SEARCH_PATH}")
        _apply_all_twice(c)
        with c.transaction(force_rollback=True):  # a first install where new tables are open to the API roles by default
            c.execute(f"DROP TABLE {', '.join(tables)}")
            c.execute("ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO anon, authenticated, service_role")
            c.execute("CREATE TABLE public.kg_live_probe (id int)")
            assert all(privileges(c, role, "public.kg_live_probe") == every for role in API_ROLES)
            _apply(c, "041_task_execution_control.sql")
            assert not any(privileges(c, role, table) for role in API_ROLES for table in tables)
        c.execute(
            "INSERT INTO public.task_execution_nodes (tenant_id, task_key, node_id, repo)"
            " VALUES (%(t)s, 'EXE-1', '@plan', 'r'), (%(t)s, 'EXE-1', 'n1', 'r')", {"t": tenant},
        )
        c.execute(
            "INSERT INTO public.task_execution_jira_intents VALUES (%s, 'EXE-1', '@plan', %s, 'u', %s, 'move', %s, %s, %s, 's')",
            (tenant, uuid4(), uuid4(), digest, digest, digest),
        )
        c.execute(
            "INSERT INTO public.task_execution_faults VALUES (%s, 'EXE-1', 'n1', 1, 1, %s, 'u', %s, 'P0', 'scope')",
            (tenant, uuid4(), digest),
        )
        c.execute(f"GRANT ALL ON TABLE {', '.join(tables)} TO PUBLIC, anon, authenticated, service_role, knowgate_app")
        for _ in range(2):
            _apply(c, "041_task_execution_control.sql")
        for table in tables:
            assert not any(privileges(c, role, table) for role in API_ROLES), table
            assert privileges(c, "knowgate_app", table) == ["SELECT", "INSERT"], table
            forced = "SELECT relrowsecurity AND relforcerowsecurity AS yes FROM pg_class WHERE oid = %s::regclass"
            assert c.execute(forced, (table,)).fetchone()["yes"], table
            with c.transaction(force_rollback=True):  # FORCE holds the table owner to the policies too
                c.execute("CREATE ROLE kg_control_owner NOSUPERUSER NOBYPASSRLS")
                c.execute(f"ALTER TABLE {table} OWNER TO kg_control_owner")
                assert c.execute(f"SELECT count(*) AS n FROM {table}").fetchone()["n"] >= 1
                c.execute("SET LOCAL ROLE kg_control_owner")
                assert c.execute(f"SELECT count(*) AS n FROM {table}").fetchone()["n"] == 0


def test_task_hub_backfill_rejects_partial_owner_visibility(live: LiveEnv) -> None:
    lease_id = uuid4()
    with _admin(live.plain_db) as c, c.transaction(force_rollback=True):
        _apply_all_twice(c)
        c.execute("CREATE ROLE task_fixture_owner NOSUPERUSER NOBYPASSRLS")
        c.execute("ALTER TABLE public.task_hub_state OWNER TO task_fixture_owner")
        c.execute("ALTER TABLE public.task_hub_create_requests OWNER TO task_fixture_owner")
        c.execute(
            """CREATE POLICY partial_owner ON public.task_hub_state TO task_fixture_owner
               USING (tenant_id = 'visible') WITH CHECK (tenant_id = 'visible')"""
        )
        for tenant in ("visible", "hidden"):
            c.execute(
                """INSERT INTO public.task_hub_state (tenant_id, task_key, lease_id, lease_until)
                   VALUES (%s, 'FIXTURE-519', %s, now() - interval '1 minute')""",
                (tenant, lease_id),
            )
        with c.transaction():
            c.execute("SET LOCAL ROLE task_fixture_owner")
            _apply(c, "035_task_hub_receipt_hardening.sql")
            c.execute("RESET ROLE")
        before = c.execute(
            "SELECT tenant_id, cardinality(lease_ids) AS n FROM public.task_hub_state "
            "WHERE task_key = 'FIXTURE-519' ORDER BY tenant_id",
        ).fetchall()
        assert before == [{"tenant_id": "hidden", "n": 0}, {"tenant_id": "visible", "n": 1}]
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="requires unfiltered access"):
            with c.transaction():
                c.execute("SET LOCAL ROLE task_fixture_owner")
                assert c.execute("SELECT count(*) AS n FROM public.task_hub_state WHERE task_key = 'FIXTURE-519'").fetchone()["n"] == 1
                _apply(c, "036_task_hub_worklog_receipt.sql")
        for _ in range(2):
            _apply(c, "036_task_hub_worklog_receipt.sql")
        rows = c.execute(
            "SELECT lease_ids FROM public.task_hub_state WHERE task_key = 'FIXTURE-519'",
        ).fetchall()
        assert rows == [{"lease_ids": [lease_id]}] * 2


def test_002_runs_on_plain_postgres_without_supabase_roles(live: LiveEnv) -> None:
    if not live.api_roles_absent_for_plain:
        pytest.skip("클러스터에 Supabase API 롤이 이미 있어 '롤 없음' 경우를 확인할 수 없다")
    # 픽스처 1단계에서 API 롤·extensions 스키마 없이 002를 두 번 적용했고 오류가 없었다.
    with _admin(live.plain_db) as c:
        assert c.execute("SELECT count(*) AS n FROM pg_namespace WHERE nspname = 'extensions'").fetchone()["n"] == 0
        ext_schema = c.execute(
            "SELECT n.nspname FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace "
            "WHERE e.extname = 'vector'"
        ).fetchone()["nspname"]
        assert ext_schema == "public"


def test_supabase_api_roles_lose_access_to_knowgate_tables(live: LiveEnv) -> None:
    assert live.supa_anon_select_before_002 is True  # 흉내 환경이 회수 전에는 권한을 열어 두었다

    with _admin(live.supa_db) as c:
        for role in API_ROLES:
            for table in KG_TABLES:
                has = c.execute(
                    "SELECT has_table_privilege(%s, %s, %s) AS p", (role, f"public.{table}", ALL_TABLE_PRIVS)
                ).fetchone()["p"]
                assert has is False, f"{role} still has privileges on {table}"
            seq = c.execute(
                "SELECT has_sequence_privilege(%s, 'public.kg_live_probe_seq', 'USAGE, SELECT, UPDATE') AS p",
                (role,),
            ).fetchone()["p"]
            assert seq is False, f"{role} still has privileges on public sequences"

        # 실제 조회도 거부된다(anon은 공개 키, service_role은 BYPASSRLS)
        for role, table in (("anon", "documents"), ("authenticated", "documents"), ("service_role", "document_chunks")):
            c.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(role)))
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                c.execute(sql.SQL("SELECT 1 FROM {} LIMIT 1").format(sql.Identifier(table)))
            c.execute("RESET ROLE")

        # 이후 마이그레이션 실행 롤이 만드는 테이블에도 기본 권한이 붙지 않는다
        c.execute("CREATE TABLE public.kg_live_after_002 (id int)")
        try:
            for role in API_ROLES:
                has = c.execute(
                    "SELECT has_table_privilege(%s, 'public.kg_live_after_002', %s) AS p", (role, ALL_TABLE_PRIVS)
                ).fetchone()["p"]
                assert has is False
        finally:
            c.execute("DROP TABLE public.kg_live_after_002")

        # vector는 extensions 스키마에 있고, 앱 롤은 그 스키마를 쓸 수 있다
        ext_schema = c.execute(
            "SELECT n.nspname FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace "
            "WHERE e.extname = 'vector'"
        ).fetchone()["nspname"]
        assert ext_schema == "extensions"
        assert c.execute("SELECT has_schema_privilege('knowgate_app', 'extensions', 'USAGE') AS p").fetchone()["p"]


# ---------------------------------------------------------------------------
# 앱 롤로 접속했을 때 RLS가 여전히 동작
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["plain", "supa"])
def test_app_role_rls_blocks_other_users_personal_documents(live: LiveEnv, kind: str) -> None:
    ws = f"ws-rls-{uuid4().hex[:8]}"
    with PostgresKnowledgeRepository(live.app_url(live.db(kind)), pool_max_size=2) as repo:
        svc = _svc(repo)
        alice_doc = _ingest(svc, "alice-memo", "ZEBRAALPHA 앨리스 개인 메모", workspace=ws,
                            tier=KnowledgeTier.PERSONAL, owner="alice")
        bob_doc = _ingest(svc, "bob-memo", "ZEBRAALPHA 밥 개인 메모", workspace=ws,
                          tier=KnowledgeTier.PERSONAL, owner="bob")
        company_doc = _ingest(svc, "company", "ZEBRAALPHA 전사 공지", workspace=ws)

        bob_hits = {h.document.id for h in _search(svc, "bob", ws, "ZEBRAALPHA 개인 메모")}
        assert alice_doc not in bob_hits
        assert {bob_doc, company_doc} <= bob_hits

        alice_hits = {h.document.id for h in _search(svc, "alice", ws, "ZEBRAALPHA 개인 메모")}
        assert alice_doc in alice_hits
        assert bob_doc not in alice_hits


# ---------------------------------------------------------------------------
# 1. 풀 재사용 시 RLS 컨텍스트 누출 없음
# ---------------------------------------------------------------------------


def test_pool_reuse_does_not_leak_rls_context(live: LiveEnv) -> None:
    ws = f"ws-pool-{uuid4().hex[:8]}"
    with PostgresKnowledgeRepository(live.app_url(live.plain_db), pool_max_size=1) as repo:
        svc = _svc(repo)
        alice_doc = _ingest(svc, "alice-secret", "QUOKKA 앨리스 전용", workspace=ws,
                            tier=KnowledgeTier.PERSONAL, owner="alice")

        with repo._connect() as conn:  # noqa: SLF001
            pid_before = conn.execute("SELECT pg_backend_pid() AS pid").fetchone()["pid"]

        assert alice_doc in {h.document.id for h in _search(svc, "alice", ws, "QUOKKA 전용")}

        with repo._connect() as conn:  # noqa: SLF001 - 같은 물리 연결을 다시 빌린다(max_size=1)
            assert conn.execute("SELECT pg_backend_pid() AS pid").fetchone()["pid"] == pid_before
            leaked = conn.execute(
                "SELECT current_setting('app.tenant_id', true) AS tenant_id, "
                "current_setting('app.workspace_id', true) AS workspace_id, "
                "current_setting('app.user_id', true) AS user_id, "
                "current_setting('app.user_roles', true) AS user_roles, "
                "current_setting('app.request_context', true) AS request_context, "
                "current_setting('app.admin_sync', true) AS admin_sync"
            ).fetchone()
            assert all(v in (None, "") for v in leaked.values()), leaked

            # 워크스페이스만 지정하고 사용자는 지정하지 않으면 alice 개인 청크가 보이면 안 된다
            conn.execute("SELECT set_config('app.workspace_id', %s, true)", (ws,))
            visible = conn.execute(
                "SELECT count(*) AS n FROM document_chunks WHERE document_id = %s", (alice_doc,)
            ).fetchone()["n"]
            assert visible == 0
            # 대조: 같은 트랜잭션에서 alice로 지정하면 보인다(위 0이 우연이 아님)
            conn.execute("SELECT set_config('app.user_id', 'alice', true)")
            assert conn.execute(
                "SELECT count(*) AS n FROM document_chunks WHERE document_id = %s", (alice_doc,)
            ).fetchone()["n"] > 0

        # purge(admin_sync=on) 뒤에도 관리자 플래그가 다음 사용자에게 새지 않는다
        repo.purge_archived_documents("default", ws, dry_run=True)
        repo.purge_archived_documents("default", ws)
        with repo._connect() as conn:  # noqa: SLF001
            assert conn.execute("SELECT pg_backend_pid() AS pid").fetchone()["pid"] == pid_before
            assert conn.execute("SELECT current_setting('app.admin_sync', true) AS v").fetchone()["v"] in (None, "")

        bob_hits = {h.document.id for h in _search(svc, "bob", ws, "QUOKKA 전용")}
        assert alice_doc not in bob_hits


# ---------------------------------------------------------------------------
# 4. 권한 가드
# ---------------------------------------------------------------------------


def test_privileged_role_guard_rejects_superuser_and_bypassrls(live: LiveEnv) -> None:
    with pytest.raises(RuntimeError, match=r"SUPERUSER"):
        PostgresKnowledgeRepository(live.admin_url(live.plain_db)).open()
    with pytest.raises(RuntimeError, match=r"BYPASSRLS"):
        PostgresKnowledgeRepository(live.bypass_url(live.plain_db)).open()
    # 첫 사용(open을 부르지 않은 경우)에도 가드가 먼저 실행된다
    with pytest.raises(RuntimeError, match=r"SUPERUSER"):
        PostgresKnowledgeRepository(live.admin_url(live.plain_db)).list_documents("default", "x")
    # superuser 접속에 연결 옵션으로 SET ROLE을 걸어도 세션 롤로 거부된다
    with pytest.raises(RuntimeError, match=r"SUPERUSER"):
        PostgresKnowledgeRepository(make_conninfo(live.admin_url(live.plain_db), options="-c role=knowgate_app")).open()
    # 자신은 NOBYPASSRLS여도 BYPASSRLS 롤의 멤버면 거부된다(SET ROLE로 권한 상승 가능)
    with pytest.raises(RuntimeError, match=r"멤버") as excinfo:
        PostgresKnowledgeRepository(live.member_url(live.plain_db)).open()
    assert f"{live.bypass_role}(BYPASSRLS)" in str(excinfo.value)

    # 관리 도구용 명시 허용
    admin_repo = PostgresKnowledgeRepository(live.admin_url(live.plain_db), allow_privileged_role=True)
    admin_repo.open()
    admin_repo.close()
    with PostgresKnowledgeRepository(live.app_url(live.plain_db)) as repo:
        repo.list_documents("default", "x")

    # CLI도 superuser URL이면 실행을 거부한다
    cfg = Settings(
        _env_file=None,
        knowgate_storage_backend="postgres",
        knowgate_database_url=live.admin_url(live.plain_db),
        knowgate_embed_provider="deterministic",
        knowgate_chat_provider="deterministic",
    )
    assert cli_main(["status", "--json"], settings=cfg) == 2


def test_server_http_startup_refuses_privileged_role(live: LiveEnv) -> None:
    """server 모드 HTTP 기동은 요청을 받기 전에 접속 롤을 확인하고, 특권 롤이면 기동을 거부한다."""
    from fastapi.testclient import TestClient

    from knowgate.adapters.storage.postgres_repo import PrivilegedDatabaseRoleError
    from knowgate.api.app import create_app

    def _cfg(url: str) -> Settings:
        token = secrets.token_urlsafe(32)
        return Settings(
            _env_file=None,
            knowgate_deployment="server",
            knowgate_auth_mode="token",
            knowgate_api_tokens=json.dumps({token: {"user_id": "alice", "roles": [], "tenant_id": "default"}}),
            knowgate_storage_backend="postgres",
            knowgate_database_url=url,
            knowgate_embed_provider="deterministic",
            knowgate_chat_provider="deterministic",
            knowgate_auto_seed=False,
            gemini_api_key="",
            jev_api_key="",
            typesafe_api_key="",
        )

    # BYPASSRLS 롤 자체, BYPASSRLS 롤의 멤버 모두 기동 단계에서 거부된다(첫 요청까지 미루지 않는다)
    for url, needle in ((live.bypass_url(live.plain_db), "BYPASSRLS"), (live.member_url(live.plain_db), "멤버")):
        app = create_app(_cfg(url))
        with pytest.raises(PrivilegedDatabaseRoleError, match=needle):
            with TestClient(app):
                pass

    # 앱 롤이면 정상 기동하고 요청을 받는다
    app = create_app(_cfg(live.app_url(live.plain_db)))
    try:
        with TestClient(app) as client:
            assert client.get("/health").status_code == 200
    finally:
        app.state.repo.close()


def _backend_count(app_name: str, expected: int, timeout: float = 3.0) -> int:
    """application_name이 같은 서버 연결 수를 센다(연결 종료가 반영될 때까지 잠시 기다린다)."""
    deadline = time.monotonic() + timeout
    while True:
        with _admin() as c:
            n = c.execute(
                "SELECT count(*) AS n FROM pg_stat_activity WHERE application_name = %s", (app_name,)
            ).fetchone()["n"]
        if n == expected or time.monotonic() >= deadline:
            return n
        time.sleep(0.05)


def test_repository_connects_lazily_and_leaves_no_probe_connection(live: LiveEnv) -> None:
    app_name = f"kg_live_lazy_{uuid4().hex[:8]}"
    repo = PostgresKnowledgeRepository(live.app_url(live.plain_db, application_name=app_name), pool_max_size=3)
    try:
        assert _backend_count(app_name, 0) == 0  # 생성만으로는 접속하지 않는다
        repo.list_documents("default", "x")  # 첫 사용 때 가드 확인 후 풀을 연다
        assert _backend_count(app_name, 1) == 1  # 확인용 단일 연결은 닫히고 풀 최소 연결 1개만 남는다
    finally:
        repo.close()
    assert _backend_count(app_name, 0) == 0


def test_connection_failure_is_fast_and_hides_password(live: LiveEnv, capsys: pytest.CaptureFixture[str]) -> None:
    wrong = secrets.token_urlsafe(18)
    url = make_conninfo(ADMIN_URL, dbname=live.plain_db, user="knowgate_app", password=wrong)
    started = time.monotonic()
    with pytest.raises(RuntimeError) as excinfo:
        PostgresKnowledgeRepository(url).open()
    assert time.monotonic() - started < 5.0  # 풀 대기 시간(10초)을 기다리지 않는다
    assert "password authentication failed" in str(excinfo.value)
    assert wrong not in str(excinfo.value)

    cfg = Settings(
        _env_file=None,
        knowgate_storage_backend="postgres",
        knowgate_database_url=url,
        knowgate_embed_provider="deterministic",
        knowgate_chat_provider="deterministic",
    )
    assert cli_main(["status"], settings=cfg) == 2
    err = capsys.readouterr().err
    assert err.startswith("ERROR: ") and "password authentication failed" in err
    assert wrong not in err


# ---------------------------------------------------------------------------
# 5. 보관 문서 정리
# ---------------------------------------------------------------------------


def test_purge_removes_only_archived_documents(live: LiveEnv, capsys: pytest.CaptureFixture[str]) -> None:
    ws = f"ws-purge-{uuid4().hex[:8]}"
    admin = live.admin_url(live.plain_db)
    with PostgresKnowledgeRepository(live.app_url(live.plain_db)) as repo:
        svc = _svc(repo)
        active = _ingest(svc, "active", "유지 문서", workspace=ws)
        deprecated = _ingest(svc, "deprecated", "폐기 예정 문서", workspace=ws)
        archived = _ingest(svc, "archived", "보관 문서", workspace=ws)
        svc.patch_document(deprecated, DocumentPatchRequest(status=DocumentStatus.DEPRECATED))
        svc.patch_document(archived, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
        n_archived = _chunk_count(admin, archived)
        assert n_archived > 0

        assert repo.purge_archived_documents("default", ws, dry_run=True) == {"documents": 1, "chunks": n_archived}
        assert _chunk_count(admin, archived) == n_archived
        assert repo.get_document(archived) is not None

        # 방금 보관한 문서는 7일 기준에 걸리지 않는다
        assert repo.purge_archived_documents("default", ws, older_than_days=7) == {"documents": 0, "chunks": 0}

        with psycopg.connect(admin) as c:
            c.execute("UPDATE documents SET updated_at = now() - interval '10 days' WHERE id = %s", (archived,))

        assert repo.purge_archived_documents("default", ws, older_than_days=7) == {
            "documents": 1,
            "chunks": n_archived,
        }
        assert repo.get_document(archived) is None
        assert _chunk_count(admin, archived) == 0
        for doc_id in (active, deprecated):
            assert repo.get_document(doc_id) is not None
            assert _chunk_count(admin, doc_id) > 0

        # CLI 경로(앱 롤 URL)로도 동일하게 동작
        svc.patch_document(deprecated, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
        n_dep = _chunk_count(admin, deprecated)

    cfg = Settings(
        _env_file=None,
        knowgate_storage_backend="postgres",
        knowgate_database_url=live.app_url(live.plain_db),
        knowgate_embed_provider="deterministic",
        knowgate_chat_provider="deterministic",
        knowgate_default_tenant="default",
        knowgate_default_workspace=ws,
    )
    assert cli_main(["purge-archived", "--dry-run", "--json"], settings=cfg) == 0
    assert json.loads(capsys.readouterr().out)["chunks"] == n_dep
    # 기간이 없으면 지우지 않는다
    assert cli_main(["purge-archived", "--json"], settings=cfg) == 2
    assert "--older-than-days" in capsys.readouterr().err
    assert _chunk_count(admin, deprecated) == n_dep
    assert cli_main(["purge-archived", "--all-ages", "--yes", "--json"], settings=cfg) == 0
    out = json.loads(capsys.readouterr().out)
    assert (out["documents"], out["chunks"], out["dry_run"]) == (1, n_dep, False)
    assert _chunk_count(admin, deprecated) == 0
    assert _chunk_count(admin, active) > 0


def _live_cfg(live: LiveEnv, ws: str, tenant: str = "default") -> Settings:
    return Settings(
        _env_file=None,
        knowgate_storage_backend="postgres",
        knowgate_database_url=live.app_url(live.plain_db),
        knowgate_embed_provider="deterministic",
        knowgate_chat_provider="deterministic",
        knowgate_default_tenant=tenant,
        knowgate_default_workspace=ws,
        knowgate_default_user="alice",
    )


def test_live_sync_guards_and_batch_restore(
    live: LiveEnv, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ws = f"ws-guard-{uuid4().hex[:8]}"
    cfg = _live_cfg(live, ws)
    vault = tmp_path / "vault"
    vault.mkdir()
    for i in range(20):
        (vault / f"note{i:02}.md").write_text(f"# 노트 {i}\n대량보관 시험 본문 {i}\n", encoding="utf-8")
    sync = ["sync", str(vault), "--prune", "--json"]
    assert cli_main(sync, settings=cfg) == 0
    capsys.readouterr()

    def statuses() -> dict[str, int]:
        with _admin(live.plain_db) as c:
            rows = c.execute(
                "SELECT status, count(*) AS n FROM documents WHERE workspace_id = %s GROUP BY status", (ws,)
            ).fetchall()
        return {r["status"]: r["n"] for r in rows}

    def hits(query: str) -> set[str]:
        with PostgresKnowledgeRepository(live.app_url(live.plain_db), pool_max_size=1) as repo:
            embedder = DeterministicEmbeddingAdapter()
            found = repo.hybrid_search(
                Principal(user_id="alice", roles=[], workspace_id=ws),
                query,
                embedder.embed(query),
                embedding_model=embedder.model_id,
                top_k=50,
            )
        return {h.document.source_filename for h in found}

    # 머리말이 깨진 파일: 이전본이 검색에 남고 실패로 알린다
    originals = {p: p.read_text(encoding="utf-8") for p in vault.iterdir()}
    (vault / "note03.md").write_text("---\ntags: [unclosed\n---\n# 깨짐\n본문\n", encoding="utf-8")
    assert cli_main(sync, settings=cfg) == 1
    captured = capsys.readouterr()
    assert "note03.md" in captured.err
    assert json.loads(captured.out)["archived"] == 0
    assert "note03.md" in hits("노트 3")

    # 빈 폴더: 보관 0건에 실패
    for p in originals:
        p.unlink()
    assert cli_main(sync, settings=cfg) == 2
    assert "하나도 없는데" in capsys.readouterr().err
    assert statuses() == {"active": 20}

    # 직접 확인한 정리는 한 번만 넘긴다. 그 뒤 명령 한 번으로 20건이 모두 돌아온다
    since = datetime.now(timezone.utc) - timedelta(minutes=1)
    assert cli_main([*sync, "--allow-mass-archive"], settings=cfg) == 0
    assert json.loads(capsys.readouterr().out)["archived"] == 20
    assert statuses() == {"archived": 20}
    assert hits("대량보관 시험 본문") == set()

    restore = ["restore-archived", str(vault), "--since", since.isoformat(), "--json"]
    assert cli_main(restore, settings=cfg) == 0
    assert json.loads(capsys.readouterr().out)["restored"] == 20
    assert statuses() == {"archived": 20}  # 미리 보기는 바꾸지 않는다
    assert cli_main([*restore, "--apply"], settings=cfg) == 0
    assert json.loads(capsys.readouterr().out)["restored"] == 20
    assert statuses() == {"active": 20}
    assert hits("대량보관 시험 본문")

    # 원본도 복구하면 다시 임베딩하지 않는다
    for p, text in originals.items():
        p.write_text(text, encoding="utf-8")
    assert cli_main(sync, settings=cfg) == 0
    assert json.loads(capsys.readouterr().out)["unchanged"] == 20


def test_live_restore_skips_active_and_changed_rows(live: LiveEnv) -> None:
    ws = f"ws-restore-{uuid4().hex[:8]}"
    with PostgresKnowledgeRepository(live.app_url(live.plain_db), pool_max_size=1) as repo:
        svc = _svc(repo)
        archived = _ingest(svc, "same", "이전", workspace=ws)
        svc.patch_document(archived, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
        current = _ingest(svc, "same", "현재", workspace=ws)
        assert repo.get_document(archived).source_filename == repo.get_document(current).source_filename
        assert repo.restore_archived_documents("default", ws, [archived]) == []
        svc.patch_document(current, DocumentPatchRequest(status=DocumentStatus.DEPRECATED))
        assert repo.restore_archived_documents("default", "other-ws", [archived]) == []
        assert repo.restore_archived_documents("other", ws, [archived]) == []
        assert repo.document_embedding_models([archived]) == {archived: {DeterministicEmbeddingAdapter().model_id}}
        assert repo.restore_archived_documents("default", ws, [archived, current]) == [archived]
        assert repo.get_document(current).status == DocumentStatus.DEPRECATED


def test_live_purge_obeys_rule_and_lookup_failure(live: LiveEnv, capsys: pytest.CaptureFixture[str]) -> None:
    from knowgate.status.rules import PostgresOperatingRulesStore

    ws = f"ws-rule-{uuid4().hex[:8]}"
    tenant = f"t-rule-{uuid4().hex[:8]}"
    cfg = _live_cfg(live, ws, tenant)
    purge = ["purge-archived", "--older-than-days", "7", "--json"]
    check = ["rule-check", "ops-archive-purge", "--json"]

    with PostgresKnowledgeRepository(live.app_url(live.plain_db), pool_max_size=1) as repo:
        svc = _svc(repo)

        def stale() -> UUID:
            doc, _ = svc.ingest_document(
                DocumentCreateRequest(
                    title="old", content="# old\n본문", tier=KnowledgeTier.COMPANY, owner_id="alice",
                    source_filename="old.md", tenant_id=tenant, workspace_id=ws,
                )
            )
            svc.patch_document(doc.id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
            with _admin(live.plain_db) as c:
                c.execute("UPDATE documents SET updated_at = now() - interval '10 days' WHERE id = %s", (doc.id,))
            return doc.id

        # 미등록: 기간만 확인하고 지운다
        gone = stale()
        assert cli_main(check, settings=cfg) == 0
        assert json.loads(capsys.readouterr().out)["state"] == "unregistered"
        assert cli_main(purge, settings=cfg) == 0
        out = json.loads(capsys.readouterr().out)
        assert (out["documents"], out["workspace_id"], out["rule_state"]) == (1, ws, "unregistered")
        assert repo.get_document(gone) is None

        # 꺼짐: 지우지 않는다
        kept = stale()
        rules = PostgresOperatingRulesStore(repo)
        rule = rules.create_rule(tenant_id=tenant, rule_key="ops-archive-purge", title="정리", enabled=False)
        assert cli_main(check, settings=cfg) == 1
        capsys.readouterr()
        assert cli_main(purge, settings=cfg) == 1
        out = json.loads(capsys.readouterr().out)
        assert (out["documents"], out["rule_state"]) == (0, "disabled")
        assert cli_main(["purge-archived", "--all-ages", "--yes"], settings=cfg) == 1
        capsys.readouterr()
        assert repo.get_document(kept) is not None

        # 조회 실패: 켜짐(0)도 꺼짐(1)도 아닌 2로 답하고 지우지 않는다
        rules.update_rule(tenant_id=tenant, rule_id=rule.id, enabled=True)
        with _admin(live.plain_db) as c:
            c.execute("REVOKE SELECT ON public.operating_rules FROM knowgate_app")
            try:
                assert cli_main(check, settings=cfg) == 2
                assert cli_main(purge, settings=cfg) == 2
                assert "지우지 않았습니다" in capsys.readouterr().err
                assert cli_main([*purge, "--dry-run"], settings=cfg) == 0
                assert json.loads(capsys.readouterr().out)["rule_state"] == "unknown"
            finally:
                c.execute("GRANT SELECT ON public.operating_rules TO knowgate_app")
        assert repo.get_document(kept) is not None

        # 켜짐
        assert cli_main(check, settings=cfg) == 0
        capsys.readouterr()
        assert cli_main(purge, settings=cfg) == 0
        assert json.loads(capsys.readouterr().out)["documents"] == 1
        assert repo.get_document(kept) is None


# ---------------------------------------------------------------------------
# 6. 014_second_brain_search: pg_trgm, 태그/기간 필터, 다중 워크스페이스 RLS, 무손실 append
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("db_kind", ["plain", "supa"])
def test_second_brain_live_pg_search_rls_and_lossless_append(live: LiveEnv, db_kind: str) -> None:
    db = live.plain_db if db_kind == "plain" else live.supa_db
    ws_main = f"sb-main-{uuid4().hex[:6]}"
    ws_fam = f"sb-fam-{uuid4().hex[:6]}"
    with PostgresKnowledgeRepository(live.app_url(db), pool_max_size=1) as repo:
        svc = _svc(repo)
        embedder = DeterministicEmbeddingAdapter()
        svc.ingest_document(
            DocumentCreateRequest(
                title="세컨드 브레인 검색",
                content="PostgreSQL pg_trgm 하이브리드 검색 엔진 구축",
                tier=KnowledgeTier.PERSONAL,
                owner_id="shaul",
                tags=["Career", "Postgres"],
                effective_date=date(2026, 12, 15),
                workspace_id=ws_main,
                tenant_id="personal",
                source_filename="career.md",
            )
        )
        svc.ingest_document(
            DocumentCreateRequest(
                title="바다 해열제 기록",
                content="바다 체온 38.5도 맥시부펜 복용",
                tier=KnowledgeTier.PERSONAL,
                owner_id="shaul",
                tags=["family", "health"],
                effective_date=date(2026, 12, 6),
                workspace_id=ws_fam,
                tenant_id="personal",
                source_filename="med.md",
            )
        )

        owner = Principal(user_id="shaul", roles=["owner"], tenant_id="personal", workspace_id=ws_main)
        intruder = Principal(user_id="intruder", roles=["owner"], tenant_id="personal", workspace_id=ws_main)

        # 1) 다중 워크스페이스 + 한국어 복합어 trigram 검색
        multi = repo.hybrid_search(
            owner,
            "세컨드브레인",
            embedder.embed("세컨드브레인"),
            filters=SearchFilters(workspaces=[ws_main, ws_fam]),
        )
        assert any(h.document.workspace_id == ws_main and h.trigram_score > 0 for h in multi)

        # 2) 다중 워크스페이스 조회 직후 단일 연결 풀 재사용 시 app.workspace_ids가 누출되지 않는다
        single = repo.hybrid_search(owner, "맥시부펜", embedder.embed("맥시부펜"))
        assert all(h.document.workspace_id == ws_main for h in single)

        # 3) 태그(대소문자 무관 정규화) + 기간 필터
        filtered_upper = repo.hybrid_search(
            owner,
            "검색",
            embedder.embed("검색"),
            filters=SearchFilters(workspaces=[ws_main, ws_fam], tags=["Career"]),
        )
        assert len(filtered_upper) == 1 and filtered_upper[0].document.workspace_id == ws_main

        filtered = repo.hybrid_search(
            owner,
            "복용",
            embedder.embed("복용"),
            filters=SearchFilters(
                workspaces=[ws_main, ws_fam],
                tags=["family"],
                date_from=date(2026, 12, 1),
                date_to=date(2026, 12, 10),
            ),
        )
        assert len(filtered) == 1 and filtered[0].document.workspace_id == ws_fam

        # 4) 타 사용자 RLS 차단
        assert (
            repo.hybrid_search(
                intruder,
                "세컨드브레인",
                embedder.embed("세컨드브레인"),
                filters=SearchFilters(workspaces=[ws_main, ws_fam]),
            )
            == []
        )

        # 5) raw_content 무손실 append 검증
        writer = PersonalMemoryWriter(svc, allowed_tenant="personal", allowed_workspaces=[ws_main, ws_fam])
        writer.save_memory(
            owner,
            SaveMemoryInput(
                title="가족 일지",
                content="### 아침\n해열제 5ml",
                workspace_id=ws_fam,
                memory_type="event_log",
                mode="append",
                memory_key="fam-log",
                effective_date="2026-12-14",
                source_agent="muse",
            ),
        )
        writer.save_memory(
            owner,
            SaveMemoryInput(
                title="가족 일지",
                content="정상 회복",
                workspace_id=ws_fam,
                memory_type="event_log",
                mode="append",
                memory_key="fam-log",
                effective_date="2026-12-15",
                source_agent="claude",
            ),
        )
        active = [
            d
            for d in svc.list_documents("personal", ws_fam)
            if d.source_type == "mcp_memory" and d.status == DocumentStatus.ACTIVE
        ]
        assert len(active) == 1
        assert "## 2026-12-14 (muse)" in (active[0].raw_content or "")
        assert "### 아침" in (active[0].raw_content or "")
        assert "## 2026-12-15 (claude)" in (active[0].raw_content or "")

    # 6) 다중 스레드 동시 append 시 pg_advisory_xact_lock으로 유실 0건 보장
    ws_conc = f"sb-conc-{uuid4().hex[:6]}"
    with PostgresKnowledgeRepository(live.app_url(db), pool_max_size=6) as conc_repo:
        conc_svc = _svc(conc_repo)
        conc_writer = PersonalMemoryWriter(conc_svc, allowed_tenant="personal", allowed_workspaces=[ws_conc])
        owner_conc = Principal(user_id="shaul", roles=["owner"], tenant_id="personal", workspace_id=ws_conc)

        def _ap(tag: str) -> bool:
            return bool(
                conc_writer.save_memory(
                    owner_conc,
                    SaveMemoryInput(
                        title="동시 로그",
                        content=f"ENTRY-{tag}.",
                        workspace_id=ws_conc,
                        memory_type="event_log",
                        mode="append",
                        memory_key="conc-k",
                        effective_date="2026-12-15",
                    ),
                )["saved"]
            )

        assert _ap("base") is True
        with ThreadPoolExecutor(max_workers=6) as ex:
            assert all(ex.map(_ap, [str(i) for i in range(6)]))
        assert _ap("final") is True

        active_conc = [
            d for d in conc_svc.list_documents("personal", ws_conc) if d.status == DocumentStatus.ACTIVE
        ]
        assert len(active_conc) == 1
        body = active_conc[0].raw_content or ""
        for k in ["base", "0", "1", "2", "3", "4", "5", "final"]:
            assert f"ENTRY-{k}." in body


def test_status_service_postgres_check(live: LiveEnv) -> None:
    """실제 PG16(knowgate_app 비슈퍼유저 + Forced RLS)에서 StatusService._check_database()가 정상 동작한다."""
    from knowgate.adapters.ai.deterministic import DeterministicChatAdapter, DeterministicRerankerAdapter
    from knowgate.status.service import StatusService

    db = live.plain_db
    ws = f"status-ws-{uuid4().hex[:6]}"
    with PostgresKnowledgeRepository(live.app_url(db), pool_max_size=4) as repo:
        svc = _svc(repo)
        svc.ingest_document(
            DocumentCreateRequest(
                title="상태 점검 테스트 문서",
                content="pgvector와 pg_trgm 하이브리드 검색 테스트 내용입니다.",
                tier=KnowledgeTier.PERSONAL,
                owner_id="shaul",
                tags=["ops", "status"],
                workspace_id=ws,
                tenant_id="personal",
                source_filename="status.md",
                effective_date=date(2026, 12, 15),
            )
        )
        cfg = Settings(
            _env_file=None,
            knowgate_deployment="local",
            knowgate_storage_backend="postgres",
            knowgate_default_tenant="personal",
            knowgate_default_workspace="main",
            knowgate_personal_workspaces=f"main,{ws}",
            knowgate_auto_seed=False,
        )
        status_svc = StatusService(
            cfg=cfg,
            repo=repo,
            embedder=DeterministicEmbeddingAdapter(),
            reranker=DeterministicRerankerAdapter(),
            chat_model=DeterministicChatAdapter(),
            jev_classifier=None,
            task_hub=None,
            mcp_tools=["ask_knowgate", "save_memory"],
            memory_write_enabled=True,
            github_sink_enabled=False,
            personal_workspaces=["main", ws],
        )
        report = status_svc.collect(live=False)
        db_sec = report["database"]
        assert db_sec["backend"] == "postgres"
        assert db_sec["status"] == "ok", db_sec
        assert db_sec["forced_rls"] is True
        assert "vector" in db_sec["extensions"]
        assert "pg_trgm" in db_sec["extensions"]
        for expected_idx in ("idx_chunks_fts", "idx_chunks_hnsw", "idx_chunks_tags", "idx_chunks_trgm", "idx_documents_tags"):
            assert expected_idx in db_sec["indexes"]
        ws_entry = next(w for w in db_sec["workspaces"] if w["workspace_id"] == ws)
        assert ws_entry["active_docs"] == 1
        assert ws_entry["tagged_docs"] == 1
        assert ws_entry["dated_docs"] == 1
        assert ws_entry["active_chunks"] >= 1
        assert db_sec["traces_24h"]["total"] >= 0

        # 015_mcp_activity.sql + Forced RLS 테넌트 격리 + 013 task_hub_state 최근 세션 조회 검증
        from knowgate.status.activity import McpActivityEvent, PostgresMcpActivityStore
        from knowgate.tasks.store import PostgresTaskStateStore

        act_store = PostgresMcpActivityStore(repo)
        act_store.record(
            McpActivityEvent(
                tenant_id="personal",
                user_id="shaul",
                mcp_method="initialize",
                client_label="laptop-a/agy",
                client_name="antigravity",
                client_version="1.2.0",
                protocol_version="2025-11-25",
                server_commit="abc1234",
                tools_hash="curhash12345",
                status="ok",
                latency_ms=12.4,
                client_ip="198.51.100.7",
                summary="proto=2025-11-25",
            )
        )
        act_store.record(
            McpActivityEvent(
                tenant_id="personal",
                user_id="shaul",
                mcp_method="initialize",
                client_label="laptop-b/agy",
                client_name="antigravity",
                client_version="1.1.0",
                protocol_version="2025-03-26",
                server_commit="old1111",
                tools_hash="oldhash00000",
                status="ok",
                latency_ms=14.0,
                client_ip="198.51.100.8",
                summary="proto=2025-03-26",
            )
        )
        act_store.record(
            McpActivityEvent(
                tenant_id="other-tenant",
                user_id="other",
                mcp_method="tools/call",
                client_label="other-dev/claude",
                tool_name="ask_knowgate",
                status="ok",
                latency_ms=50.0,
            )
        )
        clients = act_store.summarize_clients("personal", days=7)
        by_cid = {c["client_id"]: c for c in clients}
        assert set(by_cid.keys()) == {"laptop-a/agy", "laptop-b/agy"}
        assert by_cid["laptop-a/agy"]["calls_24h"] == 1
        assert by_cid["laptop-a/agy"]["last_ip"] == "198.51.100.7"
        assert by_cid["laptop-a/agy"]["client_version"] == "1.2.0"
        assert by_cid["laptop-a/agy"]["last_schema_hash"] == "curhash12345"
        assert act_store.recent_events("other-tenant")[0]["client_id"] == "other-dev/claude"
        assert len(act_store.recent_events("personal")) == 2

        task_store = PostgresTaskStateStore(repo)
        task_store.claim(
            tenant_id="personal",
            task_key="HUB-26",
            device="laptop-a",
            agent="agy",
            user_id="shaul",
            lease_minutes=30,
            oversight="hitl",
        )
        recent_tasks = task_store.list_recent_states("personal", limit=5)
        assert len(recent_tasks) == 1
        assert recent_tasks[0].task_key == "HUB-26"
        assert recent_tasks[0].oversight == "hitl"
        assert task_store.list_recent_states("other-tenant", limit=5) == []

        # 완료·인계의 선점 해제는 다른 사람의 유효한 선점을 지우지 않는다.
        from knowgate.tasks.store import TaskClaimConflict

        releases = (
            (task_store.complete, {"summary": "done", "oversight": "hotl"}),
            (task_store.handoff, {"summary": "paused", "next_step": "resume", "oversight": "hootl"}),
        )
        for release, fields in releases:
            ids = {"tenant_id": "personal", "task_key": "HUB-1"}
            lease = {**ids, "device": "laptop-a", "agent": "agy", "user_id": "owner", "lease_minutes": 30}
            task_store.claim(**lease)
            for other in (("laptop-b", "agy"), ("laptop-a", "claude"), ("", "")):
                with pytest.raises(TaskClaimConflict, match="laptop-a/agy"):
                    release(**ids, **fields, holder=other)
            held = task_store.get_state("personal", "HUB-1")
            assert held is not None and held.claimed_by_device == "laptop-a"
            assert held.oversight is None
            released = release(**ids, **fields, holder=("laptop-a", "agy"))
            assert released.lease_until is None
            assert released.oversight == fields["oversight"]
            assert release(**ids, **fields, holder=("", "")).lease_until is None
            task_store.claim(**{**lease, "lease_minutes": 1}, now=datetime.now(timezone.utc) - timedelta(minutes=5))
            assert release(**ids, **fields, holder=("laptop-b", "agy")).lease_until is None
            task_store.claim(**lease)
            assert release(**ids, **fields).lease_until is None

        status_svc.activity_store = act_store
        status_svc.tools_hash = "curhash12345"
        rep_with_act = status_svc.collect(live=False)
        enriched = {c["client_id"]: c for c in rep_with_act["activity"]["clients_7d"]}
        assert enriched["laptop-a/agy"]["version_status"] == "latest"
        assert enriched["laptop-a/agy"]["schema_status"] == "current"
        assert enriched["laptop-b/agy"]["version_status"] == "outdated"
        assert enriched["laptop-b/agy"]["schema_status"] == "stale"
        assert rep_with_act["activity"]["version_summary"]["outdated_clients"] == 1
        assert rep_with_act["activity"]["version_summary"]["stale_schema_clients"] == 1
        assert len(rep_with_act["activity"]["recent_events"]) == 2

        # 017 + 018 operating_rules Forced RLS 테넌트 격리 & 태그 매칭·실시간 플래그 검증
        from knowgate.status.rules import PostgresOperatingRulesStore

        rules_store = PostgresOperatingRulesStore(repo)
        r_personal = rules_store.create_rule(
            tenant_id="personal",
            rule_key="ops-archive-purge",
            title="아카이브 청크 정리",
            description="14일 경과 archived 정리",
            category="ops",
            target="sync",
            priority=10,
        )
        r_py_pg = rules_store.create_rule(
            tenant_id="personal",
            title="Python + Postgres Forced RLS 규칙",
            category="security",
            target="mcp",
            priority=20,
            tags=["python", "postgres"],
            match_mode="all",
        )
        r_react = rules_store.create_rule(
            tenant_id="personal",
            title="React 프론트엔드 규칙",
            category="workflow",
            target="mcp",
            priority=30,
            tags=["react", "typescript"],
            match_mode="any",
        )
        r_other = rules_store.create_rule(
            tenant_id="other-tenant",
            title="타 테넌트 규칙",
            category="security",
            tags=["python"],
        )
        assert {r.id for r in rules_store.list_rules("personal")} == {r_personal.id, r_py_pg.id, r_react.id}
        assert [r.id for r in rules_store.list_rules("other-tenant")] == [r_other.id]
        # 태그 매칭(공통 + ALL 일치만 포함, react/타 테넌트 제외)
        matched_py = rules_store.match_rules("personal", context_tags=["python"])
        assert [m["id"] for m in matched_py] == [str(r_personal.id)]
        matched_py_pg = rules_store.match_rules("personal", context_tags=["python", "postgres"])
        assert [m["id"] for m in matched_py_pg] == [str(r_personal.id), str(r_py_pg.id)]
        assert rules_store.is_rule_enabled("personal", "ops-archive-purge") is True
        # 크로스 테넌트 수정/삭제 불가 (Forced RLS 차단)
        assert rules_store.update_rule(tenant_id="personal", rule_id=r_other.id, enabled=False) is None
        assert rules_store.delete_rule(tenant_id="personal", rule_id=r_other.id) is False
        # 본인 테넌트 토글 시 캐시 즉시 무효화 및 반영
        toggled = rules_store.update_rule(tenant_id="personal", rule_id=r_personal.id, enabled=False)
        assert toggled is not None and toggled.enabled is False
        assert rules_store.is_rule_enabled("personal", "ops-archive-purge") is False
        for rid in (r_personal.id, r_py_pg.id, r_react.id):
            assert rules_store.delete_rule(tenant_id="personal", rule_id=rid) is True
        assert rules_store.list_rules("personal") == []
        assert len(rules_store.list_rules("other-tenant")) == 1


def test_model_usage_pg_rls_and_windows(live: LiveEnv) -> None:
    from knowgate.adapters.ai.usage import ModelCall
    from knowgate.status.usage import UsageStore

    repo = PostgresKnowledgeRepository(live.app_url(live.plain_db), pool_max_size=1)
    cfg = Settings(_env_file=None, knowgate_default_tenant="alpha", knowgate_usage_rates={"gemini/demo": (1, 2)})
    store = UsageStore(cfg, repo)
    try:
        store.record(ModelCall("gemini", "demo", "chat", 100, 20, 120))
        with _admin(live.plain_db) as db:
            flags = db.execute("SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
                               "WHERE oid='public.llm_token_usage'::regclass").fetchone()
            assert flags and all(flags.values())
            db.execute("UPDATE public.llm_token_usage SET created_at=now()-interval '2 days' WHERE tenant_id='alpha'")
        store.record(ModelCall("gemini", "demo", "rerank", 7, 3, 10))
        store.tenant.set("beta")
        store.record(ModelCall("jev", "other", "classify", failed=True))
        assert store.summary("alpha", "24h")["totals"]["total_tokens"] == 10
        week = store.summary("alpha", "7d")
        assert week["totals"]["total_tokens"] == 130
        assert week["totals"]["cost_usd"] == pytest.approx(0.000153)
        assert len(week["models"]) == 1
        assert store.summary("beta", "30d")["totals"]["failures"] == 1
        with repo._connect() as conn:
            assert conn.execute("SELECT * FROM public.llm_token_usage").fetchall() == []
            conn.execute("SELECT set_config('app.tenant_id', 'alpha', true)")
            assert len(conn.execute("SELECT * FROM public.llm_token_usage").fetchall()) == 2
            assert conn.execute("DELETE FROM public.llm_token_usage WHERE tenant_id='beta'").rowcount == 0
        with pytest.raises(psycopg.errors.InsufficientPrivilege), repo._connect() as conn:
            conn.execute("SELECT set_config('app.tenant_id', 'alpha', true)")
            conn.execute("INSERT INTO public.llm_token_usage (tenant_id, provider, model, operation, failed) "
                         "VALUES ('beta','gemini','demo','chat',false)")
    finally:
        repo.close()


def test_orchestration_pg_concurrency_and_rls(live: LiveEnv) -> None:
    from datetime import datetime, timezone
    from knowgate.domain.run_usage import RunUsage
    from knowgate.status.orchestration import DuplicateConflict, OrchestrationStore

    repo = PostgresKnowledgeRepository(live.app_url(live.supa_db), pool_max_size=4)
    store = OrchestrationStore(Settings(_env_file=None), repo)
    now = datetime.now(timezone.utc)
    sample = RunUsage(
        task_key="HUB-1",
        event_id="a" * 64,
        step_id="a" * 64,
        role="main",
        source="claude",
        result="success",
        started_at=now,
        ended_at=now,
        input_tokens=123,
        output_tokens=10,
        reported_cost_usd=0.0123,
    )
    try:
        repo.open()
        with ThreadPoolExecutor(max_workers=6) as pool:
            assert sum(pool.map(lambda _: store.ingest("alpha", "desktop", [sample]), range(12))) == 1
        assert store.ingest("beta", "laptop", [sample]) == 1
        extra = sample.model_copy(update={"event_id": "0" * 64, "step_id": "0" * 64})
        with pytest.raises(DuplicateConflict):
            store.ingest("alpha", "desktop", [extra, sample.model_copy(update={"input_tokens": 0})])
        with pytest.raises(DuplicateConflict):
            store.ingest("alpha", "desktop", [sample.model_copy(update={"event_id": "d" * 64})])
        data = store.summary("alpha", "24h", "HUB-1", "role")
        assert data["totals"]["total_tokens"] == 133 and data["totals"]["cost_usd"] == pytest.approx(0.0123)
        assert data["storage"] == "postgres" and data["events"][0]["device"] == "desktop"
        with _admin(live.supa_db) as db:
            flags = db.execute(
                "SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
                "WHERE oid='public.orchestration_usage'::regclass"
            ).fetchone()
            assert flags and all(flags.values())
            for role in API_ROLES:
                denied = db.execute(
                    "SELECT has_table_privilege(%s,'public.orchestration_usage',%s) AS allowed",
                    (role, ALL_TABLE_PRIVS),
                ).fetchone()
                assert denied and not denied["allowed"]
        with repo._connect() as conn:
            assert not conn.execute("SELECT * FROM public.orchestration_usage").fetchall()
            conn.execute("SELECT set_config('app.tenant_id','alpha',true)")
            assert len(conn.execute("SELECT * FROM public.orchestration_usage").fetchall()) == 1
            assert conn.execute("DELETE FROM public.orchestration_usage WHERE tenant_id='beta'").rowcount == 0
        for query in (
            "UPDATE public.orchestration_usage SET device='test'",
            "INSERT INTO public.orchestration_usage (tenant_id,event_id,task_key,device,ended_at,metrics) "
            "VALUES ('beta',repeat('b',64),'HUB-2','laptop',now(),'{}')",
        ):
            with pytest.raises(psycopg.errors.InsufficientPrivilege), repo._connect() as conn:
                conn.execute("SELECT set_config('app.tenant_id','alpha',true)")
                conn.execute(query)
    finally:
        repo.close()


def test_minimal_pg_retention_opaque_replay_and_rls(live: LiveEnv) -> None:
    from uuid import uuid4
    from knowgate.domain.run_usage import MinimalUsage
    from knowgate.status.orchestration import DuplicateConflict, OrchestrationStore

    repo = PostgresKnowledgeRepository(live.app_url(live.supa_db), pool_max_size=4)
    store = OrchestrationStore(Settings(_env_file=None), repo)
    value = MinimalUsage.model_validate(
        {
            "task_key": "HUB-7",
            "model": "gpt-5-demo",
            "effort": "low",
            "tokens": {"input": 111, "output": 3, "reasoning": 2},
        }
    )
    nonce = str(uuid4())
    try:
        with ThreadPoolExecutor(4) as pool:
            assert sum(pool.map(lambda _: store.ingest_minimal("red", nonce, value), range(8))) == 1
        with pytest.raises(DuplicateConflict):
            store.ingest_minimal("red", nonce, value.model_copy(update={"effort": "high"}))
        assert store.ingest_minimal("blue", nonce, value) == 1
        with repo._connect() as conn:
            assert not conn.execute("SELECT * FROM public.orchestration_usage").fetchall()
            conn.execute("SELECT set_config('app.tenant_id','red',true)")
            (row,) = conn.execute("SELECT * FROM public.orchestration_usage").fetchall()
            assert row["device"] == "" and row["cost_usd"] is None and nonce not in str(row)
            assert row["metrics"] == value.model_dump(mode="json", exclude_none=True)
        with _admin(live.supa_db) as conn:
            conn.execute(
                "UPDATE public.orchestration_usage SET ended_at=now()-interval '3 days' WHERE tenant_id='red'"
            )
        assert store.ingest_minimal("red", nonce, value) == 0
        assert store.ingest_minimal("red", str(uuid4()), value) == 1
        for period in ("24h", "7d", "30d"):
            result = store.summary("red", period, "HUB-7", "role")
            assert result["minimal"]["total_tokens"] == 228
            assert result["minimal"]["groups"][0]["runs"] == 2
            assert result["events"] == result["groups"] == []
            assert store.summary("blue", period, None, "model")["minimal"]["runs"] == 1
        with _admin(live.supa_db) as conn:
            assert (
                conn.execute(
                    "UPDATE public.orchestration_usage SET ended_at=now()-interval '31 days' "
                    "WHERE tenant_id='red' AND ended_at < now()-interval '2 days'"
                ).rowcount
                == 1
            )
        assert store.summary("red", "30d", None, "device")["minimal"]["runs"] == 1
    finally:
        repo.close()


def test_provider_incident_isolation(live: LiveEnv) -> None:
    from knowgate.adapters.ai.usage import ModelCall
    from knowgate.status.incidents import Incidents

    repo = PostgresKnowledgeRepository(live.app_url(live.plain_db), pool_max_size=1)
    cfg = Settings(_env_file=None, knowgate_default_tenant="alpha")
    try:
        monitor = Incidents(cfg, repo)
        failure = ModelCall("gemini", "demo", "embed", failed=True, reason="monthly_cap", http_status=429)
        monitor.observe("alpha", failure)
        monitor.observe("alpha", failure)
        assert Incidents(cfg, repo).snapshot()["items"][0]["failures"] == 2
        with repo._connect() as conn:
            conn.execute("SELECT set_config('app.tenant_id', 'beta', true)")
            assert not conn.execute("SELECT * FROM public.provider_incidents").fetchall()
            assert conn.execute("UPDATE public.provider_incidents SET failures=9").rowcount == 0
        monitor.observe("alpha", ModelCall("gemini", "demo", "embed"))
        assert Incidents(cfg, repo).snapshot()["items"][0]["recovered_at"]
    finally:
        repo.close()


def test_incident_api_roles_have_no_access(live: LiveEnv) -> None:
    with _admin(live.supa_db) as db:
        flags = db.execute("SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
                           "WHERE oid='public.provider_incidents'::regclass").fetchone()
        assert flags and all(flags.values())
        for role in API_ROLES:
            assert not db.execute("SELECT has_table_privilege(%s, 'public.provider_incidents', "
                                  "'SELECT, INSERT, UPDATE, DELETE, TRUNCATE') AS allowed", (role,)).fetchone()["allowed"]


@pytest.fixture(scope="module")
def rule_history_schema(live: LiveEnv) -> None:
    # The base fixture only installs 001 and 002 when selecting just the rule tests.
    with _admin(live.supa_db) as admin:
        if not admin.execute("SELECT to_regclass('public.operating_rule_history') AS t").fetchone()["t"]:
            admin.execute(f"SET search_path = {SUPABASE_SEARCH_PATH}")
            _apply_all_twice(admin)


@pytest.mark.usefixtures("rule_history_schema")
def test_rule_restore_transactions(live: LiveEnv) -> None:
    from dataclasses import replace

    from knowgate.status.learned import RuleConflict
    from knowgate.status.rules import PostgresOperatingRulesStore

    tenant = "rollback"
    with PostgresKnowledgeRepository(live.app_url(live.supa_db), pool_max_size=4) as repo:
        store = PostgresOperatingRulesStore(repo, flag_cache_ttl=600)
        first = store.create_rule(tenant_id=tenant, rule_key="ops-archive-purge", title="First", enabled=False)
        ref = dict(tenant_id=tenant, rule_id=first.id)
        edit = store.update_rule(**ref, title="Second", enabled=True, priority=42, match_mode="all",
                                 target="sync", category="ops", description="Details", tags=["a", "b"])
        assert edit and store.is_rule_enabled(tenant, first.rule_key)
        history = store.history(tenant)
        change_id = history[0]["id"]
        args = dict(change_id=change_id, expected_updated_at=edit.updated_at)
        assert store.restore_rule(tenant_id="other", rule_id=first.id, **args) is None
        assert store.restore_rule(tenant_id=tenant, rule_id=uuid4(), **args) is None
        with pytest.raises(RuleConflict):
            store.restore_rule(**ref, change_id=change_id, expected_updated_at=first.updated_at)

        # Deliberately fail the history insert in this disposable DB. Neither change may commit.
        with _admin(live.supa_db) as admin:
            admin.execute("ALTER TABLE operating_rule_history ADD CONSTRAINT reject_restore "
                          "CHECK (NOT (actor ? 'restored_from')) NOT VALID")
            try:
                with pytest.raises(psycopg.errors.CheckViolation):
                    store.restore_rule(**ref, **args)
            finally:
                admin.execute("ALTER TABLE operating_rule_history DROP CONSTRAINT reject_restore")
            admin.execute("ALTER TABLE operating_rules DISABLE TRIGGER operating_rule_audit")
            try:
                with pytest.raises(RuleConflict):
                    store.restore_rule(**ref, **args)
            finally:
                admin.execute("ALTER TABLE operating_rules ENABLE TRIGGER operating_rule_audit")
        assert store.list_rules(tenant) == [edit] and store.history(tenant) == history

        def attempt(params):
            try:
                return store.restore_rule(**ref, **params)
            except RuleConflict:
                return None

        with ThreadPoolExecutor(max_workers=4) as pool:
            restored, = filter(None, pool.map(attempt, [args] * 4))
        assert restored == replace(first, updated_at=restored.updated_at)
        assert not store.is_rule_enabled(tenant, first.rule_key)
        event, *earlier = store.history(tenant)
        assert earlier == history and event["before_rule"] == history[0]["after_rule"]
        assert event["actor"]["source"] == "manual" and event["actor"]["restored_from"] == change_id
        assert store.delete_rule(**ref)
        assert store.is_rule_enabled(tenant, first.rule_key, default=True)
        deletion = store.history(tenant)[0]
        assert deletion["actor"] == {"source": "manual"}
        request = dict(change_id=deletion["id"], expected_updated_at=None)
        with ThreadPoolExecutor(max_workers=4) as pool:
            recovered, = filter(None, pool.map(attempt, [request] * 4))
        assert recovered == replace(first, updated_at=recovered.updated_at)
        assert not store.is_rule_enabled(tenant, first.rule_key)
        assert len(store.history(tenant)) == 5
        assert store.delete_rule(**ref)
        latest = store.history(tenant)[0]
        assert attempt(request) is None
        other = store.create_rule(tenant_id=tenant, rule_key=first.rule_key, title="Reused")
        assert attempt(dict(change_id=latest["id"], expected_updated_at=None)) is None
        assert store.list_rules(tenant) == [other]
        assert store.delete_rule(tenant_id=tenant, rule_id=other.id)
        before = store.history(tenant)
        assert attempt(dict(change_id=latest["id"], expected_updated_at=None)) is None
        assert store.list_rules(tenant) == [] and store.history(tenant) == before


@pytest.mark.usefixtures("rule_history_schema")
def test_rule_history_atomicity_and_writer_isolation(live: LiveEnv) -> None:
    from knowgate.status.learned import POLICY_KEY, LearnedRuleInput, RuleConflict
    from knowgate.status.rules import PostgresOperatingRulesStore
    from knowgate.tasks.store import PostgresTaskStateStore

    tenant = "rule-owner"
    with PostgresKnowledgeRepository(live.app_url(live.supa_db), pool_max_size=4) as repo:
        store = PostgresOperatingRulesStore(repo)
        tasks = PostgresTaskStateStore(repo)
        policy = store.create_rule(tenant_id=tenant, rule_key=POLICY_KEY, title="Main", target="mcp")
        data = {
            "task_key": "HUB-1", "device": "demo", "agent": "claude",
            "rule_key": "learned-example", "policy_updated_at": policy.updated_at.isoformat(),
            "description": "Check sample dates.", "verification": "Matched reference dates.", "dry_run": False,
        }
        create = LearnedRuleInput.parse({**data, "action": "create", "tags": ["report"], "title": "Dates"})
        with pytest.raises(PermissionError):
            store.apply_learned(tenant, "owner", create, policy.updated_at)
        claim = dict(tenant_id=tenant, task_key="HUB-1", device="demo", agent="claude", user_id="owner", lease_minutes=5)
        lease = tasks.claim(**claim).lease_until
        assert lease
        with pytest.raises(PermissionError):
            store.apply_learned(tenant, "other", create, lease)
        assert store.apply_learned(tenant, "owner", create.model_copy(update={"dry_run": True}), lease) is None

        def save_once(request):
            try:
                return store.apply_learned(tenant, "owner", request, lease)
            except RuleConflict:
                return None

        with ThreadPoolExecutor(max_workers=4) as pool:
            initial, = filter(None, pool.map(save_once, [create] * 4))
            writes = [LearnedRuleInput.parse({
                **data, "action": "revise", "expected_id": str(initial.id),
                "expected_updated_at": initial.updated_at.isoformat(), "description": f"Check sample dates {i}.",
            }) for i in range(4)]
            winner, = filter(None, pool.map(save_once, writes))
        history = store.history(tenant, rule_id=initial.id)
        edit, first = history
        assert edit["before_rule"] == first["after_rule"]
        assert edit["after_rule"]["description"] == winner.description
        assert edit["actor"] == create.actor()
        assert not store.history("other", rule_id=initial.id)
        with pytest.raises(RuleConflict):
            store.update_rule(tenant_id=tenant, rule_id=initial.id, enabled=False, expected_updated_at=initial.updated_at)

        # Simulate handoff after HTTP authorization but before the database write.
        next_edit = writes[0].model_copy(update={"description": "Compare dates.", "expected_updated_at": winner.updated_at})
        tasks.handoff(tenant_id=tenant, task_key="HUB-1", summary="handoff", next_step="review")
        with pytest.raises(PermissionError):
            store.apply_learned(tenant, "owner", next_edit, lease)
        new_lease = tasks.claim(**claim).lease_until
        assert new_lease
        with pytest.raises(PermissionError):
            store.apply_learned(tenant, "owner", next_edit, lease)
        other = store.create_rule(tenant_id=tenant, title="Other", description="Compare dates.", enabled=False)
        with pytest.raises(RuleConflict):
            store.apply_learned(tenant, "owner", next_edit, new_lease)
        store.delete_rule(tenant_id=tenant, rule_id=other.id)
        with pytest.raises(RuleConflict):
            store.apply_learned(tenant, "owner", next_edit, new_lease)
        manual = store.update_rule(tenant_id=tenant, rule_id=initial.id, description="Manually edited")
        assert manual
        alias = create.model_copy(update={"title": "Other dates", "rule_key": "learned-second",
                                          "description": winner.description})
        with pytest.raises(RuleConflict):
            store.apply_learned(tenant, "owner", alias, new_lease)
        with pytest.raises(PermissionError):
            change = next_edit.model_copy(update={"expected_updated_at": manual.updated_at, "description": "Test dates."})
            store.apply_learned(tenant, "owner", change, new_lease)
        assert store.history(tenant)[0]["actor"] == {"source": "manual"}

        # Fail the trigger. Neither the live edit nor a partial audit row may commit.
        with pytest.raises(psycopg.errors.InvalidTextRepresentation):
            with repo._connect() as conn:
                conn.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant,))
                conn.execute("SELECT set_config('app.rule_actor', 'invalid', true)")
                conn.execute("UPDATE public.operating_rules SET enabled = false WHERE id = %s", (initial.id,))
        assert store.is_rule_enabled(tenant, initial.rule_key)
        assert store.delete_rule(tenant_id=tenant, rule_id=initial.id)
        deleted, *older = store.history(tenant, rule_id=initial.id)
        assert deleted["before_rule"] == older[0]["after_rule"] and len(older) == 3
        assert deleted["operation"] == "deleted" and deleted["after_rule"] is None
        with pytest.raises(RuleConflict):
            store.apply_learned(tenant, "owner", create, new_lease)

        with repo._connect() as conn:
            conn.execute("SELECT set_config('app.tenant_id', 'other', true)")
            assert conn.execute("SELECT id FROM public.operating_rule_history WHERE tenant_id = %s", (tenant,)).fetchone() is None
            for role in API_ROLES:
                assert not conn.execute(
                    "SELECT has_table_privilege(%s, 'public.operating_rule_history', %s) AS allowed",
                    (role, ALL_TABLE_PRIVS),
                ).fetchone()["allowed"]
            assert conn.execute(
                "SELECT relforcerowsecurity AS forced FROM pg_class WHERE oid='public.operating_rule_history'::regclass"
            ).fetchone()["forced"]
        for query in (
            "DELETE FROM public.operating_rule_history",
            "UPDATE public.operating_rule_history SET actor = '{}'",
            """INSERT INTO public.operating_rule_history
               (tenant_id, rule_id, rule_key, operation, occurred_at, after_rule)
               VALUES ('other', gen_random_uuid(), 'example', 'created', now(), '{}')""",
        ):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                with repo._connect() as conn:
                    conn.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant,))
                    conn.execute(query)


@pytest.mark.usefixtures("rule_history_schema")
def test_instruction_observations_rls_order_and_expiry(live: LiveEnv) -> None:
    from knowgate.status.instructions import InstructionStore, Observation, Snapshot

    with _admin(live.supa_db) as admin:
        flags = admin.execute("SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
                              "WHERE oid='public.ai_rule_observations'::regclass").fetchone()
        assert flags and all(flags.values())
        for role in API_ROLES:
            assert not admin.execute("SELECT has_table_privilege(%s, 'public.ai_rule_observations', "
                                     "'SELECT, INSERT, UPDATE, DELETE, TRUNCATE') AS access", (role,)).fetchone()["access"]

    devices, publishers = ["desktop", "edge"], {"desktop"}
    observed = time.time_ns() // 1_000_000

    def report(index, name="edge", state="current", source="0", applied=0):
        row = Observation(device=name, state=state, pending=1 if state == "pending" else 0, applied=applied)
        return Snapshot(observed_ms=observed + index, source=source * 12, devices=[row])

    with PostgresKnowledgeRepository(live.app_url(live.supa_db), pool_max_size=4) as repo:
        store = InstructionStore(repo, "sync-test")
        other = InstructionStore(repo, "independent")
        assert store.save("edge", report(0, applied=2)) == 1
        before = store.read(devices, publishers)["devices"][1]
        assert before["recent"] and before["last_applied"] == 2
        assert store.save("edge", report(0, applied=2)) == 0
        assert store.save("desktop", report(-1, state="pending")) == 0
        assert store.read(devices, publishers)["devices"][1] == before
        assert other.read(devices, publishers)["devices"][1] == {"device": "edge", "state": "unknown"}
        assert other.save("edge", report(1, state="held")) == 1
        assert store.save("desktop", report(1, "desktop", source="1")) == 1
        assert store.read(devices, publishers)["devices"][1]["state"] == "unknown"
        assert store.save("edge", report(2, state="pending", source="1")) == 1
        pending = store.read(devices, publishers)["devices"][1]
        assert pending["state"] == "pending" and pending["pending"] == 1 and not pending["recent"]
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda i: store.save("edge", report(i, state="current" if i == 20 else "offline",
                                                             source="1")), reversed(range(3, 21))))
        after = store.read(devices, publishers)["devices"][1]
        assert after["state"] == "current" and after["applied_at"] == before["applied_at"]
        assert other.read(devices, publishers)["devices"][1]["state"] == "held"

        with repo._connect() as conn:
            conn.execute("SELECT set_config('app.tenant_id', 'sync-test', true)")
            assert conn.execute("SELECT DISTINCT tenant_id FROM public.ai_rule_observations").fetchall() == [
                {"tenant_id": "sync-test"}
            ]
            conn.execute("UPDATE public.ai_rule_observations SET received_at=now()-interval '3 hours'")
        assert all(r["state"] == "stale" for r in store.read(devices, publishers)["devices"])
        assert other.read(devices, publishers)["devices"][1]["state"] == "held"
        with pytest.raises(psycopg.errors.InsufficientPrivilege), repo._connect() as conn:
            conn.execute("SELECT set_config('app.tenant_id', 'sync-test', true)")
            conn.execute("UPDATE public.ai_rule_observations SET tenant_id='blocked'")


def test_approval_relay_postgres_forced_rls_and_atomic_decision(live: LiveEnv) -> None:
    from datetime import datetime, timedelta, timezone
    from knowgate.approvals import (
        ApprovalConflictError,
        ApprovalExpiredError,
        PostgresApprovalStore,
        hash_action_token,
    )

    with _admin(live.supa_db) as admin:
        for table in ("public.approval_requests", "public.approval_devices", "public.approval_inbox"):
            flags = admin.execute(
                "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = %s::regclass",
                (table,),
            ).fetchone()
            assert flags and all(flags.values())
            for role in API_ROLES:
                assert not admin.execute(
                    "SELECT has_table_privilege(%s, %s, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE') AS access",
                    (role, table),
                ).fetchone()["access"]

    with PostgresKnowledgeRepository(live.app_url(live.supa_db), pool_max_size=4) as repo:
        store = PostgresApprovalStore(repo)
        tok_hash = hash_action_token("live-pg-one-time-token-xyz", pepper="pg-test-pepper")
        req = store.create_request(
            tenant_id="tenant-a",
            user_id="alice",
            item_name="deploy-key",
            requester="mac-agent",
            target="staging.example.com",
            mode="cli",
            reason="deploy check",
            ttl_seconds=120,
            action_token_hash=tok_hash,
        )
        # Cross-tenant isolation via Forced RLS
        assert store.get_for_owner(tenant_id="tenant-b", user_id="alice", approval_id=req.id) is None
        assert store.get_by_action_token(approval_id=req.id, action_token_hash=tok_hash) is not None

        # Concurrent double-decide race: exactly one succeeds and the other raises ApprovalConflictError
        def _attempt_decide(decision: str) -> str:
            try:
                res = store.decide_by_action_token(
                    approval_id=req.id,
                    action_token_hash=tok_hash,
                    decision=decision,  # type: ignore[arg-type]
                )
                return f"ok:{res.status}"
            except ApprovalConflictError:
                return "conflict"

        with ThreadPoolExecutor(max_workers=2) as pool:
            race_results = sorted(pool.map(_attempt_decide, ["approved_10m", "denied"]))
        assert race_results[0] == "conflict"
        assert race_results[1].startswith("ok:")

        # Persisted status='expired' commits cleanly before raising ApprovalExpiredError
        t0 = datetime(2026, 12, 23, 0, 0, 0, tzinfo=timezone.utc)
        exp_hash = hash_action_token("live-pg-expiring-token", pepper="pg-test-pepper")
        exp_req = store.create_request(
            tenant_id="tenant-a",
            user_id="alice",
            item_name="expiring-key",
            requester="mac-agent",
            target="staging.example.com",
            mode="cli",
            reason="ttl commit check",
            ttl_seconds=30,
            action_token_hash=exp_hash,
            now=t0,
        )
        with pytest.raises(ApprovalExpiredError):
            store.decide_by_action_token(
                approval_id=exp_req.id,
                action_token_hash=exp_hash,
                decision="approved_once",
                now=t0 + timedelta(seconds=31),
            )
        persisted = store.get_for_owner(tenant_id="tenant-a", user_id="alice", approval_id=exp_req.id)
        assert persisted is not None and persisted.status == "expired"

        dev = store.register_device(
            tenant_id="tenant-a",
            user_id="alice",
            platform="ios",
            expo_push_token="ExponentPushToken[live_pg_device_123456]",
            device_name="Test iPhone",
            enabled=True,
        )
        assert store.list_devices(tenant_id="tenant-b", user_id="alice") == []
        assert len(store.list_devices(tenant_id="tenant-a", user_id="alice")) == 1
        assert store.delete_device(tenant_id="tenant-b", user_id="alice", device_id=dev.id) is False
        assert store.delete_device(tenant_id="tenant-a", user_id="alice", device_id=dev.id) is True


def test_weekly_reports_isolated_and_idempotent(live: LiveEnv, tmp_path, monkeypatch) -> None:
    import hashlib
    from types import SimpleNamespace

    import httpx
    from fastapi.testclient import TestClient

    from knowgate import weekly_publish as cli
    from knowgate.api.app import create_app
    from knowgate.status.cf_access import VerifiedAccessIdentity

    class Verifier:
        def verify_token(self, token):
            if token not in ("owner", "guest"):
                raise ValueError
            return VerifiedAccessIdentity(email=f"{token}@example.org"), None

    with _admin(live.plain_db) as conn:
        _apply(conn, "026_weekly_reports.sql")
        _apply(conn, "029_weekly_owner_confirmation.sql")
    tokens = ["kgw_" + secrets.token_urlsafe(32) for _ in range(3)]
    cfg = Settings(
        _env_file=None,
        knowgate_database_url=live.app_url(live.plain_db),
        knowgate_storage_backend="postgres",
        knowgate_auth_mode="token",
        knowgate_auto_seed=False,
        knowgate_api_tokens=json.dumps({"tok": {"user_id": "demo", "roles": ["owner"], "tenant_id": "personal"}}),
        knowgate_status_page_enabled=True,
        knowgate_jev_profile="personal",
        knowgate_status_allowed_emails="owner@example.org,guest@example.org",
        knowgate_default_tenant="personal",
        knowgate_weekly_tenant="personal",
        knowgate_weekly_owner="owner@example.org",
        knowgate_weekly_writers={
            name: hashlib.sha256(key.encode()).hexdigest()
            for name, key in zip(("personal", "work", "family"), tokens)
        },
    )
    url = "/api/v1/weekly-reports"
    read = "/status/api/weekly-reports"
    owner = {"cf-access-jwt-assertion": "owner"}
    personal = dict(week="2020-W53", evaluation="stable", improvement="restored", monthly="not_due")
    abstract = dict(week="2020-W53", execution="completed")
    with TestClient(create_app(cfg, status_verifier=Verifier())) as client:
        assert client.get(read).status_code == 401
        assert client.get(read, headers={"cf-access-jwt-assertion": "guest"}).status_code == 403
        assert client.post(url, json=personal).status_code == 401
        for i, key in enumerate(tokens):
            auth = {"Authorization": "Bearer " + key}
            assert client.get(read, headers=auth).status_code == 401
            data = abstract if i else personal
            for invalid in [
                personal if i else abstract,
                dict(data, source="personal"),
                dict(data, count=1),
                dict(data, notes="private"),
            ]:
                response = client.post(url, headers=auth, json=invalid)
                assert response.status_code == 422 and "private" not in response.text
            assert client.post(url, headers=auth, json=data).status_code == 201
            assert client.post(url, headers=auth, json=data).status_code == 204
            changed = dict(data, execution="failed") if i else dict(data, evaluation="improved")
            assert client.post(url, headers=auth, json=changed).status_code == 409

        # Only replace the wire. The CLI still reads the account config and the API uses real PG.
        def forward(request):
            return client.post(request.url.path, headers=dict(request.headers), content=request.content)

        monkeypatch.setattr(cli, "_build_pinned_transport", lambda: httpx.MockTransport(forward))

        def publish(source, key, *args):
            home = tmp_path.resolve() / source
            path = home / ".config/knowgate/weekly.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            for directory in (home, path.parent.parent, path.parent):
                directory.chmod(0o700)
            path.write_text(json.dumps({"source": source, "origin": "https://reports.example.org", "token": key}))
            path.chmod(0o600)
            monkeypatch.setattr(cli.pwd, "getpwuid", lambda uid: SimpleNamespace(pw_dir=str(home)))
            monkeypatch.setattr(cli.sys, "argv", ["knowgate-weekly", "2021-W01", *args])
            return cli.main()

        assert publish("personal", tokens[0], "unmeasured", "unchanged", "not_due") == 0
        assert publish("personal", tokens[0], "unmeasured", "unchanged", "not_due") == 0
        assert publish("personal", tokens[0], "stable", "verified", "not_due") == 3
        assert publish("work", tokens[1], "failed") == 0
        assert client.get(read, headers=owner).json()["weeks"][-2]["bots"][1]["state"] == "missing"
        assert publish("family", tokens[2], "skipped") == 0
        response = client.get(read, headers=owner)
        current, prior = response.json()["weeks"][-2:]
        assert (current["week"], prior["week"]) == ("2021-W01", "2020-W53")
        assert current["submitted"] == prior["submitted"] == 3
        assert current["bots"][0]["result"] == {
            "evaluation": "unmeasured",
            "improvement": "unchanged",
            "monthly": "not_due",
        }
        assert current["bots"][1]["result"] == {"execution": "skipped"}
        assert current["bots"][2]["result"] == {"execution": "failed"}
        assert response.json()["weeks"][-1]["bots"][0]["result"]["improvement"] == "restored"
        assert "no-store" in response.headers["cache-control"]
        headers = {**owner, "sec-fetch-site": "same-origin", "x-weekly-confirm": "1"}
        assert client.post(read + "/personal", headers=headers, json=personal).status_code == 403

    cfg = cfg.model_copy(update={"knowgate_weekly_writers": {}})
    with TestClient(create_app(cfg, status_verifier=Verifier())) as client:
        latest, = client.get(read, headers=owner).json()["weeks"]  # removed writers stay hidden
        assert [b["confirm_source"] for b in latest["bots"]] == ["personal", "family", None]
        url = read + "/family"
        family = dict(abstract, week=latest["week"])
        mine = dict(personal, week=latest["week"])
        assert client.post(url, json=family).status_code == 401
        for bad in (owner, {**headers, "cf-access-jwt-assertion": "guest"},
                    {**headers, "sec-fetch-site": "cross-site"}, {**headers, "x-weekly-confirm": ""}):
            assert client.post(url, headers=bad, json=family).status_code == 403
        assert client.post(read + "/work", headers=headers, json=family).status_code == 403
        for invalid in (abstract, mine, dict(family, notes="x"), dict(family, execution=""), dict(family, tenant="other")):
            assert client.post(url, headers=headers, json=invalid).status_code == 422
        assert client.post(read + "/personal", headers=headers, json=family).status_code == 422
        assert client.post(read + "/personal", headers=headers, json=mine).status_code == 201
        assert client.post(url, headers=headers, json=family).status_code == 201
        assert client.post(url, headers=headers, json=family).status_code == 204
        assert client.post(url, headers=headers, json=dict(family, execution="failed")).status_code == 409
        result, = client.get(read, headers=owner).json()["weeks"]
        assert result["submitted"] == 2
        assert [b["owner_confirmed"] for b in result["bots"]] == [True, True, False]
        assert all(not b["confirm_source"] for b in result["bots"])
        assert result["bots"][1]["result"] == {"execution": "completed"}
    with PostgresKnowledgeRepository(live.app_url(live.plain_db)) as repo, repo._connect() as conn:
        conn.execute("SELECT set_config('app.tenant_id', 'other', true)")
        assert not conn.execute("SELECT * FROM public.weekly_reports").fetchall()
