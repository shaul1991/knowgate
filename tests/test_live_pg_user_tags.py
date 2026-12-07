"""격리 pgvector 클러스터에서만 실행. 기존 auth 임시 DB/롤 fixture를 재사용한다.

KNOWGATE_LIVE_PG_ADMIN_URL은 운영·개발 DB가 아닌 버려도 되는 클러스터여야 한다.
"""

import json
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch
from uuid import uuid4

import psycopg
import pytest
from auth_helpers import last_code
from fastapi.testclient import TestClient
from psycopg import sql
from test_live_pg_auth import (
    ADMIN_URL, API_ROLES, LiveEnv, _admin, _apply, _settings, live,
)

from knowgate.api.app import create_app
from knowgate.auth.mailer import MemoryEmailSender
from knowgate.auth.postgres_store import PostgresAuthStore
from knowgate.cli import main
from knowgate.domain.models import DocumentCreateRequest, KnowledgeTier, Principal

pytestmark = pytest.mark.skipif(not ADMIN_URL, reason="Set KNOWGATE_LIVE_PG_ADMIN_URL to an isolated pgvector cluster")


@pytest.fixture(scope="module")
def tags_live(live: LiveEnv):
    for db in (live.plain_db, live.supa_db):
        with _admin(db) as c:
            before = c.execute("SELECT * FROM pg_policies ORDER BY schemaname, tablename, policyname").fetchall()
            _apply(c, "004_user_tags.sql")
            _apply(c, "004_user_tags.sql")
            after = c.execute("SELECT * FROM pg_policies WHERE tablename <> 'user_tags' ORDER BY schemaname, tablename, policyname").fetchall()
            assert before == after  # 기존 검색·auth 정책은 그대로다.
    return live


@pytest.mark.parametrize("kind", ["plain", "supa"])
def test_schema_constraints_and_privileges(tags_live, kind):
    env = tags_live
    db = env.db(kind)
    with _admin(db) as c:
        flags = c.execute("SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = 'public.user_tags'::regclass").fetchone()
        assert flags == {"relrowsecurity": True, "relforcerowsecurity": True}
        assert c.execute("SELECT count(*) AS n FROM pg_constraint WHERE conrelid = 'public.user_tags'::regclass AND contype = 'f'").fetchone()["n"] == 0
        for role in API_ROLES:
            for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"):
                assert not c.execute("SELECT has_table_privilege(%s, 'public.user_tags', %s) AS p", (role, privilege)).fetchone()["p"]
        for privilege in ("UPDATE", "TRUNCATE", "REFERENCES", "TRIGGER"):
            assert not c.execute("SELECT has_table_privilege('knowgate_app', 'public.user_tags', %s) AS p", (privilege,)).fetchone()["p"]
        for privilege in ("SELECT", "INSERT", "DELETE"):
            assert c.execute("SELECT has_table_privilege('knowgate_app', 'public.user_tags', %s) AS p", (privilege,)).fetchone()["p"]
        # 테이블 권한이 있어도 앱 외의 롤에는 RLS가 행을 공개하지 않는다.
        c.execute(sql.SQL("GRANT SELECT ON public.user_tags TO {}").format(sql.Identifier(env.reader_role)))
    with psycopg.connect(env.app_url(db), autocommit=True) as c:
        c.execute("INSERT INTO public.user_tags VALUES ('schema', 'alice@example.com', 'dev')")
        with pytest.raises(psycopg.errors.UniqueViolation):
            c.execute("INSERT INTO public.user_tags VALUES ('schema', 'alice@example.com', 'dev')")
        for tenant, email, tag in [
            ("", "a@example.com", "dev"), (" ok ", "a@example.com", "dev"),
            ("schema", "Alice@example.com", "dev"), ("schema", "bad", "dev"),
            ("schema", "a@example.com", "Dev"), ("schema", "a@example.com", "a--b"),
            ("schema", "a@example.com", "a" * 64),
        ]:
            with pytest.raises(psycopg.errors.CheckViolation):
                c.execute("INSERT INTO public.user_tags VALUES (%s, %s, %s)", (tenant, email, tag))
        with pytest.raises(psycopg.errors.NotNullViolation):
            c.execute("INSERT INTO public.user_tags VALUES ('schema', 'a@example.com', NULL)")
    with psycopg.connect(env.reader_url(db)) as c:
        assert c.execute("SELECT * FROM public.user_tags").fetchall() == []


def test_atomic_replacement_idempotence_tenant_filter_and_pagination(tags_live):
    store = PostgresAuthStore(tags_live.app_url(tags_live.plain_db), pool_max_size=1)
    email = f"replace-{uuid4().hex}@example.com"
    try:
        assert store.set_user_tags("a", email.upper(), [" DEV ", "admin", "dev"]) == ("admin", "dev")
        store.set_user_tags("b", email, ["manager"])
        expected = [{"tenant_id": "a", "email": email, "tags": ["admin", "dev"]}]
        assert store.list_user_tags("a", email=email.upper()) == expected
        assert store.set_user_tags("a", email, ["dev", "admin"]) == ("admin", "dev")
        assert store.list_user_tags("a", tag="DEV") == expected
        assert store.list_user_tags("c", email=email) == []
        store.set_user_tags("a", email, ["design"])
        assert store.list_user_tags("a", tag="dev") == []
        assert store.list_user_tags("b", email=email)[0]["tags"] == ["manager"]
        store.set_user_tags("a", email, [])
        store.set_user_tags("a", email, [])
        assert store.list_user_tags("a", email=email) == []
        tenant = "pages-" + uuid4().hex
        for name in ("alice", "bob", "carol"):
            store.set_user_tags(tenant, f"{name}@example.com", ["dev", "design"])
        first = store.list_user_tags(tenant, tag="dev", limit=2)
        rest = store.list_user_tags(tenant, tag="dev", limit=2, after_email=first[-1]["email"])
        assert [r["email"] for r in first + rest] == [f"{name}@example.com" for name in ("alice", "bob", "carol")]
        assert all(r["tags"] == ["design", "dev"] for r in first + rest)
    finally:
        store.close()


def test_insert_failure_rolls_back_deleted_tags(tags_live):
    db = tags_live.plain_db
    email = f"rollback-{uuid4().hex}@example.com"
    store = PostgresAuthStore(tags_live.app_url(db))
    try:
        store.set_user_tags("rollback", email, ["dev"])
        # 실제 INSERT 실패를 만들어 앞선 DELETE도 같은 트랜잭션에서 롤백되는지 확인한다.
        with _admin(db) as c:
            c.execute("ALTER TABLE public.user_tags ADD CONSTRAINT test_tag_failure CHECK (tag <> 'fail-insert')")
        try:
            with pytest.raises(psycopg.errors.CheckViolation):
                store.set_user_tags("rollback", email, ["fail-insert"])
            assert store.list_user_tags("rollback", email=email)[0]["tags"] == ["dev"]
        finally:
            with _admin(db) as c:
                c.execute("ALTER TABLE public.user_tags DROP CONSTRAINT test_tag_failure")
    finally:
        store.close()


def test_concurrent_set_and_clear_never_merge_sets(tags_live):
    store = PostgresAuthStore(tags_live.app_url(tags_live.plain_db), pool_max_size=8)
    barrier = Barrier(12)
    email = f"concurrent-{uuid4().hex}@example.com"
    sets = [("admin", "dev"), ("design", "manager"), ()] * 4
    def replace(tags):
        barrier.wait(timeout=10)
        return store.set_user_tags("concurrent", email, tags)
    try:
        with ThreadPoolExecutor(max_workers=12) as pool:
            assert list(pool.map(replace, sets)) == sets
        rows = store.list_user_tags("concurrent", email=email)
        assert (tuple(rows[0]["tags"]) if rows else ()) in sets
        # 최종 set은 직전 동시 처리 결과에 의존하지 않는다.
        store.set_user_tags("concurrent", email, ["manager"])
        assert store.list_user_tags("concurrent", email=email)[0]["tags"] == ["manager"]
    finally:
        store.close()


def test_cli_on_postgres_and_missing_migration(tags_live, capsys):
    cfg = _settings(tags_live.app_url(tags_live.plain_db))
    email = f"cli-tags-{uuid4().hex}@example.com"
    for command in (
        ["set", "--email", email.upper(), "--tags", "dev,admin,DEV"],
        ["set", "--email", email, "--tags", "admin,dev"],
        ["list", "--email", email],
        ["list", "--tag", "admin"],
        ["clear", "--email", email],
        ["clear", "--email", email],
    ):
        assert main(["user-tags", *command, "--json"], cfg) == 0
        result = json.loads(capsys.readouterr().out)
        assert isinstance(result, list if command[0] == "list" else dict)
    db = f"kg_tags_no004_{uuid4().hex[:8]}"
    with _admin() as c:
        c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(db)))
    try:
        with _admin(db) as c:
            for name in ("001_init.sql", "002_supabase_hardening.sql", "003_auth.sql"):
                _apply(c, name)
        assert main(["user-tags", "list", "--tag", "dev"], _settings(tags_live.app_url(db))) == 2
        assert "004_user_tags.sql" in capsys.readouterr().err
    finally:
        with _admin() as c:
            c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(db)))


def test_tags_do_not_change_login_roles_rls_mcp_or_admin_access(tags_live):
    cfg = _settings(tags_live.app_url(tags_live.plain_db))
    sender = MemoryEmailSender()
    with patch("knowgate.auth.factory.build_email_sender", return_value=sender):
        app = create_app(cfg)
    store = app.state.auth_service.store
    assert store._repo is app.state.repo  # 태그도 기존 풀 하나만 사용한다.
    email = f"isolation-{uuid4().hex}@example.com"
    marker = "classification-only-" + uuid4().hex[:10]
    try:
        client = TestClient(app)
        def login():
            assert client.post("/auth/login/request", json={"email": email}).status_code == 202
            resp = client.post("/auth/login/verify", json={"email": email, "code": last_code(sender)})
            assert resp.status_code == 200
            return resp.json()
        before = login()
        identity_before = app.state.auth_service.resolve_token(before["token"])
        store.set_user_tags("acme", email, ["admin", "sec-admin", marker])
        after = login()
        identity_after = app.state.auth_service.resolve_token(after["token"])
        assert identity_before is not None and identity_after is not None
        assert identity_before.token_id != identity_after.token_id
        assert (identity_before.user_id, identity_before.tenant_id, identity_before.roles) == (
            identity_after.user_id, identity_after.tenant_id, identity_after.roles,
        )
        assert app.state.auth_service.resolve_token(before["token"]) == identity_before
        assert identity_after.roles == ("dev_general",)
        assert all(t.roles == ("dev_general",) for t in store.list_tokens(email=email))
        assert store.list_user_tags("acme", email=email)[0]["tags"] == ["admin", marker, "sec-admin"]
        doc, _ = app.state.knowledge_service.ingest_document(DocumentCreateRequest(
            title="Hidden admin document", content="private evidence", tier=KnowledgeTier.GROUP,
            owner_id="someone-else", allowed_roles=["admin"], workspace_id="main", tenant_id="acme",
        ))
        svc = app.state.knowledge_service
        principal = Principal(user_id=email, roles=list(identity_after.roles), tenant_id="acme", workspace_id="main")
        hits = app.state.repo.hybrid_search(principal, "private evidence", svc.embedder.embed("private evidence"))
        assert doc.id not in [h.document.id for h in hits]
        headers = {"Authorization": f"Bearer {after['token']}"}
        rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_knowgate_documents", "arguments": {}}}
        response = client.post("/mcp", json=rpc, headers=headers)
        assert response.status_code == 200 and marker not in response.text
        denied = client.post("/api/v1/documents", json={"title": "Forbidden", "content": "x"}, headers=headers)
        assert denied.status_code == 403
        store.set_user_tags("acme", email, [])
        assert app.state.auth_service.resolve_token(after["token"]) == identity_after
    finally:
        app.state.repo.close()


def test_tags_keep_privileged_connection_guard(tags_live):
    store = PostgresAuthStore(tags_live.admin_url(tags_live.plain_db))
    try:
        with pytest.raises(RuntimeError, match="Forced RLS"):
            store.set_user_tags("acme", "a@example.com", ["admin"])
    finally:
        store.close()
