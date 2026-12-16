"""실제 PostgreSQL 검증: 003_auth.sql 멱등 적용, Forced RLS·최소 권한, Supabase API 롤 거부, PostgresAuthStore·CLI·HTTP 흐름,
동시 요청에서의 횟수 제한·시도 제한, 코드 소모·토큰 저장 원자성, 발송 실패 코드 무효화.

KNOWGATE_LIVE_PG_ADMIN_URL을 설정했을 때만 실행한다. 값은 버려도 되는 임시 PostgreSQL(pgvector) 클러스터의
superuser URL이어야 한다(운영·개발 DB 금지). 임시 DB 2개(순정·Supabase 흉내)와 롤을 만들고 끝나면 자기가 만든 것만 지운다.
클러스터에 knowgate_app 롤이 이미 있으면 그 비밀번호를 바꾸지 않도록 전체를 건너뛴다. 메일은 메모리 발송기로만 보낸다.

예) docker run --rm -d --name kgtest -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD=<임의값> pgvector/pgvector:pg16
    KNOWGATE_LIVE_PG_ADMIN_URL=postgresql://postgres:<임의값>@127.0.0.1:55432/postgres pytest tests/test_live_pg_auth.py
"""

from __future__ import annotations

import json
import os
import secrets
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch
from uuid import uuid4

import psycopg
import pytest
from auth_helpers import PEPPER, SMTP_PASSWORD, FakeClock, last_code
from fastapi.testclient import TestClient
from psycopg import sql
from psycopg.conninfo import make_conninfo
from psycopg.rows import dict_row

from knowgate.api.app import create_app
from knowgate.auth.factory import build_email_auth_service
from knowgate.auth.mailer import MemoryEmailSender
from knowgate.auth.postgres_store import PostgresAuthStore
from knowgate.auth.service import InvalidLoginCode, RateLimited, utc_now
from knowgate.auth.store import ApiTokenRecord, LoginCodeRecord
from knowgate.cli import main as cli_main
from knowgate.config import Settings

ADMIN_URL = os.getenv("KNOWGATE_LIVE_PG_ADMIN_URL", "")

pytestmark = pytest.mark.skipif(
    not ADMIN_URL,
    reason="Set KNOWGATE_LIVE_PG_ADMIN_URL (임시 클러스터 superuser URL) to run live PostgreSQL auth checks",
)

MIGRATIONS = Path(__file__).resolve().parents[1] / "db" / "migrations"
API_ROLES = ("anon", "authenticated", "service_role")
AUTH_TABLES = ("auth_login_codes", "auth_api_tokens", "auth_rate_events")
SUPABASE_SEARCH_PATH = '"$user", public, extensions'
ALL_TABLE_PRIVS = "SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER"
ORDER = (
    "001_init.sql",
    "002_supabase_hardening.sql",
    "003_auth.sql",
    "007_company_staff.sql",
    "008_company_members.sql",
    "009_browser_sessions.sql",
    "014_second_brain_search.sql",
)
IP = "198.51.100.20"


def _admin(dbname: str | None = None) -> psycopg.Connection[dict[str, Any]]:
    info = make_conninfo(ADMIN_URL, dbname=dbname) if dbname else ADMIN_URL
    return psycopg.connect(info, autocommit=True, row_factory=dict_row)


def _apply(conn: psycopg.Connection[Any], name: str) -> None:
    conn.execute((MIGRATIONS / name).read_text(encoding="utf-8"))


@dataclass
class LiveEnv:
    plain_db: str
    supa_db: str
    reader_role: str
    app_password: str = field(repr=False)
    reader_password: str = field(repr=False)
    supa_anon_before_003: bool | None = None

    def app_url(self, db: str) -> str:
        return make_conninfo(ADMIN_URL, dbname=db, user="knowgate_app", password=self.app_password)

    def admin_url(self, db: str) -> str:
        return make_conninfo(ADMIN_URL, dbname=db)

    def reader_url(self, db: str) -> str:
        return make_conninfo(ADMIN_URL, dbname=db, user=self.reader_role, password=self.reader_password)

    def db(self, kind: str) -> str:
        return self.plain_db if kind == "plain" else self.supa_db


@pytest.fixture(scope="module")
def live() -> Iterator[LiveEnv]:
    suffix = uuid4().hex[:8]
    env = LiveEnv(
        plain_db=f"kg_auth_plain_{suffix}",
        supa_db=f"kg_auth_supa_{suffix}",
        reader_role=f"kg_auth_reader_{suffix}",
        app_password=secrets.token_urlsafe(18),
        reader_password=secrets.token_urlsafe(18),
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

    try:
        with _admin() as c:
            for db in (env.plain_db, env.supa_db):
                c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(db)))
                created_dbs.append(db)

        # 1) 순정 PostgreSQL: API 롤 없이 001→002→003을 두 번씩
        with _admin(env.plain_db) as c:
            _apply(c, ORDER[0])
            created_roles.append("knowgate_app")
            for name in ORDER[1:] + ORDER:
                _apply(c, name)

        # 2) Supabase 흉내: API 롤 + public 기본 권한(002 이전 상태에서 001을 적용) + extensions 스키마의 vector
        with _admin() as c:
            for role in API_ROLES:
                if role not in existing:
                    attrs = "NOLOGIN BYPASSRLS" if role == "service_role" else "NOLOGIN"
                    c.execute(sql.SQL("CREATE ROLE {} " + attrs).format(sql.Identifier(role)))
                    created_roles.append(role)
            c.execute(
                sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD {}").format(
                    sql.Identifier(env.reader_role), sql.Literal(env.reader_password)
                )
            )
            created_roles.append(env.reader_role)

        with _admin(env.supa_db) as c:
            c.execute(
                """
                CREATE SCHEMA IF NOT EXISTS extensions;
                CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA extensions;
                GRANT USAGE ON SCHEMA public TO anon, authenticated, service_role;
                GRANT USAGE ON SCHEMA extensions TO anon, authenticated, service_role;
                ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO anon, authenticated, service_role;
                """
            )
            c.execute(f"SET search_path = {SUPABASE_SEARCH_PATH}")
            _apply(c, ORDER[0])
            # 002를 건너뛴 상태에서 auth 테이블을 만들면 플랫폼 기본 권한이 붙는다 → 003이 직접 회수해야 한다
            c.execute(
                "CREATE TABLE IF NOT EXISTS auth_api_tokens (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), "
                "token_hash TEXT NOT NULL UNIQUE, email TEXT NOT NULL, roles TEXT[] NOT NULL DEFAULT '{}', "
                "tenant_id TEXT NOT NULL DEFAULT 'default', label TEXT NOT NULL DEFAULT '', "
                "created_at TIMESTAMPTZ NOT NULL DEFAULT now(), expires_at TIMESTAMPTZ NOT NULL, "
                "last_used_at TIMESTAMPTZ, revoked_at TIMESTAMPTZ)"
            )
            env.supa_anon_before_003 = c.execute(
                "SELECT has_table_privilege('anon', 'public.auth_api_tokens', 'SELECT') AS p"
            ).fetchone()["p"]
            for name in ("003_auth.sql",) + ORDER[1:] + ORDER:
                _apply(c, name)

        with _admin() as c:
            c.execute(sql.SQL("ALTER ROLE knowgate_app PASSWORD {}").format(sql.Literal(env.app_password)))

        yield env
    finally:
        with _admin() as c:
            for db in created_dbs:
                c.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(db)))
            for role in reversed(created_roles):
                c.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)))


def _settings(url: str, **overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "_env_file": None,
        "knowgate_storage_backend": "postgres",
        "knowgate_database_url": url,
        "knowgate_embed_provider": "deterministic",
        "knowgate_chat_provider": "deterministic",
        "knowgate_auto_seed": False,
        "knowgate_auth_mode": "token",
        "knowgate_api_tokens": "{}",
        "knowgate_default_tenant": "acme",
        "knowgate_default_workspace": "main",
        "knowgate_default_roles": "dev_general",
        "knowgate_auth_email_enabled": True,
        "knowgate_auth_email_domains": "example.com",
        "knowgate_auth_pepper": PEPPER,
        "knowgate_public_base_url": "https://knowgate.example.com",
        "knowgate_smtp_host": "smtp.example.com",
        "knowgate_smtp_username": "mailer@example.com",
        "knowgate_smtp_password": SMTP_PASSWORD,
        "knowgate_smtp_from": "no-reply@example.com",
        # 인스턴스 전체 상한은 같은 DB를 쓰는 모든 시험이 함께 쓰므로 기본은 넉넉히 두고, 시험하는 곳에서만 낮춘다
        "knowgate_auth_global_codes_per_hour": 100000,
        "knowgate_auth_global_verify_failures_per_hour": 100000,
        "gemini_api_key": "",
        "jev_api_key": "",
        "typesafe_api_key": "",
    }
    base.update(overrides)
    return Settings(**base)


def _run_parallel(count: int, fn: Callable[[int], str]) -> list[str]:
    """fn(i)를 스레드 count개로 동시에 실행하고 결과 목록을 돌려준다(시작을 맞춰 경합을 키운다)."""
    barrier = threading.Barrier(count)
    results: list[str] = []
    lock = threading.Lock()

    def run(i: int) -> None:
        barrier.wait()
        outcome = fn(i)
        with lock:
            results.append(outcome)

    threads = [threading.Thread(target=run, args=(i,)) for i in range(count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results


def _isolated_clock(days: int) -> FakeClock:
    # 미래 시각으로 옮겨 인스턴스 전체 칸(global)에서 다른 시험의 기록이 창 안에 들어오지 않게 한다
    return FakeClock(utc_now() + timedelta(days=days))


def _drop_future_events(db: str) -> None:
    with _admin(db) as c:
        c.execute("DELETE FROM auth_rate_events WHERE created_at > now() + interval '1 day'")


# ---------------------------------------------------------------------------
# 마이그레이션·권한·RLS
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["plain", "supa"])
def test_003_is_idempotent_with_forced_rls_and_app_only_policies(live: LiveEnv, kind: str) -> None:
    with _admin(live.db(kind)) as c:
        if kind == "supa":
            c.execute(f"SET search_path = {SUPABASE_SEARCH_PATH}")
        for name in ORDER + ORDER:
            _apply(c, name)
        for table in AUTH_TABLES:
            rls = c.execute(
                "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = %s::regclass", (f"public.{table}",)
            ).fetchone()
            assert rls == {"relrowsecurity": True, "relforcerowsecurity": True}
            policies = c.execute(
                "SELECT polname, polcmd, array(SELECT rolname FROM pg_roles WHERE oid = ANY(polroles)) AS roles "
                "FROM pg_policy WHERE polrelid = %s::regclass",
                (f"public.{table}",),
            ).fetchall()
            assert policies == [{"polname": f"{table}_app_policy", "polcmd": "*", "roles": ["knowgate_app"]}]
            # PUBLIC(grantee 0)에는 아무 권한도 없다
            public_acl = c.execute(
                "SELECT count(*) AS n FROM pg_class, aclexplode(relacl) a WHERE oid = %s::regclass AND a.grantee = 0",
                (f"public.{table}",),
            ).fetchone()["n"]
            assert public_acl == 0
        indexes = {
            r["indexname"]
            for r in c.execute("SELECT indexname FROM pg_indexes WHERE tablename = ANY(%s)", (list(AUTH_TABLES),)).fetchall()
        }
        assert {
            "idx_auth_login_codes_email_created",
            "idx_auth_login_codes_created",
            "idx_auth_api_tokens_email_created",
            "idx_auth_rate_events_scope_bucket_created",
            "idx_auth_rate_events_created",
        } <= indexes


def test_app_role_has_minimal_privileges(live: LiveEnv) -> None:
    with _admin(live.plain_db) as c:

        def table_priv(table: str, priv: str) -> bool:
            return c.execute(
                "SELECT has_table_privilege('knowgate_app', %s, %s) AS p", (f"public.{table}", priv)
            ).fetchone()["p"]

        def column_priv(table: str, column: str, priv: str) -> bool:
            return c.execute(
                "SELECT has_column_privilege('knowgate_app', %s, %s, %s) AS p", (f"public.{table}", column, priv)
            ).fetchone()["p"]

        for priv in ("SELECT", "INSERT", "DELETE"):
            assert table_priv("auth_login_codes", priv)
        for priv in ("SELECT", "INSERT"):
            assert table_priv("auth_api_tokens", priv)
        for priv in ("SELECT", "INSERT", "DELETE"):
            assert table_priv("auth_rate_events", priv)
        assert not table_priv("auth_rate_events", "UPDATE")  # 횟수 제한 기록은 고치지 않는다
        for priv in ("TRUNCATE", "REFERENCES", "TRIGGER"):
            for table in AUTH_TABLES:
                assert not table_priv(table, priv)
        assert not table_priv("auth_api_tokens", "DELETE")  # 토큰은 지우지 않고 회수한다
        assert column_priv("auth_login_codes", "attempts", "UPDATE")
        assert column_priv("auth_login_codes", "consumed_at", "UPDATE")
        assert not column_priv("auth_login_codes", "code_hash", "UPDATE")
        assert not column_priv("auth_login_codes", "expires_at", "UPDATE")
        assert column_priv("auth_api_tokens", "last_used_at", "UPDATE")
        assert column_priv("auth_api_tokens", "revoked_at", "UPDATE")
        for column in ("token_hash", "email", "roles", "tenant_id", "expires_at"):
            assert not column_priv("auth_api_tokens", column, "UPDATE")

    # 실제로 앱 롤이 토큰 역할·만료를 바꾸거나 행을 지우지 못한다
    with psycopg.connect(live.app_url(live.plain_db), autocommit=True) as app:
        for stmt in (
            "UPDATE auth_api_tokens SET roles = '{sec_admin}'",
            "UPDATE auth_api_tokens SET expires_at = now() + interval '10 years'",
            "DELETE FROM auth_api_tokens",
        ):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                app.execute(stmt)


def test_supabase_api_roles_are_denied(live: LiveEnv) -> None:
    assert live.supa_anon_before_003 is True  # 흉내 환경이 회수 전에는 권한을 열어 두었다
    with _admin(live.supa_db) as c:
        for role in API_ROLES:
            for table in AUTH_TABLES:
                has = c.execute(
                    "SELECT has_table_privilege(%s, %s, %s) AS p", (role, f"public.{table}", ALL_TABLE_PRIVS)
                ).fetchone()["p"]
                assert has is False, f"{role} still has privileges on {table}"
        for role in API_ROLES:
            for table in AUTH_TABLES:
                c.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(role)))
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    c.execute(sql.SQL("SELECT 1 FROM {} LIMIT 1").format(sql.Identifier(table)))
                c.execute("RESET ROLE")


@pytest.mark.parametrize("kind", ["plain", "supa"])
def test_other_roles_see_no_rows_even_with_grants(live: LiveEnv, kind: str) -> None:
    db = live.db(kind)
    svc = build_email_auth_service(
        _settings(live.app_url(db)), store=PostgresAuthStore(live.app_url(db)), sender=MemoryEmailSender()
    )
    try:
        svc.issue_token("rls-probe@example.com")
    finally:
        svc.store.close()
    with _admin(db) as c:
        # 실수로 권한을 줘도 정책이 knowgate_app에만 있으므로 행이 보이지 않는다(기본 거부)
        c.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(sql.Identifier(live.reader_role)))
        for table in AUTH_TABLES:
            c.execute(sql.SQL("GRANT SELECT ON {} TO {}").format(sql.Identifier(table), sql.Identifier(live.reader_role)))
        assert c.execute("SELECT count(*) AS n FROM auth_api_tokens WHERE email = 'rls-probe@example.com'").fetchone()["n"] == 1
    try:
        with psycopg.connect(live.reader_url(db), row_factory=dict_row) as reader:
            for table in AUTH_TABLES:
                assert reader.execute(sql.SQL("SELECT count(*) AS n FROM {}").format(sql.Identifier(table))).fetchone()["n"] == 0
    finally:
        with _admin(db) as c:
            for table in AUTH_TABLES:
                c.execute(sql.SQL("REVOKE ALL ON {} FROM {}").format(sql.Identifier(table), sql.Identifier(live.reader_role)))
            c.execute(sql.SQL("REVOKE ALL ON SCHEMA public FROM {}").format(sql.Identifier(live.reader_role)))


# ---------------------------------------------------------------------------
# PostgresAuthStore + EmailAuthService
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["plain", "supa"])
def test_email_login_flow_on_postgres(live: LiveEnv, kind: str) -> None:
    db = live.db(kind)
    clock = FakeClock(utc_now())
    sender = MemoryEmailSender()
    store = PostgresAuthStore(live.app_url(db))
    svc = build_email_auth_service(
        _settings(live.app_url(db), knowgate_auth_code_max_attempts=3), store=store, sender=sender, clock=clock
    )
    email = f"user-{uuid4().hex[:6]}@example.com"
    try:
        svc.request_code(email.upper(), IP)
        first = last_code(sender)
        clock.advance(seconds=1)
        svc.request_code(email, IP)  # 이전 코드 무효화
        code = last_code(sender)
        if code == first:
            pytest.skip("두 코드가 우연히 같다(1e-6)")
        with pytest.raises(InvalidLoginCode):
            svc.verify(email, first, IP)
        with _admin(db) as c:
            rows = c.execute(
                "SELECT code_hash, attempts, consumed_at IS NOT NULL AS used FROM auth_login_codes "
                "WHERE email = %s ORDER BY created_at",
                (email,),
            ).fetchall()
        assert [r["used"] for r in rows] == [True, False]
        assert all(code not in r["code_hash"] and first not in r["code_hash"] for r in rows)
        assert rows[1]["attempts"] == 1  # 무효화된 코드 대신 최신 코드에 시도가 기록된다

        issued = svc.verify(email, code, IP)
        assert issued.token.startswith("kg_")
        assert abs(issued.expires_at - (clock.now + timedelta(days=90))) < timedelta(seconds=1)
        with pytest.raises(InvalidLoginCode):
            svc.verify(email, code, IP)  # 재사용 거부

        identity = svc.resolve_token(issued.token)
        assert identity is not None
        assert (identity.user_id, identity.roles, identity.tenant_id) == (email, ("dev_general",), "acme")
        with _admin(db) as c:
            row = c.execute(
                "SELECT token_hash, last_used_at FROM auth_api_tokens WHERE id = %s", (issued.record.id,)
            ).fetchone()
        assert row["token_hash"] == svc.token_hash(issued.token) and issued.token not in row["token_hash"]
        assert abs(row["last_used_at"] - clock.now) < timedelta(seconds=1)

        listed = store.list_tokens(email=email)
        assert [t.id for t in listed] == [issued.record.id]
        assert svc.revoke(email=email) == 1
        assert svc.resolve_token(issued.token) is None
        assert store.list_tokens(email=email) == []
        assert [t.status(clock.now) for t in store.list_tokens(email=email, include_revoked=True)] == ["revoked"]

        # 만료
        later = svc.issue_token(email)
        clock.advance(days=90, seconds=1)
        assert svc.resolve_token(later.token) is None
    finally:
        store.close()


def test_attempt_limit_and_rate_limits_on_postgres(live: LiveEnv) -> None:
    clock = FakeClock(utc_now())
    sender = MemoryEmailSender()
    store = PostgresAuthStore(live.app_url(live.plain_db))
    ip = f"203.0.113.{secrets.randbelow(200) + 1}-{uuid4().hex[:4]}"
    svc = build_email_auth_service(
        _settings(
            live.app_url(live.plain_db),
            knowgate_auth_code_max_attempts=2,
            knowgate_auth_rate_per_ip_hour=4,
            knowgate_auth_rate_per_email_hour=2,
        ),
        store=store,
        sender=sender,
        clock=clock,
    )
    email = f"rate-{uuid4().hex[:6]}@example.com"
    try:
        svc.request_code(email, ip)
        code = last_code(sender)
        wrong = f"{(int(code) + 1) % 1_000_000:06d}"
        for _ in range(2):
            with pytest.raises(InvalidLoginCode):
                svc.verify(email, wrong, ip)
        with pytest.raises(InvalidLoginCode):
            svc.verify(email, code, ip)  # 시도 초과

        svc.request_code(email, ip)  # 이메일 한도 2 도달
        svc.request_code(email, ip)  # 조용히 무시
        assert len(sender.sent) == 2
        svc.request_code("someone@other.test", ip)  # IP 한도 4 도달(비허용 도메인 포함)
        with pytest.raises(RateLimited):
            svc.request_code(email, ip)
        with _admin(live.plain_db) as c:
            ip_events = c.execute(
                "SELECT count(*) AS n FROM auth_rate_events WHERE scope = 'request_ip' AND bucket = %s", (ip,)
            ).fetchone()["n"]
            codes = c.execute("SELECT count(*) AS n FROM auth_login_codes WHERE request_ip = %s", (ip,)).fetchone()["n"]
            stored_other = c.execute(
                "SELECT count(*) AS n FROM auth_login_codes WHERE email = 'someone@other.test'"
            ).fetchone()["n"]
        assert ip_events == 4  # 거부된 요청은 기록을 남기지 않는다
        assert codes == 2 and stored_other == 0  # 이메일 한도 초과·비허용 도메인은 코드를 만들지 않는다
    finally:
        store.close()


def test_request_rate_limits_hold_under_concurrency_on_postgres(live: LiveEnv) -> None:
    """동시 요청이 몰려도 각 한도를 넘지 못한다.

    PostgreSQL 구현은 잠금 없이 "기록 먼저, 집계 나중"이라 몰릴 때는 한도보다 적게 허용될 수 있다(넘지는 않는다).
    그래서 동시 구간은 상한만 확인하고, 이어서 하나씩 보내 거부된 요청의 기록이 남지 않았는지(정확히 한도까지 채워지는지) 본다.
    """
    db = live.plain_db
    clock = _isolated_clock(days=3)
    sender = MemoryEmailSender()
    store = PostgresAuthStore(live.app_url(db), pool_max_size=10)
    svc = build_email_auth_service(
        _settings(
            live.app_url(db),
            knowgate_auth_rate_per_ip_hour=20,
            knowgate_auth_rate_per_email_hour=5,
            knowgate_auth_global_codes_per_hour=12,
        ),
        store=store,
        sender=sender,
        clock=clock,
    )
    ip = f"203.0.113.{secrets.randbelow(200) + 1}"
    tag = uuid4().hex[:6]

    def request_outcome(email: str, client: str) -> str:
        try:
            svc.request_code(email, client)
            return "accepted"
        except RateLimited:
            return "limited"

    try:
        # 1) IP별 한도 20: 같은 IP 60건(비허용 도메인이라 메일 없음)
        outcomes = _run_parallel(60, lambda i: request_outcome(f"ip-{tag}-{i}@other.test", ip))
        accepted = outcomes.count("accepted")
        assert 1 <= accepted <= 20, outcomes
        while request_outcome(f"ip-{tag}-seq-{accepted}@other.test", ip) == "accepted":
            accepted += 1
            assert accepted <= 20
        assert accepted == 20
        with _admin(db) as c:
            ip_events = c.execute(
                "SELECT count(*) AS n FROM auth_rate_events WHERE scope = 'request_ip' AND bucket = %s", (ip,)
            ).fetchone()["n"]
        assert ip_events == 20  # 한도를 넘은 요청의 기록은 지워져 쌓이지 않는다

        # 2) 이메일별 한도 5: 같은 이메일을 서로 다른 IP 30곳에서
        email = f"burst-{tag}@example.com"
        _run_parallel(30, lambda i: request_outcome(email, f"198.51.100.{i + 1}"))
        burst_sent = len(sender.sent)
        assert burst_sent <= 5 and all(m.to == email for m in sender.sent)
        for i in range(10):
            request_outcome(email, f"198.51.100.{i + 101}")
        assert len(sender.sent) == 5
        with _admin(db) as c:
            rows = c.execute(
                "SELECT consumed_at IS NULL AS active FROM auth_login_codes WHERE email = %s", (email,)
            ).fetchall()
        assert len(rows) == 5 and sum(r["active"] for r in rows) == 1  # 유효한 코드는 최신 하나뿐

        # 3) 인스턴스 전체 발급 상한 12: 이미 5건, 서로 다른 이메일·IP 20건이 몰려도 합계 12건을 넘지 않는다
        _run_parallel(20, lambda i: request_outcome(f"global-{tag}-{i}@example.com", f"192.0.2.{i + 1}"))
        assert len(sender.sent) <= 12
        for i in range(20):
            request_outcome(f"global-{tag}-seq-{i}@example.com", f"192.0.2.{i + 101}")
        assert len(sender.sent) == 12
    finally:
        store.close()
        _drop_future_events(db)


def test_verify_limits_hold_under_concurrency_on_postgres(live: LiveEnv) -> None:
    db = live.plain_db
    sender = MemoryEmailSender()
    store = PostgresAuthStore(live.app_url(db), pool_max_size=10)
    tag = uuid4().hex[:6]
    try:
        # 1) 코드당 시도 수 5: 서로 다른 IP 40곳에서 동시에 대입해도 5회만 비교한다(시도 차지는 문장 하나로 원자적)
        attempts_svc = build_email_auth_service(
            _settings(live.app_url(db), knowgate_auth_code_max_attempts=5),
            store=store,
            sender=sender,
            clock=_isolated_clock(days=5),
        )
        email = f"guess-{tag}@example.com"
        attempts_svc.request_code(email, "198.51.100.1")
        code = last_code(sender)
        outcomes = _run_parallel(
            40,
            lambda i: _verify_outcome(attempts_svc, email, f"{(int(code) + i + 1) % 1_000_000:06d}", f"198.51.100.{i + 10}"),
        )
        assert outcomes.count("invalid") == 40
        with _admin(db) as c:
            attempts = c.execute("SELECT attempts FROM auth_login_codes WHERE email = %s", (email,)).fetchone()["attempts"]
        assert attempts == 5
        _drop_future_events(db)

        limits_svc = build_email_auth_service(
            _settings(
                live.app_url(db),
                knowgate_auth_verify_failures_per_ip_hour=7,
                knowgate_auth_global_verify_failures_per_hour=20,
            ),
            store=store,
            sender=sender,
            clock=_isolated_clock(days=7),
        )
        # 2) IP별 실패 상한 7: 한 IP에서 동시에 30번(허용 도메인의 아무 주소로)
        ip = f"203.0.113.{secrets.randbelow(200) + 1}"
        outcomes = _run_parallel(30, lambda i: _verify_outcome(limits_svc, f"any-{tag}-{i}@example.com", "000000", ip))
        failures = outcomes.count("invalid")
        assert 1 <= failures <= 7 and outcomes.count("ok") == 0, outcomes
        while _verify_outcome(limits_svc, f"any-{tag}-seq-{failures}@example.com", "000000", ip) == "invalid":
            failures += 1
            assert failures <= 7
        assert failures == 7

        # 3) 인스턴스 전체 실패 상한 20(IP 상한 7 중 7건 사용): IP 30곳에서 몰려도 합계 20건을 넘지 않고,
        #    상한에 이르면 다른 IP의 맞는 코드도 잠시 거부한다
        outcomes = _run_parallel(
            30, lambda i: _verify_outcome(limits_svc, f"dist-{tag}-{i}@example.com", "000000", f"192.0.2.{i + 1}")
        )
        total = failures + outcomes.count("invalid")
        assert total <= 20, outcomes
        i = 0
        while _verify_outcome(limits_svc, f"dist-{tag}-seq-{i}@example.com", "000000", f"192.0.2.{i + 101}") == "invalid":
            total += 1
            i += 1
            assert total <= 20
        assert total == 20
        email2 = f"late-{tag}@example.com"
        limits_svc.request_code(email2, "198.51.100.200")
        with pytest.raises(RateLimited):
            limits_svc.verify(email2, last_code(sender), "198.51.100.201")
    finally:
        store.close()
        _drop_future_events(db)


def _verify_outcome(svc: Any, email: str, code: str, ip: str) -> str:
    try:
        svc.verify(email, code, ip)
        return "ok"
    except InvalidLoginCode:
        return "invalid"
    except RateLimited:
        return "limited"


def test_redeem_is_atomic_and_send_failure_invalidates_code_on_postgres(live: LiveEnv) -> None:
    db = live.plain_db
    clock = FakeClock(utc_now())
    store = PostgresAuthStore(live.app_url(db))
    tag = uuid4().hex[:6]
    try:
        # 토큰 저장이 실패하면(같은 해시) 코드 소모도 되돌려진다
        existing = ApiTokenRecord(
            id=uuid4(), token_hash=f"dup-{tag}", email=f"redeem-{tag}@example.com", roles=("dev_general",),
            tenant_id="acme", label="", created_at=clock.now, expires_at=clock.now + timedelta(days=1),
        )
        store.insert_token(existing)
        code = LoginCodeRecord(
            id=uuid4(), email=f"redeem-{tag}@example.com", code_hash="x" * 64, request_ip=IP,
            created_at=clock.now, expires_at=clock.now + timedelta(minutes=10),
        )
        store.insert_code(code, invalidate_previous=True, now=clock.now)
        clash = ApiTokenRecord(**{**existing.__dict__, "id": uuid4()})
        with pytest.raises(psycopg.errors.UniqueViolation):
            store.redeem_code(code.id, now=clock.now, token=clash)
        with _admin(db) as c:
            row = c.execute("SELECT consumed_at FROM auth_login_codes WHERE id = %s", (code.id,)).fetchone()
        assert row["consumed_at"] is None
        fresh = ApiTokenRecord(**{**existing.__dict__, "id": uuid4(), "token_hash": f"fresh-{tag}"})
        assert store.redeem_code(code.id, now=clock.now, token=fresh) is True
        assert store.redeem_code(code.id, now=clock.now, token=ApiTokenRecord(**{**fresh.__dict__, "id": uuid4(), "token_hash": f"again-{tag}"})) is False

        # 발송에 실패한 코드는 바로 무효화된다
        class _Failing:
            def send(self, to: str, subject: str, body: str) -> None:
                raise ConnectionRefusedError("smtp down")

        svc = build_email_auth_service(_settings(live.app_url(db)), store=store, sender=_Failing(), clock=clock)
        email = f"bounce-{tag}@example.com"
        svc.request_code(email, IP)
        with _admin(db) as c:
            row = c.execute("SELECT consumed_at FROM auth_login_codes WHERE email = %s", (email,)).fetchone()
        assert row["consumed_at"] is not None
    finally:
        store.close()


def test_auth_store_refuses_privileged_role(live: LiveEnv) -> None:
    store = PostgresAuthStore(live.admin_url(live.plain_db))
    with pytest.raises(RuntimeError, match="Forced RLS"):
        store.open()
    store.close()


# ---------------------------------------------------------------------------
# CLI·HTTP (postgres 백엔드)
# ---------------------------------------------------------------------------


def test_cli_tokens_on_postgres(live: LiveEnv, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = _settings(live.app_url(live.plain_db))
    email = f"cli-{uuid4().hex[:6]}@example.com"
    # 발급 토큰에는 관리자 역할을 줄 수 없다(아무것도 저장하지 않음)
    assert cli_main(["tokens", "issue", "--email", email, "--roles", "sec_admin"], settings=cfg) == 2
    capsys.readouterr()
    assert cli_main(["tokens", "issue", "--email", email, "--roles", "ops_oncall", "--ttl-days", "3"], settings=cfg) == 0
    token = capsys.readouterr().out.strip()
    assert token.startswith("kg_")
    assert cli_main(["tokens", "list", "--email", email, "--json"], settings=cfg) == 0
    [row] = json.loads(capsys.readouterr().out)
    assert row["roles"] == ["ops_oncall"] and row["status"] == "active" and row["label"] == "cli-issued"
    assert cli_main(["tokens", "revoke", "--id", row["id"]], settings=cfg) == 0
    assert "[REVOKED] 1건" in capsys.readouterr().out
    assert cli_main(["tokens", "list", "--email", email, "--include-revoked", "--json"], settings=cfg) == 0
    assert json.loads(capsys.readouterr().out)[0]["status"] == "revoked"


def test_cli_tokens_without_003_reports_migration(live: LiveEnv, capsys: pytest.CaptureFixture[str]) -> None:
    db = f"kg_auth_no003_{uuid4().hex[:8]}"
    with _admin() as c:
        c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(db)))
    try:
        with _admin(db) as c:
            _apply(c, "001_init.sql")
            _apply(c, "002_supabase_hardening.sql")
        assert cli_main(["tokens", "list"], settings=_settings(live.app_url(db))) == 2
        assert "003_auth.sql" in capsys.readouterr().err
    finally:
        with _admin() as c:
            c.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(db)))


def test_http_login_with_postgres_backend_shares_pool(live: LiveEnv) -> None:
    cfg = _settings(live.app_url(live.plain_db))
    sender = MemoryEmailSender()
    # 설정 경로(create_app이 서비스를 만들고 지식 저장소 풀을 공유)를 그대로 쓰되 메일만 메모리로 보낸다
    with patch("knowgate.auth.factory.build_email_sender", return_value=sender):
        app = create_app(cfg)
    assert app.state.auth_service.store._repo is app.state.repo  # noqa: SLF001
    email = f"web-{uuid4().hex[:6]}@example.com"
    try:
        client = TestClient(app)
        assert client.post("/auth/login/request", json={"email": email}).status_code == 202
        resp = client.post("/auth/login/verify", json={"email": email, "code": last_code(sender)})
        assert resp.status_code == 200, resp.text
        token = resp.json()["token"]
        headers = {"Authorization": f"Bearer {token}"}
        rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_knowgate_documents", "arguments": {}}}
        mcp = client.post("/mcp", json=rpc, headers=headers)
        assert mcp.status_code == 200 and mcp.json()["result"]["isError"] is False
        assert client.get("/api/v1/documents", headers=headers).status_code == 200
        app.state.auth_service.revoke(email=email)
        assert client.post("/mcp", json=rpc, headers=headers).status_code == 401
        assert client.get("/api/v1/documents", headers=headers).status_code == 401
    finally:
        app.state.repo.close()


def test_http_self_service_token_management_on_postgres(live: LiveEnv) -> None:
    cfg = _settings(live.app_url(live.plain_db))
    sender = MemoryEmailSender()
    with patch("knowgate.auth.factory.build_email_sender", return_value=sender):
        app = create_app(cfg)
    email = f"self-{uuid4().hex[:6]}@example.com"
    other = f"other-{uuid4().hex[:6]}@example.com"
    rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_knowgate_documents", "arguments": {}}}
    try:
        client = TestClient(app)

        def login(addr: str, purpose: str = "token") -> dict[str, Any]:
            assert client.post("/auth/login/request", json={"email": addr}).status_code == 202
            resp = client.post("/auth/login/verify", json={"email": addr, "code": last_code(sender), "purpose": purpose})
            assert resp.status_code == 200, resp.text
            return resp.json()

        old = login(email)
        other_tok = login(other)
        managed = login(email, "manage")
        assert "token" not in managed
        auth = {"Authorization": f"Bearer {managed['session']}"}
        listed = client.post("/auth/tokens/list", json={}, headers=auth).json()["tokens"]
        assert [t["id"] for t in listed] == [old["token_id"]]
        assert client.post("/auth/tokens/revoke", json={"id": other_tok["token_id"]}, headers=auth).json() == {"revoked": 0}
        assert client.post("/auth/tokens/revoke", json={"all": True}, headers=auth).json() == {"revoked": 1}
        assert client.post("/mcp", json=rpc, headers={"Authorization": f"Bearer {old['token']}"}).status_code == 401
        assert client.post("/mcp", json=rpc, headers={"Authorization": f"Bearer {other_tok['token']}"}).status_code == 200
        with _admin(live.plain_db) as c:
            rows = c.execute(
                "SELECT count(*) AS n FROM auth_api_tokens WHERE email = %s AND revoked_at IS NOT NULL", (email,)
            ).fetchone()
        assert rows["n"] == 1
    finally:
        app.state.repo.close()


def test_live_membership_migration_cli_and_employee_policy(live, capsys):
    from knowgate.domain.models import DocumentCreateRequest, KnowledgeTier

    db = live.supa_db
    with _admin(db) as conn:
        _apply(conn, "011_membership.sql")
        _apply(conn, "011_membership.sql")
        for role in API_ROLES:
            assert not conn.execute(
                "SELECT has_table_privilege(%s, 'public.auth_role_grants', 'SELECT') AS allowed",
                (role,),
            ).fetchone()["allowed"]
    cfg = _settings(live.app_url(db), knowgate_authz_mode="membership")
    email = "scoped-member@example.com"
    audit = ["--actor", "operator@example.com", "--reason", "Verify workspace membership"]
    assert cli_main(["members", "add", "--email", email, *audit], settings=cfg) == 0
    assert cli_main(["members", "grant", "--email", email, "--role", "dev", "--workspace", "lab", *audit],
                    settings=cfg) == 0
    capsys.readouterr()
    assert cli_main(["members", "list", "--email", email], settings=cfg) == 0
    assert json.loads(capsys.readouterr().out)[0]["grants"] == [{"role": "dev", "workspace_id": "lab"}]
    sender = MemoryEmailSender()
    service = build_email_auth_service(cfg, sender=sender)
    try:
        store = service.store
        service.request_code(email, None)
        token = service.verify(email, last_code(sender)).token
        assert service.resolve_token(token).membership.grants[0].workspace_id == "lab"
        app = create_app(cfg, email_auth=service)
        try:
            for workspace, role in (("lab", "dev"), ("lab", "design"), ("main", "dev")):
                app.state.knowledge_service.ingest_document(DocumentCreateRequest(
                    tenant_id="acme", workspace_id=workspace, title=f"{workspace}-{role}",
                    content="Synthetic deployment procedure", tier=KnowledgeTier.GROUP, allowed_roles=[role],
                ))
            client = TestClient(app)
            headers = {"Authorization": f"Bearer {token}"}
            lab = client.get("/api/v1/documents", headers=headers, params={"workspace_id": "lab"})
            assert [document["title"] for document in lab.json()] == ["lab-dev"]
            main = client.get("/api/v1/documents", headers=headers)
            assert main.status_code == 403
        finally:
            app.state.repo.close()
        service.request_code(email, None)
        stale_code = last_code(sender)
        verified = service.open_manage_session(email)
        browser = service.open_browser_session(verified, None)
        assert browser is not None
        assert cli_main(["members", "suspend", "--email", email, *audit], settings=cfg) == 0
        assert cli_main(["members", "reactivate", "--email", email, *audit], settings=cfg) == 0
        assert service.resolve_token(token) is None
        assert service.resolve_browser_session(browser.session) is None
        assert service.resolve_manage_session(verified.session) is None
        with pytest.raises(InvalidLoginCode):
            service.verify(email, stale_code)

        store.set_employee_disabled("acme", email, disabled=True, actor="operator@example.com", now=utc_now())
        with pytest.raises(ValueError, match="employee access"):
            service.issue_token(email)
        store.set_employee_disabled("acme", email, disabled=False, actor="operator@example.com", now=utc_now())
        new_token = service.issue_token(email).token
        assert service.resolve_token(new_token) is not None
    finally:
        service.store.close()
