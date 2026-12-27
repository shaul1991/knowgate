"""RustSSO 콘솔 저장소(040_rustsso_console_sessions.sql, PostgresRustSsoStore)의 계약.

비특권 앱 롤로 접속한 PostgreSQL에서 테넌트 격리, 최소 권한, 흐름의 1회 소비, 세션 교체와 만료, 백채널 로그아웃의
원자성을 확인한다. 임시 데이터베이스와 Supabase API 롤을 만들어야 하므로 KNOWGATE_LIVE_PG_ADMIN_URL(버려도 되는
클러스터의 superuser URL)이 필요하다. 없을 때의 규칙은 tests/hub_pg.py와 같다.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import timedelta
from typing import Any
from uuid import uuid4

import hub_pg
import psycopg
import pytest
from psycopg import errors, sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from psycopg.rows import dict_row
from test_rustsso_oidc import CLIENT_ID, ISSUER, OTHER_SUB, ROW, SUB, Env, Key, logout_claims, make_config, refused

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.auth import rustsso_oidc as rp
from knowgate.auth.rustsso_store import PostgresRustSsoStore, RustSsoFlowHandle

MIGRATION = hub_pg.MIGRATIONS / "040_rustsso_console_sessions.sql"
FLOWS, SESSIONS, JTIS = TABLES = ("rustsso_oidc_flows", "rustsso_console_sessions", "rustsso_backchannel_jtis")
API_ROLES = ("anon", "authenticated", "service_role")
PRIVILEGES = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
RACES = 8


@dataclass
class Live:
    store: PostgresRustSsoStore
    app_dsn: str
    admin: psycopg.Connection[dict[str, Any]]  # superuser라서 RLS를 거치지 않는다
    seeded: tuple[str, RustSsoFlowHandle, str]  # 두 번째 적용 전에 만든 (테넌트, 흐름, 세션)

    def rows(self, table: str, tenant_id: str) -> list[dict[str, Any]]:
        return self.admin.execute(
            sql.SQL("SELECT * FROM public.{} WHERE tenant_id = %s").format(sql.Identifier(table)), (tenant_id,)
        ).fetchall()

    def shift(self, table: str, column: str, tenant_id: str, seconds: float) -> None:
        """시각을 DB 시계 기준으로 옮긴다."""
        self.admin.execute(
            sql.SQL("UPDATE public.{} SET {} = clock_timestamp() + make_interval(secs => %s) WHERE tenant_id = %s").format(
                sql.Identifier(table), sql.Identifier(column)
            ),
            (seconds, tenant_id),
        )

    @contextmanager
    def app(self, tenant_id: str | None) -> Iterator[psycopg.Connection[dict[str, Any]]]:
        """스토어를 거치지 않는 앱 롤 세션. tenant_id가 None이면 app.tenant_id를 설정하지 않는다."""
        with psycopg.connect(self.app_dsn, row_factory=dict_row, autocommit=True) as conn:
            if tenant_id is not None:
                conn.execute("SELECT set_config('app.tenant_id', %s, false)", (tenant_id,))
            yield conn


@pytest.fixture(scope="module")
def live() -> Iterator[Live]:
    admin_url = os.getenv(hub_pg.ADMIN_ENV)
    if not admin_url:
        hub_pg.missing_postgres()
    made_roles: list[str] = []
    try:
        with hub_pg.provisioned_dsn(admin_url) as dsn:
            database = conninfo_to_dict(dsn)["dbname"]
            with (
                psycopg.connect(make_conninfo(admin_url, dbname=database), autocommit=True, row_factory=dict_row) as admin,
                PostgresKnowledgeRepository(dsn, pool_max_size=RACES) as repo,
            ):
                store = PostgresRustSsoStore(repo)
                admin.execute(MIGRATION.read_text(encoding="utf-8"))
                tenant_id = "tenant-seeded"
                seeded = (tenant_id, store.create_flow(tenant_id, make_flow()), store.create_session_and_rotate(make_login(tenant_id)))
                logout_with(store, tenant_id, make_logout(subject=OTHER_SUB))
                # 새 테이블에 API 롤 권한이 붙은 Supabase를 흉내 낸 뒤, 행이 있는 채로 다시 적용한다.
                for role in API_ROLES:
                    if admin.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone() is None:
                        admin.execute(sql.SQL("CREATE ROLE {} NOLOGIN").format(sql.Identifier(role)))
                        made_roles.append(role)
                for table in TABLES:
                    for grantee in ("PUBLIC", *API_ROLES, "knowgate_app"):
                        admin.execute(sql.SQL("GRANT ALL ON public.{} TO {}").format(sql.Identifier(table), sql.SQL(grantee)))
                admin.execute(MIGRATION.read_text(encoding="utf-8"))
                yield Live(store, dsn, admin, seeded)
    finally:
        with psycopg.connect(admin_url, autocommit=True) as admin:
            for role in made_roles:
                admin.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))


@pytest.fixture
def tenant() -> str:
    return f"tenant-{uuid4().hex[:10]}"


def make_flow(**changes: object) -> rp.RustSsoLoginFlow:
    values = {
        **{"issuer": ISSUER, "client_id": CLIENT_ID, "redirect_uri": "https://console.example.com/auth/oidc/callback"},
        **{"state": "state-value", "nonce": "nonce-value", "code_verifier": "verifier-value"},
        **{"next_path": rp.DEFAULT_NEXT_PATH, "expires_at": int(time.time()) + 200},
    }
    return rp.RustSsoLoginFlow(**{**values, **changes})


def config_for(tenant_id: str, /, **changes: object) -> rp.RustSsoConsoleConfig:
    return make_config([{**ROW, "tenant_id": tenant_id, **changes}])


def make_login(tenant_id: str, *, sub: str = SUB, sid: str | None = "session-1", **changes: object) -> rp.RustSsoLogin:
    now = int(time.time())
    values = {
        "identity": rp.RustSsoIdentity(
            issuer=ISSUER, subject=sub, sid=sid, auth_time=now - 60, issued_at=now, expires_at=now + 300
        ),
        "binding": config_for(tenant_id, sub=sub).bindings[0],
        **{"next_path": rp.DEFAULT_NEXT_PATH, "refresh_outstanding": False},
    }
    return rp.RustSsoLogin(**{**values, **changes})


def make_logout(**changes: object) -> rp.RustSsoLogout:
    now = int(time.time())
    values = {"issuer": ISSUER, "subject": None, "sid": None, "jti": uuid4().hex, "issued_at": now, "expires_at": now + 120}
    return rp.RustSsoLogout(**{**values, **changes})


def logout_with(store: PostgresRustSsoStore, tenant_id: str, logout: rp.RustSsoLogout) -> int:
    """서명 검증을 뺀 검증기. jti를 묻는 방식은 `validate_logout_token`과 같다."""

    def validate(consume_jti: Callable[[str, str, int], bool]) -> rp.RustSsoLogout:
        if consume_jti(logout.issuer, logout.jti, logout.expires_at) is not True:
            raise rp.RustSsoAuthError("replayed_token")
        return logout

    return store.apply_backchannel_logout(tenant_id, validate)


def consume(live: Live, tenant_id: str, handle: RustSsoFlowHandle, **changes: object) -> rp.RustSsoLoginFlow | None:
    values = {"flow_id": handle.flow_id, "browser_binding": handle.browser_binding, "state": "state-value", **changes}
    return live.store.consume_flow_atomically(tenant_id, **values)


def valid(live: Live, tenant_id: str, session_id: object, /, **changes: object):
    return live.store.validate_and_touch_session(
        tenant_id, session_id, binding_for=config_for(tenant_id, **changes).binding_for
    )


def race(*calls: Callable[[], Any]) -> list[Any]:
    """호출들을 동시에 시작해 결과나 예외를 순서대로 돌려준다."""
    barrier, results = threading.Barrier(len(calls)), [None] * len(calls)

    def run(index: int) -> None:
        barrier.wait(timeout=10)
        try:
            results[index] = calls[index]()
        except Exception as exc:  # noqa: BLE001 - 어떤 예외인지는 호출한 쪽이 확인한다
            results[index] = exc

    threads = [threading.Thread(target=run, args=(index,)) for index in range(len(calls))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert not any(thread.is_alive() for thread in threads)
    return results


# --- 스키마, 권한, 테넌트 격리 ----------------------------------------------------------------


def test_second_apply_keeps_existing_rows_usable(live: Live) -> None:
    tenant_id, handle, session_id = live.seeded
    assert [len(live.rows(table, tenant_id)) for table in TABLES] == [1, 1, 1]
    assert valid(live, tenant_id, session_id) is not None
    assert consume(live, tenant_id, handle) is not None


def test_second_apply_leaves_only_the_least_privileges(live: Live) -> None:
    app = {FLOWS: {"SELECT", "INSERT", "DELETE"}, SESSIONS: {"SELECT", "INSERT"}, JTIS: {"SELECT", "INSERT"}}
    updatable = {
        FLOWS: {"consumed_at"},
        SESSIONS: {"last_seen_at", "idle_expires_at", "revoked_at", "revoke_reason"},
        JTIS: set(),
    }
    for table in TABLES:
        flags = live.admin.execute(
            "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = %s::regclass", (f"public.{table}",)
        ).fetchone()
        assert flags == {"relrowsecurity": True, "relforcerowsecurity": True}
        for role in ("knowgate_app", *API_ROLES):  # PUBLIC에 준 권한이 남았다면 모든 롤에서 드러난다
            held = {p for p in PRIVILEGES if live.admin.execute(
                "SELECT has_table_privilege(%s, %s, %s) AS held", (role, f"public.{table}", p)
            ).fetchone()["held"]}
            columns = {row["attname"] for row in live.admin.execute(
                "SELECT attname FROM pg_attribute WHERE attrelid = %s::regclass AND attnum > 0 AND NOT attisdropped"
                " AND has_column_privilege(%s, attrelid, attnum, 'UPDATE')", (f"public.{table}", role),
            )}
            assert (held, columns) == ((app[table], updatable[table]) if role == "knowgate_app" else (set(), set()))
        grantees = {row["roles"][0] for row in live.admin.execute(
            "SELECT roles::text[] AS roles FROM pg_policies WHERE schemaname = 'public' AND tablename = %s", (table,)
        )}
        assert grantees == {"knowgate_app"}


@pytest.mark.parametrize(
    "statement",
    [
        f"UPDATE public.{FLOWS} SET expires_at = expires_at + interval '1 hour'",
        f"UPDATE public.{FLOWS} SET nonce = 'other'",
        f"UPDATE public.{SESSIONS} SET absolute_expires_at = absolute_expires_at + interval '1 hour'",
        f"UPDATE public.{SESSIONS} SET binding_version = 9",
        f"DELETE FROM public.{SESSIONS}",
        f"UPDATE public.{JTIS} SET expires_at = clock_timestamp()",
        f"DELETE FROM public.{JTIS}",
        f"TRUNCATE public.{JTIS}",
        f"ALTER TABLE public.{SESSIONS} NO FORCE ROW LEVEL SECURITY",
    ],
)
def test_app_role_cannot_rewrite_history(live: Live, statement: str) -> None:
    with live.app(live.seeded[0]) as conn, pytest.raises(errors.InsufficientPrivilege):
        conn.execute(statement)


def test_database_refuses_to_reopen_a_used_flow_or_revoked_session(live: Live, tenant: str) -> None:
    handle, session_id = live.store.create_flow(tenant, make_flow()), live.store.create_session_and_rotate(make_login(tenant))
    with live.app(tenant) as conn:
        assert conn.execute(f"DELETE FROM public.{FLOWS}").rowcount == 0  # 만료 전에는 지울 수 없다
        with pytest.raises(errors.InsufficientPrivilege):
            conn.execute(f"UPDATE public.{FLOWS} SET consumed_at = NULL")
        assert consume(live, tenant, handle) and live.store.revoke_session(tenant, session_id)
        assert conn.execute(f"UPDATE public.{FLOWS} SET consumed_at = NULL").rowcount == 0
        assert conn.execute(f"UPDATE public.{SESSIONS} SET revoked_at = NULL, revoke_reason = NULL").rowcount == 0


def test_rows_are_invisible_and_unwritable_across_tenants(live: Live, tenant: str) -> None:
    other = f"{tenant}-other"
    handle, session_id = live.store.create_flow(tenant, make_flow()), live.store.create_session_and_rotate(make_login(tenant))
    logout = make_logout(subject=OTHER_SUB)
    logout_with(live.store, tenant, logout)
    for scope in (other, "", None):
        with live.app(scope) as conn:
            for table in TABLES:
                assert conn.execute(f"SELECT count(*) AS n FROM public.{table}").fetchone()["n"] == 0
            assert conn.execute(f"UPDATE public.{SESSIONS} SET last_seen_at = clock_timestamp()").rowcount == 0
            with pytest.raises(errors.InsufficientPrivilege):
                conn.execute(
                    f"INSERT INTO public.{JTIS} (tenant_id, issuer, jti_hash, expires_at) VALUES (%s, 'i', %s, now())",
                    (tenant, "a" * 64),
                )
    assert consume(live, other, handle) is None
    assert valid(live, other, session_id) is None
    assert live.store.revoke_session(other, session_id) is False
    assert logout_with(live.store, other, make_logout(subject=SUB)) == 0
    assert logout_with(live.store, other, logout) == 0  # 다른 테넌트의 jti 기록은 재사용으로 치지 않는다
    assert valid(live, tenant, session_id) and consume(live, tenant, handle)


def test_tenant_context_does_not_outlive_the_call(live: Live, tenant: str) -> None:
    live.store.create_session_and_rotate(make_login(tenant))
    with live.store._repo._connect() as conn:
        assert not conn.execute("SELECT current_setting('app.tenant_id', true) AS t").fetchone()["t"]
    for blank in ("", " ", None):
        with pytest.raises(ValueError, match="tenant_id"):
            live.store.revoke_session(blank, "session")


def test_presented_identifiers_are_stored_only_as_hashes(live: Live, tenant: str) -> None:
    handle, session_id = live.store.create_flow(tenant, make_flow()), live.store.create_session_and_rotate(make_login(tenant))
    logout = make_logout(subject=OTHER_SUB)
    logout_with(live.store, tenant, logout)
    stored = repr([live.rows(table, tenant) for table in TABLES])
    for secret in (handle.flow_id, handle.browser_binding, "state-value", session_id, logout.jti):
        assert secret not in stored
    assert handle.flow_id not in repr(handle) and handle.browser_binding not in repr(handle)


# --- 로그인 흐름 ------------------------------------------------------------------------------


def test_consumed_flow_satisfies_the_callback_check_and_is_single_use(live: Live, tenant: str) -> None:
    flow = make_flow()
    handle = live.store.create_flow(tenant, flow)
    restored = consume(live, tenant, handle)
    assert restored == flow
    params = [("state", "state-value"), ("iss", ISSUER), ("code", "code-value")]
    assert rp.validate_callback(config_for(tenant), restored, params, now=int(time.time())) == "code-value"
    assert consume(live, tenant, handle) is None


def test_another_browser_cannot_use_or_burn_the_flow(live: Live, tenant: str) -> None:
    handle, other = (live.store.create_flow(tenant, make_flow()) for _ in range(2))
    for binding in (other.browser_binding, "", None, "\udcff"):
        assert consume(live, tenant, handle, browser_binding=binding) is None
    for flow_id in (other.flow_id, "unknown", "", None, "\udcff"):
        assert consume(live, tenant, handle, flow_id=flow_id) is None
    assert consume(live, tenant, handle) is not None


@pytest.mark.parametrize("state", ["wrong", "", None])
def test_wrong_state_spends_the_attempt(live: Live, tenant: str, state: str | None) -> None:
    handle = live.store.create_flow(tenant, make_flow())
    assert consume(live, tenant, handle, state=state) is None
    assert consume(live, tenant, handle) is None


def test_flow_expiry_uses_the_database_clock_and_is_capped(live: Live, tenant: str) -> None:
    handle = live.store.create_flow(tenant, make_flow(expires_at=int(time.time()) + 86_400))
    [row] = live.rows(FLOWS, tenant)
    assert row["expires_at"] - row["created_at"] <= timedelta(seconds=rp.FLOW_TTL_SECONDS + 1)
    live.shift(FLOWS, "expires_at", tenant, -0.001)
    assert consume(live, tenant, handle) is None


def test_new_login_deletes_only_expired_flows_of_the_same_tenant(live: Live, tenant: str) -> None:
    other = f"{tenant}-other"
    for tenant_id in (tenant, other):
        live.store.create_flow(tenant_id, make_flow())
        live.shift(FLOWS, "expires_at", tenant_id, -1)
    kept = live.store.create_flow(tenant, make_flow())
    live.store.create_flow(tenant, make_flow())
    assert (len(live.rows(FLOWS, tenant)), len(live.rows(FLOWS, other))) == (2, 1)
    assert consume(live, tenant, kept) is not None


def test_concurrent_consumption_has_one_winner(live: Live, tenant: str) -> None:
    flow = make_flow()
    for _ in range(5):
        handle = live.store.create_flow(tenant, flow)
        results = race(*[lambda h=handle: consume(live, tenant, h)] * RACES)
        assert sorted(results, key=lambda r: r is None) == [flow] + [None] * (RACES - 1)


# --- 콘솔 세션 --------------------------------------------------------------------------------


def test_session_records_the_login_and_its_limits(live: Live, tenant: str) -> None:
    login = make_login(tenant)
    session = valid(live, tenant, live.store.create_session_and_rotate(login))
    assert (session.tenant_id, session.issuer, session.subject, session.user_id) == (tenant, ISSUER, SUB, "owner")
    assert (session.binding_version, session.sid) == (1, "session-1")
    assert session.auth_time.timestamp() == login.identity.auth_time
    [row] = live.rows(SESSIONS, tenant)
    assert row["absolute_expires_at"] - row["created_at"] == timedelta(hours=1)
    assert timedelta(minutes=15) <= row["idle_expires_at"] - row["created_at"] < timedelta(minutes=16)


def test_optional_claims_and_an_outstanding_refresh_token_do_not_block_the_session(live: Live, tenant: str) -> None:
    login = make_login(tenant, sid=None, refresh_outstanding=True)
    login = replace(login, identity=replace(login.identity, auth_time=None))
    session = valid(live, tenant, live.store.create_session_and_rotate(login))
    assert (session.sid, session.auth_time) == (None, None)


def test_login_revokes_only_the_previous_session_of_the_same_subject(live: Live, tenant: str) -> None:
    first = live.store.create_session_and_rotate(make_login(tenant))
    neighbour = live.store.create_session_and_rotate(make_login(tenant, sub=OTHER_SUB))
    elsewhere = live.store.create_session_and_rotate(make_login(f"{tenant}-other"))
    second = live.store.create_session_and_rotate(make_login(tenant))
    assert valid(live, tenant, first) is None and valid(live, tenant, second)
    assert valid(live, tenant, neighbour, sub=OTHER_SUB) and valid(live, f"{tenant}-other", elsewhere)
    assert sorted(str(row["revoke_reason"]) for row in live.rows(SESSIONS, tenant)) == ["None", "None", "rotated"]


def test_failed_login_keeps_the_previous_session(live: Live, tenant: str) -> None:
    session_id = live.store.create_session_and_rotate(make_login(tenant))
    broken = make_login(tenant)
    broken = replace(broken, identity=replace(broken.identity, auth_time=10**30))  # 폐기 뒤의 INSERT가 실패한다
    with pytest.raises(psycopg.Error):
        live.store.create_session_and_rotate(broken)
    mixed = replace(broken, identity=replace(broken.identity, subject=OTHER_SUB))
    with pytest.raises(ValueError, match="same subject"):
        live.store.create_session_and_rotate(mixed)
    assert valid(live, tenant, session_id)


def test_concurrent_logins_leave_one_live_session(live: Live, tenant: str) -> None:
    results = race(*[lambda: live.store.create_session_and_rotate(make_login(tenant))] * RACES)
    assert all(isinstance(result, str) for result in results)
    assert sum(valid(live, tenant, session_id) is not None for session_id in results) == 1


def test_touch_slides_the_idle_limit_but_never_past_the_absolute_one(live: Live, tenant: str) -> None:
    session_id = live.store.create_session_and_rotate(make_login(tenant))
    live.shift(SESSIONS, "idle_expires_at", tenant, 5)
    session = valid(live, tenant, session_id)
    assert session.idle_expires_at - session.last_seen_at > timedelta(minutes=14)
    live.shift(SESSIONS, "idle_expires_at", tenant, 5)
    live.shift(SESSIONS, "absolute_expires_at", tenant, 60)
    session = valid(live, tenant, session_id)
    assert session.idle_expires_at == session.absolute_expires_at


@pytest.mark.parametrize("columns", [("idle_expires_at",), ("idle_expires_at", "absolute_expires_at")])
def test_expired_session_is_refused_and_not_revived(live: Live, tenant: str, columns: tuple[str, ...]) -> None:
    session_id = live.store.create_session_and_rotate(make_login(tenant))
    for column in columns:
        live.shift(SESSIONS, column, tenant, -0.001)
    before = live.rows(SESSIONS, tenant)
    assert valid(live, tenant, session_id) is None
    assert live.rows(SESSIONS, tenant) == before


@pytest.mark.parametrize("changes", [{"version": 2}, {"user_id": "someone"}, {"sub": OTHER_SUB}, {"tenant_id": "moved"}])
def test_session_is_refused_when_its_binding_changed(live: Live, tenant: str, changes: dict) -> None:
    session_id = live.store.create_session_and_rotate(make_login(tenant))
    before = live.rows(SESSIONS, tenant)
    assert valid(live, tenant, session_id, **changes) is None
    assert live.rows(SESSIONS, tenant) == before
    assert valid(live, tenant, session_id)


def test_local_logout_revokes_once(live: Live, tenant: str) -> None:
    session_id = live.store.create_session_and_rotate(make_login(tenant))
    for unknown in ("unknown", "", None, "\udcff"):
        assert live.store.revoke_session(tenant, unknown) is False
        assert valid(live, tenant, unknown) is None
    assert valid(live, tenant, session_id)
    assert live.store.revoke_session(tenant, session_id) is True
    assert valid(live, tenant, session_id) is None
    assert live.store.revoke_session(tenant, session_id) is False
    assert live.rows(SESSIONS, tenant)[0]["revoke_reason"] == "local_logout"


# --- 백채널 로그아웃 --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("target", "revoked"),
    [
        ({"subject": SUB}, True),
        ({"sid": "session-1"}, True),
        ({"subject": SUB, "sid": "session-1"}, True),
        ({"subject": SUB, "sid": "session-9"}, False),
        ({"subject": OTHER_SUB, "sid": "session-1"}, False),
        ({"subject": SUB, "issuer": "https://other.example.com"}, False),
    ],
)
def test_logout_revokes_the_session_every_given_value_matches(live: Live, tenant: str, target: dict, revoked: bool) -> None:
    session_id = live.store.create_session_and_rotate(make_login(tenant))
    neighbour = live.store.create_session_and_rotate(make_login(tenant, sub=OTHER_SUB, sid="session-2"))
    assert logout_with(live.store, tenant, make_logout(**target)) == int(revoked)
    assert (valid(live, tenant, session_id) is None) == revoked
    assert valid(live, tenant, neighbour, sub=OTHER_SUB)
    assert len(live.rows(JTIS, tenant)) == 1  # 맞는 세션이 없어도 토큰은 소비된다


def test_replayed_logout_is_refused_and_leaves_a_newer_session(live: Live, tenant: str) -> None:
    live.store.create_session_and_rotate(make_login(tenant))
    logout = make_logout(subject=SUB)
    assert logout_with(live.store, tenant, logout) == 1
    session_id = live.store.create_session_and_rotate(make_login(tenant))
    with refused("replayed_token"):
        logout_with(live.store, tenant, logout)
    assert valid(live, tenant, session_id)


def test_concurrent_delivery_of_one_logout_is_applied_once(live: Live, tenant: str) -> None:
    live.store.create_session_and_rotate(make_login(tenant))
    logout = make_logout(subject=SUB)
    results = race(*[lambda: logout_with(live.store, tenant, logout)] * RACES)
    assert results.count(1) == 1
    assert [r.reason for r in results if isinstance(r, rp.RustSsoAuthError)] == ["replayed_token"] * (RACES - 1)


def test_failed_revocation_rolls_the_jti_back_so_redelivery_works(live: Live, tenant: str) -> None:
    session_id = live.store.create_session_and_rotate(make_login(tenant))
    logout = make_logout(subject=SUB)
    live.admin.execute(
        "CREATE FUNCTION public.refuse_revocation() RETURNS trigger LANGUAGE plpgsql AS"
        " $$ BEGIN RAISE EXCEPTION 'injected'; END $$;"
        f" CREATE TRIGGER refuse_revocation BEFORE UPDATE ON public.{SESSIONS}"
        " FOR EACH ROW EXECUTE FUNCTION public.refuse_revocation()"
    )
    try:
        with pytest.raises(errors.RaiseException, match="injected"):
            logout_with(live.store, tenant, logout)
    finally:
        live.admin.execute("DROP FUNCTION public.refuse_revocation() CASCADE")
    assert live.rows(JTIS, tenant) == []
    assert valid(live, tenant, session_id)
    assert logout_with(live.store, tenant, logout) == 1
    assert valid(live, tenant, session_id) is None


def test_validator_must_consume_the_jti(live: Live, tenant: str) -> None:
    session_id = live.store.create_session_and_rotate(make_login(tenant))
    with pytest.raises(RuntimeError, match="without consuming"):
        live.store.apply_backchannel_logout(tenant, lambda _consume: make_logout(subject=SUB))
    assert valid(live, tenant, session_id)


def test_signed_logout_token_goes_through_the_real_validator(live: Live, tenant: str, monkeypatch: pytest.MonkeyPatch) -> None:
    key = Key("ed-1")
    env = Env(key)
    env.now = now = int(time.time())
    session_id = live.store.create_session_and_rotate(make_login(tenant))

    def deliver(signer: Key, **changes: object) -> int:
        token = signer.sign(logout_claims(iat=now - 1, exp=now + 120, **changes), typ="logout+jwt")
        return live.store.apply_backchannel_logout(
            tenant, lambda consume_jti: env.client.validate_logout_token(token, consume_jti=consume_jti)
        )

    with monkeypatch.context() as patch:  # 위조된 토큰은 DB 연결을 빌리기 전에 거부된다
        patch.setattr(live.store, "_tx", lambda _tenant: pytest.fail("a forged token reached the database"))
        with refused("invalid_signature"):
            deliver(Key("ed-1"))
    assert valid(live, tenant, session_id)
    assert deliver(key) == 1
    assert valid(live, tenant, session_id) is None
    with refused("replayed_token"):
        deliver(key)
