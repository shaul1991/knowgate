"""HUB-778 PR 6: what the contract tests of the healing API leave open.

The sessions that the real logins store in PostgreSQL, the failed targets where attempts share ids, a role that row
security does not stop, a server that nobody answers, and the places of the two requests that may read.
"""

# ruff: noqa: F811 - the fixtures
from __future__ import annotations

import asyncio
import random
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, urlsplit
from uuid import UUID, uuid4

import httpx
import psycopg
import pytest
from auth_helpers import last_code, make_service
from fastapi import FastAPI
from fastapi.testclient import TestClient
from healing_api import (
    OWNER,
    PASSWORD,
    PATHS,
    SUMMARY,
    URL,
    client_of,
    close_all,
    host,
    own_log,
    settings,
)
from healing_pg import pg, rows  # noqa: F401 - pg is a fixture
from pydantic import TypeAdapter, ValidationError
from test_oidc_sso import _gen_rsa_jwk, _sign_id_token

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.api.app import create_app
from knowgate.auth.mailer import MemoryEmailSender
from knowgate.auth.postgres_store import PostgresAuthStore
from knowgate.domain import healing as h
from knowgate.domain.healing_policy import compute_circuit_breaker_states
from knowgate.healing.history import HealingOverview, PostgresHealingHistory
from knowgate.healing.web import register_healing_routes
from knowgate.improve.types import Name

COLLEAGUE = "colleague@" + "example.com"
HOUR = timedelta(hours=1)


@pytest.fixture
def tenant() -> Iterator[str]:
    yield f"hub778-pr6-{uuid4().hex[:12]}"
    close_all()


@pytest.fixture
def served(pg: SimpleNamespace, tenant: str) -> Iterator[Any]:
    """The application with the login store that the server itself builds. Nothing is in memory."""
    apps: list[FastAPI] = []

    def build(**changes: Any) -> tuple[FastAPI, TestClient]:
        app = create_app(settings(tenant, pg.dsn, **changes))
        apps.append(app)
        assert isinstance(app.state.auth_service.store, PostgresAuthStore)
        return app, TestClient(app, base_url=URL, raise_server_exceptions=False)

    yield build
    for app in apps:
        app.state.repo.close()


# --- The owner, by the real logins -----------------------------------------------------------------------------------


def test_pg_the_owner_gets_in_with_an_email_login_however_the_address_is_typed(pg: SimpleNamespace, tenant: str, served: Any) -> None:
    app, client = served()
    auth = app.state.auth_service
    auth.sender = MemoryEmailSender()

    def log_in(typed: str) -> Any:
        auth.request_code(typed, "192.0.2.1")
        return auth.verify_for_management(typed, last_code(auth.sender), "192.0.2.1")

    def codes(session: Any) -> list[int]:
        """With the management session, and with the cookie whose session is a row in the database."""
        cookie = auth.open_browser_session(session, None).session
        return [client.get(path, headers=headers).status_code for path in PATHS for headers in (
            {"Authorization": f"Bearer {session.session}"}, {"Cookie": f"__Host-knowgate-session={cookie}"})]

    owner = log_in(f"  {OWNER.title()} ")
    assert codes(owner) == [200] * 4
    assert codes(log_in(COLLEAGUE)) == [403] * 4
    cookie = {"Cookie": f"__Host-knowgate-session={auth.open_browser_session(owner, None).session}"}
    assert client.get(SUMMARY, headers=cookie).status_code == 200
    auth.store.set_employee_disabled(tenant, OWNER, disabled=True, actor="test", now=auth.now())
    for headers in (cookie, {"Authorization": f"Bearer {owner.session}"}):
        assert client.get(SUMMARY, headers=headers).status_code == 401, "an account that is switched off"


def test_pg_the_owner_gets_in_with_single_sign_on_alone(served: Any) -> None:
    issuer = "https://idp.example.com"
    key, public = _gen_rsa_jwk("kid-1")
    token: dict[str, str] = {}

    def provider(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={
            "/.well-known/openid-configuration": {
                "issuer": issuer, "authorization_endpoint": f"{issuer}/authorize", "token_endpoint": f"{issuer}/token",
                "jwks_uri": f"{issuer}/jwks"},
            "/jwks": {"keys": [public]}, "/token": {"access_token": "at", **token}}[request.url.path])

    app, client = served(
        knowgate_auth_email_enabled=False, knowgate_auth_oidc_enabled=True, knowgate_auth_oidc_issuer=issuer,
        knowgate_auth_oidc_client_id="client", knowgate_auth_oidc_client_secret="synthetic-client-secret")
    app.state.oidc_service._http_client = httpx.Client(transport=httpx.MockTransport(provider))
    for claimed, code in ((OWNER.upper(), 200), (COLLEAGUE, 403)):
        asked = parse_qs(urlsplit(client.get("/auth/oidc/login", follow_redirects=False).headers["location"]).query)
        token["id_token"] = _sign_id_token(
            key, kid="kid-1", iss=issuer, aud="client", nonce=asked["nonce"][0], email=claimed)
        back = client.get(f"/auth/oidc/callback?code=c&state={asked['state'][0]}", follow_redirects=False)
        assert back.status_code == 302, back.text
        assert [client.get(path).status_code for path in PATHS] == [code, code], "by the cookie of the callback"


def test_pg_single_sign_on_does_not_open_the_routes_in_demo_mode(served: Any) -> None:
    """In demo mode only an email login is ignored: single sign-on alone still builds the login service."""
    sso = {"knowgate_auth_email_enabled": False, "knowgate_auth_oidc_enabled": True,
           "knowgate_auth_oidc_issuer": "https://idp.example.com", "knowgate_auth_oidc_client_id": "client",
           "knowgate_auth_oidc_client_secret": "synthetic-client-secret"}
    for auth_mode, code in (("token", 401), ("demo", 404)):
        _, client = served(knowgate_auth_mode=auth_mode, **sso)
        assert [client.get(path).status_code for path in PATHS] == [code, code], auth_mode


# --- The failed targets ----------------------------------------------------------------------------------------------


def _unfinished(events: list[h.HealingEvent], failures: int) -> int:
    """Written apart from the implementation: walk back from the newest event until every failure that counts was seen."""
    ended = {event.attempt_id for event in events if event.event_kind not in ("started", "breaker_reset")}
    found = 0
    for event in sorted(events, key=lambda event: event.occurred_at, reverse=True):
        lost = event.event_kind == "started" and event.attempt_id not in ended
        if failures and (lost or event.event_kind == "failed"):
            found, failures = found + lost, failures - 1
    return found


@pytest.mark.parametrize("seed", range(12))
def test_pg_the_failed_targets_agree_with_the_policy_for_every_role(pg: SimpleNamespace, tenant: str, seed: int) -> None:
    """Few targets, times and attempt ids, so that they collide: an attempt that ends for another target or action, twice,
    before it starts, at the same time as a reset, or in the future. Another tenant has the same ids."""
    luck, start, other = random.Random(seed), datetime.now(UTC) - 6 * HOUR, f"{tenant}-b"
    attempts = [uuid4() for _ in range(40)]
    kinds = ["started"] * 5 + ["failed"] * 3 + ["healed", "contained", "skipped", "breaker_reset"]
    with pg.admin.cursor() as cur:
        cur.executemany(
            """INSERT INTO public.healing_events (tenant_id, event_id, run_id, attempt_id, event_kind, action_kind,
                   target_key, reason_code, actor, note, occurred_at)
               VALUES (%s, gen_random_uuid(), gen_random_uuid(), %s, %s, %s, %s, 'some_reason', %s, %s, %s)""",
            [(luck.choice([tenant, tenant, other]), luck.choice(attempts), kind, luck.choice(list(h.HealingActionKind)),
              f"target-{luck.randint(0, 25)}", *(("owner", "checked") if kind == "breaker_reset" else ("loop", None)),
              start + luck.choice([0, 1, 2, 3, 4, 5, 48]) * HOUR)
             for kind in luck.choices(kinds, k=220)])
    events = [h.HealingEvent.model_validate(row, strict=False)
              for row in rows(pg, "healing_events", tenant, "occurred_at, event_id")]
    with PostgresKnowledgeRepository(pg.admin_dsn, allow_privileged_role=True) as privileged:
        for repo in (pg.repo, privileged):
            seen = PostgresHealingHistory(repo).overview(tenant)
            expected = {key: state for key, state in compute_circuit_breaker_states(events, now=seen.evaluated_at).items()
                        if state.consecutive_failures}
            assert {(one.breaker.action, one.breaker.target_key): one.breaker for one in seen.failed_targets} == expected
            assert len(expected) == len(seen.failed_targets) > 5
            for one in seen.failed_targets:
                own = [event for event in events
                       if (event.action_kind, event.target_key) == (one.breaker.action, one.breaker.target_key)]
                assert one.unfinished_attempts == _unfinished(own, one.breaker.consecutive_failures)
            assert seen.last_event_at == events[-1].occurred_at


def test_pg_a_page_has_only_the_rows_of_its_tenant_for_a_role_without_row_security(pg: SimpleNamespace, tenant: str) -> None:
    at = datetime.now(UTC) - HOUR
    for owner in (tenant, f"{tenant}-b"):
        for number in range(6):
            pg.admin.execute(
                """INSERT INTO public.healing_events (tenant_id, event_id, run_id, attempt_id, event_kind, action_kind,
                       target_key, reason_code, actor, occurred_at)
                   VALUES (%s, %s, gen_random_uuid(), gen_random_uuid(), 'skipped', 'backfill_ledger_documents', 'doc-1',
                       'some_reason', 'loop', %s)""", (owner, UUID(int=number), at))
    with PostgresKnowledgeRepository(pg.admin_dsn, allow_privileged_role=True) as privileged:
        page = PostgresHealingHistory(privileged).events(tenant, limit=100, before=(at, UUID(int=4)))
    assert [(event.tenant_id, event.event_id.int) for event in page] == [(tenant, number) for number in (3, 2, 1, 0)]


def test_pg_an_overview_is_of_one_moment(pg: SimpleNamespace, tenant: str) -> None:
    """Another run writes between its first two statements. What the first could not see, the second must not show."""
    late: list[str] = []

    class Interrupted(psycopg.Cursor[Any]):
        def execute(self, query: Any, *args: Any, **kwargs: Any) -> Any:
            done = super().execute(query, *args, **kwargs)
            if "healing_events" in query and not late:
                late.append(tenant)
                pg.admin.execute(
                    """INSERT INTO public.healing_events (tenant_id, event_id, run_id, attempt_id, event_kind, action_kind,
                           target_key, reason_code, actor)
                       VALUES (%s, gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), 'started',
                           'backfill_ledger_documents', 'doc-1', 'some_reason', 'loop')""", (tenant,))
            return done

    @contextmanager
    def connect() -> Iterator[Any]:
        with pg.repo._connect() as conn:
            usual, conn.cursor_factory = conn.cursor_factory, Interrupted
            try:
                yield conn
            finally:
                conn.cursor_factory = usual

    seen = PostgresHealingHistory(SimpleNamespace(_connect=connect)).overview(tenant)
    assert late and (seen.failed_targets, seen.last_event_at) == ((), None)
    after = PostgresHealingHistory(pg.repo).overview(tenant)
    assert len(after.failed_targets) == 1 and after.last_event_at is not None


# --- What an error may say -------------------------------------------------------------------------------------------


def test_a_server_that_does_not_answer_is_not_named(tenant: str, caplog: pytest.LogCaptureFixture) -> None:
    """The contract replaces the connection. Here it is a real one that is refused, with the real words of psycopg."""
    with_owner = host(tenant)
    answers = [with_owner.get(path) for path in PATHS]
    assert [answer.status_code for answer in answers] == [503, 503]
    assert answers[0].json()["errors"] == ["probe_unavailable", "ledger_unreadable"]
    assert answers[1].json() == {"detail": "the request could not be completed"}
    said = "\n".join([own_log(caplog), *(answer.text for answer in answers)])
    for secret in (PASSWORD, "nobody", "127.0.0.1", "refused", "PostgreSQL", OWNER):
        assert secret not in said, secret
    assert "healing request failed: RuntimeError" in said


@pytest.mark.parametrize("name", ["a", "a" * 200, "a" * 201, "a b", "a\tb", "a\u00e9", "~!", "a\x7f"], ids=ascii)
def test_the_routes_need_a_tenant_that_the_budget_can_have(name: str) -> None:
    try:
        TypeAdapter(Name).validate_python(name)
        expected = 401
    except ValidationError:
        expected = 404
    try:
        assert host(name).get(SUMMARY, email=None).status_code == expected
    finally:
        close_all()


# --- The two places --------------------------------------------------------------------------------------------------


class _History:
    def __init__(self) -> None:
        self.entered, self.gate, self.error = threading.Semaphore(0), threading.Event(), False

    def overview(self, _tenant: str) -> HealingOverview:
        self.entered.release()
        assert self.gate.wait(60)
        if self.error:
            raise RuntimeError
        return HealingOverview(evaluated_at=datetime.now(UTC), last_event_at=None, failed_targets=(), chronic_actions=frozenset())

    def events(self, _tenant: str, **_: Any) -> tuple[h.HealingEvent, ...]:
        self.overview(_tenant)
        return ()


class _Probe:
    name = "budget"

    def probe(self, _tenant: str) -> h.HealthProbeResult:
        return h.HealthProbeResult(probe=self.name, status=h.ProbeStatus.OK, anomalies=())


def test_no_refused_failed_or_abandoned_request_keeps_a_place() -> None:
    auth, *_ = make_service()
    history, app = _History(), FastAPI()
    register_healing_routes(app, auth=auth, history=history, probes=[_Probe()], owner=("acme", OWNER), mode="observe")
    login = {"Authorization": f"Bearer {auth.open_manage_session(OWNER).session}"}
    single = client_of(app, auth)

    async def fill_and_overflow(client: httpx.AsyncClient, *, abandon: bool) -> list[int]:
        """Two requests that read, and what the next ones get meanwhile."""
        history.gate.clear()
        busy = [asyncio.create_task(client.get(path, headers=login)) for path in PATHS]
        try:
            for _ in busy:
                assert await asyncio.to_thread(history.entered.acquire, timeout=30), "both places are free"
            if abandon:
                for task in busy:
                    task.cancel()
                await asyncio.sleep(0)
            # Their queries still run, so the places are not free yet.
            for path in (*PATHS, *PATHS):
                assert (await client.get(path, headers=login)).status_code == 429
        finally:
            history.gate.set()
        done = await asyncio.gather(*busy, return_exceptions=True)
        return [answer.status_code for answer in done if isinstance(answer, httpx.Response)]

    async def run() -> None:
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url=URL, timeout=60) as client:
            assert await fill_and_overflow(client, abandon=False) == [200, 200]
            await fill_and_overflow(client, abandon=True)
            for _ in range(200):  # until the threads of the abandoned ones are through
                both = await asyncio.gather(*(client.get(path, headers=login) for path in PATHS))
                if [answer.status_code for answer in both] == [200, 200]:
                    break
                await asyncio.sleep(0.02)
            while history.entered.acquire(blocking=False):
                pass
            assert await fill_and_overflow(client, abandon=False) == [200, 200]

    asyncio.run(run())
    history.error = True
    for path in PATHS:
        for _ in range(3):
            assert single.get(path, email=None).status_code == 401
            assert single.get(path, email=COLLEAGUE).status_code == 403
            assert single.get(path, unknown="1").status_code == 422
            assert single.get(path).status_code == 503
    history.error = False
    while history.entered.acquire(blocking=False):
        pass
    asyncio.run(run())
