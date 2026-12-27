"""운영 상태 집계(/status/api/execution)와 소유자 승인함의 작업 결정 대기 목록을 분리하는 계약.

상태 화면은 숫자만 보고, 결정 대기 항목은 본인 확인을 마친 소유자의 승인함에만 나온다. 어느 쪽도 원장을 바꾸지 않는다.
PostgreSQL 준비 규칙은 tests/cycle_pg.py에 있다.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import hub_pg
import pytest
from cycle_pg import COLUMNS, LEDGER_TABLES, apply_migrations, cycle_dsn  # noqa: F401 - cycle_dsn은 fixture다
from fastapi import FastAPI
from fastapi.testclient import TestClient
from psycopg import errors
from psycopg.conninfo import make_conninfo
from test_approval_inbox import ORIGIN, Authenticator
from test_execution_1d import OTHER_SHA, SHA, expire, session
from test_execution_30 import add, fault
from test_status_page import _base_settings, _make_rsa_keypair, _sign_cf_jwt
from webauthn import verify_registration_response
from webauthn.helpers import base64url_to_bytes

import knowgate.status.web as status_web
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.api.app import create_app
from knowgate.approvals import ApprovalRelayService, PostgresApprovalStore
from knowgate.approvals.browser_push import InboxStore, digest, encode
from knowgate.approvals.inbox import configure_inbox
from knowgate.approvals.inbox_login import SESSION, InboxLogin
from knowgate.approvals.models import ApprovalCreateRequest
from knowgate.approvals.notifiers import ResendEmailNotifier
from knowgate.config import Settings
from knowgate.status.cf_access import CloudflareAccessVerifier
from knowgate.status.execution import (
    MAX_WAITS,
    ExecutionCounts,
    ExecutionReadPort,
    ExecutionWait,
    NodeCounts,
)
from knowgate.tasks.execution_store import PostgresExecutionStore
from knowgate.tasks.scheduler import (
    DENIED_PREFIX,
    PLAN_NODE,
    POLICY_WAIT_PREFIX,
    WAITING_PREFIX,
)
from knowgate.tasks.store import PostgresTaskStateStore

PATH = "/status/api/execution"
OWNER = "owner@example.com"
SECRET = "s3cret-reason"
COUNTS = ExecutionCounts("enforce", NodeCounts(0, 1, 0, 1, 2, 0), 0, 0)
DTO = {
    "version": 1, "mode": "enforce", "nodes": {"pending": 0, "running": 1, "expired": 0, "blocked": 1, "done": 2, "failed": 0},
    "open_stops": 0, "unconfirmed_effects": 0,
}


class FakePort:
    """읽기 포트 대역. 무엇을 물었는지 기록하고, 예외를 주면 던진다."""

    def __init__(self, counts: Any = COUNTS, waits: Any = ()) -> None:
        self.answers, self.calls = {"counts": counts, "waiting": waits}, []

    def _answer(self, *call: str) -> Any:
        self.calls.append(call)
        if isinstance(answer := self.answers[call[0]], Exception):
            raise answer
        return answer

    def counts(self, tenant_id: str) -> Any:
        return self._answer("counts", tenant_id)

    def waiting(self, tenant_id: str, user_id: str) -> Any:
        return self._answer("waiting", tenant_id, user_id)


# 상태 API: 등록과 인증 경계


@pytest.fixture(scope="module")
def access() -> SimpleNamespace:
    private, jwk = _make_rsa_keypair("kid-3c")
    keys: dict[str, Any] = {"answer": {"keys": [jwk]}}

    def fetch(_url: str) -> dict[str, Any]:
        if isinstance(keys["answer"], Exception):
            raise keys["answer"]
        return keys["answer"]

    def verifier() -> CloudflareAccessVerifier:
        return CloudflareAccessVerifier(
            team_domain="example.cloudflareaccess.com", aud="test-aud-123", allowed_emails=frozenset({OWNER}), jwks_fetcher=fetch,
        )

    def headers(email: str = OWNER) -> dict[str, str]:
        return {"Cf-Access-Jwt-Assertion": _sign_cf_jwt(private, kid="kid-3c", email=email)}

    return SimpleNamespace(verifier=verifier, headers=headers, keys=keys, jwks=keys["answer"])


@pytest.fixture
def status_app(access: SimpleNamespace) -> Callable[..., FastAPI]:
    """실제 앱의 상태 서비스를 쓰되, 라우트를 등록하기 전에 읽기 포트를 둔다."""

    def build(port: object | None, **settings: Any) -> FastAPI:
        verifier = access.verifier()
        donor = create_app(_base_settings(knowgate_status_page_enabled=True, **settings), status_verifier=verifier)
        app = FastAPI()
        if port is not None:
            app.state.execution_cycle = port
        status_web.register_status_routes(app, donor.state.status_service, verifier=verifier, usage_store=donor.state.usage_store)
        return app

    return build


def test_route_and_marker_exist_only_with_a_configured_port(
    access: SimpleNamespace, status_app: Callable[..., FastAPI], tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    index = tmp_path / "index.html"
    index.write_text('<div id="root" data-console="react" data-orchestration="off"></div>', encoding="utf-8")
    monkeypatch.setattr(status_web, "_DIST_INDEX_PATH", index)
    off, on = status_app(None), status_app(FakePort())
    default = create_app(_base_settings(knowgate_status_page_enabled=True), status_verifier=access.verifier())
    for app in (off, default):
        client = TestClient(app)
        assert client.get(PATH, headers=access.headers()).status_code == 404
        assert "data-execution" not in client.get("/status", headers=access.headers()).text
    client = TestClient(on)
    assert 'data-console="react" data-execution="on"' in client.get("/status", headers=access.headers()).text
    assert "data-execution" not in client.get("/status/legacy", headers=access.headers()).text
    assert [route.path for route in on.routes if route.path != PATH] == [route.path for route in off.routes]
    assert on.openapi()["paths"] == off.openapi()["paths"]


def test_status_returns_only_the_versioned_counts_of_the_default_tenant(
    access: SimpleNamespace, status_app: Callable[..., FastAPI],
) -> None:
    port = FakePort()
    client = TestClient(status_app(port))
    reply = client.get(PATH, headers=access.headers() | {"X-Demo-Tenant": "other", "X-Demo-User": "other"})
    assert (reply.status_code, reply.json(), port.calls) == (200, DTO, [("counts", "personal")])
    assert "no-store" in reply.headers["cache-control"]
    for selector in ("tenant=other", "tenant_id=personal", "user=u", "x"):
        refused = client.get(f"{PATH}?{selector}", headers=access.headers())
        assert refused.status_code == 400 and "no-store" in refused.headers["cache-control"]
    assert client.post(PATH, headers=access.headers()).status_code == 405
    assert port.calls == [("counts", "personal")]


def test_cf_access_is_checked_before_the_ledger_and_nothing_else_opens_status(
    access: SimpleNamespace, status_app: Callable[..., FastAPI],
) -> None:
    port = FakePort()
    client = TestClient(status_app(port))
    credentials: list[tuple[int, dict[str, str]]] = [
        (401, {}), (401, {"Cf-Access-Jwt-Assertion": "garbage"}), (403, access.headers("other@example.com")),
        (401, {"Authorization": "Bearer tok"}),  # 앱 토큰
        (401, {"Authorization": "Bearer kgmobile_" + "a" * 43}),
        (401, {"Authorization": "Bearer " + access.headers()["Cf-Access-Jwt-Assertion"]}),  # NHI처럼 Bearer로 낸 JWT
        (401, {"Cookie": f"{SESSION}=anything"}),  # 승인함 로그인
    ]
    for code, headers in credentials:
        reply = client.get(PATH + "?tenant=other", headers=headers)
        assert reply.status_code == code and "no-store" in reply.headers["cache-control"], headers
    access.keys["answer"] = OSError("keys down")
    try:
        assert TestClient(status_app(port)).get(PATH, headers=access.headers()).status_code == 503
    finally:
        access.keys["answer"] = access.jwks
    assert port.calls == []


@pytest.mark.parametrize("answer", [RuntimeError(SECRET), errors.QueryCanceled(SECRET), DTO, None])
def test_unreadable_counts_are_a_503_without_details(
    access: SimpleNamespace, status_app: Callable[..., FastAPI], caplog: pytest.LogCaptureFixture, answer: Any,
) -> None:
    caplog.set_level(logging.DEBUG)
    client = TestClient(status_app(FakePort(counts=answer)))
    reply = client.get(PATH, headers=access.headers())
    assert (reply.status_code, reply.json()) == (503, {"detail": "Execution status temporarily unavailable"})
    assert "no-store" in reply.headers["cache-control"] and SECRET not in reply.text + caplog.text
    assert client.get("/status/api", headers=access.headers()).status_code == 200  # 나머지 상태 화면은 그대로다


def test_read_port_refuses_a_bad_configuration_and_blank_scopes() -> None:
    for mode in ("off", "", "Enforce", None):
        with pytest.raises(ValueError, match="mode"):
            ExecutionReadPort(None, mode=mode)  # type: ignore[arg-type]
    port = ExecutionReadPort(None, mode="observe")  # type: ignore[arg-type]
    for blank in ("", "  ", None):
        with pytest.raises(ValueError, match="tenant_id"):
            port.counts(blank)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="tenant_id"):
            port.waiting(blank, "user")  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="user_id"):
            port.waiting("tenant", blank)  # type: ignore[arg-type]


# PostgreSQL


class Ledger:
    """한 테넌트의 원장과 Task Hub 상태를 실제 스토어로 채운다."""

    def __init__(self, dsn: str, repo: PostgresKnowledgeRepository, tenant: str = "") -> None:
        self.dsn, self.repo, self.tenant = dsn, repo, tenant or f"tenant-{uuid4().hex[:10]}"
        self.store, self.hub = PostgresExecutionStore(repo), PostgresTaskStateStore(repo)

    def hold(self, key: str, user: str = "user") -> None:
        self.hub.claim(
            tenant_id=self.tenant, task_key=key, device="m4", agent="a", user_id=user, lease_minutes=30, force=True, lease_id=uuid4(),
        )

    def node(self, key: str, node_id: str) -> None:
        self.store.add_node(self.tenant, key, node_id, repo=f"org/{key}-{node_id}", write_paths=[f"src/{node_id}"])

    def run(self, key: str, node_id: str) -> dict[str, Any]:
        self.node(key, node_id)
        return self.store.claim_node(self.tenant, key, node_id, holder="executor")

    def end(self, key: str, node_id: str, status: str, reason: str | None = None) -> None:
        lease = self.run(key, node_id)["lease_id"]
        self.store.finish_node(self.tenant, key, node_id, lease, status=status, blocked_reason=reason)

    def wait(self, key: str, node_id: str, reason: str = POLICY_WAIT_PREFIX + SECRET) -> None:
        self.end(key, node_id, "blocked", reason)

    def sql(self, statement: str, *args: Any) -> None:
        with session(self.dsn, self.tenant) as conn:
            conn.execute(statement, args)

    def contents(self) -> list[Any]:
        tables = (*LEDGER_TABLES, *COLUMNS, "task_hub_state")
        with session(self.dsn, self.tenant) as conn:
            return [conn.execute(f"SELECT t::text AS row FROM public.{table} t ORDER BY 1").fetchall() for table in tables]


@pytest.fixture
def repo(cycle_dsn: str) -> Iterator[PostgresKnowledgeRepository]:  # noqa: F811
    with PostgresKnowledgeRepository(cycle_dsn, pool_max_size=4) as opened:
        yield opened


def numbers(port: ExecutionReadPort, tenant: str) -> tuple[int, ...]:
    counts = port.counts(tenant)
    nodes = counts.nodes
    return (nodes.pending, nodes.running, nodes.expired, nodes.blocked, nodes.done, nodes.failed, counts.open_stops, counts.unconfirmed_effects)


def waits(port: ExecutionReadPort, tenant: str, user: str = "user") -> list[tuple[str, str]]:
    return [(wait.task_key, wait.node_id) for wait in port.waiting(tenant, user)]


def test_cycle_pg_3c(
    cycle_dsn: str, repo: PostgresKnowledgeRepository, access: SimpleNamespace, status_app: Callable[..., FastAPI],  # noqa: F811
) -> None:
    one, two = Ledger(cycle_dsn, repo), Ledger(cycle_dsn, repo)
    port = ExecutionReadPort(repo, mode="enforce")
    assert numbers(port, one.tenant) == (0,) * 8 and waits(port, one.tenant) == []

    # 두 테넌트가 같은 작업 키와 노드 이름을 쓴다
    one.hold("EXE-1")
    two.hold("EXE-1")
    two.hold("EXE-2", "other")
    one.sql(
        "INSERT INTO public.task_execution_nodes (tenant_id, task_key, node_id, repo, depends_on) VALUES (%s, 'EXE-1', %s, 'org/app', '{x}')",
        one.tenant, PLAN_NODE,
    )
    one.node("EXE-1", "todo")
    one.end("EXE-1", "ok", "done")
    one.end("EXE-1", "bad", "failed")
    one.wait("EXE-1", "ask")
    two.wait("EXE-1", "ask")
    two.wait("EXE-2", "ask")
    live = one.run("EXE-1", "live")
    assert numbers(port, one.tenant) == (1, 1, 0, 1, 1, 1, 0, 0)  # @plan은 세지 않는다
    assert numbers(port, two.tenant) == (0, 0, 0, 2, 0, 0, 0, 0)

    # 증거와 외부 효과가 여러 건이어도 노드 수는 늘지 않는다
    one.store.checkpoint(one.tenant, "EXE-1", "live", live["lease_id"], last_step="built", next_action="ship", head_sha=SHA)
    for run_id in ("run-1", "run-2", "run-2"):
        one.store.record_evidence(
            one.tenant, "EXE-1", "live", attempt=1, lease_id=live["lease_id"], base_sha=OTHER_SHA, head_sha=SHA, contract_digest="c",
            policy_digest="p", verifier="ci", run_id=run_id, source="trusted_ci", result="pass", artifact_digest="a",
        )
    for target in ("prod", "prod", "stage", "docs"):  # 같은 효과를 다시 시도해도 한 건이다
        effect = one.store.record_intent(
            one.tenant, "EXE-1", "live", live["lease_id"], action="deploy", target=target, target_version=SHA, payload={"token": SECRET},
        )
    one.store.confirm_effect(one.tenant, effect["effect_key"], {"id": SECRET})
    assert numbers(port, one.tenant) == (1, 1, 0, 1, 1, 1, 0, 2)

    # 조회 사이에 lease가 끝나면 만료로만 센다
    expire(cycle_dsn, one.tenant, "live")
    assert numbers(port, one.tenant) == (1, 0, 1, 1, 1, 1, 0, 2)

    assert waits(port, one.tenant) == [("EXE-1", "ask")]

    # 멈춘 작업: P0 한 건, 또는 한 노드의 P1 네 건. 한 작업에서 여러 노드가 멈춰도 한 건이다
    with session(cycle_dsn, one.tenant) as conn:
        for seq in range(1, 5):
            assert port.counts(one.tenant).open_stops == 0
            add(conn, "task_execution_faults", fault(one.tenant, node_id="bad", seq=seq, attempt=seq))
        assert port.counts(one.tenant).open_stops == 1
        add(conn, "task_execution_faults", fault(one.tenant, node_id="live", severity="P0", code="scope"))
        assert port.counts(one.tenant).open_stops == 1
        one.end("EXE-3", "n1", "failed")
        add(conn, "task_execution_faults", fault(one.tenant, task_key="EXE-3", severity="P1"))
        assert port.counts(one.tenant).open_stops == 1
        add(conn, "task_execution_faults", fault(one.tenant, task_key="EXE-3", seq=2, attempt=2, severity="P0", code="unsafe"))
    assert numbers(port, one.tenant) == (1, 0, 1, 1, 1, 2, 2, 2)
    assert numbers(port, two.tenant) == (0, 0, 0, 2, 0, 0, 0, 0)

    # 결정 대기 목록은 테넌트와 사용자마다 따로다
    assert waits(port, one.tenant) == []  # 멈춘 작업은 답을 받아도 나아가지 못하므로 묻지 않는다
    assert waits(port, two.tenant) == [("EXE-1", "ask")]
    assert waits(port, two.tenant, "other") == [("EXE-2", "ask")]
    assert waits(port, one.tenant, "other") == waits(port, "tenant-unknown") == []

    # 읽기는 읽기 전용 트랜잭션이고 어떤 행도 바꾸지 않는다
    before = one.contents(), two.contents()
    port.counts(one.tenant)
    port.waiting(one.tenant, "user")
    with pytest.raises(errors.ReadOnlySqlTransaction), port._read(one.tenant) as cur:
        cur.execute("UPDATE public.task_execution_nodes SET updated_at = clock_timestamp()")
    assert (one.contents(), two.contents()) == before
    with repo._connect() as conn:  # 풀로 돌아간 연결에 설정이 남지 않는다
        left = conn.execute(
            "SELECT current_setting('transaction_read_only') AS ro, current_setting('app.tenant_id', true) AS tenant"
        ).fetchone()
        assert left["ro"] == "off" and not left["tenant"]

    # 실제 집계를 그대로 내보내고, 원장의 문자열은 하나도 담지 않는다
    client = TestClient(status_app(port, knowgate_default_tenant=one.tenant))
    reply = client.get(PATH, headers=access.headers())
    assert reply.json() == {
        "version": 1, "mode": "enforce", "open_stops": 2, "unconfirmed_effects": 2,
        "nodes": {"pending": 1, "running": 0, "expired": 1, "blocked": 1, "done": 1, "failed": 2},
    }
    for text in (SECRET, "EXE-", "ask", one.tenant, "executor", SHA, str(live["lease_id"])):
        assert text not in reply.text


def test_waiting_lists_only_open_policy_waits_of_a_live_claim(cycle_dsn: str, repo: PostgresKnowledgeRepository) -> None:  # noqa: F811
    ledger, port = Ledger(cycle_dsn, repo), ExecutionReadPort(repo, mode="observe")
    ledger.hold("EXE-1")
    for node_id, reason in {
        "policy": POLICY_WAIT_PREFIX + "HITL by action", "denied": DENIED_PREFIX + "DENY", "generic": WAITING_PREFIX + "which schema?",
        "nearly": POLICY_WAIT_PREFIX[:-1], "upper": POLICY_WAIT_PREFIX.upper() + "x", "inside": "x " + POLICY_WAIT_PREFIX, "other": "policy",
    }.items():
        ledger.wait("EXE-1", node_id, reason)
    # 이미 받은 승인(아직 쓰지 않은 결정)은 질문이 아니다
    ledger.node("EXE-1", "approved")
    ledger.store.issue_decision(
        ledger.tenant, "EXE-1", "approved", decision_id=uuid4(), action="deploy", target="prod", head_sha=SHA, policy_version="1",
        decided_by="user", expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    ledger.node("EXE-1", "@other")  # 계획 노드가 가질 수 없는 이름
    ledger.sql("UPDATE public.task_execution_nodes SET status='blocked', blocked_reason=%s WHERE node_id='@other'", POLICY_WAIT_PREFIX)
    ledger.wait("EXE-9", "unclaimed")
    assert port.waiting(ledger.tenant, "user") == (ExecutionWait("EXE-1", "policy"),)

    # 대기는 노드를 다시 맡으면 닫히고, 다시 막히면 열린다
    lease = ledger.run("EXE-1", "policy")["lease_id"]
    assert waits(port, ledger.tenant) == []
    ledger.store.finish_node(ledger.tenant, "EXE-1", "policy", lease, status="blocked", blocked_reason=POLICY_WAIT_PREFIX)
    assert waits(port, ledger.tenant) == [("EXE-1", "policy")]

    # 살아 있는 세션 선점의 사용자에게만 보인다
    for change in ("lease_until = clock_timestamp() - interval '1 second'", "lease_until = NULL", "lease_id = NULL", "claimed_by_user = 'other'"):
        ledger.hold("EXE-1")
        assert waits(port, ledger.tenant) == [("EXE-1", "policy")]
        ledger.sql(f"UPDATE public.task_hub_state SET {change}")
        assert waits(port, ledger.tenant) == [], change

    # 정렬과 상한
    ledger.hold("EXE-1")
    ledger.hold("AB-7")
    ledger.sql(
        """INSERT INTO public.task_execution_nodes (tenant_id, task_key, node_id, repo, status, blocked_reason)
           SELECT %s, 'EXE-1', 'q' || lpad(i::text, 3, '0'), 'org/app', 'blocked', %s FROM generate_series(1, 150) i""",
        ledger.tenant, POLICY_WAIT_PREFIX,
    )
    ledger.wait("AB-7", "b")
    ledger.wait("AB-7", "B")
    listed = waits(port, ledger.tenant)
    assert len(listed) == MAX_WAITS and listed[:4] == [("AB-7", "B"), ("AB-7", "b"), ("EXE-1", "policy"), ("EXE-1", "q001")]
    assert listed == sorted(listed)


# 소유자 승인함


@pytest.fixture
def inbox(cycle_dsn: str, repo: PostgresKnowledgeRepository) -> Iterator[SimpleNamespace]:  # noqa: F811
    """패스키를 등록하고 메일 로그인까지 마친 승인함. 목록은 실제 패스키 서명으로 열어야 나온다."""
    if os.getenv(hub_pg.DSN_ENV) or not (admin_url := os.getenv(hub_pg.ADMIN_ENV)):
        pytest.skip(f"the approval tables need a database made from {hub_pg.ADMIN_ENV}")
    apply_migrations(admin_url, cycle_dsn, "025_approval_relay.sql", "027_approval_inbox.sql", "028_approval_mobile_binding.sql")
    ledger = Ledger(cycle_dsn, repo)
    mail = ResendEmailNotifier(
        api_key="synthetic", from_email="test@example.org", to_email=OWNER, public_base_url=ORIGIN,
        transport=httpx.MockTransport(lambda _request: httpx.Response(200, json={})),
    )
    relay = ApprovalRelayService(
        store=PostgresApprovalStore(repo), notifiers=[mail], public_base_url=ORIGIN, token_pepper=secrets.token_urlsafe(32),
    )
    key, challenge = Authenticator(), encode(secrets.token_bytes(32))
    made = verify_registration_response(
        credential=key.proof(challenge, enroll=True)["proof"], expected_challenge=base64url_to_bytes(challenge),
        expected_rp_id="example.org", expected_origin=ORIGIN,
    )
    public = {"id": encode(made.credential_id), "key": encode(made.credential_public_key)}
    db = InboxStore(relay.store, ledger.tenant, "user", relay._pepper)
    assert db.register_first(public)
    cookie = secrets.token_urlsafe()

    def client(port: object | None, *, enrollment: bool = False) -> TestClient:
        pin = "" if enrollment else digest(public)
        cfg = Settings(
            _env_file=None, knowgate_auth_mode="token", knowgate_public_base_url=ORIGIN, approval_inbox_enabled=True,
            approval_owner_user="user", approval_owner_tenant=ledger.tenant, approval_owner_email=OWNER, approval_to_email=OWNER,
            approval_enrollment=enrollment, approval_passkey_pin=pin,
        )
        app = FastAPI()
        if port is not None:
            app.state.execution_cycle = port
        configure_inbox(app, cfg, relay, {})
        login = InboxLogin(db, mail, relay, ORIGIN, OWNER, pin)
        db.put("view", login._session_key(cookie), {"created": time.time()}, 3600)
        made = TestClient(app, base_url=ORIGIN, headers={"Origin": ORIGIN, "X-KnowGate-Browser": "1"})
        made.cookies.set(SESSION, cookie, domain="example.org", path="/")
        return made

    def signed(browser: TestClient, action: dict[str, Any]) -> httpx.Response:
        asked = browser.post("/inbox/action", json={"action": action}).json()["challenge"]
        return browser.post("/inbox/action", json={"action": action, **key.proof(asked)})

    def view(browser: TestClient) -> str:
        return signed(browser, {"kind": "open"}).json()["view"]

    def request() -> Any:
        ask = ApprovalCreateRequest(mode="browser", item_name=SECRET, requester="m4", target="https://example.org/" + SECRET)
        return relay.create_approval(tenant_id=ledger.tenant, user_id="user", req=ask)[0]

    yield SimpleNamespace(client=client, signed=signed, view=view, request=request, ledger=ledger)


def listing(browser: TestClient, view: str | None, **headers: str) -> httpx.Response:
    body = {"action": {"kind": "list"}} | ({} if view is None else {"view": view})
    return browser.post("/inbox/action", json=body, headers=headers)


def test_inbox_lists_waits_only_after_owner_verification(inbox: SimpleNamespace, repo: PostgresKnowledgeRepository, access: SimpleNamespace) -> None:
    ledger, spy = inbox.ledger, FakePort(waits=(ExecutionWait("EXE-1", "ask"),))
    browser = inbox.client(spy)
    view = inbox.view(browser)
    stranger = TestClient(browser.app, base_url=ORIGIN, headers={"Origin": ORIGIN, "X-KnowGate-Browser": "1"})
    refused = [
        listing(browser, None), listing(browser, "wrong"), listing(browser, view, Origin="https://other.example.org"),
        listing(browser, view, **{"X-KnowGate-Browser": ""}), listing(browser, view, **{"Sec-Fetch-Site": "cross-site"}),
        listing(browser, view, Authorization="Bearer kgmobile_" + "a" * 43),
        listing(stranger, view), listing(stranger, view, **access.headers()),  # 상태 화면 로그인은 승인함을 열지 못한다
        listing(stranger, view, Cookie="CF_Authorization=" + access.headers()["Cf-Access-Jwt-Assertion"]),
    ]
    assert [(reply.status_code, reply.json()) for reply in refused] == [(403, {"ok": False})] * len(refused)
    status = browser.post("/inbox/action", json={"action": {"kind": "status"}})
    assert status.status_code == 200 and "execution_waits" not in status.json() and spy.calls == []
    assert listing(browser, view).json()["execution_waits"] == [{"task_key": "EXE-1", "node_id": "ask", "kind": "awaiting_decision"}]
    assert spy.calls == [("waiting", ledger.tenant, "user")]
    assert browser.post("/inbox/action", json={"action": {"kind": "logout"}}).status_code == 200
    assert listing(browser, view).status_code == 403 and len(spy.calls) == 1

    enrolling = inbox.client(spy, enrollment=True)
    assert enrolling.post("/inbox/action", json={"action": {"kind": "status"}}).json() == {"enroll": True, "registration": "recheck"}
    assert listing(enrolling, view).status_code == 403 and len(spy.calls) == 1


def test_inbox_projection_leaves_credential_requests_alone(inbox: SimpleNamespace, repo: PostgresKnowledgeRepository) -> None:
    ledger, record = inbox.ledger, inbox.request()
    ledger.hold("EXE-1")
    ledger.hold("EXE-2", "other")
    ledger.wait("EXE-1", "ask")
    ledger.wait("EXE-1", "denied", DENIED_PREFIX + "x")
    ledger.wait("EXE-2", "foreign")
    foreign = Ledger(ledger.dsn, repo)
    foreign.hold("EXE-1")
    foreign.wait("EXE-1", "elsewhere")

    plain = inbox.client(None)
    before = listing(plain, inbox.view(plain)).json()
    assert set(before) == {"items", "now"} and [item["id"] for item in before["items"]] == [str(record.id)]
    browser = inbox.client(ExecutionReadPort(repo, mode="enforce"))
    view = inbox.view(browser)
    reply = listing(browser, view)
    assert set(reply.json()) == {"items", "now", "execution_waits"} and reply.json()["items"] == before["items"]
    assert reply.json()["execution_waits"] == [{"task_key": "EXE-1", "node_id": "ask", "kind": "awaiting_decision"}]
    assert SECRET not in reply.text and reply.headers["cache-control"] == "no-store"

    # 대기 항목은 승인할 수 없고, 자격 증명을 승인해도 작업의 대기와 원장은 그대로다
    rows = ledger.contents()
    for identifier in ("EXE-1", "ask", "EXE-1/ask"):
        refused = browser.post("/inbox/action", json={"action": {"kind": "approved_once", "id": identifier}})
        assert refused.status_code == 403
    assert inbox.signed(browser, {"kind": "approved_once", "id": str(record.id)}).status_code == 200
    after = listing(browser, view).json()
    assert after["items"] == [] and after["execution_waits"] == reply.json()["execution_waits"] and ledger.contents() == rows

    # 선점이 끝나면 다음 조회에서 사라진다
    ledger.sql("UPDATE public.task_hub_state SET lease_until = clock_timestamp()")
    assert listing(browser, view).json()["execution_waits"] == []


def test_an_unreadable_ledger_hides_waits_and_keeps_credentials_working(
    inbox: SimpleNamespace, caplog: pytest.LogCaptureFixture, access: SimpleNamespace, status_app: Callable[..., FastAPI],
) -> None:
    caplog.set_level(logging.DEBUG, logger="knowgate")
    down = make_conninfo(inbox.ledger.dsn, dbname="kg_missing_" + uuid4().hex[:8])
    broken = PostgresKnowledgeRepository(down, pool_timeout=2)  # 처음 읽을 때 접속한다
    real = ExecutionReadPort(broken, mode="enforce")
    assert TestClient(status_app(real)).get(PATH, headers=access.headers()).status_code == 503
    for port in (real, FakePort(waits=RuntimeError(SECRET))):
        record, browser = inbox.request(), inbox.client(port)
        view = inbox.view(browser)
        reply = listing(browser, view)
        assert reply.status_code == 200 and reply.json()["execution_waits"] is None
        assert [item["id"] for item in reply.json()["items"]] == [str(record.id)]
        assert SECRET not in reply.text + caplog.text + json.dumps(dict(reply.headers))
        assert inbox.signed(browser, {"kind": "denied", "id": str(record.id)}).status_code == 200
