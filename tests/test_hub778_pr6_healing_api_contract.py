"""HUB-778 PR 6 failing contract tests, part 1: who may read the healing API, and what it may say.

Written before the implementation. What they freeze:

1. `GET /api/v1/healing/summary` and `GET /api/v1/healing/events` exist only while the healing mode is not off, the server
   uses token authentication, a login (email or OIDC) is on, the store is PostgreSQL and the owner is configured. Otherwise
   they are 404 and the server is what it was before.
2. Each request needs the session of exactly that owner. The login checks only the domain of an address, so to be logged in
   is not to be the owner. Who is refused causes no query of the healing data and learns nothing about the parameters.
3. No tenant, no write and no other parameter than `limit` and `cursor`.
4. What could not be read is `unavailable` with nulls, `incomplete`, and 503. No answer says `ok` or `healthy`: a run that
   did not happen and a finding that was not repaired leave no trace in the database, and `limits` says so.
5. At most two requests read at the same time. The next one gets 429 and takes no connection.
6. `knowgate.healing.web` knows no other ops block. The host passes the probes, so that later ones fit in.
7. The guide shows only commands that the command line takes.

    knowgate.healing.web      register_healing_routes(app, *, auth, history, probes, owner, mode)
    knowgate.healing.history  HealingOverview, FailedTarget, PostgresHealingHistory      see part 2
"""

from __future__ import annotations

import ast
import asyncio
import contextlib
import io
import re
import shlex
import subprocess
import sys
import threading
import time
import tomllib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import httpx
import psycopg
import pytest
from auth_helpers import make_service
from fastapi import FastAPI
from healing_api import (
    EVENT_KEYS,
    EVENTS,
    LEDGER_KEYS,
    LIMITS,
    OWNER,
    PAGE_KEYS,
    PASSWORD,
    PATHS,
    PROBE_KEYS,
    STATIC_TOKEN,
    SUMMARY,
    SUMMARY_KEYS,
    SUMMARY_LIMITS,
    TARGET_KEYS,
    URL,
    client_of,
    host,
    module,
    own_log,
    settings,
)

from knowgate import cli
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.api.app import create_app
from knowgate.auth.web_guard import BROWSER_SESSION_COOKIE
from knowgate.domain import healing as h
from knowgate.domain.secret_text import contains_secret

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "knowgate"
GUIDE = ROOT / "docs" / "ai-native-operations-guide.md"
TENANT = "acme"
QUARANTINE = h.HealingActionKind.QUARANTINE_STALE_RESERVATION
BACKFILL = h.HealingActionKind.BACKFILL_LEDGER_DOCUMENTS
NOW = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)
HOUR = timedelta(hours=1)
CANARY = "canary-of-an-exception"
WRITES = ("POST", "PUT", "PATCH", "DELETE")
each_path = pytest.mark.parametrize("path", PATHS)


@pytest.fixture
def database(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every attempt to use the database, which then fails with a text that nobody may see."""
    attempts: list[str] = []

    def refuse(*_: Any, **__: Any) -> Any:
        attempts.append("connect")
        raise psycopg.OperationalError(f'connection to "{CANARY}" failed: password {PASSWORD}')

    monkeypatch.setattr(PostgresKnowledgeRepository, "_ensure_pool", refuse)
    monkeypatch.setattr(psycopg, "connect", refuse)
    return attempts


# --- 1. The host -----------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["observe", "heal"])
@pytest.mark.parametrize("metabolism", ["off", "propose"])
def test_the_routes_exist_in_both_modes_and_do_not_need_the_metabolism(database: list[str], mode: str, metabolism: str) -> None:
    served = host(TENANT, healing_mode=mode, metabolism_mode=metabolism)
    assert database == [], "nothing connects before the first request"
    for path in PATHS:
        assert served.get(path, email=None).status_code == 401
        assert served.get(path).status_code == 503 and database, "the owner gets through to the database, which fails"


@pytest.mark.parametrize("changes", [
    {"healing_mode": "off"}, {"healing_mode": ""}, {"approval_owner_email": ""}, {"approval_owner_email": "not an address"},
    {"approval_owner_tenant": "  "}, {"knowgate_storage_backend": "memory"},
    {"knowgate_auth_mode": "demo", "knowgate_auth_email_enabled": False}, {"knowgate_auth_email_enabled": False},
], ids=["off", "blank mode", "no email", "bad email", "no tenant", "memory", "demo", "no login"])
def test_one_missing_condition_and_there_is_no_route(database: list[str], changes: dict[str, Any]) -> None:
    assert host(TENANT).get(SUMMARY, email=None).status_code == 401, "with all of them there is one"
    closed = host(TENANT, metabolism_mode="propose", **changes)
    for path in PATHS:
        for email in (OWNER, None):
            for method in ("GET", *WRITES):
                assert closed.get(path, email=email, method=method).status_code == 404
        assert closed.get(path, email=None, headers={"Authorization": f"Bearer {STATIC_TOKEN}"}).status_code == 404
    assert database == []


def test_the_conditions_are_those_of_the_metabolism_inbox(database: list[str]) -> None:
    for changes in ({}, {"approval_owner_email": ""}, {"approval_owner_tenant": ""}, {"knowgate_storage_backend": "memory"},
                    {"knowgate_auth_email_enabled": False}):
        served = host(TENANT, metabolism_mode="observe", **changes)
        codes = {served.get(path, email=None).status_code for path in (*PATHS, "/api/v1/metabolism/proposals")}
        assert codes == {401} if not changes else codes == {404}, changes


def _routes(app: FastAPI) -> set[tuple[str, str]]:
    return {(method, route.path) for route in app.routes for method in getattr(route, "methods", None) or ("*",)}


def test_a_server_without_a_login_does_not_change(
        database: list[str], caplog: pytest.LogCaptureFixture) -> None:
    """Whatever the healing mode, a server without a login starts as before and has the same routes."""
    def start(mode: str) -> tuple[Any, list[str]]:
        caplog.clear()
        built = host(TENANT, healing_mode=mode, knowgate_auth_email_enabled=False, metabolism_mode="observe")
        return built, [record.getMessage() for record in caplog.records]

    before, log_before = start("off")
    assert "healing" not in " ".join(log_before)
    for mode in ("observe", "heal"):
        after, log = start(mode)
        assert _routes(after.app) == _routes(before.app)
        assert after.app.openapi() == before.app.openapi()
        assert after.client.get("/health").json() == before.client.get("/health").json()
        for path in PATHS:
            assert after.get(path).status_code == 404
        new = [line for line in log if line not in log_before]
        assert len(new) == 1 and "/api/v1/healing" in new[0], "one line says that the routes are missing"
        assert PASSWORD not in new[0] and OWNER not in new[0]
    assert database == []


def test_the_api_adds_two_get_routes_and_nothing_else(database: list[str], caplog: pytest.LogCaptureFixture) -> None:
    off, on = host(TENANT, healing_mode="off"), host(TENANT)
    assert _routes(on.app) - _routes(off.app) == {("GET", SUMMARY), ("GET", EVENTS)}
    assert _routes(off.app) <= _routes(on.app)
    assert on.app.openapi() == off.app.openapi(), "the routes of the owner are not in the public schema"
    for path in PATHS:
        for method in WRITES:
            assert on.get(path, method=method).status_code == 405
    caplog.clear()
    stdio = create_app(settings(TENANT), serve_http=False)
    assert "healing" not in caplog.text, "nothing is missing there"
    assert not any("healing" in path for _, path in _routes(stdio)), "the MCP server over stdio has none"


def test_while_it_is_off_the_server_does_not_load_the_block() -> None:
    code = ("import sys; from knowgate.api.app import create_app; from knowgate.config import Settings\n"
            "create_app(Settings(_env_file=None)); print([m for m in sys.modules if m.startswith('knowgate.healing')])")
    done = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env={"PYTHONPATH": str(ROOT / "src"), "PATH": ""},
                          capture_output=True, text=True, timeout=120, check=False)
    assert done.stdout.strip() == "[]", done.stdout + done.stderr


# --- 2. The owner ----------------------------------------------------------------------------------------------------


@each_path
def test_only_the_session_of_the_owner_gets_through(database: list[str], path: str) -> None:
    served = host(TENANT)
    auth = served.auth

    def status(email: str | None = None, **headers: str) -> int:
        answer = served.get(path, email=email, headers=headers)
        assert answer.headers["cache-control"] == "no-store"
        assert set(answer.json()) == {"detail"} and TENANT not in answer.text and OWNER not in answer.text
        return answer.status_code

    def bearer(value: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {value}"}

    def cookie(email: str) -> dict[str, str]:
        return {"Cookie": f"{BROWSER_SESSION_COOKIE}={auth.open_browser_session(auth.open_manage_session(email), None).session}"}

    issued = auth.issue_token(OWNER, roles=("dev_general",)).token
    session = auth.open_manage_session(OWNER).session
    colleague = "colleague@" + "example.com"
    assert status() == 401
    for value in (STATIC_TOKEN, issued, "", "x", session[:-1], f"{session}x"):
        assert status(**bearer(value)) == 401, "an API token of the owner is no session"
    assert status(Authorization=session) == 401
    assert status(**bearer(issued), **cookie(OWNER)) == 401, "a token does not lean on the cookie next to it"
    assert status(colleague) == status(**cookie(colleague)) == 403, "the same domain is not the same person"
    other_tenant, *_ = make_service(tenant_id="other")
    assert status(**bearer(other_tenant.open_manage_session(OWNER).session)) == 401
    assert database == []

    assert served.get(path).status_code == 503 and database, "the owner gets through"
    assert served.get(path, email=None, headers=cookie(OWNER)).status_code == 503

    del database[:]
    old_cookie = cookie(OWNER)
    served.clock.advance(minutes=16)
    assert status(**bearer(session)) == 401
    served.clock.advance(hours=18)
    assert status(**old_cookie) == 401
    assert database == []


@each_path
@pytest.mark.parametrize("address", [
    "Owner@example.com", "owner@example.com".upper(), " owner@example.com", "owner@example.com ", "owner@example.com\n",
    "\u00a0owner@example.com", "owner+x@example.com", "owner@sub.example.com", "\u03bfwner@example.com", "owner"], ids=ascii)
def test_an_address_that_only_looks_like_the_owner_is_another_one(database: list[str], path: str, address: str) -> None:
    """The login stores addresses in one form. A session with another form did not come from there, so it is not mended."""
    assert host(TENANT).get(path, email=address).status_code in (401, 403)
    assert database == []


@each_path
def test_the_configured_owner_is_normalized_and_the_tenant_is_exact(database: list[str], path: str) -> None:
    written = host(TENANT, approval_owner_email=f" {OWNER.title()} ", approval_owner_tenant=f" {TENANT} ")
    assert written.get(path).status_code == 503 and database
    del database[:]
    for login_tenant in ("ACME", "other"):
        assert host(TENANT, login_tenant=login_tenant).get(path).status_code == 403, "the owner of another tenant"
    assert database == []


@each_path
def test_who_is_refused_learns_nothing_about_the_parameters(database: list[str], path: str) -> None:
    served = host(TENANT)
    for query in ({}, {"limit": "abc"}, {"cursor": "x"}, {"tenant_id": "other"}):
        assert served.get(path, email=None, **query).status_code == 401
        assert served.get(path, email="colleague@" + "example.com", **query).status_code == 403
    assert database == []


@each_path
def test_a_login_that_cannot_be_checked_lets_nobody_in_and_says_no_more(
        database: list[str], monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, path: str) -> None:
    served = host(TENANT)

    def broken(*_: Any) -> Any:
        raise psycopg.OperationalError(f"{CANARY} {PASSWORD}")

    monkeypatch.setattr(served.auth, "resolve_manage_session", broken)
    answer = served.get(path)
    assert answer.status_code == 503 and set(answer.json()) == {"detail"} and database == []
    assert answer.headers["cache-control"] == "no-store"
    assert CANARY not in answer.text + own_log(caplog) and PASSWORD not in answer.text + own_log(caplog)


# --- 3. The block alone, with a history and probes of the test --------------------------------------------------------


class FakeHistory:
    def __init__(self) -> None:
        self.calls: list[tuple[Any, ...]] = []
        self.failed: list[Any] = []
        self.chronic: frozenset[h.HealingActionKind] = frozenset()
        self.last: datetime | None = None
        self.rows: list[h.HealingEvent] = []
        self.error: Exception | None = None
        self.gate: threading.Event | None = None
        self.entered = threading.Semaphore(0)

    def _enter(self, *call: Any) -> None:
        self.calls.append((*call, threading.get_ident()))
        self.entered.release()
        if self.gate is not None:
            assert self.gate.wait(60)
        if self.error is not None:
            raise self.error

    def overview(self, tenant_id: str) -> Any:
        self._enter("overview", tenant_id)
        return module("history").HealingOverview(
            evaluated_at=NOW, last_event_at=self.last, failed_targets=tuple(self.failed), chronic_actions=self.chronic)

    def events(self, tenant_id: str, *, limit: int, before: tuple[datetime, UUID] | None = None) -> tuple[h.HealingEvent, ...]:
        self._enter("events", tenant_id)
        rows = sorted(self.rows, key=lambda row: (row.occurred_at, row.event_id), reverse=True)
        return tuple([row for row in rows if before is None or (row.occurred_at, row.event_id) < before][:limit])

    def fail(self, action: h.HealingActionKind, target: str, failures: int, *, unfinished: int = 0,
             retry_after: datetime | None = None) -> None:
        self.failed.append(module("history").FailedTarget(
            breaker=h.CircuitBreakerState(action=action, target_key=target, consecutive_failures=failures,
                                          open=failures >= 3, retry_after=retry_after),
            unfinished_attempts=unfinished))


class FakeProbe:
    def __init__(self, name: str, *found: tuple[h.AnomalyKind, str], answer: Any = None) -> None:
        self.name, self.found, self.answer = name, found, answer

    def probe(self, tenant_id: str) -> Any:
        assert tenant_id == TENANT
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer or h.HealthProbeResult(
            probe=self.name, status=h.ProbeStatus.ANOMALOUS if self.found else h.ProbeStatus.OK,
            anomalies=tuple(h.Anomaly(kind=kind, target_key=target, detail_code="some_detail", observed_at=NOW)
                            for kind, target in self.found))


def _event(kind: h.HealingEventKind = h.HealingEventKind.STARTED, *, at: datetime = NOW, target: str = "res-1", **changes: Any) -> h.HealingEvent:
    return h.HealingEvent(**{
        "tenant_id": TENANT, "event_id": uuid4(), "run_id": uuid4(), "attempt_id": uuid4(), "event_kind": kind,
        "action_kind": QUARANTINE, "target_key": target, "reason_code": "some_reason", "actor": h.HealingActor.LOOP,
        "occurred_at": at} | changes)


def _alone(history: FakeHistory, *probes: FakeProbe, mode: str = "observe") -> SimpleNamespace:
    auth, *_ = make_service(tenant_id=TENANT)
    app = FastAPI()

    @app.get("/ping")
    async def ping() -> str:
        return "pong"

    module("web").register_healing_routes(
        app, auth=auth, history=history, probes=list(probes) or [FakeProbe("budget")], owner=(TENANT, OWNER), mode=mode)
    return client_of(app, auth)


def _summary(served: SimpleNamespace, code: int = 200) -> dict[str, Any]:
    answer = served.get(SUMMARY)
    assert answer.status_code == code, answer.text
    assert answer.headers["cache-control"] == "no-store" and "etag" not in answer.headers
    found = answer.json()
    assert set(found) == SUMMARY_KEYS and set(found["ledger"]) == LEDGER_KEYS
    assert (found["schema_version"], found["tenant_id"], found["limits"]) == (1, TENANT, SUMMARY_LIMITS)
    assert (code == 503) == bool(found["errors"]) == (found["status"] == "incomplete")
    assert all(set(probe) == PROBE_KEYS for probe in found["probes"])
    for word in ("ok", "healthy", "normal"):
        assert found["status"] != word and found["ledger"]["status"] != word
    return found


def test_nothing_found_says_what_was_looked_at_and_what_cannot_be_known() -> None:
    found = _summary(_alone(FakeHistory()))
    assert (found["status"], found["mode"], found["errors"], found["anomalies"]) == ("no_known_problem", "observe", [], [])
    assert found["probes"] == [
        {"probe": "budget", "status": "ok", "anomaly_count": 0, "examined": None, "truncated": False}]
    assert datetime.fromisoformat(found["evaluated_at"]) == NOW
    assert found["ledger"] == {"status": "read", "last_event_at": None, "open": 0, "waiting": 0, "retry_allowed": 0,
                               "targets": [], "truncated": False, "chronic_actions": []}


def test_each_kind_of_trouble_asks_for_attention() -> None:
    def status(change: Any) -> str:
        history = FakeHistory()
        change(history)
        return _summary(_alone(history))["status"]

    assert status(lambda one: setattr(one, "last", NOW)) == "no_known_problem"
    assert status(lambda one: setattr(one, "chronic", frozenset({BACKFILL}))) == "attention"
    assert status(lambda one: one.fail(BACKFILL, "doc-1", 1, retry_after=NOW - HOUR)) == "attention"
    assert status(lambda one: one.fail(BACKFILL, "doc-1", 1, retry_after=NOW + HOUR)) == "attention"
    assert status(lambda one: one.fail(BACKFILL, "doc-1", 3)) == "attention"
    found = _summary(_alone(FakeHistory(), FakeProbe("budget", (h.AnomalyKind.BUDGET_UNSETTLED, "res-1"))))
    assert found["status"] == "attention"
    assert found["anomalies"] == [
        {"kind": "budget_unsettled", "target_key": "res-1", "detail_code": "some_detail", "count": 1}]


def test_the_state_of_a_target_and_an_attempt_that_may_still_run() -> None:
    """Without the run lock nobody can tell a dead attempt from a running one. It counts as failed and is shown as such."""
    history = FakeHistory()
    history.fail(BACKFILL, "doc-1", 1, retry_after=NOW)  # the wait is over, as in plan_healing
    history.fail(QUARANTINE, "res-1", 2, unfinished=1, retry_after=NOW + HOUR)
    history.fail(BACKFILL, "doc-2", 3, unfinished=1)
    found = _summary(_alone(history))["ledger"]
    assert (found["open"], found["waiting"], found["retry_allowed"], found["truncated"]) == (1, 1, 1, False)
    assert all(set(item) == TARGET_KEYS for item in found["targets"])
    assert [(item["action_kind"], item["target_key"], item["state"], item["consecutive_failures"], item["unfinished_attempts"])
            for item in found["targets"]] == [
        (BACKFILL, "doc-2", "open", 3, 1), (QUARANTINE, "res-1", "waiting", 2, 1), (BACKFILL, "doc-1", "retry_allowed", 1, 0)]
    assert found["targets"][0]["retry_after"] is None
    assert datetime.fromisoformat(found["targets"][1]["retry_after"]) == NOW + HOUR


def test_a_long_list_is_cut_but_every_target_is_counted_and_the_open_ones_come_first() -> None:
    history = FakeHistory()
    for number in range(150):
        history.fail(BACKFILL, f"doc-{number}", 1, retry_after=NOW + HOUR)
    for number in range(3):
        history.fail(BACKFILL, f"open-{number}", 3)
    found = _summary(_alone(history))["ledger"]
    assert (found["open"], found["waiting"], found["truncated"], len(found["targets"])) == (3, 150, True, 100)
    assert [item["state"] for item in found["targets"]][:4] == ["open", "open", "open", "waiting"]


def test_what_could_not_be_read_is_null_and_not_zero(caplog: pytest.LogCaptureFixture) -> None:
    history = FakeHistory()
    history.error = psycopg.OperationalError(f"{CANARY} {PASSWORD}")
    served = _alone(history, FakeProbe("budget", (h.AnomalyKind.BUDGET_UNSETTLED, "res-1")))
    found = _summary(served, 503)
    assert found["errors"] == ["ledger_unreadable"] and found["evaluated_at"] is None
    assert found["ledger"] == dict.fromkeys(LEDGER_KEYS) | {"status": "unavailable"}
    assert [item["target_key"] for item in found["anomalies"]] == ["res-1"], "what was read is shown"
    page = served.get(EVENTS)
    assert page.status_code == 503 and set(page.json()) == {"detail"} and page.headers["cache-control"] == "no-store"
    for text in (str(found), page.text, own_log(caplog)):
        assert CANARY not in text and PASSWORD not in text


@pytest.mark.parametrize("answer", [
    RuntimeError(CANARY), "ok", {"status": "ok"},
    h.HealthProbeResult(probe="ledger", status=h.ProbeStatus.UNAVAILABLE, anomalies=()),
    h.HealthProbeResult(probe="ledger", status=h.ProbeStatus.OK, anomalies=(), truncated=True),
    h.HealthProbeResult(probe="ledger", status=h.ProbeStatus.OK, anomalies=()).model_copy(
        update={"status": h.ProbeStatus.ANOMALOUS}),
], ids=["raises", "text", "dict", "unavailable", "ok but cut", "anomalous without any"])
def test_a_probe_that_gives_no_valid_answer_is_unavailable(answer: Any, caplog: pytest.LogCaptureFixture) -> None:
    history = FakeHistory()
    history.fail(BACKFILL, "doc-1", 3)
    found = _summary(_alone(history, FakeProbe("ledger", answer=answer), FakeProbe("budget")), 503)
    assert found["errors"] == ["probe_unavailable"] and found["ledger"]["open"] == 1
    assert [(probe["probe"], probe["status"]) for probe in found["probes"]] == [("ledger", "unavailable"), ("budget", "ok")]
    assert CANARY not in str(found) + own_log(caplog)


def test_later_probes_fit_in_without_a_new_shape() -> None:
    kinds = list(h.AnomalyKind)
    found = _summary(_alone(FakeHistory(), *(FakeProbe(f"probe_{kind}", (kind, "target-1")) for kind in kinds), mode="heal"))
    assert [item["kind"] for item in found["anomalies"]] == [kind.value for kind in kinds]
    assert len(found["probes"]) == len(kinds) and found["mode"] == "heal"
    cut = h.HealthProbeResult(probe="ledger", status=h.ProbeStatus.ANOMALOUS, truncated=True, anomalies=(
        h.Anomaly(kind=h.AnomalyKind.LEDGER_DRIFT_UNSAFE, target_key="doc-1", detail_code="some_detail", observed_at=NOW),))
    found = _summary(_alone(FakeHistory(), FakeProbe("ledger", answer=cut)))
    assert found["probes"] == [
        {"probe": "ledger", "status": "anomalous", "anomaly_count": 1, "examined": None, "truncated": True}]
    with pytest.raises(ValueError):  # it would look at nothing and find nothing
        module("web").register_healing_routes(
            FastAPI(), auth=make_service()[0], history=FakeHistory(), probes=[], owner=(TENANT, OWNER), mode="observe")


def test_one_finding_that_stands_for_many_says_how_many() -> None:
    """PR 4 adds Anomaly.count (1) and HealthProbeResult.examined (None: not known). Before that it is 1 and null, so that
    the shape is the same whichever is merged first."""
    more = "count" in h.Anomaly.model_fields and "examined" in h.HealthProbeResult.model_fields
    result = h.HealthProbeResult(probe="ledger", status=h.ProbeStatus.ANOMALOUS, anomalies=(h.Anomaly(
        kind=h.AnomalyKind.LEDGER_DRIFT_UNSAFE, target_key="doc-1", detail_code="text_not_stored", observed_at=NOW,
        **({"count": 7} if more else {})),), **({"examined": 40} if more else {}))
    found = _summary(_alone(FakeHistory(), FakeProbe("ledger", answer=result)))
    assert [(item["detail_code"], item["count"]) for item in found["anomalies"]] == [("text_not_stored", 7 if more else 1)]
    assert found["probes"][0]["examined"] == (40 if more else None)


def test_a_page_of_events_shows_codes_and_ids_but_not_what_the_owner_wrote(caplog: pytest.LogCaptureFixture) -> None:
    """The reason of a reset is the only free text here: it can name a document, a customer or a path. The page shows that
    the owner did reset; the words stay in the database."""
    history = FakeHistory()
    history.rows = [_event(kind, at=NOW - number * HOUR) for number, kind in enumerate(h.HealingEventKind)
                    if kind is not h.HealingEventKind.BREAKER_RESET]
    history.rows.append(_event(h.HealingEventKind.BREAKER_RESET, at=NOW + HOUR, actor=h.HealingActor.OWNER, note=CANARY,
                               action_kind=BACKFILL, target="doc-1"))
    answer = _alone(history).get(EVENTS)
    page = answer.json()
    assert answer.status_code == 200 and answer.headers["cache-control"] == "no-store" and set(page) == PAGE_KEYS
    assert (page["schema_version"], page["tenant_id"], page["mode"], page["next_cursor"], page["limits"]) == (
        1, TENANT, "observe", None, LIMITS)
    assert all(set(event) == EVENT_KEYS for event in page["events"]) and len(page["events"]) == 6
    first = page["events"][0]
    assert (first["event_kind"], first["actor"], first["action_kind"], first["target_key"]) == (
        "breaker_reset", "owner", "backfill_ledger_documents", "doc-1")
    assert datetime.fromisoformat(first["occurred_at"]) == NOW + HOUR
    assert CANARY not in answer.text + own_log(caplog)
    empty = _alone(FakeHistory()).get(EVENTS).json()
    assert (empty["events"], empty["next_cursor"], empty["limits"]) == ([], None, LIMITS), "no events is no good news"


def _walk(served: SimpleNamespace, limit: int | None, most: int = 100) -> list[str]:
    seen, query = [], {} if limit is None else {"limit": limit}
    for _ in range(most):
        answer = served.get(EVENTS, **query)
        assert answer.status_code == 200, answer.text
        page = answer.json()
        assert 0 < len(page["events"]) <= (limit or 50)
        seen += [event["event_id"] for event in page["events"]]
        if page["next_cursor"] is None:
            return seen
        assert re.fullmatch(r"[A-Za-z0-9_.~-]{1,200}", page["next_cursor"]), "it goes into a URL as it is"
        query["cursor"] = page["next_cursor"]
    raise AssertionError("the pages do not end")


def test_pages_have_no_gap_and_no_repetition_where_times_are_equal() -> None:
    history = FakeHistory()
    history.rows = [_event(at=NOW - timedelta(microseconds=number // 7)) for number in range(60)]
    newest_first = [str(row.event_id) for row in sorted(
        history.rows, key=lambda row: (row.occurred_at, row.event_id), reverse=True)]
    served = _alone(history)
    for limit in (None, 1, 7, 20, 59, 60, 61, 100):
        assert _walk(served, limit) == newest_first, limit
    first = served.get(EVENTS, limit=20).json()
    history.rows.append(_event(at=NOW + HOUR))
    rest = served.get(EVENTS, limit=100, cursor=first["next_cursor"]).json()
    assert [event["event_id"] for event in first["events"] + rest["events"]] == newest_first, "a new event moves no page"


@pytest.mark.parametrize("query", [
    "limit=0", "limit=101", "limit=-1", "limit=", "limit=abc", "limit=1.0", "limit=1e1", "limit=%2050", "limit=+5",
    "limit=%EF%BC%95", "limit=" + "9" * 5000, "limit=5&limit=6", "cursor=", "cursor=x", "cursor=%00", "cursor=" + "A" * 9000,
    "cursor=2026-12-15T12:00:00Z", "cursor=%F0%9F%99%82", "cursor=../..", "tenant_id=acme", "tenant=other", "offset=1",
    "limit=5&note=1"], ids=lambda query: query[:24])
def test_a_parameter_that_is_not_understood_is_refused_and_not_repeated(query: str) -> None:
    history = FakeHistory()
    served = _alone(history)
    answer = served.client.get(f"{EVENTS}?{query}", headers={
        "Authorization": f"Bearer {served.auth.open_manage_session(OWNER).session}"})
    assert answer.status_code == 422 and set(answer.json()) == {"detail"} and answer.headers["cache-control"] == "no-store"
    assert history.calls == [] and "AAAA" not in answer.text and "9999" not in answer.text


def test_the_summary_takes_no_parameter() -> None:
    history = FakeHistory()
    for name in ("tenant_id", "tenant", "scope", "limit"):
        assert _alone(history).get(SUMMARY, **{name: "acme"}).status_code == 422
    assert history.calls == []


def test_a_changed_cursor_is_refused_or_only_moves_the_page() -> None:
    history = FakeHistory()
    history.rows = [_event(at=NOW - number * HOUR) for number in range(5)]
    served = _alone(history)
    cursor = served.get(EVENTS, limit=2).json()["next_cursor"]
    known = {str(row.event_id) for row in history.rows}
    changed = [cursor[:-1], cursor + "A", cursor[1:], *(
        cursor[:place] + char + cursor[place + 1:] for place in range(len(cursor)) for char in "A9_z" if cursor[place] != char)]
    for text in changed:
        answer = served.get(EVENTS, cursor=text)
        assert answer.status_code in (200, 422), (text, answer.text)
        if answer.status_code == 200:
            assert {event["event_id"] for event in answer.json()["events"]} <= known


def test_two_may_read_at_a_time_and_the_server_goes_on(caplog: pytest.LogCaptureFixture) -> None:
    """The pool of the server has five connections by default, and a summary can take seconds."""
    history = FakeHistory()
    history.gate = threading.Event()
    served = _alone(history)
    login = {"Authorization": f"Bearer {served.auth.open_manage_session(OWNER).session}"}
    colleague = {"Authorization": f"Bearer {served.auth.open_manage_session('colleague@' + 'example.com').session}"}

    async def run() -> None:
        loop = threading.get_ident()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=served.app), base_url=URL, timeout=60) as client:
            busy = [asyncio.create_task(client.get(path, headers=login)) for path in (SUMMARY, EVENTS)]
            try:
                for _ in busy:
                    assert await asyncio.to_thread(history.entered.acquire, timeout=30)
                assert (await client.get("/ping")).json() == "pong", "the event loop is free"
                for path in PATHS:
                    asked = time.monotonic()
                    refused = await client.get(path, headers=login)
                    assert time.monotonic() - asked < 10, "at once: a request that waits holds a thread of the server"
                    assert refused.status_code == 429 and int(refused.headers["retry-after"]) >= 1
                    assert set(refused.json()) == {"detail"} and refused.headers["cache-control"] == "no-store"
                    assert (await client.get(path, headers=colleague)).status_code == 403, "who may not ask is told first"
                assert len(history.calls) == 2, "a refused request reads nothing"
            finally:
                history.gate.set()
            assert [answer.status_code for answer in await asyncio.gather(*busy)] == [200, 200]
            assert all(call[-1] != loop for call in history.calls)
            history.error = RuntimeError(CANARY)
            for _ in range(5):  # a failure gives its place back
                for path in PATHS:
                    assert (await client.get(path, headers=login)).status_code == 503
            history.error = None
            assert (await client.get(SUMMARY, headers=login)).status_code == 200

    asyncio.run(run())
    assert CANARY not in own_log(caplog)


# --- 4. Boundaries, guide, hygiene -----------------------------------------------------------------------------------


def _imports(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "absolute imports, as elsewhere"
            found |= {node.module or "", *(f"{node.module}.{alias.name}" for alias in node.names)}
    return found


def test_the_new_modules_are_registered_and_cannot_write() -> None:
    config = tomllib.loads((ROOT / "tools" / "boundaries" / "blocks.toml").read_text(encoding="utf-8"))
    assert {"knowgate.healing.history", "knowgate.healing.web"} <= set(config["blocks"]["healing"]["modules"])
    assert [entry for entry in config["allow"] if "healing" in entry["from"] + entry["to"]] == []
    for name in ("web", "history"):
        path = SRC / "healing" / f"{name}.py"
        for used in _imports(path):
            assert not used.startswith("knowgate.healing.ledger"), "the class that writes and locks"
            if used.startswith("knowgate") and used != "knowgate":
                assert used.startswith(("knowgate.healing", "knowgate.domain", "knowgate.auth", "knowgate.adapters.storage")), used
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"advisory|run_lock|reset_breaker|\bINSERT\b|\bUPDATE\b|\bDELETE\b|FOR SHARE", text)
    assert "knowgate.healing.ledger" not in _imports(SRC / "api" / "app.py")


def _fenced(text: str) -> list[str]:
    lines, inside = [], False
    for line in text.replace("\\\n", " ").splitlines():
        if line.lstrip().startswith("```"):
            inside = not inside
        elif inside:
            lines.append(line)
    return lines


def _commands(lines: list[str]) -> list[list[str]]:
    """The words after `knowgate` in each line that calls it, up to a pipe, a redirection or a comment."""
    found = []
    for line in lines:
        # A number fits wherever a name does, and the options that take a number too.
        line = re.sub(r"<[^<>\n]*>", "1", line)
        # The schedule calls it through a wrapper, so a bare `heal --once` counts too.
        if match := re.search(r"(?:^|[\s;&(])(?:knowgate +(?=[a-z])|(?=heal +(?:--|reset ))) *", line):
            words = shlex.split(line[match.end():], comments=True)
            end = next((place for place, word in enumerate(words) if re.match(r"[|;&>]|\d>", word)), len(words))
            found.append(words[:end])
    return found


def test_every_knowgate_command_in_the_guide_is_one_the_command_line_takes() -> None:
    commands = _commands(_fenced(GUIDE.read_text(encoding="utf-8")))
    assert len(commands) >= 9
    parser = cli._build_parser(settings(TENANT))
    for command in commands:
        said = io.StringIO()
        try:
            with contextlib.redirect_stderr(said):
                parser.parse_args(command)
        except SystemExit as exit_:
            pytest.fail(f"knowgate {shlex.join(command)}: exit {exit_.code}: {said.getvalue().splitlines()[-1:]}")


def test_the_guide_explains_how_to_run_self_healing() -> None:
    text = GUIDE.read_text(encoding="utf-8")
    lines = _fenced(text)
    commands = _commands(lines)
    assert ["heal", "--once"] in [command[:2] for command in commands], "how to run it, as a command"
    assert ["heal", "reset"] in [command[:2] for command in commands], "how to close a breaker, as a command"
    for needed in ("KNOWGATE_HEALING_MODE", "050_healing_ledger.sql", *PATHS, *SUMMARY_LIMITS, "run_lock_busy", "healing_events", "not_checked"):
        assert needed in text, needed
    scheduled = [line for line in lines if "flock" in line and " heal " in line]
    assert scheduled, "the schedule"
    for line in scheduled:
        code = re.search(r"\s(?:-E|--conflict-exit-code)[ =]?(\d+)", line)
        assert code and int(code[1]) not in (0, 1, 2), "a lock that is taken must not look like an answer of heal"


@pytest.mark.parametrize("path", [
    SRC / "healing" / "web.py", SRC / "healing" / "history.py", ROOT / "tests" / "healing_api.py",
    *sorted((ROOT / "tests").glob("test_hub778_pr6_*.py"))], ids=lambda path: path.name)
def test_public_hygiene(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert not contains_secret(text)
    assert not re.search(r"/(?:Us" + r"ers|ho" + r"me)/\w", text), "a local path"
    for address in re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]*[A-Za-z]{2,}", text):
        assert address.lower().endswith("example.com"), "an email address"
