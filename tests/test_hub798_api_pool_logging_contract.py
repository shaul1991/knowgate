"""HUB-798: inspect what the HTTP server actually writes, including pool worker warnings."""

from __future__ import annotations

import io
import json
import logging
import re
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from unittest.mock import Mock

import psycopg
import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from starlette.middleware.base import RequestResponseEndpoint
from starlette.responses import Response

from knowgate import cli
from knowgate.adapters.storage import postgres_repo as pg
from knowgate.api.app import create_app
from knowgate.config import Settings


HOST, IP, PORT = "pool-test.invalid", "192.0.2.79", "49673"
ROLE, DATABASE = "pool_role_canary", "catalog_canary"
FAILURE = (
    f'connection to server at "{HOST}" ({IP}), port {PORT} failed: '
    f'FATAL: password authentication failed for user "{ROLE}"'
)
POOL = logging.getLogger("psycopg.pool")


@pytest.fixture
def settings() -> Settings:
    return Settings(
        _env_file=None,
        knowgate_deployment="server",
        knowgate_storage_backend="postgres",
        knowgate_database_url=f"postgresql://{ROLE}@{HOST}:{PORT}/{DATABASE}?sslmode=verify-full",
        knowgate_auth_mode="token",
        knowgate_api_tokens=json.dumps({"synthetic-" * 4: {"user_id": "reader"}}),
        knowgate_default_tenant="tenant",
    )


@pytest.fixture
def sink(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> logging.StreamHandler[io.StringIO]:
    # Format at emit time. Reading LogRecords later can hide a leak to an earlier handler.
    caplog.set_level(logging.INFO, logger="knowgate.api.app")
    handler = logging.StreamHandler(io.StringIO())
    handler.setFormatter(logging.Formatter("%(levelname)s %(name)s %(message)s"))
    monkeypatch.setattr(logging.root, "handlers", [handler])
    return handler


@pytest.fixture
def server(settings: Settings, sink: logging.StreamHandler, monkeypatch: pytest.MonkeyPatch) -> Iterator[FastAPI]:
    # Stop before the pool on startup unless the test explicitly simulates a successful role check.
    monkeypatch.setattr(pg, "_open_probe_connection", Mock(side_effect=psycopg.OperationalError("offline")))
    app = create_app(settings)
    try:
        yield app
    finally:
        app.state.repo.close()


@pytest.fixture
def refused(monkeypatch: pytest.MonkeyPatch) -> Mock:
    # Exercise the installed psycopg_pool worker and its own format string, without opening a socket.
    monkeypatch.setattr(pg.PostgresKnowledgeRepository, "_ensure_unprivileged_role", lambda self: None)
    connect = Mock(side_effect=psycopg.OperationalError(FAILURE))
    monkeypatch.setattr(psycopg.Connection, "connect", connect)
    return connect


def _assert_no_details(output: str, *other_fields: str) -> None:
    leaked = [field for field in (HOST, IP, PORT, ROLE, DATABASE, *other_fields) if field in output]
    assert not leaked, f"connection details in the output: {leaked}"


def _assert_safe_warning(output: str, *other_fields: str) -> None:
    warnings = [line for line in output.splitlines() if line.startswith("WARNING psycopg.pool ")]
    assert any(
        re.search(r"connect|연결|접속", line, re.I)
        and re.search(r"error|fail|refused|unavailable|could not|오류|실패|거부|불가", line, re.I)
        for line in warnings
    ), output
    _assert_no_details(output, *other_fields)


@pytest.mark.parametrize("fallback", [False, True], ids=["root", "lastResort"])
def test_startup_pool_failure_keeps_a_warning_and_health_available(
    fallback: bool, settings: Settings, refused: Mock, sink: logging.StreamHandler, monkeypatch: pytest.MonkeyPatch,
) -> None:
    if fallback:
        # Without a root handler, Python would normally send this straight to stderr.
        sink.setLevel(logging.WARNING)
        monkeypatch.setattr(logging.root, "handlers", [])
        monkeypatch.setattr(logging, "lastResort", sink)
    app = create_app(settings)
    app.state.repo._pool_timeout = 0.5
    try:
        with TestClient(app) as client:
            assert client.get("/health").json() == {"status": "ok"}
    finally:
        app.state.repo.close()
    assert refused.called
    output = sink.stream.getvalue()
    assert "기동 시 DB 확인 실패" in output
    _assert_safe_warning(output)


@pytest.mark.parametrize("form", ["args", "rendered", "traceback"])
def test_reconnect_warning_after_startup_hides_every_attempt(
    server: FastAPI, sink: logging.StreamHandler, form: str,
) -> None:
    ipv6 = "2001:db8::79"
    detail = (
        f"{FAILURE}\nMultiple connection attempts failed. All failures were:\n"
        f"- host: '{HOST}', port: '{PORT}', hostaddr: '{ipv6}': "
        f'connection failed: FATAL: database "{DATABASE}" does not exist'
    )
    with TestClient(server):
        if form == "args":
            POOL.warning("error connecting in %r: %s", "knowgate", psycopg.OperationalError(detail))
        elif form == "rendered":
            POOL.warning(f"error connecting in 'knowgate': {detail}")
        else:
            try:
                raise psycopg.OperationalError(detail)
            except psycopg.OperationalError:
                POOL.warning("error connecting in %r", "knowgate", exc_info=True)
    _assert_safe_warning(sink.stream.getvalue(), ipv6)


def test_another_request_logs_normally_while_the_pool_warns(server: FastAPI, sink: logging.StreamHandler) -> None:
    entered, release = threading.Event(), threading.Event()

    @server.middleware("http")
    async def log_request(request: Request, call_next: RequestResponseEndpoint) -> Response:
        logging.getLogger("knowgate.api.app").info("serving %s for request %d", request.url.path, 27)
        return await call_next(request)

    def pause_before_emit(record: logging.LogRecord) -> bool:
        # Handler filters run before the stream lock, so the request can still write to this same sink.
        if record.name == POOL.name and record.levelno == logging.WARNING:
            entered.set()
            assert release.wait(5)
        return True

    with TestClient(server) as client, ThreadPoolExecutor(max_workers=1) as worker:
        sink.addFilter(pause_before_emit)
        failure = psycopg.OperationalError(FAILURE)
        pending = worker.submit(POOL.warning, "error connecting in %r: %s", "knowgate", failure)
        try:
            assert entered.wait(5), "the pool warning never reached the handler"
            assert client.get("/health").status_code == 200
            assert sink.stream.getvalue().splitlines().count("INFO knowgate.api.app serving /health for request 27") == 1
        finally:
            release.set()
        pending.result(timeout=5)
    _assert_safe_warning(sink.stream.getvalue())


def test_safe_pool_diagnostics_keep_their_arguments(server: FastAPI, sink: logging.StreamHandler) -> None:
    with TestClient(server):
        POOL.warning("reconnection attempt in pool %r failed after %s sec", "knowgate", 30)
    expected = "WARNING psycopg.pool reconnection attempt in pool 'knowgate' failed after 30 sec"
    assert sink.stream.getvalue().splitlines().count(expected) == 1


def test_heal_still_prints_only_its_fixed_error_and_restores_logging(
    settings: Settings, refused: Mock, sink: logging.StreamHandler, capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cli, "PostgresKnowledgeRepository", partial(pg.PostgresKnowledgeRepository, pool_timeout=0.5))
    cfg = settings.model_copy(update={"healing_mode": "observe"})
    before = logging.root.manager.disable
    code = cli.main(["heal", "--once", "--json"], cfg)
    captured = capsys.readouterr()
    assert refused.called
    assert (code, json.loads(captured.out)["errors"]) == (2, ["database_unavailable"])
    _assert_no_details(captured.out)
    assert captured.err.splitlines() == ["ERROR: PostgreSQL을 사용할 수 없습니다. (database_unavailable)"]
    assert sink.stream.getvalue() == ""
    assert logging.root.manager.disable == before
    POOL.warning("pool logging restored")
    assert sink.stream.getvalue().splitlines() == ["WARNING psycopg.pool pool logging restored"]
