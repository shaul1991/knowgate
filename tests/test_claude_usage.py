"""Claude 계정별 일별 합계: 계약, 교체 방식, 인증, 실제 PostgreSQL의 권한과 동시 전송. 자료는 모두 합성이다."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from typing import Any

import hub_pg
import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from test_status_page import CloudflareAccessVerifier, _base_settings, _make_rsa_keypair, _sign_cf_jwt, create_app

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain.claude_usage import UNIDENTIFIED, DailyUsage
from knowgate.status.claude_usage import KST, ClaudeUsageStore

WRITE = "/api/v1/claude-usage"
READ = "/status/api/claude-usage"
TABLE = "public.claude_daily_usage"
MIGRATION = "045_claude_daily_usage.sql"


def row(account: str = "업무", responses: int = 2, **changes: Any) -> dict[str, Any]:
    return {
        "account": account, "model": "claude-opus-5-6", "agent": "main", "responses": responses,
        "input_tokens": 100 * responses, "cached_tokens": 70 * responses, "cache_write_tokens": 20 * responses,
        "output_tokens": 10 * responses, **changes,
    }


def body(*rows: dict[str, Any], ago: int = 0) -> dict[str, Any]:
    return {"date": (datetime.now(KST).date() - timedelta(days=ago)).isoformat(), "rows": list(rows)}


def day(*rows: dict[str, Any], ago: int = 0) -> DailyUsage:
    return DailyUsage.model_validate_json(json.dumps(body(*rows, ago=ago)))


def test_writer_key_contract_and_viewer() -> None:
    private, jwk = _make_rsa_keypair("claude")
    verifier = CloudflareAccessVerifier(
        team_domain="example.cloudflareaccess.com", aud="test-aud-123",
        allowed_emails=frozenset({"owner@example.com"}), jwks_fetcher=lambda url: {"keys": [jwk]},
    )
    key = "kgu_" + secrets.token_urlsafe(32)
    devices = {"desktop": hashlib.sha256(key.encode()).hexdigest()}
    off = TestClient(create_app(_base_settings(knowgate_status_page_enabled=True), status_verifier=verifier))
    assert off.post(WRITE).status_code == off.get(READ).status_code == 404
    client = TestClient(create_app(
        _base_settings(knowgate_status_page_enabled=True, knowgate_orchestration_devices=devices), status_verifier=verifier))
    viewer = {"Cf-Access-Jwt-Assertion": _sign_cf_jwt(private, kid="claude", email="owner@example.com")}
    writer = {"Authorization": "Bearer " + key}

    assert client.post(WRITE, headers=viewer, json=body(row())).status_code == 401
    assert client.get(READ, headers=writer).status_code == 401
    assert client.post(WRITE, headers=writer, content="{}").status_code == 415
    assert client.post(WRITE, headers=writer, json={"rows": ["x" * 131072]}).status_code == 413
    for change in (
        {"account": "person@example.com"}, {"account": "example.com"}, {"account": "/tmp/work"}, {"account": ""},
        {"account": "가" * 21}, {"account": " 업무"}, {"model": "gpt-5"}, {"model": "../x"}, {"agent": "qa"},
        {"responses": 0}, {"responses": "2"}, {"input_tokens": -1}, {"input_tokens": None}, {"output_tokens": 1.5},
        {"cached_tokens": 181}, {"session": "s"}, {"email": "person@example.com"}, {"task_key": "HUB-1"},
    ):
        res = client.post(WRITE, headers=writer, json=body({**row(), **change}))
        assert res.status_code == 422 and "person@" not in res.text, change
    today = body(row())
    for bad in (
        {**today, "device": "laptop"}, {**today, "tenant_id": "other"}, {**today, "rows": []},
        {**today, "rows": [row(), row()]}, {**today, "date": 20000}, {**today, "date": "2020-01-01"},
        body(row(), ago=-1), body(row(), ago=32), {"rows": [row()]},
    ):
        assert client.post(WRITE, headers=writer, json=bad).status_code == 422, bad
    assert client.get(READ, headers=viewer).json() == {
        "days": 7, "last_received_at": None, "rows": [], "storage": "memory"}

    for _ in range(2):  # 같은 날짜를 다시 보내도 더하지 않는다.
        assert client.post(WRITE, headers=writer, json=today).json() == {"stored": True}
    res = client.get(READ + "?days=1", headers=viewer)
    assert res.json()["rows"] == [{"date": today["date"], **row()}] and res.json()["last_received_at"]
    assert "no-store" in res.headers["Cache-Control"] and key not in res.text and "desktop" not in res.text
    for query in ("days=2", "days=", "days=all"):
        assert client.get(READ + "?" + query, headers=viewer).status_code == 400


def check_replacement(store: ClaudeUsageStore) -> None:
    def rows(tenant: str = "alpha", days: int = 1) -> list[tuple[str, int]]:
        return [(r["account"], r["responses"]) for r in store.summary(tenant, days)["rows"]]

    assert store.replace("alpha", "desktop", day(row(UNIDENTIFIED, 5)))
    # 계정 근거가 뒤에 도착하면 이전 행을 남기지 않고 옮긴다.
    assert store.replace("alpha", "desktop", day(row("업무", 4), row(UNIDENTIFIED, 1)))
    assert dict(rows()) == {"업무": 4, UNIDENTIFIED: 1}
    # 원본이나 계정 근거가 지워져 작아진 값은 받지 않는다.
    for smaller in (day(row("업무", 3)), day(row(UNIDENTIFIED, 5)), day(row("업무", 5, output_tokens=49))):
        assert not store.replace("alpha", "desktop", smaller)
    assert dict(rows()) == {"업무": 4, UNIDENTIFIED: 1}
    # 별칭을 바꿔도 확인한 응답 수가 같으면 받는다.
    assert store.replace("alpha", "desktop", day(row("회사", 4), row(UNIDENTIFIED, 1)))
    assert dict(rows()) == {"회사": 4, UNIDENTIFIED: 1}
    # 기기는 더하고, 날짜와 테넌트는 섞지 않는다.
    assert store.replace("alpha", "laptop", day(row("회사", 6)))
    assert store.replace("alpha", "desktop", day(row("회사", 1), ago=6))
    assert store.replace("beta", "desktop", day(row("개인", 9)))
    assert dict(rows())["회사"] == 10 and rows("beta") == [("개인", 9)] and rows("gamma") == []
    assert sum(n for _, n in rows(days=7)) == 12
    with pytest.raises(ValueError):
        store.replace("alpha", "desktop", day(row(), ago=32))


def test_replacement_in_memory() -> None:
    check_replacement(ClaudeUsageStore(object()))


@pytest.fixture(scope="module")
def pg() -> Iterator[tuple[str, psycopg.Connection[Any]]]:
    admin_url = os.getenv(hub_pg.ADMIN_ENV) or hub_pg.missing_postgres()
    with hub_pg.provisioned_dsn(admin_url) as dsn:
        with psycopg.connect(make_conninfo(admin_url, dbname=conninfo_to_dict(dsn)["dbname"]), autocommit=True) as admin:
            for _ in range(2):
                admin.execute((hub_pg.MIGRATIONS / MIGRATION).read_text(encoding="utf-8"))
            yield dsn, admin


def test_replacement_in_postgres(pg: tuple[str, psycopg.Connection[Any]]) -> None:
    dsn, admin = pg
    with PostgresKnowledgeRepository(dsn) as repo:
        store = ClaudeUsageStore(repo)
        check_replacement(store)
        # 동시에 도착해도 가장 큰 하루치 하나만 남는다.
        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(lambda n: store.replace("race", "desktop", day(row("업무", n))), [3, 8, 1, 5, 8, 2] * 4))
        assert [r["responses"] for r in store.summary("race", 1)["rows"]] == [8]
        assert store.summary("race", 1)["storage"] == "postgres"
        # 교체 도중 실패하면 이전 값이 그대로 남는다.
        broken = day(row("업무", 9)).model_copy(update={"rows": [day(row("업무", 9)).rows[0].model_copy(update={"agent": "x"})]})
        with pytest.raises(psycopg.errors.CheckViolation):
            store.replace("race", "desktop", broken)
        assert [r["responses"] for r in store.summary("race", 1)["rows"]] == [8]
    assert admin.execute(f"SELECT count(*) FROM {TABLE} WHERE tenant_id='race'").fetchone() == (1,)


def test_postgres_forces_tenant_policy_and_least_privilege(pg: tuple[str, psycopg.Connection[Any]]) -> None:
    dsn, admin = pg
    insert = (f"INSERT INTO {TABLE} (tenant_id,device,usage_date,account,model,agent,responses,input_tokens,cached_tokens,"
              "cache_write_tokens,output_tokens) VALUES (%s,'desktop',current_date,%s,'claude-opus-5-6','main',1,1,0,0,1)")
    admin.execute(insert, ("one", "업무"))
    admin.execute(insert, ("two", "개인"))
    assert admin.execute(
        "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid=%s::regclass", (TABLE,)).fetchone() == (True, True)
    with pytest.raises(psycopg.errors.CheckViolation):
        admin.execute(insert, ("one", "person@example.com"))
    with psycopg.connect(dsn, autocommit=True) as app:
        assert app.execute(f"SELECT count(*) FROM {TABLE}").fetchone() == (0,)
        app.execute("SELECT set_config('app.tenant_id','one',false)")
        assert app.execute(f"SELECT account FROM {TABLE}").fetchall() == [("업무",)]
        assert app.execute(f"DELETE FROM {TABLE} WHERE tenant_id='two'").rowcount == 0
        for denied, args in ((insert, ("two", "업무")), (f"UPDATE {TABLE} SET responses=2", ()), (f"TRUNCATE {TABLE}", ())):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                app.execute(denied, args)
