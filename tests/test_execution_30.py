"""실행 제어 원장(041_task_execution_control.sql)과 사이클 공용 계약(tasks/cycle_types.py).

PostgreSQL 준비 규칙은 tests/cycle_pg.py에 있다. 모든 읽기와 쓰기는 비특권 앱 롤로 한다.
"""

from __future__ import annotations

import inspect
import os
from dataclasses import FrozenInstanceError, replace
from itertools import product
from typing import Any
from uuid import UUID, uuid4

import hub_pg
import pytest
from cycle_pg import CONTROL, LEDGER, apply_migrations, cycle_dsn, schema_problems  # noqa: F401 - cycle_dsn은 fixture다
from psycopg import errors
from test_execution_1d import race, session
from test_execution_2c import env  # noqa: F401 - 아래 dsn을 쓰는 fixture다
from test_execution_2e import (
    test_enforce_runs_a_plan_to_a_managed_completion,  # noqa: F401 - 기존 러너를 041 스키마에서 다시 돌린다
)

from knowgate.tasks import cycle_types as ct

SHA, D1, D2 = "a" * 40, "c" * 64, "d" * 64
LEASE = UUID("11111111-1111-4111-8111-111111111111")
CLAIM = ct.ClaimRef("tenant", "EXE-1", "user", "device", "agent", LEASE)
RUN = ct.RunRef("tenant", "EXE-1", "n1", "org/app", 1, LEASE, SHA, "b" * 64, D1, D2)
FAULT = ct.FaultRef("tenant", "EXE-1", "n1", D1, 4, "user")
BAD_DIGESTS = (D1[1:], D1 + "0", D1.upper(), "sha256:" + D1, D1 + "\n", "")
ALLOWED = {("P0", "integrity"), ("P0", "scope"), ("P0", "unsafe"), ("P1", "timeout"), ("P1", "unavailable")}
INTENTS, FAULTS = "task_execution_jira_intents", "task_execution_faults"


@pytest.fixture(scope="module")
def dsn(cycle_dsn: str) -> str:  # noqa: F811
    return cycle_dsn


def add(conn: Any, table: str, row: dict[str, Any]) -> None:
    conn.execute(f"INSERT INTO public.{table} ({', '.join(row)}) VALUES ({', '.join(['%s'] * len(row))})", list(row.values()))


def seed(conn: Any, tenant: str, *keys: str) -> None:
    for key, node_id in product(keys, ("@plan", "n1")):
        add(conn, "task_execution_nodes", {"tenant_id": tenant, "task_key": key, "node_id": node_id, "repo": "org/app"})


def intent(tenant: str, **changes: Any) -> dict[str, Any]:
    return {
        "tenant_id": tenant, "task_key": "EXE-1", "hub_lease_id": uuid4(), "user_id": "user", "request_id": uuid4(),
        "phase": "move", "fingerprint": D1, "plan_digest": D1, "policy_digest": D2, "expected_status": "진행 중",
    } | changes


def fault(tenant: str, **changes: Any) -> dict[str, Any]:
    return {
        "tenant_id": tenant, "task_key": "EXE-1", "node_id": "n1", "seq": 1, "attempt": 1, "lease_id": uuid4(),
        "user_id": "user", "plan_digest": D1, "severity": "P1", "code": "timeout",
    } | changes


def contents(conn: Any) -> list[Any]:
    return [conn.execute(f"SELECT * FROM public.{table} ORDER BY recorded_at").fetchall() for table in (INTENTS, FAULTS)]


def refused(conn: Any, error: type[Exception], *rows: dict[str, Any], match: str | None = None) -> None:
    for row in rows:
        with pytest.raises(error, match=match):
            add(conn, FAULTS if "severity" in row else INTENTS, row)


def test_cycle_pg_30(cycle_dsn: str) -> None:  # noqa: F811
    one, two = (f"tenant-{uuid4().hex[:10]}" for _ in range(2))
    move, first = intent(one), fault(one)
    with session(cycle_dsn, one) as conn, session(cycle_dsn, two) as other:
        seed(conn, one, "EXE-1", "EXE-2")
        add(conn, INTENTS, move)
        add(conn, INTENTS, move | {"phase": "comment", "comment_digest": D2})
        add(conn, FAULTS, first)
        kept = contents(conn)
        assert [row["node_id"] for row in kept[0]] == ["@plan", "@plan"] and kept[1][0]["lease_id"] == first["lease_id"]

        # 다른 테넌트에만 있는 노드도, 없는 작업이나 노드도 가리킬 수 없다
        refused(other, errors.ForeignKeyViolation, intent(two), fault(two))
        refused(conn, errors.ForeignKeyViolation, intent(one, task_key="EXE-9"), fault(one, node_id="n9"))

        # 같은 키라도 테넌트가 다르면 별개의 행이고, 서로 보이지 않는다
        assert contents(other) == [[], []]
        seed(other, two, "EXE-1")
        add(other, INTENTS, move | {"tenant_id": two})
        add(other, FAULTS, first | {"tenant_id": two})
        assert [len(rows) for rows in contents(other)] == [1, 1] and contents(conn) == kept
        refused(conn, errors.InsufficientPrivilege, intent(two), fault(two, seq=2, attempt=2), match="row-level security")
        for missing in (None, ""):
            with session(cycle_dsn, missing) as nobody:
                assert contents(nobody) == [[], []]
                refused(nobody, errors.InsufficientPrivilege, intent(one), intent(""), fault(one), fault(""), match="row-level security")
        with session(cycle_dsn, "  ") as blank:  # 정책은 통과하지만 공백 테넌트는 제약이 막는다
            refused(blank, errors.CheckViolation, intent("  "), fault("  "), match="tenant_id")

        refused(
            conn, errors.UniqueViolation, move | {"request_id": uuid4()},  # 같은 lease의 같은 단계
            intent(one, task_key="EXE-2", request_id=move["request_id"]),  # 다른 작업에 다시 쓴 요청
            fault(one, attempt=2), fault(one, seq=2),
        )
        refused(
            conn, errors.CheckViolation,
            *(intent(one, **{name: bad}) for name in ("fingerprint", "plan_digest", "policy_digest") for bad in BAD_DIGESTS),
            *(intent(one, phase="comment", comment_digest=bad) for bad in (*BAD_DIGESTS, None)),
            *(intent(one, **bad) for bad in (
                {"comment_digest": D1}, {"phase": "create"}, {"node_id": "n1"}, {"user_id": " "}, {"expected_status": " "})),
            *(fault(one, **{"seq": 2, "attempt": 2} | bad) for bad in (
                {"seq": 0}, {"seq": 5}, {"attempt": 0}, {"node_id": "@plan"}, {"user_id": ""}, {"severity": "P2"}, {"code": "other"},
                *({"plan_digest": digest} for digest in BAD_DIGESTS))),
        )
        for severity, code in product(ct.FaultSeverity, ct.FaultCode):  # 심각도마다 정해진 코드만 받는다
            row = fault(one, task_key="EXE-2", severity=severity.value, code=code.value)
            if (severity, code) in ALLOWED:
                with conn.transaction(force_rollback=True):
                    add(conn, FAULTS, row)
            else:
                refused(conn, errors.CheckViolation, row)
        for table, statement in product((INTENTS, FAULTS), ("UPDATE public.{} SET user_id = 'x'", "DELETE FROM public.{}", "TRUNCATE public.{}")):
            with pytest.raises(errors.InsufficientPrivilege, match="permission denied"):
                conn.execute(statement.format(table))

        # 두 세션이 같은 단계를 동시에 예약하면 하나만 행을 넣는다
        contested = intent(one, task_key="EXE-2")

        def reserve() -> None:
            with session(cycle_dsn, one) as mine:
                add(mine, INTENTS, contested)

        assert sorted(type(result).__name__ for result in race(reserve, reserve)) == ["NoneType", "UniqueViolation"]
        kept, others = contents(conn), contents(other)
        if os.getenv(hub_pg.DSN_ENV) or not (admin_url := os.getenv(hub_pg.ADMIN_ENV)):
            pytest.skip(f"everything else passed; applying {CONTROL} again needs a database made from {hub_pg.ADMIN_ENV}")
        apply_migrations(admin_url, cycle_dsn, CONTROL, CONTROL)
        assert (contents(conn), contents(other)) == (kept, others) and schema_problems(cycle_dsn) == []


def test_upgrade_keeps_a_populated_ledger() -> None:
    if not (admin_url := os.getenv(hub_pg.ADMIN_ENV)):
        hub_pg.missing_postgres()
    with hub_pg.provisioned_dsn(admin_url) as made:
        apply_migrations(admin_url, made, LEDGER)
        assert schema_problems(made) == [f"no table {INTENTS}", f"no table {FAULTS}"]
        with session(made, "tenant") as conn:
            seed(conn, "tenant", "EXE-1")
            before = conn.execute("SELECT * FROM public.task_execution_nodes ORDER BY node_id").fetchall()
            apply_migrations(admin_url, made, CONTROL)
            assert schema_problems(made) == []
            assert conn.execute("SELECT * FROM public.task_execution_nodes ORDER BY node_id").fetchall() == before
            add(conn, FAULTS, fault("tenant"))  # 이전부터 있던 노드에 기록할 수 있다


@pytest.mark.parametrize("ref", [CLAIM, RUN, FAULT])
def test_references_are_immutable_and_check_every_field(ref: Any) -> None:
    assert replace(ref) == ref and hash(replace(ref)) == hash(ref)
    commits = ("", SHA[:12], SHA.upper(), "0" * 40, "0" * 64, SHA + "\n", "a" * 41)
    malformed: dict[str, tuple[Any, ...]] = {
        "task_key": ("exe-1", "EXE-1\n", " EXE-1", "EXE", ""), "node_id": ("@plan", "", "n 1", "n1\n"),
        "attempt": (0, -1, 2**31, True, "1", 1.0), "seq": (0, 5, True, "1", 1.0),
        "hub_lease_id": (str(LEASE), None, UUID(int=0)), "lease_id": (str(LEASE), None, UUID(int=0)),
        "base_sha": commits, "head_sha": commits, "plan_digest": BAD_DIGESTS, "policy_digest": BAD_DIGESTS,
    }
    for name in ref.__slots__:
        with pytest.raises(FrozenInstanceError):
            setattr(ref, name, getattr(ref, name))
        text = type("Text", (str,), {})("EXE-1")
        for bad in (*malformed.get(name, ("", "  ", "a\0b", "\ud800")), None, 7.5, b"x", text):
            with pytest.raises((TypeError, ValueError), match=name):
                replace(ref, **{name: bad})


def test_followup_id_is_a_fixed_function_of_the_fault() -> None:
    assert ct.followup_id(FAULT) == UUID("52bcf3e0-0b6a-5024-a0ab-9ebeaedaa2c3")
    assert ct.followup_id(replace(FAULT, tenant_id="테넌트", user_id='Us"er')) == UUID("cad0973e-5ea5-5784-ae79-11be1222b65f")
    changed = {"tenant_id": "Tenant", "task_key": "EXE-2", "node_id": "N1", "plan_digest": D2, "seq": 3, "user_id": "User"}
    ids = {ct.followup_id(replace(FAULT, **{name: value})) for name, value in changed.items()}
    assert len(ids | {ct.followup_id(FAULT)}) == len(FAULT.__slots__) + 1
    with pytest.raises(TypeError):
        ct.followup_id(RUN)  # type: ignore[arg-type]


def test_operations_and_protocol_shapes_are_closed() -> None:
    assert ct.CYCLE_OPERATIONS == ("refresh", "dispatch", "effect", "finish", "followup")
    assert [ct.cycle_operation(name) for name in ct.CYCLE_OPERATIONS] == list(ct.CYCLE_OPERATIONS)
    for bad in ("", "Refresh", "finish ", "deploy", None, 1, ["finish"]):
        with pytest.raises(ValueError, match="operation"):
            ct.cycle_operation(bad)
    check = inspect.signature(ct.CycleGuard.check)
    assert list(check.parameters) == ["self", "cur", "claim", "run_or_none", "operation"]
    with pytest.raises(TypeError, match="operation"):  # 기본값이 없다
        check.bind(None, None, CLAIM, None)
