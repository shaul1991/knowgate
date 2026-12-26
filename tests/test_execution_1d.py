"""실행 원장(038_task_execution.sql)과 PostgresExecutionStore의 계약.

비특권 앱 롤로 접속한 PostgreSQL에서 테넌트 격리, 쓰기 경로 선점 경쟁, lease 만료와 회수, 검증 증거,
결정 증표 1회 소비, 외부 효과 의도·영수증을 확인한다. PostgreSQL 준비 규칙은 tests/hub_pg.py와 같다.
KNOWGATE_TEST_TASK_HUB_PG_DSN을 직접 줄 때는 038까지 적용된 데이터베이스여야 한다.
"""

from __future__ import annotations

import os
import threading
import unicodedata
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import hub_pg
import psycopg
import pytest
from psycopg import errors
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from psycopg.rows import dict_row

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.tasks.execution_store import (
    DecisionRejected,
    EffectConflict,
    ExecutionError,
    NodeNotReady,
    PathConflict,
    PostgresExecutionStore,
    StaleLease,
    effect_key,
    normalize_path,
)

TABLES = ("nodes", "path_locks", "evidence", "decisions", "effects")
SHA, OTHER_SHA = "a" * 40, "b" * 40
RACES = 8
NFC_NAME = unicodedata.normalize("NFC", "한글.md")
NFD_NAME = unicodedata.normalize("NFD", NFC_NAME)


@pytest.fixture(scope="module")
def dsn() -> Iterator[str]:
    if given := os.getenv(hub_pg.DSN_ENV):
        hub_pg.require_unprivileged_role(given)
        yield given
    elif admin_url := os.getenv(hub_pg.ADMIN_ENV):
        with hub_pg.provisioned_dsn(admin_url) as made:
            migration = (hub_pg.MIGRATIONS / "038_task_execution.sql").read_text(encoding="utf-8")
            database = conninfo_to_dict(made)["dbname"]
            with psycopg.connect(make_conninfo(admin_url, dbname=database), autocommit=True) as admin:
                for _ in range(2):  # 두 번 연속 적용해도 오류가 없어야 한다
                    admin.execute(migration)
            yield made
    else:
        hub_pg.missing_postgres()


@pytest.fixture(scope="module")
def store(dsn: str) -> Iterator[PostgresExecutionStore]:
    with PostgresKnowledgeRepository(dsn, pool_max_size=4) as repo:
        yield PostgresExecutionStore(repo)


@pytest.fixture
def tenant() -> str:
    return f"tenant-{uuid4().hex[:10]}"


@contextmanager
def session(dsn: str, tenant_id: str | None) -> Iterator[psycopg.Connection[dict[str, Any]]]:
    """스토어를 거치지 않는 앱 롤 세션. tenant_id가 None이면 app.tenant_id를 설정하지 않는다."""
    with psycopg.connect(dsn, row_factory=dict_row, autocommit=True) as conn:
        if tenant_id is not None:
            conn.execute("SELECT set_config('app.tenant_id', %s, false)", (tenant_id,))
        yield conn


def count(conn: psycopg.Connection[dict[str, Any]], table: str, where: str = "true") -> int:
    return conn.execute(f"SELECT count(*) AS n FROM public.task_execution_{table} WHERE {where}").fetchone()["n"]


def expire(dsn: str, tenant_id: str, node_id: str) -> None:
    with session(dsn, tenant_id) as conn:
        conn.execute(
            "UPDATE public.task_execution_nodes SET lease_expires_at = clock_timestamp() - interval '1 second'"
            " WHERE node_id = %s", (node_id,),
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
    return results


def behind_lock(dsn: str, tenant_id: str, lock_sql: str, *calls: Callable[[], Any], hold: float = 0.3, commit: bool = False) -> list[Any]:
    """다른 세션이 lock_sql로 잠금을 쥔 동안 호출들을 시작한다. 모두 기다리는지 확인하고, hold초 뒤 잠금을 풀어 결과를 돌려준다."""
    results: list[Any] = []
    with psycopg.connect(dsn, row_factory=dict_row) as blocker:
        blocker.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
        blocker.execute(lock_sql)
        thread = threading.Thread(target=lambda: results.extend(race(*calls)))
        thread.start()
        thread.join(timeout=hold)
        assert thread.is_alive() and not results, "the calls did not wait for the lock"
        blocker.commit() if commit else blocker.rollback()
    thread.join(timeout=30)
    return results


def running(store: PostgresExecutionStore, tenant_id: str, node_id: str = "n1", **plan: Any) -> dict[str, Any]:
    store.add_node(tenant_id, "T-1", node_id, repo="org/app", write_paths=plan.pop("write_paths", [f"src/{node_id}.py"]), **plan)
    return store.claim_node(tenant_id, "T-1", node_id, holder="implementer")


def evidence(node: dict[str, Any], **changes: Any) -> dict[str, Any]:
    return {
        "attempt": node["attempt"], "lease_id": node["lease_id"], "base_sha": OTHER_SHA, "head_sha": SHA,
        "contract_digest": "c" * 64, "policy_digest": "d" * 64, "verifier": "verifier", "run_id": "run-1",
        "source": "ci", "result": "pass", "artifact_digest": "e" * 64,
    } | changes


def decision(store: PostgresExecutionStore, tenant_id: str, **changes: Any) -> Any:
    terms = {
        "decision_id": uuid4(), "action": "merge", "target": "org/app#12", "head_sha": SHA, "policy_version": "p1",
        "decided_by": "owner", "expires_at": datetime.now(UTC) + timedelta(minutes=5),
    } | changes
    return store.issue_decision(tenant_id, "T-1", "n1", **terms)["decision_id"]


CONSUME = {"task_key": "T-1", "node_id": "n1", "action": "merge", "target": "org/app#12", "head_sha": SHA, "policy_version": "p1"}
INTENT = {"action": "merge", "target": "org/app#12", "target_version": SHA, "payload": {"method": "squash"}}


def test_tables_force_rls_and_app_role_has_only_needed_privileges(dsn: str) -> None:
    with session(dsn, None) as conn:
        for table in TABLES:
            name = f"public.task_execution_{table}"
            flags = conn.execute(
                "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = %s::regclass", (name,)
            ).fetchone()
            assert flags == {"relrowsecurity": True, "relforcerowsecurity": True}, table
            allowed = {
                privilege for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE")
                if conn.execute("SELECT has_table_privilege(%s, %s) AS ok", (name, privilege)).fetchone()["ok"]
            }
            assert allowed == {"SELECT", "INSERT"} | {"nodes": {"UPDATE"}, "path_locks": {"DELETE"}}.get(table, set()), table
        updatable = {
            (row["table_name"].removeprefix("task_execution_"), row["column_name"]) for row in conn.execute(
                "SELECT table_name, column_name FROM information_schema.column_privileges WHERE privilege_type = 'UPDATE'"
                " AND table_name IN ('task_execution_decisions', 'task_execution_effects')"
            )
        }
    assert updatable == {("decisions", "consumed_at"), ("decisions", "consumed_by_effect_key")} | {
        ("effects", column) for column in ("status", "retry_count", "receipt", "receipt_digest", "confirmed_at")
    }


def test_other_tenant_and_unset_tenant_see_and_change_nothing(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    other = f"{tenant}-other"
    node = running(store, tenant)
    store.checkpoint(tenant, "T-1", "n1", node["lease_id"], last_step="built", next_action="verify", head_sha=SHA)
    store.record_evidence(tenant, "T-1", "n1", **evidence(node))
    store.record_intent(tenant, "T-1", "n1", node["lease_id"], decision_id=decision(store, tenant), policy_version="p1", **INTENT)

    with session(dsn, tenant) as conn:
        assert all(count(conn, table) == 1 for table in TABLES)
    for outsider in (other, None, ""):
        with session(dsn, outsider) as conn:
            assert [count(conn, table) for table in TABLES] == [0] * len(TABLES), outsider
            assert conn.execute("UPDATE public.task_execution_nodes SET holder = 'intruder'").rowcount == 0
            assert conn.execute("DELETE FROM public.task_execution_path_locks").rowcount == 0
            with pytest.raises(errors.InsufficientPrivilege, match="row-level security"):
                conn.execute(
                    "INSERT INTO public.task_execution_nodes (tenant_id, task_key, node_id, repo) VALUES (%s, 'T-1', 'x', 'r')",
                    (tenant,),
                )
    assert store.get_node(other, "T-1", "n1") is None
    assert store.list_evidence(other, "T-1", "n1") == []
    with pytest.raises(LookupError):
        store.claim_node(other, "T-1", "n1", holder="intruder")
    with pytest.raises(LookupError):
        store.confirm_effect(other, effect_key(tenant, "T-1", "n1", "merge", "org/app#12", SHA), {"ok": True})
    assert store.get_node(tenant, "T-1", "n1")["holder"] == "implementer"
    # 같은 경로라도 테넌트가 다르면 서로 막지 않는다
    assert running(store, other)["held"]


@pytest.mark.parametrize(("first", "second"), [("src/a.py", "src/a.py"), ("src/pkg", "src/pkg/a.py"), ("src/pkg/a.py", "./src//pkg/")])
def test_racing_claims_on_overlapping_paths_have_one_winner(
    store: PostgresExecutionStore, dsn: str, tenant: str, first: str, second: str,
) -> None:
    for round_ in range(RACES):
        task = f"T-{round_}"
        store.add_node(tenant, task, "n1", repo="org/app", write_paths=[first, f"own/{round_}/one"])
        store.add_node(tenant, task, "n2", repo="org/app", write_paths=[f"own/{round_}/two", second])
        results = race(
            lambda task=task: store.claim_node(tenant, task, "n1", holder="one"),
            lambda task=task: store.claim_node(tenant, task, "n2", holder="two"),
        )
        winners = [result for result in results if isinstance(result, dict)]
        losers = [result for result in results if not isinstance(result, dict)]
        assert len(winners) == 1 and len(losers) == 1 and isinstance(losers[0], PathConflict), results
        loser = "n2" if winners[0]["node_id"] == "n1" else "n1"
        with session(dsn, tenant) as conn:
            # 진 쪽은 자기만 쓰는 경로도 예약하지 못하고 상태도 그대로다
            assert count(conn, "path_locks", f"task_key = '{task}' AND node_id = '{loser}'") == 0
            assert count(conn, "path_locks", f"task_key = '{task}'") == 2
        assert store.get_node(tenant, task, loser)["status"] == "pending"
        store.finish_node(tenant, task, winners[0]["node_id"], winners[0]["lease_id"], status="done")
        later = store.claim_node(tenant, task, loser, holder="later")
        assert later["attempt"] == 1
        store.finish_node(tenant, task, loser, later["lease_id"], status="done")


def test_database_refuses_a_second_reservation_of_the_same_path(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    node = running(store, tenant, write_paths=["src/a.py"])
    store.add_node(tenant, "T-1", "n2", repo="org/app", write_paths=["src/a.py"])
    with session(dsn, tenant) as conn, pytest.raises(errors.UniqueViolation):  # 스토어의 잠금을 건너뛴 쓰기
        conn.execute(
            "INSERT INTO public.task_execution_path_locks (tenant_id, repo, normalized_path, task_key, node_id, lease_id)"
            " VALUES (%s, 'org/app', 'src/a.py', 'T-1', 'n2', %s)", (tenant, node["lease_id"]),
        )


def test_lease_expiry_reclaim_and_stale_writer(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    store.add_node(tenant, "T-1", "n2", repo="org/app", write_paths=["src/n2.py"], depends_on=["n1"])
    with pytest.raises(ExecutionError, match="different plan"):
        store.add_node(tenant, "T-1", "n2", repo="org/app", write_paths=["src/other.py"], depends_on=["n1"])
    with pytest.raises(NodeNotReady, match="dependencies"):  # n1은 아직 없다
        store.claim_node(tenant, "T-1", "n2", holder="second")
    first = running(store, tenant)
    assert (first["attempt"], first["status"], first["held"]) == (1, "running", True)
    with pytest.raises(NodeNotReady, match="dependencies"):
        store.claim_node(tenant, "T-1", "n2", holder="second")
    with pytest.raises(NodeNotReady, match="held by implementer"):
        store.claim_node(tenant, "T-1", "n1", holder="second")

    renewed = store.renew_lease(tenant, "T-1", "n1", first["lease_id"], lease_seconds=3600)
    assert renewed["lease_expires_at"] > first["lease_expires_at"] and renewed["lease_id"] == first["lease_id"]
    saved = store.checkpoint(tenant, "T-1", "n1", first["lease_id"], last_step="tests written", next_action="implement", head_sha=SHA)
    assert (saved["last_step"], saved["next_action"], saved["head_sha"], saved["attempt"]) == ("tests written", "implement", SHA, 1)

    expire(dsn, tenant, "n1")
    stale_writes = (
        lambda: store.renew_lease(tenant, "T-1", "n1", first["lease_id"]),
        lambda: store.checkpoint(tenant, "T-1", "n1", first["lease_id"], last_step="late", next_action="late"),
        lambda: store.finish_node(tenant, "T-1", "n1", first["lease_id"], status="done"),
        lambda: store.record_intent(tenant, "T-1", "n1", first["lease_id"], **INTENT),
    )
    for write in stale_writes:
        with pytest.raises(StaleLease, match="expired"):
            write()

    second = store.claim_node(tenant, "T-1", "n1", holder="rescuer")
    assert (second["attempt"], second["holder"]) == (2, "rescuer") and second["lease_id"] != first["lease_id"]
    assert (second["last_step"], second["head_sha"]) == ("tests written", SHA)  # 이어받을 지점은 남는다
    with session(dsn, tenant) as conn:
        assert [row["lease_id"] for row in conn.execute("SELECT lease_id FROM public.task_execution_path_locks")] == [second["lease_id"]]
        assert count(conn, "effects") == 0
    for write in stale_writes:
        with pytest.raises(StaleLease, match="newer lease"):
            write()
    assert store.get_node(tenant, "T-1", "n1")["last_step"] == "tests written"

    with pytest.raises(ValueError, match="blocked_reason"):
        store.finish_node(tenant, "T-1", "n1", second["lease_id"], status="blocked")
    blocked = store.finish_node(tenant, "T-1", "n1", second["lease_id"], status="blocked", blocked_reason="needs owner decision")
    assert (blocked["status"], blocked["blocked_reason"], blocked["held"]) == ("blocked", "needs owner decision", False)
    third = store.claim_node(tenant, "T-1", "n1", holder="implementer")
    assert (third["attempt"], third["blocked_reason"]) == (3, None)
    done = store.finish_node(tenant, "T-1", "n1", third["lease_id"], status="done", head_sha=OTHER_SHA)
    assert (done["status"], done["head_sha"], done["lease_expires_at"]) == ("done", OTHER_SHA, None)
    with session(dsn, tenant) as conn:
        assert count(conn, "path_locks") == 0
    with pytest.raises(NodeNotReady, match="already done"):
        store.claim_node(tenant, "T-1", "n1", holder="again")
    assert store.claim_node(tenant, "T-1", "n2", holder="second")["status"] == "running"


def test_expired_reservation_stops_blocking_other_nodes(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    running(store, tenant, write_paths=["src/shared"])
    store.add_node(tenant, "T-1", "n2", repo="org/app", write_paths=["src/shared/a.py"])
    with pytest.raises(PathConflict, match="reserved by T-1/n1"):
        store.claim_node(tenant, "T-1", "n2", holder="second")
    expire(dsn, tenant, "n1")
    assert store.claim_node(tenant, "T-1", "n2", holder="second")["held"]
    with pytest.raises(PathConflict):  # 이제 n1이 돌아와도 n2가 끝날 때까지 기다려야 한다
        store.claim_node(tenant, "T-1", "n1", holder="implementer")


@pytest.mark.parametrize("lock", ["node", "repo"])
def test_lease_that_expires_while_waiting_for_a_lock_cannot_write(store: PostgresExecutionStore, dsn: str, tenant: str, lock: str) -> None:
    leases = {}
    for node_id in ("n1", "n2", "n3", "n4"):
        store.add_node(tenant, "T-1", node_id, repo="org/app", write_paths=[f"src/{node_id}.py"])
        leases[node_id] = store.claim_node(tenant, "T-1", node_id, holder="implementer", lease_seconds=1)["lease_id"]
    lock_sql = "SELECT 1 FROM public.task_execution_nodes FOR UPDATE" if lock == "node" else (
        f"SELECT pg_advisory_xact_lock(hashtextextended('knowgate.task_execution:{tenant}:org/app', 0))"
    )
    results = behind_lock(
        dsn, tenant, lock_sql,
        lambda: store.renew_lease(tenant, "T-1", "n1", leases["n1"]),
        lambda: store.checkpoint(tenant, "T-1", "n2", leases["n2"], last_step="late", next_action="late"),
        lambda: store.record_intent(tenant, "T-1", "n3", leases["n3"], **INTENT),
        lambda: store.finish_node(tenant, "T-1", "n4", leases["n4"], status="done"),
        hold=1.3,
    )
    assert all(isinstance(result, StaleLease) and "expired" in str(result) for result in results), results
    with session(dsn, tenant) as conn:
        assert count(conn, "effects") == 0 and count(conn, "nodes", "status = 'running' AND last_step IS NULL") == 4


def test_lease_without_its_reservations_cannot_write(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    lease = running(store, tenant, write_paths=["src/a.py", "src/b.py"])["lease_id"]
    # 예약 하나가 사라진 상태, 이어서 개수는 같지만 다른 경로나 다른 저장소로 바뀐 상태
    for path, repo in ((None, None), ("src/c.py", "org/app"), ("src/b.py", "org/other")):
        with session(dsn, tenant) as conn:
            conn.execute("DELETE FROM public.task_execution_path_locks WHERE normalized_path <> 'src/a.py'")
            if path:
                conn.execute(
                    "INSERT INTO public.task_execution_path_locks VALUES (%s, %s, %s, 'T-1', 'n1', %s)", (tenant, repo, path, lease)
                )
        for write in (
            lambda: store.renew_lease(tenant, "T-1", "n1", lease),
            lambda: store.checkpoint(tenant, "T-1", "n1", lease, last_step="late", next_action="late"),
            lambda: store.record_intent(tenant, "T-1", "n1", lease, **INTENT),
        ):
            with pytest.raises(StaleLease, match="write paths"):
                write()


def test_lease_that_expires_while_waiting_for_a_decision_or_effect_row_cannot_write(
    store: PostgresExecutionStore, dsn: str, tenant: str,
) -> None:
    leases = {}
    for node_id in ("n1", "n2"):  # 저장소가 달라야 서로의 repo 잠금을 기다리지 않는다
        store.add_node(tenant, "T-1", node_id, repo=f"org/{node_id}", write_paths=["src/a.py"])
        leases[node_id] = lease = store.claim_node(tenant, "T-1", node_id, holder="implementer", lease_seconds=2)["lease_id"]
        store.checkpoint(tenant, "T-1", node_id, lease, last_step="pushed", next_action="merge", head_sha=SHA)
    approved = decision(store, tenant)
    store.record_intent(tenant, "T-1", "n2", leases["n2"], **INTENT)
    # lease 검사를 지난 뒤 증표 행(n1)과 효과 행(n2)을 기다리는 사이 lease가 끝난다. 먼저 잡은 쪽은 롤백한다
    results = behind_lock(
        dsn, tenant,
        "SELECT 1 FROM public.task_execution_decisions FOR UPDATE; SELECT 1 FROM public.task_execution_effects FOR UPDATE",
        lambda: store.record_intent(tenant, "T-1", "n1", leases["n1"], decision_id=approved, policy_version="p1", **INTENT),
        lambda: store.record_intent(tenant, "T-1", "n2", leases["n2"], **INTENT),
        hold=2.3,
    )
    assert all(isinstance(result, StaleLease) and "while waiting" in str(result) for result in results), results
    with session(dsn, tenant) as conn:
        assert count(conn, "decisions", "consumed_at IS NOT NULL") == 0
        assert [row["retry_count"] for row in conn.execute("SELECT retry_count FROM public.task_execution_effects")] == [0]


def test_store_refuses_snapshot_isolation(dsn: str, tenant: str) -> None:
    for level in ("repeatable read", "serializable"):
        options = "-c default_transaction_isolation=" + level.replace(" ", "\\ ")
        strict = PostgresKnowledgeRepository(make_conninfo(dsn, options=options), pool_max_size=1)
        with strict as repo, pytest.raises(ExecutionError, match="read committed"):
            PostgresExecutionStore(repo).add_node(tenant, "T-1", "n1", repo="org/app", write_paths=["src/a.py"])
    with session(dsn, tenant) as conn:
        assert count(conn, "nodes") == 0


def test_path_list_must_be_a_list_and_case_does_not_split_a_path(store: PostgresExecutionStore, tenant: str) -> None:
    for wrong in ({"write_paths": "src"}, {"write_paths": b"src"}, {"write_paths": ["src"], "depends_on": "n0"}):
        with pytest.raises(TypeError, match="list of strings"):
            store.add_node(tenant, "T-1", "n0", repo="org/app", **wrong)
    held = running(store, tenant, write_paths=["README.md", "Docs/Guide", "Σ.md", NFC_NAME])["write_paths"]
    assert held == sorted(["docs/guide", "readme.md", "σ.md", NFC_NAME])
    for other, path in (("n2", "readme.md"), ("n3", "docs/GUIDE/intro.md"), ("n4", "ς.md"), ("n5", NFD_NAME)):
        store.add_node(tenant, "T-1", other, repo="org/app", write_paths=[path])
        with pytest.raises(PathConflict, match="reserved by T-1/n1"):
            store.claim_node(tenant, "T-1", other, holder="second")
    assert NFC_NAME != NFD_NAME and normalize_path(NFD_NAME) == NFC_NAME


def test_blank_tenant_is_no_tenant(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    running(store, tenant)
    # 빈 값은 정책이 막고, 공백뿐인 값은 정책을 지나도 제약이 막는다
    for blank, refusal in (("", errors.InsufficientPrivilege), ("  ", errors.CheckViolation)):
        with pytest.raises(ValueError, match="tenant_id is required"):
            store.get_node(blank, "T-1", "n1")
        with session(dsn, blank) as conn:
            assert count(conn, "nodes") == 0
            with pytest.raises(refusal):
                conn.execute(
                    "INSERT INTO public.task_execution_nodes (tenant_id, task_key, node_id, repo) VALUES (%s, 'T-1', 'x', 'r')",
                    (blank,),
                )


@pytest.mark.parametrize(("raw", "expected"), [("src/a.py", "src/a.py"), ("./src//pkg/", "src/pkg"), ("a/./b", "a/b"), ("README.md", "readme.md"), ("Σ.md", "σ.md"), ("ς.md", "σ.md")])
def test_normalize_path(raw: str, expected: str) -> None:
    assert normalize_path(raw) == expected


@pytest.mark.parametrize("raw", ["", ".", "/etc/passwd", "../x", "src/../../x", "src\\a.py", "a\x00b", "c:/x", "a\tb", "a\nb"])
def test_normalize_path_refuses_paths_outside_the_repo(raw: str) -> None:
    with pytest.raises(ValueError, match="Write path"):
        normalize_path(raw)


def test_evidence_is_bound_to_the_latest_attempt_and_append_only(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    first = running(store, tenant)
    store.checkpoint(tenant, "T-1", "n1", first["lease_id"], last_step="built", next_action="verify", head_sha=SHA)
    for wrong, error in (
        ({"attempt": 2}, StaleLease), ({"lease_id": uuid4()}, StaleLease), ({"head_sha": OTHER_SHA}, StaleLease),
        ({"verifier": "implementer"}, ExecutionError), ({"result": "looks fine"}, ValueError),
    ):
        with pytest.raises(error):
            store.record_evidence(tenant, "T-1", "n1", **evidence(first, **wrong))
    assert store.list_evidence(tenant, "T-1", "n1") == []

    recorded = store.record_evidence(tenant, "T-1", "n1", **evidence(first))
    assert recorded["repo"] == "org/app" and len(recorded["evidence_digest"]) == 64
    assert store.record_evidence(tenant, "T-1", "n1", **evidence(first)) == recorded  # 같은 증거는 한 줄이다
    failed = store.record_evidence(tenant, "T-1", "n1", **evidence(first, run_id="run-2", result="fail"))
    assert failed["evidence_digest"] != recorded["evidence_digest"]
    assert [row["run_id"] for row in store.list_evidence(tenant, "T-1", "n1")] == ["run-1", "run-2"]

    store.finish_node(tenant, "T-1", "n1", first["lease_id"], status="failed")
    # 끝난 뒤에도 마지막 시도의 검증은 받는다. 다음 시도가 시작되면 지난 시도의 검증은 받지 않는다
    store.record_evidence(tenant, "T-1", "n1", **evidence(first, run_id="run-3"))
    store.claim_node(tenant, "T-1", "n1", holder="implementer")
    with pytest.raises(StaleLease, match="no longer the latest"):
        store.record_evidence(tenant, "T-1", "n1", **evidence(first, run_id="run-4"))
    with session(dsn, tenant) as conn:
        for change in ("UPDATE public.task_execution_evidence SET result = 'pass'", "DELETE FROM public.task_execution_evidence"):
            with pytest.raises(errors.InsufficientPrivilege):
                conn.execute(change)
        assert count(conn, "evidence") == 3


def test_decision_is_consumed_exactly_once_under_a_race(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    running(store, tenant)
    for round_ in range(RACES):
        decision_id = decision(store, tenant)
        results = race(*(
            lambda used_by=f"{user}-{round_}", decision_id=decision_id: store.consume_decision(
                tenant, decision_id, used_by=used_by, **CONSUME
            )
            for user in ("one", "two", "three")
        ))
        winners = [result for result in results if isinstance(result, dict)]
        losers = [result for result in results if not isinstance(result, dict)]
        assert len(winners) == 1 and len(losers) == 2, results
        assert all(isinstance(loser, DecisionRejected) and "already used" in str(loser) for loser in losers), losers
        with session(dsn, tenant) as conn:
            row = conn.execute("SELECT * FROM public.task_execution_decisions WHERE decision_id = %s", (decision_id,)).fetchone()
            assert row["consumed_by_effect_key"] == winners[0]["consumed_by_effect_key"] and row["consumed_at"] is not None
            # 쓴 증표를 되돌리는 것은 데이터베이스가 막는다
            assert conn.execute(
                "UPDATE public.task_execution_decisions SET consumed_at = NULL, consumed_by_effect_key = NULL"
                " WHERE decision_id = %s", (decision_id,),
            ).rowcount == 0


def test_decision_that_expires_while_waiting_for_its_lock_is_refused(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    running(store, tenant)
    short = decision(store, tenant, expires_at=datetime.now(UTC) + timedelta(seconds=1))
    # 먼저 쓰려던 세션이 증표를 잠근 채 있다가 롤백한다. 기다린 쪽은 그사이 만료된 증표를 쓸 수 없다
    results = behind_lock(
        dsn, tenant, "SELECT 1 FROM public.task_execution_decisions FOR UPDATE",
        lambda: store.consume_decision(tenant, short, used_by="late", **CONSUME), hold=1.3,
    )
    assert isinstance(results[0], DecisionRejected) and "expired" in str(results[0]), results
    with session(dsn, tenant) as conn:
        assert count(conn, "decisions", "consumed_at IS NOT NULL") == 0


def test_decision_refuses_expiry_mismatch_and_tampering(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    running(store, tenant)
    expired = decision(store, tenant, expires_at=datetime.now(UTC) - timedelta(seconds=1))
    with pytest.raises(DecisionRejected, match="expired"):
        store.consume_decision(tenant, expired, used_by="e", **CONSUME)
    with pytest.raises(DecisionRejected, match="unknown"):
        store.consume_decision(tenant, uuid4(), used_by="e", **CONSUME)
    valid = decision(store, tenant)
    with pytest.raises(DecisionRejected, match="unknown"):  # 다른 테넌트에서는 없는 증표다
        store.consume_decision(f"{tenant}-other", valid, used_by="e", **CONSUME)
    for field, value in (("head_sha", OTHER_SHA), ("target", "org/app#13"), ("action", "deploy"), ("policy_version", "p2"), ("node_id", "n2")):
        with pytest.raises(DecisionRejected, match=f"different {field}"):
            store.consume_decision(tenant, valid, used_by="e", **(CONSUME | {field: value}))
    with pytest.raises(DecisionRejected, match="already issued"):
        decision(store, tenant, decision_id=valid, head_sha=OTHER_SHA)
    with session(dsn, tenant) as conn:
        for change in (
            "UPDATE public.task_execution_decisions SET expires_at = 'infinity'",
            "UPDATE public.task_execution_decisions SET head_sha = 'x'",
            "DELETE FROM public.task_execution_decisions",
        ):
            with pytest.raises(errors.InsufficientPrivilege):
                conn.execute(change)
        with pytest.raises(errors.InsufficientPrivilege, match="row-level security"):  # 소비된 채로 발급할 수 없다
            conn.execute(
                "INSERT INTO public.task_execution_decisions VALUES (%s, %s, 'T-1', 'n1', 'merge', 't', 's', 'p', 'o',"
                " 'infinity', clock_timestamp(), clock_timestamp(), 'k')", (tenant, uuid4()),
            )
    assert store.consume_decision(tenant, valid, used_by="e", **CONSUME)["consumed_by_effect_key"] == "e"


def test_effect_intent_is_committed_first_and_receipt_is_final(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    node = running(store, tenant)
    lease, approved = node["lease_id"], decision(store, tenant)
    intend = lambda **changes: store.record_intent(tenant, "T-1", "n1", lease, **(INTENT | {"decision_id": approved, "policy_version": "p1"} | changes))
    with pytest.raises(DecisionRejected, match="checkpointed head_sha"):
        intend()
    store.checkpoint(tenant, "T-1", "n1", lease, last_step="pushed", next_action="merge", head_sha=OTHER_SHA)
    with pytest.raises(DecisionRejected, match="checkpointed head_sha"):  # 지금 커밋과 다른 버전에는 쓸 수 없다
        intend()
    with pytest.raises(DecisionRejected, match="different head_sha"):  # 승인한 커밋과 지금 커밋이 다르다
        intend(target_version=OTHER_SHA)
    with session(dsn, tenant) as conn:
        assert count(conn, "effects") == 0 and count(conn, "decisions", "consumed_at IS NOT NULL") == 0
    store.checkpoint(tenant, "T-1", "n1", lease, last_step="pushed", next_action="merge", head_sha=SHA)

    intent = intend()
    key = effect_key(tenant, "T-1", "n1", "merge", "org/app#12", SHA)
    assert (intent["effect_key"], intent["status"], intent["retry_count"], intent["decision_id"]) == (key, "intended", 0, approved)
    with session(dsn, tenant) as conn:
        assert conn.execute("SELECT consumed_by_effect_key AS k FROM public.task_execution_decisions").fetchone()["k"] == key
    # 결과를 모르는 채 다시 시도하면 같은 줄에 재시도 횟수만 늘고, 증표를 다시 쓰지 않는다
    assert [intend()["retry_count"], intend()["retry_count"]] == [1, 2]
    with pytest.raises(EffectConflict):
        intend(payload={"method": "rebase"})
    with pytest.raises(EffectConflict):
        intend(decision_id=None)
    with pytest.raises(DecisionRejected, match="different commit or policy"):  # 재시도 때도 정책이 같아야 한다
        intend(policy_version="p2")
    store.checkpoint(tenant, "T-1", "n1", lease, last_step="amended", next_action="merge", head_sha=OTHER_SHA)
    for moved in ({}, {"target_version": OTHER_SHA}):  # 커밋이 바뀌면 재시도도, 같은 증표로 새 효과도 안 된다
        with pytest.raises(DecisionRejected):
            intend(**moved)
    store.checkpoint(tenant, "T-1", "n1", lease, last_step="pushed", next_action="merge", head_sha=SHA)
    assert intend(payload={"method": "squash"})["retry_count"] == 3
    with session(dsn, tenant) as conn:
        assert count(conn, "effects") == 1

    with pytest.raises(LookupError):
        store.confirm_effect(tenant, "0" * 64, {"merged": True})
    expire(dsn, tenant, "n1")  # 효과가 나가는 사이 lease가 끝나도 영수증은 남긴다
    confirmed = store.confirm_effect(tenant, key, {"merged": True, "sha": "c" * 40})
    assert (confirmed["status"], confirmed["receipt"], confirmed["retry_count"]) == ("confirmed", {"merged": True, "sha": "c" * 40}, 3)
    assert store.confirm_effect(tenant, key, {"sha": "c" * 40, "merged": True}) == confirmed
    with pytest.raises(EffectConflict, match="different receipt"):
        store.confirm_effect(tenant, key, {"merged": False})
    with session(dsn, tenant) as conn:
        assert conn.execute("UPDATE public.task_execution_effects SET status = 'intended', receipt_digest = NULL, confirmed_at = NULL").rowcount == 0
        with pytest.raises(errors.InsufficientPrivilege):
            conn.execute("UPDATE public.task_execution_effects SET target = 'elsewhere'")
    lease = store.claim_node(tenant, "T-1", "n1", holder="rescuer")["lease_id"]
    assert intend() == confirmed  # 새 시도도 이미 끝난 효과임을 보고 다시 실행하지 않는다
    assert store.record_intent(tenant, "T-1", "n1", lease, **(INTENT | {"action": "comment"}))["decision_id"] is None


def test_retry_racing_a_confirmation_gets_the_confirmed_effect(store: PostgresExecutionStore, dsn: str, tenant: str) -> None:
    lease = running(store, tenant)["lease_id"]
    retry = lambda version: store.record_intent(tenant, "T-1", "n1", lease, **(INTENT | {"target_version": version}))
    key = retry("v0")["effect_key"]
    # 확정이 커밋되기 직전이다. 재시도는 기다렸다가 확정된 줄을 받아야 하고, 빈 값을 받아서는 안 된다
    results = behind_lock(
        dsn, tenant,
        "UPDATE public.task_execution_effects SET status = 'confirmed', receipt_digest = 'r', confirmed_at = clock_timestamp()",
        lambda: retry("v0"), lambda: store.confirm_effect(tenant, key, {"late": True}), commit=True,
    )
    assert (results[0]["status"], results[0]["retry_count"], results[0]["receipt_digest"]) == ("confirmed", 0, "r")
    assert isinstance(results[1], EffectConflict)
    for round_ in range(RACES):
        version = f"v{round_ + 1}"
        key = retry(version)["effect_key"]
        results = race(lambda v=version: retry(v), lambda k=key: store.confirm_effect(tenant, k, {"ok": True}), lambda v=version: retry(v))
        assert all(isinstance(result, dict) for result in results), results
        assert results[1]["status"] == "confirmed" and store.confirm_effect(tenant, key, {"ok": True}) == results[1]


def test_older_task_hub_store_works_after_038(dsn: str, tenant: str) -> None:
    from knowgate.tasks.store import PostgresTaskStateStore

    with PostgresKnowledgeRepository(dsn, pool_max_size=1) as repo:
        hub = PostgresTaskStateStore(repo)
        hub.claim(tenant_id=tenant, task_key="HUB-1", device="mac", agent="claude", user_id="u", lease_minutes=5, lease_id=uuid4())
        assert hub.get_state(tenant, "HUB-1").claimed_by_agent == "claude"
    with session(dsn, tenant) as conn:
        assert conn.execute("SELECT worklog_attempt_expires_at AS at FROM public.task_hub_state").fetchone() == {"at": None}
