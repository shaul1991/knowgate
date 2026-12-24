"""PostgreSQL 저장소 연결 풀·권한 가드·N+1 제거·보관 문서 정리(purge-archived) 검증.

실제 DB 없이 모의 풀로 SQL 호출 형태(연결 수, 문 수, 순서)를 확인한다.
실제 PostgreSQL 검증은 tests/test_live_pg_hardening.py(KNOWGATE_LIVE_PG_ADMIN_URL 설정 시)에 있다.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable
from uuid import UUID, uuid4

import psycopg
import pytest
from psycopg.rows import dict_row

import knowgate.adapters.storage.postgres_repo as pg_mod
from knowgate.adapters.ai.deterministic import DeterministicEmbeddingAdapter
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.adapters.storage.memory_repo import MAX_PURGE_OLDER_THAN_DAYS as MEMORY_MAX_DAYS
from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
from knowgate.adapters.storage.postgres_repo import MAX_PURGE_OLDER_THAN_DAYS, PostgresKnowledgeRepository
from knowgate.cli import main as cli_main
from knowgate.config import Settings
from knowgate.domain.models import (
    DocumentCreateRequest,
    DocumentPatchRequest,
    DocumentRecord,
    DocumentStatus,
    KnowledgeTier,
    Principal,
)
from knowgate.services.knowledge_service import KnowledgeService

# ---------------------------------------------------------------------------
# 모의 연결 풀
# ---------------------------------------------------------------------------

Responder = Callable[[str, Any], tuple[list[dict[str, Any]], int]]

# 앱 롤(NOSUPERUSER NOBYPASSRLS, 권한 롤의 멤버도 아님)이면 가드 쿼리는 행을 돌려주지 않는다
_APP_ROLE_ROWS: list[dict[str, Any]] = []


def _norm(sql: str) -> str:
    return " ".join(sql.split())


class _FakeCursor:
    def __init__(self, pool: _FakePool) -> None:
        self._pool = pool
        self._rows: list[dict[str, Any]] = []
        self.rowcount = -1

    def __enter__(self) -> _FakeCursor:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def execute(self, sql: str, params: Any = None) -> None:
        sql_n = _norm(sql)
        self._pool.executed.append((sql_n, params))
        self._rows, self.rowcount = self._pool.respond(sql_n, params)

    def fetchall(self) -> list[dict[str, Any]]:
        return list(self._rows)

    def fetchone(self) -> dict[str, Any] | None:
        return self._rows[0] if self._rows else None


class _FakeConn:
    def __init__(self, pool: _FakePool) -> None:
        self._pool = pool

    def cursor(self) -> _FakeCursor:
        return _FakeCursor(self._pool)

    def commit(self) -> None:
        self._pool.commits += 1

    def rollback(self) -> None:
        self._pool.rollbacks += 1


class _FakeProbe:
    """풀을 열기 전 권한 확인용 단일 연결(_open_probe_connection) 대역."""

    instances: list[_FakeProbe] = []
    role_rows: list[dict[str, Any]] = _APP_ROLE_ROWS
    error: Exception | None = None
    delay: float = 0.0

    def __init__(self, conninfo: str, **kwargs: Any) -> None:
        self.conninfo = conninfo
        self.kwargs = kwargs
        self.executed: list[str] = []
        self.closed = False

    @classmethod
    def connect(cls, conninfo: str, **kwargs: Any) -> _FakeProbe:
        if cls.delay:
            time.sleep(cls.delay)
        if cls.error is not None:
            raise cls.error
        probe = cls(conninfo, **kwargs)
        cls.instances.append(probe)
        return probe

    @contextmanager
    def cursor(self):
        probe = self

        class _Cur:
            def execute(self, sql: str, params: Any = None) -> None:
                probe.executed.append(_norm(sql))

            def fetchall(self) -> list[dict[str, Any]]:
                return [dict(r) for r in type(probe).role_rows]

        yield _Cur()

    def close(self) -> None:
        self.closed = True


class _FakePool:
    """psycopg_pool.ConnectionPool 대역. 생성 인자와 실행된 SQL을 기록한다."""

    instances: list[_FakePool] = []

    @staticmethod
    def check_connection(conn: Any) -> None:  # ConnectionPool.check_connection 대역
        return None

    def __init__(self, conninfo: str = "", **kwargs: Any) -> None:
        self.conninfo = conninfo
        self.init_kwargs = kwargs
        self.open_calls: list[dict[str, Any]] = []
        self.close_calls = 0
        self.checkouts = 0
        self.commits = 0
        self.rollbacks = 0
        self.executed: list[tuple[str, Any]] = []
        self.responder: Responder | None = None
        _FakePool.instances.append(self)

    def open(self, wait: bool = False, timeout: float = 30.0) -> None:
        self.open_calls.append({"wait": wait, "timeout": timeout})

    def close(self) -> None:
        self.close_calls += 1

    @contextmanager
    def connection(self, timeout: float | None = None):
        self.checkouts += 1
        yield _FakeConn(self)

    def respond(self, sql: str, params: Any) -> tuple[list[dict[str, Any]], int]:
        if self.responder is not None:
            return self.responder(sql, params)
        return [], 0

    def reset_log(self) -> None:
        self.checkouts = 0
        self.commits = 0
        self.rollbacks = 0
        self.executed.clear()


@pytest.fixture
def fake_probe(monkeypatch: pytest.MonkeyPatch) -> type[_FakeProbe]:
    monkeypatch.setattr(_FakeProbe, "instances", [])
    monkeypatch.setattr(_FakeProbe, "role_rows", list(_APP_ROLE_ROWS))
    monkeypatch.setattr(_FakeProbe, "error", None)
    monkeypatch.setattr(_FakeProbe, "delay", 0.0)
    monkeypatch.setattr(pg_mod, "_open_probe_connection", _FakeProbe.connect)
    return _FakeProbe


@pytest.fixture
def fake_pool(monkeypatch: pytest.MonkeyPatch, fake_probe: type[_FakeProbe]) -> type[_FakePool]:
    _FakePool.instances = []
    monkeypatch.setattr(pg_mod, "ConnectionPool", _FakePool)
    return _FakePool


def _repo(**kwargs: Any) -> tuple[PostgresKnowledgeRepository, _FakePool]:
    repo = PostgresKnowledgeRepository("postgresql://knowgate_app@db.invalid/knowgate", **kwargs)
    repo.open()
    pool = _FakePool.instances[-1]
    pool.reset_log()
    return repo, pool


# ---------------------------------------------------------------------------
# 1. 연결 풀 구성
# ---------------------------------------------------------------------------


def test_pool_is_configured_for_transaction_local_rls_and_pgbouncer(
    fake_pool: type[_FakePool], fake_probe: type[_FakeProbe]
) -> None:
    repo = PostgresKnowledgeRepository("postgresql://u@h/db", pool_max_size=7, pool_timeout=3.0)
    repo.open()
    repo.open()  # 이미 열려 있으면 다시 열지 않는다
    assert len(fake_pool.instances) == 1
    pool = fake_pool.instances[-1]

    # 풀보다 먼저 같은 접속 정보로 권한 확인용 단일 연결을 열고 닫는다
    assert len(fake_probe.instances) == 1
    probe = fake_probe.instances[0]
    assert probe.conninfo == "postgresql://u@h/db"
    assert probe.kwargs == {"connect_timeout": 3, "prepare_threshold": None, "row_factory": dict_row}
    assert probe.closed is True

    assert pool.conninfo == "postgresql://u@h/db"
    assert pool.init_kwargs["kwargs"] == {"row_factory": dict_row, "prepare_threshold": None}
    # autocommit을 켜면 set_config(..., true)가 문장 단위로 사라져 RLS 컨텍스트가 무너진다
    assert "autocommit" not in pool.init_kwargs["kwargs"]
    assert pool.init_kwargs["min_size"] == 1
    assert pool.init_kwargs["max_size"] == 7
    assert pool.init_kwargs["check"] is fake_pool.check_connection
    assert pool.init_kwargs["timeout"] == 3.0
    assert pool.init_kwargs["open"] is False
    assert pool.open_calls == [{"wait": True, "timeout": 3.0}]

    repo.close()
    repo.close()  # 두 번 불러도 한 번만 닫는다
    assert pool.close_calls == 1


def test_pool_max_size_must_be_positive(fake_pool: type[_FakePool]) -> None:
    with pytest.raises(ValueError):
        PostgresKnowledgeRepository("postgresql://u@h/db", pool_max_size=0)
    assert fake_pool.instances == []


def test_construction_does_not_touch_db_and_first_use_opens_once(
    fake_pool: type[_FakePool], fake_probe: type[_FakeProbe]
) -> None:
    # 모듈 import·앱 객체 생성(create_app)만으로는 DB에 접속하지 않는다
    repo = PostgresKnowledgeRepository("postgresql://u@h/db")
    assert fake_probe.instances == [] and fake_pool.instances == []

    repo.list_documents("t1", "w1")
    repo.list_documents("t1", "w1")
    assert len(fake_probe.instances) == 1
    assert len(fake_pool.instances) == 1
    pool = fake_pool.instances[0]
    assert pool.open_calls == [{"wait": True, "timeout": 10.0}]
    assert pool.checkouts == 2
    repo.close()


def test_concurrent_first_use_opens_single_pool(fake_pool: type[_FakePool], fake_probe: type[_FakeProbe]) -> None:
    fake_probe.delay = 0.05  # 가드 확인이 끝나기 전에 다른 스레드가 들어오도록 넓힌다
    repo = PostgresKnowledgeRepository("postgresql://u@h/db")
    barrier = threading.Barrier(8)
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            barrier.wait()
            with repo._connect() as conn, conn.cursor() as cur:  # noqa: SLF001
                cur.execute("SELECT 1")
        except BaseException as exc:  # pragma: no cover - 실패 시 원인 보존
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert len(fake_probe.instances) == 1
    assert len(fake_pool.instances) == 1
    assert fake_pool.instances[0].checkouts == 8
    repo.close()


def test_close_before_open_and_open_after_close(fake_pool: type[_FakePool], fake_probe: type[_FakeProbe]) -> None:
    repo = PostgresKnowledgeRepository("postgresql://u@h/db")
    repo.close()  # 열기 전에 닫아도 안전
    with pytest.raises(RuntimeError, match="닫힌"):
        repo.open()
    with pytest.raises(RuntimeError, match="닫힌"):
        repo.list_documents("t1", "w1")
    assert fake_probe.instances == [] and fake_pool.instances == []

    with PostgresKnowledgeRepository("postgresql://u@h/db") as opened:  # with 진입 시 연다
        pool = fake_pool.instances[-1]
    assert pool.close_calls == 1
    with pytest.raises(RuntimeError, match="닫힌"):
        opened.list_documents("t1", "w1")
    assert len(fake_pool.instances) == 1


def test_connection_failure_reports_cause_without_password(
    fake_pool: type[_FakePool], fake_probe: type[_FakeProbe]
) -> None:
    secret = "s3cr3t-pw"
    fake_probe.error = psycopg.OperationalError(
        'connection to server at "db.invalid", port 5432 failed:\n'
        f'FATAL:  password authentication failed for user "knowgate_app" ({secret})'
    )
    repo = PostgresKnowledgeRepository(f"postgresql://knowgate_app:{secret}@db.invalid/knowgate")
    started = time.monotonic()
    with pytest.raises(RuntimeError) as excinfo:
        repo.open()
    assert time.monotonic() - started < 1.0  # 풀 대기(timeout) 없이 바로 실패
    message = str(excinfo.value)
    assert "password authentication failed" in message  # 실제 원인을 메시지에 담는다
    assert secret not in message and "***" in message
    assert "\n" not in message
    assert excinfo.value.__cause__ is None and excinfo.value.__suppress_context__
    assert fake_pool.instances == []  # 접속 확인에 실패하면 풀을 만들지 않는다

    # 원인을 고친 뒤 다시 쓰면 처음부터 다시 연다
    fake_probe.error = None
    repo.list_documents("t1", "w1")
    assert len(fake_pool.instances) == 1
    repo.close()


def test_malformed_database_url_does_not_echo_fragments() -> None:
    # 실제 psycopg 파싱 오류(네트워크 접속 없음): libpq 문구가 잘못된 조각을 그대로 담는다
    repo = PostgresKnowledgeRepository("host=127.0.0.1 user=knowgate_app s3cr3tfragment")
    with pytest.raises(RuntimeError) as excinfo:
        repo.open()
    assert "형식" in str(excinfo.value)
    assert "s3cr3tfragment" not in str(excinfo.value)
    assert excinfo.value.__cause__ is None and excinfo.value.__suppress_context__
    repo.close()


def test_connect_returns_pool_connection_context(fake_pool: type[_FakePool]) -> None:
    repo, pool = _repo()
    with repo._connect() as conn, conn.cursor() as cur:  # noqa: SLF001 - 기존 호출부 계약 확인
        cur.execute("SELECT 1")
    assert pool.checkouts == 1
    repo.close()


# ---------------------------------------------------------------------------
# 4. 권한 가드
# ---------------------------------------------------------------------------


def _role(name: str, *, su: bool = False, bypass: bool = False, member: bool = False) -> dict[str, Any]:
    return {"rolname": name, "rolsuper": su, "rolbypassrls": bypass, "via_membership": member}


@pytest.mark.parametrize(
    ("rolsuper", "rolbypassrls", "label"),
    [(True, False, "SUPERUSER"), (False, True, "BYPASSRLS"), (True, True, "SUPERUSER/BYPASSRLS")],
)
def test_privileged_role_is_rejected_without_leaving_connections(
    fake_pool: type[_FakePool],
    fake_probe: type[_FakeProbe],
    rolsuper: bool,
    rolbypassrls: bool,
    label: str,
) -> None:
    # 슈퍼유저는 모든 롤의 멤버로 보이므로 멤버십 행이 함께 와도 접속 롤 자체를 보고한다
    fake_probe.role_rows = [_role("postgres", su=rolsuper, bypass=rolbypassrls), _role("other_admin", su=True, member=True)]
    repo = PostgresKnowledgeRepository("postgresql://postgres@h/db")
    for attempt in (repo.open, lambda: repo.list_documents("t1", "w1")):  # 명시 open과 첫 사용 모두
        with pytest.raises(RuntimeError) as excinfo:
            attempt()
        message = str(excinfo.value)
        assert f"postgres({label})" in message
        assert "other_admin" not in message
        assert "knowgate_app" in message
    assert all(p.closed for p in fake_probe.instances)
    assert fake_pool.instances == []  # 가드를 통과하지 못하면 풀을 만들지 않는다(남는 연결 없음)
    repo.close()


def test_member_of_privileged_role_is_rejected(fake_pool: type[_FakePool], fake_probe: type[_FakeProbe]) -> None:
    fake_probe.role_rows = [_role("kg_bypass", bypass=True, member=True)]
    with pytest.raises(RuntimeError) as excinfo:
        PostgresKnowledgeRepository("postgresql://sneaky@h/db").open()
    message = str(excinfo.value)
    assert "kg_bypass(BYPASSRLS)" in message and "멤버" in message and "SET ROLE" in message
    assert fake_pool.instances == []


def test_privileged_role_allowed_only_when_explicit(fake_pool: type[_FakePool], fake_probe: type[_FakeProbe]) -> None:
    fake_probe.role_rows = [_role("postgres", su=True, bypass=True)]
    repo = PostgresKnowledgeRepository("postgresql://postgres@h/db", allow_privileged_role=True)
    repo.open()
    assert len(fake_pool.instances) == 1
    assert fake_pool.instances[-1].close_calls == 0
    repo.close()


def test_guard_checks_current_and_session_user_and_memberships(
    fake_pool: type[_FakePool], fake_probe: type[_FakeProbe]
) -> None:
    PostgresKnowledgeRepository("postgresql://u@h/db").open()
    guard_sql = fake_probe.instances[-1].executed[0]
    assert "FROM pg_roles" in guard_sql
    assert "current_user" in guard_sql and "session_user" in guard_sql
    assert "rolsuper" in guard_sql and "rolbypassrls" in guard_sql
    assert "pg_has_role(current_user, r.oid, 'MEMBER')" in guard_sql
    assert "pg_has_role(session_user, r.oid, 'MEMBER')" in guard_sql


# ---------------------------------------------------------------------------
# 2·3. hybrid_search: set_config 1회, 문서 일괄 조회(N+1 제거)
# ---------------------------------------------------------------------------


def _doc_row(doc_id: UUID, title: str) -> dict[str, Any]:
    return DocumentRecord(
        id=doc_id, title=title, tier=KnowledgeTier.COMPANY, owner_id="system", source_filename=f"{title}.md"
    ).model_dump()


def _chunk_row(chunk_id: UUID, doc_id: UUID, idx: int, rrf: float) -> dict[str, Any]:
    return {
        "id": chunk_id,
        "document_id": doc_id,
        "tenant_id": "default",
        "workspace_id": "eng-ops",
        "chunk_index": idx,
        "section_path": f"s{idx}",
        "page_number": None,
        "raw_text": f"raw {idx}",
        "contextual_text": f"ctx {idx}",
        "embedding_model": "deterministic-hash-768",
        "tier": "company",
        "owner_id": "system",
        "allowed_roles": [],
        "scope_labels": {},
        "doc_status": "active",
        "dense_score": 0.5,
        "lex_score": 0.1,
        "rrf_score": rrf,
    }


def test_hybrid_search_uses_one_connection_one_set_config_and_one_document_query(
    fake_pool: type[_FakePool],
) -> None:
    repo, pool = _repo()
    doc_a, doc_b, doc_missing = uuid4(), uuid4(), uuid4()
    chunk_rows = [
        _chunk_row(uuid4(), doc_b, 0, 0.9),
        _chunk_row(uuid4(), doc_a, 1, 0.8),
        _chunk_row(uuid4(), doc_missing, 2, 0.7),  # 문서가 없으면 건너뛴다
        _chunk_row(uuid4(), doc_b, 3, 0.6),
    ]
    docs = {doc_a: _doc_row(doc_a, "A"), doc_b: _doc_row(doc_b, "B")}

    def responder(sql: str, params: Any) -> tuple[list[dict[str, Any]], int]:
        if sql.startswith("WITH dense AS"):
            return chunk_rows, len(chunk_rows)
        if sql.startswith("SELECT * FROM documents WHERE id = ANY"):
            return [docs[i] for i in params[0] if i in docs], 0
        return [], 0

    pool.responder = responder
    principal = Principal(
        user_id="alice", roles=["dev", "ops"], tenant_id="t1", workspace_id="w1", context={"env": "prod"}
    )
    results = repo.hybrid_search(principal, "질의", [0.0] * 768)

    # 연결은 한 번만 빌린다(행마다 get_document로 새 연결을 열지 않는다)
    assert pool.checkouts == 1

    set_cfg = [(sql, p) for sql, p in pool.executed if "set_config(" in sql]
    assert len(set_cfg) == 1
    sql, params = set_cfg[0]
    assert sql.count("set_config(") == 5
    assert sql.count(", true)") == 5  # 모두 트랜잭션 로컬(is_local=true)
    for key in ("app.tenant_id", "app.workspace_id", "app.user_id", "app.user_roles", "app.request_context"):
        assert key in sql
    assert params == ("t1", "w1", "alice", "dev,ops", json.dumps({"env": "prod"}))
    # 컨텍스트 설정이 검색보다 먼저
    assert pool.executed[0][0] == sql

    doc_queries = [(s, p) for s, p in pool.executed if "FROM documents" in s]
    assert len(doc_queries) == 1
    assert "id = ANY(%s)" in doc_queries[0][0]
    assert doc_queries[0][1][0] == [doc_b, doc_a, doc_missing]  # 중복 제거, 첫 등장 순서

    assert [r.chunk.chunk_index for r in results] == [0, 1, 3]
    assert [r.document.title for r in results] == ["B", "A", "B"]
    assert [r.rrf_score for r in results] == [0.9, 0.8, 0.6]
    repo.close()


def test_hybrid_search_skips_document_query_when_no_rows(fake_pool: type[_FakePool]) -> None:
    repo, pool = _repo()
    pool.responder = lambda sql, params: ([], 0)
    assert repo.hybrid_search(Principal(user_id="u"), "q", [0.0] * 768) == []
    assert pool.checkouts == 1
    assert not [s for s, _ in pool.executed if "FROM documents" in s]
    repo.close()


def test_hybrid_search_embedding_mismatch_still_raises(fake_pool: type[_FakePool]) -> None:
    repo, pool = _repo()
    rows = [_chunk_row(uuid4(), uuid4(), 0, 0.9)]
    pool.responder = lambda sql, params: (rows, 1) if sql.startswith("WITH dense AS") else ([], 0)
    with pytest.raises(ValueError, match="Embedding space mismatch"):
        repo.hybrid_search(Principal(user_id="u"), "q", [0.0] * 768, embedding_model="other-model")
    repo.close()


# ---------------------------------------------------------------------------
# 5. purge_archived_documents (PostgreSQL SQL 순서)
# ---------------------------------------------------------------------------


def _purge_responder(doc_ids: list[UUID], chunk_total: int, leftover_after_delete: int = 0) -> Responder:
    state = {"deleted": False}

    def responder(sql: str, params: Any) -> tuple[list[dict[str, Any]], int]:
        if sql.startswith("SELECT id FROM documents"):
            return [{"id": i} for i in doc_ids], len(doc_ids)
        if sql.startswith("SELECT count(*) AS n FROM document_chunks"):
            return [{"n": leftover_after_delete if state["deleted"] else chunk_total}], 1
        if sql.startswith("DELETE FROM document_chunks"):
            state["deleted"] = True
            return [], chunk_total - leftover_after_delete
        if sql.startswith("DELETE FROM documents"):
            return [], len(doc_ids)
        return [], 0

    return responder


def test_pg_purge_sets_admin_flag_and_deletes_chunks_before_documents(fake_pool: type[_FakePool]) -> None:
    repo, pool = _repo()
    ids = [uuid4(), uuid4()]
    pool.responder = _purge_responder(ids, chunk_total=5)

    result = repo.purge_archived_documents("t1", "w1", older_than_days=30)
    assert result == {"documents": 2, "chunks": 5}

    sqls = [s for s, _ in pool.executed]
    assert sqls[0] == "SELECT set_config('app.admin_sync', 'on', true)"
    select_sql, select_params = pool.executed[1]
    assert "status = 'archived'" in select_sql
    assert "updated_at < now()" in select_sql
    assert select_sql.endswith("FOR UPDATE")
    assert select_params == ["t1", "w1", 30]

    del_chunks = next(i for i, s in enumerate(sqls) if s.startswith("DELETE FROM document_chunks"))
    del_docs = next(i for i, s in enumerate(sqls) if s.startswith("DELETE FROM documents"))
    assert del_chunks < del_docs
    assert "status = 'archived'" in sqls[del_docs]
    assert pool.executed[del_chunks][1] == (ids,)
    assert pool.commits >= 1
    repo.close()


def test_pg_purge_dry_run_deletes_nothing(fake_pool: type[_FakePool]) -> None:
    repo, pool = _repo()
    ids = [uuid4()]
    pool.responder = _purge_responder(ids, chunk_total=3)

    assert repo.purge_archived_documents("t1", "w1", dry_run=True) == {"documents": 1, "chunks": 3}
    sqls = [s for s, _ in pool.executed]
    assert not [s for s in sqls if s.startswith("DELETE")]
    assert not [s for s in sqls if "FOR UPDATE" in s]
    assert not [s for s in sqls if "updated_at" in s]  # 기간 미지정이면 기간 조건 없음
    assert pool.rollbacks == 1
    repo.close()


def test_pg_purge_aborts_when_chunks_remain(fake_pool: type[_FakePool]) -> None:
    repo, pool = _repo()
    pool.responder = _purge_responder([uuid4()], chunk_total=3, leftover_after_delete=1)
    with pytest.raises(RuntimeError, match="롤백"):
        repo.purge_archived_documents("t1", "w1")
    assert not [s for s, _ in pool.executed if s.startswith("DELETE FROM documents")]
    repo.close()


def test_pg_purge_no_targets_returns_zero(fake_pool: type[_FakePool]) -> None:
    repo, pool = _repo()
    pool.responder = _purge_responder([], chunk_total=0)
    assert repo.purge_archived_documents("t1", "w1") == {"documents": 0, "chunks": 0}
    assert not [s for s, _ in pool.executed if s.startswith("DELETE")]
    for bad in (-1, MAX_PURGE_OLDER_THAN_DAYS + 1, 3_000_000_000):
        with pytest.raises(ValueError):
            repo.purge_archived_documents("t1", "w1", older_than_days=bad)
    assert not [s for s, _ in pool.executed if s.startswith("DELETE")]
    repo.close()


# ---------------------------------------------------------------------------
# 5. purge_archived_documents (메모리 저장소 동작)
# ---------------------------------------------------------------------------


def _svc() -> KnowledgeService:
    return KnowledgeService(
        repo=InMemoryKnowledgeRepository(),
        connector=MarkdownFileConnector(),
        embedder=DeterministicEmbeddingAdapter(dim=768),
        freshness=GitHashFreshnessAdapter(),
    )


def _ingest(svc: KnowledgeService, title: str, *, workspace: str = "main", tenant: str = "personal") -> UUID:
    doc, n = svc.ingest_document(
        DocumentCreateRequest(
            title=title,
            content=f"# {title}\n본문 {title}\n\n## 둘째\n추가 내용 {title}",
            tier=KnowledgeTier.COMPANY,
            workspace_id=workspace,
            tenant_id=tenant,
            source_filename=f"{title}.md",
        )
    )
    assert n >= 1
    return doc.id


def _archive(svc: KnowledgeService, doc_id: UUID, *, days_ago: int = 0) -> None:
    svc.patch_document(doc_id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
    if days_ago:
        repo = svc.repo
        repo._docs[doc_id] = repo._docs[doc_id].model_copy(  # noqa: SLF001 - 경과 시간 흉내
            update={"updated_at": datetime.now(timezone.utc) - timedelta(days=days_ago)}
        )


def _chunk_count(svc: KnowledgeService, doc_id: UUID) -> int:
    return sum(1 for ch in svc.repo._chunks.values() if ch.document_id == doc_id)  # noqa: SLF001


def test_memory_purge_removes_only_archived_documents_and_their_chunks() -> None:
    svc = _svc()
    active = _ingest(svc, "active")
    deprecated = _ingest(svc, "deprecated")
    svc.patch_document(deprecated, DocumentPatchRequest(status=DocumentStatus.DEPRECATED))
    old_archived = _ingest(svc, "old")
    _archive(svc, old_archived, days_ago=30)
    new_archived = _ingest(svc, "new")
    _archive(svc, new_archived)
    other_ws = _ingest(svc, "other", workspace="other")
    _archive(svc, other_ws, days_ago=30)

    old_chunks = _chunk_count(svc, old_archived)
    new_chunks = _chunk_count(svc, new_archived)

    # dry-run: 수만 세고 아무것도 지우지 않는다
    dry = svc.purge_archived_documents("personal", "main", dry_run=True)
    assert dry == {"documents": 2, "chunks": old_chunks + new_chunks}
    assert svc.repo.get_document(old_archived) is not None
    assert _chunk_count(svc, old_archived) == old_chunks

    # 기간 필터: 7일보다 오래된 보관 문서만
    assert svc.purge_archived_documents("personal", "main", older_than_days=7) == {
        "documents": 1,
        "chunks": old_chunks,
    }
    assert svc.repo.get_document(old_archived) is None
    assert _chunk_count(svc, old_archived) == 0
    assert svc.repo.get_document(new_archived) is not None

    # 기간 미지정: 남은 보관 문서 전부
    assert svc.purge_archived_documents("personal", "main") == {"documents": 1, "chunks": new_chunks}
    assert svc.repo.get_document(new_archived) is None

    # 활성·deprecated·다른 워크스페이스 문서와 청크는 그대로
    for doc_id in (active, deprecated, other_ws):
        assert svc.repo.get_document(doc_id) is not None
        assert _chunk_count(svc, doc_id) > 0

    assert svc.purge_archived_documents("personal", "main") == {"documents": 0, "chunks": 0}
    for bad in (-1, MEMORY_MAX_DAYS + 1, 3_000_000_000):
        with pytest.raises(ValueError):
            svc.purge_archived_documents("personal", "main", older_than_days=bad)
    # 상한값 자체는 허용(두 저장소가 같은 상한을 쓴다)
    assert MEMORY_MAX_DAYS == MAX_PURGE_OLDER_THAN_DAYS
    assert svc.purge_archived_documents("personal", "main", older_than_days=MEMORY_MAX_DAYS) == {
        "documents": 0,
        "chunks": 0,
    }


# ---------------------------------------------------------------------------
# 5. CLI: knowgate purge-archived
# ---------------------------------------------------------------------------


def _memory_settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "_env_file": None,
        "knowgate_storage_backend": "memory",
        "knowgate_embed_provider": "deterministic",
        "knowgate_chat_provider": "deterministic",
        "knowgate_auth_mode": "demo",
        "knowgate_auto_seed": False,
        "knowgate_default_tenant": "personal",
        "knowgate_default_workspace": "main",
    }
    base.update(overrides)
    return Settings(**base)


class _ClosingRepo(InMemoryKnowledgeRepository):
    def __init__(self) -> None:
        super().__init__()
        self.closed = 0

    def close(self) -> None:
        self.closed += 1


def test_cli_purge_archived_dry_run_json_then_purge(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _ClosingRepo()
    svc = KnowledgeService(
        repo=repo,
        connector=MarkdownFileConnector(),
        embedder=DeterministicEmbeddingAdapter(dim=768),
        freshness=GitHashFreshnessAdapter(),
    )
    keep = _ingest(svc, "keep")
    gone = _ingest(svc, "gone")
    _archive(svc, gone, days_ago=10)
    n_chunks = _chunk_count(svc, gone)
    monkeypatch.setattr("knowgate.cli._build_services", lambda cfg: (svc, None))
    cfg = _memory_settings()

    assert cli_main(["purge-archived", "--dry-run", "--json"], settings=cfg) == 0
    out = json.loads(capsys.readouterr().out)
    assert out == {
        "storage": "memory",
        "tenant_id": "personal",
        "workspace_id": "main",
        "older_than_days": None,
        "dry_run": True,
        "rule_state": "unregistered",
        "documents": 1,
        "chunks": n_chunks,
    }
    assert repo.get_document(gone) is not None
    assert repo.closed == 1  # 명령이 끝나면 저장소(연결 풀)를 닫는다

    assert cli_main(["purge-archived", "--older-than-days", "30"], settings=cfg) == 0
    assert "문서 0건" in capsys.readouterr().out
    assert repo.get_document(gone) is not None

    assert cli_main(["purge-archived", "--older-than-days", "7"], settings=cfg) == 0
    text = capsys.readouterr().out
    assert text.startswith("[PURGED]")
    assert "tenant=personal" in text and "workspace=main" in text
    assert f"문서 1건 · 청크 {n_chunks}건 삭제" in text
    assert repo.get_document(gone) is None
    assert repo.get_document(keep) is not None


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("-1", "0 이상"), ("abc", "정수가 아닙니다"), ("36501", "36500 이하"), ("3000000000", "36500 이하")],
)
def test_cli_purge_archived_rejects_out_of_range_days(
    capsys: pytest.CaptureFixture[str], raw: str, expected: str
) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli_main(["purge-archived", "--older-than-days", raw], settings=_memory_settings())
    assert excinfo.value.code == 2
    assert expected in capsys.readouterr().err


class _FailingRepo(_ClosingRepo):
    """명령 실행 중 DB 오류를 흉내 낸다."""

    def __init__(self, error: Exception, *, on_open: bool = False) -> None:
        super().__init__()
        self.error = error
        self.on_open = on_open
        self.opened = 0

    def open(self) -> None:
        self.opened += 1
        if self.on_open:
            raise self.error

    def list_documents(self, *args: Any, **kwargs: Any) -> Any:
        raise self.error

    def purge_archived_documents(self, *args: Any, **kwargs: Any) -> Any:
        raise self.error


@pytest.mark.parametrize(
    ("error", "command", "on_open"),
    [
        (psycopg.errors.NumericValueOutOfRange("integer out of range"), ["purge-archived", "--older-than-days", "7"], False),
        (pg_mod.PoolTimeout("couldn't get a connection after 10.00 sec"), ["status"], False),
        (psycopg.OperationalError("server closed the connection unexpectedly\n\tThis probably means..."), ["status"], False),
        (RuntimeError("보관 문서 청크 1건을 지우지 못해 정리를 중단했습니다(롤백)."), ["purge-archived", "--all-ages", "--yes"], False),
        (RuntimeError("접속 롤 postgres(SUPERUSER)"), ["status"], True),
    ],
)
def test_cli_reports_db_errors_without_traceback(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    error: Exception,
    command: list[str],
    on_open: bool,
) -> None:
    repo = _FailingRepo(error, on_open=on_open)
    svc = KnowledgeService(
        repo=repo,
        connector=MarkdownFileConnector(),
        embedder=DeterministicEmbeddingAdapter(dim=768),
        freshness=GitHashFreshnessAdapter(),
    )
    monkeypatch.setattr("knowgate.cli._build_services", lambda cfg: (svc, None))
    assert cli_main(command, settings=_memory_settings()) == 2
    err = capsys.readouterr().err
    assert err.startswith("ERROR: ")
    assert err.strip().count("\n") == 0  # 한 줄
    assert " ".join(str(error).split()) in err
    assert repo.opened == 1  # 명령 실행 전에 저장소를 연다
    assert repo.closed == 1  # 실패해도 풀을 닫는다


def test_cli_reports_repository_guard_error(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def _boom(cfg: Settings) -> Any:
        raise RuntimeError("접속 롤 postgres(SUPERUSER)")

    monkeypatch.setattr("knowgate.cli._build_services", _boom)
    assert cli_main(["status"], settings=_memory_settings()) == 2
    assert "ERROR: 접속 롤 postgres(SUPERUSER)" in capsys.readouterr().err


def test_cli_builds_postgres_repo_with_pool_max_from_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    import knowgate.cli as cli_mod

    calls: list[tuple[str, dict[str, Any]]] = []

    class _Recorder(InMemoryKnowledgeRepository):
        def __init__(self, url: str, **kwargs: Any) -> None:
            super().__init__()
            calls.append((url, kwargs))

    monkeypatch.setattr(cli_mod, "PostgresKnowledgeRepository", _Recorder)

    base = _memory_settings(knowgate_storage_backend="postgres", knowgate_database_url="postgresql://a@h/db")
    cli_mod._build_services(base)  # noqa: SLF001
    assert calls[-1] == ("postgresql://a@h/db", {"pool_max_size": 5})  # 기본값 5

    # KNOWGATE_DB_POOL_MAX(설정 필드 knowgate_db_pool_max)가 CLI 저장소 생성에 전달된다
    cfg = base.model_copy(update={"knowgate_db_pool_max": 9})
    cli_mod._build_services(cfg)  # noqa: SLF001
    assert calls[-1] == ("postgresql://a@h/db", {"pool_max_size": 9})


# ---------------------------------------------------------------------------
# 앱 객체 생성·모듈 import만으로 DB에 접속하지 않음(지연 open)
# ---------------------------------------------------------------------------


def test_create_app_with_postgres_backend_does_not_connect(
    fake_pool: type[_FakePool], fake_probe: type[_FakeProbe]
) -> None:
    from knowgate.api.app import create_app

    cfg = _memory_settings(
        knowgate_storage_backend="postgres",
        knowgate_database_url="postgresql://knowgate_app@127.0.0.1:1/knowgate",
    )
    app = create_app(cfg)
    assert isinstance(app.state.repo, PostgresKnowledgeRepository)
    assert fake_probe.instances == [] and fake_pool.instances == []
    app.state.repo.close()


def test_importing_api_module_with_unreachable_postgres_does_not_block(tmp_path: Any) -> None:
    """api/app.py의 모듈 수준 app = create_app()이 import 시점에 DB 접속을 기다리지 않는다.

    닿지 않는 주소(127.0.0.1:1)를 실제 환경변수로 준다(.env·프로필보다 우선). 비밀값은 쓰지 않는다.
    """
    src_dir = str(Path(pg_mod.__file__).resolve().parents[3])
    env = {k: v for k, v in os.environ.items() if not k.startswith("KNOWGATE_")}
    env.update(
        {
            "PYTHONPATH": os.pathsep.join(p for p in (src_dir, os.environ.get("PYTHONPATH", "")) if p),
            "KNOWGATE_STORAGE_BACKEND": "postgres",
            "KNOWGATE_DATABASE_URL": "postgresql://knowgate_app@127.0.0.1:1/knowgate",
            "KNOWGATE_EMBED_PROVIDER": "deterministic",
            "KNOWGATE_RERANK_PROVIDER": "deterministic",
            "KNOWGATE_CHAT_PROVIDER": "deterministic",
            "KNOWGATE_AUTO_SEED": "false",
        }
    )
    code = (
        "import knowgate.api.app as m\n"
        "repo = m.app.state.repo\n"
        "assert type(repo).__name__ == 'PostgresKnowledgeRepository', type(repo)\n"
        "assert repo._pool is None\n"
        "print('import-ok')\n"
    )
    started = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-c", code], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60
    )
    elapsed = time.monotonic() - started
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert "import-ok" in proc.stdout
    assert elapsed < 8.0  # 예전에는 풀 대기 10초 뒤 RuntimeError로 import 자체가 실패했다
