from __future__ import annotations

import json
import math
import threading
import weakref
from collections.abc import Callable
from typing import Any
from uuid import UUID

import psycopg
from psycopg.conninfo import conninfo_to_dict
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool, PoolTimeout

from knowgate.domain.models import (
    ChunkRecord,
    DocumentPatchRequest,
    DocumentRecord,
    DocumentStatus,
    DriftStatus,
    KnowledgeTier,
    Principal,
    QueryTrace,
    RetrievedChunk,
    SearchFilters,
)


def _vec_literal(embedding: list[float]) -> str:
    return "[" + ",".join(f"{x:.6f}" for x in embedding) + "]"


# 보관 문서 정리 기간 상한(일). 100년을 넘는 값은 운영상 의미가 없고, 정수·interval 범위를 넘으면 DB 오류가 난다.
MAX_PURGE_OLDER_THAN_DAYS = 36500

# 접속 롤 권한 가드: SUPERUSER·BYPASSRLS 롤은 Forced RLS를 우회하므로 앱 연결로 쓰면 안 된다.
# - 연결 옵션으로 SET ROLE을 건 경우도 막기 위해 세션 롤(session_user)까지 함께 본다.
# - 그런 롤의 멤버(직접·간접, INHERIT 여부 무관)도 SET ROLE로 권한을 올릴 수 있으므로 거부한다.
#   via_membership=false는 접속 롤 자체가 그 권한을 가진 경우다.
_ROLE_GUARD_SQL = """
    SELECT r.rolname,
           r.rolsuper,
           r.rolbypassrls,
           r.rolname NOT IN (current_user, session_user) AS via_membership
    FROM pg_roles r
    WHERE (r.rolsuper OR r.rolbypassrls)
      AND (pg_has_role(current_user, r.oid, 'MEMBER') OR pg_has_role(session_user, r.oid, 'MEMBER'))
    ORDER BY via_membership, r.rolname
"""

# Forced RLS 세션 컨텍스트를 한 번의 왕복으로 설정한다.
# is_local=true: 현재 트랜잭션에서만 유효하므로 풀에 반환된 연결의 다음 사용자에게 새지 않는다.
_SET_RLS_CONTEXT_SQL = """
    SELECT set_config('app.tenant_id', %s, true),
           set_config('app.workspace_id', %s, true),
           set_config('app.user_id', %s, true),
           set_config('app.user_roles', %s, true),
           set_config('app.request_context', %s, true)
"""

_SET_RLS_CONTEXT_MULTI_WS_SQL = """
    SELECT set_config('app.tenant_id', %s, true),
           set_config('app.workspace_id', %s, true),
           set_config('app.workspace_ids', %s, true),
           set_config('app.user_id', %s, true),
           set_config('app.user_roles', %s, true),
           set_config('app.request_context', %s, true)
"""

_CONNECT_HINT = "KNOWGATE_DATABASE_URL의 주소·롤·비밀번호와 DB 상태를 확인하세요."


class PrivilegedDatabaseRoleError(RuntimeError):
    """접속 롤(또는 그 롤이 속한 롤)이 SUPERUSER·BYPASSRLS라 앱 연결로 쓸 수 없다.

    접속 실패 같은 일시적 오류와 구분해, server 모드 기동 검사가 이 경우에만 기동을 거부할 수 있게 한다.
    """


def _open_probe_connection(conninfo: str, **kwargs: Any) -> psycopg.Connection[Any]:
    """풀을 열기 전 권한 확인·접속 진단용 단일 연결(테스트에서 대역으로 바꾼다)."""
    return psycopg.connect(conninfo, **kwargs)


def _redact(text: str, database_url: str) -> str:
    """오류 문구에서 비밀번호를 지우고 한 줄로 만든다."""
    try:
        password = conninfo_to_dict(database_url).get("password")
    except psycopg.Error:
        password = None
    if password:
        text = text.replace(str(password), "***")
    return " ".join(text.split())


class PostgresKnowledgeRepository:
    """PostgreSQL 16 + pgvector + FTS + Forced RLS 기반 프로덕션 저장소.

    연결은 psycopg_pool.ConnectionPool로 재사용한다. autocommit을 켜지 않으므로 모든 작업은
    트랜잭션 안에서 실행되고, RLS 컨텍스트(set_config(..., true))는 그 트랜잭션이 끝나면 사라진다.

    풀은 생성 시점이 아니라 open()(첫 DB 사용 또는 명시 호출) 때 연다. 모듈 import·앱 객체 생성만으로
    DB에 접속하지 않게 하기 위해서다. 권한 가드는 풀을 여는 단계에서 항상 먼저 실행되므로, 가드를 통과하지
    못한 URL로는 어떤 쿼리도 실행되지 않는다. 시작 시점에 바로 실패하려면 open()을 명시적으로 부른다.
    """

    def __init__(
        self,
        database_url: str,
        *,
        pool_max_size: int = 5,
        pool_timeout: float = 10.0,
        allow_privileged_role: bool = False,
    ) -> None:
        """설정만 저장한다(DB 접속 없음). 실제 접속과 권한 확인은 open()에서 한다.

        - pool_max_size: 풀 최대 연결 수(KNOWGATE_DB_POOL_MAX). 최소 연결은 1개.
        - pool_timeout: 접속·풀 초기화·연결 대기 한도(초).
        - allow_privileged_role: SUPERUSER/BYPASSRLS 롤 접속 허용. 마이그레이션·감사 같은 관리 도구 전용이며
          앱 서버·CLI·MCP는 기본값(거부)을 유지한다.
        """
        if pool_max_size < 1:
            raise ValueError(f"pool_max_size must be >= 1 (got {pool_max_size})")
        self.database_url = database_url
        self._pool_max_size = pool_max_size
        self._pool_timeout = pool_timeout
        self._allow_privileged_role = allow_privileged_role
        self._pool: ConnectionPool | None = None
        self._finalizer: weakref.finalize | None = None
        self._closed = False
        self._lock = threading.Lock()

    def open(self) -> None:
        """접속 롤 권한을 확인하고 풀을 연다. 이미 열려 있으면 아무것도 하지 않는다.

        실패(접속 불가, SUPERUSER/BYPASSRLS 롤 등)하면 RuntimeError를 내고 연결을 남기지 않는다.
        실패 뒤 다시 부르면 처음부터 다시 시도한다. close() 뒤에는 열 수 없다.
        """
        self._ensure_pool()

    def _ensure_pool(self) -> ConnectionPool:
        pool = self._pool
        if pool is not None:
            return pool
        with self._lock:
            if self._closed:
                raise RuntimeError("이미 닫힌 PostgreSQL 저장소입니다.")
            if self._pool is not None:
                return self._pool
            # 1) 단일 연결로 접속·권한을 먼저 확인한다: 실패 원인을 바로(풀 대기 없이) 알리고,
            #    가드를 통과하지 못하면 풀을 아예 만들지 않는다. 풀도 같은 접속 정보를 쓴다.
            self._ensure_unprivileged_role()
            # 2) 풀 생성
            pool = ConnectionPool(
                conninfo=self.database_url,
                # prepare_threshold=None: 서버 측 prepared statement를 만들지 않는다(Supabase transaction 풀러 호환)
                kwargs={"row_factory": dict_row, "prepare_threshold": None},
                min_size=1,
                max_size=self._pool_max_size,
                # 빌려줄 때마다 연결 생존을 확인해 풀러·네트워크가 끊은 연결을 교체한다
                check=ConnectionPool.check_connection,
                timeout=self._pool_timeout,
                open=False,
                name="knowgate",
            )
            try:
                pool.open(wait=True, timeout=self._pool_timeout)
            except PoolTimeout as exc:
                pool.close()
                raise RuntimeError(
                    f"PostgreSQL 연결 풀을 {self._pool_timeout:g}초 안에 열지 못했습니다. {_CONNECT_HINT}"
                ) from exc
            except BaseException:
                pool.close()
                raise
            # close()를 부르지 않아도 프로세스 종료(또는 객체 수거) 시 풀을 닫는다
            self._finalizer = weakref.finalize(self, pool.close)
            self._pool = pool
            return pool

    def close(self) -> None:
        """풀의 모든 연결을 닫는다. 열기 전이어도, 여러 번 불러도 안전하다."""
        with self._lock:
            self._closed = True
            self._pool = None
            finalizer = self._finalizer
        if finalizer is not None:
            finalizer()

    def __enter__(self) -> PostgresKnowledgeRepository:
        self.open()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def _connect(self):
        """풀에서 연결을 빌리는 컨텍스트. 블록이 끝나면 커밋(예외 시 롤백)한 뒤 풀로 돌려준다.

        풀이 아직 열리지 않았으면 여기서 연다(권한 가드 포함).
        """
        return self._ensure_pool().connection()

    def _ensure_unprivileged_role(self) -> None:
        connect_timeout = max(2, math.ceil(self._pool_timeout))  # libpq connect_timeout은 정수 초, 최소 2
        try:
            conn = _open_probe_connection(
                self.database_url,
                connect_timeout=connect_timeout,
                prepare_threshold=None,
                row_factory=dict_row,
            )
        except psycopg.ProgrammingError:
            # 연결 문자열 형식 오류: libpq 오류 문구가 문자열 조각(비밀번호 포함 가능)을 그대로 담으므로 옮기지 않는다
            raise RuntimeError(
                "KNOWGATE_DATABASE_URL 연결 문자열 형식이 올바르지 않습니다. "
                "postgresql://롤:비밀번호@호스트:포트/DB 형식인지 확인하세요."
            ) from None
        except psycopg.Error as exc:
            raise RuntimeError(
                f"PostgreSQL에 접속하지 못했습니다: {_redact(str(exc), self.database_url)} {_CONNECT_HINT}"
            ) from None
        try:
            with conn.cursor() as cur:
                cur.execute(_ROLE_GUARD_SQL)
                rows = cur.fetchall()
        finally:
            conn.close()

        privileged = [r for r in rows if r["rolsuper"] or r["rolbypassrls"]]
        if not privileged or self._allow_privileged_role:
            return

        def _label(r: dict[str, Any]) -> str:
            flags = "/".join(
                name for name, on in (("SUPERUSER", r["rolsuper"]), ("BYPASSRLS", r["rolbypassrls"])) if on
            )
            return f"{r['rolname']}({flags})"

        direct = [r for r in privileged if not r.get("via_membership")]
        if direct:
            raise PrivilegedDatabaseRoleError(
                f"KNOWGATE_DATABASE_URL 접속 롤 {', '.join(_label(r) for r in direct)}은(는) "
                "Forced RLS를 우회하는 권한이 있어 앱 연결로 쓸 수 없습니다. "
                "NOSUPERUSER NOBYPASSRLS 앱 롤(knowgate_app)로 접속하세요."
            )
        raise PrivilegedDatabaseRoleError(
            f"KNOWGATE_DATABASE_URL 접속 롤이 {', '.join(_label(r) for r in privileged)} 롤의 멤버여서 "
            "SET ROLE로 Forced RLS를 우회할 수 있으므로 앱 연결로 쓸 수 없습니다. "
            "멤버십을 회수(REVOKE)하거나 권한 롤의 멤버가 아닌 앱 롤(knowgate_app)로 접속하세요."
        )

    def save_document(self, doc: DocumentRecord, chunks: list[ChunkRecord]) -> DocumentRecord:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO documents (
                        id, tenant_id, workspace_id, title, tier, owner_id, allowed_roles, scope_labels, tags,
                        status, doc_version, effective_date, valid_until, source_type, source_filename, raw_content,
                        linked_repo, linked_paths, verified_commit_sha, latest_code_sha,
                        drift_status, drift_pr_url, drift_summary
                    ) VALUES (
                        %s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s
                    )
                    """,
                    (
                        doc.id, doc.tenant_id, doc.workspace_id, doc.title, doc.tier.value,
                        doc.owner_id, doc.allowed_roles, json.dumps(doc.scope_labels), doc.tags,
                        doc.status.value, doc.doc_version,
                        doc.effective_date, doc.valid_until, doc.source_type, doc.source_filename, doc.raw_content,
                        doc.linked_repo, doc.linked_paths, doc.verified_commit_sha, doc.latest_code_sha,
                        doc.drift_status.value, doc.drift_pr_url, doc.drift_summary,
                    ),
                )
                for ch in chunks:
                    cur.execute(
                        """
                        INSERT INTO document_chunks (
                            id, document_id, tenant_id, workspace_id, chunk_index, section_path,
                            page_number, raw_text, contextual_text, embedding, embedding_model,
                            tier, owner_id, allowed_roles, scope_labels, tags, doc_status
                        ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::vector,%s,%s,%s,%s,%s::jsonb,%s,%s)
                        """,
                        (
                            ch.id, ch.document_id, ch.tenant_id, ch.workspace_id, ch.chunk_index,
                            ch.section_path, ch.page_number, ch.raw_text, ch.contextual_text,
                            _vec_literal(ch.embedding), ch.embedding_model, ch.tier.value, ch.owner_id,
                            ch.allowed_roles, json.dumps(ch.scope_labels), ch.tags, ch.doc_status.value,
                        ),
                    )
            conn.commit()
        return doc

    def atomic_upsert_memory(
        self,
        *,
        tenant_id: str,
        workspace_id: str,
        owner_id: str,
        source_filename: str,
        archive_previous: bool,
        builder: Callable[[str | None, list[str], str | None], tuple[DocumentRecord, list[ChunkRecord]]],
    ) -> tuple[DocumentRecord, int, int]:
        """단일 연결·단일 트랜잭션 + pg_advisory_xact_lock으로 동시 append/upsert 유실을 원천 차단한다."""
        lock_key = f"mcp_memory:{tenant_id}:{workspace_id}:{owner_id}:{source_filename}"
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT set_config('app.admin_sync', 'on', true)")
                cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (lock_key,))
                cur.execute(
                    """
                    SELECT id, raw_content, tags, latest_code_sha
                    FROM documents
                    WHERE tenant_id = %s
                      AND workspace_id = %s
                      AND owner_id = %s
                      AND source_type = 'mcp_memory'
                      AND source_filename = %s
                      AND status = 'active'
                    ORDER BY created_at DESC
                    FOR UPDATE
                    """,
                    (tenant_id, workspace_id, owner_id, source_filename),
                )
                prev_rows = cur.fetchall()
                prev_raw = str(prev_rows[0]["raw_content"]) if prev_rows and prev_rows[0].get("raw_content") else None
                prev_tags = list(prev_rows[0].get("tags") or []) if prev_rows else []

                prev_sync = prev_rows[0]["latest_code_sha"] if prev_rows else None
                new_doc, new_chunks = builder(prev_raw, prev_tags, prev_sync)

                cur.execute(
                    """
                    INSERT INTO documents (
                        id, tenant_id, workspace_id, title, tier, owner_id, allowed_roles, scope_labels, tags,
                        status, doc_version, effective_date, valid_until, source_type, source_filename, raw_content,
                        linked_repo, linked_paths, verified_commit_sha, latest_code_sha,
                        drift_status, drift_pr_url, drift_summary
                    ) VALUES (
                        %s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s
                    )
                    """,
                    (
                        new_doc.id, new_doc.tenant_id, new_doc.workspace_id, new_doc.title, new_doc.tier.value,
                        new_doc.owner_id, new_doc.allowed_roles, json.dumps(new_doc.scope_labels), new_doc.tags,
                        new_doc.status.value, new_doc.doc_version,
                        new_doc.effective_date, new_doc.valid_until, new_doc.source_type, new_doc.source_filename,
                        new_doc.raw_content, new_doc.linked_repo, new_doc.linked_paths,
                        new_doc.verified_commit_sha, new_doc.latest_code_sha,
                        new_doc.drift_status.value, new_doc.drift_pr_url, new_doc.drift_summary,
                    ),
                )
                for ch in new_chunks:
                    cur.execute(
                        """
                        INSERT INTO document_chunks (
                            id, document_id, tenant_id, workspace_id, chunk_index, section_path,
                            page_number, raw_text, contextual_text, embedding, embedding_model,
                            tier, owner_id, allowed_roles, scope_labels, tags, doc_status
                        ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::vector,%s,%s,%s,%s,%s::jsonb,%s,%s)
                        """,
                        (
                            ch.id, ch.document_id, ch.tenant_id, ch.workspace_id, ch.chunk_index,
                            ch.section_path, ch.page_number, ch.raw_text, ch.contextual_text,
                            _vec_literal(ch.embedding), ch.embedding_model, ch.tier.value, ch.owner_id,
                            ch.allowed_roles, json.dumps(ch.scope_labels), ch.tags, ch.doc_status.value,
                        ),
                    )

                archived = 0
                if archive_previous and prev_rows:
                    prev_ids = [r["id"] for r in prev_rows]
                    cur.execute(
                        "UPDATE documents SET status = 'archived', updated_at = now() WHERE id = ANY(%s)",
                        (prev_ids,),
                    )
                    cur.execute(
                        "UPDATE document_chunks SET doc_status = 'archived' WHERE document_id = ANY(%s)",
                        (prev_ids,),
                    )
                    archived = len(prev_ids)
            conn.commit()
        return new_doc, len(new_chunks), archived

    def get_document(self, doc_id: UUID) -> DocumentRecord | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM documents WHERE id = %s", (doc_id,))
            row = cur.fetchone()
            return DocumentRecord(**row) if row else None

    def list_documents(
        self,
        tenant_id: str = "default",
        workspace_id: str = "eng-ops",
    ) -> list[DocumentRecord]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM documents WHERE tenant_id = %s AND workspace_id = %s ORDER BY created_at DESC",
                (tenant_id, workspace_id),
            )
            return [DocumentRecord(**r) for r in cur.fetchall()]

    def patch_document(self, doc_id: UUID, patch: DocumentPatchRequest) -> DocumentRecord | None:
        existing = self.get_document(doc_id)
        if not existing:
            return None
        updates = patch.model_dump(exclude_none=True)
        merged = existing.model_copy(update=updates)
        with self._connect() as conn:
            with conn.cursor() as cur:
                # 트랜잭션 로컬(is_local=true) 관리자 동기화 플래그: deprecated/group 청크의 UPDATE WHERE 절이 SELECT RLS에 막히지 않도록 허용
                cur.execute("SELECT set_config('app.admin_sync', 'on', true)")
                cur.execute(
                    """
                    UPDATE documents
                    SET title=%s, tier=%s, allowed_roles=%s, scope_labels=%s::jsonb, tags=%s, status=%s, doc_version=%s,
                        valid_until=%s, linked_repo=%s, linked_paths=%s, drift_status=%s,
                        updated_at=now()
                    WHERE id=%s
                    RETURNING *
                    """,
                    (
                        merged.title, merged.tier.value, merged.allowed_roles, json.dumps(merged.scope_labels),
                        merged.tags, merged.status.value, merged.doc_version, merged.valid_until, merged.linked_repo,
                        merged.linked_paths, merged.drift_status.value, doc_id,
                    ),
                )
                row = cur.fetchone()
                # RLS 가드 컬럼 및 태그 원자적 동기화
                cur.execute(
                    """
                    UPDATE document_chunks
                    SET tier=%s, allowed_roles=%s, scope_labels=%s::jsonb, tags=%s, doc_status=%s
                    WHERE document_id=%s
                    """,
                    (
                        merged.tier.value,
                        merged.allowed_roles,
                        json.dumps(merged.scope_labels),
                        merged.tags,
                        merged.status.value,
                        doc_id,
                    ),
                )
            conn.commit()
        return DocumentRecord(**row) if row else None

    def document_embedding_models(self, doc_ids: list[UUID]) -> dict[UUID, set[str]]:
        """문서별 청크 임베딩 모델. 보관 문서의 청크도 읽는다."""
        out: dict[UUID, set[str]] = {}
        with self._connect() as conn, conn.cursor() as cur:
            # 트랜잭션 로컬 관리자 플래그: SELECT RLS가 archived 청크를 숨기지 않게 한다
            cur.execute("SELECT set_config('app.admin_sync', 'on', true)")
            cur.execute(
                "SELECT DISTINCT document_id, embedding_model FROM document_chunks WHERE document_id = ANY(%s)",
                (doc_ids,),
            )
            for r in cur.fetchall():
                out.setdefault(r["document_id"], set()).add(r["embedding_model"])
            conn.rollback()
        return out

    def restore_archived_documents(self, tenant_id: str, workspace_id: str, doc_ids: list[UUID]) -> list[UUID]:
        """보관본을 한 트랜잭션에서 활성으로 되돌리고 실제로 되돌린 ID를 돌려준다.

        계산한 뒤 상태가 바뀐 문서와, 그사이 같은 출처·경로에 활성본이 생긴 문서는 건드리지 않는다.
        """
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.admin_sync', 'on', true)")
            cur.execute(
                """
                UPDATE documents d
                SET status = 'active', updated_at = now()
                WHERE d.id = ANY(%s) AND d.tenant_id = %s AND d.workspace_id = %s AND d.status = 'archived'
                  AND NOT EXISTS (
                      SELECT 1 FROM documents a
                      WHERE a.tenant_id = d.tenant_id AND a.workspace_id = d.workspace_id
                        AND a.source_type = d.source_type
                        AND a.linked_repo IS NOT DISTINCT FROM d.linked_repo
                        AND a.source_filename = d.source_filename
                        AND a.status = 'active'
                  )
                RETURNING d.id
                """,
                (doc_ids, tenant_id, workspace_id),
            )
            restored = [r["id"] for r in cur.fetchall()]
            cur.execute("UPDATE document_chunks SET doc_status = 'active' WHERE document_id = ANY(%s)", (restored,))
            conn.commit()
        return restored

    def mark_drift(
        self,
        doc_id: UUID,
        latest_sha: str,
        pr_url: str | None,
        summary: str | None,
    ) -> DocumentRecord | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE documents
                SET latest_code_sha=%s, drift_status=%s, drift_pr_url=%s, drift_summary=%s, updated_at=now()
                WHERE id=%s RETURNING *
                """,
                (latest_sha, DriftStatus.STALE_SUSPECTED.value, pr_url, summary, doc_id),
            )
            row = cur.fetchone()
            conn.commit()
            return DocumentRecord(**row) if row else None

    def verify_document(self, doc_id: UUID, commit_sha: str | None = None) -> DocumentRecord | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE documents
                SET verified_commit_sha = COALESCE(%s, latest_code_sha, verified_commit_sha),
                    latest_code_sha = COALESCE(%s, latest_code_sha, verified_commit_sha),
                    drift_status = %s,
                    drift_pr_url = NULL,
                    drift_summary = NULL,
                    updated_at = now()
                WHERE id=%s RETURNING *
                """,
                (commit_sha, commit_sha, DriftStatus.SYNCED.value, doc_id),
            )
            row = cur.fetchone()
            conn.commit()
            return DocumentRecord(**row) if row else None

    def hybrid_search(
        self,
        principal: Principal,
        query_text: str,
        query_embedding: list[float],
        embedding_model: str | None = None,
        top_k: int = 20,
        filters: SearchFilters | None = None,
    ) -> list[RetrievedChunk]:
        vec = _vec_literal(query_embedding)
        roles_csv = ",".join(principal.roles)
        workspaces_csv = ",".join(filters.workspaces) if filters and filters.workspaces else ""

        filter_clauses: list[str] = []
        filter_params: list[Any] = []
        join_docs_for_filter = False
        if filters is not None:
            norm_tags = [t.strip().lower() for t in filters.tags if t.strip()]
            if norm_tags:
                op = "@>" if filters.tag_match == "all" else "&&"
                filter_clauses.append(f"c.tags {op} %s::text[]")
                filter_params.append(norm_tags)
            if filters.date_from is not None:
                join_docs_for_filter = True
                filter_clauses.append("COALESCE(d.effective_date, d.updated_at::date) >= %s")
                filter_params.append(filters.date_from)
            if filters.date_to is not None:
                join_docs_for_filter = True
                filter_clauses.append("COALESCE(d.effective_date, d.updated_at::date) <= %s")
                filter_params.append(filters.date_to)

        doc_join = " JOIN documents d ON d.id = c.document_id" if join_docs_for_filter else ""
        base_where = " AND ".join(filter_clauses) if filter_clauses else "TRUE"
        use_trgm = len(query_text.strip()) >= 2

        with self._connect() as conn, conn.cursor() as cur:
            # Forced RLS 세션 컨텍스트 설정 (Pre-filtering, 트랜잭션 로컬)
            if workspaces_csv:
                cur.execute(
                    _SET_RLS_CONTEXT_MULTI_WS_SQL,
                    (
                        principal.tenant_id,
                        principal.workspace_id,
                        workspaces_csv,
                        principal.user_id,
                        roles_csv,
                        json.dumps(principal.context),
                    ),
                )
            else:
                cur.execute(
                    _SET_RLS_CONTEXT_SQL,
                    (
                        principal.tenant_id,
                        principal.workspace_id,
                        principal.user_id,
                        roles_csv,
                        json.dumps(principal.context),
                    ),
                )

            if use_trgm:
                sql = f"""
                WITH dense AS (
                    SELECT c.id, 1 - (c.embedding <=> %s::vector) AS dense_score,
                           ROW_NUMBER() OVER (ORDER BY c.embedding <=> %s::vector) AS dr
                    FROM document_chunks c{doc_join}
                    WHERE {base_where}
                    LIMIT 30
                ),
                lexical AS (
                    SELECT c.id, ts_rank(c.fts_vector, plainto_tsquery('simple', %s)) AS lex_score,
                           ROW_NUMBER() OVER (ORDER BY ts_rank(c.fts_vector, plainto_tsquery('simple', %s)) DESC) AS lr
                    FROM document_chunks c{doc_join}
                    WHERE {base_where}
                      AND c.fts_vector @@ plainto_tsquery('simple', %s)
                    LIMIT 30
                ),
                trigram AS (
                    SELECT c.id, word_similarity(%s, c.contextual_text) AS trgm_score,
                           ROW_NUMBER() OVER (ORDER BY word_similarity(%s, c.contextual_text) DESC) AS tr
                    FROM document_chunks c{doc_join}
                    WHERE {base_where}
                      AND word_similarity(%s, c.contextual_text) >= 0.15
                    LIMIT 30
                ),
                fused AS (
                    SELECT COALESCE(d.id, l.id, t.id) AS chunk_id,
                           COALESCE(d.dense_score, 0.0) AS dense_score,
                           COALESCE(l.lex_score, 0.0) AS lex_score,
                           COALESCE(t.trgm_score, 0.0) AS trgm_score,
                           (CASE WHEN d.dr IS NOT NULL THEN 1.0 / (60 + d.dr) ELSE 0.0 END) +
                           (CASE WHEN l.lr IS NOT NULL THEN 1.0 / (60 + l.lr) ELSE 0.0 END) +
                           (CASE WHEN t.tr IS NOT NULL THEN 0.85 / (60 + t.tr) ELSE 0.0 END) AS rrf_score
                    FROM dense d
                    FULL OUTER JOIN lexical l ON d.id = l.id
                    FULL OUTER JOIN trigram t ON COALESCE(d.id, l.id) = t.id
                    ORDER BY rrf_score DESC
                    LIMIT %s
                )
                SELECT c.id, c.document_id, c.tenant_id, c.workspace_id, c.chunk_index,
                       c.section_path, c.page_number, c.raw_text, c.contextual_text,
                       c.embedding_model, c.tier, c.owner_id, c.allowed_roles, c.scope_labels, c.tags, c.doc_status,
                       f.dense_score, f.lex_score, f.trgm_score, f.rrf_score
                FROM fused f
                JOIN document_chunks c ON c.id = f.chunk_id
                ORDER BY f.rrf_score DESC
                """
                params: list[Any] = [
                    vec, vec, *filter_params,
                    query_text, query_text, *filter_params, query_text,
                    query_text, query_text, *filter_params, query_text,
                    top_k,
                ]
            else:
                sql = f"""
                WITH dense AS (
                    SELECT c.id, 1 - (c.embedding <=> %s::vector) AS dense_score,
                           ROW_NUMBER() OVER (ORDER BY c.embedding <=> %s::vector) AS dr
                    FROM document_chunks c{doc_join}
                    WHERE {base_where}
                    LIMIT 30
                ),
                lexical AS (
                    SELECT c.id, ts_rank(c.fts_vector, plainto_tsquery('simple', %s)) AS lex_score,
                           ROW_NUMBER() OVER (ORDER BY ts_rank(c.fts_vector, plainto_tsquery('simple', %s)) DESC) AS lr
                    FROM document_chunks c{doc_join}
                    WHERE {base_where}
                      AND c.fts_vector @@ plainto_tsquery('simple', %s)
                    LIMIT 30
                ),
                fused AS (
                    SELECT COALESCE(d.id, l.id) AS chunk_id,
                           COALESCE(d.dense_score, 0.0) AS dense_score,
                           COALESCE(l.lex_score, 0.0) AS lex_score,
                           0.0::double precision AS trgm_score,
                           (CASE WHEN d.dr IS NOT NULL THEN 1.0 / (60 + d.dr) ELSE 0.0 END) +
                           (CASE WHEN l.lr IS NOT NULL THEN 1.0 / (60 + l.lr) ELSE 0.0 END) AS rrf_score
                    FROM dense d
                    FULL OUTER JOIN lexical l ON d.id = l.id
                    ORDER BY rrf_score DESC
                    LIMIT %s
                )
                SELECT c.id, c.document_id, c.tenant_id, c.workspace_id, c.chunk_index,
                       c.section_path, c.page_number, c.raw_text, c.contextual_text,
                       c.embedding_model, c.tier, c.owner_id, c.allowed_roles, c.scope_labels, c.tags, c.doc_status,
                       f.dense_score, f.lex_score, f.trgm_score, f.rrf_score
                FROM fused f
                JOIN document_chunks c ON c.id = f.chunk_id
                ORDER BY f.rrf_score DESC
                """
                params = [
                    vec, vec, *filter_params,
                    query_text, query_text, *filter_params, query_text,
                    top_k,
                ]

            cur.execute(sql.strip(), tuple(params))
            rows = cur.fetchall()

            if embedding_model:
                mismatched = {r["embedding_model"] for r in rows if r["embedding_model"] != embedding_model}
                if mismatched:
                    raise ValueError(
                        f"Embedding space mismatch: query uses '{embedding_model}', "
                        f"but indexed chunks use {sorted(mismatched)}. Re-indexing required."
                    )

            # 결과 청크의 문서 메타데이터를 같은 연결에서 한 번에 읽는다(행마다 연결을 여는 N+1 제거)
            doc_ids = list(dict.fromkeys(r["document_id"] for r in rows))
            docs_by_id: dict[UUID, DocumentRecord] = {}
            if doc_ids:
                cur.execute("SELECT * FROM documents WHERE id = ANY(%s)", (doc_ids,))
                docs_by_id = {d["id"]: DocumentRecord(**d) for d in cur.fetchall()}

        results: list[RetrievedChunk] = []
        for r in rows:
            doc = docs_by_id.get(r["document_id"])
            if not doc:
                continue
            ch = ChunkRecord(
                id=r["id"],
                document_id=r["document_id"],
                tenant_id=r["tenant_id"],
                workspace_id=r["workspace_id"],
                chunk_index=r["chunk_index"],
                section_path=r["section_path"],
                page_number=r["page_number"],
                raw_text=r["raw_text"],
                contextual_text=r["contextual_text"],
                embedding=[],
                embedding_model=r["embedding_model"],
                tier=KnowledgeTier(r["tier"]),
                owner_id=r["owner_id"],
                allowed_roles=r["allowed_roles"],
                scope_labels=r["scope_labels"] or {},
                tags=list(r.get("tags") or []),
                doc_status=DocumentStatus(r["doc_status"]),
            )
            results.append(
                RetrievedChunk(
                    chunk=ch,
                    document=doc,
                    dense_score=float(r["dense_score"]),
                    lexical_score=float(r["lex_score"]),
                    trigram_score=float(r.get("trgm_score") or 0.0),
                    rrf_score=float(r["rrf_score"]),
                )
            )
        return results

    def count_acl_blocked_hits(self, principal: Principal, query_text: str) -> int:
        # Forced RLS 환경에서는 관리자 감사 전용 뷰/롤을 통해서만 집계 (MVP 기본 0 반환)
        return 0

    def purge_archived_documents(
        self,
        tenant_id: str,
        workspace_id: str,
        older_than_days: int | None = None,
        dry_run: bool = False,
    ) -> dict[str, int]:
        """보관(archived) 문서와 그 청크를 영구 삭제하고 {"documents": n, "chunks": m}을 돌려준다.

        - status='archived' 문서만 대상. older_than_days를 주면 updated_at이 그보다 오래된 문서만.
        - dry_run이면 아무것도 지우지 않고 삭제 예정 수만 센다.
        - FK ON DELETE CASCADE나 RLS 동작에 기대지 않고 청크를 먼저 명시적으로 지운 뒤 문서를 지운다.
        """
        if older_than_days is not None and not 0 <= older_than_days <= MAX_PURGE_OLDER_THAN_DAYS:
            raise ValueError(
                f"older_than_days must be between 0 and {MAX_PURGE_OLDER_THAN_DAYS} (got {older_than_days})"
            )
        where = "tenant_id = %s AND workspace_id = %s AND status = 'archived'"
        params: list[object] = [tenant_id, workspace_id]
        if older_than_days is not None:
            where += " AND updated_at < now() - (%s::int * interval '1 day')"
            params.append(older_than_days)

        with self._connect() as conn, conn.cursor() as cur:
            # 트랜잭션 로컬 관리자 플래그: SELECT RLS가 archived 청크를 숨겨 DELETE WHERE에서 빠지는 것을 막는다
            cur.execute("SELECT set_config('app.admin_sync', 'on', true)")
            # 실제 삭제 시에는 대상 문서를 잠가 판정과 삭제 사이에 상태가 바뀌지 않게 한다
            lock = "" if dry_run else " FOR UPDATE"
            # where·lock은 코드에 고정된 문자열이고 값은 모두 바인딩 파라미터로 넘긴다
            cur.execute(f"SELECT id FROM documents WHERE {where}{lock}", params)
            doc_ids = [r["id"] for r in cur.fetchall()]
            if not doc_ids:
                return {"documents": 0, "chunks": 0}

            if dry_run:
                cur.execute(
                    "SELECT count(*) AS n FROM document_chunks WHERE document_id = ANY(%s)",
                    (doc_ids,),
                )
                chunk_count = int(cur.fetchone()["n"])
                conn.rollback()
                return {"documents": len(doc_ids), "chunks": chunk_count}

            cur.execute("DELETE FROM document_chunks WHERE document_id = ANY(%s)", (doc_ids,))
            chunk_count = cur.rowcount
            cur.execute(
                "SELECT count(*) AS n FROM document_chunks WHERE document_id = ANY(%s)",
                (doc_ids,),
            )
            leftover = int(cur.fetchone()["n"])
            if leftover:
                # cascade로 몰래 지워지게 두지 않는다: 청크가 남았으면 전체 롤백
                raise RuntimeError(
                    f"보관 문서 청크 {leftover}건을 지우지 못해 정리를 중단했습니다(롤백). RLS 정책·권한을 확인하세요."
                )
            cur.execute(
                "DELETE FROM documents WHERE id = ANY(%s) AND status = 'archived'",
                (doc_ids,),
            )
            doc_count = cur.rowcount
            conn.commit()
        return {"documents": doc_count, "chunks": chunk_count}

    def save_trace(self, trace: QueryTrace) -> QueryTrace:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO query_traces (
                    trace_id, tenant_id, workspace_id, user_id, user_roles, query_text,
                    abstained, abstain_reason, retrieved_chunk_ids, cited_chunk_ids,
                    acl_blocked_count, rerank_top_score, latency_breakdown, token_usage
                ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s::jsonb)
                """,
                (
                    trace.trace_id, trace.tenant_id, trace.workspace_id, trace.user_id,
                    trace.user_roles, trace.query_text, trace.abstained, trace.abstain_reason,
                    trace.retrieved_chunk_ids, trace.cited_chunk_ids, trace.acl_blocked_count,
                    trace.rerank_top_score, json.dumps(trace.latency_breakdown),
                    json.dumps(trace.token_usage),
                ),
            )
            conn.commit()
        return trace

    def get_trace(self, trace_id: UUID) -> QueryTrace | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM query_traces WHERE trace_id = %s", (trace_id,))
            row = cur.fetchone()
            return QueryTrace(**row) if row else None

    def list_traces(self, limit: int = 50) -> list[QueryTrace]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM query_traces ORDER BY created_at DESC LIMIT %s", (limit,))
            return [QueryTrace(**r) for r in cur.fetchall()]

    def update_feedback(
        self,
        trace_id: UUID,
        feedback: str,
        reason: str | None = None,
        note: str | None = None,
    ) -> QueryTrace | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE query_traces
                SET feedback=%s, feedback_reason=%s, feedback_note=%s
                WHERE trace_id=%s RETURNING *
                """,
                (feedback, reason, note, trace_id),
            )
            row = cur.fetchone()
            conn.commit()
            return QueryTrace(**row) if row else None
