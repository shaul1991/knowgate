from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager
from contextvars import ContextVar
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol
from uuid import UUID

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.tasks.jira_client import JiraClientError
from knowgate.tasks.models import CompletionRecord, CompletionVerification, OversightType, TaskState


class TaskClaimConflict(ValueError):
    """Raised when a task is already actively leased by another device/agent."""


@dataclass(frozen=True)
class ReleaseGuard:
    updated_at: datetime | None
    lease_id: UUID | None = None


def _check_release(state: TaskState | None, guard: ReleaseGuard | None, now: datetime) -> None:
    if guard is None:
        return
    if (state.updated_at if state else None) != guard.updated_at:
        raise TaskClaimConflict("The task changed before the lease was released.")
    if guard.lease_id is not None and (
        state is None or state.lease_id != guard.lease_id or state.lease_until is None or state.lease_until <= now
    ):
        raise TaskClaimConflict("The session lease changed or expired before release.")


class TaskStateStore(Protocol):
    """Lease and snapshot storage.

    ``handoff`` and ``complete`` release the lease. With ``holder=(device, agent)`` they raise
    TaskClaimConflict instead of releasing an active lease owned by anyone else.
    """

    def get_state(self, tenant_id: str, task_key: str) -> TaskState | None: ...

    def mutation(self, tenant_id: str, task_key: str) -> AbstractContextManager[None]: ...

    def reserve_creation(
        self, tenant_id: str, user_id: str, request_id: UUID, fingerprint: str,
        jira_context: dict[str, Any] | None = None,
    ) -> tuple[bool, str | None]: ...

    def get_creation_receipt(
        self, tenant_id: str, user_id: str, request_id: UUID, fingerprint: str,
    ) -> tuple[str | None, dict[str, Any] | None] | None: ...

    def record_creation(self, tenant_id: str, user_id: str, request_id: UUID, issue_key: str) -> None: ...

    def clear_rejected_creation(self, tenant_id: str, user_id: str, request_id: UUID) -> None: ...

    def begin_worklog(self, tenant_id: str, task_key: str, recorded_at: datetime) -> bool: ...

    def finish_worklog(
        self, tenant_id: str, task_key: str, recorded_at: datetime, document_id: str | None, workspace: str,
    ) -> None: ...

    def get_states(self, tenant_id: str, task_keys: list[str]) -> dict[str, TaskState]: ...

    def list_recent_states(self, tenant_id: str, *, limit: int = 12) -> list[TaskState]: ...

    def claim(
        self,
        *,
        tenant_id: str,
        task_key: str,
        device: str,
        agent: str,
        user_id: str,
        lease_minutes: int,
        lease_id: UUID | None = None,
        oversight: OversightType | None = None,
        force: bool = False,
        now: datetime | None = None,
    ) -> TaskState: ...

    def handoff(
        self,
        *,
        tenant_id: str,
        task_key: str,
        summary: str,
        next_step: str,
        git_ref: str | None = None,
        artifacts: list[str] | None = None,
        blocked_reason: str | None = None,
        oversight: OversightType | None = None,
        holder: tuple[str, str] | None = None,
        guard: ReleaseGuard | None = None,
        now: datetime | None = None,
    ) -> TaskState: ...

    def complete(
        self,
        *,
        tenant_id: str,
        task_key: str,
        summary: str,
        artifacts: list[str] | None = None,
        verification: CompletionVerification | None = None,
        request_fingerprint: str | None = None,
        followups: list[dict[str, Any]] | None = None,
        oversight: OversightType | None = None,
        holder: tuple[str, str] | None = None,
        guard: ReleaseGuard | None = None,
        now: datetime | None = None,
    ) -> TaskState: ...


def _held_by_other(state: TaskState | None, holder: tuple[str, str], now: datetime) -> bool:
    return (
        state is not None
        and state.lease_until is not None
        and state.lease_until > now
        and (state.claimed_by_device, state.claimed_by_agent) != holder
    )


def _claim_conflict(state: TaskState) -> TaskClaimConflict:
    return TaskClaimConflict(
        f"{state.task_key} is already claimed by {state.claimed_by_device}/{state.claimed_by_agent} "
        f"until {state.lease_until.isoformat() if state.lease_until else None}"
    )


def _utc_now(now: datetime | None = None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    return now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)


class InMemoryTaskStateStore:
    """Thread-safe in-memory store for local/memory backend and unit tests."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rows: dict[tuple[str, str], TaskState] = {}
        self._lease_ids: dict[tuple[str, str], set[UUID]] = {}
        self._mutations: set[tuple[str, str]] = set()
        self._worklog_attempts: dict[tuple[str, str], datetime] = {}
        self._create_requests: dict[tuple[str, str, UUID], tuple[str, str | None, dict[str, Any] | None]] = {}

    def reserve_creation(
        self, tenant_id: str, user_id: str, request_id: UUID, fingerprint: str,
        jira_context: dict[str, Any] | None = None,
    ) -> tuple[bool, str | None]:
        key = tenant_id, user_id, request_id
        with self._lock:
            earlier = self._create_requests.get(key)
            if earlier is None:
                self._create_requests[key] = fingerprint, None, deepcopy(jira_context)
                return True, None
            if earlier[0] != fingerprint:
                raise ValueError("request_id was already used with different creation inputs")
            return False, earlier[1]

    def get_creation_receipt(
        self, tenant_id: str, user_id: str, request_id: UUID, fingerprint: str,
    ) -> tuple[str | None, dict[str, Any] | None] | None:
        with self._lock:
            entry = self._create_requests.get((tenant_id, user_id, request_id))
            if entry is None:
                return None
            if entry[0] != fingerprint:
                raise ValueError("request_id was already used with different creation inputs")
            return entry[1], deepcopy(entry[2])

    def record_creation(self, tenant_id: str, user_id: str, request_id: UUID, issue_key: str) -> None:
        key = tenant_id, user_id, request_id
        with self._lock:
            fingerprint, earlier, jira_context = self._create_requests[key]
            if earlier is not None and earlier != issue_key:
                raise ValueError("Creation request resolved to multiple Jira issues")
            self._create_requests[key] = fingerprint, issue_key, jira_context

    def clear_rejected_creation(self, tenant_id: str, user_id: str, request_id: UUID) -> None:
        key = tenant_id, user_id, request_id
        with self._lock:
            current = self._create_requests.get(key)
            if current is not None and current[1] is None:
                del self._create_requests[key]

    @contextmanager
    def mutation(self, tenant_id: str, task_key: str) -> Iterator[None]:
        key = tenant_id, task_key
        with self._lock:
            if key in self._mutations:
                raise TaskClaimConflict("Task mutation already in progress. Check context and retry.")
            self._mutations.add(key)
        try:
            yield
        finally:
            with self._lock:
                self._mutations.remove(key)

    @contextmanager
    def hold_claim(self, tenant_id: str, expected: TaskState) -> Iterator[None]:
        """Revalidate after tracker I/O and exclude handoff/completion during a local write."""
        with self._lock:
            current = self._rows.get((tenant_id, expected.task_key))
            if current != expected or not current or not current.lease_until or current.lease_until <= _utc_now():
                raise PermissionError("Task claim changed during verification")
            yield

    def get_state(self, tenant_id: str, task_key: str) -> TaskState | None:
        with self._lock:
            row = self._rows.get((tenant_id, task_key))
            return row.model_copy(deep=True) if row else None

    def begin_worklog(self, tenant_id: str, task_key: str, recorded_at: datetime) -> bool:
        key = tenant_id, task_key
        with self._lock:
            state = self._rows.get(key)
            if (key in self._worklog_attempts or not state or state.updated_at != recorded_at
                    or not state.completion or state.completion.recorded_at != recorded_at
                    or state.completion.knowledge_document_id is not None):
                return False
            self._worklog_attempts[key] = recorded_at
            return True

    def finish_worklog(
        self, tenant_id: str, task_key: str, recorded_at: datetime, document_id: str | None, workspace: str,
    ) -> None:
        key = tenant_id, task_key
        with self._lock:
            if self._worklog_attempts.get(key) != recorded_at:
                return
            del self._worklog_attempts[key]
            state = self._rows.get(key)
            if state and state.completion and state.completion.recorded_at == recorded_at and document_id is not None:
                state.completion.knowledge_document_id = document_id
                state.completion.knowledge_workspace = workspace

    def get_states(self, tenant_id: str, task_keys: list[str]) -> dict[str, TaskState]:
        with self._lock:
            return {
                k: self._rows[(tenant_id, k)].model_copy(deep=True)
                for k in task_keys
                if (tenant_id, k) in self._rows
            }

    def list_recent_states(self, tenant_id: str, *, limit: int = 12) -> list[TaskState]:
        now = _utc_now()
        with self._lock:
            rows = [v.model_copy(deep=True) for (tid, _), v in self._rows.items() if tid == tenant_id]
        rows.sort(
            key=lambda s: (
                1 if (s.lease_until is not None and s.lease_until > now) else 0,
                s.updated_at or datetime.min.replace(tzinfo=timezone.utc),
            ),
            reverse=True,
        )
        return rows[:limit]

    def claim(
        self,
        *,
        tenant_id: str,
        task_key: str,
        device: str,
        agent: str,
        user_id: str,
        lease_minutes: int,
        lease_id: UUID | None = None,
        oversight: OversightType | None = None,
        force: bool = False,
        now: datetime | None = None,
    ) -> TaskState:
        ts = _utc_now(now)
        lease_until = ts + timedelta(minutes=lease_minutes)
        with self._lock:
            key = tenant_id, task_key
            existing = self._rows.get(key)
            same = False
            if existing and existing.lease_until and existing.lease_until > ts:
                same = (existing.claimed_by_device, existing.claimed_by_agent, existing.lease_id) == (device, agent, lease_id)
                if lease_id is not None:
                    same = same and existing.claimed_by_user == user_id
                if not same and not (force and (lease_id is not None or existing.lease_id is None)):
                    raise _claim_conflict(existing)
            if lease_id is not None:
                lease_ids = self._lease_ids.setdefault(key, set())
                if not same and lease_id in lease_ids:
                    raise TaskClaimConflict("Lease ID already used. Start a new acquisition with a new UUID.")
                lease_ids.add(lease_id)
            updated = TaskState(
                task_key=task_key,
                claimed_by_device=device,
                claimed_by_agent=agent,
                claimed_by_user=user_id,
                lease_id=lease_id,
                has_lease_history=bool(self._lease_ids.get(key)),
                lease_until=lease_until,
                oversight=oversight,
                handoff_summary=existing.handoff_summary if existing else None,
                next_step=existing.next_step if existing else None,
                git_ref=existing.git_ref if existing else None,
                artifacts=list(existing.artifacts) if existing else [],
                blocked_reason=existing.blocked_reason if existing else None,
                completion=existing.completion if existing else None,
                updated_at=ts,
            )
            self._rows[key] = updated
            return updated.model_copy(deep=True)

    def handoff(
        self,
        *,
        tenant_id: str,
        task_key: str,
        summary: str,
        next_step: str,
        git_ref: str | None = None,
        artifacts: list[str] | None = None,
        blocked_reason: str | None = None,
        oversight: OversightType | None = None,
        holder: tuple[str, str] | None = None,
        guard: ReleaseGuard | None = None,
        now: datetime | None = None,
    ) -> TaskState:
        ts = _utc_now(now)
        with self._lock:
            existing = self._rows.get((tenant_id, task_key))
            if existing is not None and holder is not None and _held_by_other(existing, holder, ts):
                raise _claim_conflict(existing)
            _check_release(existing, guard, ts)
            updated = TaskState(
                task_key=task_key,
                claimed_by_device=None,
                claimed_by_agent=None,
                claimed_by_user=None,
                has_lease_history=existing.has_lease_history if existing else False,
                lease_until=None,
                oversight=oversight,
                handoff_summary=summary,
                next_step=next_step,
                git_ref=git_ref,
                artifacts=list(artifacts or []),
                blocked_reason=blocked_reason,
                updated_at=ts,
            )
            self._rows[(tenant_id, task_key)] = updated
            return updated.model_copy(deep=True)

    def complete(
        self,
        *,
        tenant_id: str,
        task_key: str,
        summary: str,
        artifacts: list[str] | None = None,
        verification: CompletionVerification | None = None,
        request_fingerprint: str | None = None,
        followups: list[dict[str, Any]] | None = None,
        oversight: OversightType | None = None,
        holder: tuple[str, str] | None = None,
        guard: ReleaseGuard | None = None,
        now: datetime | None = None,
    ) -> TaskState:
        ts = _utc_now(now)
        with self._lock:
            existing = self._rows.get((tenant_id, task_key))
            if existing is not None and holder is not None and _held_by_other(existing, holder, ts):
                raise _claim_conflict(existing)
            _check_release(existing, guard, ts)
            updated = TaskState(
                task_key=task_key,
                claimed_by_device=None,
                claimed_by_agent=None,
                claimed_by_user=None,
                has_lease_history=existing.has_lease_history if existing else False,
                lease_until=None,
                oversight=oversight,
                handoff_summary=summary,
                next_step=None,
                git_ref=None,
                artifacts=list(artifacts or []),
                blocked_reason=None,
                completion=CompletionRecord(
                    recorded_at=ts, verification=verification, request_fingerprint=request_fingerprint,
                    followups=followups or [],
                ),
                updated_at=ts,
            )
            self._rows[(tenant_id, task_key)] = updated
            return updated.model_copy(deep=True)


class PostgresTaskStateStore:
    """Tenant-isolated PostgreSQL store for task leases and handoff snapshots."""

    def __init__(self, repo: PostgresKnowledgeRepository) -> None:
        self.repo = repo
        self._transaction: ContextVar[tuple[str, Any] | None] = ContextVar("task_mutation", default=None)

    def reserve_creation(
        self, tenant_id: str, user_id: str, request_id: UUID, fingerprint: str,
        jira_context: dict[str, Any] | None = None,
    ) -> tuple[bool, str | None]:
        key = tenant_id, user_id, request_id
        with self._cursor(tenant_id) as cur:
            cur.execute(
                """INSERT INTO public.task_hub_create_requests (tenant_id, user_id, request_id, fingerprint, jira_context)
                   VALUES (%s, %s, %s, %s, %s::jsonb) ON CONFLICT DO NOTHING""",
                (*key, fingerprint, json.dumps(jira_context) if jira_context is not None else None),
            )
            if cur.rowcount:
                return True, None
            cur.execute(
                """SELECT fingerprint, issue_key FROM public.task_hub_create_requests
                   WHERE tenant_id = %s AND user_id = %s AND request_id = %s""",
                key,
            )
            row = cur.fetchone()
            if row["fingerprint"] != fingerprint:
                raise ValueError("request_id was already used with different creation inputs")
            return False, row["issue_key"]

    def get_creation_receipt(
        self, tenant_id: str, user_id: str, request_id: UUID, fingerprint: str,
    ) -> tuple[str | None, dict[str, Any] | None] | None:
        with self._cursor(tenant_id) as cur:
            cur.execute(
                """SELECT fingerprint, issue_key, jira_context FROM public.task_hub_create_requests
                   WHERE tenant_id = %s AND user_id = %s AND request_id = %s""",
                (tenant_id, user_id, request_id),
            )
            row = cur.fetchone()
            if row is None:
                return None
            if row["fingerprint"] != fingerprint:
                raise ValueError("request_id was already used with different creation inputs")
            return row["issue_key"], row["jira_context"]

    def record_creation(self, tenant_id: str, user_id: str, request_id: UUID, issue_key: str) -> None:
        with self._cursor(tenant_id) as cur:
            cur.execute(
                """UPDATE public.task_hub_create_requests SET issue_key = %s
                   WHERE tenant_id = %s AND user_id = %s AND request_id = %s
                     AND (issue_key IS NULL OR issue_key = %s)""",
                (issue_key, tenant_id, user_id, request_id, issue_key),
            )
            if not cur.rowcount:
                raise ValueError("Creation request resolved to multiple Jira issues")

    def clear_rejected_creation(self, tenant_id: str, user_id: str, request_id: UUID) -> None:
        with self._cursor(tenant_id) as cur:
            cur.execute(
                """DELETE FROM public.task_hub_create_requests
                   WHERE tenant_id = %s AND user_id = %s AND request_id = %s AND issue_key IS NULL""",
                (tenant_id, user_id, request_id),
            )

    @contextmanager
    def mutation(self, tenant_id: str, task_key: str) -> Iterator[None]:
        error: Exception | None = None
        with self.repo._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT pg_try_advisory_xact_lock(hashtext(%s), hashtext(%s)) AS locked",
                (f"knowgate.task_hub:{tenant_id}", task_key),
            )
            if not cur.fetchone()["locked"]:
                raise TaskClaimConflict("Task mutation already in progress. Check context and retry.")
            token = self._transaction.set((tenant_id, conn))
            try:
                yield
            except (JiraClientError, ValueError, LookupError) as exc:
                # Keep successful local steps if Jira stops the workflow partway through.
                error = exc
            finally:
                self._transaction.reset(token)
        if error is not None:
            raise error

    @contextmanager
    def _cursor(self, tenant_id: str) -> Iterator[Any]:
        transaction = self._transaction.get()
        if transaction is not None:
            scoped_tenant, conn = transaction
            if tenant_id != scoped_tenant:
                raise PermissionError("Task mutation tenant mismatch")
            with conn.transaction(), conn.cursor() as cur:
                cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
                yield cur
            return
        with self.repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            yield cur

    @staticmethod
    def _row_to_state(row: dict[str, Any]) -> TaskState:
        raw_artifacts = row.get("artifacts")
        if isinstance(raw_artifacts, str):
            artifacts = json.loads(raw_artifacts)
        elif isinstance(raw_artifacts, list):
            artifacts = [str(a) for a in raw_artifacts]
        else:
            artifacts = []
        raw_oversight = row.get("oversight")
        oversight: OversightType | None = raw_oversight if raw_oversight in ("hitl", "hotl", "hootl") else None
        return TaskState(
            task_key=str(row["task_key"]),
            claimed_by_device=row.get("claimed_by_device"),
            claimed_by_agent=row.get("claimed_by_agent"),
            claimed_by_user=row.get("claimed_by_user"),
            lease_id=row.get("lease_id"),
            has_lease_history=row.get("has_lease_history", False),
            lease_until=row.get("lease_until"),
            oversight=oversight,
            handoff_summary=row.get("handoff_summary"),
            next_step=row.get("next_step"),
            git_ref=row.get("git_ref"),
            artifacts=artifacts,
            blocked_reason=row.get("blocked_reason"),
            completion=row.get("completion"),
            updated_at=row.get("updated_at"),
        )

    @staticmethod
    def _conflict(cur: Any, tenant_id: str, task_key: str) -> TaskClaimConflict:
        cur.execute(
            """
            SELECT claimed_by_device, claimed_by_agent, lease_until
            FROM public.task_hub_state
            WHERE tenant_id = %s AND task_key = %s
            """,
            (tenant_id, task_key),
        )
        return _claim_conflict(TaskState(task_key=task_key, **(cur.fetchone() or {})))

    def get_state(self, tenant_id: str, task_key: str) -> TaskState | None:
        with self._cursor(tenant_id) as cur:
            cur.execute(
                """
                SELECT task_key, claimed_by_device, claimed_by_agent, claimed_by_user, lease_id, cardinality(lease_ids) > 0 AS has_lease_history,
                       lease_until, oversight, handoff_summary, next_step, git_ref, artifacts,
                       blocked_reason, completion, updated_at
                FROM public.task_hub_state
                WHERE tenant_id = %s AND task_key = %s
                """,
                (tenant_id, task_key),
            )
            row = cur.fetchone()
            return self._row_to_state(row) if row else None

    def begin_worklog(self, tenant_id: str, task_key: str, recorded_at: datetime) -> bool:
        with self._cursor(tenant_id) as cur:
            cur.execute(
                """UPDATE public.task_hub_state SET worklog_attempt = %s
                   WHERE tenant_id = %s AND task_key = %s AND updated_at = %s
                     AND worklog_attempt IS NULL AND (completion->>'recorded_at')::timestamptz = %s
                     AND completion->>'knowledge_document_id' IS NULL""",
                (recorded_at, tenant_id, task_key, recorded_at, recorded_at),
            )
            return cur.rowcount == 1

    def finish_worklog(
        self, tenant_id: str, task_key: str, recorded_at: datetime, document_id: str | None, workspace: str,
    ) -> None:
        with self._cursor(tenant_id) as cur:
            cur.execute(
                """UPDATE public.task_hub_state SET worklog_attempt = NULL,
                       completion = CASE
                           WHEN %s::text IS NOT NULL AND (completion->>'recorded_at')::timestamptz = %s
                           THEN completion || jsonb_build_object('knowledge_document_id', %s::text, 'knowledge_workspace', %s::text)
                           ELSE completion
                       END
                   WHERE tenant_id = %s AND task_key = %s AND worklog_attempt = %s""",
                (document_id, recorded_at, document_id, workspace, tenant_id, task_key, recorded_at),
            )

    def get_states(self, tenant_id: str, task_keys: list[str]) -> dict[str, TaskState]:
        if not task_keys:
            return {}
        with self._cursor(tenant_id) as cur:
            cur.execute(
                """
                SELECT task_key, claimed_by_device, claimed_by_agent, claimed_by_user, lease_id, cardinality(lease_ids) > 0 AS has_lease_history,
                       lease_until, oversight, handoff_summary, next_step, git_ref, artifacts,
                       blocked_reason, completion, updated_at
                FROM public.task_hub_state
                WHERE tenant_id = %s AND task_key = ANY(%s)
                """,
                (tenant_id, task_keys),
            )
            return {str(r["task_key"]): self._row_to_state(r) for r in cur.fetchall()}

    def list_recent_states(self, tenant_id: str, *, limit: int = 12) -> list[TaskState]:
        with self._cursor(tenant_id) as cur:
            cur.execute(
                """
                SELECT task_key, claimed_by_device, claimed_by_agent, claimed_by_user, lease_id, cardinality(lease_ids) > 0 AS has_lease_history,
                       lease_until, oversight, handoff_summary, next_step, git_ref, artifacts,
                       blocked_reason, completion, updated_at
                FROM public.task_hub_state
                WHERE tenant_id = %s
                ORDER BY
                    CASE WHEN lease_until IS NOT NULL AND lease_until > now() THEN 0 ELSE 1 END,
                    updated_at DESC
                LIMIT %s
                """,
                (tenant_id, limit),
            )
            return [self._row_to_state(r) for r in cur.fetchall()]

    def claim(
        self,
        *,
        tenant_id: str,
        task_key: str,
        device: str,
        agent: str,
        user_id: str,
        lease_minutes: int,
        lease_id: UUID | None = None,
        oversight: OversightType | None = None,
        force: bool = False,
        now: datetime | None = None,
    ) -> TaskState:
        ts = _utc_now(now)
        lease_until = ts + timedelta(minutes=lease_minutes)
        with self._cursor(tenant_id) as cur:
            cur.execute(
                """
                INSERT INTO public.task_hub_state (
                    tenant_id, task_key, claimed_by_device, claimed_by_agent,
                    claimed_by_user, lease_id, lease_ids, lease_until, oversight, updated_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, array_remove(ARRAY[%s::uuid], NULL), %s, %s, %s)
                ON CONFLICT (tenant_id, task_key) DO UPDATE SET
                    claimed_by_device = EXCLUDED.claimed_by_device,
                    claimed_by_agent = EXCLUDED.claimed_by_agent,
                    claimed_by_user = EXCLUDED.claimed_by_user,
                    lease_id = EXCLUDED.lease_id,
                    lease_ids = CASE
                        WHEN EXCLUDED.lease_id IS NULL OR EXCLUDED.lease_id = ANY(public.task_hub_state.lease_ids)
                        THEN public.task_hub_state.lease_ids
                        ELSE array_append(public.task_hub_state.lease_ids, EXCLUDED.lease_id)
                    END,
                    lease_until = EXCLUDED.lease_until,
                    oversight = EXCLUDED.oversight,
                    updated_at = EXCLUDED.updated_at
                WHERE (
                       (EXCLUDED.lease_id IS NULL OR NOT (EXCLUDED.lease_id = ANY(public.task_hub_state.lease_ids)))
                       AND (%s AND (EXCLUDED.lease_id IS NOT NULL OR public.task_hub_state.lease_id IS NULL)
                            OR public.task_hub_state.lease_until IS NULL OR public.task_hub_state.lease_until <= %s)
                   ) OR (
                       public.task_hub_state.lease_until > %s
                       AND public.task_hub_state.claimed_by_device = EXCLUDED.claimed_by_device
                       AND public.task_hub_state.claimed_by_agent = EXCLUDED.claimed_by_agent
                       AND public.task_hub_state.lease_id IS NOT DISTINCT FROM EXCLUDED.lease_id
                       AND (EXCLUDED.lease_id IS NULL OR public.task_hub_state.claimed_by_user = EXCLUDED.claimed_by_user)
                   )
                RETURNING task_key, claimed_by_device, claimed_by_agent, claimed_by_user, lease_id, cardinality(lease_ids) > 0 AS has_lease_history,
                          lease_until, oversight, handoff_summary, next_step, git_ref, artifacts,
                          blocked_reason, completion, updated_at
                """,
                (tenant_id, task_key, device, agent, user_id, lease_id, lease_id, lease_until, oversight, ts, force, ts, ts),
            )
            row = cur.fetchone()
            if row is None:
                if lease_id is not None:
                    cur.execute(
                        "SELECT %s = ANY(lease_ids) AS used FROM public.task_hub_state WHERE tenant_id = %s AND task_key = %s",
                        (lease_id, tenant_id, task_key),
                    )
                    if cur.fetchone()["used"]:
                        raise TaskClaimConflict("Lease ID already used. Start a new acquisition with a new UUID.")
                raise self._conflict(cur, tenant_id, task_key)
            return self._row_to_state(row)

    def handoff(
        self,
        *,
        tenant_id: str,
        task_key: str,
        summary: str,
        next_step: str,
        git_ref: str | None = None,
        artifacts: list[str] | None = None,
        blocked_reason: str | None = None,
        oversight: OversightType | None = None,
        holder: tuple[str, str] | None = None,
        guard: ReleaseGuard | None = None,
        now: datetime | None = None,
    ) -> TaskState:
        ts = _utc_now(now)
        artifacts_json = json.dumps(list(artifacts or []), ensure_ascii=False)
        with self._cursor(tenant_id) as cur:
            cur.execute(
                """
                INSERT INTO public.task_hub_state (
                    tenant_id, task_key, claimed_by_device, claimed_by_agent,
                    claimed_by_user, lease_until, oversight, handoff_summary, next_step,
                    git_ref, artifacts, blocked_reason, updated_at
                )
                VALUES (%s, %s, NULL, NULL, NULL, NULL, %s, %s, %s, %s, %s::jsonb, %s, %s)
                ON CONFLICT (tenant_id, task_key) DO UPDATE SET
                    claimed_by_device = NULL,
                    claimed_by_agent = NULL,
                    claimed_by_user = NULL,
                    lease_id = NULL,
                    lease_until = NULL,
                    oversight = EXCLUDED.oversight,
                    handoff_summary = EXCLUDED.handoff_summary,
                    next_step = EXCLUDED.next_step,
                    git_ref = EXCLUDED.git_ref,
                    artifacts = EXCLUDED.artifacts,
                    blocked_reason = EXCLUDED.blocked_reason,
                    completion = NULL,
                    updated_at = EXCLUDED.updated_at
                WHERE (%s OR public.task_hub_state.updated_at = %s)
                  AND (%s::uuid IS NULL OR (
                      public.task_hub_state.lease_id = %s AND public.task_hub_state.lease_until > clock_timestamp()
                  ))
                  AND (%s
                   OR public.task_hub_state.lease_until IS NULL
                   OR public.task_hub_state.lease_until <= %s
                   OR (
                       public.task_hub_state.claimed_by_device = %s
                       AND public.task_hub_state.claimed_by_agent = %s
                   ))
                RETURNING task_key, claimed_by_device, claimed_by_agent, claimed_by_user, lease_id, cardinality(lease_ids) > 0 AS has_lease_history,
                          lease_until, oversight, handoff_summary, next_step, git_ref, artifacts,
                          blocked_reason, completion, updated_at
                """,
                (tenant_id, task_key, oversight, summary, next_step, git_ref, artifacts_json, blocked_reason, ts, guard is None, guard.updated_at if guard else None,
                 guard.lease_id if guard else None, guard.lease_id if guard else None,
                 holder is None, ts, *(holder or ("", ""))),
            )
            row = cur.fetchone()
            if row is None:
                raise self._conflict(cur, tenant_id, task_key)
            return self._row_to_state(row)

    def complete(
        self,
        *,
        tenant_id: str,
        task_key: str,
        summary: str,
        artifacts: list[str] | None = None,
        verification: CompletionVerification | None = None,
        request_fingerprint: str | None = None,
        followups: list[dict[str, Any]] | None = None,
        oversight: OversightType | None = None,
        holder: tuple[str, str] | None = None,
        guard: ReleaseGuard | None = None,
        now: datetime | None = None,
    ) -> TaskState:
        ts = _utc_now(now)
        completion_json = CompletionRecord(
            recorded_at=ts, verification=verification, request_fingerprint=request_fingerprint,
            followups=followups or [],
        ).model_dump_json()
        artifacts_json = json.dumps(list(artifacts or []), ensure_ascii=False)
        with self._cursor(tenant_id) as cur:
            cur.execute(
                """
                INSERT INTO public.task_hub_state (
                    tenant_id, task_key, claimed_by_device, claimed_by_agent,
                    claimed_by_user, lease_until, oversight, handoff_summary, next_step,
                    git_ref, artifacts, blocked_reason, completion, updated_at
                )
                VALUES (%s, %s, NULL, NULL, NULL, NULL, %s, %s, NULL, NULL, %s::jsonb, NULL, %s::jsonb, %s)
                ON CONFLICT (tenant_id, task_key) DO UPDATE SET
                    claimed_by_device = NULL,
                    claimed_by_agent = NULL,
                    claimed_by_user = NULL,
                    lease_id = NULL,
                    lease_until = NULL,
                    oversight = EXCLUDED.oversight,
                    handoff_summary = EXCLUDED.handoff_summary,
                    next_step = NULL,
                    git_ref = NULL,
                    artifacts = EXCLUDED.artifacts,
                    blocked_reason = NULL,
                    completion = EXCLUDED.completion,
                    updated_at = EXCLUDED.updated_at
                WHERE (%s OR public.task_hub_state.updated_at = %s)
                  AND (%s::uuid IS NULL OR (
                      public.task_hub_state.lease_id = %s AND public.task_hub_state.lease_until > clock_timestamp()
                  ))
                  AND (%s
                   OR public.task_hub_state.lease_until IS NULL
                   OR public.task_hub_state.lease_until <= %s
                   OR (
                       public.task_hub_state.claimed_by_device = %s
                       AND public.task_hub_state.claimed_by_agent = %s
                   ))
                RETURNING task_key, claimed_by_device, claimed_by_agent, claimed_by_user, lease_id, cardinality(lease_ids) > 0 AS has_lease_history,
                          lease_until, oversight, handoff_summary, next_step, git_ref, artifacts,
                          blocked_reason, completion, updated_at
                """,
                (tenant_id, task_key, oversight, summary, artifacts_json, completion_json, ts, guard is None, guard.updated_at if guard else None,
                 guard.lease_id if guard else None, guard.lease_id if guard else None,
                 holder is None, ts, *(holder or ("", ""))),
            )
            row = cur.fetchone()
            if row is None:
                raise self._conflict(cur, tenant_id, task_key)
            return self._row_to_state(row)
