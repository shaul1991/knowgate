"""Write one drift decision to its document, only if the row is still the one that was judged.

`documents` has no row level security, so every statement here names the tenant and the workspace; the
transaction-local settings are set as well for the tables that have it. The write touches latest_code_sha,
drift_status and updated_at and nothing else. `mark_drift` and `verify_document` keep their behaviour and do
not compare versions, so the same refresh must not be sent through them too.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain.models import DocumentStatus, DriftStatus, KnowledgeTier
from knowgate.tasks.cycle_types import ClaimRef, CycleGuard, DriftOutcome, RunRef
from knowgate.tasks.drift import (
    MAX_OBSERVATION_AGE,
    DriftDecision,
    DriftSnapshot,
    reassess,
)
from knowgate.tasks.execution_store import PostgresExecutionStore

DRIFT_RULE = "ci-github-drift-signal"
_WHERE = "WHERE id = %(document_id)s AND tenant_id = %(tenant_id)s AND workspace_id = %(workspace_id)s"
_READ = f"""SELECT tier, status, doc_version, updated_at, linked_repo, linked_paths, latest_code_sha, verified_commit_sha,
                   drift_status, clock_timestamp() AS read_at
            FROM public.documents {_WHERE}"""
_CAS = f"""UPDATE public.documents
           SET latest_code_sha = %(head_sha)s, drift_status = 'stale_suspected', updated_at = clock_timestamp()
           {_WHERE}
             AND doc_version = %(doc_version)s AND updated_at = %(updated_at)s
             AND status = %(status)s AND status = 'active'
             AND tier = %(tier)s AND tier IN ('group', 'company')
             AND drift_status = %(drift_status)s AND drift_status <> 'needs_review'
             AND linked_repo IS NOT DISTINCT FROM %(linked_repo)s AND linked_paths = %(linked_paths)s::text[]
             AND latest_code_sha IS NOT DISTINCT FROM %(latest_code_sha)s
             AND verified_commit_sha IS NOT DISTINCT FROM %(verified_commit_sha)s
             AND %(observed_at)s BETWEEN clock_timestamp() - %(max_age)s AND clock_timestamp()
           RETURNING updated_at"""


class RefreshOutcome(StrEnum):
    PREVIEW = "preview"  # nothing was written; apply=True would have written at that moment
    REFRESHED = "refreshed"
    DUPLICATE = "duplicate"  # this commit's warning is already on the row, which was left as it is
    CONFLICT = "conflict"  # the row changed after it was judged; read and assess it again
    REFUSED = "refused"  # the decision does not allow a refresh, or no longer does


@dataclass(frozen=True, slots=True)
class RefreshResult:
    outcome: RefreshOutcome
    reason: str
    document_id: UUID
    updated_at: datetime | None = None  # the row's new version, only when it was refreshed


def _read(cur: Any, tenant_id: str, workspace_id: str, document_id: UUID) -> DriftSnapshot | None:
    scope = {"tenant_id": tenant_id, "workspace_id": workspace_id, "document_id": document_id}
    row = cur.execute(_READ, scope).fetchone()
    if row is None:
        return None
    return DriftSnapshot(**scope, **row | {
        "tier": KnowledgeTier(row["tier"]), "status": DocumentStatus(row["status"]),
        "drift_status": DriftStatus(row["drift_status"]), "linked_paths": tuple(row["linked_paths"]),
    })


def _enter_workspace(cur: Any, workspace_id: str) -> None:
    if not workspace_id.strip():
        raise ValueError("workspace_id is required")
    cur.execute("SELECT set_config('app.workspace_id', %s, true)", (workspace_id,))


def read_snapshot(
    repo: PostgresKnowledgeRepository, tenant_id: str, workspace_id: str, document_id: UUID,
) -> DriftSnapshot | None:
    """The input for assess_drift. A document of another tenant or workspace reads as missing."""
    with PostgresExecutionStore(repo)._tx(tenant_id) as cur:
        _enter_workspace(cur, workspace_id)
        return _read(cur, tenant_id, workspace_id, document_id)


def _rule_enabled(cur: Any, tenant_id: str) -> bool:
    """Read the switch in this transaction, past the rule store's cache. As there, an unregistered rule is on."""
    if cur.execute("SELECT to_regclass('public.operating_rules') AS found").fetchone()["found"] is None:
        return True
    row = cur.execute(
        "SELECT enabled FROM public.operating_rules WHERE tenant_id = %s AND rule_key = %s", (tenant_id, DRIFT_RULE),
    ).fetchone()
    return row is None or row["enabled"]


def refresh_drift(
    repo: PostgresKnowledgeRepository, guard: CycleGuard, claim: ClaimRef, run: RunRef, decision: DriftDecision,
    *, apply: bool = False,
) -> RefreshResult:
    """Mark the document stale_suspected at the run's head. Without apply=True, only say what would happen.

    apply=True is one transaction: the guard, the row lock, the guard again because a lease can run out during
    that wait, then the row, the rule and the observation's age by the database clock, and the guard once more after
    the write, which can wait for a lock on the whole table. What the guard raises
    passes through and rolls everything back. A preview is read-only and does not ask the guard, so its answer
    permits nothing. A conflict is never retried here.
    """
    for value, kind in ((claim, ClaimRef), (run, RunRef), (decision, DriftDecision), (apply, bool)):
        if type(value) is not kind:
            raise TypeError(f"refresh_drift needs a {kind.__name__}, not {type(value).__name__}")
    if not callable(getattr(guard, "check", None)):
        raise TypeError("refresh_drift needs a guard")
    if (claim.tenant_id, claim.task_key) != (run.tenant_id, run.task_key):
        raise ValueError("The claim and the run belong to different tasks.")
    if decision.run != run:  # a new attempt, checkpoint, plan or policy needs its own observation
        return _result(decision, RefreshOutcome.REFUSED, "decided_for_another_run")
    if decision.outcome is not DriftOutcome.REFRESHABLE:
        return _result(decision, RefreshOutcome.REFUSED, decision.reason)

    scope = {
        "tenant_id": run.tenant_id, "workspace_id": decision.expected.workspace_id,
        "document_id": decision.expected.document_id,
    }
    with PostgresExecutionStore(repo)._tx(run.tenant_id) as cur:
        _enter_workspace(cur, scope["workspace_id"])
        if apply:
            guard.check(cur, claim, run, operation="refresh")
            cur.execute(f"SELECT 1 FROM public.documents {_WHERE} FOR UPDATE", scope)
            guard.check(cur, claim, run, operation="refresh")
        else:
            cur.execute("SET TRANSACTION READ ONLY")
        result = _compare_and_set(cur, scope, decision, write=apply)
        if result.outcome is not RefreshOutcome.REFRESHED:
            cur.connection.rollback()  # nothing the guard did in this transaction outlives a refusal either
        else:
            guard.check(cur, claim, run, operation="refresh")
        return result


def _result(
    decision: DriftDecision, outcome: RefreshOutcome, reason: str, updated_at: datetime | None = None,
) -> RefreshResult:
    return RefreshResult(outcome, reason, decision.expected.document_id, updated_at)


def _compare_and_set(cur: Any, scope: dict[str, Any], decision: DriftDecision, *, write: bool) -> RefreshResult:
    head_sha, expected = decision.run.head_sha, decision.expected
    if not _rule_enabled(cur, scope["tenant_id"]):
        return _result(decision, RefreshOutcome.REFUSED, "rule_disabled")
    current = _read(cur, **scope)  # a statement of its own: it sees what was committed during the wait
    if current is None:
        return _result(decision, RefreshOutcome.CONFLICT, "document_missing")
    verdict = reassess(decision, current.read_at)
    if verdict.outcome is not DriftOutcome.REFRESHABLE:
        return _result(decision, RefreshOutcome.REFUSED, verdict.reason)
    refreshed = replace(
        verdict.expected, latest_code_sha=head_sha, drift_status=DriftStatus.STALE_SUSPECTED, updated_at=current.updated_at,
    )
    if current == refreshed:
        return _result(decision, RefreshOutcome.DUPLICATE, "already_recorded")
    if current != verdict.expected:
        return _result(decision, RefreshOutcome.CONFLICT, "document_changed")
    if not write:
        return _result(decision, RefreshOutcome.PREVIEW, verdict.reason)
    row = cur.execute(_CAS, scope | {
        "head_sha": head_sha, "doc_version": expected.doc_version, "updated_at": expected.updated_at,
        "status": expected.status.value, "tier": expected.tier.value, "drift_status": expected.drift_status.value,
        "linked_repo": expected.linked_repo, "linked_paths": list(expected.linked_paths),
        "latest_code_sha": expected.latest_code_sha, "verified_commit_sha": expected.verified_commit_sha,
        "observed_at": decision.observation.observed_at, "max_age": MAX_OBSERVATION_AGE,
    }).fetchone()
    if row is None:  # the row is locked and was equal, so the observation ran out between the two statements
        return _result(decision, RefreshOutcome.CONFLICT, "nothing_updated")
    return _result(decision, RefreshOutcome.REFRESHED, verdict.reason, row["updated_at"])
