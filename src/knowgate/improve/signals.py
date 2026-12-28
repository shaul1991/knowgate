"""Reads what the improvement loop may learn from. It writes nothing and returns no text that anyone wrote.

Two kinds of result, and nothing turns one into the other:
- ImprovementSignal: a finished run (3E), a wrong-answer report or a drifting document. It may support a candidate.
- TelemetryAlert: unusual model usage or a provider failure. It is for a report only.

`documents` and `query_traces` have no row level security, so each statement here names the tenant, the workspace
and whoever may see the row, and each returned row is checked again. PostgreSQL itself keeps the transaction
read-only. A question, note, title or body is never selected; free-text columns become fixed codes in the query.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager
from datetime import date
from enum import StrEnum
from types import MappingProxyType
from typing import TYPE_CHECKING, Annotated, Any, Literal, Protocol, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, StringConstraints, model_validator

from knowgate.adapters.ai.failure import OPERATIONS, REASONS
from knowgate.domain.models import DocumentStatus, DriftStatus, KnowledgeTier, Principal
from knowgate.improve.types import (
    AccessScope,
    CandidateKind,
    Count,
    Digest,
    EvidenceRef,
    EvidenceSource,
    Moment,
    Name,
    TaskRelation,
    TrustLevel,
)
from knowgate.tasks.cycle_types import FaultCode
from knowgate.tasks.retrospective import RetrospectiveReader, RunFacts, TaskIdentity, extract_candidates

if TYPE_CHECKING:
    from knowgate.tasks.runner import PlanBinding

Row = Mapping[str, Any]
MAX_ROWS = 500
MAX_DAYS = 90
# An alert compares the last 24 hours with the average of the active days among the seven before.
SPIKE_FACTOR = 3
MIN_SPIKE_TOKENS = 100_000
MIN_BASELINE_DAYS = 3
MIN_CALLS_FOR_FAILURES = 10  # from this many calls on, a day where half of them failed is reported
_SHA = r"^[0-9a-f]{7,64}$"


class FeedbackReason(StrEnum):
    """The reason codes the feedback API documents. It accepts any text, so everything else reads as OTHER."""

    HOTFIX_DRIFT = "HOTFIX_DRIFT"
    WRONG_CITATION = "WRONG_CITATION"
    MISSING_DOC = "MISSING_DOC"
    WRONG_REPOSITORY = "WRONG_REPOSITORY"
    OTHER = "OTHER"


# Every 3E template, by name: a new one has no kind until someone decides on it here.
RETROSPECTIVE_KINDS: Mapping[str, CandidateKind] = MappingProxyType({
    FaultCode.INTEGRITY.value: CandidateKind.LEARNED_RULE,
    FaultCode.SCOPE.value: CandidateKind.LEARNED_RULE,
    FaultCode.UNSAFE.value: CandidateKind.LEARNED_RULE,
    FaultCode.TIMEOUT.value: CandidateKind.LEARNED_RULE,
    FaultCode.UNAVAILABLE.value: CandidateKind.LEARNED_RULE,
    "verification_failed": CandidateKind.LEARNED_RULE,
    "recovered": CandidateKind.LEARNED_RULE,
    "verified": CandidateKind.LEARNED_RULE,
})
# Where each kind of signal comes from, and the only codes it can carry.
_ORIGINS: Mapping[CandidateKind, tuple[EvidenceSource, frozenset[str]]] = MappingProxyType({
    CandidateKind.LEARNED_RULE: (EvidenceSource.LEDGER, frozenset(RETROSPECTIVE_KINDS)),
    CandidateKind.EVAL_CASE: (EvidenceSource.USER_TEXT, frozenset(FeedbackReason)),
    CandidateKind.KNOWLEDGE: (EvidenceSource.DOCUMENT, frozenset(DriftStatus) - {DriftStatus.SYNCED}),
})


class _Value(BaseModel):
    # The input stays out of error messages: a value that was refused may be private.
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True, hide_input_in_errors=True)


class TaskLineage(_Value):
    """What the host knows about the task of a run. TaskRelation.UNKNOWN is the answer when it is not certain."""

    task_key: str
    origin_task_key: str
    relation: TaskRelation
    origin_candidate_id: Name | None  # set when the task came out of an improvement candidate


class ImprovementSignal(_Value):
    """One observation as ids, codes, digests and a time. The kind alone decides the source, and with it the trust."""

    signal_id: Name
    kind: CandidateKind
    reason: Name  # for LEARNED_RULE the key of the fixed text in retrospective.TEMPLATES
    scope: AccessScope
    content_digest: Digest
    observed_at: Moment
    source_sha: Annotated[str, StringConstraints(pattern=_SHA)] | None = None  # the code a document lags behind
    lineage: TaskLineage | None = None

    @model_validator(mode="after")
    def _known(self) -> Self:
        if self.kind not in _ORIGINS or self.reason not in _ORIGINS[self.kind][1]:
            raise ValueError("this kind of signal does not have this reason")
        if (self.lineage is not None) is not (self.kind is CandidateKind.LEARNED_RULE):
            raise ValueError("a run has a task lineage, and nothing else does")
        if self.lineage:
            self.evidence_ref()  # refuses a lineage that contradicts itself
        return self

    @property
    def source(self) -> EvidenceSource:
        return _ORIGINS[self.kind][0]

    @property
    def trust_level(self) -> TrustLevel:
        return TrustLevel.TRUSTED if self.lineage else TrustLevel.UNTRUSTED

    def evidence_ref(self, *, examined_in: str | None = None) -> EvidenceRef:
        """This signal as evidence of a candidate.

        A report or a document belongs to no task. The caller names the one in which it is examined, and the
        relation stays unknown, so policy.py never counts it as an occurrence of its own.
        """
        if (self.lineage is None) is (examined_in is None):
            raise ValueError("examined_in is for a signal without a task, and only for that")
        task = self.lineage or TaskLineage(
            task_key=examined_in, origin_task_key=examined_in, relation=TaskRelation.UNKNOWN, origin_candidate_id=None)
        return EvidenceRef(
            evidence_id=self.signal_id, source=self.source, scope=self.scope, content_digest=self.content_digest,
            observed_at=self.observed_at, **dict(task))


class AlertCode(StrEnum):
    TOKEN_SPIKE = "token_spike"
    FAILURE_RATE = "failure_rate"
    PROVIDER_INCIDENT = "provider_incident"


class TelemetryAlert(_Value):
    """Something for a report about the whole tenant. It has no evidence, so no candidate can be built on it."""

    tenant_id: Name
    source: Literal["llm_token_usage", "orchestration_usage", "provider_incidents"]
    code: AlertCode
    observed_at: Moment
    failures: Count
    calls: Count | None = None
    tokens: Count | None = None  # calls that were not measured are left out
    baseline_daily_tokens: Count | None = None
    operation: Literal[tuple(OPERATIONS)] | None = None  # type: ignore[valid-type]
    reason: Literal[tuple(REASONS)] | None = None  # type: ignore[valid-type]
    http_status: Count | None = None
    recovered: bool | None = None


class SignalReport(_Value):
    signals: tuple[ImprovementSignal, ...]
    alerts: tuple[TelemetryAlert, ...]
    truncated: bool  # there were more reports or documents than the limit


class ScopeViolation(PermissionError):
    """The database returned a row that the caller may not see. Nothing of the read is used."""


class Cursor(Protocol):
    def fetchall(self) -> list[Any]: ...


class Connection(Protocol):
    """What is used of a psycopg connection. Its rows have to be mappings (`dict_row`)."""

    def execute(self, query: Any, params: Any = None, /) -> Cursor: ...


_BEGIN = "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"
_ENTER = "SELECT set_config('app.tenant_id', %(tenant)s, true), current_setting('transaction_read_only') AS read_only"
# The time is that of the question: when the report came in is not recorded.
_FEEDBACK = """SELECT trace_id, tenant_id, workspace_id, user_id, created_at,
           CASE WHEN feedback_reason = ANY(%(reasons)s::text[]) THEN feedback_reason ELSE 'OTHER' END AS reason
    FROM public.query_traces
    WHERE tenant_id = %(tenant)s AND workspace_id = %(workspace)s AND user_id = %(user)s
      AND feedback = 'down' AND created_at >= now() - make_interval(days => %(days)s)
    ORDER BY created_at DESC, trace_id LIMIT %(fetch)s"""
_DRIFT = f"""SELECT id, tenant_id, workspace_id, tier, owner_id, allowed_roles, scope_labels, status, effective_date,
           drift_status, updated_at, CASE WHEN latest_code_sha ~ '{_SHA}' THEN latest_code_sha END AS source_sha
    FROM public.documents
    WHERE tenant_id = %(tenant)s AND workspace_id = %(workspace)s
      AND status = 'active' AND drift_status <> 'synced' AND scope_labels <@ %(context)s::jsonb
      AND (tier = 'company' OR (tier = 'personal' AND owner_id = %(user)s)
           OR (tier = 'group' AND allowed_roles && %(roles)s::text[]))
    ORDER BY updated_at DESC, id LIMIT %(fetch)s"""
# `age` counts whole days back from now: 0 is the last 24 hours, 1 to 7 are the baseline.
_USAGE = """SELECT %(tenant)s::text AS tenant_id, now() AS read_at, count(*) FILTER (WHERE age = 0) AS calls,
           count(*) FILTER (WHERE age = 0 AND failed) AS failures,
           COALESCE(sum(tokens) FILTER (WHERE age = 0), 0)::bigint AS tokens,
           COALESCE(sum(tokens) FILTER (WHERE age > 0), 0)::bigint AS baseline_tokens,
           count(DISTINCT age) FILTER (WHERE age > 0 AND tokens IS NOT NULL) AS baseline_days
    FROM (SELECT floor(extract(epoch FROM now() - {time}) / 86400) AS age, {failed} AS failed, {tokens} AS tokens
          FROM public.{table}
          WHERE tenant_id = %(tenant)s AND {time} > now() - interval '8 days' AND {time} <= now()) AS seen"""
_USAGE_QUERIES = {
    "llm_token_usage": _USAGE.format(table="llm_token_usage", time="created_at", failed="failed", tokens="total_tokens"),
    "orchestration_usage": _USAGE.format(  # a run is stored in one of two forms, see domain/run_usage.py
        table="orchestration_usage", time="ended_at", failed="metrics->>'result' = 'failed'",
        tokens="COALESCE(metrics->>'input_tokens', metrics->'tokens'->>'input')::bigint"
               " + COALESCE(metrics->>'output_tokens', metrics->'tokens'->>'output')::bigint"),
}
_INCIDENTS = """SELECT tenant_id, operation, reason, http_status, failures, last_failed_at,
           recovered_at IS NOT NULL AS recovered
    FROM public.provider_incidents
    WHERE tenant_id = %(tenant)s
      AND (recovered_at IS NULL OR last_failed_at >= now() - make_interval(days => %(days)s))
    ORDER BY operation"""


def _sha256(*parts: object) -> str:
    text = json.dumps(["knowgate.improve.signals.v1", *parts], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def acl_signature(
    tenant_id: str, workspace_id: str, tier: KnowledgeTier, *, owner_id: str = "", roles: Iterable[str] = (),
    labels: Mapping[str, Any] = MappingProxyType({}),
) -> str:
    """The same for everything the same people can see. The owner and the roles count only in the tier that uses them."""
    readers = {KnowledgeTier.PERSONAL: [owner_id], KnowledgeTier.GROUP: sorted(set(roles)), KnowledgeTier.COMPANY: []}
    return f"acl:{_sha256(tenant_id, workspace_id, tier.value, readers[tier], dict(labels))}"


def _own_scope(principal: Principal) -> AccessScope:
    """What only this user can see. Refuses a principal without a tenant, workspace or user."""
    if not all(re.search(r"\S", value) for value in (principal.tenant_id, principal.workspace_id, principal.user_id)):
        raise ValueError("a principal needs a tenant, a workspace and a user")
    signature = acl_signature(
        principal.tenant_id, principal.workspace_id, KnowledgeTier.PERSONAL, owner_id=principal.user_id)
    return AccessScope(tenant_id=principal.tenant_id, workspace_id=principal.workspace_id, acl_signature=signature,
                       status=DocumentStatus.ACTIVE, effective_date=None)


def _require(allowed: bool) -> None:
    if not allowed:
        raise ScopeViolation("the database returned a row outside the requested scope")


def _feedback_signal(row: Row, principal: Principal, scope: AccessScope) -> ImprovementSignal:
    _require((row["tenant_id"], row["workspace_id"], row["user_id"])
             == (principal.tenant_id, principal.workspace_id, principal.user_id))
    trace_id = str(UUID(str(row["trace_id"])))
    return ImprovementSignal(
        signal_id=f"trace:{trace_id}", kind=CandidateKind.EVAL_CASE, reason=row["reason"], scope=scope,
        content_digest=f"sha256:{_sha256('feedback', trace_id, row['reason'])}", observed_at=row["created_at"])


def _drift_signal(row: Row, principal: Principal) -> ImprovementSignal:
    tier, roles, labels = KnowledgeTier(row["tier"]), row["allowed_roles"], row["scope_labels"]
    _require(
        (row["tenant_id"], row["workspace_id"], row["status"])
        == (principal.tenant_id, principal.workspace_id, DocumentStatus.ACTIVE)
        and labels.items() <= principal.context.items()
        and (tier is KnowledgeTier.COMPANY
             or (tier is KnowledgeTier.PERSONAL and row["owner_id"] == principal.user_id)
             or (tier is KnowledgeTier.GROUP and not set(roles).isdisjoint(principal.roles))))
    document_id, effective = str(UUID(str(row["id"]))), row["effective_date"]
    scope = AccessScope(
        tenant_id=row["tenant_id"], workspace_id=row["workspace_id"], status=DocumentStatus.ACTIVE,
        effective_date=effective, acl_signature=acl_signature(
            row["tenant_id"], row["workspace_id"], tier, owner_id=row["owner_id"], roles=roles, labels=labels))
    shown = effective.isoformat() if isinstance(effective, date) else None
    return ImprovementSignal(
        signal_id=f"document:{document_id}", kind=CandidateKind.KNOWLEDGE, reason=row["drift_status"], scope=scope,
        content_digest=f"sha256:{_sha256('drift', document_id, row['drift_status'], row['source_sha'], shown)}",
        observed_at=row["updated_at"], source_sha=row["source_sha"])


def _usage_alerts(source: str, row: Row) -> Iterator[TelemetryAlert]:
    days = row["baseline_days"]
    daily = row["baseline_tokens"] // days if days >= MIN_BASELINE_DAYS else None  # too few days say nothing
    found = {
        AlertCode.TOKEN_SPIKE: daily is not None and row["tokens"] >= max(MIN_SPIKE_TOKENS, SPIKE_FACTOR * daily),
        AlertCode.FAILURE_RATE: row["calls"] >= MIN_CALLS_FOR_FAILURES and 2 * row["failures"] >= row["calls"],
    }
    for code in (code for code, hit in found.items() if hit):
        yield TelemetryAlert(
            tenant_id=row["tenant_id"], source=source, code=code, observed_at=row["read_at"], calls=row["calls"],
            failures=row["failures"], tokens=row["tokens"], baseline_daily_tokens=daily)


def _incident_alert(row: Row) -> TelemetryAlert:
    return TelemetryAlert(
        source="provider_incidents", code=AlertCode.PROVIDER_INCIDENT, observed_at=row["last_failed_at"],
        **{name: row[name] for name in ("tenant_id", "operation", "reason", "http_status", "failures", "recovered")})


class SignalReader:
    """Reads the reports, documents and telemetry in one read-only transaction on a single snapshot.

    `connect` opens a transaction for the length of its block, for example `PostgresKnowledgeRepository._connect`.
    """

    def __init__(self, connect: Callable[[], AbstractContextManager[Connection]]) -> None:
        self._connect = connect

    @contextmanager
    def _transaction(self, tenant_id: str) -> Iterator[Connection]:
        with self._connect() as conn:
            conn.execute(_BEGIN)  # PostgreSQL refuses it once the transaction has read or written anything
            [state] = conn.execute(_ENTER, {"tenant": tenant_id}).fetchall()
            if state["read_only"] != "on":  # with autocommit SET TRANSACTION only warns and changes nothing
                raise PermissionError("signals are read only in a read-only transaction")
            yield conn

    def read(self, principal: Principal, *, days: int = 30, limit: int = 200) -> SignalReport:
        """What this user may see. `limit` holds for reports and for documents, newest first.

        `days` is how far back reports and recovered incidents go; a document counts as long as it is drifting.
        """
        if type(days) is not int or type(limit) is not int or not (1 <= days <= MAX_DAYS and 1 <= limit <= MAX_ROWS):
            raise ValueError(f"days must be from 1 to {MAX_DAYS} and limit from 1 to {MAX_ROWS}")
        own = _own_scope(principal)
        params = {
            "tenant": principal.tenant_id, "workspace": principal.workspace_id, "user": principal.user_id,
            "roles": list(principal.roles), "context": json.dumps(principal.context), "days": days,
            "fetch": limit + 1, "reasons": [reason.value for reason in FeedbackReason],
        }
        with self._transaction(principal.tenant_id) as conn:
            feedback, drift, incidents = (
                conn.execute(query, params).fetchall() for query in (_FEEDBACK, _DRIFT, _INCIDENTS))
            usage = {name: conn.execute(query, params).fetchall() for name, query in _USAGE_QUERIES.items()}
        signals = (*(_feedback_signal(row, principal, own) for row in feedback[:limit]),
                   *(_drift_signal(row, principal) for row in drift[:limit]))
        alerts = (*(alert for name, rows in usage.items() for row in rows for alert in _usage_alerts(name, row)),
                  *map(_incident_alert, incidents))
        _require(all(alert.tenant_id == principal.tenant_id for alert in alerts))
        return SignalReport(signals=signals, alerts=alerts, truncated=max(len(feedback), len(drift)) > limit)


class _Dated:
    """The 3E reader, remembering when the task it read had last changed."""

    def __init__(self, reader: RetrospectiveReader) -> None:
        self._reader = reader
        self.last: RunFacts | None = None

    def identity(self, principal: Principal, task_key: str) -> TaskIdentity | None:
        return self._reader.identity(principal, task_key)

    def facts(self, tenant_id: str, task_key: str) -> RunFacts | None:
        self.last = self._reader.facts(tenant_id, task_key)
        return self.last


def retrospective_signals(
    reader: RetrospectiveReader, principal: Principal, binding: PlanBinding, lineage: TaskLineage,
) -> tuple[ImprovementSignal, ...]:
    """The 3E suggestions of one task as trusted signals. 3E decides alone whether the ledger supports any."""
    if lineage.task_key != binding.task_key:
        raise ValueError("the lineage is about another task")
    scope, dated = _own_scope(principal), _Dated(reader)
    return tuple(
        ImprovementSignal(
            signal_id=f"retrospective:{found.candidate_id}", kind=RETROSPECTIVE_KINDS[found.kind], reason=found.kind,
            scope=scope, content_digest=f"sha256:{found.candidate_id}",  # a digest over the task and its records
            observed_at=dated.last.updated_at, lineage=lineage)
        for found in extract_candidates(dated, principal, binding))
