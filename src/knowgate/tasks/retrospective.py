"""Turns one task's finished runs into quality-check suggestions for its owner to review. Read-only.

A suggestion is one of the fixed texts in TEMPLATES. What happened only decides which text applies and how many
records support it, so nothing from the tracker, a prompt, a path or an error message can reach the output.
Nothing is saved: adding a suggestion as a rule is a separate request through the learned-rule checks.

A completed task counts when its current completion rests on trusted evidence that still matches the ledger. Before
that, a failed node counts when its latest attempt has the fault that stopped it or an independent failing
verification. Earlier attempts are known only from faults and evidence that name them, never from the attempt number.
Everything else gives no suggestion: another plan, unknown eligibility, an unconfirmed effect, an unreadable record.
An unreadable rule history does too, because a suggestion the owner has already turned down could not be recognised.
"""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Protocol

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain.models import Principal
from knowgate.status.learned import LearnedRuleInput, duplicate_guidance
from knowgate.tasks.completion import _REQUIREMENT, _record, _verdict
from knowgate.tasks.cycle_types import MAX_FAULTS, FaultCode, FaultSeverity
from knowgate.tasks.evidence import evaluate_evidence
from knowgate.tasks.models import TASK_KEY_RE, CompletionRecord, TrustedVerification
from knowgate.tasks.scheduler import PLAN_NODE, Scheduler
from knowgate.tasks.service import _usage_mode

if TYPE_CHECKING:
    from knowgate.tasks.runner import PlanBinding

logger = logging.getLogger(__name__)
Row = dict[str, Any]
MAX_CANDIDATES = 50
MAX_REFS = 8
TEMPLATE_VERSION = "knowgate:retrospective:v1"  # part of every candidate id: raise it when a text changes


@dataclass(frozen=True, slots=True)
class Template:
    title: str
    description: str
    tags: tuple[str, ...]


# In the order they are returned. Each text has to pass the learned-rule checks (LearnedRuleInput.parse).
TEMPLATES: Mapping[str, Template] = MappingProxyType({
    FaultCode.INTEGRITY.value: Template(
        "달라진 기준 커밋 재확인",
        "기준 내용이 달라졌으면 최신 커밋을 다시 읽고 그 커밋에서 나온 검증 결과인지 대조한다.", ("drift", "verification")),
    FaultCode.SCOPE.value: Template(
        "변경 범위 대조", "결과를 보고하기 전에 실제로 바뀐 파일 목록을 계획한 범위와 대조한다.", ("scope", "planning")),
    FaultCode.UNSAFE.value: Template(
        "중단 조건 사전 점검", "되돌리기 어려운 단계는 시작하기 전에 중단 조건과 되돌릴 방법을 점검한다.", ("safety", "planning")),
    FaultCode.TIMEOUT.value: Template(
        "시간 초과 뒤 반영 여부 확인",
        "시간 초과로 끝난 쓰기는 다시 시도하기 전에 영수증과 실제 반영 상태를 대조한다.", ("timeout", "retry")),
    FaultCode.UNAVAILABLE.value: Template(
        "재시도 전 응답 여부 확인", "응답하지 않는 대상은 다시 시도하기 전에 상태와 원인을 먼저 확인한다.", ("availability", "retry")),
    "verification_failed": Template(
        "실패한 검증 재현", "독립 검증이 실패하면 같은 커밋에서 실패를 재현하고 고친 커밋에서 다시 검증한다.", ("verification", "failure")),
    "recovered": Template(
        "복구 뒤 독립 검증 유지", "재시도로 복구한 작업도 처음과 같은 독립 검증을 통과했는지 확인한다.", ("verification", "retry")),
    "verified": Template(
        "완료 전 증거 커밋 대조", "작업을 끝내기 전에 독립 검증 증거가 현재 커밋에서 나왔는지 대조한다.", ("verification", "completion")),
})


@dataclass(frozen=True, slots=True)
class Candidate:
    """A suggestion for the owner. The references are digests: they match ledger records and say nothing else."""

    candidate_id: str
    kind: str
    title: str
    description: str
    tags: tuple[str, ...]
    supporting_count: int
    evidence_refs: tuple[str, ...]  # at most MAX_REFS of the supporting records
    review_required: bool = field(default=True, init=False)  # no caller can waive it


@dataclass(frozen=True, slots=True)
class TaskIdentity:
    """What the host has just verified: this user owns this task, in an allowed project, under these labels."""

    tenant_id: str
    task_key: str
    user_id: str
    profile: str  # the instance profile; only "personal" is eligible
    labels: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class RunFacts:
    """One task as a single snapshot. The rows are keyed by column name."""

    claimed_by: str | None
    updated_at: datetime
    completion: CompletionRecord | None
    nodes: tuple[Row, ...]
    evidence: tuple[Row, ...]
    faults: tuple[Row, ...]
    unresolved: frozenset[str]  # nodes with an external effect whose outcome is not confirmed
    guidance: tuple[Row, ...]  # title and description of every rule there is or ever was


class RetrospectiveReader(Protocol):
    """Where the facts come from. Either method may raise or return None: both mean no suggestion."""

    def identity(self, principal: Principal, task_key: str) -> TaskIdentity | None: ...

    def facts(self, tenant_id: str, task_key: str) -> RunFacts | None: ...


_STATE = "SELECT claimed_by_user, completion, updated_at FROM public.task_hub_state WHERE tenant_id = %s AND task_key = %s"
_NODES = "SELECT * FROM public.task_execution_nodes WHERE tenant_id = %s AND task_key = %s ORDER BY node_id"
_EVIDENCE = """SELECT * FROM public.task_execution_evidence WHERE tenant_id = %s AND task_key = %s
               ORDER BY recorded_at, evidence_digest"""
_FAULTS = "SELECT * FROM public.task_execution_faults WHERE tenant_id = %s AND task_key = %s ORDER BY node_id, seq"
_UNRESOLVED = """SELECT DISTINCT node_id FROM public.task_execution_effects
                 WHERE tenant_id = %s AND task_key = %s AND status <> 'confirmed'"""
# More than apply_learned compares with: text an agent has since revised is superseded guidance as well.
_GUIDANCE = """SELECT title, description FROM public.operating_rules WHERE tenant_id = %(tenant)s
    UNION SELECT before_rule->>'title', before_rule->>'description' FROM public.operating_rule_history
          WHERE tenant_id = %(tenant)s AND before_rule IS NOT NULL
    UNION SELECT after_rule->>'title', after_rule->>'description' FROM public.operating_rule_history
          WHERE tenant_id = %(tenant)s AND after_rule IS NOT NULL"""


class PostgresRetrospectiveReader:
    """Reads the ledger in one transaction that PostgreSQL itself keeps read-only and on a single snapshot.

    `identify` is the host's own check of tenant, project, owner and labels. There is no default that allows.
    """

    def __init__(self, repo: PostgresKnowledgeRepository, identify: Callable[[Principal, str], TaskIdentity | None]) -> None:
        self._repo, self._identify = repo, identify

    def identity(self, principal: Principal, task_key: str) -> TaskIdentity | None:
        return self._identify(principal, task_key)

    def facts(self, tenant_id: str, task_key: str) -> RunFacts | None:
        task = (tenant_id, task_key)
        with self._repo._connect() as conn:
            conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")  # before anything is read
            conn.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            state = conn.execute(_STATE, task).fetchone()
            if state is None:
                return None
            nodes, evidence, faults, unresolved = (
                tuple(conn.execute(query, task).fetchall()) for query in (_NODES, _EVIDENCE, _FAULTS, _UNRESOLVED)
            )
            guidance = tuple(conn.execute(_GUIDANCE, {"tenant": tenant_id}).fetchall())
        completion = state["completion"]
        return RunFacts(
            claimed_by=state["claimed_by_user"], updated_at=state["updated_at"],
            completion=None if completion is None else CompletionRecord.model_validate(completion),
            nodes=nodes, evidence=evidence, faults=faults,
            unresolved=frozenset(row["node_id"] for row in unresolved), guidance=guidance,
        )


@dataclass(frozen=True, slots=True)
class _Finding:
    kind: str
    node_id: str
    attempt: int
    refs: frozenset[str]


def _digest(value: object) -> str:
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _evidence_ref(row: Row) -> str:
    return f"evidence:{row['evidence_digest']}"


def _fault_ref(row: Row) -> str:
    """A fault has no digest of its own. The random lease id in it keeps the reference from being guessed."""
    names = ("tenant_id", "task_key", "node_id", "seq", "attempt", "lease_id", "plan_digest", "severity", "code")
    return f"fault:{_digest([str(row[name]) for name in names])}"


def _eligible(identity: TaskIdentity | None, principal: Principal, binding: PlanBinding) -> bool:
    """Only a task the host vouches for, of exactly one personal area. Labels bound to the plan count as well."""
    if type(identity) is not TaskIdentity or TASK_KEY_RE.fullmatch(binding.task_key) is None:
        return False
    if (identity.tenant_id, identity.task_key, identity.user_id) != (binding.tenant_id, binding.task_key, principal.user_id):
        return False
    labels = [label.strip().lower() for label in (*identity.labels, *binding.labels)]
    return principal.tenant_id == binding.tenant_id and identity.profile == "personal" and _usage_mode(labels) == "full"


def _work_nodes(facts: RunFacts, plan: Scheduler) -> dict[str, Row] | None:
    """The task's work nodes, if the ledger holds exactly this plan and its plan row was never touched."""
    rows = {row["node_id"]: row for row in facts.nodes}
    bound = rows.pop(PLAN_NODE, None)
    if bound is None or (bound["repo"], bound["depends_on"], bound["status"], bound["attempt"], bound["lease_id"]) != (
        plan.repo, [plan.digest], "pending", 0, None,
    ):
        return None
    found = {name: (row["repo"], row["write_paths"], row["depends_on"]) for name, row in rows.items()}
    return rows if found == plan._expected() else None


def _result(node: Row, row: Row, digest: str) -> str | None:
    """The ledger result of an independent verification of this very attempt and plan, or None when it is not one."""
    record = _record(row)
    current = record.binding.model_copy(update={
        "tenant_id": node["tenant_id"], "task_key": node["task_key"], "node_id": node["node_id"], "repo": node["repo"],
        "attempt": node["attempt"], "lease_id": str(node["lease_id"]), "head_sha": node["head_sha"] or "",
        "contract_digest": f"sha256:{digest}",
    })
    judged = evaluate_evidence(requirement=_REQUIREMENT, current=current, implementer=node["holder"] or "", records=[record])
    if judged.satisfied:
        return "pass"
    failed = not judged.problems and [item.reasons for item in judged.rejections] == [("outcome_not_passed",)]
    return row["result"] if failed else None


def _terminal(fault: Row) -> bool:
    return fault["severity"] == FaultSeverity.P0 or fault["seq"] == MAX_FAULTS


def _consistent(node: Row, faults: list[Row], user_id: str, digest: str) -> bool:
    """The faults are this user's and this plan's, count up without a gap, and only the last one may stop the node."""
    attempts = [fault["attempt"] for fault in faults]
    return (
        [fault["seq"] for fault in faults] == list(range(1, len(faults) + 1))
        and attempts == sorted(set(attempts)) and all(attempt <= node["attempt"] for attempt in attempts)
        and all((fault["user_id"], fault["plan_digest"]) == (user_id, digest) for fault in faults)
        and all((fault["attempt"] == node["attempt"]) == (fault["lease_id"] == node["lease_id"]) for fault in faults)
        and not any(_terminal(fault) for fault in faults[:-1])
    )


def _failure(node: Row, rows: list[Row], faults: list[Row], digest: str) -> _Finding | None:
    if node["status"] != "failed" or node["lease_id"] is None or node["lease_expires_at"] is not None:
        return None  # not finished, or an attempt is still open
    failing = [row for row in rows if _result(node, row, digest) == "fail"]
    stopped = bool(faults) and _terminal(faults[-1])
    if stopped and faults[-1]["attempt"] != node["attempt"]:
        return None  # an attempt was made after the stop, so the fault does not describe the latest one
    if not stopped and not failing:
        return None
    refs = frozenset([*map(_fault_ref, faults), *map(_evidence_ref, failing)])
    return _Finding(faults[-1]["code"] if stopped else "verification_failed", node["node_id"], node["attempt"], refs)


def _success(node: Row, rows: list[Row], faults: list[Row], digest: str, cited: set[str]) -> _Finding | None:
    if node["status"] != "done" or node["lease_expires_at"] is not None or any(
        _terminal(fault) or fault["attempt"] == node["attempt"] for fault in faults
    ):
        return None
    problems, accepted = _verdict(node, rows, None)  # the completion gate's own judgement
    accepted = [row for row in accepted if row["evidence_digest"] in cited and _result(node, row, digest) == "pass"]
    if problems or not accepted:
        return None
    earlier = [
        row for row in rows if row["attempt"] < node["attempt"] and row["lease_id"] != node["lease_id"]
        and row["evidence_digest"] not in cited  # a completion that cites a failure is not borne out by it
        and _result({**node, **{name: row[name] for name in ("attempt", "lease_id", "head_sha")}}, row, digest) == "fail"
    ]
    refs = frozenset([*map(_evidence_ref, [*accepted, *earlier]), *map(_fault_ref, faults)])
    return _Finding("recovered" if faults or earlier else "verified", node["node_id"], node["attempt"], refs)


def _findings(facts: RunFacts, plan: Scheduler, user_id: str) -> list[_Finding]:
    nodes, completion, digest = _work_nodes(facts, plan), facts.completion, plan.digest
    if nodes is None or facts.claimed_by not in (None, user_id):
        return []
    evidence, faults = ({name: [row for row in rows if row["node_id"] == name] for name in nodes} for rows in (facts.evidence, facts.faults))
    sound = {name for name, node in nodes.items() if _consistent(node, faults[name], user_id, digest)}
    if completion is None or completion.recorded_at != facts.updated_at:  # not completed, or taken up again since
        found = [_failure(nodes[name], evidence[name], faults[name], digest) for name in sorted(sound - facts.unresolved)]
        return [finding for finding in found if finding]
    # A completion is one claim about the whole task: every node has to bear it out, and every reference has to be found.
    verified = completion.verification
    if not isinstance(verified, TrustedVerification) or facts.unresolved or len(sound) != len(nodes) or verified.nodes != {
        f"{plan.task_key}/{name}": node["head_sha"] for name, node in nodes.items()
    }:
        return []
    cited = set(verified.evidence_digests)
    done = [_success(nodes[name], evidence[name], faults[name], digest, cited) for name in sorted(nodes)]
    known = {ref for finding in done if finding for ref in finding.refs}
    return [f for f in done if f] if all(done) and {f"evidence:{item}" for item in cited} <= known else []


def _candidates(findings: Iterable[_Finding], plan: Scheduler, guidance: Iterable[Row]) -> list[Candidate]:
    """One candidate per text, however many nodes support it, without the texts the owner has already had as a rule."""
    known, out = list(guidance), []
    if not all(isinstance(rule[name], str) for rule in known for name in ("title", "description")):
        return []  # an entry without its text cannot be compared
    grouped: dict[str, list[_Finding]] = {}
    for finding in findings:
        grouped.setdefault(finding.kind, []).append(finding)
    for kind, template in TEMPLATES.items():
        proposed = LearnedRuleInput(action="create", title=template.title, description=template.description)
        if kind not in grouped or any(duplicate_guidance(proposed, rule) for rule in known):
            continue
        refs = sorted(frozenset().union(*(finding.refs for finding in grouped[kind])))
        runs = sorted([finding.node_id, finding.attempt] for finding in grouped[kind])
        out.append(Candidate(
            _digest([TEMPLATE_VERSION, kind, plan.tenant_id, plan.task_key, runs, refs]), kind, template.title,
            template.description, template.tags, len(refs), tuple(refs[:MAX_REFS]),
        ))
    return out


def extract_candidates(
    reader: RetrospectiveReader, principal: Principal, binding: PlanBinding, *, limit: int = 20,
) -> tuple[Candidate, ...]:
    """Suggestions from this task's finished runs, in a stable order. Empty whenever anything about it is not certain."""
    if type(limit) is not int or not 1 <= limit <= MAX_CANDIDATES:
        raise ValueError(f"limit must be a whole number from 1 to {MAX_CANDIDATES}")
    try:
        if not _eligible(reader.identity(principal, binding.task_key), principal, binding):
            return ()
        # The scheduler knows what the ledger must hold for a plan. Without a store it can only be asked that.
        plan = Scheduler(None, binding.tenant_id, binding.task_key, binding.repo, binding.bound)  # type: ignore[arg-type]
        facts = reader.facts(binding.tenant_id, binding.task_key)
        found = [] if facts is None else _candidates(_findings(facts, plan, principal.user_id), plan, facts.guidance)
    except Exception as exc:  # noqa: BLE001 - whatever cannot be read supports nothing; the text may hold private data
        logger.warning("No retrospective suggestions, the task could not be read: %s", type(exc).__name__)
        return ()
    return tuple(found[:limit])
