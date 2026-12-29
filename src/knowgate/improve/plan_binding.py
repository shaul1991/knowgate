"""The host side of the 3E signals: keeps each enrolled plan with its lineage, and reads the finished runs back.

The execution ledger knows a plan only by its digest. `record_plan` saves the PlanBinding next to it when a cycle
enrols the plan; `ledger_signals` builds it again and hands it to retrospective.py, which accepts it only if its digest
is the one in the ledger. Only what may support a suggestion is saved: a task of exactly one personal area, and no
plan or ticket label that looks like it holds a secret. The text of a plan never reaches a signal.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Iterator, Mapping
from typing import Any

from psycopg.types.json import Jsonb

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain.models import Principal
from knowgate.domain.secret_text import has_any_secret_in_full
from knowgate.improve.signals import (
    ImprovementSignal,
    SignalReader,
    TaskLineage,
    retrospective_signals,
)
from knowgate.improve.types import TaskRelation
from knowgate.tasks.execution_store import PostgresExecutionStore
from knowgate.tasks.models import TaskItem
from knowgate.tasks.plan import ExecutionPlan
from knowgate.tasks.policy import PolicyFloor
from knowgate.tasks.retrospective import (
    PostgresRetrospectiveReader,
    TaskIdentity,
    _eligible,
)
from knowgate.tasks.runner import PlanBinding

logger = logging.getLogger(__name__)
MAX_TASKS = 200
_FOLLOWUP = re.compile(r"^\s*Follow-up from ([A-Z][A-Z0-9_]{1,15}-[0-9]{1,8})\s*$", re.MULTILINE)  # tasks/service.py writes it
_CANDIDATE = re.compile(r"\bimprove:[0-9a-f]{32}\b")
_SAVE = """INSERT INTO public.task_execution_plans
               (tenant_id, task_key, user_id, labels, binding, relation, origin_task_key, origin_candidate_id)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING"""
# The same work in the same repository is a rerun of the task that had it first, whatever its ticket says.
_PLANS = """SELECT * FROM (
        SELECT p.*, n.repo, first_value(p.task_key) OVER (
                   PARTITION BY n.repo, p.binding->'plan'->'nodes' ORDER BY p.recorded_at, p.task_key) AS first_key
        FROM public.task_execution_plans p JOIN public.task_execution_nodes n USING (tenant_id, task_key, node_id)
        WHERE p.tenant_id = %(tenant)s) AS plans
    WHERE user_id = %(user)s ORDER BY recorded_at DESC, task_key LIMIT %(limit)s"""


def lineage_of(issue: TaskItem) -> TaskLineage:
    """What the ticket says about where the task comes from. Any hint that is not the follow-up mark makes it UNKNOWN."""
    text = f"{issue.summary}\n{issue.description}"
    marked = set(_FOLLOWUP.findall(text)) - {issue.key}
    mentioned = {key.upper() for key in re.findall(rf"\b{re.escape(issue.key.partition('-')[0])}-[0-9]+\b", text, re.IGNORECASE)}
    made_by = _CANDIDATE.search(f"{text}\n{' '.join(issue.labels)}")
    origin, relation = issue.key, TaskRelation.ORIGIN
    if len(marked) == 1:
        origin, relation = marked.pop(), TaskRelation.FOLLOWUP
    elif marked or issue.parent_key or mentioned - {issue.key}:
        relation = TaskRelation.UNKNOWN
    return TaskLineage(task_key=issue.key, origin_task_key=origin, relation=relation,
                       origin_candidate_id=made_by and made_by.group())


def _texts(value: object) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping | list):
        for item in [*value, *value.values()] if isinstance(value, Mapping) else value:
            yield from _texts(item)


def record_plan(
    store: PostgresExecutionStore, principal: Principal, identity: TaskIdentity | None, binding: PlanBinding, issue: TaskItem,
) -> bool:
    """Save an enrolled plan once. False, and nothing saved, for a task that may never support a suggestion."""
    if not _eligible(identity, principal, binding):
        return False
    saved = {
        "plan": binding.plan.to_dict(), "labels": list(binding.labels),
        "delegation": None if binding.delegation is None else PolicyFloor.strict(binding.delegation).name,
        "effects": {name: list(kinds) for name, kinds in binding.effects.items()}}
    everything = {"binding": saved, "ticket": list(identity.labels)}
    # As JSON, where a name and its value stand together, and text by text, because JSON escapes can hide a secret.
    if any(map(has_any_secret_in_full, (json.dumps(everything, ensure_ascii=False), *_texts(everything)))):
        return False
    lineage = lineage_of(issue)
    with store._tx(binding.tenant_id) as cur:
        cur.execute(_SAVE, (binding.tenant_id, binding.task_key, identity.user_id, list(identity.labels), Jsonb(saved),
                            lineage.relation.value, lineage.origin_task_key, lineage.origin_candidate_id))
    return True


def _binding(row: Mapping[str, Any]) -> PlanBinding:
    saved = row["binding"]
    return PlanBinding(
        row["tenant_id"], row["task_key"], row["repo"], ExecutionPlan.from_dict(saved["plan"]), tuple(saved["labels"]),
        saved["delegation"], saved["effects"])


def _lineage(row: Mapping[str, Any]) -> TaskLineage:
    origin, relation = row["origin_task_key"], TaskRelation(row["relation"])
    if relation is TaskRelation.ORIGIN and row["first_key"] != row["task_key"]:
        origin, relation = row["first_key"], TaskRelation.RERUN
    return TaskLineage(task_key=row["task_key"], origin_task_key=origin, relation=relation,
                       origin_candidate_id=row["origin_candidate_id"])


def ledger_signals(
    repo: PostgresKnowledgeRepository, principal: Principal, *, profile: str, limit: int = MAX_TASKS,
) -> tuple[ImprovementSignal, ...]:
    """The 3E suggestions of this user's newest enrolled tasks. `profile` is that of the instance that asks.

    Every read is a read-only transaction. The labels are those of the enrolment; the tracker is not asked again.
    """
    with SignalReader(repo._connect)._transaction(principal.tenant_id) as conn:
        rows = conn.execute(_PLANS, {"tenant": principal.tenant_id, "user": principal.user_id, "limit": limit}).fetchall()
    found: list[ImprovementSignal] = []
    for row in rows:
        known = TaskIdentity(row["tenant_id"], row["task_key"], row["user_id"], profile, tuple(row["labels"]))
        reader = PostgresRetrospectiveReader(repo, lambda _principal, _key, known=known: known)
        try:
            binding, lineage = _binding(row), _lineage(row)
        except (KeyError, TypeError, ValueError) as exc:  # one unreadable plan must not stop the others
            logger.warning("A stored plan could not be read: %s", type(exc).__name__)
            continue
        found += retrospective_signals(reader, principal, binding, lineage)
    return tuple(found)
