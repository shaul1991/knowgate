"""Scheduler for a validated execution plan: which nodes may be handed to an executor now.

A plan (plan.py) is registered in the execution ledger (execution_store.py) once it has passed
validation, and every later question is answered from the ledger rows of that task, read in one
statement. A node is ready when all of its dependencies are done and the approval policy
(policy.py) lets its action run. A node that is running, failed, blocked or waiting for a decision
holds back only the nodes that depend on it; its siblings stay ready.

The ledger has no status of its own for "waiting for a decision", so that state is a blocked node
whose blocked_reason starts with WAITING_PREFIX. A node the policy stopped (POLICY_WAIT_PREFIX,
DENIED_PREFIX) is evaluated again on every look, because approvals and overrides change; any other
blocked or failed node stays where it is until someone asks for a retry.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from fnmatch import fnmatchcase
from typing import Any

from knowgate.tasks.execution_store import (
    ExecutionError,
    PostgresExecutionStore,
    normalize_path,
)
from knowgate.tasks.plan import (
    ExecutionPlan,
    InvalidPlanError,
    PlanNode,
    normalize_write_path,
    plan_digest,
    validate_plan,
)
from knowgate.tasks.policy import (
    DEFAULT_TABLE,
    NO_OVERRIDES,
    ActionPolicyTable,
    PolicyDecision,
    PolicyOverrides,
    decide,
)

Row = dict[str, Any]
WAITING_PREFIX = "waiting_decision:"
POLICY_WAIT_PREFIX = WAITING_PREFIX + "policy:"
DENIED_PREFIX = "policy_denied:"
_TASK_NODES = """SELECT *, (status = 'running' AND lease_expires_at > clock_timestamp()) AS held
                 FROM public.task_execution_nodes WHERE tenant_id = %s AND task_key = %s"""


class NodeState(StrEnum):
    PENDING = "pending"  # a dependency is not done
    READY = "ready"
    RUNNING = "running"  # an executor holds a live lease
    WAITING_DECISION = "waiting_decision"
    BLOCKED = "blocked"
    FAILED = "failed"
    DONE = "done"


@dataclass(frozen=True)
class NodeView:
    node_id: str
    state: NodeState
    reason: str = ""
    waits_on: tuple[str, ...] = ()
    decision: PolicyDecision | None = None  # set when the policy was evaluated for this view


def policy_reason(decision: PolicyDecision) -> str:
    """The inputs that set the required level, as the text kept in blocked_reason."""
    level = f"={decision.required.name}"
    return f"{decision.required.name} by " + ", ".join(why.removesuffix(level) for why in decision.reasons if why.endswith(level))


@dataclass(frozen=True)
class PolicyContext:
    """What the policy needs besides the node itself. `effects` lists each node's real effects by node_id."""

    table: ActionPolicyTable = DEFAULT_TABLE
    overrides: PolicyOverrides = NO_OVERRIDES
    labels: tuple[str, ...] = ()
    delegation: object = None
    effects: Mapping[str, Sequence[str]] = field(default_factory=dict)

    def decide(self, node: PlanNode, approvals: Iterable[object] = (), *, changed_paths: Iterable[str] | None = None) -> PolicyDecision:
        """Decide for the node's declared write paths, or for the files it really changed when given."""
        if changed_paths is None:
            declared = [normalize_write_path(raw) for raw in node.write_paths]
            paths = declared + self._inside(declared)
        else:
            paths = list(changed_paths)
        return decide(
            self.table, node.action_kind, effects=self.effects.get(node.node_id, ()), paths=paths, labels=self.labels,
            delegation=self.delegation, overrides=self.overrides, approvals=approvals,
        )

    def _inside(self, declared: Iterable[str]) -> list[str]:
        """A stand-in file for each policy glob that can match something under a declared directory.

        Declaring 'db' allows writing 'db/migrations/001.sql', which the glob 'db/migrations/*' guards
        although it does not match 'db'. A glob with a character class gets no stand-in; the files
        really changed are checked against it when the result is reported.
        """
        found: list[str] = []
        for path in declared:
            prefix = path.casefold() + "/"
            for glob in self.table.paths:
                literal = re.split(r"[*?\[]", glob, maxsplit=1)[0]
                stand_in = glob.replace("*", "x").replace("?", "x")
                reaches = literal.startswith(prefix) or (literal != glob and prefix.startswith(literal))
                if reaches and fnmatchcase(stand_in, glob):
                    found.append(stand_in)
        return found


class Scheduler:
    """One task's plan, bound to its tenant, repo and policy. Refuses a plan that fails validation."""

    def __init__(
        self, store: PostgresExecutionStore, tenant_id: str, task_key: str, repo: str, plan: ExecutionPlan,
        policy: PolicyContext | None = None,
    ) -> None:
        if not isinstance(plan, ExecutionPlan):
            raise InvalidPlanError("A scheduler needs an ExecutionPlan.")
        self.digest = plan_digest(plan)  # raises InvalidPlanError with every violation
        if not all(isinstance(value, str) and value.strip() for value in (tenant_id, task_key, repo)):
            raise ValueError("tenant_id, task_key and repo are required")
        self.store, self.tenant_id, self.task_key, self.repo, self.plan = store, tenant_id, task_key, repo, plan
        self.policy = PolicyContext() if policy is None else policy
        self.nodes = {node.node_id: node for node in plan.nodes}
        self._order = [node_id for wave in validate_plan(plan).waves for node_id in wave]
        # What each ledger row must hold for this plan, in the store's own spelling of a path.
        self._expected = {
            node.node_id: (
                repo, sorted({normalize_path(normalize_write_path(raw)) for raw in node.write_paths}),
                sorted(set(node.depends_on)),
            )
            for node in plan.nodes
        }

    def node(self, node_id: str) -> PlanNode:
        if node_id not in self.nodes:
            raise LookupError(f"Plan {self.plan.plan_id} has no node {node_id!r}")
        return self.nodes[node_id]

    def _rows(self, *, registered: bool = True) -> dict[str, Row]:
        """The task's ledger rows, after checking that they are this plan and nothing else."""
        with self.store._tx(self.tenant_id) as cur:
            rows = {row["node_id"]: row for row in cur.execute(_TASK_NODES, (self.tenant_id, self.task_key)).fetchall()}
        differs = sorted(
            name for name, row in rows.items()
            if self._expected.get(name) != (row["repo"], row["write_paths"], row["depends_on"])
        )
        if differs:
            raise ExecutionError(f"{self.task_key} is registered with a different plan: {', '.join(differs)}.")
        if registered and (missing := sorted(set(self._expected) - set(rows))):
            raise ExecutionError(f"{self.task_key} is not registered: {', '.join(missing)}. Register the plan first.")
        return rows

    def register(self) -> list[Row]:
        """Record the plan's nodes in the ledger, dependencies first. Registering again changes nothing."""
        self._rows(registered=False)  # refuse before writing anything when the task holds another plan
        return [
            self.store.add_node(
                self.tenant_id, self.task_key, node_id, repo=self.repo, write_paths=self._expected[node_id][1],
                depends_on=self._expected[node_id][2],
            )
            for node_id in self._order
        ]

    def views(
        self, *, approvals: Mapping[str, Iterable[object]] | None = None, retry: Collection[str] = (),
    ) -> dict[str, NodeView]:
        """The state of every node. `approvals` are by node_id; `retry` names failed or blocked nodes to run again."""
        rows = self._rows()
        done = {name for name, row in rows.items() if row["status"] == "done"}
        return {
            name: self._view(self.nodes[name], rows[name], done, list((approvals or {}).get(name, ())), name in retry)
            for name in sorted(rows)
        }

    def _view(self, node: PlanNode, row: Row, done: set[str], approvals: list[object], retry: bool) -> NodeView:
        name, status, reason = node.node_id, row["status"], row["blocked_reason"] or ""
        if status == "done":
            return NodeView(name, NodeState.DONE)
        if row["held"]:
            return NodeView(name, NodeState.RUNNING, f"held by {row['holder']} until {row['lease_expires_at']}")
        if waits_on := tuple(sorted(set(node.depends_on) - done)):
            return NodeView(name, NodeState.PENDING, f"waits on {', '.join(waits_on)}", waits_on)
        stopped_by_policy = status == "blocked" and reason.startswith((POLICY_WAIT_PREFIX, DENIED_PREFIX))
        if not retry and not stopped_by_policy:
            if status == "failed":
                return NodeView(name, NodeState.FAILED, "the last attempt failed")
            if status == "blocked":
                waiting = reason.startswith(WAITING_PREFIX)
                return NodeView(name, NodeState.WAITING_DECISION if waiting else NodeState.BLOCKED, reason)
        # Pending, stopped by the policy earlier, asked to retry, or left behind by an expired lease.
        decision = self.policy.decide(node, approvals)
        if not decision.blocks:
            return NodeView(name, NodeState.READY, decision=decision)
        if decision.outcome == "await_approval":
            return NodeView(name, NodeState.WAITING_DECISION, POLICY_WAIT_PREFIX + policy_reason(decision), decision=decision)
        return NodeView(name, NodeState.BLOCKED, DENIED_PREFIX + policy_reason(decision), decision=decision)

    def ready(self, *, approvals: Mapping[str, Iterable[object]] | None = None) -> tuple[str, ...]:
        """Nodes that can be dispatched now, by node_id."""
        return tuple(name for name, view in self.views(approvals=approvals).items() if view.state is NodeState.READY)
