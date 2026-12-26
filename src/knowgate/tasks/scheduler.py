"""Scheduler for a validated execution plan: which nodes may be handed to an executor now.

A plan (plan.py) is registered in the execution ledger (execution_store.py) once it has passed
validation, and every later question is answered from the ledger rows of that task, read in one
statement. Registration binds the task to the plan's digest and repo for good: the ledger keeps
them in a row of its own (PLAN_NODE) that nothing updates, so a scheduler built from any other
plan, even one that differs only in a node's action or line budget, is refused from then on. A node is ready when all of its dependencies are done and the approval policy
(policy.py) lets its action run. A node that is running, failed, blocked or waiting for a decision
holds back only the nodes that depend on it; its siblings stay ready.

The ledger has no status of its own for "waiting for a decision", so that state is a blocked node
whose blocked_reason starts with WAITING_PREFIX. A node the policy stopped (POLICY_WAIT_PREFIX,
DENIED_PREFIX) is evaluated again on every look, because approvals and overrides change; any other
blocked or failed node stays where it is until someone asks for a retry.
"""

from __future__ import annotations

import posixpath
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, fields
from enum import StrEnum
from fnmatch import fnmatchcase
from types import MappingProxyType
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
    Approval,
    PolicyDecision,
    PolicyFloor,
    PolicyOverrides,
    _clean,
    decide,
)

Row = dict[str, Any]
WAITING_PREFIX = "waiting_decision:"
POLICY_WAIT_PREFIX = WAITING_PREFIX + "policy:"
DENIED_PREFIX = "policy_denied:"
# The ledger row that holds a task's plan digest, as its only dependency. No plan node can have this
# id (plan.NODE_ID_RE), and no executor can claim it: its dependency is never done.
PLAN_NODE = "@plan"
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
    seen: tuple[str, int, str | None] = ("pending", 0, None)  # the row's status, attempt and blocked_reason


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
        elif isinstance(changed_paths, (str, bytes, bytearray)):
            raise TypeError("changed_paths is a list of paths, not one string")
        else:
            paths = list(changed_paths)
        return decide(
            self.table, node.action_kind, effects=self.effects.get(node.node_id, ()), paths=paths, labels=self.labels,
            delegation=self.delegation, overrides=self.overrides, approvals=approvals,
        )

    def _inside(self, declared: Iterable[str]) -> list[str]:
        """A stand-in file for each policy glob that can match something under a declared directory.

        Declaring 'db' allows writing 'db/migrations/001.sql', which the glob 'db/migrations/*' guards
        although it does not match 'db'. The directory is spelled the way the policy spells a path
        before it is compared. A glob that denies only might be hit, so its stand-in is a path that
        asks for approval instead; the files really changed meet the glob itself when the result is
        reported.
        """
        found: list[str] = []
        for raw in declared:
            path = _clean(raw, "path")
            if path is None:
                continue  # the policy denies the declared path itself
            # The policy's spelling, as in policy._path_floors: NFKC first, then '.' and '..' resolved.
            # A full-width '．' is a '.', so '．/db' is 'db' and '．' alone is the whole repo.
            path = posixpath.normpath(path.replace("\\", "/"))
            if path == ".." or path.startswith(("../", "/")):
                continue  # outside the repo: the policy asks for approval on the declared path itself
            prefix = "" if path == "." else path + "/"
            for glob in self.table.paths:
                stand_in = _file_under(prefix, glob)
                if stand_in is None:
                    continue
                # The stand-in speaks for this glob only. Where it also matches a glob that denies,
                # the stand-in would deny files nobody has touched, so approval is asked for instead.
                name = posixpath.normpath(stand_in)
                denied = any(floor is PolicyFloor.DENY and fnmatchcase(name, other) for other, floor in self.table.paths.items())
                found.append(f"../{glob}" if denied or not fnmatchcase(name, glob) else stand_in)
        return found


def _glob_tokens(glob: str) -> list[str]:
    """Split a glob the way fnmatch reads it: one character, or one whole '[...]' class."""
    tokens, i = [], 0
    while i < len(glob):
        j = i + 1
        if glob[i] == "[":
            j += j < len(glob) and glob[j] == "!"
            j += j < len(glob) and glob[j] == "]"
            while j < len(glob) and glob[j] != "]":
                j += 1
            j = j + 1 if j < len(glob) else i + 1  # an unclosed '[' is a plain character
        tokens.append(glob[i:j])
        i = j
    return tokens


def _file_under(prefix: str, glob: str) -> str | None:
    """A path that starts with `prefix` and that `glob` may match, or None when no such path exists.

    The glob is walked along the prefix one character at a time, keeping every position it can be
    at ('*' and '?' also match '/', as in the policy). What is left of the glob is then filled in.
    """
    tokens = _glob_tokens(glob)

    def skipping_stars(positions: set[int]) -> set[int]:
        for i in sorted(positions):
            while i < len(tokens) and tokens[i] == "*":
                i += 1
                positions.add(i)
        return positions

    positions = skipping_stars({0})
    for char in prefix:
        stay = {i for i in positions if i < len(tokens) and tokens[i] == "*"}
        step = {i + 1 for i in positions - stay if i < len(tokens) and fnmatchcase(char, tokens[i])}
        positions = skipping_stars(stay | step)
    if not (left := [i for i in positions if i < len(tokens)]):
        return None  # the glob ends inside the prefix or parts from it: nothing below can match
    rest = ""
    for token in tokens[min(left):]:
        choices = "x" if token in "*?" else token if len(token) == 1 else token[1:-1] + "x0-"
        rest += next((char for char in choices if fnmatchcase(char, token)), "")
    return prefix + rest


def plain_approvals(values: object) -> list[Approval]:
    """Read the caller's approvals once. One string or mapping is not a collection of them, and only an Approval is one."""
    found = None if isinstance(values, (str, bytes, bytearray, Mapping)) else list(values)
    if found is None or not all(type(item) is Approval for item in found):
        raise TypeError("approvals is a collection of Approval objects")
    return found


def _plain(plan: object) -> ExecutionPlan:
    """A fresh copy of the plan, or a refusal when it is not exactly an ExecutionPlan of PlanNodes with plain fields.

    A subclass, or a to_dict set on one instance, can show plan_digest one thing and the reader of
    its attributes another. The copy is built from the attributes, so it shows both the same.
    """
    texts, lists = ("node_id", "goal", "action_kind"), ("non_goals", "verification_contract", "write_paths", "depends_on")
    plain = type(plan) is ExecutionPlan and type(plan.plan_id) is str and type(plan.nodes) is tuple and all(
        type(node) is PlanNode and type(node.max_lines) is int and all(type(getattr(node, name)) is str for name in texts)
        and all(type(getattr(node, name)) is tuple and all(type(item) is str for item in getattr(node, name)) for name in lists)
        for node in plan.nodes
    )
    if not plain:
        raise InvalidPlanError("A plan is an ExecutionPlan of PlanNodes whose fields are plain str, int and tuple values.")
    return ExecutionPlan(plan.plan_id, tuple(PlanNode(**{f.name: getattr(node, f.name) for f in fields(PlanNode)}) for node in plan.nodes))


class Scheduler:
    """One task's plan, bound to its tenant, repo and policy. Refuses a plan that fails validation.

    The plan is the only thing kept. Its digest, the node lookup and what the ledger rows must hold
    are worked out from it each time they are asked for, so they cannot drift apart: whatever is
    done to the plan after construction changes the digest too, and the ledger's plan row then
    refuses it.
    """

    __slots__ = ("_plan", "_repo", "_task_key", "_tenant_id", "policy", "store")  # no method can be replaced on an instance

    def __init__(
        self, store: PostgresExecutionStore, tenant_id: str, task_key: str, repo: str, plan: ExecutionPlan,
        policy: PolicyContext | None = None,
    ) -> None:
        plan = _plain(plan)
        plan_digest(plan)  # raises InvalidPlanError with every violation
        if not all(isinstance(value, str) and value.strip() for value in (tenant_id, task_key, repo)):
            raise ValueError("tenant_id, task_key and repo are required")
        self.store, self.policy = store, PolicyContext() if policy is None else policy
        self._tenant_id, self._task_key, self._repo, self._plan = tenant_id, task_key, repo, plan

    tenant_id = property(lambda self: self._tenant_id)
    task_key = property(lambda self: self._task_key)
    repo = property(lambda self: self._repo)
    plan = property(lambda self: self._plan)

    @property
    def digest(self) -> str:
        """Covers every node's action, line budget, write paths, dependencies and contract."""
        try:
            return plan_digest(_plain(self._plan))
        except (InvalidPlanError, AttributeError, TypeError) as exc:
            raise ExecutionError(f"{self._task_key} no longer has a valid plan; it is a different plan now.") from exc

    @property
    def nodes(self) -> Mapping[str, PlanNode]:
        """The plan's nodes by node_id, read-only."""
        return MappingProxyType({node.node_id: node for node in self._plan.nodes})

    def node(self, node_id: str) -> PlanNode:
        nodes = self.nodes
        if node_id not in nodes:
            raise LookupError(f"Plan {self._plan.plan_id} has no node {node_id!r}")
        return nodes[node_id]

    def _expected(self) -> dict[str, tuple[str, list[str], list[str]]]:
        """What each ledger row must hold for this plan, in the store's own spelling of a path."""
        return {
            node.node_id: (
                self._repo, sorted({normalize_path(normalize_write_path(raw)) for raw in node.write_paths}),
                sorted(set(node.depends_on)),
            )
            for node in self._plan.nodes
        }

    def write_paths(self, node_id: str) -> tuple[str, ...]:
        """The node's write paths as the ledger keeps them."""
        self.node(node_id)
        return tuple(self._expected()[node_id][1])

    def _rows(self, *, registered: bool = True) -> dict[str, Row]:
        """The task's ledger rows, after checking that they are this plan and nothing else.

        The plan row and each node's repo, paths and dependencies are written once and never
        updated, so a check that passed stays true: no lock has to be held from here to the write.
        """
        digest, expected = self.digest, self._expected()  # from the plan as it is now, not as it was built
        with self.store._tx(self.tenant_id) as cur:
            rows = {row["node_id"]: row for row in cur.execute(_TASK_NODES, (self.tenant_id, self.task_key)).fetchall()}
        bound = rows.pop(PLAN_NODE, None)
        if bound is not None and (bound["repo"], bound["depends_on"]) != (self.repo, [digest]):
            raise ExecutionError(f"{self.task_key} is registered with a different plan or repo.")
        differs = sorted(
            name for name, row in rows.items() if expected.get(name) != (row["repo"], row["write_paths"], row["depends_on"])
        )
        if differs:
            raise ExecutionError(f"{self.task_key} is registered with a different plan: {', '.join(differs)}.")
        missing = sorted(set(expected) - set(rows)) or ([PLAN_NODE] if bound is None else [])
        if registered and missing:
            raise ExecutionError(f"{self.task_key} is not registered: {', '.join(missing)}. Register the plan first.")
        return rows

    def registered(self) -> None:
        """Refuse unless the ledger holds exactly this plan for the task."""
        self._rows()

    def register(self) -> list[Row]:
        """Record the plan's nodes in the ledger, dependencies first. Registering again changes nothing."""
        self._rows(registered=False)  # refuse before writing anything when the task holds another plan
        # The plan row goes in first. Of two plans registered at once one gets it, and the other is
        # refused here ("already exists with a different plan") before it adds a node.
        expected = self._expected()
        self.store.add_node(self.tenant_id, self.task_key, PLAN_NODE, repo=self.repo, write_paths=(), depends_on=[self.digest])
        return [
            self.store.add_node(
                self.tenant_id, self.task_key, node_id, repo=self.repo, write_paths=expected[node_id][1],
                depends_on=expected[node_id][2],
            )
            for wave in validate_plan(self._plan).waves for node_id in wave
        ]

    def views(
        self, *, approvals: Mapping[str, Iterable[object]] | None = None, retry: Collection[str] = (),
    ) -> dict[str, NodeView]:
        """The state of every node. `approvals` are by node_id; `retry` names failed or blocked nodes to run again."""
        # The caller's collections are read here, once. Nothing of the caller's runs after the plan is checked.
        texts = (str, bytes, bytearray)  # one string is not a collection, an empty one included
        given = None if isinstance(approvals, texts) else {name: plain_approvals(found) for name, found in dict(approvals or {}).items()}
        again = None if isinstance(retry, texts) else list(retry)  # a list: a set would drop a look-alike before it is checked
        if given is None or again is None or not all(type(name) is str for name in (*given, *again)):
            raise TypeError("approvals are by node_id and retry lists node_ids, as plain strings")
        rows, nodes = self._rows(), self.nodes
        done = {name for name, row in rows.items() if row["status"] == "done"}
        return {name: self._view(nodes[name], rows[name], done, given.get(name, []), name in again) for name in sorted(rows)}

    def _view(self, node: PlanNode, row: Row, done: set[str], approvals: list[object], retry: bool) -> NodeView:
        name, status, reason = node.node_id, row["status"], row["blocked_reason"] or ""
        seen = (status, row["attempt"], row["blocked_reason"])
        if status == "done":
            return NodeView(name, NodeState.DONE, seen=seen)
        if row["held"]:
            return NodeView(name, NodeState.RUNNING, f"held by {row['holder']} until {row['lease_expires_at']}", seen=seen)
        if waits_on := tuple(sorted(set(node.depends_on) - done)):
            return NodeView(name, NodeState.PENDING, f"waits on {', '.join(waits_on)}", waits_on, seen=seen)
        stopped_by_policy = status == "blocked" and reason.startswith((POLICY_WAIT_PREFIX, DENIED_PREFIX))
        if not retry and not stopped_by_policy:
            if status == "failed":
                return NodeView(name, NodeState.FAILED, "the last attempt failed", seen=seen)
            if status == "blocked":
                waiting = reason.startswith(WAITING_PREFIX)
                return NodeView(name, NodeState.WAITING_DECISION if waiting else NodeState.BLOCKED, reason, seen=seen)
        # Pending, stopped by the policy earlier, asked to retry, or left behind by an expired lease.
        decision = self.policy.decide(node, approvals)
        if not decision.blocks:
            return NodeView(name, NodeState.READY, decision=decision, seen=seen)
        if decision.outcome == "await_approval":
            return NodeView(name, NodeState.WAITING_DECISION, POLICY_WAIT_PREFIX + policy_reason(decision), decision=decision, seen=seen)
        return NodeView(name, NodeState.BLOCKED, DENIED_PREFIX + policy_reason(decision), decision=decision, seen=seen)

    def ready(self, *, approvals: Mapping[str, Iterable[object]] | None = None) -> tuple[str, ...]:
        """Nodes that can be dispatched now, by node_id."""
        return tuple(name for name, view in self.views(approvals=approvals).items() if view.state is NodeState.READY)
