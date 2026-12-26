"""Dispatcher: hands one ready node to a separate executor under a short lease and takes its result.

The main session coordinates a task under its own long Task Hub lease. It does not lend that lease
out. An executor gets an ExecutionGrant instead: a lease on one node, minutes long, that reserves
the node's write paths in the same transaction (execution_store.claim_node), has to be renewed to
be kept, and can be taken back. Every write an executor makes presents the grant; one whose lease
expired, was revoked or was taken over gets StaleLease.

A node is not dispatched while a dependency is unfinished or while the policy stops its action:
one that needs approval is parked as waiting for a decision, a denied one as blocked. A parked node
holds no lease and no write paths. A result is accepted as done only when the diff the executor
really made fits the node's declaration (plan.validate_actual_diff) and the policy allows the files
it really changed.

Nothing here trusts what the caller holds. A dispatcher works only for the plan the ledger has
registered for the task (scheduler.PLAN_NODE), a grant only under the plan, repo, line budget and
write paths it was issued for, and a decision taken from an earlier look at a node is carried out
only if the node's status, attempt and blocked_reason are still the same once its row is locked.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any
from uuid import UUID

from knowgate.tasks.execution_store import (
    ExecutionError,
    NodeNotReady,
    PostgresExecutionStore,
)
from knowgate.tasks.plan import PlanNode, PlanValidationResult, validate_actual_diff
from knowgate.tasks.policy import PolicyDecision
from knowgate.tasks.scheduler import (
    DENIED_PREFIX,
    POLICY_WAIT_PREFIX,
    WAITING_PREFIX,
    NodeState,
    NodeView,
    Scheduler,
    plain_approvals,
    policy_reason,
)

Row = dict[str, Any]
DEFAULT_LEASE_SECONDS = 120
MAX_LEASE_SECONDS = 600
REVOKED_PREFIX = "revoked:"


class DispatchRefused(ExecutionError):
    """The policy stopped the node. `view` holds the decision."""

    def __init__(self, message: str, view: NodeView) -> None:
        super().__init__(message)
        self.view = view


class AwaitingDecision(DispatchRefused):
    """The node waits for the user's approval or answer."""


class PolicyDenied(DispatchRefused):
    """The policy denies the node's action; no approval changes that."""


class DiffRejected(ExecutionError):
    """The reported diff is outside what the node declared. `result` lists the violations."""

    def __init__(self, node_id: str, result: PlanValidationResult) -> None:
        super().__init__(f"The diff of {node_id} was refused: " + "; ".join(v.message for v in result.violations))
        self.result = result


@dataclass(frozen=True)
class ExecutionGrant:
    """An executor's right to work on one node until expires_at. It is a handle; the ledger decides whether it is live."""

    tenant_id: str
    task_key: str
    node_id: str
    lease_id: UUID
    attempt: int
    holder: str
    expires_at: datetime
    plan_digest: str
    policy_digest: str
    policy_version: str
    repo: str
    action_kind: str
    max_lines: int
    write_paths: tuple[str, ...]


class _OpenTransaction(PostgresExecutionStore):
    """The store's calls, run inside a transaction that is already open instead of one of their own."""

    def __init__(self, cur: Any) -> None:
        self._cur = cur

    @contextmanager
    def _tx(self, tenant_id: str) -> Iterator[Any]:
        yield self._cur


def _lease_seconds(value: object) -> int:
    if type(value) is not int or not 0 < value <= MAX_LEASE_SECONDS:
        raise ValueError(f"lease_seconds must be an integer from 1 to {MAX_LEASE_SECONDS}, not {value!r}")
    return value


def _text(value: object, what: str) -> str:
    if type(value) is not str:  # a subclass could run its own code each time it is read
        raise TypeError(f"{what} must be a plain string")
    if not value.strip():
        raise ValueError(f"{what} is required")
    return value.strip()


class Dispatcher:
    def __init__(self, scheduler: Scheduler, *, coordinator: str) -> None:
        """`coordinator` is the main session's identity. It dispatches and revokes; it never executes a node."""
        self._scheduler, self.coordinator = scheduler, _text(coordinator, "coordinator")
        self.scheduler  # noqa: B018 - refuses anything but a Scheduler

    @property
    def scheduler(self) -> Scheduler:
        """The scheduler given at construction. Checked on every use: a subclass could answer for a plan it does not hold."""
        if type(self._scheduler) is not Scheduler:
            raise TypeError("A dispatcher needs a Scheduler itself, not a subclass or a stand-in.")
        return self._scheduler

    def dispatch(
        self, node_id: str, *, holder: str, approvals: Iterable[object] = (), lease_seconds: int = DEFAULT_LEASE_SECONDS,
        retry: bool = False,
    ) -> ExecutionGrant:
        """Give the node to `holder`, or say why not.

        NodeNotReady: a dependency is unfinished, the node is running or done, or it failed or was
        blocked and `retry` is not set. PathConflict: another running node holds one of its paths.
        AwaitingDecision and PolicyDenied: the policy stopped it, and the node is parked.
        """
        node_id, approvals = _text(node_id, "node_id"), plain_approvals(approvals)
        if _text(holder, "holder").casefold() == self.coordinator.casefold():
            raise ValueError("A node is run by a separate executor, not under the main session's identity.")
        if type(retry) is not bool:  # "false" is not False
            raise TypeError("retry is True or False")
        seconds = _lease_seconds(lease_seconds)
        s = self.scheduler  # read once, after every input: the whole dispatch is done with this one scheduler
        view = s.views(approvals={node_id: approvals}, retry=(node_id,) if retry else ())[node_id]
        _, terms = self._terms(s, node_id)
        s.registered()  # what the grant will say was read from the plan the ledger holds, after every input
        if view.state is NodeState.READY:
            with s.store._tx(s.tenant_id) as cur:
                # Of several executors that all saw 'ready' exactly one gets the lease and the paths:
                # the others find the node changed, and the claim checks the dependencies again.
                self._unchanged(s, cur, view)
                row = _OpenTransaction(cur).claim_node(s.tenant_id, s.task_key, node_id, holder=holder.strip(), lease_seconds=seconds)
            return ExecutionGrant(
                s.tenant_id, s.task_key, node_id, row["lease_id"], row["attempt"], row["holder"], row["lease_expires_at"],
                terms[1], view.decision.policy_digest, view.decision.policy_version, terms[0], *terms[2:],
            )
        if view.decision is not None:
            self._park(s, view)
        if view.state is NodeState.WAITING_DECISION:
            raise AwaitingDecision(f"{s.task_key}/{node_id} waits for a decision: {view.reason}", view)
        if view.decision is not None:
            raise PolicyDenied(f"{s.task_key}/{node_id} is denied: {view.reason}", view)
        again = "; dispatch it with retry=True to run it again" if view.state in (NodeState.FAILED, NodeState.BLOCKED) else ""
        raise NodeNotReady(f"{s.task_key}/{node_id} is {view.state.value}: {view.reason}{again}")

    @staticmethod
    def _unchanged(s: Scheduler, cur: Any, view: NodeView) -> Row:
        """Lock the node and refuse when it is no longer what `view` was decided on.

        Between the look and this lock another session may have run the node and failed it, put it
        on hold for the user or had it revoked. A dispatch decided before that must not take the
        node again, and a policy park decided before that must not replace the newer reason.
        """
        node = s.store._locked_node(cur, s.tenant_id, s.task_key, view.node_id)
        # 'held' is read after the wait for the row: a lease that was renewed or made live meanwhile
        # is not parked over, and neither it nor its write paths are touched.
        if node["held"] or (node["status"], node["attempt"], node["blocked_reason"]) != view.seen:
            raise NodeNotReady(f"{s.task_key}/{view.node_id} changed while it was being dispatched; look at it again.")
        return node

    @staticmethod
    def _block(cur: Any, node: Row, reason: str) -> None:
        where = (node["tenant_id"], node["task_key"], node["node_id"])
        cur.execute(
            """UPDATE public.task_execution_nodes
               SET status = 'blocked', blocked_reason = %s, lease_expires_at = NULL, updated_at = clock_timestamp()
               WHERE tenant_id = %s AND task_key = %s AND node_id = %s""",
            (reason, *where),
        )
        cur.execute("DELETE FROM public.task_execution_path_locks WHERE tenant_id = %s AND task_key = %s AND node_id = %s", where)

    def _park(self, s: Scheduler, view: NodeView) -> None:
        """Record that the policy stopped a node nobody holds. Its leftover write paths are freed.

        A node that failed, was revoked or was put on hold by its executor keeps that record: the
        policy's verdict is reported to the caller, not written over it.
        """
        with s.store._tx(s.tenant_id) as cur:
            node = self._unchanged(s, cur, view)
            reason = node["blocked_reason"] or ""
            kept = node["status"] == "failed" or (node["status"] == "blocked" and not reason.startswith((POLICY_WAIT_PREFIX, DENIED_PREFIX)))
            if not kept:
                self._block(cur, node, view.reason)

    @staticmethod
    def _terms(s: Scheduler, node_id: str) -> tuple[PlanNode, tuple[Any, ...]]:
        """The node, and what a grant for it is bound to: repo, plan digest, action, line budget and write paths."""
        node = s.node(node_id)
        return node, (s.repo, s.digest, node.action_kind, node.max_lines, s.write_paths(node_id))

    def _held(self, grant: ExecutionGrant) -> tuple[Scheduler, PlanNode, tuple[str, str, str, UUID]]:
        """The scheduler, read once, its registered plan node the grant is for, and the grant's key in the ledger."""
        s = self.scheduler
        if type(grant) is not ExecutionGrant:
            raise TypeError("A grant is an ExecutionGrant itself.")
        if (grant.tenant_id, grant.task_key) != (s.tenant_id, s.task_key):
            raise ExecutionError("The grant is for another task.")
        node, terms = self._terms(s, grant.node_id)
        if (grant.repo, grant.plan_digest, grant.action_kind, grant.max_lines, grant.write_paths) != terms:
            raise ExecutionError("The grant was issued under a different plan, repo, action, line budget or write paths.")
        # The plan this node was just read from, digested as it is now, is the one the ledger holds.
        s.registered()
        return s, node, (s.tenant_id, s.task_key, grant.node_id, grant.lease_id)

    def renew(self, grant: ExecutionGrant, *, lease_seconds: int = DEFAULT_LEASE_SECONDS) -> ExecutionGrant:
        """Extend a live lease to `lease_seconds` from now. An expired one is not revived."""
        s, _, held = self._held(grant)
        row = s.store.renew_lease(*held, lease_seconds=_lease_seconds(lease_seconds))
        return replace(grant, expires_at=row["lease_expires_at"])

    def checkpoint(self, grant: ExecutionGrant, *, last_step: str, next_action: str, head_sha: str | None = None) -> Row:
        s, _, held = self._held(grant)
        return s.store.checkpoint(*held, last_step=last_step, next_action=next_action, head_sha=head_sha)

    def fail(self, grant: ExecutionGrant) -> Row:
        s, _, held = self._held(grant)
        return s.store.finish_node(*held, status="failed")

    def await_decision(self, grant: ExecutionGrant, reason: str) -> Row:
        """Stop a running node until the user answers. The lease ends and the write paths are freed.

        The node goes out again only with `retry`, once someone has the answer.
        """
        s, _, held = self._held(grant)
        reason = _text(reason, "reason")
        if reason.startswith(POLICY_WAIT_PREFIX.removeprefix(WAITING_PREFIX)):
            raise ValueError("Only the policy parks a node under a 'policy:' reason.")
        return s.store.finish_node(*held, status="blocked", blocked_reason=WAITING_PREFIX + reason)

    def revoke(self, node_id: str, reason: str) -> Row:
        """Take a running node back from its executor, live lease or expired. The coordinator needs no grant."""
        s, reason = self.scheduler, REVOKED_PREFIX + _text(reason, "reason")
        s.node(node_id)
        s.registered()
        with s.store._tx(s.tenant_id) as cur:
            node = s.store._locked_node(cur, s.tenant_id, s.task_key, node_id)
            if node["status"] != "running":
                raise NodeNotReady(f"{s.task_key}/{node_id} is {node['status']}; there is no lease to revoke.")
            self._block(cur, node, reason)
            return s.store._node(cur, s.tenant_id, s.task_key, node_id)

    def complete(
        self, grant: ExecutionGrant, *, head_sha: str, changed_paths: Iterable[object], added_lines: int,
        deleted_lines: int, approvals: Iterable[object] = (),
    ) -> Row:
        """Accept the executor's result and mark the node done.

        The lease is checked first, so a stale executor gets StaleLease whatever it reports.
        DiffRejected leaves the node running: the executor can fix the diff and report again.
        AwaitingDecision and PolicyDenied park the node, because the files changed need more than
        the declaration did.

        Everything the caller passes is read once, into plain values, before the plan and the lease
        are checked. From then on only those values are used, so reading an input cannot change
        what the result is measured against.
        """
        head_sha, approvals = _text(head_sha, "head_sha"), plain_approvals(approvals)
        if isinstance(changed_paths, (str, bytes, bytearray)):  # a StrEnum too: one string is not a list of paths
            raise TypeError("changed_paths is a list of paths, not one string")
        changed = tuple(tuple(entry) if type(entry) in (tuple, list) else entry for entry in changed_paths)
        files = [path for entry in changed for path in (entry if type(entry) is tuple else (entry,))]
        if not all(type(path) is str for path in files):
            raise TypeError("changed_paths holds plain strings, or (old, new) pairs of them")
        s, node, held = self._held(grant)
        s.store.checkpoint(*held, last_step="result reported", next_action="verify the actual diff", head_sha=head_sha)
        result = validate_actual_diff(node, changed, added_lines, deleted_lines)
        if not result.ok:
            raise DiffRejected(grant.node_id, result)
        decision: PolicyDecision = s.policy.decide(node, approvals, changed_paths=files)
        if decision.blocks:
            waiting = decision.outcome == "await_approval"
            reason = (POLICY_WAIT_PREFIX if waiting else DENIED_PREFIX) + policy_reason(decision)
            s.store.finish_node(*held, status="blocked", blocked_reason=reason)
            state = NodeState.WAITING_DECISION if waiting else NodeState.BLOCKED
            refusal = AwaitingDecision if waiting else PolicyDenied
            raise refusal(f"The result of {s.task_key}/{grant.node_id} is held back: {reason}", NodeView(grant.node_id, state, reason, decision=decision))
        return s.store.finish_node(*held, status="done", head_sha=head_sha)
