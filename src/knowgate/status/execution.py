"""Read-only views of the execution ledger (038, 041) for the status page and the owner's inbox.

Two separate questions with two audiences. `counts` is operational telemetry: numbers only, for anyone
allowed to see the status page. `waiting` lists what waits for one user's decision, for that user's own
inbox. Neither can answer a decision, and neither changes a row: each call is one statement in a
read-only transaction.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, fields
from typing import Any

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.tasks.cycle_types import MAX_FAULTS
from knowgate.tasks.plan import NODE_ID_RE
from knowgate.tasks.scheduler import PLAN_NODE, POLICY_WAIT_PREFIX

MODES = ("observe", "enforce")
MAX_WAITS = 100
_STATEMENT_TIMEOUT = "3s"  # both callers poll, so a slow ledger must not pile up connections

# One statement, so every number comes from the same snapshot. Each table is counted on its own: a join
# would count a node once per effect. statement_timestamp() is one value for the whole statement, so a
# lease that runs out meanwhile is either running or expired, never both or neither.
_COUNTS = """
SELECT n.*, f.open_stops, e.unconfirmed_effects FROM
    (SELECT count(*) FILTER (WHERE status = 'pending') AS pending,
            count(*) FILTER (WHERE status = 'running' AND lease_expires_at > statement_timestamp()) AS running,
            count(*) FILTER (WHERE status = 'running' AND lease_expires_at <= statement_timestamp()) AS expired,
            count(*) FILTER (WHERE status = 'blocked') AS blocked,
            count(*) FILTER (WHERE status = 'done') AS done,
            count(*) FILTER (WHERE status = 'failed') AS failed
     FROM public.task_execution_nodes WHERE tenant_id = %(tenant)s AND node_id <> %(plan)s) n,
    -- A node stops its task with any P0, or once every allowed attempt has ended in a P1.
    (SELECT count(DISTINCT task_key) AS open_stops FROM
        (SELECT task_key FROM public.task_execution_faults WHERE tenant_id = %(tenant)s GROUP BY task_key, node_id
         HAVING bool_or(severity = 'P0') OR count(*) = %(max_faults)s) stopped) f,
    (SELECT count(*) AS unconfirmed_effects FROM public.task_execution_effects
     WHERE tenant_id = %(tenant)s AND node_id <> %(plan)s AND status = 'intended') e
"""

# A node waits when the policy parked it, or when an attempt that the user had approved has failed: the retry needs a
# new answer, and the ledger keeps such a node as failed. The decision rows only show that the node needs approval; an
# unconsumed one is an approval already given, not a question. A stopped task, or an effect that is unconfirmed, has to
# be settled first, so no answer is asked for then.
_WAITING = """
SELECT n.task_key, n.node_id FROM public.task_execution_nodes n
JOIN public.task_hub_state s ON s.tenant_id = n.tenant_id AND s.task_key = n.task_key
WHERE n.tenant_id = %(tenant)s
  AND ((n.status = 'blocked' AND starts_with(n.blocked_reason, %(prefix)s))
    OR (n.status = 'failed' AND EXISTS (SELECT 1 FROM public.task_execution_decisions d
            WHERE (d.tenant_id, d.task_key, d.node_id) = (n.tenant_id, n.task_key, n.node_id))))
  AND NOT EXISTS (SELECT 1 FROM public.task_execution_faults f WHERE (f.tenant_id, f.task_key) = (n.tenant_id, n.task_key)
        AND (f.severity = 'P0' OR f.seq >= %(max_faults)s))
  AND NOT EXISTS (SELECT 1 FROM public.task_execution_effects e WHERE e.status = 'intended'
        AND (e.tenant_id, e.task_key, e.node_id) = (n.tenant_id, n.task_key, n.node_id))
  AND n.node_id ~ %(node_id)s
  AND s.claimed_by_user = %(user)s AND s.lease_id IS NOT NULL AND s.lease_until > statement_timestamp()
ORDER BY n.task_key COLLATE "C", n.node_id COLLATE "C" LIMIT %(limit)s
"""


@dataclass(frozen=True, slots=True)
class NodeCounts:
    pending: int
    running: int  # under a live lease
    expired: int  # still marked running, but the lease has run out
    blocked: int  # includes nodes waiting for a decision
    done: int
    failed: int


@dataclass(frozen=True, slots=True)
class ExecutionCounts:
    mode: str
    nodes: NodeCounts
    open_stops: int
    unconfirmed_effects: int

    def to_dict(self) -> dict[str, Any]:
        """The version 1 response of GET /status/api/execution. Numbers and the mode, no text from the ledger."""
        return {
            "version": 1, "mode": self.mode, "nodes": {f.name: getattr(self.nodes, f.name) for f in fields(NodeCounts)},
            "open_stops": self.open_stops, "unconfirmed_effects": self.unconfirmed_effects,
        }


@dataclass(frozen=True, slots=True)
class ExecutionWait:
    task_key: str
    node_id: str


class ExecutionReadPort:
    """The CycleReadPort over PostgreSQL. `repo` is the database that holds both the ledger and the Task Hub state."""

    def __init__(self, repo: PostgresKnowledgeRepository, *, mode: str) -> None:
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        self.repo, self.mode = repo, mode

    @contextmanager
    def _read(self, tenant_id: str) -> Iterator[Any]:
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise ValueError("tenant_id is required")
        with self.repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SET TRANSACTION READ ONLY")
            cur.execute(
                "SELECT set_config('app.tenant_id', %s, true), set_config('statement_timeout', %s, true)",
                (tenant_id, _STATEMENT_TIMEOUT),
            )
            yield cur

    def counts(self, tenant_id: str) -> ExecutionCounts:
        with self._read(tenant_id) as cur:
            row = cur.execute(_COUNTS, {"tenant": tenant_id, "plan": PLAN_NODE, "max_faults": MAX_FAULTS}).fetchone()
        nodes = NodeCounts(**{f.name: row[f.name] for f in fields(NodeCounts)})
        return ExecutionCounts(self.mode, nodes, row["open_stops"], row["unconfirmed_effects"])

    def waiting(self, tenant_id: str, user_id: str) -> tuple[ExecutionWait, ...]:
        """At most MAX_WAITS nodes that need this user's answer in tasks the user holds now, in key order."""
        if not isinstance(user_id, str) or not user_id.strip():
            raise ValueError("user_id is required")
        with self._read(tenant_id) as cur:
            rows = cur.execute(_WAITING, {
                "tenant": tenant_id, "user": user_id, "prefix": POLICY_WAIT_PREFIX,
                "node_id": f"^(?:{NODE_ID_RE.pattern})$",  # leaves out the plan row and any id that is not a plain name
                "limit": MAX_WAITS, "max_faults": MAX_FAULTS,
            }).fetchall()
        return tuple(ExecutionWait(row["task_key"], row["node_id"]) for row in rows)
