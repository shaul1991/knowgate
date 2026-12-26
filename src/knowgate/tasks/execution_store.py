"""PostgreSQL store for the task execution ledger (db/migrations/038_task_execution.sql).

Every call is one transaction scoped to a tenant, and every time comparison uses the database
clock. A node is worked on under a lease: claiming it reserves its write paths, and each later
write has to present that lease. Rows come back as dicts keyed by column name.
"""

from __future__ import annotations

import hashlib
import json
import unicodedata
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from psycopg import errors
from psycopg.types.json import Jsonb

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository

Row = dict[str, Any]
FINAL_STATUSES = ("done", "failed", "blocked")
EVIDENCE_RESULTS = ("pass", "fail", "error")
_NODE = """SELECT *, (status = 'running' AND lease_expires_at > clock_timestamp()) AS held
           FROM public.task_execution_nodes WHERE tenant_id = %s AND task_key = %s AND node_id = %s"""
_EVIDENCE_FIELDS = (
    "tenant_id", "task_key", "node_id", "attempt", "lease_id", "repo", "base_sha", "head_sha", "contract_digest",
    "policy_digest", "verifier", "run_id", "source", "result", "artifact_digest",
)


class ExecutionError(ValueError):
    """The ledger refused the request."""


class NodeNotReady(ExecutionError):
    """The node cannot be claimed now: it is held, finished, or waiting on a dependency."""


class PathConflict(ExecutionError):
    """Another running node has reserved one of the write paths."""


class StaleLease(ExecutionError):
    """The lease has expired or the node has moved on to a newer lease."""


class DecisionRejected(ExecutionError):
    """The decision is unknown, expired, already used, or was made for something else."""


class EffectConflict(ExecutionError):
    """The effect key is already recorded with a different intent or receipt."""


def _digest(value: Any) -> str:
    text = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def normalize_path(path: str) -> str:
    """Return the lock key for a repo-relative path: NFC, case-folded, without '.' and empty segments.

    README.md and readme.md are one file on a case-insensitive checkout, and so are the composed
    and decomposed spellings of one name on a normalising one. Case folding rather than lower(),
    which keeps 'Σ' and 'ς' apart.
    """
    if not isinstance(path, str):
        raise TypeError(f"Write path must be a string: {path!r}")
    path = unicodedata.normalize("NFC", unicodedata.normalize("NFC", path).casefold())
    if path.startswith("/") or any(c in "\\:" or not c.isprintable() for c in path):
        raise ValueError(f"Write path must be a repo-relative POSIX path: {path!r}")
    parts = [part for part in path.split("/") if part not in ("", ".")]
    if not parts or ".." in parts:
        raise ValueError(f"Write path must name something inside the repo: {path!r}")
    return "/".join(parts)


def _names(values: Sequence[str], what: str) -> Sequence[str]:
    if isinstance(values, (str, bytes)):  # a bare "src" would otherwise be read as 's', 'r', 'c'
        raise TypeError(f"{what} must be a list of strings, not one string")
    return values


def _overlaps(one: str, other: str) -> bool:
    return one == other or one.startswith(other + "/") or other.startswith(one + "/")


def effect_key(tenant_id: str, task_key: str, node_id: str, action: str, target: str, target_version: str) -> str:
    """The same effect always gets the same key. A retry number is deliberately not part of it."""
    return _digest([tenant_id, task_key, node_id, action, target, target_version])


class PostgresExecutionStore:
    def __init__(self, repo: PostgresKnowledgeRepository) -> None:
        self.repo = repo

    @contextmanager
    def _tx(self, tenant_id: str) -> Iterator[Any]:
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise ValueError("tenant_id is required")
        with self.repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            # Every check below reads what other sessions committed while this one waited for a
            # lock. A snapshot taken at the start of the transaction would hide exactly that.
            isolation = cur.execute("SHOW transaction_isolation").fetchone()["transaction_isolation"]
            if isolation != "read committed":
                raise ExecutionError(f"The execution ledger needs read committed isolation, not {isolation}.")
            yield cur

    @staticmethod
    def _node(cur: Any, tenant_id: str, task_key: str, node_id: str) -> Row:
        row = cur.execute(_NODE, (tenant_id, task_key, node_id)).fetchone()
        if row is None:
            raise LookupError(f"Unknown execution node {task_key}/{node_id}")
        return row

    def _locked_node(self, cur: Any, tenant_id: str, task_key: str, node_id: str, *, repo_lock: bool = True) -> Row:
        """Lock the node, after its repo when repo_lock is set, and only then read it.

        The read is a statement of its own: 'held' must compare with the clock after the wait for
        the locks, not before it. The repo lock makes claims, renewals and every lease-guarded
        write in one repo run one at a time. Without it, two claims on 'src' and 'src/a.py' would
        each miss the other's rows; the primary key only catches identical paths.
        """
        if repo_lock:
            repo = self._node(cur, tenant_id, task_key, node_id)["repo"]  # a node never changes repo
            cur.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"knowgate.task_execution:{tenant_id}:{repo}",)
            )
        cur.execute(
            "SELECT 1 FROM public.task_execution_nodes WHERE tenant_id = %s AND task_key = %s AND node_id = %s FOR UPDATE",
            (tenant_id, task_key, node_id),
        )
        return self._node(cur, tenant_id, task_key, node_id)

    def _held(self, cur: Any, tenant_id: str, task_key: str, node_id: str, lease_id: UUID) -> Row:
        """Lock the node and return it, or refuse when the caller's lease is not the live one."""
        node = self._locked_node(cur, tenant_id, task_key, node_id)
        if node["lease_id"] != lease_id:
            raise StaleLease(f"{task_key}/{node_id} is on a newer lease; this one can no longer write.")
        if not node["held"]:
            raise StaleLease(f"The lease on {task_key}/{node_id} has expired or was released; claim the node again.")
        reserved = cur.execute(
            """SELECT repo, normalized_path FROM public.task_execution_path_locks
               WHERE tenant_id = %s AND task_key = %s AND node_id = %s AND lease_id = %s""",
            (tenant_id, task_key, node_id, lease_id),
        ).fetchall()
        # The exact set, not its size: the same number of rows for other paths reserves nothing the node writes.
        if sorted((lock["repo"], lock["normalized_path"]) for lock in reserved) != [
            (node["repo"], path) for path in sorted(node["write_paths"])
        ]:
            raise StaleLease(f"{task_key}/{node_id} no longer holds all of its write paths; claim the node again.")
        return node

    # Nodes and leases

    def add_node(
        self, tenant_id: str, task_key: str, node_id: str, *, repo: str, write_paths: Sequence[str],
        depends_on: Sequence[str] = (),
    ) -> Row:
        """Record a plan node. Adding the same node again is a no-op; a different plan is refused."""
        paths = sorted({normalize_path(path) for path in _names(write_paths, "write_paths")})
        deps = sorted(set(_names(depends_on, "depends_on")))
        if node_id in deps:
            raise ExecutionError("A node cannot depend on itself.")
        with self._tx(tenant_id) as cur:
            cur.execute(
                """INSERT INTO public.task_execution_nodes (tenant_id, task_key, node_id, repo, write_paths, depends_on)
                   VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING""",
                (tenant_id, task_key, node_id, repo, paths, deps),
            )
            node = self._node(cur, tenant_id, task_key, node_id)
        if (node["repo"], node["write_paths"], node["depends_on"]) != (repo, paths, deps):
            raise ExecutionError(f"{task_key}/{node_id} already exists with a different plan.")
        return node

    def get_node(self, tenant_id: str, task_key: str, node_id: str) -> Row | None:
        with self._tx(tenant_id) as cur:
            return cur.execute(_NODE, (tenant_id, task_key, node_id)).fetchone()

    def claim_node(self, tenant_id: str, task_key: str, node_id: str, *, holder: str, lease_seconds: int = 900) -> Row:
        """Take the node's lease and reserve its write paths, all or nothing.

        An expired lease is taken over here with a new lease_id and the next attempt number, so
        whoever held the old lease can no longer write.
        """
        if not holder or lease_seconds <= 0:
            raise ValueError("holder and a positive lease_seconds are required")
        with self._tx(tenant_id) as cur:
            node = self._locked_node(cur, tenant_id, task_key, node_id)
            repo = node["repo"]
            if node["held"]:
                raise NodeNotReady(f"{task_key}/{node_id} is held by {node['holder']} until {node['lease_expires_at']}.")
            if node["status"] == "done":
                raise NodeNotReady(f"{task_key}/{node_id} is already done.")
            done = cur.execute(
                """SELECT count(*) AS n FROM public.task_execution_nodes
                   WHERE tenant_id = %s AND task_key = %s AND node_id = ANY(%s) AND status = 'done'""",
                (tenant_id, task_key, node["depends_on"]),
            ).fetchone()["n"]
            if done != len(node["depends_on"]):
                raise NodeNotReady(f"{task_key}/{node_id} waits on dependencies that are not done.")
            # Reservations left by nodes that no longer hold a lease, this node's old ones included.
            cur.execute(
                """DELETE FROM public.task_execution_path_locks l USING public.task_execution_nodes n
                   WHERE l.tenant_id = %s AND l.repo = %s AND n.tenant_id = l.tenant_id AND n.task_key = l.task_key
                     AND n.node_id = l.node_id AND NOT (n.status = 'running' AND n.lease_expires_at > clock_timestamp())""",
                (tenant_id, repo),
            )
            reserved = cur.execute(
                "SELECT normalized_path, task_key, node_id FROM public.task_execution_path_locks"
                " WHERE tenant_id = %s AND repo = %s",
                (tenant_id, repo),
            ).fetchall()
            for path in node["write_paths"]:
                for lock in reserved:
                    if _overlaps(path, lock["normalized_path"]):
                        raise PathConflict(
                            f"{path} is reserved by {lock['task_key']}/{lock['node_id']} ({lock['normalized_path']})."
                        )
            lease_id = uuid4()
            try:
                cur.executemany(
                    """INSERT INTO public.task_execution_path_locks
                       (tenant_id, repo, normalized_path, task_key, node_id, lease_id) VALUES (%s, %s, %s, %s, %s, %s)""",
                    [(tenant_id, repo, path, task_key, node_id, lease_id) for path in node["write_paths"]],
                )
            except errors.UniqueViolation as exc:  # a writer that skipped the advisory lock got there first
                raise PathConflict(f"A write path of {task_key}/{node_id} is already reserved.") from exc
            cur.execute(
                """UPDATE public.task_execution_nodes
                   SET status = 'running', lease_id = %s, holder = %s, attempt = attempt + 1, blocked_reason = NULL,
                       lease_expires_at = clock_timestamp() + make_interval(secs => %s), updated_at = clock_timestamp()
                   WHERE tenant_id = %s AND task_key = %s AND node_id = %s""",
                (lease_id, holder, lease_seconds, tenant_id, task_key, node_id),
            )
            return self._node(cur, tenant_id, task_key, node_id)

    @staticmethod
    def _still_held(cur: Any, tenant_id: str, task_key: str, node_id: str, lease_id: UUID) -> None:
        """Refuse when the lease ran out while this transaction waited for another row lock.

        Called after the last such wait and right before the write. Raising rolls back everything
        the transaction did, a consumed decision included.
        """
        live = cur.execute(
            """SELECT 1 FROM public.task_execution_nodes
               WHERE tenant_id = %s AND task_key = %s AND node_id = %s AND lease_id = %s AND status = 'running'
                 AND lease_expires_at > clock_timestamp()""",
            (tenant_id, task_key, node_id, lease_id),
        ).fetchone()
        if live is None:
            raise StaleLease(f"The lease on {task_key}/{node_id} has expired while waiting; claim the node again.")

    def renew_lease(self, tenant_id: str, task_key: str, node_id: str, lease_id: UUID, *, lease_seconds: int = 900) -> Row:
        """Extend a live lease. An expired one is not revived: the node has to be claimed again."""
        if lease_seconds <= 0:
            raise ValueError("lease_seconds must be positive")
        with self._tx(tenant_id) as cur:
            self._held(cur, tenant_id, task_key, node_id, lease_id)
            cur.execute(
                """UPDATE public.task_execution_nodes
                   SET lease_expires_at = clock_timestamp() + make_interval(secs => %s), updated_at = clock_timestamp()
                   WHERE tenant_id = %s AND task_key = %s AND node_id = %s""",
                (lease_seconds, tenant_id, task_key, node_id),
            )
            return self._node(cur, tenant_id, task_key, node_id)

    def checkpoint(
        self, tenant_id: str, task_key: str, node_id: str, lease_id: UUID, *, last_step: str, next_action: str,
        head_sha: str | None = None,
    ) -> Row:
        """Save where the work stands so another session can resume it. head_sha is kept when omitted."""
        with self._tx(tenant_id) as cur:
            self._held(cur, tenant_id, task_key, node_id, lease_id)
            cur.execute(
                """UPDATE public.task_execution_nodes
                   SET last_step = %s, next_action = %s, head_sha = COALESCE(%s, head_sha), updated_at = clock_timestamp()
                   WHERE tenant_id = %s AND task_key = %s AND node_id = %s""",
                (last_step, next_action, head_sha, tenant_id, task_key, node_id),
            )
            return self._node(cur, tenant_id, task_key, node_id)

    def finish_node(
        self, tenant_id: str, task_key: str, node_id: str, lease_id: UUID, *, status: str, head_sha: str | None = None,
        blocked_reason: str | None = None,
    ) -> Row:
        """End the lease as done, failed or blocked and release the node's write paths."""
        if status not in FINAL_STATUSES:
            raise ValueError(f"status must be one of {FINAL_STATUSES}")
        if (status == "blocked") != bool(blocked_reason):
            raise ValueError("blocked_reason is required for 'blocked' and only for it")
        with self._tx(tenant_id) as cur:
            self._held(cur, tenant_id, task_key, node_id, lease_id)
            # lease_id and holder stay as the record of the last attempt; evidence refers to them.
            cur.execute(
                """UPDATE public.task_execution_nodes
                   SET status = %s, blocked_reason = %s, head_sha = COALESCE(%s, head_sha), lease_expires_at = NULL,
                       updated_at = clock_timestamp()
                   WHERE tenant_id = %s AND task_key = %s AND node_id = %s""",
                (status, blocked_reason, head_sha, tenant_id, task_key, node_id),
            )
            cur.execute(
                "DELETE FROM public.task_execution_path_locks WHERE tenant_id = %s AND task_key = %s AND node_id = %s",
                (tenant_id, task_key, node_id),
            )
            return self._node(cur, tenant_id, task_key, node_id)

    # Evidence

    def record_evidence(
        self, tenant_id: str, task_key: str, node_id: str, *, attempt: int, lease_id: UUID, base_sha: str, head_sha: str,
        contract_digest: str, policy_digest: str, verifier: str, run_id: str, source: str, result: str,
        artifact_digest: str,
    ) -> Row:
        """Record an independent verification of the node's latest attempt. Recording it twice keeps one row."""
        if result not in EVIDENCE_RESULTS:
            raise ValueError(f"result must be one of {EVIDENCE_RESULTS}")
        with self._tx(tenant_id) as cur:
            node = self._locked_node(cur, tenant_id, task_key, node_id, repo_lock=False)
            if (node["attempt"], node["lease_id"]) != (attempt, lease_id):
                raise StaleLease(f"Evidence is for an attempt of {task_key}/{node_id} that is no longer the latest.")
            if node["head_sha"] is not None and node["head_sha"] != head_sha:
                raise StaleLease(f"Evidence is for {head_sha}, but {task_key}/{node_id} is at {node['head_sha']}.")
            if verifier == node["holder"]:
                raise ExecutionError("The holder of a node cannot verify its own work.")
            row = dict(zip(_EVIDENCE_FIELDS, (
                tenant_id, task_key, node_id, attempt, lease_id, node["repo"], base_sha, head_sha, contract_digest,
                policy_digest, verifier, run_id, source, result, artifact_digest,
            ), strict=True))
            row["evidence_digest"] = _digest(row)
            cur.execute(
                f"""INSERT INTO public.task_execution_evidence ({", ".join(row)})
                    VALUES ({", ".join(["%s"] * len(row))}) ON CONFLICT DO NOTHING""",
                list(row.values()),
            )
            return cur.execute(
                "SELECT * FROM public.task_execution_evidence WHERE tenant_id = %s AND evidence_digest = %s",
                (tenant_id, row["evidence_digest"]),
            ).fetchone()

    def list_evidence(self, tenant_id: str, task_key: str, node_id: str) -> list[Row]:
        with self._tx(tenant_id) as cur:
            return cur.execute(
                """SELECT * FROM public.task_execution_evidence
                   WHERE tenant_id = %s AND task_key = %s AND node_id = %s ORDER BY recorded_at, evidence_digest""",
                (tenant_id, task_key, node_id),
            ).fetchall()

    # Decisions

    def issue_decision(
        self, tenant_id: str, task_key: str, node_id: str, *, decision_id: UUID, action: str, target: str, head_sha: str,
        policy_version: str, decided_by: str, expires_at: datetime,
    ) -> Row:
        """Store an approval for one action on one target at one commit. It can be used once."""
        with self._tx(tenant_id) as cur:
            try:
                return cur.execute(
                    """INSERT INTO public.task_execution_decisions
                       (tenant_id, decision_id, task_key, node_id, action, target, head_sha, policy_version, decided_by,
                        expires_at)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING *""",
                    (tenant_id, decision_id, task_key, node_id, action, target, head_sha, policy_version, decided_by,
                     expires_at),
                ).fetchone()
            except errors.UniqueViolation as exc:
                raise DecisionRejected(f"Decision {decision_id} was already issued.") from exc

    @staticmethod
    def _consume(cur: Any, tenant_id: str, decision_id: UUID, used_by: str, terms: dict[str, str]) -> Row:
        # Lock first, test afterwards: of two sessions racing here the second waits on the row, and
        # the UPDATE below then compares expires_at with the clock as it is after that wait.
        cur.execute(
            "SELECT 1 FROM public.task_execution_decisions WHERE tenant_id = %s AND decision_id = %s FOR UPDATE",
            (tenant_id, decision_id),
        )
        row = cur.execute(
            """UPDATE public.task_execution_decisions SET consumed_at = clock_timestamp(), consumed_by_effect_key = %s
               WHERE tenant_id = %s AND decision_id = %s AND consumed_at IS NULL AND expires_at > clock_timestamp()
                 AND task_key = %s AND node_id = %s AND action = %s AND target = %s AND head_sha = %s
                 AND policy_version = %s
               RETURNING *""",
            (used_by, tenant_id, decision_id, terms["task_key"], terms["node_id"], terms["action"], terms["target"],
             terms["head_sha"], terms["policy_version"]),
        ).fetchone()
        if row is not None:
            return row
        found = cur.execute(
            """SELECT *, expires_at <= clock_timestamp() AS expired FROM public.task_execution_decisions
               WHERE tenant_id = %s AND decision_id = %s""",
            (tenant_id, decision_id),
        ).fetchone()
        if found is None:
            raise DecisionRejected(f"Decision {decision_id} is unknown.")
        if found["consumed_at"] is not None:
            raise DecisionRejected(f"Decision {decision_id} was already used.")
        if found["expired"]:
            raise DecisionRejected(f"Decision {decision_id} expired at {found['expires_at']}.")
        differs = sorted(name for name, value in terms.items() if found[name] != value)
        raise DecisionRejected(f"Decision {decision_id} was made for a different {', '.join(differs)}.")

    def consume_decision(
        self, tenant_id: str, decision_id: UUID, *, used_by: str, task_key: str, node_id: str, action: str, target: str,
        head_sha: str, policy_version: str,
    ) -> Row:
        """Use the decision up. used_by names the effect it authorised."""
        terms = {"task_key": task_key, "node_id": node_id, "action": action, "target": target, "head_sha": head_sha,
                 "policy_version": policy_version}
        with self._tx(tenant_id) as cur:
            return self._consume(cur, tenant_id, decision_id, used_by, terms)

    # External effects

    def record_intent(
        self, tenant_id: str, task_key: str, node_id: str, lease_id: UUID, *, action: str, target: str,
        target_version: str, payload: Any, decision_id: UUID | None = None, policy_version: str | None = None,
    ) -> Row:
        """Commit the intent to perform an external effect, before performing it.

        Calling again with the same intent returns the existing row: status 'confirmed' means the
        effect already happened and must not be repeated; 'intended' means the outcome is unknown,
        and retry_count goes up. A decision, when given, is used up in the same transaction. It
        has to be for the node's checkpointed head_sha, which target_version must equal, and a
        retry is refused once that commit or the policy version has changed.
        """
        key, intent = effect_key(tenant_id, task_key, node_id, action, target, target_version), _digest(payload)
        with self._tx(tenant_id) as cur:
            node = self._held(cur, tenant_id, task_key, node_id, lease_id)
            if decision_id is not None and (policy_version is None or node["head_sha"] != target_version):
                raise DecisionRejected(
                    "Using a decision needs the policy version and a target_version equal to the checkpointed head_sha."
                )
            existing = self._locked_effect(cur, tenant_id, key)
            if existing is not None:
                if (existing["intent_digest"], existing["decision_id"]) != (intent, decision_id):
                    raise EffectConflict(f"Effect {action} on {target}@{target_version} is recorded with another intent.")
                if existing["status"] == "confirmed":
                    return existing
                if decision_id is not None:  # consumed for this effect already; it must still cover the retry
                    used = cur.execute(
                        "SELECT * FROM public.task_execution_decisions WHERE tenant_id = %s AND decision_id = %s",
                        (tenant_id, decision_id),
                    ).fetchone()
                    if (used["head_sha"], used["policy_version"]) != (node["head_sha"], policy_version):
                        raise DecisionRejected(f"Decision {decision_id} was made for a different commit or policy.")
                self._still_held(cur, tenant_id, task_key, node_id, lease_id)
                return cur.execute(
                    """UPDATE public.task_execution_effects SET retry_count = retry_count + 1
                       WHERE tenant_id = %s AND effect_key = %s RETURNING *""",
                    (tenant_id, key),
                ).fetchone()
            if decision_id is not None:
                self._consume(cur, tenant_id, decision_id, key, {
                    "task_key": task_key, "node_id": node_id, "action": action, "target": target,
                    "head_sha": node["head_sha"], "policy_version": policy_version,
                })
            self._still_held(cur, tenant_id, task_key, node_id, lease_id)
            return cur.execute(
                """INSERT INTO public.task_execution_effects
                   (tenant_id, effect_key, task_key, node_id, action, target, target_version, intent_digest, lease_id,
                    decision_id)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING *""",
                (tenant_id, key, task_key, node_id, action, target, target_version, intent, lease_id, decision_id),
            ).fetchone()

    @staticmethod
    def _locked_effect(cur: Any, tenant_id: str, key: str) -> Row | None:
        """Lock the effect row, then read it, so a confirmation that was committing is seen, not missed.

        The lock statement returns nothing for a confirmed row (row security hides it from writers),
        which is why the read is separate.
        """
        where = "FROM public.task_execution_effects WHERE tenant_id = %s AND effect_key = %s"
        cur.execute(f"SELECT 1 {where} FOR UPDATE", (tenant_id, key))
        return cur.execute(f"SELECT * {where}", (tenant_id, key)).fetchone()

    def confirm_effect(self, tenant_id: str, effect_key: str, receipt: dict[str, Any]) -> Row:
        """Store the receipt of an effect that happened. No lease is asked for: the effect is a fact
        even if the lease ran out while it was in flight. The first receipt is final."""
        digest = _digest(receipt)
        with self._tx(tenant_id) as cur:
            row = self._locked_effect(cur, tenant_id, effect_key)
            if row is None:
                raise LookupError("Unknown effect; record the intent before the receipt.")
            if row["status"] == "confirmed":
                if row["receipt_digest"] != digest:
                    raise EffectConflict("The effect is already confirmed with a different receipt.")
                return row
            return cur.execute(
                """UPDATE public.task_execution_effects
                   SET status = 'confirmed', receipt = %s, receipt_digest = %s, confirmed_at = clock_timestamp()
                   WHERE tenant_id = %s AND effect_key = %s RETURNING *""",
                (Jsonb(receipt), digest, tenant_id, effect_key),
            ).fetchone()
