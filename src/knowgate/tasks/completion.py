"""관리 대상 작업의 완료 게이트.

실행 원장(038_task_execution.sql)에 노드가 하나라도 있는 작업이 관리 대상이다. 이 판정에 호출자가 보낸 값은 쓰지 않는다.
관리 대상은 다음을 모두 만족할 때만 완료할 수 있다.

- 호출자가 Task Hub 선점을 지금 쥐고 있다. 노드가 모두 끝났어도 필요하고, force로 남의 선점을 넘겨받을 수 없다.
- 모든 노드가 끝났거나(done) 지금 유효한 lease를 쥐고 있다.
- 모든 노드에 head_sha가 기록돼 있고, 그 attempt·lease·head_sha에 묶인 신뢰된 독립 통과 증거가 있다(evidence.evaluate_evidence).

게이트는 연결을 열지 않는다. Task Hub 상태를 바꾸는 트랜잭션의 커서를 받아 그 안에서 잠근 뒤 읽는다.
기다릴 수 있는 일을 먼저 모두 끝낸다: 선점 행, 통과 영수증 행, 노드 행, 그리고 노드 테이블의 SHARE 잠금이다.
그 뒤에 한 번 읽은 것으로만 판정하고, 시각은 그때의 데이터베이스 시계와 비교한다.
잠금은 완료가 기록되거나 호출이 멈출 때까지 남는다. 그동안 노드 추가(add_node)·head_sha 변경·lease 갱신과 종료·
새 증거 기록이 끼어들지 못한다. 원장을 쓰는 다른 작업도 그동안 기다린다.
통과하면 그 근거를 영수증 행에 남긴다. 응답을 잃은 완료를 같은 입력으로 다시 부르면 그 근거로 마저 끝낸다.

원장의 증거 행에는 검사 이름이 없다. 한 행이 그 노드의 독립 검증 한 번이므로 필수 검사는 노드마다 CHECK 하나다.
실행 사이클이 켜진 게이트는 정지 기록(041_task_execution_control.sql의 faults)도 같은 잠금 아래에서 읽는다. 정지된 작업은
새 판정으로도, 저장된 통과 기록으로도 완료할 수 없다. 정지 기록은 노드 갱신과 한 트랜잭션이므로 SHARE 잠금 뒤에는 늘지 않는다.

base_sha와 contract_digest는 원장의 노드에 없다. 그래서 현재 attempt의 신뢰 출처 증거들이 모두 같은 값을 댈 때만
그 값을 현재 맥락으로 삼는다. policy_digest는 게이트에 준 값이 있으면 그 값과 대조한다.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from knowgate.tasks.cycle_types import MAX_FAULTS
from knowgate.tasks.evidence import (
    TRUSTED_SOURCES,
    EvidenceBinding,
    EvidenceOutcome,
    EvidenceRecord,
    EvidenceSource,
    VerificationRequirement,
    evaluate_evidence,
    evidence_digest,
)
from knowgate.tasks.execution_store import ExecutionError
from knowgate.tasks.models import CompletionVerification, TrustedVerification

Row = dict[str, Any]
CHECK = "independent_verification"
_REQUIREMENT = VerificationRequirement(required_checks=frozenset({CHECK}))
_OUTCOMES = {"pass": EvidenceOutcome.PASSED, "fail": EvidenceOutcome.FAILED, "error": EvidenceOutcome.ERROR}
_BARE_SHA256 = re.compile(r"[0-9a-f]{64}")
_TASK = "FROM public.task_execution_nodes WHERE tenant_id = %s AND task_key = ANY(%s) ORDER BY task_key, node_id"
_LOCK_NODES = f"SELECT task_key, node_id {_TASK} FOR UPDATE"
_NODES = f"SELECT *, (status = 'running' AND lease_expires_at > clock_timestamp()) AS held {_TASK}"
_LOCK_CLAIM = "SELECT 1 FROM public.task_hub_state WHERE tenant_id = %s AND task_key = %s FOR UPDATE"
_LOCK_LEDGER = "LOCK TABLE public.task_execution_nodes IN SHARE MODE"  # the app role may take it: it has UPDATE
_TASKS = "SELECT DISTINCT task_key FROM public.task_execution_nodes WHERE tenant_id = %s"
# The last statement of a check. Its clock is read after every wait, its own included: the caller's claim is
# live and no node of the task is without a lease that is finished or still running.
_STILL_VALID = """SELECT
    (SELECT count(*) FROM public.task_hub_state
      WHERE tenant_id = %(tenant)s AND task_key = %(claim)s AND lease_until > clock_timestamp()
        AND claimed_by_user = %(user)s AND claimed_by_device = %(device)s AND claimed_by_agent = %(agent)s
        AND lease_id IS NOT DISTINCT FROM %(lease)s::uuid) AS claims,
    (SELECT count(*) FROM public.task_execution_nodes
      WHERE tenant_id = %(tenant)s AND task_key = ANY(%(keys)s)
        AND (status = 'done' OR (status = 'running' AND lease_expires_at > clock_timestamp()))) AS valid_nodes"""
_RECEIPT = "public.task_hub_create_requests WHERE tenant_id = %s AND user_id = %s AND request_id = %s"
# Waits for anyone writing the same receipt and leaves the row locked and empty until a pass fills it.
_RESERVE = """INSERT INTO public.task_hub_create_requests (tenant_id, user_id, request_id, fingerprint)
              VALUES (%s, %s, %s, %s) ON CONFLICT (tenant_id, user_id, request_id)
              DO UPDATE SET fingerprint = EXCLUDED.fingerprint, issue_key = NULL, jira_context = NULL"""
_STORE = """UPDATE public.task_hub_create_requests SET jira_context = %s::jsonb
            WHERE tenant_id = %s AND user_id = %s AND request_id = %s"""
_PATHS = """SELECT repo, normalized_path FROM public.task_execution_path_locks
            WHERE tenant_id = %s AND task_key = %s AND node_id = %s AND lease_id = %s"""
_EVIDENCE = """SELECT * FROM public.task_execution_evidence
               WHERE tenant_id = %s AND task_key = %s AND node_id = %s ORDER BY recorded_at, evidence_digest"""
_CONTROL_TABLES = ["public.task_execution_jira_intents", "public.task_execution_faults"]
_CONTROL = """SELECT count(*) AS n FROM unnest(%s::text[]) AS wanted(name) JOIN pg_class c ON c.oid = to_regclass(wanted.name)
              WHERE c.relrowsecurity AND c.relforcerowsecurity
                AND has_table_privilege(c.oid, 'SELECT') AND has_table_privilege(c.oid, 'INSERT')"""
_FAULTS = """SELECT * FROM public.task_execution_faults WHERE tenant_id = %s AND task_key = ANY(%s)
             ORDER BY recorded_at, task_key, node_id, seq"""
_STOPPED_KEYS = "SELECT DISTINCT task_key FROM public.task_execution_faults WHERE tenant_id = %s AND (severity = 'P0' OR seq = %s)"
_NO_CLAIM = "no active Task Hub claim held by the caller"


@dataclass(frozen=True)
class Caller:
    """Who is completing, as the service authenticated it, and the receipt a pass of this request is stored under."""

    claim_key: str
    user_id: str
    device: str
    agent: str
    lease_id: UUID | None
    receipt_id: UUID
    fingerprint: str


class Unmanaged(Exception):
    """The ledger has no node for the task. Raised so that the transaction step, and every lock in it, is undone."""


class CompletionRefused(ValueError):
    """A managed task lacks a live claim, a valid lease or trusted independent evidence. Nothing was changed."""


class TaskStopped(ExecutionError):
    """A recorded fault stopped the task. Only an operator, outside the execution cycle, can resolve that."""


def require_control_ledger(cur: Any) -> None:
    """Refuse unless this role can use both tables of migration 041. Asked once, before anything relies on them."""
    if cur.execute(_CONTROL, (_CONTROL_TABLES,)).fetchone()["n"] != len(_CONTROL_TABLES):
        raise ExecutionError("The execution cycle needs migration 041_task_execution_control.sql with its privileges and forced RLS.")


def task_faults(cur: Any, tenant_id: str, keys: Iterable[str]) -> list[Row]:
    """Every fault of these tasks, oldest first. A node whose faults are not numbered 1, 2, ... in order is a stop too."""
    rows = cur.execute(_FAULTS, (tenant_id, sorted(set(keys)))).fetchall()
    numbered: dict[tuple[str, str], list[Row]] = {}
    for row in sorted(rows, key=lambda row: row["seq"]):
        numbered.setdefault((row["task_key"], row["node_id"]), []).append(row)
    for (task_key, node_id), found in numbered.items():
        attempts = [row["attempt"] for row in found]
        if [row["seq"] for row in found] != list(range(1, len(found) + 1)) or attempts != sorted(set(attempts)):
            raise TaskStopped(f"The faults of {task_key}/{node_id} are out of sequence; the task is held for an operator.")
    return rows


def open_stops(faults: Iterable[Row]) -> list[Row]:
    """The faults that stop their task: any P0, and the fourth P1 of one node."""
    return [row for row in faults if row["severity"] == "P0" or row["seq"] >= MAX_FAULTS]


def _sha256(value: str) -> str:
    """policy.policy_digest and the ledger write bare hex; evidence.py expects the 'sha256:' form."""
    return f"sha256:{value}" if _BARE_SHA256.fullmatch(value) else value


def _source(value: str) -> EvidenceSource:
    """An unknown source is not trusted. It is never read as one of the trusted names."""
    try:
        return EvidenceSource(value)
    except ValueError:
        return EvidenceSource.CALLER_ASSERTED


def _record(row: Row) -> EvidenceRecord:
    return EvidenceRecord(
        binding=EvidenceBinding(
            tenant_id=row["tenant_id"], task_key=row["task_key"], node_id=row["node_id"], attempt=row["attempt"],
            lease_id=str(row["lease_id"]), repo=row["repo"], base_sha=row["base_sha"], head_sha=row["head_sha"],
            contract_digest=_sha256(row["contract_digest"]), policy_digest=_sha256(row["policy_digest"]),
        ),
        check_name=CHECK, outcome=_OUTCOMES[row["result"]], source=_source(row["source"]), run_id=row["run_id"],
        verifier=row["verifier"], artifact_digest=_sha256(row["artifact_digest"]),
    )


def _verdict(node: Row, rows: list[Row], policy_digest: str | None) -> tuple[list[str], list[Row]]:
    """Why the node's evidence does not open completion, or the ledger rows that do."""
    if not node["head_sha"]:
        return ["no recorded head_sha"], []
    if not rows:
        return [f"missing:{CHECK}"], []
    try:
        records = [_record(row) for row in rows]
    except ValueError:  # a row evidence.py cannot read might be a failure, so it cannot be skipped
        return ["evidence unreadable"], []
    lease_id = str(node["lease_id"])
    contexts = {
        (b.base_sha, b.contract_digest, b.policy_digest) for record in records for b in [record.binding]
        if record.source in TRUSTED_SOURCES and (b.attempt, b.lease_id, b.head_sha) == (node["attempt"], lease_id, node["head_sha"])
    }
    if len(contexts) > 1:
        return ["trusted evidence disagrees on base_sha, contract_digest or policy_digest"], []
    # Without current trusted evidence nothing can pass; the latest row's values only serve to name the reasons.
    latest = records[-1].binding
    base_sha, contract_digest, evidence_policy = next(iter(contexts), (latest.base_sha, latest.contract_digest, latest.policy_digest))
    current = EvidenceBinding(
        tenant_id=node["tenant_id"], task_key=node["task_key"], node_id=node["node_id"], attempt=node["attempt"],
        lease_id=lease_id, repo=node["repo"], base_sha=base_sha, head_sha=node["head_sha"],
        contract_digest=contract_digest, policy_digest=policy_digest or evidence_policy,
    )
    result = evaluate_evidence(requirement=_REQUIREMENT, current=current, implementer=node["holder"] or "", records=records)
    if result.satisfied:
        return [], [row for row, record in zip(rows, records, strict=True) if evidence_digest(record) in result.accepted]
    return [
        *(f"missing:{name}" for name in result.missing_checks), *(f"blocked:{name}" for name in result.blocked_checks),
        *result.problems, *sorted({reason for rejection in result.rejections for reason in rejection.reasons}),
    ], []


def _still_valid(cur: Any, tenant_id: str, caller: Caller, keys: list[str]) -> Row:
    return cur.execute(_STILL_VALID, {
        "tenant": tenant_id, "claim": caller.claim_key, "user": caller.user_id, "device": caller.device,
        "agent": caller.agent, "lease": caller.lease_id, "keys": keys,
    }).fetchone()


def _read_committed(cur: Any, keys: Iterable[str]) -> None:
    """Refuse a snapshot isolation level: it would hide what was committed while the locks were waited for."""
    isolation = cur.execute("SHOW transaction_isolation").fetchone()["transaction_isolation"]
    if isolation != "read committed":
        raise _refused(keys, [f"the check needs read committed isolation, not {isolation}"])


def _refused(keys: Iterable[str], reasons: list[str]) -> CompletionRefused:
    return CompletionRefused(
        f"{' / '.join(keys)} is a managed task and cannot be completed: {'; '.join(reasons)}. "
        "Nothing was changed and any lease is kept."
    )


class CompletionGate:
    def __init__(self, *, policy_digest: str | None = None, resolve: Callable[[str], str] | None = None) -> None:
        """With `resolve`, which gives the key an issue has now, recorded stops close completion as well."""
        self.policy_digest = _sha256(policy_digest) if policy_digest else None
        self._resolve = resolve

    @staticmethod
    def other_tasks(cur: Any, tenant_id: str, known: Iterable[str]) -> list[str] | None:
        """Every other ledger task key of the tenant: any may be an earlier key of the issue. None without a ledger."""
        if not cur.execute("SELECT to_regclass('public.task_execution_nodes') IS NOT NULL AS present").fetchone()["present"]:
            return None
        return sorted({row["task_key"] for row in cur.execute(_TASKS, (tenant_id,)).fetchall()} - set(known))

    def _refuse_stopped(self, cur: Any, tenant_id: str, claim_key: str, trusted: TrustedVerification) -> None:
        """Refuse a stored pass when the issue is stopped under any of its keys.

        The pass names the keys the issue had. A stopped task under yet another key may have been planned since,
        so the tracker is asked about it; one it cannot resolve raises, which refuses the completion too.
        """
        if self._resolve is None:
            return
        known = {claim_key, *(name.rpartition("/")[0] for name in trusted.nodes)}
        stopped = {row["task_key"] for row in cur.execute(_STOPPED_KEYS, (tenant_id, MAX_FAULTS)).fetchall()}
        if hit := sorted(key for key in stopped if key in known or self._resolve(key) == claim_key):
            raise _refused([claim_key], [f"stopped by a recorded fault ({', '.join(hit)})"])
        task_faults(cur, tenant_id, known)  # a broken sequence is a stop as well

    def refuse_ordinary(self, cur: Any, tenant_id: str, trusted: TrustedVerification) -> None:
        """Refuse a pass to a completion outside the managed path. This gate gives it to either."""

    def stored_pass(self, cur: Any, tenant_id: str, caller: Caller) -> TrustedVerification:
        """The pass stored for this exact request, for a retry after Jira may already have been written. Unmanaged if none.

        It is given back only to the holder of a claim that is still live; the node leases are not asked for again.
        The ledger stays locked while the completion is resumed, as it was when the pass was given.
        """
        receipt = (tenant_id, caller.user_id, caller.receipt_id)
        _read_committed(cur, [caller.claim_key])
        cur.execute(_LOCK_CLAIM, (tenant_id, caller.claim_key))
        cur.execute(f"SELECT 1 FROM {_RECEIPT} FOR UPDATE", receipt)
        cur.execute(_LOCK_LEDGER)
        stored = cur.execute(f"SELECT fingerprint, jira_context FROM {_RECEIPT}", receipt).fetchone()
        if stored is None or stored["fingerprint"] != caller.fingerprint or not stored["jira_context"]:
            raise Unmanaged
        trusted = TrustedVerification.model_validate(stored["jira_context"])
        if _still_valid(cur, tenant_id, caller, [])["claims"] != 1:
            raise _refused([caller.claim_key], [_NO_CLAIM])
        self._refuse_stopped(cur, tenant_id, caller.claim_key, trusted)
        return trusted

    def check(
        self, cur: Any, tenant_id: str, task_keys: Iterable[str], resolved: Iterable[str], caller: Caller,
        report: CompletionVerification | None = None, *, resuming: bool = False,
    ) -> TrustedVerification | None:
        """The evidence that opens completion, stored as the pass of this request. Unmanaged or CompletionRefused otherwise.

        cur belongs to the transaction that will record the completion. task_keys are every key the issue goes by,
        resolved every ledger task key the caller has asked Jira about, task_keys included. resuming says the
        completion was begun without a pass, when nothing managed the task: it is only told whether that still holds.
        """
        keys = sorted(set(task_keys))
        receipt = (tenant_id, caller.user_id, caller.receipt_id)
        _read_committed(cur, keys)  # before anything is decided, "not managed" included
        # Everything that can wait, first. Nothing read before this point is used.
        cur.execute(_LOCK_CLAIM, (tenant_id, caller.claim_key))
        if not resuming:  # a resumed completion is never given a pass, so it leaves no receipt for one either
            cur.execute(_RESERVE, (*receipt, caller.fingerprint))
        locked = {(row["task_key"], row["node_id"]) for row in cur.execute(_LOCK_NODES, (tenant_id, keys)).fetchall()}
        cur.execute(_LOCK_LEDGER)  # no node is added or changed from here on
        appeared = {row["task_key"] for row in cur.execute(_TASKS, (tenant_id,)).fetchall()} - set(resolved)
        nodes = cur.execute(_NODES, (tenant_id, keys)).fetchall()
        if not nodes and not appeared:
            if resuming:  # None, not an exception: the ledger lock must outlive this savepoint, to the commit
                return None
            raise Unmanaged
        refusals: list[str] = []
        if resuming:  # its Jira write was never checked, so no evidence found now can stand in for a pass
            refusals.append("the ledger began to manage it after this completion was started, with no stored pass")
        if appeared:  # planned while this call waited; any of them may be an earlier key of the issue
            refusals.append(f"ledger tasks appeared during the check ({', '.join(sorted(appeared))}); call again")
        if not {(node["task_key"], node["node_id"]) for node in nodes} <= locked:
            refusals.append("a node was added during the check")  # its row is not locked, so evidence could still arrive
        if self._resolve is not None:
            refusals += [
                f"{stop['task_key']}/{stop['node_id']}: stopped by a recorded fault ({stop['severity']} {stop['code']})"
                for stop in open_stops(task_faults(cur, tenant_id, keys))
            ]
        accepted: list[Row] = []
        heads: dict[str, str] = {}
        for node in nodes:
            name, where = f"{node['task_key']}/{node['node_id']}", (tenant_id, node["task_key"], node["node_id"])
            if node["status"] != "done":
                if not node["held"]:
                    refusals.append(f"{name}: no valid lease (status {node['status']})")
                    continue
                reserved = cur.execute(_PATHS, (*where, node["lease_id"])).fetchall()
                # The exact set, as execution_store._held asks of every write under the lease.
                if sorted((row["repo"], row["normalized_path"]) for row in reserved) != [
                    (node["repo"], path) for path in sorted(node["write_paths"])
                ]:
                    refusals.append(f"{name}: no valid lease (it no longer holds all of its write paths)")
                    continue
            problems, passed = _verdict(node, cur.execute(_EVIDENCE, where).fetchall(), self.policy_digest)
            if problems:
                refusals.append(f"{name}: {', '.join(problems)}")
            accepted += passed
            heads[name] = node["head_sha"] or ""
        trusted = TrustedVerification(
            sources=sorted({row["source"] for row in accepted}),
            evidence_digests=sorted(row["evidence_digest"] for row in accepted), nodes=heads, caller=report,
        )
        if not refusals:  # undone with everything else if the last look below refuses
            cur.execute(_STORE, (json.dumps(trusted.model_dump(mode="json")), *receipt))
        # Reading the reservations and the evidence may have waited too, so the leases are compared once more, last.
        final = _still_valid(cur, tenant_id, caller, keys)
        if final["claims"] != 1:
            refusals.append(_NO_CLAIM)
        if final["valid_nodes"] != len(nodes) and not any("no valid lease" in reason for reason in refusals):
            refusals.append("a node lease ran out during the check")
        if refusals:
            raise _refused(keys, refusals)
        return trusted
