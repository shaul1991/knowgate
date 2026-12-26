"""관리 대상 작업의 완료 게이트.

실행 원장(038_task_execution.sql)에 노드가 하나라도 있는 작업이 관리 대상이다. 이 판정에 호출자가 보낸 값은 쓰지 않는다.
관리 대상은 다음을 모두 만족할 때만 완료할 수 있다.

- 호출자가 Task Hub 선점을 지금 쥐고 있다. 노드가 모두 끝났어도 필요하고, force로 남의 선점을 넘겨받을 수 없다.
- 모든 노드가 끝났거나(done) 지금 유효한 lease를 쥐고 있다.
- 모든 노드에 head_sha가 기록돼 있고, 그 attempt·lease·head_sha에 묶인 신뢰된 독립 통과 증거가 있다(evidence.evaluate_evidence).

게이트는 연결을 열지 않는다. Task Hub 상태를 바꾸는 트랜잭션의 커서를 받아 그 안에서 선점 행과 노드 행을 잠근 뒤 읽는다.
그래서 잠금은 완료가 기록되거나 호출이 멈출 때까지 남고, 그동안 head_sha 변경·노드 종료·새 증거 기록이 끼어들지 못한다.
시각은 모두 데이터베이스 시계로 잠금을 얻은 뒤에 비교한다.

원장의 증거 행에는 검사 이름이 없다. 한 행이 그 노드의 독립 검증 한 번이므로 필수 검사는 노드마다 CHECK 하나다.
base_sha와 contract_digest는 원장의 노드에 없다. 그래서 현재 attempt의 신뢰 출처 증거들이 모두 같은 값을 댈 때만
그 값을 현재 맥락으로 삼는다. policy_digest는 게이트에 준 값이 있으면 그 값과 대조한다.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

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
from knowgate.tasks.models import TrustedVerification

Row = dict[str, Any]
CHECK = "independent_verification"
_REQUIREMENT = VerificationRequirement(required_checks=frozenset({CHECK}))
_OUTCOMES = {"pass": EvidenceOutcome.PASSED, "fail": EvidenceOutcome.FAILED, "error": EvidenceOutcome.ERROR}
_BARE_SHA256 = re.compile(r"[0-9a-f]{64}")
_TASK = "FROM public.task_execution_nodes WHERE tenant_id = %s AND task_key = ANY(%s) ORDER BY task_key, node_id"
_LOCK = f"SELECT task_key, node_id {_TASK} FOR UPDATE"
_NODES = f"SELECT *, (status = 'running' AND lease_expires_at > clock_timestamp()) AS held {_TASK}"
_CLAIM = """SELECT lease_until > clock_timestamp() AS active FROM public.task_hub_state
            WHERE tenant_id = %s AND task_key = %s FOR UPDATE"""
_EVIDENCE = """SELECT * FROM public.task_execution_evidence
               WHERE tenant_id = %s AND task_key = %s AND node_id = %s ORDER BY recorded_at, evidence_digest"""
# Ledger tasks that Task Hub has not recorded as completed. One of them may be this issue under an earlier key.
_OPEN = """SELECT DISTINCT n.task_key FROM public.task_execution_nodes n
           WHERE n.tenant_id = %s AND n.task_key <> ALL(%s) AND NOT EXISTS (
               SELECT 1 FROM public.task_hub_state s
               WHERE s.tenant_id = n.tenant_id AND s.task_key = n.task_key AND s.completion IS NOT NULL)
           ORDER BY n.task_key"""


class CompletionRefused(ValueError):
    """A managed task lacks a live claim, a valid lease or trusted independent evidence. Nothing was changed."""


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


class CompletionGate:
    def __init__(self, *, policy_digest: str | None = None) -> None:
        self.policy_digest = _sha256(policy_digest) if policy_digest else None

    @staticmethod
    def open_tasks(cur: Any, tenant_id: str, known: Iterable[str]) -> list[str] | None:
        """Other ledger task keys that may be an earlier key of the issue. None when the database has no ledger."""
        if not cur.execute("SELECT to_regclass('public.task_execution_nodes') IS NOT NULL AS present").fetchone()["present"]:
            return None
        return [row["task_key"] for row in cur.execute(_OPEN, (tenant_id, sorted(set(known)))).fetchall()]

    def check(
        self, cur: Any, tenant_id: str, task_keys: Iterable[str], *, claim_key: str, forced: bool = False,
    ) -> TrustedVerification | None:
        """None for a task the ledger does not know. Otherwise the evidence that opens completion, or CompletionRefused.

        cur belongs to the transaction that will record the completion. task_keys are every key the issue goes by,
        claim_key the one its Task Hub claim is stored under, and forced says the caller is overriding another holder.
        """
        keys = sorted(set(task_keys))
        refusals: list[str] = []
        if cur.execute("SHOW transaction_isolation").fetchone()["transaction_isolation"] != "read committed":
            refusals.append("the check needs read committed isolation")  # a snapshot would hide what the locks waited for
        for _ in range(3):
            locked = {(row["task_key"], row["node_id"]) for row in cur.execute(_LOCK, (tenant_id, keys)).fetchall()}
            nodes = cur.execute(_NODES, (tenant_id, keys)).fetchall()  # read after the wait for the locks
            if {(node["task_key"], node["node_id"]) for node in nodes} <= locked:
                break
        else:
            refusals.append("nodes were being added during the check")
        if not nodes:
            return None
        claim = cur.execute(_CLAIM, (tenant_id, claim_key)).fetchone()
        if forced or claim is None or not claim["active"]:
            refusals.append("no active Task Hub claim held by the caller")
        accepted: list[Row] = []
        heads: dict[str, str] = {}
        for node in nodes:
            name = f"{node['task_key']}/{node['node_id']}"
            if node["status"] != "done" and not node["held"]:
                refusals.append(f"{name}: no valid lease (status {node['status']})")
                continue
            rows = cur.execute(_EVIDENCE, (tenant_id, node["task_key"], node["node_id"])).fetchall()
            problems, passed = _verdict(node, rows, self.policy_digest)
            if problems:
                refusals.append(f"{name}: {', '.join(problems)}")
            accepted += passed
            heads[name] = node["head_sha"] or ""
        if refusals:
            raise CompletionRefused(
                f"{' / '.join(keys)} is a managed task and cannot be completed: {'; '.join(refusals)}. "
                "Nothing was changed and any lease is kept."
            )
        return TrustedVerification(
            sources=sorted({row["source"] for row in accepted}),
            evidence_digests=sorted(row["evidence_digest"] for row in accepted), nodes=heads,
        )
