"""관리 대상 작업의 완료 게이트.

실행 원장(execution_store)에 노드가 하나라도 있는 작업이 관리 대상이다. 이 판정에 호출자가 보낸 값은 쓰지 않는다.
관리 대상은 모든 노드가 다음을 만족할 때만 완료할 수 있다.

- 끝났거나(done) 지금 유효한 lease를 쥐고 있다.
- head_sha가 기록돼 있다.
- 그 attempt·lease·head_sha에 묶인 신뢰된 독립 통과 증거가 있다(evidence.evaluate_evidence).

원장의 증거 행에는 검사 이름이 없다. 한 행이 그 노드의 독립 검증 한 번이므로 필수 검사는 노드마다 CHECK 하나다.
base_sha와 contract_digest는 원장의 노드에 없다. 그래서 현재 attempt의 신뢰 출처 증거들이 모두 같은 값을 댈 때만
그 값을 현재 맥락으로 삼는다. policy_digest는 게이트에 준 값이 있으면 그 값과 대조한다.

원장을 읽지 못하면 관리 대상 여부를 알 수 없으므로 거부한다.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable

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
from knowgate.tasks.execution_store import PostgresExecutionStore, Row, StaleLease
from knowgate.tasks.models import TrustedVerification

logger = logging.getLogger(__name__)

CHECK = "independent_verification"
_REQUIREMENT = VerificationRequirement(required_checks=frozenset({CHECK}))
_OUTCOMES = {"pass": EvidenceOutcome.PASSED, "fail": EvidenceOutcome.FAILED, "error": EvidenceOutcome.ERROR}
_BARE_SHA256 = re.compile(r"[0-9a-f]{64}")
_NODES = """SELECT task_key, node_id, status, lease_id FROM public.task_execution_nodes
            WHERE tenant_id = %s AND task_key = ANY(%s) ORDER BY task_key, node_id"""
_EVIDENCE = """SELECT * FROM public.task_execution_evidence
               WHERE tenant_id = %s AND task_key = %s AND node_id = %s ORDER BY recorded_at, evidence_digest"""


class CompletionRefused(ValueError):
    """A managed task lacks a valid lease or trusted independent evidence. Nothing was changed."""


def _sha256(value: str) -> str:
    """policy.policy_digest and the ledger write bare hex; evidence.py expects the 'sha256:' form."""
    return f"sha256:{value}" if _BARE_SHA256.fullmatch(value) else value


def _record(row: Row) -> EvidenceRecord:
    # An unknown source is not trusted. It is never read as one of the trusted names.
    source = row["source"] if row["source"] in EvidenceSource else EvidenceSource.CALLER_ASSERTED
    return EvidenceRecord(
        binding=EvidenceBinding(
            tenant_id=row["tenant_id"], task_key=row["task_key"], node_id=row["node_id"], attempt=row["attempt"],
            lease_id=str(row["lease_id"]), repo=row["repo"], base_sha=row["base_sha"], head_sha=row["head_sha"],
            contract_digest=_sha256(row["contract_digest"]), policy_digest=_sha256(row["policy_digest"]),
        ),
        check_name=CHECK, outcome=_OUTCOMES[row["result"]], source=EvidenceSource(source), run_id=row["run_id"],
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
    def __init__(self, store: PostgresExecutionStore, *, policy_digest: str | None = None) -> None:
        self.store = store
        self.policy_digest = _sha256(policy_digest) if policy_digest else None

    def check(self, tenant_id: str, task_keys: Iterable[str]) -> TrustedVerification | None:
        """None for a task the ledger does not know. Otherwise the evidence that opens completion, or CompletionRefused.

        task_keys are the names one task goes by (the key asked for and the key Jira answers with).
        """
        keys = sorted(set(task_keys))
        try:
            refusals, accepted, heads = self._evaluate(tenant_id, keys)
        except Exception as exc:  # noqa: BLE001 - 읽지 못한 이유가 무엇이든 거부한다. 접속 정보가 섞일 수 있어 종류만 남긴다
            logger.warning("Completion gate could not read the execution ledger for %s: %s", keys, type(exc).__name__)
            refusals = ["the execution ledger could not be read"]
        if refusals:
            raise CompletionRefused(
                f"{' / '.join(keys)} is a managed task and cannot be completed: {'; '.join(refusals)}. "
                "Nothing was changed and any lease is kept."
            )
        if not heads:
            return None
        return TrustedVerification(
            sources=sorted({row["source"] for row in accepted}),
            evidence_digests=sorted(row["evidence_digest"] for row in accepted), nodes=heads,
        )

    def _evaluate(self, tenant_id: str, keys: list[str]) -> tuple[list[str], list[Row], dict[str, str]]:
        refusals: list[str] = []
        accepted: list[Row] = []
        heads: dict[str, str] = {}
        with self.store._tx(tenant_id) as cur:  # one transaction, so every node is judged by the same ledger clock
            for found in cur.execute(_NODES, (tenant_id, keys)).fetchall():
                task_key, node_id = found["task_key"], found["node_id"]
                name = f"{task_key}/{node_id}"
                try:
                    node = (
                        self.store._node(cur, tenant_id, task_key, node_id) if found["status"] == "done"
                        else self.store._held(cur, tenant_id, task_key, node_id, found["lease_id"])
                    )
                except StaleLease:
                    refusals.append(f"{name}: no valid lease (status {found['status']})")
                    continue
                problems, rows = _verdict(node, cur.execute(_EVIDENCE, (tenant_id, task_key, node_id)).fetchall(), self.policy_digest)
                if problems:
                    refusals.append(f"{name}: {', '.join(problems)}")
                accepted += rows
                heads[name] = node["head_sha"] or ""
        return refusals, accepted, heads
