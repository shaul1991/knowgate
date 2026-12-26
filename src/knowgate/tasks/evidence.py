"""신뢰된 독립 검증 증거 모델.

관리 대상 작업의 완료·후속 해제는 `evaluate_evidence()`가 satisfied=True를 돌려줄 때만 열 수 있다.
증거 한 건은 검사 하나의 결과이고, 그 결과가 나온 실행 맥락(`EvidenceBinding`)에 묶인다.

`EvidenceRecord.source`는 증거를 받은 서버 경로가 정한다. 호출자가 보낸 값으로 채우면 안 된다.
호출자 영수증(`caller_asserted`)은 기록으로 남기지만 어떤 요구 조건으로도 신뢰 출처가 될 수 없다.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections.abc import Iterable
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, StrictInt, model_validator

_SHA_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_DIGEST_DOMAIN = "knowgate.evidence.v1"


class EvidenceSource(StrEnum):
    TRUSTED_CI = "trusted_ci"
    TRUSTED_ISOLATED_VERIFIER = "trusted_isolated_verifier"
    CALLER_ASSERTED = "caller_asserted"
    EXTERNAL_URL = "external_url"
    JIRA_STATUS = "jira_status"
    RUN_USAGE_VERDICT = "run_usage_verdict"


TRUSTED_SOURCES = frozenset({EvidenceSource.TRUSTED_CI, EvidenceSource.TRUSTED_ISOLATED_VERIFIER})


class EvidenceOutcome(StrEnum):
    PASSED = "passed"
    FAILED = "failed"
    ERROR = "error"
    SKIPPED = "skipped"
    CANCELLED = "cancelled"
    NOT_RUN = "not_run"


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class EvidenceBinding(_Frozen):
    """증거가 나온 실행 맥락. 형식은 여기서 막지 않는다. 잘못된 값이 든 영수증도 기록으로 남겨야 하기 때문이다."""

    tenant_id: str
    task_key: str
    node_id: str
    attempt: StrictInt
    lease_id: str
    repo: str
    base_sha: str
    head_sha: str
    contract_digest: str
    policy_digest: str

    def malformed_fields(self) -> tuple[str, ...]:
        """현재 맥락으로 쓰기에 모자란 필드. 빈 값끼리 같다고 판정되는 일을 막는다."""
        bad = [name for name in ("tenant_id", "task_key", "node_id", "lease_id", "repo") if not getattr(self, name).strip()]
        if self.attempt < 1:
            bad.append("attempt")
        bad += [name for name in ("base_sha", "head_sha") if not _SHA_RE.match(getattr(self, name))]
        bad += [name for name in ("contract_digest", "policy_digest") if not _DIGEST_RE.match(getattr(self, name))]
        return tuple(bad)

    def mismatched_fields(self, other: EvidenceBinding) -> tuple[str, ...]:
        return tuple(name for name in type(self).model_fields if getattr(self, name) != getattr(other, name))


class EvidenceRecord(_Frozen):
    binding: EvidenceBinding
    check_name: str
    outcome: EvidenceOutcome
    source: EvidenceSource
    verifier: str = ""
    artifact_digest: str | None = None
    reference: str | None = Field(default=None, description="실행 URL, 티켓 상태 같은 참고 값. 판정에 쓰지 않는다.")

    def evidence_digest(self) -> str:
        return evidence_digest(self)


def evidence_digest(record: EvidenceRecord) -> str:
    """증거 한 건의 결정적 해시. 필드 순서와 무관하고 모든 필드를 포함한다."""
    payload = {"domain": _DIGEST_DOMAIN, "record": record.model_dump(mode="json")}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class VerificationRequirement(_Frozen):
    required_checks: frozenset[str]
    allowed_sources: frozenset[EvidenceSource] = TRUSTED_SOURCES

    @model_validator(mode="after")
    def _closed(self) -> VerificationRequirement:
        if not self.required_checks or any(not name.strip() for name in self.required_checks):
            raise ValueError("required_checks must name at least one check and no blank names")
        if not self.allowed_sources or not self.allowed_sources <= TRUSTED_SOURCES:
            raise ValueError("allowed_sources can only narrow the trusted sources")
        return self


class EvidenceRejection(_Frozen):
    check_name: str
    evidence_digest: str
    reasons: tuple[str, ...]


class EvidenceEvaluation(_Frozen):
    satisfied: bool
    required_checks: tuple[str, ...] = ()
    satisfied_checks: tuple[str, ...] = ()
    missing_checks: tuple[str, ...] = ()
    blocked_checks: tuple[str, ...] = Field(default=(), description="현재 맥락에서 신뢰 출처가 통과 아닌 결과를 남긴 검사")
    accepted: tuple[str, ...] = Field(default=(), description="받아들인 증거의 evidence_digest")
    rejections: tuple[EvidenceRejection, ...] = ()
    problems: tuple[str, ...] = Field(default=(), description="증거와 무관하게 판정을 막는 문제")

    @model_validator(mode="after")
    def _consistent(self) -> EvidenceEvaluation:
        complete = bool(self.required_checks) and set(self.satisfied_checks) == set(self.required_checks)
        if self.satisfied and (not complete or self.missing_checks or self.blocked_checks or self.problems):
            raise ValueError("satisfied requires every required check and no missing, blocked checks or problems")
        return self


def _identity(value: str) -> str:
    return unicodedata.normalize("NFKC", value).strip().casefold()


def evaluate_evidence(
    *, requirement: VerificationRequirement, current: EvidenceBinding, implementer: str, records: Iterable[EvidenceRecord]
) -> EvidenceEvaluation:
    """필수 검사 전부에 현재 맥락의 신뢰된 독립 통과 증거가 있을 때만 satisfied=True.

    현재 맥락에서 신뢰 출처가 남긴 실패는 같은 검사의 통과 증거가 있어도 판정을 막는다.
    순서를 알 수 없으므로 다시 통과시키려면 새 attempt가 필요하다.
    """
    problems = [f"current_binding_invalid:{name}" for name in current.malformed_fields()]
    if not _identity(implementer):
        problems.append("implementer_missing")

    passed: set[str] = set()
    blocked: set[str] = set()
    accepted: list[str] = []
    rejections: list[EvidenceRejection] = []
    for item in records:
        if item.check_name not in requirement.required_checks:
            continue
        trusted = item.source in requirement.allowed_sources
        mismatched = current.mismatched_fields(item.binding)
        reasons = [] if trusted else ["untrusted_source"]
        reasons += [f"binding_mismatch:{name}" for name in mismatched]
        if not _identity(item.verifier):
            reasons.append("verifier_missing")
        elif _identity(item.verifier) == _identity(implementer):
            reasons.append("self_verification")
        if item.outcome is not EvidenceOutcome.PASSED:
            reasons.append("outcome_not_passed")
            if trusted and not mismatched:
                blocked.add(item.check_name)
        if not _DIGEST_RE.match(item.artifact_digest or ""):
            reasons.append("artifact_digest_invalid")
        if reasons:
            rejections.append(EvidenceRejection(check_name=item.check_name, evidence_digest=evidence_digest(item), reasons=tuple(reasons)))
        else:
            passed.add(item.check_name)
            accepted.append(evidence_digest(item))

    missing = requirement.required_checks - passed
    return EvidenceEvaluation(
        satisfied=not (missing or blocked or problems),
        required_checks=tuple(sorted(requirement.required_checks)),
        satisfied_checks=tuple(sorted(passed - blocked)),
        missing_checks=tuple(sorted(missing)),
        blocked_checks=tuple(sorted(blocked)),
        accepted=tuple(accepted),
        rejections=tuple(rejections),
        problems=tuple(problems),
    )
