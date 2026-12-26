"""신뢰된 독립 검증 증거 모델.

관리 대상 작업의 완료·후속 해제는 `evaluate_evidence()`가 satisfied=True를 돌려줄 때만 열 수 있다.
증거 한 건은 검사 하나의 결과이고, 그 결과가 나온 실행 맥락(`EvidenceBinding`)에 묶인다.

`EvidenceRecord.source`는 증거를 받은 서버 경로가 정한다. 호출자가 보낸 값으로 채우면 안 된다.
호출자 영수증(`caller_asserted`)은 기록으로 남기지만 어떤 요구 조건으로도 신뢰 출처가 될 수 없다.

모든 모델은 strict다. 저장된 값을 되살릴 때는 `model_validate_json()`을 쓴다.
`model_copy(update=...)`는 검증을 건너뛰므로 판정과 해시는 받은 값을 처음부터 다시 검증한다.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections.abc import Iterable
from enum import StrEnum
from typing import TypeVar

from pydantic import BaseModel, ConfigDict, Field, model_validator

# 전부 fullmatch로만 쓴다. `$`는 끝에 붙은 개행을 통과시킨다.
_SHA_RE = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
_RUN_ID_RE = re.compile(r"[\x21-\x7e]{1,200}")
_ACTOR_RE = re.compile(r"[a-z0-9][a-z0-9:._/@+\[\]-]{0,127}")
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
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)


class EvidenceBinding(_Frozen):
    """증거가 나온 실행 맥락. 형식은 여기서 막지 않는다. 잘못된 값이 든 영수증도 기록으로 남겨야 하기 때문이다."""

    tenant_id: str
    task_key: str
    node_id: str
    attempt: int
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
        bad += [name for name in ("base_sha", "head_sha") if not _SHA_RE.fullmatch(getattr(self, name))]
        bad += [name for name in ("contract_digest", "policy_digest") if not _DIGEST_RE.fullmatch(getattr(self, name))]
        return tuple(bad)

    def mismatched_fields(self, other: EvidenceBinding) -> tuple[str, ...]:
        return tuple(name for name in type(self).model_fields if getattr(self, name) != getattr(other, name))


class EvidenceRecord(_Frozen):
    binding: EvidenceBinding
    check_name: str
    outcome: EvidenceOutcome
    source: EvidenceSource
    run_id: str = Field(description="이 결과를 만든 검증 실행의 식별자. 공백 없는 ASCII.")
    verifier: str = ""
    artifact_digest: str | None = None
    reference: str | None = Field(default=None, description="실행 URL, 티켓 상태 같은 참고 값. 판정에 쓰지 않는다.")

    @model_validator(mode="after")
    def _run_id_present(self) -> EvidenceRecord:
        if not _RUN_ID_RE.fullmatch(self.run_id):
            raise ValueError("run_id must be 1-200 printable ASCII characters without spaces")
        return self

    def evidence_digest(self) -> str:
        return evidence_digest(self)


_Model = TypeVar("_Model", bound=BaseModel)


def _checked(cls: type[_Model], value: object) -> _Model:
    """검증을 건너뛰고 바뀐 값을 막는다. 필드를 꺼내 cls로 처음부터 다시 검증한 새 객체를 돌려준다."""
    if not isinstance(value, cls):
        raise TypeError(f"expected {cls.__name__}, got {type(value).__name__}")
    data = dict(vars(value))
    if cls is EvidenceRecord:
        binding = data.get("binding")
        if not isinstance(binding, EvidenceBinding):
            raise TypeError(f"expected EvidenceBinding, got {type(binding).__name__}")
        data["binding"] = dict(vars(binding))
    return cls.model_validate(data)


def evidence_digest(record: EvidenceRecord) -> str:
    """증거 한 건의 결정적 해시. 필드 순서와 무관하고 run_id를 비롯한 모든 필드를 포함한다."""
    return _digest(_checked(EvidenceRecord, record))


def _digest(record: EvidenceRecord) -> str:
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
        backed = len(set(self.accepted)) >= len(self.required_checks) and all(_DIGEST_RE.fullmatch(item) for item in self.accepted)
        if self.satisfied and (not complete or not backed or self.missing_checks or self.blocked_checks or self.problems):
            raise ValueError("satisfied requires accepted evidence for every required check and nothing missing or blocked")
        return self


def _actor(value: str) -> str | None:
    """비교용 행위자 ID. 보이지 않는 문자나 닮은 글자로 구현자와 달라 보이게 만들 수 없도록 ASCII 식별자만 받는다."""
    if any(unicodedata.category(char) in ("Cc", "Cf") for char in value):
        return None
    cleaned = unicodedata.normalize("NFKC", value).casefold()
    return cleaned if _ACTOR_RE.fullmatch(cleaned) else None


def evaluate_evidence(
    *, requirement: VerificationRequirement, current: EvidenceBinding, implementer: str, records: Iterable[EvidenceRecord]
) -> EvidenceEvaluation:
    """필수 검사 전부에 현재 맥락의 신뢰된 독립 통과 증거가 있을 때만 satisfied=True.

    현재 맥락에서 신뢰 출처가 남긴 실패는 같은 검사의 통과 증거가 있어도 판정을 막는다.
    순서를 알 수 없으므로 다시 통과시키려면 새 attempt가 필요하다.
    """
    requirement = _checked(VerificationRequirement, requirement)
    current = _checked(EvidenceBinding, current)
    if type(implementer) is not str:
        raise TypeError("implementer must be a str")
    problems = [f"current_binding_invalid:{name}" for name in current.malformed_fields()]
    actor = _actor(implementer)
    if actor is None:
        problems.append("implementer_invalid")

    passed: set[str] = set()
    blocked: set[str] = set()
    accepted: list[str] = []
    rejections: list[EvidenceRejection] = []
    for item in [_checked(EvidenceRecord, raw) for raw in records]:
        if item.check_name not in requirement.required_checks:
            continue
        trusted = item.source in requirement.allowed_sources
        mismatched = current.mismatched_fields(item.binding)
        reasons = [] if trusted else ["untrusted_source"]
        reasons += [f"binding_mismatch:{name}" for name in mismatched]
        verifier = _actor(item.verifier)
        if verifier is None:
            reasons.append("verifier_invalid")
        elif verifier == actor:
            reasons.append("self_verification")
        if item.outcome is not EvidenceOutcome.PASSED:
            reasons.append("outcome_not_passed")
            if trusted and not mismatched:
                blocked.add(item.check_name)
        if not _DIGEST_RE.fullmatch(item.artifact_digest or ""):
            reasons.append("artifact_digest_invalid")
        if reasons:
            rejections.append(EvidenceRejection(check_name=item.check_name, evidence_digest=_digest(item), reasons=tuple(reasons)))
        else:
            passed.add(item.check_name)
            accepted.append(_digest(item))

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
