"""Node 1B 계약: 관리 대상 작업의 완료·후속 해제는 신뢰된 독립 검증 증거로만 열린다.

필수 검사 전부가 지금의 tenant/task/node/attempt/lease/repo/base_sha/head_sha/contract_digest/policy_digest에
묶여 있고, 구현자와 다른 신뢰 검증기가 산출물 해시와 함께 통과시켰을 때만 satisfied=True다.
이름만 같은 검사, 예전 시도의 결과, 자기 검증, 호출자가 주장한 영수증은 판정을 열지 못한다.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from knowgate.tasks.evidence import (
    TRUSTED_SOURCES,
    EvidenceBinding,
    EvidenceEvaluation,
    EvidenceOutcome,
    EvidenceRecord,
    EvidenceSource,
    VerificationRequirement,
    evaluate_evidence,
    evidence_digest,
)

IMPLEMENTER = "agent:claude-impl"
VERIFIER = "ci:github-actions"
CHECKS = ("pytest", "ruff", "invariants")
HEAD, BASE = "a" * 40, "b" * 40
ARTIFACT = "sha256:" + "c" * 64
CURRENT = EvidenceBinding(
    tenant_id="tenant-1", task_key="HUB-12", node_id="1B", attempt=2, lease_id="lease-2",
    repo="shaul1991/knowgate", base_sha=BASE, head_sha=HEAD,
    contract_digest="sha256:" + "d" * 64, policy_digest="sha256:" + "e" * 64,
)
REQUIREMENT = VerificationRequirement(required_checks=frozenset(CHECKS))


def record(check: str = "pytest", **changes: object) -> EvidenceRecord:
    binding = changes.pop("binding", CURRENT)
    fields: dict[str, object] = {
        "binding": binding, "check_name": check, "outcome": EvidenceOutcome.PASSED,
        "source": EvidenceSource.TRUSTED_CI, "verifier": VERIFIER, "artifact_digest": ARTIFACT, "run_id": "ci-run-100",
    }
    return EvidenceRecord(**(fields | changes))


def full_set(**changes: object) -> list[EvidenceRecord]:
    """필수 검사 전부가 통과한 묶음. changes는 pytest 검사 한 건에만 적용한다."""
    return [record("pytest", **changes), record("ruff"), record("invariants")]


def judge(records: list[EvidenceRecord], **changes: object) -> EvidenceEvaluation:
    args: dict[str, object] = {"requirement": REQUIREMENT, "current": CURRENT, "implementer": IMPLEMENTER}
    return evaluate_evidence(records=records, **(args | changes))


def reasons(evaluation: EvidenceEvaluation) -> set[str]:
    return {reason for rejection in evaluation.rejections for reason in rejection.reasons}


def test_all_required_checks_from_a_separate_trusted_verifier_satisfy() -> None:
    result = judge(full_set())
    assert result.satisfied is True
    assert result.satisfied_checks == tuple(sorted(CHECKS))
    assert result.missing_checks == () and result.blocked_checks == () and result.rejections == ()
    assert set(result.accepted) == {evidence_digest(item) for item in full_set()}


def test_trusted_isolated_verifier_counts_as_trusted() -> None:
    result = judge(full_set(source=EvidenceSource.TRUSTED_ISOLATED_VERIFIER, verifier="verifier:sandbox-7"))
    assert result.satisfied is True


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("head_sha", "f" * 40), ("base_sha", "f" * 40), ("attempt", 1), ("attempt", 3), ("lease_id", "lease-1"),
        ("tenant_id", "tenant-2"), ("task_key", "HUB-13"), ("node_id", "1A"), ("repo", "someone/fork"),
        ("contract_digest", "sha256:" + "0" * 64), ("policy_digest", "sha256:" + "0" * 64),
    ],
)
def test_same_check_name_bound_to_another_context_is_rejected(field: str, value: object) -> None:
    stale = CURRENT.model_copy(update={field: value})
    result = judge(full_set(binding=stale))
    assert result.satisfied is False
    assert result.missing_checks == ("pytest",)
    assert f"binding_mismatch:{field}" in reasons(result)


@pytest.mark.parametrize("verifier", [IMPLEMENTER, "  Agent:Claude-Impl ", "ａgent:claude-impl", ""])
def test_self_verification_is_rejected(verifier: str) -> None:
    result = judge(full_set(verifier=verifier))
    assert result.satisfied is False
    assert result.missing_checks == ("pytest",)
    assert reasons(result) & {"self_verification", "verifier_invalid"}


def test_unknown_implementer_cannot_prove_separation() -> None:
    result = judge(full_set(), implementer="  ")
    assert result.satisfied is False
    assert "implementer_invalid" in result.problems


@pytest.mark.parametrize("missing", CHECKS)
def test_one_missing_required_check_is_rejected(missing: str) -> None:
    result = judge([item for item in full_set() if item.check_name != missing])
    assert result.satisfied is False
    assert result.missing_checks == (missing,)


def test_no_evidence_and_unrelated_checks_are_rejected() -> None:
    assert judge([]).satisfied is False
    result = judge([record("lint"), record("PYTEST"), record("pytest ")])
    assert result.satisfied is False
    assert result.missing_checks == tuple(sorted(CHECKS))


@pytest.mark.parametrize("outcome", [item for item in EvidenceOutcome if item is not EvidenceOutcome.PASSED])
def test_failed_or_not_run_result_is_rejected(outcome: EvidenceOutcome) -> None:
    result = judge(full_set(outcome=outcome))
    assert result.satisfied is False
    assert "outcome_not_passed" in reasons(result)


def test_trusted_failure_is_not_hidden_by_a_pass_in_the_same_attempt() -> None:
    result = judge([*full_set(), record("pytest", outcome=EvidenceOutcome.FAILED)])
    assert result.satisfied is False
    assert result.blocked_checks == ("pytest",)


@pytest.mark.parametrize(
    ("source", "reference"),
    [
        (EvidenceSource.CALLER_ASSERTED, None),
        (EvidenceSource.CALLER_ASSERTED, "https://github.com/shaul1991/knowgate/actions/runs/1"),
        (EvidenceSource.EXTERNAL_URL, "https://ci.example.com/build/42"),
        (EvidenceSource.JIRA_STATUS, "HUB-12:Done"),
        (EvidenceSource.RUN_USAGE_VERDICT, "verdict:pass"),
    ],
)
def test_untrusted_source_is_rejected_even_when_everything_else_matches(source: EvidenceSource, reference: str | None) -> None:
    result = judge(full_set(source=source, reference=reference))
    assert result.satisfied is False
    assert result.missing_checks == ("pytest",)
    assert "untrusted_source" in reasons(result)
    # 호출자 영수증은 버리지 않고 판정 결과에 그대로 남긴다.
    assert result.rejections[0].evidence_digest == evidence_digest(record("pytest", source=source, reference=reference))


def test_untrusted_sources_alone_never_satisfy() -> None:
    for source in EvidenceSource:
        result = judge([record(check, source=source) for check in CHECKS])
        assert result.satisfied is (source in TRUSTED_SOURCES)
    assert TRUSTED_SOURCES == {EvidenceSource.TRUSTED_CI, EvidenceSource.TRUSTED_ISOLATED_VERIFIER}


def test_requirement_cannot_widen_trust_or_be_empty() -> None:
    with pytest.raises(ValidationError):
        VerificationRequirement(required_checks=frozenset(CHECKS), allowed_sources=frozenset({EvidenceSource.CALLER_ASSERTED}))
    for checks in (frozenset(), frozenset({" "})):
        with pytest.raises(ValidationError):
            VerificationRequirement(required_checks=checks)
    with pytest.raises(ValidationError):
        VerificationRequirement(required_checks=frozenset(CHECKS), allowed_sources=frozenset())


def test_requirement_can_narrow_trusted_sources() -> None:
    only_isolated = VerificationRequirement(
        required_checks=frozenset(CHECKS), allowed_sources=frozenset({EvidenceSource.TRUSTED_ISOLATED_VERIFIER})
    )
    result = judge(full_set(), requirement=only_isolated)
    assert result.satisfied is False
    assert "untrusted_source" in reasons(result)


@pytest.mark.parametrize("artifact", [None, "", "sha256:", "c" * 64, "sha256:" + "C" * 64, "md5:" + "c" * 32, ARTIFACT + "\n"])
def test_missing_or_malformed_artifact_digest_is_rejected(artifact: str | None) -> None:
    result = judge(full_set(artifact_digest=artifact))
    assert result.satisfied is False
    assert "artifact_digest_invalid" in reasons(result)


@pytest.mark.parametrize(
    ("field", "value"),
    [("head_sha", ""), ("head_sha", HEAD + "\n"), ("base_sha", BASE + "\n"), ("contract_digest", "sha256:" + "d" * 64 + "\n"),
     ("policy_digest", "sha256:" + "e" * 64 + "\n"), ("base_sha", "main"), ("lease_id", " "), ("tenant_id", ""), ("contract_digest", ""), ("policy_digest", "x")],
)
def test_malformed_current_binding_never_matches_equally_malformed_evidence(field: str, value: str) -> None:
    broken = CURRENT.model_copy(update={field: value})
    result = judge([record(check, binding=broken) for check in CHECKS], current=broken)
    assert result.satisfied is False
    assert f"current_binding_invalid:{field}" in result.problems


def test_evidence_digest_is_deterministic_and_covers_every_field() -> None:
    base = record()
    assert evidence_digest(base) == evidence_digest(record()) == base.evidence_digest()
    assert evidence_digest(base).startswith("sha256:") and len(evidence_digest(base)) == 71
    variants = [
        record("ruff"), record(outcome=EvidenceOutcome.FAILED), record(source=EvidenceSource.CALLER_ASSERTED),
        record(verifier="ci:other"), record(run_id="ci-run-101"), record(artifact_digest="sha256:" + "9" * 64), record(reference="run-1"),
        *(record(binding=CURRENT.model_copy(update={name: "x"})) for name in EvidenceBinding.model_fields if name != "attempt"),
        record(binding=CURRENT.model_copy(update={"attempt": 9})),
    ]
    assert len({evidence_digest(item) for item in [base, *variants]}) == len(variants) + 1


def test_records_are_immutable_and_reject_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        record().outcome = EvidenceOutcome.FAILED  # type: ignore[misc]
    with pytest.raises(ValidationError):
        record(trusted=True)
    with pytest.raises(ValidationError):
        record(source="https://ci.example.com/build/42")
    with pytest.raises(ValidationError):
        EvidenceBinding.model_validate(CURRENT.model_dump() | {"attempt": True})


def test_evaluation_cannot_be_hand_built_as_satisfied() -> None:
    with pytest.raises(ValidationError):
        EvidenceEvaluation(satisfied=True, required_checks=CHECKS, satisfied_checks=("pytest",), missing_checks=("ruff",))
    with pytest.raises(ValidationError):
        EvidenceEvaluation(satisfied=True)
    with pytest.raises(ValidationError):
        EvidenceEvaluation(satisfied=True, required_checks=CHECKS, satisfied_checks=CHECKS, problems=("implementer_invalid",))


def test_checks_outside_the_requirement_neither_help_nor_block() -> None:
    result = judge([*full_set(), record("lint", outcome=EvidenceOutcome.FAILED), record("docs", source=EvidenceSource.CALLER_ASSERTED)])
    assert result.satisfied is True
    assert result.blocked_checks == () and result.rejections == ()


# --- 독립 감사(시도 1)에서 나온 우회 경로 ---

INVALID = (ValidationError, TypeError)


@pytest.mark.parametrize("run_id", ["", "  ", "run 1", "run-1\n", "run\u200b1"])
def test_run_id_is_required_and_non_blank(run_id: str) -> None:
    with pytest.raises(ValidationError):
        record(run_id=run_id)
    with pytest.raises(ValidationError):
        EvidenceRecord(binding=CURRENT, check_name="pytest", outcome=EvidenceOutcome.PASSED, source=EvidenceSource.TRUSTED_CI)
    with pytest.raises(INVALID):
        judge([record().model_copy(update={"run_id": run_id}), record("ruff"), record("invariants")])


@pytest.mark.parametrize(
    "tamper",
    [
        lambda item: item.model_copy(update={"binding": CURRENT.model_copy(update={"attempt": 2.0})}),
        lambda item: item.model_copy(update={"binding": CURRENT.model_copy(update={"attempt": "2"})}),
        lambda item: item.model_copy(update={"binding": CURRENT.model_dump()}),
        lambda item: item.model_copy(update={"binding": None}),
        lambda item: item.model_copy(update={"source": "trusted_ci"}),
        lambda item: item.model_copy(update={"outcome": "passed"}),
        lambda item: item.model_copy(update={"artifact_digest": ARTIFACT.encode()}),
        lambda item: item.model_copy(update={"verifier": None}),
        lambda item: item.model_copy(update={"trusted": True}),
        lambda item: item.model_dump(),
    ],
)
def test_records_tampered_after_validation_are_refused(tamper: object) -> None:
    tampered = tamper(record())  # type: ignore[operator]
    with pytest.raises(INVALID):
        judge([tampered, record("ruff"), record("invariants")])
    with pytest.raises(INVALID):
        evidence_digest(tampered)


def test_bool_attempt_does_not_equal_attempt_one() -> None:
    first = CURRENT.model_copy(update={"attempt": 1})
    forged = first.model_copy(update={"attempt": True})
    assert judge([record(check, binding=first) for check in CHECKS], current=first).satisfied is True
    with pytest.raises(INVALID):
        judge([record(check, binding=forged) for check in CHECKS], current=first)
    with pytest.raises(INVALID):
        judge([record(check, binding=first) for check in CHECKS], current=forged)


@pytest.mark.parametrize(
    "update",
    [
        {"allowed_sources": frozenset(EvidenceSource)},
        {"allowed_sources": frozenset({EvidenceSource.CALLER_ASSERTED})},
        {"allowed_sources": frozenset({"trusted_ci"})},
        {"allowed_sources": [EvidenceSource.TRUSTED_CI]},
        {"required_checks": frozenset()},
        {"required_checks": ["pytest"]},
    ],
)
def test_requirement_tampered_after_validation_is_refused(update: dict[str, object]) -> None:
    forged = REQUIREMENT.model_copy(update=update)
    with pytest.raises(INVALID):
        judge([record(check, source=EvidenceSource.CALLER_ASSERTED) for check in CHECKS], requirement=forged)
    with pytest.raises(INVALID):
        judge(full_set(), requirement=forged)


def test_non_model_arguments_are_refused() -> None:
    for changes in ({"requirement": REQUIREMENT.model_dump()}, {"current": CURRENT.model_dump()}, {"implementer": None}, {"implementer": 7}):
        with pytest.raises(INVALID):
            judge(full_set(), **changes)


INVISIBLE = ["\u200b", "\u200d", "\u00ad", "\ufeff", "\u2060", "\x00", "\x1f", "\n", "\ufe0f", "\u034f"]


@pytest.mark.parametrize("char", INVISIBLE)
@pytest.mark.parametrize("place", ["{c}{i}", "{i}{c}", "agent:{c}claude-impl"])
def test_invisible_characters_cannot_disguise_the_implementer_as_a_verifier(char: str, place: str) -> None:
    result = judge(full_set(verifier=place.format(c=char, i=IMPLEMENTER)))
    assert result.satisfied is False
    assert reasons(result) & {"verifier_invalid", "self_verification"}
    assert judge(full_set(), implementer=place.format(c=char, i=IMPLEMENTER)).problems == ("implementer_invalid",)


@pytest.mark.parametrize("verifier", ["\u0430gent:claude-impl", "agent:claude\u2010impl", "agent:claude impl", "검증기", "ci:" + "a" * 200])
def test_verifier_ids_outside_the_plain_ascii_set_are_refused(verifier: str) -> None:
    result = judge(full_set(verifier=verifier))
    assert result.satisfied is False
    assert "verifier_invalid" in reasons(result)


def test_satisfied_evaluation_without_accepted_evidence_cannot_be_deserialized() -> None:
    genuine = judge(full_set())
    assert EvidenceEvaluation.model_validate_json(genuine.model_dump_json()) == genuine
    for accepted in ([], list(genuine.accepted[:2]), ["x", "y", "z"], [ARTIFACT + "\n"] * 3):
        payload = genuine.model_dump(mode="json") | {"accepted": accepted}
        with pytest.raises(ValidationError):
            EvidenceEvaluation.model_validate(payload, strict=False)
    with pytest.raises(ValidationError):
        EvidenceEvaluation(satisfied=True, required_checks=tuple(sorted(CHECKS)), satisfied_checks=tuple(sorted(CHECKS)))
