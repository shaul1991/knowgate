"""신뢰 CI와 격리 로컬 검증의 결과를 `EvidenceRecord`(evidence.py)로 모아 실행 원장(execution_store.py)에 남긴다.

받는 입력은 두 가지다.
- GitHub Actions의 CheckRun 또는 WorkflowRun JSON과, 그 실행이 올린 산출물(artifact) JSON
- 격리 로컬 검증기가 남긴 매니페스트 JSON과 JUnit XML 원본 바이트

`source`와 `outcome`은 호출자가 고르지 못한다. 출처는 어느 함수가 읽었는지로, 결과는 실행 상태나 JUnit 내용으로
정해진다. 입력에서 읽은 값(`Observation`)은 요청(`Expectation`)의 repo, base_sha, head_sha, check_name, verifier와
글자 그대로 같아야 하고, run_id와 artifact_digest는 요청이 적었으면 그 값과 같아야 한다. 하나라도 다르면
`CollectError`로 거부한다. 고쳐 읽거나 대소문자를 맞춰 주지 않는다.

통과가 아닌 결과는 통과로 바꾸지 않는다. 끝난 실행의 실패·오류·취소·건너뜀은 그 결과 그대로 증거가 되고,
끝나지 않은 실행과 대응하는 결과가 없는 결론(neutral 등)은 증거로 만들지 않는다. 현재 시도에 남은 신뢰 출처의
비통과 증거는 그 검사를 막으므로(evaluate_evidence), 아직 결론이 없는 실행을 미리 적어 두면 안 되기 때문이다.

base_sha는 실행의 `pull_requests` 항목으로만 확인한다. head.sha와 base.sha가 요청과 같고 양쪽 저장소가 요청한
저장소인 PR이 있어야 한다. PR 없이 돈 실행(push, 포크 PR)과 합성 병합 커밋에서 돈 실행은 그래서 거부된다.

이 모듈은 입력이 서로 맞는지와 요청과 맞는지만 본다. 입력 파일을 신뢰할 수 있는 경로(GitHub API 응답, 격리
검증기의 출력 디렉터리)에서 가져오는 것은 호출하는 쪽의 책임이다.
"""

from __future__ import annotations

import hashlib
import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Literal, TypeVar
from uuid import UUID

from pydantic import BaseModel, ConfigDict, ValidationError, field_validator

from knowgate.tasks.evidence import (
    TRUSTED_SOURCES,
    EvidenceBinding,
    EvidenceOutcome,
    EvidenceRecord,
    EvidenceSource,
    evidence_digest,
)

GITHUB_VERIFIER = "ci:github-actions"
MAX_JUNIT_BYTES = 32 * 1024 * 1024
_API, _WEB = "https://api.github.com/repos/", "https://github.com/"
# 전부 fullmatch로만 쓴다. 숫자는 ASCII만 받는다(\d는 다른 문자 체계의 숫자도 받는다).
_REPO = r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+"
_ID = r"[1-9][0-9]*"
_REPO_RE = re.compile(_REPO)
_CHECK_RUN_URL_RE = re.compile(rf"{re.escape(_API)}({_REPO})/check-runs/({_ID})")
_COUNT_RE = re.compile(r"[0-9]{1,9}")
_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
_RUN_ID_RE = re.compile(r"[\x21-\x7e]{1,200}")
_CONCLUSIONS = {
    "success": EvidenceOutcome.PASSED,
    "failure": EvidenceOutcome.FAILED,
    "timed_out": EvidenceOutcome.ERROR,
    "startup_failure": EvidenceOutcome.ERROR,
    "cancelled": EvidenceOutcome.CANCELLED,
    "skipped": EvidenceOutcome.SKIPPED,
}
# 실행 원장의 result는 pass/fail/error뿐이다. 나머지 결과는 저장하지 않는다.
_LEDGER_RESULTS = {EvidenceOutcome.PASSED: "pass", EvidenceOutcome.FAILED: "fail", EvidenceOutcome.ERROR: "error"}
_JUNIT_COUNTS = ("failures", "errors", "skipped")


class CollectError(ValueError):
    """입력을 증거로 받을 수 없다. `code`는 기계가 읽는 사유다."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


class _Strict(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)


class Expectation(_Strict):
    """증거를 요청한 쪽이 아는 값. run_id와 artifact_digest는 미리 알 때만 적는다."""

    binding: EvidenceBinding
    check_name: str
    verifier: str
    run_id: str | None = None
    artifact_digest: str | None = None


class LocalManifest(_Strict):
    """격리 로컬 검증기가 산출물 옆에 남기는 기록. 결과는 여기 적지 않고 산출물에서 읽는다."""

    format: Literal["knowgate.local-verification.v1"]
    isolated: Literal[True]
    repo: str
    base_sha: str
    head_sha: str
    check_name: str
    run_id: str
    verifier: str
    artifact_digest: str

    @field_validator("run_id")
    @classmethod
    def _run_id(cls, value: str) -> str:
        if not _RUN_ID_RE.fullmatch(value):
            raise ValueError("run_id must be 1-200 printable ASCII characters without spaces")
        return value


@dataclass(frozen=True)
class Observation:
    """입력에서 읽은 값. base_shas는 이 실행이 확인해 주는 base 커밋들이다."""

    source: EvidenceSource
    repo: str
    head_sha: str
    base_shas: frozenset[str]
    check_name: str
    outcome: EvidenceOutcome
    run_id: str
    verifier: str
    artifact_digest: str
    reference: str | None = None


_Model = TypeVar("_Model", bound=BaseModel)


def _revalidated(cls: type[_Model], value: object, code: str) -> _Model:
    """model_copy(update=...)가 검증 없이 넣은 값을 막는다. 꺼낸 필드로 처음부터 다시 검증한다."""
    if not isinstance(value, cls):
        raise CollectError(code, f"expected {cls.__name__}, got {type(value).__name__}")
    try:
        return cls.model_validate(value.model_dump(warnings=False))
    except ValidationError as exc:
        raise CollectError(code, f"{exc.error_count()} invalid field(s)") from None


def _field(payload: Mapping[str, Any], key: str, kind: type, code: str = "field_invalid") -> Any:
    value = payload.get(key)
    if type(value) is not kind or (kind is int and value < 1):  # bool과 float는 int가 아니다
        raise CollectError(code, key)
    return value


def _mapping(payload: object, what: str) -> Mapping[str, Any]:
    if not isinstance(payload, Mapping):
        raise CollectError("field_invalid", f"{what} must be a JSON object")
    return payload


def load_json(text: str | bytes) -> Any:
    """JSON을 읽는다. 같은 키가 두 번 나오거나 NaN 같은 비표준 값이 있으면 거부한다. 읽는 쪽마다 뜻이 달라진다."""

    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate key")
        return result

    def constant(name: str) -> Any:
        raise ValueError(f"non-standard constant {name}")

    try:
        return json.loads(text, object_pairs_hook=unique, parse_constant=constant)
    except (ValueError, RecursionError) as exc:
        raise CollectError("json_invalid", type(exc).__name__) from None


# GitHub Actions


def _github_outcome(payload: Mapping[str, Any]) -> EvidenceOutcome:
    status = payload.get("status")
    if type(status) is not str or status != "completed":
        raise CollectError("check_not_completed", repr(status)[:40])
    conclusion = payload.get("conclusion")
    outcome = _CONCLUSIONS.get(conclusion) if type(conclusion) is str else None
    if outcome is None:
        raise CollectError("conclusion_unsupported", repr(conclusion)[:40])
    return outcome


def _pull_request_bases(payload: Mapping[str, Any], repo: str, head_sha: str) -> frozenset[str]:
    """이 저장소 안에서 head_sha를 head로 둔 PR들의 base.sha."""
    bases: set[str] = set()
    listed = payload.get("pull_requests")
    for item in listed if isinstance(listed, list) else ():
        try:
            head, base = item["head"], item["base"]
            inside = head["repo"]["url"] == base["repo"]["url"] == _API + repo
            if inside and head["sha"] == head_sha and type(base["sha"]) is str:
                bases.add(base["sha"])
        except (KeyError, TypeError, IndexError):
            continue
    return frozenset(bases)


def _artifact_digest(artifact: object, repo: str, workflow_run_id: int, head_sha: str) -> str:
    """산출물이 그 저장소의 그 실행, 그 커밋에서 나왔는지 확인하고 GitHub이 계산한 해시를 돌려준다."""
    artifact = _mapping(artifact, "artifact")
    artifact_id = _field(artifact, "id", int, "artifact_url_untrusted")
    if artifact.get("url") != f"{_API}{repo}/actions/artifacts/{artifact_id}":
        raise CollectError("artifact_url_untrusted")
    run = artifact.get("workflow_run")
    if not isinstance(run, Mapping) or type(run.get("id")) is not int or (run["id"], run.get("head_sha")) != (workflow_run_id, head_sha):
        raise CollectError("artifact_run_mismatch")
    if artifact.get("expired") is not False:
        raise CollectError("artifact_expired")
    digest = artifact.get("digest")
    if type(digest) is not str or not _DIGEST_RE.fullmatch(digest):
        raise CollectError("artifact_digest_invalid")
    return digest


def observe_check_run(payload: object, artifact: object) -> Observation:
    """GET /repos/{repo}/check-runs/{id} 응답과 GET /repos/{repo}/actions/artifacts/{id} 응답을 읽는다."""
    payload = _mapping(payload, "check run")
    check_id = _field(payload, "id", int, "url_untrusted")
    api = _CHECK_RUN_URL_RE.fullmatch(_field(payload, "url", str, "url_untrusted"))
    if api is None or api[2] != str(check_id):
        raise CollectError("url_untrusted", "url")
    repo = api[1]
    # Actions가 만든 검사의 화면 주소에는 워크플로 실행 번호가 들어 있다. 산출물을 그 실행에 묶는 데 쓴다.
    page = _field(payload, "html_url", str, "url_untrusted")
    web = re.fullmatch(rf"{re.escape(_WEB + repo)}/actions/runs/({_ID})/job/{check_id}", page)
    if web is None or payload.get("details_url", page) != page:
        raise CollectError("url_untrusted", "html_url")
    app = payload.get("app")
    if not isinstance(app, Mapping) or app.get("slug") != "github-actions":
        raise CollectError("app_untrusted")
    head_sha = _field(payload, "head_sha", str)
    return Observation(
        source=EvidenceSource.TRUSTED_CI, repo=repo, head_sha=head_sha,
        base_shas=_pull_request_bases(payload, repo, head_sha), check_name=_field(payload, "name", str),
        outcome=_github_outcome(payload), run_id=f"gha-check-run-{check_id}", verifier=GITHUB_VERIFIER,
        artifact_digest=_artifact_digest(artifact, repo, int(web[1]), head_sha), reference=page,
    )


def observe_workflow_run(payload: object, artifact: object) -> Observation:
    """GET /repos/{repo}/actions/runs/{id} 응답과 그 실행의 산출물 응답을 읽는다. 검사 이름은 워크플로 이름이다."""
    payload = _mapping(payload, "workflow run")
    run_id = _field(payload, "id", int, "url_untrusted")
    repository = payload.get("repository")
    repo = repository.get("full_name") if isinstance(repository, Mapping) else None
    if type(repo) is not str or not _REPO_RE.fullmatch(repo):
        raise CollectError("url_untrusted", "repository")
    page = f"{_WEB}{repo}/actions/runs/{run_id}"
    if payload.get("url") != f"{_API}{repo}/actions/runs/{run_id}" or payload.get("html_url") != page:
        raise CollectError("url_untrusted", "url")
    head_repository = payload.get("head_repository")
    if not isinstance(head_repository, Mapping) or head_repository.get("full_name") != repo:
        raise CollectError("repo_mismatch", "the run was started from another repository")
    head_sha = _field(payload, "head_sha", str)
    return Observation(
        source=EvidenceSource.TRUSTED_CI, repo=repo, head_sha=head_sha,
        base_shas=_pull_request_bases(payload, repo, head_sha), check_name=_field(payload, "name", str),
        outcome=_github_outcome(payload), run_id=f"gha-workflow-run-{run_id}-{_field(payload, 'run_attempt', int)}",
        verifier=GITHUB_VERIFIER, artifact_digest=_artifact_digest(artifact, repo, run_id, head_sha), reference=page,
    )


# 격리 로컬 검증


def junit_outcome(report: bytes) -> EvidenceOutcome:
    """pytest 형식 JUnit XML(testsuite 또는 그것만 담은 testsuites)의 결과.

    오류 > 실패 > 건너뜀 > 실행 없음 순으로 하나라도 있으면 통과가 아니다. 스위트에 적힌 합계가 실제 케이스와
    다르면 거부한다. DTD와 엔티티 선언은 받지 않는다.
    """
    if type(report) is not bytes or len(report) > MAX_JUNIT_BYTES:
        raise CollectError("junit_invalid", "expected the raw report bytes")
    try:
        text = report.decode("utf-8")
        if "<!doctype" in text.lower() or "<!entity" in text.lower():
            raise ValueError("DTD is not accepted")
        root = ET.fromstring(text)
        suites = [root] if root.tag == "testsuite" else root.findall("testsuite") if root.tag == "testsuites" else []
        if not suites or len(suites) != len(list(root.iter("testsuite"))) or len(list(root.iter("testcase"))) != sum(
            len(suite.findall("testcase")) for suite in suites
        ):
            raise ValueError("expected flat test suites")
        total = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
        for suite in suites:
            cases = suite.findall("testcase")
            seen = {"tests": len(cases), "failures": 0, "errors": 0, "skipped": 0}
            for case in cases:
                marks = {child.tag for child in case}
                # 표시가 겹친 케이스는 무거운 쪽 하나로 센다.
                for name, tag in (("errors", "error"), ("failures", "failure"), ("skipped", "skipped")):
                    if tag in marks:
                        seen[name] += 1
                        break
            for name, count in seen.items():
                declared = suite.get(name, "")
                if not _COUNT_RE.fullmatch(declared) or int(declared) != count:
                    raise ValueError(f"{name} does not match the test cases")
                total[name] += count
    except (ValueError, ET.ParseError) as exc:
        raise CollectError("junit_invalid", str(exc)[:120]) from None
    if total["errors"]:
        return EvidenceOutcome.ERROR
    if total["failures"]:
        return EvidenceOutcome.FAILED
    if total["skipped"]:
        return EvidenceOutcome.SKIPPED
    return EvidenceOutcome.PASSED if total["tests"] else EvidenceOutcome.NOT_RUN


def observe_local(manifest: object, report: bytes) -> Observation:
    """매니페스트와 JUnit 원본을 읽는다. artifact_digest는 report 바이트의 SHA-256이고 매니페스트와 같아야 한다."""
    if not isinstance(manifest, Mapping):
        raise CollectError("manifest_invalid", "manifest must be a JSON object")
    declared = manifest.get("artifact_digest")
    if type(declared) is not str or not _DIGEST_RE.fullmatch(declared):
        raise CollectError("artifact_digest_invalid")
    try:
        entry = LocalManifest.model_validate(dict(manifest))
    except ValidationError as exc:
        raise CollectError("manifest_invalid", f"{exc.error_count()} invalid field(s)") from None
    outcome = junit_outcome(report)
    if "sha256:" + hashlib.sha256(report).hexdigest() != entry.artifact_digest:
        raise CollectError("artifact_digest_mismatch", "the manifest names another artifact")
    return Observation(
        source=EvidenceSource.TRUSTED_ISOLATED_VERIFIER, repo=entry.repo, head_sha=entry.head_sha,
        base_shas=frozenset({entry.base_sha}), check_name=entry.check_name, outcome=outcome, run_id=entry.run_id,
        verifier=entry.verifier, artifact_digest=entry.artifact_digest,
    )


# 대조와 저장


def match(seen: Observation, want: Expectation) -> EvidenceRecord:
    """읽은 값이 요청과 정확히 같을 때만 요청한 맥락에 묶인 증거를 만든다."""
    want = _revalidated(Expectation, want, "expectation_invalid")
    binding = want.binding
    if malformed := binding.malformed_fields():
        raise CollectError("binding_invalid", ",".join(malformed))
    if want.artifact_digest is not None and not _DIGEST_RE.fullmatch(want.artifact_digest):
        raise CollectError("artifact_digest_invalid", "expected digest")
    checks = (
        ("repo", seen.repo == binding.repo),
        ("head_sha", seen.head_sha == binding.head_sha),
        ("base_sha", binding.base_sha in seen.base_shas),
        ("check_name", seen.check_name == want.check_name),
        ("verifier", seen.verifier == want.verifier),
        ("run_id", want.run_id in (None, seen.run_id)),
        ("artifact_digest", want.artifact_digest in (None, seen.artifact_digest)),
    )
    if differing := [name for name, same in checks if not same]:
        raise CollectError(f"{differing[0]}_mismatch", ",".join(differing))
    try:
        return EvidenceRecord(
            binding=binding, check_name=seen.check_name, outcome=seen.outcome, source=seen.source, run_id=seen.run_id,
            verifier=seen.verifier, artifact_digest=seen.artifact_digest, reference=seen.reference,
        )
    except ValidationError as exc:
        raise CollectError("record_invalid", f"{exc.error_count()} invalid field(s)") from None


def collect_check_run(payload: object, artifact: object, want: Expectation) -> EvidenceRecord:
    return match(observe_check_run(payload, artifact), want)


def collect_workflow_run(payload: object, artifact: object, want: Expectation) -> EvidenceRecord:
    return match(observe_workflow_run(payload, artifact), want)


def collect_local(manifest: object, report: bytes, want: Expectation) -> EvidenceRecord:
    return match(observe_local(manifest, report), want)


def evidence_bundle(records: Iterable[EvidenceRecord]) -> dict[str, Any]:
    """증거 묶음의 결정적 JSON 표현. 같은 증거는 한 번만 담고, 전부 통과일 때만 passed가 True다."""
    by_digest = {evidence_digest(record): record for record in records}
    items = [by_digest[digest].model_dump(mode="json") | {"evidence_digest": digest} for digest in sorted(by_digest)]
    canonical = json.dumps(items, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return {
        "schema": "knowgate.evidence-bundle.v1",
        "passed": bool(items) and all(item["outcome"] == EvidenceOutcome.PASSED.value for item in items),
        "records": items,
        "bundle_digest": "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
    }


def store_evidence(store: Any, record: EvidenceRecord) -> dict[str, Any]:
    """신뢰 출처의 증거를 실행 원장(PostgresExecutionStore)에 남긴다. 같은 증거를 다시 남겨도 한 줄이다.

    원장은 노드의 최신 시도·lease·head_sha와 자기 검증 여부를 확인한다. 원장의 result로 옮길 수 없는 결과
    (skipped, cancelled, not_run)는 다른 결과로 바꿔 적지 않고 거부한다.
    """
    record = _revalidated(EvidenceRecord, record, "record_invalid")
    binding = record.binding
    if record.source not in TRUSTED_SOURCES:
        raise CollectError("source_untrusted", record.source.value)
    if not _DIGEST_RE.fullmatch(record.artifact_digest or ""):
        raise CollectError("artifact_digest_invalid")
    malformed = list(binding.malformed_fields())
    try:
        lease_id = UUID(binding.lease_id)
    except ValueError:
        malformed.append("lease_id")
    if malformed:
        raise CollectError("binding_invalid", ",".join(malformed))
    result = _LEDGER_RESULTS.get(record.outcome)
    if result is None:
        raise CollectError("outcome_not_storable", record.outcome.value)
    node = store.get_node(binding.tenant_id, binding.task_key, binding.node_id)
    if node is None:
        raise CollectError("node_unknown", f"{binding.task_key}/{binding.node_id}")
    if node["repo"] != binding.repo:  # 원장은 노드의 repo를 적는다. 증거의 repo가 다르면 다른 저장소의 결과다.
        raise CollectError("repo_mismatch", "the node belongs to another repository")
    return store.record_evidence(
        binding.tenant_id, binding.task_key, binding.node_id, attempt=binding.attempt, lease_id=lease_id,
        base_sha=binding.base_sha, head_sha=binding.head_sha, contract_digest=binding.contract_digest,
        policy_digest=binding.policy_digest, verifier=record.verifier, run_id=record.run_id, source=record.source.value,
        result=result, artifact_digest=record.artifact_digest,
    )
