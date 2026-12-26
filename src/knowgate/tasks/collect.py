"""신뢰 CI와 격리 로컬 검증의 결과를 `EvidenceRecord`(evidence.py)로 모아 실행 원장(execution_store.py)에 남긴다.

받는 입력은 두 가지다.
- GitHub Actions: WorkflowRun JSON, 그 실행이 올린 산출물의 메타데이터 JSON과 내려받은 zip 바이트, 그리고 검사 하나를
  가리킬 때는 CheckRun JSON. zip 안의 `knowgate-checkout.json`은 작업이 직접 적은 기록이다(`Checkout`).
- 격리 로컬 검증기: 매니페스트 JSON과 JUnit XML 원본 바이트

`source`와 `outcome`은 호출자가 고르지 못한다. 출처는 어느 함수가 읽었는지로, 결과는 실행 상태나 JUnit 내용으로
정해진다. 읽은 값(`Observation`)은 요청(`Expectation`)의 repo, base_sha, head_sha, check_name, verifier와 글자 그대로
같아야 하고, run_id와 artifact_digest는 요청이 적었으면 그 값과 같아야 한다. 다르면 `CollectError`로 거부한다.

REST 응답의 head_sha는 PR의 head일 뿐 작업이 실제로 체크아웃한 커밋이 아니다(pull_request 이벤트의 기본 체크아웃은
합성 병합 커밋이다). 그래서 작업이 적은 checked_out_sha가 head_sha와 같아야 한다. 그 기록은 GitHub이 계산한 해시와
바이트가 일치하는 산출물 안에 있고, 저장소·실행·재시도 번호가 응답들과 서로 맞아야 하며, 산출물은 그 시도(검사를
가리킬 때는 그 작업)가 시작된 뒤에 만들어진 것이어야 한다. base_sha는 이 저장소 안의
PR 항목(head.sha, base.sha)으로만 확인하므로 PR 없이 돈 실행과 포크 PR은 거부된다.

끝난 실행의 실패·오류·취소·건너뜀은 그 결과 그대로 증거가 되고, 끝나지 않은 실행과 대응하는 결과가 없는 결론
(neutral 등)은 증거로 만들지 않는다. 현재 시도에 남은 신뢰 출처의 비통과 증거는 그 검사를 막기 때문이다.

이 모듈은 입력이 서로 맞는지와 요청과 맞는지만 본다. 입력을 신뢰할 수 있는 경로(GitHub API, 격리 검증기의 출력
디렉터리)에서 가져오는 것은 호출하는 쪽의 책임이다.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import xml.etree.ElementTree as ET
import zipfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal, TypeVar
from uuid import UUID
from xml.parsers import expat

from pydantic import BaseModel, ConfigDict, ValidationError, model_validator

from knowgate.tasks.evidence import (
    TRUSTED_SOURCES,
    EvidenceBinding,
    EvidenceOutcome,
    EvidenceRecord,
    EvidenceSource,
    evidence_digest,
)

GITHUB_VERIFIER = "ci:github-actions"
CHECKOUT_FILE = "knowgate-checkout.json"
MAX_ARTIFACT_BYTES = 32 * 1024 * 1024
_MAX_CHECKOUT_BYTES = 64 * 1024
_API, _WEB = "https://api.github.com/repos/", "https://github.com/"
# 전부 fullmatch로만 쓴다. 숫자는 ASCII만 받는다(\d는 다른 문자 체계의 숫자도 받는다).
_REPO_RE = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+")
_COUNT_RE = re.compile(r"[0-9]{1,9}")
_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
_TIME_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")  # GitHub이 쓰는 UTC 표기만 받는다
# 로컬 검증기의 이름 공간. ci:*와 gha-*는 CI 경로만 만든다.
_LOCAL_VERIFIER_RE = re.compile(r"local:[a-z0-9][a-z0-9._-]{0,99}")
_LOCAL_RUN_ID_RE = re.compile(r"local-run-[A-Za-z0-9._-]{1,100}")
_CONCLUSIONS = {
    "success": EvidenceOutcome.PASSED, "failure": EvidenceOutcome.FAILED, "timed_out": EvidenceOutcome.ERROR,
    "startup_failure": EvidenceOutcome.ERROR, "cancelled": EvidenceOutcome.CANCELLED, "skipped": EvidenceOutcome.SKIPPED,
}
# 실행 원장의 result는 pass/fail/error뿐이다. 나머지 결과는 저장하지 않는다.
_LEDGER_RESULTS = {EvidenceOutcome.PASSED: "pass", EvidenceOutcome.FAILED: "fail", EvidenceOutcome.ERROR: "error"}
_JUNIT_MARKS = {"error": "errors", "failure": "failures", "skipped": "skipped"}  # 무거운 순서
_DTD_HANDLERS = ("StartDoctypeDeclHandler", "EntityDeclHandler", "UnparsedEntityDeclHandler", "NotationDeclHandler")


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


class Checkout(_Strict):
    """CI 작업이 산출물에 넣는 기록: 어느 저장소의 어느 실행·재시도가 어느 커밋을 체크아웃해 검증했는지."""

    repository: str
    repository_id: int
    run_id: int
    run_attempt: int
    checked_out_sha: str
    check_run_id: int | None = None


class LocalManifest(_Strict):
    """격리 로컬 검증기가 산출물 옆에 남기는 기록. 결과는 여기 적지 않고 산출물에서 읽는다."""

    format: Literal["knowgate.local-verification.v1"]
    isolated: bool
    repo: str
    base_sha: str
    head_sha: str
    check_name: str
    run_id: str
    verifier: str
    artifact_digest: str

    @model_validator(mode="after")
    def _local_only(self) -> LocalManifest:
        if type(self.isolated) is not bool or self.isolated is not True:
            raise ValueError("isolated must be true")
        if not _LOCAL_VERIFIER_RE.fullmatch(self.verifier) or not _LOCAL_RUN_ID_RE.fullmatch(self.run_id):
            raise ValueError("verifier must be local:<name> and run_id must be local-run-<id>")
        return self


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


def _mapping(payload: object, what: str, code: str = "field_invalid") -> Mapping[str, Any]:
    if not isinstance(payload, Mapping):
        raise CollectError(code, f"{what} must be a JSON object")
    return payload


def _utc(payload: Mapping[str, Any], key: str) -> datetime:
    """UTC로 적힌 시각. 없거나, 시간대가 없거나, 다른 시간대거나, 없는 날짜면 거부한다."""
    value = payload.get(key)
    try:
        if type(value) is not str or not _TIME_RE.fullmatch(value):
            raise ValueError(key)
        return datetime.fromisoformat(value)
    except ValueError:
        raise CollectError("timestamp_invalid", key) from None


def _sha256(data: object, code: str) -> str:
    if type(data) is not bytes or len(data) > MAX_ARTIFACT_BYTES:
        raise CollectError(code, "expected the raw bytes")
    return "sha256:" + hashlib.sha256(data).hexdigest()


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


def _pull_request_bases(payload: Mapping[str, Any], repo: str, repo_id: int, head_sha: str) -> frozenset[str]:
    """이 저장소 안에서 head_sha를 head로 둔 PR들의 base.sha."""
    bases: set[str] = set()
    listed = payload.get("pull_requests")
    for item in listed if isinstance(listed, list) else ():
        try:
            sides = [(side["repo"]["url"], type(side["repo"]["id"]), side["repo"]["id"]) for side in (item["head"], item["base"])]
            if sides == [(_API + repo, int, repo_id)] * 2 and item["head"]["sha"] == head_sha and type(item["base"]["sha"]) is str:
                bases.add(item["base"]["sha"])
        except (KeyError, TypeError, IndexError):
            continue
    return frozenset(bases)


def _artifact_digest(artifact: object, archive: object, repo: str, repo_id: int, run_id: int, head_sha: str, started: datetime) -> str:
    """산출물이 그 저장소의 그 실행, 그 커밋에서 started 이후에 나왔고 받은 바이트가 GitHub이 계산한 해시와 같은지 확인한다."""
    artifact = _mapping(artifact, "artifact")
    artifact_id = _field(artifact, "id", int, "artifact_url_untrusted")
    if artifact.get("url") != f"{_API}{repo}/actions/artifacts/{artifact_id}":
        raise CollectError("artifact_url_untrusted")
    run = artifact.get("workflow_run")
    named = ("id", "repository_id", "head_repository_id")
    if not isinstance(run, Mapping) or any(type(run.get(name)) is not int for name in named) or (
        [run[name] for name in named], run.get("head_sha")
    ) != ([run_id, repo_id, repo_id], head_sha):
        raise CollectError("artifact_run_mismatch")
    if _utc(artifact, "created_at") < started:  # 같은 실행의 이전 시도가 올린 산출물은 재시도 번호만 고쳐도 여기서 걸린다
        raise CollectError("artifact_stale", "the artifact is older than the attempt or job it should come from")
    if artifact.get("expired") is not False:
        raise CollectError("artifact_expired")
    digest = artifact.get("digest")
    if type(digest) is not str or not _DIGEST_RE.fullmatch(digest):
        raise CollectError("artifact_digest_invalid")
    if _sha256(archive, "artifact_digest_mismatch") != digest:
        raise CollectError("artifact_digest_mismatch", "the bytes are not the artifact GitHub recorded")
    return digest


def _checkout(archive: bytes) -> Checkout:
    """해시를 확인한 산출물 zip에서 작업이 적은 기록을 읽는다. 같은 이름이 둘이면 어느 쪽인지 알 수 없어 거부한다."""
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            if bundle.namelist().count(CHECKOUT_FILE) != 1:
                raise KeyError(CHECKOUT_FILE)
            with bundle.open(CHECKOUT_FILE) as member:
                text = member.read(_MAX_CHECKOUT_BYTES + 1)
        if len(text) > _MAX_CHECKOUT_BYTES:
            raise ValueError("too large")
        return Checkout.model_validate(load_json(text))
    except Exception as exc:  # noqa: BLE001 - zipfile은 손상된 입력에 여러 종류의 예외를 낸다. 어느 것이든 거부다.
        raise CollectError("checkout_invalid", type(exc).__name__) from None


def observe_ci(run: object, artifact: object, archive: object, check_run: object = None) -> Observation:
    """GET .../actions/runs/{id}, GET .../actions/artifacts/{id} 응답과 그 산출물 zip을 읽는다.

    check_run(GET .../check-runs/{id})을 주면 그 검사의 이름과 결과를 쓰고, 없으면 워크플로 실행의 것을 쓴다.
    """
    run = _mapping(run, "workflow run")
    run_id = _field(run, "id", int, "url_untrusted")
    repository = _mapping(run.get("repository"), "repository", "url_untrusted")
    repo, repo_id = repository.get("full_name"), _field(repository, "id", int, "url_untrusted")
    if type(repo) is not str or not _REPO_RE.fullmatch(repo):
        raise CollectError("url_untrusted", "repository")
    page = f"{_WEB}{repo}/actions/runs/{run_id}"
    if run.get("url") != f"{_API}{repo}/actions/runs/{run_id}" or run.get("html_url") != page:
        raise CollectError("url_untrusted", "url")
    origin = run.get("head_repository")
    if not isinstance(origin, Mapping) or type(origin.get("id")) is not int or (origin.get("full_name"), origin["id"]) != (repo, repo_id):
        raise CollectError("repo_mismatch", "the run was started from another repository")
    head_sha, attempt = _field(run, "head_sha", str), _field(run, "run_attempt", int)
    bases = _pull_request_bases(run, repo, repo_id, head_sha)
    started = max(_utc(run, "created_at"), _utc(run, "run_started_at"))  # run_started_at은 지금 시도가 시작된 때다
    check_id = None
    if check_run is None:
        name, outcome, evidence_run_id = _field(run, "name", str), _github_outcome(run), f"gha-workflow-run-{run_id}-{attempt}"
    else:
        check = _mapping(check_run, "check run")
        check_id = _field(check, "id", int, "url_untrusted")
        page = f"{page}/job/{check_id}"
        if check.get("url") != f"{_API}{repo}/check-runs/{check_id}" or check.get("html_url") != page or check.get("details_url", page) != page:
            raise CollectError("url_untrusted", "check run")
        app, suite = check.get("app"), check.get("check_suite")
        if not isinstance(app, Mapping) or app.get("slug") != "github-actions":
            raise CollectError("app_untrusted")
        if not isinstance(suite, Mapping) or type(suite.get("id")) is not int or type(run.get("check_suite_id")) is not int or (
            suite["id"], check.get("head_sha")
        ) != (run["check_suite_id"], head_sha):
            raise CollectError("run_mismatch", "the check run is not part of the workflow run")
        bases &= _pull_request_bases(check, repo, repo_id, head_sha)
        started = max(started, _utc(check, "started_at"))
        name, outcome, evidence_run_id = _field(check, "name", str), _github_outcome(check), f"gha-check-run-{check_id}-{attempt}"
    digest = _artifact_digest(artifact, archive, repo, repo_id, run_id, head_sha, started)
    done = _checkout(archive)
    # 이전 재시도나 다른 작업이 올린 산출물은 지금의 실행·검사를 증명하지 못한다.
    if (done.repository, done.repository_id, done.run_id, done.run_attempt) != (repo, repo_id, run_id, attempt) or (
        check_id is not None and done.check_run_id != check_id
    ):
        raise CollectError("checkout_mismatch", "the artifact was written by another run, attempt or job")
    if done.checked_out_sha != head_sha:
        raise CollectError("checked_out_sha_mismatch", "the job did not verify head_sha (a merge commit, for example)")
    return Observation(
        source=EvidenceSource.TRUSTED_CI, repo=repo, head_sha=head_sha, base_shas=bases, check_name=name, outcome=outcome,
        run_id=evidence_run_id, verifier=GITHUB_VERIFIER, artifact_digest=digest, reference=page,
    )


# 격리 로컬 검증


def _junit_tally(element: ET.Element) -> dict[str, int]:
    seen = dict.fromkeys(("tests", *_JUNIT_MARKS.values()), 0)
    for case in element.iter("testcase"):
        seen["tests"] += 1
        marks = {child.tag for child in case}
        if worst := next((name for tag, name in _JUNIT_MARKS.items() if tag in marks), None):
            seen[worst] += 1
    return seen


def junit_outcome(report: bytes) -> EvidenceOutcome:
    """JUnit XML(testsuites 또는 testsuite, 중첩 포함)의 결과. 오류 > 실패 > 건너뜀 > 실행 없음 순으로 통과가 아니다.

    모든 testsuite는 tests/failures/errors/skipped를 적어야 하고, 그 값과 루트 testsuites가 적은 값은 그 아래 모든
    testcase를 센 것과 같아야 한다. DTD·엔티티 선언과 XML 네임스페이스는 인코딩과 무관하게 파서가 만나는 즉시 거부한다.
    """

    def forbid(*_: object) -> None:
        raise ValueError("DTD and entity declarations are not accepted")

    def start(tag: str, attributes: dict[str, str]) -> None:
        # 이 파서는 네임스페이스를 풀지 않는다. 접두사가 붙은 <j:failure>나 xmlns 선언은 이름에 그대로 보인다.
        if ":" in tag or any(name == "xmlns" or ":" in name for name in attributes):
            raise ValueError("XML namespaces are not accepted")
        builder.start(tag, attributes)

    _sha256(report, "junit_invalid")
    parser, builder = expat.ParserCreate(), ET.TreeBuilder()
    parser.StartElementHandler, parser.EndElementHandler = start, builder.end
    for handler in _DTD_HANDLERS:
        setattr(parser, handler, forbid)
    try:
        parser.Parse(report, True)
        root = builder.close()
        cases = list(root.iter("testcase"))
        in_cases = sum(child.tag in _JUNIT_MARKS for case in cases for child in case)
        # 케이스는 testsuite 바로 아래에만, 결과 표시는 케이스 바로 아래에만 있어야 빠짐없이 센다.
        if root.tag not in ("testsuites", "testsuite") or len(cases) != sum(len(suite.findall("testcase")) for suite in root.iter("testsuite")) or (
            in_cases != sum(element.tag in _JUNIT_MARKS for element in root.iter())
        ):
            raise ValueError("unexpected report structure")
        for element in (item for item in root.iter() if item.tag in ("testsuites", "testsuite")):
            for name, count in _junit_tally(element).items():
                declared = element.get(name)
                if declared is None and element.tag == "testsuites":
                    continue
                if declared is None or not _COUNT_RE.fullmatch(declared) or int(declared) != count:
                    raise ValueError(f"{name} does not match the test cases")
    except (ValueError, expat.ExpatError) as exc:
        raise CollectError("junit_invalid", str(exc)[:120]) from None
    total = _junit_tally(root)
    for name, outcome in (("errors", EvidenceOutcome.ERROR), ("failures", EvidenceOutcome.FAILED), ("skipped", EvidenceOutcome.SKIPPED)):
        if total[name]:
            return outcome
    return EvidenceOutcome.PASSED if total["tests"] else EvidenceOutcome.NOT_RUN


def observe_local(manifest: object, report: bytes) -> Observation:
    """매니페스트와 JUnit 원본을 읽는다. artifact_digest는 report 바이트의 SHA-256이고 매니페스트와 같아야 한다."""
    manifest = _mapping(manifest, "manifest", "manifest_invalid")
    declared = manifest.get("artifact_digest")
    if type(declared) is not str or not _DIGEST_RE.fullmatch(declared):
        raise CollectError("artifact_digest_invalid")
    try:
        entry = LocalManifest.model_validate(dict(manifest))
    except ValidationError as exc:
        raise CollectError("manifest_invalid", f"{exc.error_count()} invalid field(s)") from None
    outcome = junit_outcome(report)
    if _sha256(report, "junit_invalid") != entry.artifact_digest:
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


def collect_ci(run: object, artifact: object, archive: object, want: Expectation, check_run: object = None) -> EvidenceRecord:
    return match(observe_ci(run, artifact, archive, check_run), want)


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
