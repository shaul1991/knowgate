"""Node 2D 계약: 신뢰 CI와 격리 로컬 검증의 결과만, 요청한 실행 맥락과 정확히 맞을 때만 증거가 된다.

GitHub Actions WorkflowRun/CheckRun JSON과 산출물, 격리 로컬 검증 출력(JUnit XML + 매니페스트)을 EvidenceRecord(1B)로
바꾸고 실행 원장(1D)에 남긴다. 위조 URL, 다른 저장소, 병합 커밋을 체크아웃한 실행, 이전 재시도의 산출물, 끝나지 않았거나
통과하지 않은 검사, 받은 바이트와 다른 산출물 해시, CI를 자처하는 로컬 검증기는 통과 증거가 되지 못한다.

저장 연동 테스트의 PostgreSQL 준비 규칙은 tests/test_execution_1d.py와 같다.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import zipfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from uuid import uuid4

import hub_pg
import psycopg
import pytest
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.tasks.collect import (
    CHECKOUT_FILE,
    GITHUB_VERIFIER,
    CollectError,
    Expectation,
    collect_ci,
    collect_local,
    evidence_bundle,
    junit_outcome,
    load_json,
    store_evidence,
)
from knowgate.tasks.evidence import (
    EvidenceBinding,
    EvidenceOutcome,
    EvidenceRecord,
    EvidenceSource,
    VerificationRequirement,
    evaluate_evidence,
    evidence_digest,
)
from knowgate.tasks.execution_store import PostgresExecutionStore

REPO, FORK, REPO_ID = "shaul1991/knowgate", "someone/knowgate", 4242
HEAD, BASE, MERGE = "a" * 40, "b" * 40, "f" * 40
ARTIFACT = "sha256:" + "c" * 64
API, WEB = "https://api.github.com/repos/", "https://github.com/"
LOCAL_VERIFIER = "local:sandbox-7"
CLI = Path(__file__).resolve().parents[1] / "tools" / "collect_checks.py"
BINDING = EvidenceBinding(
    tenant_id="tenant-1", task_key="HUB-12", node_id="2D", attempt=2, lease_id=str(uuid4()),
    repo=REPO, base_sha=BASE, head_sha=HEAD,
    contract_digest="sha256:" + "d" * 64, policy_digest="sha256:" + "e" * 64,
)
JUNIT = b'<?xml version="1.0" encoding="utf-8"?><testsuites><testsuite name="pytest" tests="2" failures="0" errors="0" skipped="0"><testcase classname="t" name="one"/><testcase classname="t" name="two"/></testsuite></testsuites>'
CLEAN = "tests='1' failures='0' errors='0' skipped='0'"
ENTITY = f"<!DOCTYPE x [<!ENTITY a 'aaaa'>]><testsuite {CLEAN}><testcase name='&a;'/></testsuite>"
BOTH = pytest.mark.parametrize("check", [False, True])


def want(verifier: str = GITHUB_VERIFIER, **changes: Any) -> Expectation:
    binding = BINDING.model_copy(update=changes.pop("binding", {}))
    return Expectation(**({"binding": binding, "check_name": "pytest", "verifier": verifier} | changes))


def patched(payload: dict[str, Any], changes: dict[str, Any] | None) -> dict[str, Any]:
    """점으로 이은 경로의 값을 바꾼다. 값이 ...이면 그 키를 지운다."""
    payload = copy.deepcopy(payload)
    for path, value in (changes or {}).items():
        *parents, last = path.split(".")
        target: Any = payload
        for key in parents:
            target = target[int(key)] if isinstance(target, list) else target[key]
        if value is ...:
            del target[last]
        else:
            target[last] = value
    return payload


def pull_request(repo: str = REPO) -> dict[str, Any]:
    side = {"repo": {"id": REPO_ID, "url": API + repo}}
    return {"number": 7, "head": {"sha": HEAD} | side, "base": {"sha": BASE} | side}


def workflow_run(repo: str = REPO, changes: dict[str, Any] | None = None) -> dict[str, Any]:
    owner = {"id": REPO_ID, "full_name": repo}
    return patched({
        "id": 9001, "name": "pytest", "run_attempt": 3, "head_sha": HEAD, "status": "completed", "conclusion": "success",
        "url": f"{API}{repo}/actions/runs/9001", "html_url": f"{WEB}{repo}/actions/runs/9001", "check_suite_id": 300,
        "created_at": "2026-12-01T09:00:00Z", "run_started_at": "2026-12-02T10:00:00Z",  # 세 번째 시도는 하루 뒤에 시작됐다
        "repository": owner, "head_repository": dict(owner), "pull_requests": [pull_request(repo)],
    }, changes)


def check_run(repo: str = REPO, changes: dict[str, Any] | None = None) -> dict[str, Any]:
    page = f"{WEB}{repo}/actions/runs/9001/job/501"
    return patched({
        "id": 501, "name": "pytest", "head_sha": HEAD, "status": "completed", "conclusion": "success",
        "url": f"{API}{repo}/check-runs/501", "html_url": page, "details_url": page, "check_suite": {"id": 300}, "started_at": "2026-12-02T10:00:05Z",
        "app": {"id": 15368, "slug": "github-actions"}, "pull_requests": [pull_request(repo)],
    }, changes)


def zipped(*entries: tuple[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        for name, content in entries:
            bundle.writestr(zipfile.ZipInfo(name), content)
    return buffer.getvalue()


def archive(changes: dict[str, Any] | None = None) -> bytes:
    """작업이 올린 산출물 zip. JUnit 보고서와 작업이 적은 체크아웃 기록이 들어 있다."""
    checkout = {"repository": REPO, "repository_id": REPO_ID, "run_id": 9001, "run_attempt": 3, "checked_out_sha": HEAD, "check_run_id": 501}
    return zipped(("junit.xml", JUNIT), (CHECKOUT_FILE, json.dumps(patched(checkout, changes)).encode()))


def artifact(data: Any, repo: str = REPO, changes: dict[str, Any] | None = None) -> dict[str, Any]:
    digest = "sha256:" + hashlib.sha256(data).hexdigest() if isinstance(data, bytes) else ARTIFACT
    return patched({
        "id": 77, "name": "junit", "digest": digest, "expired": False, "url": f"{API}{repo}/actions/artifacts/77", "created_at": "2026-12-02T10:05:00Z",
        "workflow_run": {"id": 9001, "head_sha": HEAD, "repository_id": REPO_ID, "head_repository_id": REPO_ID},
    }, changes)


def ci(check: bool = False, *, repo: str = REPO, run: Any = None, job: Any = None, art: Any = None, out: Any = None, data: Any = None, **wanted: Any) -> EvidenceRecord:
    """run/job/art/out은 워크플로 실행, 검사 실행, 산출물 메타데이터, 체크아웃 기록에 줄 변경이다."""
    data = archive(out) if data is None else data
    return collect_ci(workflow_run(repo, run), artifact(data, repo, art), data, want(**wanted), check_run(repo, job) if check else None)


def at(sha: str, **more: Any) -> dict[str, Any]:
    """모든 입력이 한결같이 sha에서 돌았다고 말하게 한다."""
    return {"run": {"head_sha": sha}, "job": {"head_sha": sha}, "art": {"workflow_run.head_sha": sha}, "out": {"checked_out_sha": sha}} | more


def manifest(junit: bytes = JUNIT, **changes: Any) -> dict[str, Any]:
    return patched({
        "format": "knowgate.local-verification.v1", "isolated": True, "repo": REPO, "base_sha": BASE, "head_sha": HEAD,
        "check_name": "pytest", "run_id": "local-run-42", "verifier": LOCAL_VERIFIER,
        "artifact_digest": "sha256:" + hashlib.sha256(junit).hexdigest(),
    }, changes)


def junit(cases: str, **counts: int) -> bytes:
    attrs = {"tests": cases.count("<testcase"), "failures": 0, "errors": 0, "skipped": 0} | counts
    declared = " ".join(f'{name}="{count}"' for name, count in attrs.items())
    return f"<testsuite {declared}>{cases}</testsuite>".encode()


def refused(code: str, call: Any, *args: Any, **kwargs: Any) -> None:
    with pytest.raises(CollectError) as caught:
        call(*args, **kwargs)
    assert caught.value.code == code, caught.value


def satisfied(record: EvidenceRecord) -> bool:
    requirement = VerificationRequirement(required_checks=frozenset({"pytest"}))
    return evaluate_evidence(requirement=requirement, current=BINDING, implementer="agent:claude-impl", records=[record]).satisfied


# 신뢰 CI


@pytest.mark.parametrize(("check", "run_id", "page"), [(False, "gha-workflow-run-9001-3", ""), (True, "gha-check-run-501-3", "/job/501")])
def test_ci_run_becomes_trusted_ci_evidence(check: bool, run_id: str, page: str) -> None:
    data = archive()
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    record = ci(check, data=data, run_id=run_id, artifact_digest=digest)
    assert record == EvidenceRecord(
        binding=BINDING, check_name="pytest", outcome=EvidenceOutcome.PASSED, source=EvidenceSource.TRUSTED_CI,
        run_id=run_id, verifier=GITHUB_VERIFIER, artifact_digest=digest, reference=f"{WEB}{REPO}/actions/runs/9001{page}",
    )
    assert evidence_digest(ci(check, data=data)) == evidence_digest(record)  # 같은 입력은 같은 증거다
    assert satisfied(record)
    assert ci(check, run={"run_attempt": 4}, out={"run_attempt": 4}).run_id == run_id[:-1] + "4"
    # 산출물은 이 시도(검사를 가리킬 때는 그 작업)가 시작된 때나 그 뒤에 만들어졌어야 한다
    assert satisfied(ci(check, art={"created_at": "2026-12-02T10:00:05Z" if check else "2026-12-02T10:00:00Z"}))
    # 같은 head가 다른 base의 PR에도 걸려 있으면, 요청한 base와 정확히 맞는 PR이 하나 있어야 한다
    listed = {"pull_requests": [patched(pull_request(), {"base.sha": MERGE}), pull_request()]}
    assert ci(check, run=listed, job=listed).binding.base_sha == BASE


JOB_URL, RUN_URL = f"{API}{REPO}/check-runs/501", f"{API}{REPO}/actions/runs/9001"
REFUSALS: list[tuple[str, dict[str, Any]]] = [
    # 위조 URL과 임의 도메인
    *[("url_untrusted", {"check": True, "job": change}) for change in (
        {"url": JOB_URL.replace("github.com", "github.com.evil.example")}, {"url": JOB_URL.replace("api.github.com", "evil.example")},
        {"url": JOB_URL.replace("api.github.com", "api.github.com@evil.example")}, {"url": JOB_URL.replace("https", "http")},
        {"url": JOB_URL + "\n"}, {"url": JOB_URL + "?x=1"}, {"url": JOB_URL[:-1] + "2"}, {"url": JOB_URL[:-3] + "٥٠١"}, {"url": ...},
        {"url": None}, {"id": "501"}, {"id": True}, {"html_url": f"https://evil.example/{REPO}/actions/runs/9001/job/501"},
        {"html_url": f"{WEB}{FORK}/actions/runs/9001/job/501"}, {"html_url": f"{WEB}{REPO}/actions/runs/9002/job/501"},
        {"html_url": f"{WEB}{REPO}/runs/501"}, {"html_url": ...}, {"details_url": "https://ci.evil.example/build/501"}, {"details_url": None},
    )],
    *[("url_untrusted", {"run": change}) for change in (
        {"url": RUN_URL.replace("api.github.com", "evil.example")}, {"url": RUN_URL.replace(REPO, FORK)}, {"url": RUN_URL[:-1] + "2"},
        {"html_url": f"https://evil.example/{REPO}/actions/runs/9001"}, {"html_url": f"{WEB}{REPO}/actions/runs/9001/attempts/3\n"},
        {"repository.full_name": "evil.example/x/y"}, {"repository": None}, {"repository.id": True}, {"repository.id": ...}, {"id": 9001.0},
    )],
    # 다른 저장소, 포크, 서로 모순되는 저장소 식별자
    ("repo_mismatch", {"repo": FORK, "out": {"repository": FORK}}),  # 주소와 내용이 서로 맞는 진짜 실행이어도 요청한 저장소가 아니다
    ("repo_mismatch", {"binding": {"repo": REPO.upper()}}),
    *[("repo_mismatch", {"run": change}) for change in (
        {"head_repository.full_name": FORK}, {"head_repository": None}, {"head_repository.id": 4243}, {"head_repository.id": "4242"},
    )],
    *[("artifact_run_mismatch", {"art": {f"workflow_run.{key}": value}}) for key, value in (
        ("repository_id", 4243), ("head_repository_id", 4243), ("repository_id", ...), ("id", 9002), ("id", "9001"), ("head_sha", MERGE),
    )],
    ("artifact_run_mismatch", {"art": {"workflow_run": None}}),
    *[("artifact_url_untrusted", {"art": change}) for change in (
        {"url": f"{API}{FORK}/actions/artifacts/77"}, {"url": "https://evil.example/artifacts/77"}, {"id": 78}, {"url": ...},
    )],
    ("artifact_expired", {"art": {"expired": True}}),
    ("artifact_expired", {"art": {"expired": ...}}),
    # 이전 재시도·다른 실행·다른 작업이 올린 산출물
    *[("checkout_mismatch", {"out": change}) for change in (
        {"run_attempt": 2}, {"run_attempt": 4}, {"run_id": 9002}, {"repository_id": 4243}, {"repository": FORK}, {"repository": REPO.upper()},
    )],
    ("checkout_mismatch", {"check": True, "out": {"check_run_id": 502}}),
    ("checkout_mismatch", {"check": True, "out": {"check_run_id": ...}}),
    *[("checkout_invalid", {"out": change}) for change in (
        {"run_attempt": True}, {"run_attempt": "3"}, {"run_id": 9001.0}, {"checked_out_sha": ...}, {"checked_out_sha": None}, {"merge_commit_sha": MERGE},
    )],
    *[("checkout_invalid", {"data": data}) for data in (
        b"not a zip", b"", zipped(("junit.xml", JUNIT)), zipped((CHECKOUT_FILE, b"{}")), zipped((CHECKOUT_FILE, b"[]")),
        zipped((CHECKOUT_FILE, b'{"run_id": 9001, "run_id": 9001}')), zipped((CHECKOUT_FILE, b" " * 65537)),
        zipped(("sub/" + CHECKOUT_FILE, b"{}")), zipped((CHECKOUT_FILE, b"{}")) + zipped((CHECKOUT_FILE, b"{}")),
    )],
    # 재시도 번호는 맞지만 이 시도가 시작되기 전에 만들어진 산출물 (1초 전, 하루 전)
    *[("artifact_stale", {"art": {"created_at": when}}) for when in ("2026-12-02T09:59:59Z", "2026-12-01T10:00:00Z", "2026-12-01T09:00:00Z", "2025-12-02T10:05:00Z")],
    ("artifact_stale", {"check": True, "art": {"created_at": "2026-12-02T10:00:04Z"}}),  # 시도는 시작됐지만 이 작업은 아직이다
    ("artifact_stale", {"run": {"created_at": "2026-12-03T00:00:00Z"}}),
    *[("timestamp_invalid", {key: {field: value}}) for key, field in (("art", "created_at"), ("run", "run_started_at"), ("run", "created_at")) for value in (
        ..., None, "", "2026-12-02T10:05:00", "2026-12-02T10:05:00+09:00", "2026-12-02 10:05:00Z", "2026-13-02T10:05:00Z", "2026-12-02T10:05:00Z\n",
        "2026-12-02T10:05Z", "٢٠٢٦-12-02T10:05:00Z", 1796205900, True,
    )],
    *[("timestamp_invalid", {"check": True, "job": {"started_at": value}}) for value in (..., None, "2026-12-02T10:00:05")],
    # 병합 커밋과 PR head의 혼동
    *[("checked_out_sha_mismatch", {"out": {"checked_out_sha": sha}}) for sha in (MERGE, HEAD.upper(), HEAD[:7], "")],  # REST의 head_sha만 맞다
    *[("head_sha_mismatch", at(sha)) for sha in (MERGE, HEAD.upper(), HEAD[:7])],
    ("base_sha_mismatch", at(MERGE, binding={"head_sha": MERGE})),  # 병합 커밋이 head인 PR은 없다
    ("base_sha_mismatch", {"binding": {"base_sha": MERGE}}),
    *[("base_sha_mismatch", {"run": change}) for change in (
        {"pull_requests.0.base.sha": MERGE}, {"pull_requests.0.head.sha": MERGE}, {"pull_requests": []}, {"pull_requests": ...},
        {"pull_requests": None}, {"pull_requests.0.base.repo.url": API + FORK}, {"pull_requests.0.head.repo.url": API + FORK},
        {"pull_requests.0.base.repo.id": 4243}, {"pull_requests.0.head.repo.id": True}, {"pull_requests.0.base": None}, {"pull_requests": [None, "x"]},
    )],
    ("base_sha_mismatch", {"check": True, "job": {"pull_requests": []}}),  # 두 응답이 서로 다른 PR을 말한다
    *[("run_mismatch", {"check": True, **change}) for change in (
        {"job": {"check_suite.id": 301}}, {"job": {"check_suite": None}}, {"job": {"check_suite.id": True}}, {"job": {"head_sha": MERGE}},
        {"run": {"check_suite_id": ...}}, {"run": {"check_suite_id": 301}},
    )],
    *[("app_untrusted", {"check": True, "job": change}) for change in ({"app.slug": "evil-ci"}, {"app.slug": "GitHub-Actions"}, {"app": None}, {"app": ...})],
    # 요청과 다른 이름·검증기·실행·산출물
    ("check_name_mismatch", {"check_name": "ruff"}),
    ("check_name_mismatch", {"run": {"name": "pytest "}, "job": {"name": "pytest "}}),
    ("verifier_mismatch", {"verifier": "ci:other"}),
    ("verifier_mismatch", {"verifier": LOCAL_VERIFIER}),
    ("run_id_mismatch", {"run_id": "gha-workflow-run-9001-2"}),
    ("run_id_mismatch", {"check": True, "run_id": "gha-check-run-501-2"}),
    ("artifact_digest_mismatch", {"art": {"digest": ARTIFACT}}),  # 형식만 맞는 임의의 해시
    ("artifact_digest_mismatch", {"artifact_digest": "sha256:" + "0" * 64}),
    ("artifact_digest_mismatch", {"data": "text"}),
    ("artifact_digest_invalid", {"artifact_digest": "c" * 64}),
    *[("artifact_digest_invalid", {"art": {"digest": digest}}) for digest in (
        ..., None, "", "c" * 64, "sha256:" + "C" * 64, "SHA256:" + "c" * 64, "sha256:" + "c" * 63, "sha256:" + "c" * 65, "sha1:" + "c" * 40,
        "sha512:" + "c" * 128, ARTIFACT + "\n", " " + ARTIFACT, "sha256:" + "g" * 64, 12, [ARTIFACT],
    )],
]


@pytest.mark.parametrize(("code", "kwargs"), REFUSALS)
def test_ci_input_that_does_not_match_exactly_is_refused(code: str, kwargs: dict[str, Any]) -> None:
    kwargs = dict(kwargs)
    for check in [kwargs.pop("check")] if "check" in kwargs else [False, True]:
        refused(code, ci, check, **kwargs)


@BOTH
def test_only_a_completed_success_passes(check: bool) -> None:
    key = "job" if check else "run"
    for status in ("in_progress", "queued", "requested", "waiting", "pending", "COMPLETED", "completed ", None, True, ...):
        # 결론이 이미 success로 적혀 있어도 끝나지 않은 검사는 증거가 아니다
        refused("check_not_completed", ci, check, **{key: {"status": status}})
    for conclusion in ("neutral", "action_required", "stale", "SUCCESS", "success ", "passed", "", None, True, 1, ["success"], ...):
        refused("conclusion_unsupported", ci, check, **{key: {"conclusion": conclusion}})
    exact = {
        "failure": EvidenceOutcome.FAILED, "cancelled": EvidenceOutcome.CANCELLED, "skipped": EvidenceOutcome.SKIPPED,
        "timed_out": EvidenceOutcome.ERROR, "startup_failure": EvidenceOutcome.ERROR,
    }
    for conclusion, outcome in exact.items():
        record = ci(check, **{key: {"conclusion": conclusion}})
        assert record.outcome is outcome and not satisfied(record), conclusion
        assert evidence_bundle([record])["passed"] is False
    data = archive()
    for payloads in ((None, artifact(data), data), ([workflow_run()], artifact(data), data), (workflow_run(), None, data), (workflow_run(), artifact(data), data, want(), [])):
        refused("field_invalid", collect_ci, *payloads, *([want()] if len(payloads) == 3 else []))


# 격리 로컬 검증


def test_local_verification_becomes_isolated_verifier_evidence() -> None:
    digest = "sha256:" + hashlib.sha256(JUNIT).hexdigest()
    record = collect_local(manifest(), JUNIT, want(LOCAL_VERIFIER, run_id="local-run-42", artifact_digest=digest))
    assert record == EvidenceRecord(
        binding=BINDING, check_name="pytest", outcome=EvidenceOutcome.PASSED, run_id="local-run-42",
        source=EvidenceSource.TRUSTED_ISOLATED_VERIFIER, verifier=LOCAL_VERIFIER, artifact_digest=digest,
    )
    assert evidence_digest(collect_local(manifest(), JUNIT, want(LOCAL_VERIFIER))) == evidence_digest(record)
    assert satisfied(record)


@pytest.mark.parametrize(("code", "changes"), [
    ("artifact_digest_mismatch", {"artifact_digest": ARTIFACT}),  # 다른 산출물의 해시를 적었다
    *[("artifact_digest_invalid", {"artifact_digest": digest}) for digest in (..., "", "c" * 64, "sha256:" + "C" * 64, ARTIFACT + "\n", "sha1:" + "c" * 40)],
    ("repo_mismatch", {"repo": FORK}),
    ("head_sha_mismatch", {"head_sha": MERGE}),
    ("base_sha_mismatch", {"base_sha": MERGE}),
    ("check_name_mismatch", {"check_name": "ruff"}),
    ("verifier_mismatch", {"verifier": "local:sandbox-8"}),
    # 로컬 검증기는 CI의 이름을 쓸 수 없고, 격리 여부는 true로만 적는다
    *[("manifest_invalid", {"verifier": name}) for name in (GITHUB_VERIFIER, "ci:local", "verifier:sandbox-7", "local:", "Local:sandbox-7", "local:sandbox-7\n", ...)],
    *[("manifest_invalid", {"run_id": name}) for name in ("gha-check-run-501-3", "gha-workflow-run-9001-3", "run-42", "local-run-", "local-run-4 2", 42, ...)],
    *[("manifest_invalid", {"isolated": value}) for value in (1, 1.0, "true", False, None, ...)],
    ("manifest_invalid", {"format": "knowgate.local-verification.v0"}),
    ("manifest_invalid", {"outcome": "passed"}),  # 결과는 산출물에서만 읽는다
])
def test_local_manifest_that_does_not_match_is_refused(code: str, changes: dict[str, Any]) -> None:
    expected = changes.get("verifier") if isinstance(changes.get("verifier"), str) else LOCAL_VERIFIER
    refused(code, collect_local, manifest(**changes), JUNIT, want("local:sandbox-7" if code == "verifier_mismatch" else expected))


def test_local_evidence_is_checked_against_the_expectation_and_the_bytes() -> None:
    refused("manifest_invalid", collect_local, [manifest()], JUNIT, want(LOCAL_VERIFIER))
    refused("run_id_mismatch", collect_local, manifest(), JUNIT, want(LOCAL_VERIFIER, run_id="local-run-41"))
    refused("verifier_mismatch", collect_local, manifest(), JUNIT, want())
    refused("artifact_digest_mismatch", collect_local, manifest(), JUNIT, want(LOCAL_VERIFIER, artifact_digest=ARTIFACT))
    refused("artifact_digest_mismatch", collect_local, manifest(), JUNIT + b"\n", want(LOCAL_VERIFIER))
    refused("junit_invalid", collect_local, manifest(), JUNIT.decode(), want(LOCAL_VERIFIER))
    refused("binding_invalid", collect_local, manifest(head_sha="main"), JUNIT, want(LOCAL_VERIFIER, binding={"head_sha": "main"}))
    record = collect_local(manifest(), JUNIT, want(LOCAL_VERIFIER))
    refused("expectation_invalid", collect_local, manifest(), JUNIT, record)
    refused("expectation_invalid", collect_local, manifest(), JUNIT, want(LOCAL_VERIFIER).model_copy(update={"check_name": 7}))


@pytest.mark.parametrize(("report", "outcome"), [
    (junit("<testcase name='a'/><testcase name='b'><failure/></testcase>", failures=1), EvidenceOutcome.FAILED),
    (junit("<testcase name='a'><error/></testcase><testcase name='b'><failure/></testcase>", failures=1, errors=1), EvidenceOutcome.ERROR),
    (junit("<testcase name='a'/><testcase name='b'><skipped/></testcase>", skipped=1), EvidenceOutcome.SKIPPED),
    (junit(""), EvidenceOutcome.NOT_RUN),
    (b"<testsuites/>", EvidenceOutcome.NOT_RUN),
    (junit("<testcase name='a'/>"), EvidenceOutcome.PASSED),
    (junit("<testcase name='a'/>").decode().encode("utf-16"), EvidenceOutcome.PASSED),
    # 루트의 합계와 중첩된 스위트도 빠짐없이 센다
    (b"<testsuites tests='2' failures='0' errors='1' skipped='0'><testsuite tests='2' failures='0' errors='1' skipped='0'><testcase/><testsuite tests='1' failures='0' errors='1' skipped='0'><testcase><error/></testcase></testsuite></testsuite></testsuites>", EvidenceOutcome.ERROR),
    (f"<testsuites failures='1'><testsuite {CLEAN}><testcase/></testsuite><testsuite tests='1' failures='1' errors='0' skipped='0'><testcase><failure/></testcase></testsuite></testsuites>".encode(), EvidenceOutcome.FAILED),
])
def test_junit_outcome_is_exact(report: bytes, outcome: EvidenceOutcome) -> None:
    assert junit_outcome(report) is outcome
    record = collect_local(manifest(report), report, want(LOCAL_VERIFIER))
    assert record.outcome is outcome and satisfied(record) is (outcome is EvidenceOutcome.PASSED)


@pytest.mark.parametrize("report", [
    b"", b"not xml", b"<testsuite tests='1'", b"<report/>", f"<testsuite {CLEAN}><testcase/></testsuite>\xff".encode("latin-1"),
    junit("<testcase name='a'/>", failures=1),  # 합계는 실패를 말하는데 실패한 케이스가 없다
    junit("<testcase name='a'><failure/></testcase>"),
    junit("<testcase name='a'/>", tests=2),
    junit("<testcase name='a'><skipped/></testcase>", skipped=0),
    junit("<testcase name='a'/>", errors=-1),
    b"<testsuite tests='1' failures='0' skipped='0'><testcase/></testsuite>",
    b"<testsuite tests='1.0' failures='0' errors='0' skipped='0'><testcase/></testsuite>",
    # 루트 합계가 실패를 말하거나, 중첩된 스위트의 오류를 바깥 스위트가 숨긴다
    f"<testsuites failures='1'><testsuite {CLEAN}><testcase/></testsuite></testsuites>".encode(),
    f"<testsuites tests='1' errors='1'><testsuite {CLEAN}><testcase/></testsuite></testsuites>".encode(),
    f"<testsuites><testsuite {CLEAN}><testsuite tests='1' failures='0' errors='1' skipped='0'><testcase><error/></testcase></testsuite><testcase/></testsuite></testsuites>".encode(),
    f"<testsuites><testsuite {CLEAN}><testcase/><testsuite><testcase><failure/></testcase></testsuite></testsuite></testsuites>".encode(),
    b"<testsuites><testcase/><testsuite tests='0' failures='0' errors='0' skipped='0'/></testsuites>",
    f"<testsuite {CLEAN}><failure/><testcase/></testsuite>".encode(),
    f"<testsuite {CLEAN}><testcase><system-out><error/></system-out></testcase></testsuite>".encode(),
    f"<testsuite {CLEAN}><testcase><testcase><failure/></testcase></testcase></testsuite>".encode(),
    # 네임스페이스가 붙은 표시는 합계와 맞지 않아도 세지 못한다. 네임스페이스 자체를 받지 않는다
    *[f"<testsuite xmlns:j='urn:j' {CLEAN}><testcase><j:{mark}/></testcase></testsuite>".encode() for mark in ("failure", "error", "skipped")],
    f"<testsuite {CLEAN}><testcase><j:failure xmlns:j='urn:j'/></testcase></testsuite>".encode(),
    f"<testsuite {CLEAN}><testcase><j:error/></testcase></testsuite>".encode(),
    f"<testsuite xmlns:j='urn:j' {CLEAN}><testcase/><j:testcase><failure/></j:testcase></testsuite>".encode("utf-16-le"),
    f"<testsuite xmlns='urn:junit' {CLEAN}><testcase/></testsuite>".encode(),
    f"<testsuites xmlns='urn:junit'><testsuite {CLEAN}><testcase/></testsuite></testsuites>".encode(),
    f"<testsuite {CLEAN}><testcase xmlns='urn:junit'/></testsuite>".encode(),
    f"<testsuite {CLEAN}><testcase xml:lang='en'/></testsuite>".encode(),
    # DTD와 엔티티 선언은 인코딩과 무관하게 거부한다
    *[ENTITY.encode(encoding) for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be")],
    f"<!DOCTYPE testsuite><testsuite {CLEAN}><testcase/></testsuite>".encode("utf-16-le"),
    f"<!DOCTYPE x [<!NOTATION n SYSTEM 'n'><!ENTITY e SYSTEM 'file:///etc/hosts' NDATA n>]><testsuite {CLEAN}><testcase/></testsuite>".encode("utf-16-be"),
])
def test_junit_that_cannot_be_trusted_is_refused(report: bytes) -> None:
    refused("junit_invalid", junit_outcome, report)


# 번들, 입력 읽기, CLI


def test_bundle_is_deterministic_and_does_not_pass_on_any_non_pass() -> None:
    passed, failed = ci(True), ci(run={"conclusion": "failure"})
    bundle = evidence_bundle([passed])
    assert bundle["passed"] is True and bundle["records"][0]["evidence_digest"] == evidence_digest(passed)
    assert bundle["records"][0]["binding"] == BINDING.model_dump(mode="json")
    both = evidence_bundle([passed, failed])
    assert both == evidence_bundle([failed, passed, passed]) and both["passed"] is False
    assert both["bundle_digest"] != bundle["bundle_digest"] and len(both["records"]) == 2
    assert evidence_bundle([])["passed"] is False
    with pytest.raises(TypeError):
        evidence_bundle([passed.model_dump()])


@pytest.mark.parametrize("text", ['{"id": 1, "id": 2}', '{"a": {"sha": "x", "sha": "y"}}', '{"id": NaN}', "{", "", b"\xff"])
def test_ambiguous_json_is_refused(text: str | bytes) -> None:
    refused("json_invalid", load_json, text)


def write(root: Path, files: dict[str, Any]) -> None:
    for name, content in files.items():
        (root / name).write_bytes(content if isinstance(content, bytes) else json.dumps(content).encode())


def run_cli(root: Path, files: dict[str, Any], *flags: str) -> subprocess.CompletedProcess[str]:
    write(root, files)
    return subprocess.run([sys.executable, str(CLI), *flags], cwd=root, capture_output=True, text=True, timeout=60, check=False)


def cli_refuses(code: str, root: Path, files: dict[str, Any], *flags: str) -> None:
    done = run_cli(root, files, *flags)
    assert (done.returncode, done.stdout) == (1, "") and json.loads(done.stderr)["error"] == code, (flags, done.stderr)


def test_cli_prints_a_bundle_and_exits_1_on_any_violation(tmp_path: Path) -> None:
    root, data = tmp_path / "work", archive()
    root.mkdir()
    request = want().model_dump(mode="json")
    files = {"request.json": request, "check.json": check_run(), "run.json": workflow_run(), "artifact.json": artifact(data), "artifact.zip": data}
    run = ("--request", "request.json", "--workflow-run", "run.json", "--artifact", "artifact.json", "--archive", "artifact.zip")
    job = (*run, "--check-run", "check.json")

    done = run_cli(root, files, *job)
    assert done.returncode == 0, done.stderr
    expected = evidence_bundle([ci(True, data=data)])
    assert json.loads(done.stdout) == expected and expected["passed"] is True
    assert run_cli(root, {}, *run).returncode == 0
    assert run_cli(root, {}, *job, "--output", "bundle.json").stdout == "" and json.loads((root / "bundle.json").read_text()) == expected

    cli_refuses("url_untrusted", root, {"check.json": check_run(changes={"url": "https://evil.example/repos/shaul1991/knowgate/check-runs/501"})}, *job)
    failed = run_cli(root, {"check.json": check_run(changes={"conclusion": "failure"})}, *job)
    assert failed.returncode == 1 and json.loads(failed.stdout)["records"][0]["outcome"] == "failed"
    cli_refuses("field_invalid", root, {"check.json": b"null"}, *job)  # null이 "검사 실행 없음"으로 읽히면 안 된다
    cli_refuses("check_not_completed", root, files | {"run.json": workflow_run(changes={"status": "in_progress", "conclusion": None})}, *run)
    cli_refuses("checked_out_sha_mismatch", root, files | {"artifact.zip": (merged := archive({"checked_out_sha": MERGE})), "artifact.json": artifact(merged)}, *job)
    cli_refuses("artifact_digest_mismatch", root, files | {"artifact.zip": archive({"run_attempt": 2})}, *job)
    for broken in ({"check.json": b'{"id": 501, "id": 501}'}, {"request.json": {"check_name": "pytest"}}, {"request.json": request | {"extra": 1}}):
        bad = run_cli(root, files | broken, *job)
        assert (bad.returncode, bad.stdout) == (1, "") and json.loads(bad.stderr)["error"], broken
    cli_refuses("input_unreadable", root, files, *job[:-1], "absent.json")

    local = {"request.json": want(LOCAL_VERIFIER).model_dump(mode="json"), "manifest.json": manifest(), "junit.xml": JUNIT}
    verify = ("--request", "request.json", "--manifest", "manifest.json", "--junit", "junit.xml")
    done = run_cli(root, local, *verify)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["records"][0]["source"] == "trusted_isolated_verifier"
    cli_refuses("artifact_digest_mismatch", root, {"junit.xml": JUNIT + b" "}, *verify)
    for flags in (verify[:2], (*verify[:2], "--check-run", "check.json"), (*verify, "--artifact", "artifact.json"), run[:6], (*run[:6], "--check-run", "check.json")):
        usage = run_cli(root, {}, *flags)
        assert (usage.returncode, usage.stdout) == (2, ""), flags


def test_cli_paths_stay_inside_the_root_and_follow_no_symlink(tmp_path: Path) -> None:
    root, outside = tmp_path / "work", tmp_path / "outside"
    (root / "sub").mkdir(parents=True)
    outside.mkdir()
    local = {"request.json": want(LOCAL_VERIFIER).model_dump(mode="json"), "manifest.json": manifest(), "junit.xml": JUNIT}
    write(outside, local)
    write(root / "sub", local)
    (root / "link.json").symlink_to(outside / "manifest.json")
    (root / "linked").symlink_to(outside, target_is_directory=True)
    (root / "inner.xml").symlink_to(root / "junit.xml")  # 루트 안을 가리켜도 링크는 따라가지 않는다
    os.mkfifo(root / "pipe")
    verify = ["--request", "request.json", "--manifest", "manifest.json", "--junit", "junit.xml"]
    assert run_cli(root, local, *verify).returncode == 0
    assert run_cli(tmp_path, {}, "--root", "work", "--request", "sub/request.json", "--manifest", "sub/manifest.json", "--junit", "sub/junit.xml").returncode == 0
    for code, position, path in (
        ("path_outside_root", 3, "../outside/manifest.json"), ("path_outside_root", 3, "sub/../manifest.json"), ("path_outside_root", 3, "sub//manifest.json"),
        ("path_outside_root", 3, "./manifest.json"), ("path_outside_root", 3, str(outside / "manifest.json")), ("path_outside_root", 3, str(root / "manifest.json")),
        ("path_outside_root", 1, "/etc/hosts"), ("path_outside_root", 5, ""), ("path_outside_root", 5, "."), ("path_symlink", 3, "link.json"),
        ("path_symlink", 3, "linked/manifest.json"), ("path_symlink", 5, "inner.xml"), ("path_symlink", 5, "junit.xml/x"),
        ("path_not_regular", 5, "sub"), ("path_not_regular", 5, "pipe"), ("input_unreadable", 5, "sub/absent.xml"),
    ):
        cli_refuses(code, root, {}, *verify[:position], path, *verify[position + 1:])
    (root / "out.json").symlink_to(outside / "written.json")
    for code, path in (
        ("path_outside_root", "../outside/written.json"), ("path_outside_root", str(outside / "written.json")), ("path_symlink", "out.json"),
        ("path_symlink", "linked/written.json"), ("input_unreadable", "pipe"), ("input_unreadable", "sub"),  # 읽는 쪽이 없는 FIFO와 디렉터리는 쓰기로 열리지 않는다
    ):
        cli_refuses(code, root, {}, *verify, "--output", path)
    assert not (outside / "written.json").exists()


@pytest.mark.parametrize("target", ["manifest.json", "bundle.json"])
def test_cli_does_not_follow_a_directory_swapped_for_a_symlink(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], target: str) -> None:
    root, outside = tmp_path / "work", tmp_path / "outside"
    for folder, run_id in ((root / "sub", "local-run-42"), (outside, "local-run-outside")):
        folder.mkdir(parents=True)
        write(folder, {"manifest.json": manifest(run_id=run_id)})
    write(root, {"request.json": want(LOCAL_VERIFIER).model_dump(mode="json"), "junit.xml": JUNIT})
    spec = importlib.util.spec_from_file_location("collect_checks", CLI)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    real = os.open

    def racing(path: Any, *args: Any, **kwargs: Any) -> int:
        # 경로 확인이 끝나고 마지막 파일을 열기 직전에, 부모 디렉터리를 루트 밖을 가리키는 링크로 바꿔치기한다
        if os.path.basename(path) == target and not (root / "sub").is_symlink():
            (root / "sub").rename(root / "moved")
            (root / "sub").symlink_to(outside, target_is_directory=True)
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", racing)
    argv = ["--root", str(root), "--request", "request.json", "--manifest", "sub/manifest.json", "--junit", "junit.xml"]
    code = module.main(argv + (["--output", "sub/bundle.json"] if target == "bundle.json" else []))
    monkeypatch.undo()
    captured = capsys.readouterr()
    assert code == 0 and (root / "sub").is_symlink(), captured.err
    # 읽기도 쓰기도 처음 연 디렉터리 안에서 끝난다. 링크가 가리키는 바깥은 읽지도 쓰지도 않는다
    written = (root / "moved" / "bundle.json").read_text() if target == "bundle.json" else captured.out
    assert json.loads(written)["records"][0]["run_id"] == "local-run-42"
    assert sorted(item.name for item in outside.iterdir()) == ["manifest.json"]


# 실행 원장 저장 (1D)


@pytest.fixture(scope="module")
def store() -> Iterator[PostgresExecutionStore]:
    if given := os.getenv(hub_pg.DSN_ENV):
        hub_pg.require_unprivileged_role(given)
        with PostgresKnowledgeRepository(given, pool_max_size=2) as repo:
            yield PostgresExecutionStore(repo)
    elif admin_url := os.getenv(hub_pg.ADMIN_ENV):
        with hub_pg.provisioned_dsn(admin_url) as made:
            migration = (hub_pg.MIGRATIONS / "038_task_execution.sql").read_text(encoding="utf-8")
            with psycopg.connect(make_conninfo(admin_url, dbname=conninfo_to_dict(made)["dbname"]), autocommit=True) as admin:
                admin.execute(migration)
            with PostgresKnowledgeRepository(made, pool_max_size=2) as repo:
                yield PostgresExecutionStore(repo)
    else:
        hub_pg.missing_postgres()


def test_collected_evidence_is_stored_in_the_execution_ledger(store: PostgresExecutionStore) -> None:
    tenant = f"tenant-{uuid4().hex[:10]}"
    store.add_node(tenant, "HUB-12", "2D", repo=REPO, write_paths=["src/knowgate/tasks/collect.py"])
    node = store.claim_node(tenant, "HUB-12", "2D", holder="agent:claude-impl")
    store.checkpoint(tenant, "HUB-12", "2D", node["lease_id"], last_step="built", next_action="verify", head_sha=HEAD)
    current = {"tenant_id": tenant, "attempt": node["attempt"], "lease_id": str(node["lease_id"])}

    passed = ci(True, binding=current)
    row = store_evidence(store, passed)
    assert (row["repo"], row["base_sha"], row["head_sha"]) == (REPO, BASE, HEAD)
    assert (row["verifier"], row["run_id"], row["source"], row["result"]) == (GITHUB_VERIFIER, "gha-check-run-501-3", "trusted_ci", "pass")
    assert (row["artifact_digest"], row["contract_digest"], row["lease_id"]) == (passed.artifact_digest, BINDING.contract_digest, node["lease_id"])
    assert store_evidence(store, passed) == row  # 같은 증거는 한 줄이다

    report = junit("<testcase name='a'><failure/></testcase>", failures=1)
    failed = collect_local(manifest(report), report, want(LOCAL_VERIFIER, binding=current))
    assert store_evidence(store, failed)["result"] == "fail"
    assert store_evidence(store, ci(run={"conclusion": "timed_out"}, binding=current))["result"] == "error"
    assert [(r["source"], r["result"]) for r in store.list_evidence(tenant, "HUB-12", "2D")] == [
        ("trusted_ci", "pass"), ("trusted_isolated_verifier", "fail"), ("trusted_ci", "error"),
    ]

    # 원장에 적을 수 없는 결과와 맥락이 다른 증거는 통과로도 실패로도 바꾸지 않고 거부한다
    for conclusion in ("skipped", "cancelled"):
        refused("outcome_not_storable", store_evidence, store, ci(True, job={"conclusion": conclusion}, binding=current))
    refused("repo_mismatch", store_evidence, store, passed.model_copy(update={"binding": passed.binding.model_copy(update={"repo": FORK})}))
    refused("node_unknown", store_evidence, store, passed.model_copy(update={"binding": passed.binding.model_copy(update={"node_id": "2X"})}))
    refused("source_untrusted", store_evidence, store, passed.model_copy(update={"source": EvidenceSource.CALLER_ASSERTED}))
    refused("artifact_digest_invalid", store_evidence, store, passed.model_copy(update={"artifact_digest": "c" * 64}))
    refused("binding_invalid", store_evidence, store, passed.model_copy(update={"binding": passed.binding.model_copy(update={"lease_id": "lease-2"})}))
    refused("record_invalid", store_evidence, store, passed.model_copy(update={"outcome": "passed"}))
    refused("record_invalid", store_evidence, store, passed.model_dump())
    assert len(store.list_evidence(tenant, "HUB-12", "2D")) == 3
