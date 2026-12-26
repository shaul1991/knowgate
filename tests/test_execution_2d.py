"""Node 2D 계약: 신뢰 CI와 격리 로컬 검증의 결과만, 요청한 실행 맥락과 정확히 맞을 때만 증거가 된다.

GitHub Actions CheckRun/WorkflowRun JSON과 격리 로컬 검증 출력(JUnit XML + 매니페스트)을 EvidenceRecord(1B)로 바꾸고
실행 원장(1D)에 남긴다. 위조 URL, 다른 저장소, 병합 커밋과 섞인 head_sha, 끝나지 않았거나 통과하지 않은 검사,
형식이 틀리거나 내용과 다른 산출물 해시는 통과 증거가 되지 못한다.

저장 연동 테스트의 PostgreSQL 준비 규칙은 tests/test_execution_1d.py와 같다.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import sys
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
    GITHUB_VERIFIER,
    CollectError,
    Expectation,
    collect_check_run,
    collect_local,
    collect_workflow_run,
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

REPO, FORK = "shaul1991/knowgate", "someone/knowgate"
HEAD, BASE, MERGE = "a" * 40, "b" * 40, "f" * 40
ARTIFACT = "sha256:" + "c" * 64
API, WEB = "https://api.github.com/repos/", "https://github.com/"
LOCAL_VERIFIER = "verifier:sandbox-7"
CLI = Path(__file__).resolve().parents[1] / "tools" / "collect_checks.py"
BINDING = EvidenceBinding(
    tenant_id="tenant-1", task_key="HUB-12", node_id="2D", attempt=2, lease_id=str(uuid4()),
    repo=REPO, base_sha=BASE, head_sha=HEAD,
    contract_digest="sha256:" + "d" * 64, policy_digest="sha256:" + "e" * 64,
)
JUNIT = b'<?xml version="1.0" encoding="utf-8"?><testsuites><testsuite name="pytest" tests="2" failures="0" errors="0" skipped="0"><testcase classname="t" name="one"/><testcase classname="t" name="two"/></testsuite></testsuites>'


def want(verifier: str = GITHUB_VERIFIER, **changes: Any) -> Expectation:
    binding = BINDING.model_copy(update=changes.pop("binding", {}))
    return Expectation(**({"binding": binding, "check_name": "pytest", "verifier": verifier} | changes))


def patched(payload: dict[str, Any], changes: dict[str, Any]) -> dict[str, Any]:
    """점으로 이은 경로의 값을 바꾼다. 값이 ...이면 그 키를 지운다."""
    payload = copy.deepcopy(payload)
    for path, value in changes.items():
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
    side = {"repo": {"url": API + repo}}
    return {"number": 7, "head": {"sha": HEAD} | side, "base": {"sha": BASE} | side}


def check_run(repo: str = REPO, **changes: Any) -> dict[str, Any]:
    page = f"{WEB}{repo}/actions/runs/9001/job/501"
    return patched({
        "id": 501, "name": "pytest", "head_sha": HEAD, "status": "completed", "conclusion": "success",
        "url": f"{API}{repo}/check-runs/501", "html_url": page, "details_url": page,
        "app": {"id": 15368, "slug": "github-actions"}, "pull_requests": [pull_request(repo)],
    }, changes)


def workflow_run(repo: str = REPO, **changes: Any) -> dict[str, Any]:
    return patched({
        "id": 9001, "name": "pytest", "run_attempt": 3, "head_sha": HEAD, "status": "completed", "conclusion": "success",
        "url": f"{API}{repo}/actions/runs/9001", "html_url": f"{WEB}{repo}/actions/runs/9001",
        "repository": {"full_name": repo}, "head_repository": {"full_name": repo}, "pull_requests": [pull_request(repo)],
    }, changes)


def artifact(repo: str = REPO, **changes: Any) -> dict[str, Any]:
    return patched({
        "id": 77, "name": "junit", "digest": ARTIFACT, "expired": False, "url": f"{API}{repo}/actions/artifacts/77",
        "workflow_run": {"id": 9001, "head_sha": HEAD},
    }, changes)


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


def refused(code: str, call: Any, *args: Any) -> None:
    with pytest.raises(CollectError) as caught:
        call(*args)
    assert caught.value.code == code, caught.value


def satisfied(record: EvidenceRecord) -> bool:
    requirement = VerificationRequirement(required_checks=frozenset({"pytest"}))
    return evaluate_evidence(requirement=requirement, current=BINDING, implementer="agent:claude-impl", records=[record]).satisfied


# 신뢰 CI


def test_check_run_becomes_trusted_ci_evidence() -> None:
    record = collect_check_run(check_run(), artifact(), want(run_id="gha-check-run-501", artifact_digest=ARTIFACT))
    assert record == EvidenceRecord(
        binding=BINDING, check_name="pytest", outcome=EvidenceOutcome.PASSED, source=EvidenceSource.TRUSTED_CI,
        run_id="gha-check-run-501", verifier=GITHUB_VERIFIER, artifact_digest=ARTIFACT,
        reference=f"{WEB}{REPO}/actions/runs/9001/job/501",
    )
    again = collect_check_run(json.loads(json.dumps(check_run())), artifact(), want())
    assert evidence_digest(again) == evidence_digest(record)  # 같은 입력은 같은 증거다
    assert satisfied(record)


def test_workflow_run_becomes_trusted_ci_evidence() -> None:
    record = collect_workflow_run(workflow_run(), artifact(), want())
    assert (record.source, record.outcome, record.run_id) == (EvidenceSource.TRUSTED_CI, EvidenceOutcome.PASSED, "gha-workflow-run-9001-3")
    assert (record.verifier, record.artifact_digest, record.binding) == (GITHUB_VERIFIER, ARTIFACT, BINDING)
    assert satisfied(record)
    assert collect_workflow_run(workflow_run(run_attempt=4), artifact(), want()).run_id == "gha-workflow-run-9001-4"


@pytest.mark.parametrize("changes", [
    {"url": "https://api.github.com.evil.example/repos/shaul1991/knowgate/check-runs/501"},
    {"url": "https://evil.example/repos/shaul1991/knowgate/check-runs/501"},
    {"url": "https://api.github.com@evil.example/repos/shaul1991/knowgate/check-runs/501"},
    {"url": "http://api.github.com/repos/shaul1991/knowgate/check-runs/501"},
    {"url": f"{API}{REPO}/check-runs/501\n"},
    {"url": f"{API}{REPO}/check-runs/501?x=1"},
    {"url": f"{API}{REPO}/check-runs/502"},
    {"url": f"{API}{REPO}/check-runs/٥٠١"},
    {"url": ...},
    {"url": None},
    {"id": "501"},
    {"id": True},
    {"html_url": "https://github.com.evil.example/shaul1991/knowgate/actions/runs/9001/job/501"},
    {"html_url": f"https://evil.example/{REPO}/actions/runs/9001/job/501"},
    {"html_url": f"{WEB}{FORK}/actions/runs/9001/job/501"},
    {"html_url": f"{WEB}{REPO}/actions/runs/9001/job/502"},
    {"html_url": f"{WEB}{REPO}/runs/501"},
    {"html_url": ...},
    {"details_url": "https://ci.evil.example/build/501"},
    {"details_url": None},
])
def test_check_run_with_a_forged_url_is_refused(changes: dict[str, Any]) -> None:
    refused("url_untrusted", collect_check_run, check_run(**changes), artifact(), want())


@pytest.mark.parametrize("changes", [
    {"url": f"https://evil.example/repos/{REPO}/actions/runs/9001"},
    {"url": f"{API}{FORK}/actions/runs/9001"},
    {"url": f"{API}{REPO}/actions/runs/9002"},
    {"html_url": f"https://evil.example/{REPO}/actions/runs/9001"},
    {"html_url": f"{WEB}{REPO}/actions/runs/9001/attempts/3\n"},
    {"repository.full_name": "evil.example/x/y"},
    {"repository": None},
    {"id": 9001.0},
])
def test_workflow_run_with_a_forged_url_is_refused(changes: dict[str, Any]) -> None:
    refused("url_untrusted", collect_workflow_run, workflow_run(**changes), artifact(), want())


def test_run_from_another_repository_is_refused() -> None:
    # 주소와 내용이 서로 맞는 진짜 실행이어도 요청한 저장소의 것이 아니면 받지 않는다
    refused("repo_mismatch", collect_check_run, check_run(FORK), artifact(FORK), want())
    refused("repo_mismatch", collect_workflow_run, workflow_run(FORK), artifact(FORK), want())
    refused("repo_mismatch", collect_check_run, check_run(), artifact(), want(binding={"repo": REPO.upper()}))
    # 포크에서 온 실행은 이 저장소에서 돌았어도 받지 않는다
    for forked in ({"head_repository.full_name": FORK}, {"head_repository": None}):
        refused("repo_mismatch", collect_workflow_run, workflow_run(**forked), artifact(), want())


def test_run_from_another_app_or_under_another_name_is_refused() -> None:
    for app in ({"app.slug": "evil-ci"}, {"app.slug": "GitHub-Actions"}, {"app": None}, {"app": ...}):
        refused("app_untrusted", collect_check_run, check_run(**app), artifact(), want())
    refused("check_name_mismatch", collect_check_run, check_run(name="pytest "), artifact(), want())
    refused("check_name_mismatch", collect_workflow_run, workflow_run(name="ruff"), artifact(), want())
    refused("verifier_mismatch", collect_check_run, check_run(), artifact(), want(verifier="ci:other"))
    refused("run_id_mismatch", collect_check_run, check_run(), artifact(), want(run_id="gha-check-run-500"))
    refused("run_id_mismatch", collect_workflow_run, workflow_run(), artifact(), want(run_id="gha-workflow-run-9001-2"))


@pytest.mark.parametrize("collect, run", [(collect_check_run, check_run), (collect_workflow_run, workflow_run)])
def test_merge_commit_is_not_the_pull_request_head(collect: Any, run: Any) -> None:
    merged = {"workflow_run.head_sha": MERGE}
    # 실행이 합성 병합 커밋에서 돌았다: PR 목록이 요청한 head를 가리켜도 받지 않는다
    refused("head_sha_mismatch", collect, run(head_sha=MERGE), artifact(**merged), want())
    refused("head_sha_mismatch", collect, run(head_sha=HEAD.upper()), artifact(**{"workflow_run.head_sha": HEAD.upper()}), want())
    refused("head_sha_mismatch", collect, run(head_sha=HEAD[:7]), artifact(**{"workflow_run.head_sha": HEAD[:7]}), want())
    # 요청이 병합 커밋을 head로 적었다: 그 커밋이 head인 PR이 없으므로 base를 확인할 수 없다
    refused("base_sha_mismatch", collect, run(head_sha=MERGE), artifact(**merged), want(binding={"head_sha": MERGE}))
    for changes in (
        {"pull_requests.0.base.sha": MERGE}, {"pull_requests.0.head.sha": MERGE}, {"pull_requests": []},
        {"pull_requests": ...}, {"pull_requests": None}, {"pull_requests.0.base.repo.url": API + FORK},
        {"pull_requests.0.head.repo.url": API + FORK}, {"pull_requests.0.base": None}, {"pull_requests": [None, "x"]},
    ):
        refused("base_sha_mismatch", collect, run(**changes), artifact(), want())
    refused("base_sha_mismatch", collect, run(), artifact(), want(binding={"base_sha": MERGE}))
    # 같은 head가 다른 base의 PR에도 걸려 있으면, 요청한 base와 정확히 맞는 PR이 하나 있어야 한다
    other = patched(pull_request(), {"base.sha": MERGE})
    assert collect(run(pull_requests=[other, pull_request()]), artifact(), want()).binding.base_sha == BASE


@pytest.mark.parametrize("collect, run", [(collect_check_run, check_run), (collect_workflow_run, workflow_run)])
def test_only_a_completed_success_passes(collect: Any, run: Any) -> None:
    for status in ("in_progress", "queued", "requested", "waiting", "pending", "COMPLETED", "completed ", None, True):
        # 결론이 이미 success로 적혀 있어도 끝나지 않은 검사는 증거가 아니다
        refused("check_not_completed", collect, run(status=status), artifact(), want())
    refused("check_not_completed", collect, run(status=...), artifact(), want())
    for conclusion in ("neutral", "action_required", "stale", "SUCCESS", "success ", "passed", "", None, True, 1, ["success"]):
        refused("conclusion_unsupported", collect, run(conclusion=conclusion), artifact(), want())
    refused("conclusion_unsupported", collect, run(conclusion=...), artifact(), want())
    exact = {
        "failure": EvidenceOutcome.FAILED, "cancelled": EvidenceOutcome.CANCELLED, "skipped": EvidenceOutcome.SKIPPED,
        "timed_out": EvidenceOutcome.ERROR, "startup_failure": EvidenceOutcome.ERROR,
    }
    for conclusion, outcome in exact.items():
        record = collect(run(conclusion=conclusion), artifact(), want())
        assert record.outcome is outcome and not satisfied(record), conclusion
        assert evidence_bundle([record])["passed"] is False


@pytest.mark.parametrize("digest", [
    ..., None, "", "c" * 64, "sha256:" + "C" * 64, "SHA256:" + "c" * 64, "sha256:" + "c" * 63, "sha256:" + "c" * 65,
    "sha1:" + "c" * 40, "sha512:" + "c" * 128, ARTIFACT + "\n", " " + ARTIFACT, "sha256:" + "g" * 64, 12, ["sha256:" + "c" * 64],
])
def test_artifact_digest_must_be_a_standard_sha256(digest: Any) -> None:
    refused("artifact_digest_invalid", collect_check_run, check_run(), artifact(digest=digest), want())
    refused("artifact_digest_invalid", collect_workflow_run, workflow_run(), artifact(digest=digest), want())
    if isinstance(digest, str) or digest is ...:
        refused("artifact_digest_invalid", collect_local, manifest(artifact_digest=digest), JUNIT, want(LOCAL_VERIFIER))


def test_artifact_must_belong_to_the_run_and_match_the_expected_digest() -> None:
    for collect, run in ((collect_check_run, check_run), (collect_workflow_run, workflow_run)):
        refused("artifact_digest_mismatch", collect, run(), artifact(), want(artifact_digest="sha256:" + "0" * 64))
        refused("artifact_digest_invalid", collect, run(), artifact(), want(artifact_digest="c" * 64))
        for other_run in ({"workflow_run.id": 9002}, {"workflow_run.id": "9001"}, {"workflow_run.head_sha": MERGE}, {"workflow_run": None}):
            refused("artifact_run_mismatch", collect, run(), artifact(**other_run), want())
        for forged in ({"url": f"{API}{FORK}/actions/artifacts/77"}, {"url": "https://evil.example/artifacts/77"}, {"id": 78}, {"url": ...}):
            refused("artifact_url_untrusted", collect, run(), artifact(**forged), want())
        refused("artifact_expired", collect, run(), artifact(expired=True), want())
        refused("artifact_expired", collect, run(), artifact(expired=...), want())
        refused("field_invalid", collect, run(), None, want())
        refused("field_invalid", collect, [run()], artifact(), want())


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


@pytest.mark.parametrize("code, changes", [
    ("artifact_digest_mismatch", {"artifact_digest": ARTIFACT}),  # 다른 산출물의 해시를 적었다
    ("repo_mismatch", {"repo": FORK}),
    ("head_sha_mismatch", {"head_sha": MERGE}),
    ("base_sha_mismatch", {"base_sha": MERGE}),
    ("check_name_mismatch", {"check_name": "ruff"}),
    ("verifier_mismatch", {"verifier": "verifier:sandbox-8"}),
    ("manifest_invalid", {"isolated": False}),
    ("manifest_invalid", {"isolated": "true"}),
    ("manifest_invalid", {"isolated": ...}),
    ("manifest_invalid", {"format": "knowgate.local-verification.v0"}),
    ("manifest_invalid", {"outcome": "passed"}),  # 결과는 산출물에서만 읽는다
    ("manifest_invalid", {"run_id": 42}),
    ("manifest_invalid", {"run_id": "run 42"}),
    ("manifest_invalid", {"run_id": ...}),
    ("manifest_invalid", {"verifier": ...}),
])
def test_local_manifest_that_does_not_match_is_refused(code: str, changes: dict[str, Any]) -> None:
    refused(code, collect_local, manifest(**changes), JUNIT, want(LOCAL_VERIFIER))


def test_local_evidence_is_checked_against_the_expectation_and_the_bytes() -> None:
    refused("manifest_invalid", collect_local, [manifest()], JUNIT, want(LOCAL_VERIFIER))
    refused("run_id_mismatch", collect_local, manifest(), JUNIT, want(LOCAL_VERIFIER, run_id="local-run-41"))
    refused("verifier_mismatch", collect_local, manifest(), JUNIT, want())  # 로컬 검증기는 CI를 자처할 수 없다
    refused("artifact_digest_mismatch", collect_local, manifest(), JUNIT, want(LOCAL_VERIFIER, artifact_digest=ARTIFACT))
    refused("artifact_digest_mismatch", collect_local, manifest(), JUNIT + b"\n", want(LOCAL_VERIFIER))
    refused("junit_invalid", collect_local, manifest(), JUNIT.decode(), want(LOCAL_VERIFIER))
    refused("binding_invalid", collect_local, manifest(head_sha="main"), JUNIT, want(LOCAL_VERIFIER, binding={"head_sha": "main"}))
    record = collect_local(manifest(), JUNIT, want(LOCAL_VERIFIER))
    refused("expectation_invalid", collect_local, manifest(), JUNIT, record)
    refused("expectation_invalid", collect_local, manifest(), JUNIT, want(LOCAL_VERIFIER).model_copy(update={"check_name": 7}))


@pytest.mark.parametrize("cases, counts, outcome", [
    ("<testcase name='a'/><testcase name='b'><failure/></testcase>", {"failures": 1}, EvidenceOutcome.FAILED),
    ("<testcase name='a'><error/></testcase><testcase name='b'><failure/></testcase>", {"failures": 1, "errors": 1}, EvidenceOutcome.ERROR),
    ("<testcase name='a'/><testcase name='b'><skipped/></testcase>", {"skipped": 1}, EvidenceOutcome.SKIPPED),
    ("<testcase name='a'><skipped/></testcase>", {"skipped": 1}, EvidenceOutcome.SKIPPED),
    ("", {}, EvidenceOutcome.NOT_RUN),
    ("<testcase name='a'/>", {}, EvidenceOutcome.PASSED),
])
def test_junit_outcome_is_exact(cases: str, counts: dict[str, int], outcome: EvidenceOutcome) -> None:
    report = junit(cases, **counts)
    assert junit_outcome(report) is outcome
    record = collect_local(manifest(report), report, want(LOCAL_VERIFIER))
    assert record.outcome is outcome and satisfied(record) is (outcome is EvidenceOutcome.PASSED)


@pytest.mark.parametrize("report", [
    b"", b"not xml", b"<testsuite tests='1'", b"<report/>", b"<testsuites/>", "<testsuite/>".encode("utf-16"),
    b"<testsuite tests='1' failures='0' errors='0' skipped='0'><testcase/></testsuite>\xff",
    junit("<testcase name='a'/>", failures=1),  # 합계는 실패를 말하는데 실패한 케이스가 없다
    junit("<testcase name='a'><failure/></testcase>"),
    junit("<testcase name='a'/>", tests=2),
    junit("<testcase name='a'><skipped/></testcase>", skipped=0),
    junit("<testcase name='a'/>", errors=-1),
    b"<testsuite tests='1' failures='0' skipped='0'><testcase/></testsuite>",
    b"<testsuite tests='1.0' failures='0' errors='0' skipped='0'><testcase/></testsuite>",
    b"<testsuites><testsuite tests='1' failures='0' errors='0' skipped='0'><testsuite tests='1' failures='1' errors='0' skipped='0'><testcase><failure/></testcase></testsuite><testcase/></testsuite></testsuites>",
    b"<testsuites><testcase/><testsuite tests='0' failures='0' errors='0' skipped='0'/></testsuites>",
    b"<!DOCTYPE x [<!ENTITY a 'aaaa'>]><testsuite tests='1' failures='0' errors='0' skipped='0'><testcase name='&a;'/></testsuite>",
])
def test_junit_that_cannot_be_trusted_is_refused(report: bytes) -> None:
    refused("junit_invalid", junit_outcome, report)


# 번들, 입력 읽기, CLI


def test_bundle_is_deterministic_and_does_not_pass_on_any_non_pass() -> None:
    passed = collect_check_run(check_run(), artifact(), want())
    failed = collect_workflow_run(workflow_run(conclusion="failure"), artifact(), want())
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


def run_cli(tmp_path: Path, files: dict[str, Any], *flags: str) -> subprocess.CompletedProcess[str]:
    for name, content in files.items():
        (tmp_path / name).write_bytes(content if isinstance(content, bytes) else json.dumps(content).encode())
    argv = [part if part.startswith("--") else str(tmp_path / part) for part in flags]
    return subprocess.run([sys.executable, str(CLI), *argv], capture_output=True, text=True, timeout=60, check=False)


def test_cli_prints_a_bundle_and_exits_1_on_any_violation(tmp_path: Path) -> None:
    request = want(artifact_digest=ARTIFACT).model_dump(mode="json")
    files = {"request.json": request, "check.json": check_run(), "run.json": workflow_run(), "artifact.json": artifact()}
    ci = ("--request", "request.json", "--artifact", "artifact.json")

    done = run_cli(tmp_path, files, *ci, "--check-run", "check.json")
    assert done.returncode == 0, done.stderr
    bundle = json.loads(done.stdout)
    expected = collect_check_run(check_run(), artifact(), want())
    assert bundle == evidence_bundle([expected]) and bundle["passed"] is True
    assert run_cli(tmp_path, {}, *ci, "--workflow-run", "run.json").returncode == 0

    forged = run_cli(tmp_path, {"check.json": check_run(url="https://evil.example/repos/shaul1991/knowgate/check-runs/501")}, *ci, "--check-run", "check.json")
    assert (forged.returncode, forged.stdout) == (1, "") and json.loads(forged.stderr)["error"] == "url_untrusted"
    failed = run_cli(tmp_path, {"check.json": check_run(conclusion="failure")}, *ci, "--check-run", "check.json")
    assert failed.returncode == 1 and json.loads(failed.stdout)["records"][0]["outcome"] == "failed"
    pending = run_cli(tmp_path, {"run.json": workflow_run(status="in_progress", conclusion=None)}, *ci, "--workflow-run", "run.json")
    assert (pending.returncode, pending.stdout) == (1, "") and json.loads(pending.stderr)["error"] == "check_not_completed"
    for broken in ({"check.json": b'{"id": 501, "id": 501}'}, {"request.json": {"check_name": "pytest"}}, {"request.json": request | {"extra": 1}}):
        bad = run_cli(tmp_path, files | broken, *ci, "--check-run", "check.json")
        assert (bad.returncode, bad.stdout) == (1, "") and json.loads(bad.stderr)["error"], broken
    missing = run_cli(tmp_path, files, *ci, "--check-run", "absent.json")
    assert (missing.returncode, missing.stdout) == (1, "") and json.loads(missing.stderr)["error"] == "input_unreadable"

    local = {"request.json": want(LOCAL_VERIFIER).model_dump(mode="json"), "manifest.json": manifest(), "junit.xml": JUNIT}
    done = run_cli(tmp_path, local, "--request", "request.json", "--manifest", "manifest.json", "--junit", "junit.xml")
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["records"][0]["source"] == "trusted_isolated_verifier"
    tampered = run_cli(tmp_path, {"junit.xml": JUNIT + b" "}, "--request", "request.json", "--manifest", "manifest.json", "--junit", "junit.xml")
    assert tampered.returncode == 1 and json.loads(tampered.stderr)["error"] == "artifact_digest_mismatch"
    for flags in (("--request", "request.json"), ("--request", "request.json", "--check-run", "check.json"),
                  ("--request", "request.json", "--manifest", "manifest.json", "--junit", "junit.xml", "--artifact", "artifact.json"),
                  ("--request", "request.json", "--check-run", "check.json", "--workflow-run", "run.json", "--artifact", "artifact.json")):
        usage = run_cli(tmp_path, {}, *flags)
        assert (usage.returncode, usage.stdout) == (2, ""), flags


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

    passed = collect_check_run(check_run(), artifact(), want(binding=current))
    row = store_evidence(store, passed)
    assert (row["repo"], row["base_sha"], row["head_sha"]) == (REPO, BASE, HEAD)
    assert (row["verifier"], row["run_id"], row["source"], row["result"]) == (GITHUB_VERIFIER, "gha-check-run-501", "trusted_ci", "pass")
    assert (row["artifact_digest"], row["contract_digest"], row["lease_id"]) == (ARTIFACT, BINDING.contract_digest, node["lease_id"])
    assert store_evidence(store, passed) == row  # 같은 증거는 한 줄이다

    report = junit("<testcase name='a'><failure/></testcase>", failures=1)
    failed = collect_local(manifest(report), report, want(LOCAL_VERIFIER, binding=current))
    assert store_evidence(store, failed)["result"] == "fail"
    errored = collect_workflow_run(workflow_run(conclusion="timed_out"), artifact(), want(binding=current))
    assert store_evidence(store, errored)["result"] == "error"
    assert [(r["source"], r["result"]) for r in store.list_evidence(tenant, "HUB-12", "2D")] == [
        ("trusted_ci", "pass"), ("trusted_isolated_verifier", "fail"), ("trusted_ci", "error"),
    ]

    # 원장에 적을 수 없는 결과와 맥락이 다른 증거는 통과로도 실패로도 바꾸지 않고 거부한다
    for conclusion in ("skipped", "cancelled"):
        refused("outcome_not_storable", store_evidence, store, collect_check_run(check_run(conclusion=conclusion), artifact(), want(binding=current)))
    refused("repo_mismatch", store_evidence, store, passed.model_copy(update={"binding": passed.binding.model_copy(update={"repo": FORK})}))
    refused("node_unknown", store_evidence, store, passed.model_copy(update={"binding": passed.binding.model_copy(update={"node_id": "2X"})}))
    refused("source_untrusted", store_evidence, store, passed.model_copy(update={"source": EvidenceSource.CALLER_ASSERTED}))
    refused("artifact_digest_invalid", store_evidence, store, passed.model_copy(update={"artifact_digest": "c" * 64}))
    refused("binding_invalid", store_evidence, store, passed.model_copy(update={"binding": passed.binding.model_copy(update={"lease_id": "lease-2"})}))
    refused("record_invalid", store_evidence, store, passed.model_copy(update={"outcome": "passed"}))
    refused("record_invalid", store_evidence, store, passed.model_dump())
    assert len(store.list_evidence(tenant, "HUB-12", "2D")) == 3
