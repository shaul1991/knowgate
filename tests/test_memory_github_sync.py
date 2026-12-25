"""save_memory must not overwrite GitHub edits, and must hold commits the classifier could not judge.

GitHub is an in-process fake of the Contents API; nothing here reaches the network.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Callable
from typing import Any
from uuid import UUID

import httpx
import pytest

import knowgate.services.memory_writer as mw
from knowgate import cli
from knowgate.adapters.ai.deterministic import DeterministicEmbeddingAdapter
from knowgate.adapters.ai.jev_client import JevAnswer, JevDecisionResult, JevSystemOneClient
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
from knowgate.config import Settings
from knowgate.domain.models import DocumentCreateRequest, DocumentRecord, DocumentStatus, KnowledgeTier, Principal
from knowgate.services.jev_classifier import KnowGateJevClassifier
from knowgate.services.knowledge_service import KnowledgeService
from knowgate.services.memory_writer import GitHubContentsMemorySink, PersonalMemoryWriter, SaveMemoryInput

OWNER = Principal(user_id="owner_demo", roles=["owner"], tenant_id="personal", workspace_id="main")
PATH = "mcp/ssot/note.md"


class FakeGitHub:
    def __init__(self) -> None:
        self.files: dict[str, str] = {}
        self.commits: list[str] = []
        self.fail_reads = False
        self.fail_writes = False
        self.before_put: Callable[[], None] | None = None
        self.after_get: Callable[[], None] | None = None

    @staticmethod
    def sha(text: str) -> str:
        return hashlib.sha1(text.encode()).hexdigest()

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.split("/contents/", 1)[1]
        if request.method == "GET":
            if self.fail_reads:
                return httpx.Response(503)
            if path not in self.files:
                return httpx.Response(404)
            text = self.files[path]
            if self.after_get is not None:
                hook, self.after_get = self.after_get, None
                hook()
            encoded = base64.encodebytes(text.encode()).decode()
            return httpx.Response(200, json={"sha": self.sha(text), "encoding": "base64", "content": encoded})
        if self.before_put is not None:
            hook, self.before_put = self.before_put, None
            hook()
        if self.fail_writes:
            return httpx.Response(503)
        payload = json.loads(request.content)
        if path in self.files and "sha" not in payload:
            return httpx.Response(422)
        if payload.get("sha") != (self.sha(self.files[path]) if path in self.files else None):
            return httpx.Response(409)
        self.files[path] = base64.b64decode(payload["content"]).decode()
        self.commits.append(payload["message"])
        return httpx.Response(200, json={"content": {"html_url": f"https://github.com/example-org/k/blob/main/{path}"}})


class StubJev(JevSystemOneClient):
    def __init__(self) -> None:
        super().__init__(api_key="stub-key")
        self.result: JevDecisionResult | None = self.verdict("safe")

    @staticmethod
    def verdict(sensitivity: str | None) -> JevDecisionResult:
        answers = {
            "workspace": JevAnswer(choice="main", confidence=0.95),
            "memory_type": JevAnswer(choice="ssot", confidence=0.95),
        }
        if sensitivity:
            answers["sensitivity"] = JevAnswer(choice=sensitivity, confidence=0.95)
        return JevDecisionResult(ok=True, answers=answers)

    def decide(self, state: str, questions: dict[str, Any]) -> JevDecisionResult:
        if self.result is None:
            raise RuntimeError("classifier crashed")
        return self.result


def make_service(repo: Any) -> KnowledgeService:
    return KnowledgeService(
        repo=repo,
        connector=MarkdownFileConnector(),
        embedder=DeterministicEmbeddingAdapter(),
        freshness=GitHashFreshnessAdapter(),
    )


class Env:
    def __init__(self, repo: Any, github: FakeGitHub) -> None:
        self.github = github
        self.jev = StubJev()
        self.svc = make_service(repo)
        self.writer = PersonalMemoryWriter(
            self.svc,
            jev_classifier=KnowGateJevClassifier(self.jev, profile="personal"),
            allowed_tenant="personal",
            allowed_workspaces=["main"],
            sink=GitHubContentsMemorySink("fake-token", {"main": "example-org/k"}),
        )

    def save(self, content: str, mode: str = "upsert", **kwargs: Any) -> dict[str, Any]:
        return self.writer.save_memory(
            OWNER,
            SaveMemoryInput(
                title="노트", content=content, workspace_id="main", memory_type="ssot", memory_key="note", mode=mode, **kwargs
            ),
        )

    def docs(self) -> list[DocumentRecord]:
        return self.svc.list_documents("personal", "main")

    def body(self) -> str:
        active = [d for d in self.docs() if d.status == DocumentStatus.ACTIVE]
        assert len(active) == 1
        return active[0].raw_content or ""

    def edit(self, old: str, new: str) -> None:
        assert old in self.github.files[PATH]
        self.github.files[PATH] = self.github.files[PATH].replace(old, new)


@pytest.fixture
def github(monkeypatch: pytest.MonkeyPatch) -> FakeGitHub:
    fake = FakeGitHub()
    real_client = httpx.Client
    monkeypatch.setattr(
        mw.httpx, "Client", lambda **kwargs: real_client(transport=httpx.MockTransport(fake.handle), **kwargs)
    )
    return fake


@pytest.fixture
def env(github: FakeGitHub) -> Env:
    return Env(InMemoryKnowledgeRepository(), github)


def check_conflict_writes_nothing_and_can_be_accepted(env: Env) -> None:
    assert env.save("첫 본문")["github_synced"] is True
    env.edit("첫 본문", "GitHub에서 고친 본문")
    edited, documents = env.github.files[PATH], len(env.docs())

    for mode in ("upsert", "append"):
        refused = env.save("새 내용", mode=mode)
        assert refused["saved"] is False and refused["conflict"] == "github_changed"
        assert refused["retry_with"]["accept_github_sha"] == refused["github_sha"] == FakeGitHub.sha(edited)
    assert (len(env.github.commits), env.github.files[PATH]) == (1, edited)
    assert (len(env.docs()), env.body()) == (documents, "첫 본문")

    stale = env.save("새 내용", mode="append", accept_github_sha="0" * 40)
    assert stale["saved"] is False and len(env.github.commits) == 1

    accepted = env.save("새 내용", mode="append", accept_github_sha=refused["github_sha"])
    assert accepted["saved"] is accepted["github_synced"] is True
    for text in (env.body(), env.github.files[PATH]):
        assert "GitHub에서 고친 본문" in text and "새 내용" in text


def check_classifier_failure_holds_commits_until_reviewed(env: Env) -> None:
    env.save("첫 본문")
    env.jev.result = JevDecisionResult(ok=False, reason="request_error")
    held = env.save("판정 못 받은 내용", mode="append")
    assert held["saved"] is True and held["github_synced"] is False
    assert held["github_deferred"]["reason"] == "classifier_failed"

    # 분류기가 돌아와도 앞의 판정받지 못한 내용이 남은 글은 계속 미룬다
    env.jev.result = StubJev.verdict("safe")
    still = env.save("안전한 내용", mode="append")
    assert still["github_deferred"]["reason"] == "classifier_failed"
    assert len(env.github.commits) == 1 and "판정 못 받은 내용" in env.body()

    [listed] = env.writer.publish_deferred("personal", apply=True)
    assert listed["result"] == "needs_review" and listed["content"] is None and len(env.github.commits) == 1
    ids = {next(d.id for d in env.docs() if d.status == DocumentStatus.ACTIVE)}
    [preview] = env.writer.publish_deferred("personal", document_ids=ids)
    assert preview["result"] == "ready" and "판정 못 받은 내용" in preview["content"] and len(env.github.commits) == 1
    [done] = env.writer.publish_deferred("personal", document_ids=ids, apply=True)
    assert done["result"] == "published" and len(env.github.commits) == 2
    assert "판정 못 받은 내용" in env.github.files[PATH]
    assert env.writer.publish_deferred("personal") == []
    assert env.save("다음 내용", mode="append")["github_synced"] is True


def test_conflict_writes_nothing_and_can_be_accepted(env: Env) -> None:
    check_conflict_writes_nothing_and_can_be_accepted(env)


def test_classifier_failure_holds_commits_until_reviewed(env: Env) -> None:
    check_classifier_failure_holds_commits_until_reviewed(env)


def test_line_ending_differences_are_not_a_conflict(env: Env) -> None:
    env.save("첫 줄\r\n둘째 줄")
    env.github.files[PATH] = "\ufeff" + env.github.files[PATH].replace("\r\n", "\n").replace("\n", "\r\n") + "\r\n\r\n"
    assert env.save("셋째 줄", mode="append")["github_synced"] is True


def test_file_unknown_to_the_database_is_a_conflict(env: Env) -> None:
    env.github.files[PATH] = "# 직접 만든 글\n"
    refused = env.save("새 내용")
    assert refused["saved"] is False and env.docs() == [] and env.github.commits == []
    assert env.save("새 내용", accept_github_sha=refused["github_sha"])["github_synced"] is True


def test_secret_in_an_accepted_github_body_is_not_stored(env: Env) -> None:
    env.save("첫 본문")
    env.edit("첫 본문", "sk-" + "1234567890abcdef1234567890")
    sha = env.save("새 내용", mode="append")["github_sha"]
    with pytest.raises(ValueError, match="secret"):
        env.save("새 내용", mode="append", accept_github_sha=sha)
    assert env.body() == "첫 본문" and len(env.github.commits) == 1


@pytest.mark.parametrize("failure", ["fail_reads", "fail_writes"])
def test_github_outage_keeps_the_database_copy_without_a_later_false_conflict(env: Env, failure: str) -> None:
    env.save("첫 본문")
    setattr(env.github, failure, True)
    for text in ("둘째", "셋째"):
        result = env.save(text, mode="append")
        assert result["saved"] is True and result["github_synced"] is False
        assert result["github_deferred"]["reason"] == {
            "fail_reads": "github_check_failed", "fail_writes": "github_write_failed"
        }[failure]
    setattr(env.github, failure, False)
    assert len(env.github.commits) == 1
    assert env.save("넷째", mode="append")["github_synced"] is True
    assert all(t in env.github.files[PATH] for t in ("첫 본문", "둘째", "셋째", "넷째"))


def test_edit_during_an_outage_is_still_a_conflict(env: Env) -> None:
    env.save("첫 본문")
    env.github.fail_writes = True
    env.save("둘째", mode="append")
    env.github.fail_writes = False
    env.edit("첫 본문", "고친 본문")
    refused = env.save("셋째", mode="append")
    assert refused["saved"] is False and "missing on GitHub" in refused["next_step"]
    [listed] = env.writer.publish_deferred("personal", apply=True)
    assert listed["result"] == "github_changed" and len(env.github.commits) == 1


def test_edit_between_check_and_commit_is_not_overwritten(env: Env) -> None:
    env.save("첫 본문")
    env.github.before_put = lambda: env.edit("첫 본문", "그 사이 고친 본문")
    result = env.save("둘째")
    assert result["saved"] is True and result["github_deferred"]["reason"] == "github_changed"
    assert "그 사이 고친 본문" in env.github.files[PATH] and len(env.github.commits) == 1


def test_overlapping_saves_keep_the_newest_version(env: Env) -> None:
    env.save("첫 본문")
    env.github.before_put = lambda: env.save("나중 저장")
    older = env.save("먼저 저장")
    assert older["github_synced"] is False
    assert env.body() == "나중 저장" and "나중 저장" in env.github.files[PATH]
    assert env.save("다음 저장")["github_synced"] is True


@pytest.mark.parametrize(
    ("result", "synced"),
    [
        (None, False),
        (JevDecisionResult(ok=False, reason="invalid_response"), False),
        (StubJev.verdict(None), False),
        (JevDecisionResult(ok=False, reason="no_api_key"), True),
    ],
)
def test_commit_waits_only_when_a_configured_classifier_gave_no_verdict(
    env: Env, result: JevDecisionResult | None, synced: bool
) -> None:
    env.jev.result = result
    saved = env.save("본문")
    assert saved["saved"] is True and saved["github_synced"] is synced
    assert len(env.github.commits) == int(synced)


def test_save_that_finishes_after_the_first_check_is_not_a_conflict(env: Env) -> None:
    env.save("첫 본문")
    env.github.after_get = lambda: env.save("다른 저장", mode="append")
    assert env.save("이 저장", mode="append")["github_synced"] is True
    assert all(text in env.github.files[PATH] for text in ("첫 본문", "다른 저장", "이 저장"))


def test_body_restored_by_folder_sync_counts_as_the_last_saved_version(env: Env) -> None:
    env.github.files[PATH] = "---\ntitle: 노트\n---\n\n복구한 본문\n"
    env.svc.ingest_document(
        DocumentCreateRequest(
            tenant_id="personal", workspace_id="main", title="노트", tier=KnowledgeTier.PERSONAL, owner_id=OWNER.user_id,
            source_type="local_sync", source_filename=PATH, content="복구한 본문",
        )
    )
    assert env.save("새 내용", mode="append")["github_synced"] is True
    assert "복구한 본문" in env.github.files[PATH]


def test_verifying_a_document_does_not_release_a_held_note(env: Env) -> None:
    env.jev.result = None
    held = env.save("판정 못 받은 내용")
    env.svc.verify_document(UUID(held["document_id"]), "abc1234")
    env.jev.result = StubJev.verdict("safe")
    assert env.save("안전한 내용", mode="append")["github_deferred"]["reason"] == "classifier_failed"
    assert env.github.commits == []


def test_multiline_title_does_not_break_the_comparison(env: Env) -> None:
    for text in ("첫 본문", "둘째 본문"):
        params = SaveMemoryInput(title="a\n---\nb", content=text, workspace_id="main", memory_type="ssot", memory_key="note")
        assert env.writer.save_memory(OWNER, params)["github_synced"] is True


def test_cli_previews_by_default_and_commits_only_with_apply(
    env: Env, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    env.github.fail_writes = True
    env.save("미룬 본문")
    env.github.fail_writes = False
    monkeypatch.setattr(cli, "_build_services", lambda cfg: (env.svc, None))
    cfg = Settings(
        _env_file=None,
        knowgate_default_tenant="personal",
        knowgate_memory_github_token="fake-token",
        knowgate_memory_github_repos='{"main": "example-org/k"}',
    )
    assert cli.main(["memory-publish"], cfg) == 0
    assert "DRY-RUN" in capsys.readouterr().out and env.github.commits == []
    assert cli.main(["memory-publish", "--apply", "--json"], cfg) == 0
    assert json.loads(capsys.readouterr().out)["documents"][0]["result"] == "published"
    assert len(env.github.commits) == 1 and "미룬 본문" in env.github.files[PATH]
    assert cli.main(["memory-publish"], Settings(_env_file=None)) == 2
