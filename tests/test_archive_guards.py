"""대량 보관 방지, 형식 오류 파일의 이전본 유지, 영구 삭제 조건, 보관본 묶음 되살리기."""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from knowgate.adapters.ai.deterministic import DeterministicEmbeddingAdapter
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.cli import main as cli_main
from knowgate.config import Settings
from knowgate.domain.models import DocumentPatchRequest, DocumentStatus
from knowgate.services.folder_sync import (
    EmptySyncFolderError,
    FolderSyncReport,
    restore_archived_folder,
    sync_markdown_folder,
)
from knowgate.services.knowledge_service import KnowledgeService

EPOCH = datetime(2000, 1, 1, tzinfo=timezone.utc)
FAR = datetime(2100, 1, 1, tzinfo=timezone.utc)
PEM = "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n"


@pytest.fixture
def svc() -> KnowledgeService:
    return KnowledgeService(
        repo=InMemoryKnowledgeRepository(),
        connector=MarkdownFileConnector(),
        embedder=DeterministicEmbeddingAdapter(),
        freshness=GitHashFreshnessAdapter(),
    )


@pytest.fixture
def cfg(svc: KnowledgeService, monkeypatch: pytest.MonkeyPatch) -> Settings:
    monkeypatch.setattr("knowgate.cli._build_services", lambda _cfg: (svc, None))
    return Settings(
        _env_file=None,
        knowgate_storage_backend="memory",
        knowgate_embed_provider="deterministic",
        knowgate_chat_provider="deterministic",
        knowgate_default_tenant="default",
        knowgate_default_workspace="eng-ops",
    )


def _vault(root: Path, count: int) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for i in range(count):
        (root / f"n{i:03}.md").write_text(f"# 노트 {i}\n본문 {i}\n", encoding="utf-8")
    return root


def _sync(svc: KnowledgeService, vault: Path, **kwargs: Any) -> FolderSyncReport:
    return sync_markdown_folder(svc, vault, prune=True, **kwargs)


def _active(svc: KnowledgeService) -> set[str]:
    return {d.source_filename for d in svc.list_documents() if d.status == DocumentStatus.ACTIVE}


# --- 대량 보관 방지 ---------------------------------------------------------


@pytest.mark.parametrize("dry_run", [False, True])
def test_empty_folder_stops_before_archiving(svc: KnowledgeService, tmp_path: Path, dry_run: bool) -> None:
    vault = _vault(tmp_path / "v", 2)
    _sync(svc, vault)
    for p in vault.iterdir():
        p.unlink()
    with pytest.raises(EmptySyncFolderError):
        _sync(svc, vault, dry_run=dry_run)
    assert len(_active(svc)) == 2
    assert _sync(svc, vault, allow_mass_archive=True).archived == 2


def test_empty_folder_without_previous_documents_is_fine(svc: KnowledgeService, tmp_path: Path) -> None:
    assert _sync(svc, _vault(tmp_path / "v", 0)).problems == []


@pytest.mark.parametrize(
    ("total", "removed", "blocked"),
    [(12, 10, False), (55, 11, False), (54, 11, True), (12, 11, True)],
)
def test_mass_archive_needs_both_thresholds(
    svc: KnowledgeService, tmp_path: Path, total: int, removed: int, blocked: bool
) -> None:
    vault = _vault(tmp_path / "v", total)
    _sync(svc, vault)
    for i in range(removed):
        (vault / f"n{i:03}.md").unlink()
    (vault / "new.md").write_text("# 새 글\n본문\n", encoding="utf-8")

    rep = _sync(svc, vault)
    assert rep.created == 1  # 보관만 건너뛰고 나머지는 반영한다
    assert (rep.archived, rep.archive_blocked) == ((0, removed) if blocked else (removed, 0))
    assert bool(rep.problems) is blocked
    if blocked:
        assert _sync(svc, vault, allow_mass_archive=True).archived == removed
        assert _sync(svc, vault).problems == []


def test_explicitly_excluded_files_are_archived_even_when_guard_blocks(svc: KnowledgeService, tmp_path: Path) -> None:
    vault = _vault(tmp_path / "v", 20)
    _sync(svc, vault)
    outside = tmp_path / "outside.md"
    outside.write_text("# 밖\n본문\n", encoding="utf-8")
    (vault / "n000.md").write_text(f"# 키\n{PEM}", encoding="utf-8")
    (vault / "n001.md").write_text("---\nknowgate_ignore: true\n---\n본문\n", encoding="utf-8")
    (vault / "n002.md").unlink()
    (vault / "n002.md").symlink_to(outside)
    (vault / "n003.md").write_text("---\nstatus: archived\n---\n본문\n", encoding="utf-8")
    for i in range(4, 16):
        (vault / f"n{i:03}.md").unlink()

    rep = _sync(svc, vault)
    assert (rep.archived, rep.archive_blocked) == (4, 12)
    assert _active(svc) == {f"n{i:03}.md" for i in range(4, 20)}


# --- 형식 오류와 읽기 실패 --------------------------------------------------


@pytest.mark.parametrize(
    "broken",
    [
        "---\ntags: [unclosed\n---\n본문\n",
        "---\ndate: 2026-13-45\n---\n본문\n",
        "---\ntitle: 끝이 없음\n본문\n",
        "---\na: !!bool maybe\n---\n본문\n",
        "---\na: !!timestamp abc\n---\n본문\n",
        "---\na: !!int ''\n---\n본문\n",
        "---\ntitle: \"\\ud83d\\ude00 hi\"\n---\n본문\n",
        "---\na: " + "[" * 3000 + "]" * 3000 + "\n---\n본문\n",
        "# 제목\n본문\x00\n",
        "---\nscope_labels: 문자열\n---\n본문\n",
    ],
)
def test_broken_frontmatter_keeps_previous_version(svc: KnowledgeService, tmp_path: Path, broken: str) -> None:
    vault = _vault(tmp_path / "v", 2)
    _sync(svc, vault)
    (vault / "n000.md").write_text(broken, encoding="utf-8")
    (vault / "never-indexed.md").write_text(broken, encoding="utf-8")

    rep = _sync(svc, vault)
    assert rep.archived == 0
    assert rep.skipped == 2
    assert len(rep.problems) == 1 and rep.problems[0].startswith("n000.md: ")
    assert _active(svc) == {"n000.md", "n001.md"}


def test_broken_pdf_keeps_previous_version(
    svc: KnowledgeService, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    import knowgate.adapters.connectors.pdf_parser as pdf

    vault = _vault(tmp_path / "v", 1)
    (vault / "a.pdf").write_bytes(b"%PDF-fake")
    monkeypatch.setattr(pdf, "extract_pdf_to_markdown", lambda _raw: SimpleNamespace(markdown="# PDF\n본문\n"))
    _sync(svc, vault, include_pdf=True)
    monkeypatch.undo()
    rep = _sync(svc, vault, include_pdf=True)
    assert rep.problems and "a.pdf" in rep.problems[0]
    assert "a.pdf" in _active(svc)


@pytest.mark.skipif(os.geteuid() == 0, reason="root는 권한과 상관없이 읽는다")
def test_unreadable_file_and_directory_keep_previous_versions(svc: KnowledgeService, tmp_path: Path) -> None:
    vault = _vault(tmp_path / "v", 2)
    sub = _vault(vault / "sub", 2)
    _sync(svc, vault)
    before = _active(svc)
    (vault / "n000.md").chmod(0)
    sub.chmod(0)
    try:
        rep = _sync(svc, vault)
        assert rep.archived == 0
        assert {p.split(":")[0] for p in rep.problems} == {"sub/", "n000.md"}
        assert _active(svc) == before
    finally:
        sub.chmod(0o755)
        (vault / "n000.md").chmod(0o644)


@pytest.mark.skipif(os.geteuid() == 0, reason="root는 권한과 상관없이 읽는다")
@pytest.mark.parametrize("target", ["new.md", "new-dir"])
def test_cli_reports_unreadable_new_entries_and_syncs_the_rest(
    cfg: Settings, svc: KnowledgeService, tmp_path: Path, capsys: pytest.CaptureFixture[str], target: str
) -> None:
    vault = _vault(tmp_path / "v", 2)
    path = vault / target
    if target == "new-dir":
        _vault(path, 1)
    else:
        path.write_text("# 새 글\n본문\n", encoding="utf-8")
    mode = path.stat().st_mode
    path.chmod(0)
    try:
        assert cli_main(["sync", str(vault), "--prune", "--json"], settings=cfg) == 1
        captured = capsys.readouterr()
        assert target in captured.err
        out = json.loads(captured.out)
        assert (out["created"], len(out["problems"])) == (2, 1)
        assert _active(svc) == {"n000.md", "n001.md"}
    finally:
        path.chmod(mode)
    assert cli_main(["sync", str(vault), "--prune"], settings=cfg) == 0
    assert len(_active(svc)) == 3


@pytest.mark.skipif(os.geteuid() == 0, reason="root는 권한과 상관없이 읽는다")
def test_unreadable_new_pdf_is_a_problem_but_broken_new_pdf_is_not(svc: KnowledgeService, tmp_path: Path) -> None:
    vault = _vault(tmp_path / "v", 1)
    (vault / "broken.pdf").write_bytes(b"not a pdf")
    locked = vault / "locked.pdf"
    locked.write_bytes(b"%PDF-fake")
    locked.chmod(0)
    try:
        rep = _sync(svc, vault, include_pdf=True)
    finally:
        locked.chmod(0o644)
    assert len(rep.problems) == 1 and rep.problems[0].startswith("locked.pdf: ")
    assert {f.path: f.action for f in rep.files if f.path.endswith(".pdf")} == {
        "broken.pdf": "skipped_invalid_pdf",
        "locked.pdf": "skipped_unreadable",
    }


def test_cli_lists_malformed_new_file_by_name_with_exit_0(
    cfg: Settings, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    vault = _vault(tmp_path / "v", 1)
    (vault / "bad-header.md").write_text("---\ntags: [unclosed\n---\n본문\n", encoding="utf-8")
    assert cli_main(["sync", str(vault), "--prune"], settings=cfg) == 0
    captured = capsys.readouterr()
    assert "[skipped_invalid_frontmatter] bad-header.md" in captured.out and captured.err == ""


# --- CLI: 종료 코드와 여러 폴더 ---------------------------------------------


def test_cli_sync_continues_after_a_failed_folder(
    cfg: Settings, svc: KnowledgeService, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    a, b, c = (_vault(tmp_path / name, 1) for name in "abc")
    assert cli_main(["sync", str(a), "--prune"], settings=cfg) == 0
    (a / "n000.md").unlink()
    capsys.readouterr()

    assert cli_main(["sync", str(a), str(tmp_path / "missing"), str(b), str(c), "--prune", "--json"], settings=cfg) == 2
    captured = capsys.readouterr()
    assert [Path(r["root_dir"]).name for r in json.loads(captured.out)] == ["b", "c"]
    assert captured.err.count("ERROR: ") == 2


def test_cli_sync_continues_after_unexpected_error(
    cfg: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    a, b = (_vault(tmp_path / name, 1) for name in "ab")

    def _flaky(svc: KnowledgeService, root: str, **kwargs: Any) -> FolderSyncReport:
        if root == str(a):
            raise KeyError("boom")
        return sync_markdown_folder(svc, root, **kwargs)

    monkeypatch.setattr("knowgate.cli.sync_markdown_folder", _flaky)
    assert cli_main(["sync", str(a), str(b)], settings=cfg) == 2
    captured = capsys.readouterr()
    assert "KeyError" in captured.err and "created=1" in captured.out


def test_cli_sync_reports_kept_file_name_with_exit_1(
    cfg: Settings, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    vault = _vault(tmp_path / "v", 1)
    assert cli_main(["sync", str(vault), "--prune"], settings=cfg) == 0
    (vault / "n000.md").write_text("---\nbroken: [\n---\n본문\n", encoding="utf-8")
    capsys.readouterr()
    assert cli_main(["sync", str(vault), "--prune", "--json"], settings=cfg) == 1
    captured = capsys.readouterr()
    assert "n000.md" in captured.err
    assert json.loads(captured.out)["archived"] == 0


@pytest.mark.parametrize("extra", ["status: archived", "scope_labels: 문자열"])
def test_cli_sync_json_survives_unencodable_title(
    cfg: Settings, tmp_path: Path, capsys: pytest.CaptureFixture[str], extra: str
) -> None:
    vault = _vault(tmp_path / "v", 0)
    (vault / "a.md").write_text(f'---\ntitle: "\\ud83d\\ude00 hi"\n{extra}\n---\n본문\n', encoding="utf-8")
    assert cli_main(["sync", str(vault), "--json"], settings=cfg) == 0
    assert json.loads(capsys.readouterr().out)["files"][0]["title"].endswith(" hi")


# --- 영구 삭제 --------------------------------------------------------------


@pytest.mark.parametrize(
    ("options", "code"),
    [
        ([], 2),
        (["--yes"], 2),
        (["--all-ages"], 2),
        (["--older-than-days", "0"], 2),
        (["--older-than-days", "3", "--all-ages", "--yes"], 2),
        (["--dry-run"], 0),
        (["--older-than-days", "0", "--dry-run"], 0),
        (["--older-than-days", "3"], 0),
    ],
)
def test_purge_without_period_deletes_nothing(
    cfg: Settings, svc: KnowledgeService, tmp_path: Path, options: list[str], code: int
) -> None:
    vault = _vault(tmp_path / "v", 1)
    _sync(svc, vault)
    (vault / "n000.md").unlink()
    _sync(svc, vault, allow_mass_archive=True)
    assert cli_main(["purge-archived", *options], settings=cfg) == code
    assert len(svc.list_documents()) == 1


def test_purge_all_ages_needs_both_options(cfg: Settings, svc: KnowledgeService, tmp_path: Path) -> None:
    vault = _vault(tmp_path / "v", 1)
    _sync(svc, vault)
    (vault / "n000.md").unlink()
    _sync(svc, vault, allow_mass_archive=True)
    assert cli_main(["purge-archived", "--all-ages", "--yes"], settings=cfg) == 0
    assert svc.list_documents() == []


def test_rule_check_never_answers_on_or_off_when_lookup_breaks(
    monkeypatch: pytest.MonkeyPatch, cfg: Settings, capsys: pytest.CaptureFixture[str]
) -> None:
    class _BrokenRepo(PostgresKnowledgeRepository):
        def __init__(self) -> None:
            pass

        def open(self) -> None:
            pass

        def close(self) -> None:
            pass

        def _connect(self) -> Any:
            raise KeyError("예상하지 못한 오류")

    broken = KnowledgeService(_BrokenRepo(), MarkdownFileConnector(), DeterministicEmbeddingAdapter(), GitHashFreshnessAdapter())
    monkeypatch.setattr("knowgate.cli._build_services", lambda _cfg: (broken, None))
    assert cli_main(["rule-check", "ops-archive-purge"], settings=cfg) == 2
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("kind", ["not-utf8", "unreadable", "unknown-home"])
def test_unusable_env_file_exits_2(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str], kind: str
) -> None:
    env = tmp_path / "broken.env"
    env.write_bytes(b"KNOWGATE_DEFAULT_USER=\xff\xfe\n")
    if kind == "unreadable":
        if os.geteuid() == 0:
            pytest.skip("root는 권한과 상관없이 읽는다")
        env.chmod(0)
    path = "~kg-no-such-user/x.env" if kind == "unknown-home" else str(env)
    monkeypatch.setenv("KNOWGATE_ENV_FILE", path)
    assert cli_main(["rule-check", "ops-archive-purge"]) == 2
    assert capsys.readouterr().err.startswith("ERROR: ")


def test_invalid_settings_exit_2_without_leaking_values(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("KNOWGATE_ENV_FILE", raising=False)
    monkeypatch.setenv("KNOWGATE_DB_POOL_MAX", "not-a-number-secret")
    assert cli_main(["rule-check", "ops-archive-purge"]) == 2
    err = capsys.readouterr().err.lower()
    assert "knowgate_db_pool_max" in err and "not-a-number-secret" not in err


# --- 묶음 되살리기 ----------------------------------------------------------


def _set_archived_at(svc: KnowledgeService, path: str, when: datetime, *, title: str | None = None) -> None:
    repo = svc.repo
    for doc in list(repo._docs.values()):  # noqa: SLF001
        if doc.source_filename == path and doc.status == DocumentStatus.ARCHIVED and title in (None, doc.title):
            repo._docs[doc.id] = doc.model_copy(update={"updated_at": when})  # noqa: SLF001


def test_restore_picks_latest_archive_and_skips_active(svc: KnowledgeService, tmp_path: Path) -> None:
    vault = _vault(tmp_path / "v", 2)
    note = vault / "n000.md"
    for version in ("v1", "v2", "v3"):
        note.write_text(f"# {version}\n본문 {version}\n", encoding="utf-8")
        _sync(svc, vault)
    (vault / "n001.md").write_text("# 바뀜\n본문\n", encoding="utf-8")
    note.unlink()
    _sync(svc, vault)  # n000은 v1~v3 모두 보관, n001은 이전본만 보관

    preview = restore_archived_folder(svc, vault, since=EPOCH, until=FAR)
    assert {f.path: f.action for f in preview.files} == {"n000.md": "restored", "n001.md": "skipped_active_exists"}
    assert _active(svc) == {"n001.md"}

    done = restore_archived_folder(svc, vault, since=EPOCH, until=FAR, dry_run=False)
    assert (done.restored, done.skipped) == (1, 1)
    titles = {d.title for d in svc.list_documents() if d.status == DocumentStatus.ACTIVE}
    assert titles == {"v3", "바뀜"}


def test_restore_range_does_not_revive_superseded_version(svc: KnowledgeService, tmp_path: Path) -> None:
    vault = _vault(tmp_path / "v", 2)
    note = vault / "n000.md"
    for version in ("v1", "v2"):
        note.write_text(f"# {version}\n본문\n", encoding="utf-8")
        _sync(svc, vault)
    note.unlink()
    _sync(svc, vault)
    day1, day2 = (datetime(2026, 1, d, tzinfo=timezone.utc) for d in (1, 2))
    _set_archived_at(svc, "n000.md", day1, title="v1")
    _set_archived_at(svc, "n000.md", day2, title="v2")

    rep = restore_archived_folder(svc, vault, since=day1, until=day1 + timedelta(hours=1), dry_run=False)
    assert [f.action for f in rep.files] == ["skipped_newer_archive"]
    assert restore_archived_folder(svc, tmp_path / "other", since=EPOCH, until=FAR).files == []
    assert restore_archived_folder(svc, vault, since=day2, until=day2, dry_run=False).restored == 1


def test_restore_uses_version_order_even_if_old_archive_was_edited(svc: KnowledgeService, tmp_path: Path) -> None:
    vault = _vault(tmp_path / "v", 2)
    note = vault / "n000.md"
    for version in ("v1", "v2"):
        note.write_text(f"# {version}\n본문\n", encoding="utf-8")
        _sync(svc, vault)
    note.unlink()
    _sync(svc, vault)
    v1 = next(d for d in svc.list_documents() if d.title == "v1")
    svc.patch_document(v1.id, DocumentPatchRequest(tags=["edited"]))
    restore_archived_folder(svc, vault, since=EPOCH, until=FAR, dry_run=False)
    assert {d.title for d in svc.list_documents() if d.status == DocumentStatus.ACTIVE} == {"v2", "노트 1"}


def test_restore_skips_other_embedding_model(svc: KnowledgeService, tmp_path: Path) -> None:
    vault = _vault(tmp_path / "v", 2)
    _sync(svc, vault)
    (vault / "n000.md").unlink()
    _sync(svc, vault)
    for cid, ch in list(svc.repo._chunks.items()):  # noqa: SLF001
        svc.repo._chunks[cid] = ch.model_copy(update={"embedding_model": "old-model"})  # noqa: SLF001
    rep = restore_archived_folder(svc, vault, since=EPOCH, until=FAR, dry_run=False)
    assert [f.action for f in rep.files] == ["skipped_embedding_model"]


def test_cli_restore_requires_timezone_and_defaults_to_preview(
    cfg: Settings, svc: KnowledgeService, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    vault = _vault(tmp_path / "v", 1)
    _sync(svc, vault)
    (vault / "n000.md").unlink()
    _sync(svc, vault, allow_mass_archive=True)
    with pytest.raises(SystemExit) as excinfo:
        cli_main(["restore-archived", str(vault), "--since", "2026-01-01T00:00"], settings=cfg)
    assert excinfo.value.code == 2
    assert "시간대" in capsys.readouterr().err
    command = ["restore-archived", str(vault), "--since", "2026-01-01T00:00+09:00"]
    assert cli_main(command, settings=cfg) == 0
    preview = capsys.readouterr().out
    assert "[DRY-RUN]" in preview and _active(svc) == set()
    # 미리 보기에 나온 보관 시각을 범위로 그대로 쓸 수 있다
    shown = preview.split("(보관 ")[1].split(")")[0]
    exact = ["restore-archived", str(vault), "--since", shown, "--until", shown, "--json"]
    assert cli_main(exact, settings=cfg) == 0
    assert json.loads(capsys.readouterr().out)["restored"] == 1
    assert cli_main([*command, "--apply"], settings=cfg) == 0
    assert _active(svc) == {"n000.md"}
    assert cli_main([*command, "--until", "2025-01-01T00:00+09:00"], settings=cfg) == 2
