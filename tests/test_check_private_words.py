import os
import subprocess
import sys
import unicodedata
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / "tools" / "check_private_words.py"
WORD = "Zebra Fakename"


@pytest.fixture
def env(tmp_path):
    words = tmp_path / "words.txt"
    words.write_text(f"# comment\n\n{WORD}\n가짜회사\n", encoding="utf-8")
    clean = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    return clean | {
        "KNOWGATE_PRIVATE_WORDS": str(words),
        "HOME": str(tmp_path),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com",
    }


@pytest.fixture
def git(tmp_path, env):
    """A clone with the script installed as its real pre-push hook."""
    repo = tmp_path / "repo"

    def run(*args, ok=True):
        result = subprocess.run(["git", *args], cwd=repo, env=env, capture_output=True, text=True)
        assert not ok or result.returncode == 0, result.stderr
        return result

    subprocess.run(["git", "init", "-q", "--bare", tmp_path / "remote.git"], env=env, check=True)
    subprocess.run(["git", "init", "-q", "-b", "main", repo], env=env, check=True)
    run("remote", "add", "origin", str(tmp_path / "remote.git"))
    hook = repo / ".git" / "hooks" / "pre-push"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{SCRIPT}" "$@"\n')
    hook.chmod(0o755)
    run.repo = repo
    commit(run, "a.txt", "clean\n")
    run("push", "-q", "origin", "main")
    return run


def commit(git, name, content, message="change"):
    path = git.repo / name
    path.write_bytes(content if isinstance(content, bytes) else content.encode())
    git("add", "-A")
    git("commit", "-q", "-m", message)


def assert_stopped(result):
    assert result.returncode != 0
    assert "private word (list line" in result.stderr
    assert WORD.lower() not in result.stderr.lower()


def test_clean_push_passes(git):
    commit(git, "b.txt", "still clean\n")
    git("push", "origin", "main")


def test_added_line_stops_and_reports_its_place(git):
    commit(git, "b.txt", "one\n++ x\nmail zebra FAKENAME now\n")
    result = git("push", "origin", "main", ok=False)
    assert_stopped(result)
    assert "b.txt:3" in result.stderr


def test_word_removed_in_a_later_commit_still_stops(git):
    commit(git, "b.txt", WORD)
    commit(git, "b.txt", "gone\n")
    assert_stopped(git("push", "origin", "main", ok=False))


@pytest.mark.parametrize(
    ("name", "content", "message"),
    [
        ("b.txt", "x\n", f"subject\n\nbody {WORD}"),
        (f"{WORD}.txt", "x\n", "change"),
        ("b.bin", b"\0\1" + WORD.encode() + b"\0", "change"),
        ("b.txt", unicodedata.normalize("NFD", "가짜회사"), "change"),
    ],
)
def test_message_file_name_binary_and_decomposed_hangul_stop(git, name, content, message):
    commit(git, name, content, message)
    assert_stopped(git("push", "origin", "main", ok=False))


def test_branch_and_tag_names_and_tag_message_stop(git):
    assert_stopped(git("push", "origin", "main:refs/heads/가짜회사", ok=False))
    git("tag", "-a", "v1", "-m", f"subject\n\ntagger {WORD}")
    assert_stopped(git("push", "origin", "v1", ok=False))


def test_published_words_can_be_removed_and_merged(git):
    commit(git, "b.txt", f"{WORD}\nkeep\n")
    git("push", "-q", "--no-verify", "origin", "main")
    commit(git, "b.txt", "keep\n")
    git("push", "origin", "main")
    git("push", "origin", "--delete", "main", ok=False)


def test_binary_merge_and_replaced_commit_stop(git):
    commit(git, "b.bin", b"\0base\n")
    git("push", "-q", "origin", "main")
    git("checkout", "-q", "-b", "topic")
    commit(git, "b.bin", b"\0topic\n")
    git("checkout", "-q", "main")
    commit(git, "b.bin", b"\0main\n")
    git("merge", "topic", ok=False)
    commit(git, "b.bin", b"\0" + WORD.encode() + b"\n", "merge")
    assert_stopped(git("push", "origin", "main", ok=False))

    git("checkout", "-q", "-b", "replaced", "origin/main")
    commit(git, "c.txt", WORD)
    git("replace", "HEAD", "HEAD~1")
    assert_stopped(git("push", "origin", "replaced", ok=False))


def test_unusual_refs(git):
    git("push", "origin", "HEAD^{/chan}:refs/heads/clean")
    commit(git, "b.txt", WORD)
    result = git("push", "origin", "HEAD:b.txt:refs/tags/blob", "HEAD^{tree}:refs/tags/tree", ok=False)
    assert result.returncode != 0
    assert "could not run" in result.stderr


def test_hangul_file_name_is_not_echoed(git):
    commit(git, "가짜회사.txt", "가짜회사\n")
    result = git("push", "origin", "main", ok=False)
    assert result.returncode != 0
    assert "가짜회사" not in result.stderr
    assert "\\352" not in result.stderr


def test_merge_checks_only_what_the_merge_itself_adds(git):
    git("checkout", "-q", "-b", "topic")
    commit(git, "a.txt", "topic\n")
    git("checkout", "-q", "main")
    commit(git, "a.txt", f"{WORD}\n")
    git("push", "-q", "--no-verify", "origin", "main")
    git("checkout", "-q", "topic")
    git("merge", "main", ok=False)
    commit(git, "a.txt", f"topic\n{WORD}\n", "merge")
    git("push", "origin", "topic")

    git("checkout", "-q", "-b", "evil", "HEAD~1")
    git("merge", "main", ok=False)
    commit(git, "a.txt", "topic\nresolved 가짜회사\n", "merge")
    assert_stopped(git("push", "origin", "evil", ok=False))


@pytest.mark.parametrize("content", [None, "", "# only a comment\n"])
def test_missing_or_empty_list_stops_the_push(git, env, content):
    path = Path(env["KNOWGATE_PRIVATE_WORDS"])
    path.unlink()
    if content is not None:
        path.write_text(content)
    commit(git, "b.txt", "clean\n")
    result = git("push", "origin", "main", ok=False)
    assert result.returncode != 0
    assert "could not run" in result.stderr


@pytest.mark.parametrize(
    ("text", "status"), [("title\nbody\n", 0), (f"title\nby {WORD}\n", 1), ("", 2)]
)
def test_text_mode(env, text, status):
    result = subprocess.run(
        [sys.executable, SCRIPT, "--text"], input=text, env=env, capture_output=True, text=True
    )
    assert result.returncode == status, result.stderr


def test_missing_text_file_stops(env, tmp_path):
    title = tmp_path / "title.txt"
    title.write_text("clean")
    command = [sys.executable, SCRIPT, "--text", title, tmp_path / "missing.md"]
    assert subprocess.run(command, env=env, capture_output=True).returncode == 2
