import os
import subprocess
import sys
from pathlib import Path

import pytest

TOOLS = Path(__file__).parents[1] / "tools"
SCRIPT = TOOLS / "check_public_identity.py"
NOREPLY = "12345+alice@users.noreply.github.com"
PERSONAL = "alice@example.com"
# Assembled at run time so this file itself stays clean under the checker it tests.
HOME_PATH = "/" + "Users/alice/notes/plan.md"
LINUX_HOME = "/" + "home/alice/.ssh/config"
WINDOWS_HOME = "C:" + "\\Users\\alice\\notes"
TOKEN = "ghp_" + "a1B2" * 9
PRIVATE_KEY = "-----BEGIN OPENSSH " + "PRIVATE KEY-----"
CORP = "mail" + ".corp"  # not a reserved example domain, and not a delegated one either
OTHER_EMAIL = "alice@" + CORP
BAD_TEXTS = {
    "mac home path": HOME_PATH,
    "linux home path": LINUX_HOME,
    "windows home path": WINDOWS_HOME,
    "token": TOKEN,
    "private key": PRIVATE_KEY,
    "email": OTHER_EMAIL,
}


def ident(email):
    return {
        "GIT_AUTHOR_NAME": "alice", "GIT_AUTHOR_EMAIL": email,
        "GIT_COMMITTER_NAME": "alice", "GIT_COMMITTER_EMAIL": email,
    }


@pytest.fixture
def env(tmp_path):
    clean = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    clean.pop("KNOWGATE_PRIVATE_WORDS", None)
    return clean | {"HOME": str(tmp_path), "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}


@pytest.fixture
def git(tmp_path, env):
    repo = tmp_path / "repo"
    subprocess.run(["git", "init", "-q", "-b", "main", repo], env=env, check=True)

    def run(*args, **extra):
        result = subprocess.run(
            ["git", *args], cwd=repo, env=env | ident(NOREPLY) | extra, capture_output=True, text=True, check=False
        )
        assert result.returncode == 0, result.stderr
        return result.stdout.strip()

    run.repo = repo
    commit(run, "a.txt", "clean\n")
    run("tag", "base")
    return run


def commit(git, name, content, message="change", **extra):
    path = git.repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    git("add", "-A")
    git("commit", "-q", "-m", message, **extra)
    return git("rev-parse", "HEAD")


def check(git, env, *args, **extra):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args], cwd=git.repo, env=env | extra, capture_output=True, text=True, check=False
    )


def check_range(git, env, *args, **extra):
    return check(git, env, "--range", "base..HEAD", *args, **extra)


# --check-config: the identity the next commit would carry


def test_config_with_noreply_email_passes(git, env):
    git("config", "user.name", "alice")
    git("config", "user.email", NOREPLY)
    result = check(git, env, "--check-config")
    assert result.returncode == 0, result.stderr


def test_config_with_personal_email_is_stopped(git, env):
    git("config", "user.name", "alice")
    git("config", "user.email", PERSONAL)
    result = check(git, env, "--check-config")
    assert result.returncode == 1
    assert "author" in result.stderr and "committer" in result.stderr
    assert PERSONAL not in result.stderr  # the output may be pasted somewhere public


def test_config_without_any_email_is_stopped(git, env):
    git("config", "user.name", "alice")
    assert check(git, env, "--check-config").returncode != 0


@pytest.mark.parametrize("variable", ["GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL"])
def test_environment_override_of_a_good_config_is_stopped(git, env, variable):
    git("config", "user.name", "alice")
    git("config", "user.email", NOREPLY)
    result = check(git, env, "--check-config", **{variable: PERSONAL})
    assert result.returncode == 1


def test_allow_email_regex_extends_the_identity_allowlist(git, env):
    git("config", "user.name", "alice")
    git("config", "user.email", "bot@ci.example.org")
    assert check(git, env, "--check-config").returncode == 1
    result = check(git, env, "--check-config", "--allow-email-regex", r"bot@ci\.example\.org")
    assert result.returncode == 0, result.stderr


def test_allow_email_regex_must_match_the_whole_address(git, env):
    git("config", "user.name", "alice")
    git("config", "user.email", "bot@ci.example.org." + CORP)
    result = check(git, env, "--check-config", "--allow-email-regex", r"bot@ci\.example\.org")
    assert result.returncode == 1


# --range: every commit, not only HEAD


def test_clean_range_passes(git, env):
    commit(git, "b.txt", "one\n")
    commit(git, "c.txt", "two\n")
    result = check_range(git, env)
    assert result.returncode == 0, result.stderr
    assert "2 commit" in result.stdout


@pytest.mark.parametrize("role", ["AUTHOR", "COMMITTER"])
def test_personal_email_on_a_middle_commit_is_stopped(git, env, role):
    commit(git, "b.txt", "one\n")
    middle = commit(git, "c.txt", "two\n", **{f"GIT_{role}_EMAIL": PERSONAL})
    head = commit(git, "d.txt", "three\n")
    result = check_range(git, env)
    assert result.returncode == 1
    assert f"{middle[:10]} {role.lower()} email" in result.stderr
    assert head[:10] not in result.stderr
    assert PERSONAL not in result.stderr


def test_github_web_committer_and_bot_identities_pass(git, env):
    commit(git, "b.txt", "one\n", GIT_COMMITTER_EMAIL="noreply@github.com")
    commit(git, "c.txt", "two\n", GIT_AUTHOR_EMAIL="41898282+github-actions[bot]@users.noreply.github.com")
    assert check_range(git, env).returncode == 0


@pytest.mark.parametrize("email", [f"alice@users.noreply.github.com.{CORP}", f"noreply@github.com.{CORP}"])
def test_lookalike_noreply_identity_is_stopped(git, env, email):
    commit(git, "b.txt", "one\n", GIT_AUTHOR_EMAIL=email)
    assert check_range(git, env).returncode == 1


@pytest.mark.parametrize("kind", BAD_TEXTS)
def test_bad_text_in_a_middle_commit_message_is_stopped(git, env, kind):
    middle = commit(git, "b.txt", "one\n", message=f"subject\n\nsee {BAD_TEXTS[kind]} for details")
    commit(git, "c.txt", "two\n")
    result = check_range(git, env)
    assert result.returncode == 1
    assert f"{middle[:10]} commit message line 3" in result.stderr
    assert BAD_TEXTS[kind] not in result.stderr


@pytest.mark.parametrize("kind", BAD_TEXTS)
def test_bad_text_in_a_changed_file_is_stopped(git, env, kind):
    middle = commit(git, "docs/b.txt", f"first\nsee {BAD_TEXTS[kind]} here\n")
    commit(git, "docs/b.txt", "first\nfixed later\n")  # removing it later does not unpublish it
    result = check_range(git, env)
    assert result.returncode == 1
    assert f"{middle[:10]} docs/b.txt:2" in result.stderr
    assert BAD_TEXTS[kind] not in result.stderr


def test_bad_text_in_a_file_name_is_stopped(git, env):
    commit(git, f"exports/{OTHER_EMAIL}.txt", "clean\n")
    result = check_range(git, env)
    assert result.returncode == 1
    assert "file name" in result.stderr


def test_synthetic_addresses_pass(git, env):
    commit(git, "b.txt", f"contact {PERSONAL} or git@github.com:owner/repo.git\npkg@1.2.3\n",
           message=f"subject\n\nCo-Authored-By: Bot <noreply@anthropic.com>\nSigned-off-by: a <{NOREPLY}>")
    result = check_range(git, env)
    assert result.returncode == 0, result.stderr


def test_commits_before_the_range_are_not_checked(git, env):
    commit(git, "b.txt", f"{HOME_PATH}\n", GIT_AUTHOR_EMAIL=PERSONAL)
    git("tag", "-f", "base")
    commit(git, "b.txt", "removed\n")
    assert check_range(git, env).returncode == 0


def test_merge_is_not_blamed_for_what_its_base_already_has(git, env):
    git("checkout", "-q", "-b", "feature")
    commit(git, "feature.txt", "work\n")
    git("checkout", "-q", "main")
    commit(git, "upstream.txt", f"{HOME_PATH}\n")
    git("checkout", "-q", "feature")
    git("merge", "-q", "--no-ff", "-m", "merge main", "main")
    result = check(git, env, "--range", "main..feature")
    assert result.returncode == 0, result.stderr


def test_text_added_by_the_merge_itself_is_stopped(git, env):
    git("checkout", "-q", "-b", "feature")
    commit(git, "feature.txt", "work\n")
    git("checkout", "-q", "main")
    commit(git, "upstream.txt", "more\n")
    git("checkout", "-q", "feature")
    git("merge", "-q", "--no-ff", "--no-commit", "main")
    merge = commit(git, "sneaked.txt", f"{TOKEN}\n", message="merge main")
    result = check(git, env, "--range", "main..feature")
    assert result.returncode == 1
    assert f"{merge[:10]} sneaked.txt:1" in result.stderr


@pytest.mark.parametrize("bad", ["HEAD", "no-such-ref..HEAD", "--all..HEAD"])
def test_unusable_range_cannot_run(git, env, bad):
    result = check(git, env, f"--range={bad}")
    assert result.returncode == 2
    assert "could not run" in result.stderr


def test_no_mode_is_a_usage_error(git, env):
    assert check(git, env).returncode == 2


def test_both_modes_together(git, env):
    git("config", "user.name", "alice")
    git("config", "user.email", NOREPLY)
    commit(git, "b.txt", "one\n", GIT_AUTHOR_EMAIL=PERSONAL)
    assert check_range(git, env, "--check-config").returncode == 1


# The optional private word list (tools/check_private_words.py) stays outside the repository.


def test_private_word_list_is_applied_to_the_range_when_present(git, env, tmp_path):
    words = tmp_path / "words.txt"
    words.write_text("# comment\nZebra Fakename\n", encoding="utf-8")
    middle = commit(git, "b.txt", "one\nmet zebra fakename today\n")
    commit(git, "c.txt", "two\n")
    assert check_range(git, env).returncode == 0  # no list, nothing to apply
    result = check_range(git, env, KNOWGATE_PRIVATE_WORDS=str(words))
    assert result.returncode == 1
    assert f"private word (list line 2) in {middle[:10]} b.txt:2" in result.stderr
    assert "zebra" not in result.stderr.lower()


def test_unreadable_private_word_list_cannot_run(git, env, tmp_path):
    commit(git, "b.txt", "one\n")
    result = check_range(git, env, KNOWGATE_PRIVATE_WORDS=str(tmp_path / "missing.txt"))
    assert result.returncode == 2


def test_checker_holds_no_private_word_list_of_its_own():
    source = SCRIPT.read_text(encoding="utf-8")
    assert "check_private_words" in source
    assert "KNOWGATE_PRIVATE_WORDS" in source
    assert (TOOLS / "check_private_words.py").exists()
