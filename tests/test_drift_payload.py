"""Contract tests for .github/workflows/knowgate-drift.yml.

The workflow's real `run` script is executed against a throwaway git repo with a
fake `curl`, and the request it builds is replayed against the real API route.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
import yaml
from fastapi.testclient import TestClient

from knowgate.api.app import create_app
from knowgate.config import Settings

WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "knowgate-drift.yml"
ROUTE = "/api/v1/signals/git-sync"
ADMIN_HEADERS = {"X-Demo-User": "sec_lead", "X-Demo-Roles": "sec_admin"}
REFUND_PATH = "src/refund/RefundCalculator.kt"  # linked to a seeded eng-ops document
ZERO_SHA = "0" * 40
SPECIAL_NAMES = ['quo"te.md', "back\\slash.md", "tab\there.md", "new\nline.md"]
FAKE_CURL = """#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
src = args[args.index("--data-binary") + 1]
body = sys.stdin.read() if src == "@-" else open(src[1:], encoding="utf-8").read()
with open(os.environ["CURL_LOG"], "a", encoding="utf-8") as log:
    log.write(json.dumps({"args": args, "body": body}) + "\\n")
sys.exit(int(os.environ.get("CURL_EXIT", "0")))
"""


def _steps() -> list[dict]:
    doc = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    (job,) = doc["jobs"].values()
    return job["steps"]


def _signal_step() -> dict:
    (step,) = [s for s in _steps() if ROUTE in s.get("run", "")]
    return step


def _git(repo: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    return subprocess.run(
        ["git", *args], cwd=repo, env=env, check=True, capture_output=True, text=True
    ).stdout.strip()


def _commit(repo: Path, path: str, text: str) -> str:
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", path)
    return _git(repo, "rev-parse", "HEAD")


@pytest.fixture()
def repo(tmp_path: Path) -> tuple[Path, list[str]]:
    """Three-commit push: only the middle commit touches the doc-linked path."""
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q", "-b", "main")
    shas = [
        _commit(root, "base.txt", "base"),
        _commit(root, REFUND_PATH, "fun refund() = 1"),
        _commit(root, "docs/한글 노트.md", "tail"),
    ]
    return root, shas


def _run(
    repo: Path, tmp_path: Path, *, before: str, after: str, workspace: str = "",
    extra_env: dict[str, str] | None = None, expect_ok: bool = True,
) -> dict:
    """Run the workflow script the way the runner does (`bash -e`), resolving its env block."""
    step = _signal_step()
    script = step["run"]
    assert "${{" not in script, "expressions must enter the script via env, not inline"
    context = {
        "secrets.KNOWGATE_URL": "https://kg.example.invalid/",
        "secrets.KNOWGATE_ADMIN_TOKEN": "tok-123",
        "vars.KNOWGATE_WORKSPACE": workspace,
        "github.event.before": before,
    }
    env = {
        "PATH": f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}",
        "HOME": str(tmp_path),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GITHUB_SHA": after,
        "GITHUB_REPOSITORY": "org/pricing-api",
        "GITHUB_OUTPUT": str(tmp_path / "gh_output"),
        "CURL_LOG": str(tmp_path / "curl.jsonl"),
        **(extra_env or {}),
    }
    for key, expr in step["env"].items():
        match = re.fullmatch(r"\$\{\{\s*(.+?)\s*\}\}", expr)
        assert match and match.group(1) in context, f"unexpected env expression for {key}: {expr}"
        env[key] = context[match.group(1)]

    (tmp_path / "bin").mkdir(exist_ok=True)
    fake = tmp_path / "bin" / "curl"
    fake.write_text(FAKE_CURL, encoding="utf-8")
    fake.chmod(0o755)
    Path(env["CURL_LOG"]).unlink(missing_ok=True)
    script_file = tmp_path / "step.sh"
    script_file.write_text(script, encoding="utf-8")

    proc = subprocess.run(
        ["bash", "-e", str(script_file)],
        cwd=repo, env=env, check=False, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60,
    )
    assert (proc.returncode == 0) is expect_ok, proc.stderr
    result: dict = {"stdout": proc.stdout, "sent": False}
    output_file = Path(env["GITHUB_OUTPUT"])
    result["outputs"] = dict(
        line.split("=", 1) for line in output_file.read_text().splitlines()
    ) if output_file.exists() else {}
    log = Path(env["CURL_LOG"])
    requests = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []
    for req in requests:
        (req["url"],) = [a for a in req["args"] if a.startswith("http")]
        req["payload"] = json.loads(req["body"])
    if requests:
        result.update(requests[0], sent=True, requests=requests)
        result["paths"] = [p for req in requests for p in req["payload"]["changed_paths"]]
    return result


def _client() -> TestClient:
    settings = Settings(
        _env_file=None,
        knowgate_storage_backend="memory",
        knowgate_embed_provider="deterministic",
        knowgate_chat_provider="deterministic",
        knowgate_auth_mode="demo",
        knowgate_auto_seed=True,
    )
    return TestClient(create_app(settings))


def _replay(client: TestClient, sent: dict) -> dict:
    """Send exactly what the workflow sent (path, query, body) to the real route."""
    parts = urlsplit(sent["url"])
    target = parts.path + (f"?{parts.query}" if parts.query else "")
    res = client.post(
        target, content=sent["body"], headers={**ADMIN_HEADERS, "Content-Type": "application/json"}
    )
    assert res.status_code == 200, res.text
    return res.json()


def test_checkout_fetches_full_history_for_range_diff() -> None:
    (checkout,) = [s for s in _steps() if str(s.get("uses", "")).startswith("actions/checkout@")]
    assert checkout["with"]["fetch-depth"] == 0


def test_multi_commit_push_includes_paths_from_earlier_commits(repo, tmp_path) -> None:
    root, (first, _middle, last) = repo
    sent = _run(root, tmp_path, before=first, after=last)

    assert sent["sent"]
    assert sent["payload"]["changed_paths"] == ["docs/한글 노트.md", REFUND_PATH]
    assert sent["payload"]["repo"] == "org/pricing-api"
    assert sent["payload"]["commit_sha"] == last
    assert sent["outputs"]["range_status"] == "exact"
    assert "::warning::" not in sent["stdout"]
    assert "Authorization: Bearer tok-123" in sent["args"]
    assert urlsplit(sent["url"]).path == ROUTE  # trailing slash of KNOWGATE_URL collapsed

    # The earlier commit's path is what flags the seeded document.
    assert _replay(_client(), sent)["affected_count"] == 1


def test_no_changes_in_exact_range_sends_nothing(repo, tmp_path) -> None:
    root, (_first, _middle, last) = repo
    sent = _run(root, tmp_path, before=last, after=last)
    assert not sent["sent"]
    assert sent["outputs"]["range_status"] == "exact"


def test_workspace_travels_as_url_encoded_query_param_matching_the_route(repo, tmp_path) -> None:
    root, (first, _middle, last) = repo
    client = _client()
    (route,) = [r for r in client.app.routes if getattr(r, "path", None) == ROUTE]
    assert "workspace_id" in {p.name for p in route.dependant.query_params}

    workspace = "team a/b&x=1"
    other = _run(root, tmp_path, before=first, after=last, workspace=workspace)
    query = urlsplit(other["url"]).query
    assert query == "workspace_id=team%20a%2Fb%26x%3D1"
    assert parse_qs(query) == {"workspace_id": [workspace]}
    assert "workspace" not in " ".join(other["payload"])  # the body model has no such field
    # Same paths, but the server now looks in the non-default workspace: nothing matches there.
    assert _replay(client, other)["affected_count"] == 0

    seeded = _run(root, tmp_path, before=first, after=last, workspace="eng-ops")
    assert urlsplit(seeded["url"]).query == "workspace_id=eng-ops"
    assert _replay(client, seeded)["affected_count"] == 1


def test_unset_workspace_leaves_the_server_default_in_charge(repo, tmp_path) -> None:
    root, (first, _middle, last) = repo
    sent = _run(root, tmp_path, before=first, after=last, workspace="")
    assert urlsplit(sent["url"]).query == ""
    assert _replay(_client(), sent)["affected_count"] == 1


@pytest.mark.parametrize(
    "before",
    ["", ZERO_SHA, "0" * 64, "deadbeef" * 5, "HEAD~1", "--output=/tmp/x", "x%0A\n::error::pwned\r::notice::y"],
    ids=["empty", "zero-sha1", "zero-sha256", "unreachable", "not-a-sha", "option-like", "command-injection"],
)
def test_unknown_base_is_signalled_and_falls_back_to_every_tracked_path(repo, tmp_path, before) -> None:
    root, (_first, _middle, last) = repo
    sent = _run(root, tmp_path, before=before, after=last)

    assert sent["outputs"]["range_status"] == "unknown"
    # Exactly one workflow command, however hostile the base value is.
    (command,) = [ln for ln in re.split(r"[\r\n]", sent["stdout"]) if ln.startswith("::")]
    assert re.match(r"::warning::.*range unknown", command, re.IGNORECASE)
    assert "x%0A" not in command  # a literal % is escaped, so it cannot decode into a newline
    # Nothing is silently dropped: even the oldest commit's file is reported.
    assert sent["sent"]
    assert sent["payload"]["changed_paths"] == ["base.txt", "docs/한글 노트.md", REFUND_PATH]
    assert _replay(_client(), sent)["affected_count"] == 1


def test_missing_secrets_skip_cleanly(repo) -> None:
    root, (_first, _middle, last) = repo
    step = _signal_step()
    url_key = next(k for k, v in step["env"].items() if "secrets.KNOWGATE_URL" in v)
    proc = subprocess.run(
        ["bash", "-e", "-c", step["run"]],
        cwd=root, check=False,
        env={"PATH": os.environ["PATH"], url_key: "", "GITHUB_SHA": last},
        capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert "skipping" in proc.stdout


def test_path_added_then_deleted_inside_the_push_is_still_reported(repo, tmp_path) -> None:
    root, (_first, _middle, last) = repo
    _commit(root, "web/Gone.tsx", "export {}")
    _git(root, "rm", "-q", "web/Gone.tsx")
    _git(root, "commit", "-q", "-m", "remove")
    head = _git(root, "rev-parse", "HEAD")
    assert _git(root, "diff", "--name-only", last, head) == ""  # invisible to an end-to-end diff

    sent = _run(root, tmp_path, before=last, after=head)
    assert sent["paths"] == ["web/Gone.tsx"]


@pytest.mark.parametrize("known_base", [True, False], ids=["exact-range", "unknown-fallback"])
def test_special_characters_in_paths_survive_verbatim(repo, tmp_path, known_base) -> None:
    root, (_first, _middle, last) = repo
    for name in SPECIAL_NAMES:
        (root / name).write_text("x", encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "special")
    head = _git(root, "rev-parse", "HEAD")

    sent = _run(root, tmp_path, before=last if known_base else "", after=head)
    assert sent["outputs"]["range_status"] == ("exact" if known_base else "unknown")
    expected = SPECIAL_NAMES if known_base else [*SPECIAL_NAMES, "base.txt", "docs/한글 노트.md", REFUND_PATH]
    assert sent["paths"] == sorted(expected)


def test_long_path_lists_are_split_into_bounded_requests(repo, tmp_path) -> None:
    root, (_first, _middle, last) = repo
    limit = 45
    sent = _run(
        root, tmp_path, before="", after=last, workspace="eng-ops",
        extra_env={"KNOWGATE_DRIFT_MAX_PATH_BYTES": str(limit)},
    )
    assert len(sent["requests"]) == 3  # one path per request at this limit
    assert sent["paths"] == ["base.txt", "docs/한글 노트.md", REFUND_PATH]
    client = _client()
    for req in sent["requests"]:
        assert len(json.dumps(req["payload"]["changed_paths"]).encode()) <= limit
        assert req["payload"]["commit_sha"] == last
        assert urlsplit(req["url"]).query == "workspace_id=eng-ops"
        _replay(client, req)


def test_failed_delivery_fails_the_step(repo, tmp_path) -> None:
    root, (first, _middle, last) = repo
    assert _signal_step()["run"].startswith("set -euo pipefail\n")
    _run(root, tmp_path, before=first, after=last, extra_env={"CURL_EXIT": "22"}, expect_ok=False)


def test_path_added_by_one_merge_and_deleted_by_the_next_is_still_reported(repo, tmp_path) -> None:
    root, (_first, _middle, last) = repo

    def merge(branch: str, *, add: bool) -> None:
        _git(root, "checkout", "-q", "-b", branch)
        _commit(root, f"{branch}.txt", branch)
        _git(root, "checkout", "-q", "main")
        _git(root, "merge", "-q", "--no-ff", "--no-commit", branch)
        if add:  # the file exists only in the merge commit itself, never on a side branch
            (root / "merge-only.txt").write_text("x", encoding="utf-8")
        _git(root, *(("add", "merge-only.txt") if add else ("rm", "-q", "merge-only.txt")))
        _git(root, "commit", "-q", "-m", f"merge {branch}")

    merge("side1", add=True)
    merge("side2", add=False)
    head = _git(root, "rev-parse", "HEAD")
    assert "merge-only.txt" not in _git(root, "diff", "--name-only", last, head)

    sent = _run(root, tmp_path, before=last, after=head)
    assert sent["paths"] == ["merge-only.txt", "side1.txt", "side2.txt"]
