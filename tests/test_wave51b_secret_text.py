"""domain/secret_text.py: what it detects, who uses it, and that it loads on its own."""

from __future__ import annotations

import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
from pydantic import SecretStr

from knowgate.adapters.ai import jev_client
from knowgate.approvals import models as approvals
from knowgate.config import Settings
from knowgate.domain import secret_text
from knowgate.services import memory_writer
from knowgate.status import activity, learned

ROOT = Path(__file__).resolve().parents[1]
RUN = "a1B2" * 9  # long enough for every key format

# Split so that no scanner takes them for real keys. The results are those of 098d4c7, before the move.
BOTH = [
    "sk-" + RUN,
    "sk-proj-" + RUN,
    "sk-ant-" + RUN,
    "AIza" + RUN,
    "ghp" + "_" + RUN,
    "github_pat" + "_" + RUN,
    "xoxb" + "-" + RUN,
    "ATATT3x" + RUN,
    "AKIA" + "ABCD1234" * 2,
    "eyJ" + RUN + "." + RUN + "." + RUN,
    "Authorization: Bearer " + RUN,
    "-----BEGIN " + "PRIVATE KEY-----\nMIIE",
    "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIE",
]
WIDE_ONLY = [
    "키" + "ghp" + "_" + RUN + "를 확인",  # no word boundary next to Korean text
    "kg_" + RUN,
    "sk" + "_live_" + RUN,
    "glpat" + "-" + RUN,
    "npm" + "_" + RUN,
    "SG." + RUN + "." + RUN,
    "postgresql://app:" + "hunter2@db:5432/app",
    "redis://:" + "hunter2@cache:6379/0",
    "Basic " + "dXNlcjpwYXNz",
    "bearer " + "abc123",
    "password: " + "hunter2",
    "DB_PASSWORD=" + "hunter2",
    '{"api_key": "' + 'hunter2"}',
    "비밀번호: " + "hunter2",
]
CLEAN = [
    "",
    "검색 결과를 원문과 대조해 확인한다.",
    "Rotate the API key every 90 days",
    "The bearer of bad news",
    "토큰 사용량을 비교한다",
    "postgresql://db:5432/app",
    "https://example.com/docs?page=2",
    "sk-short",
    "HUB-605",
    "-----BEGIN " + "CERTIFICATE-----",
]


@pytest.mark.parametrize("text, narrow, wide", [
    *((text, True, True) for text in BOTH),
    *((text, False, True) for text in WIDE_ONLY),
    *((text, False, False) for text in CLEAN),
])
def test_detection_is_unchanged(text, narrow, wide):
    assert secret_text.contains_secret(text) is narrow
    assert secret_text.has_any_secret(text) is wide


def test_only_the_wide_check_stops_at_2048_characters():
    late = "가" * 2048 + " " + BOTH[0]
    assert secret_text.contains_secret(late) and not secret_text.has_any_secret(late)


def test_every_caller_uses_the_same_functions():
    for module in (activity, learned, approvals):
        assert module._has_any_secret is secret_text.has_any_secret
    for module in (jev_client, memory_writer):
        assert module._contains_secret is secret_text.contains_secret


def test_the_github_sink_still_takes_settings():
    assert memory_writer.build_github_sink(Settings(_env_file=None, knowgate_memory_github_token=SecretStr(""))) is None
    sink = memory_writer.build_github_sink(Settings(
        _env_file=None,
        knowgate_memory_github_token=SecretStr("dummy"),
        knowgate_memory_github_repos='{"main": "example-org/knowledge"}',
        knowgate_memory_github_branch="notes",
        knowgate_memory_github_timeout=7,
    ))
    assert sink is not None
    assert (sink.token, sink.workspace_repos, sink.branch, sink.timeout) == (
        "dummy", {"main": "example-org/knowledge"}, "notes", 7)


# knowgate.status is replaced by an empty package: its __init__ loads the whole block until 5.1a, and this
# test is about what learned.py itself needs.
ALONE = """
import importlib, sys, types
src, module, *blocked = sys.argv[1:]
sys.path.insert(0, src)
sys.modules.update(dict.fromkeys(blocked))
status = types.ModuleType("knowgate.status")
status.__path__ = [src + "/knowgate/status"]
sys.modules["knowgate.status"] = status
importlib.import_module(module)
print(*sorted(name for name in sys.modules if name.startswith("knowgate.") and name != "knowgate.status"))
"""


@pytest.mark.parametrize("module, extra, loaded", [
    ("knowgate.domain.secret_text", ["pydantic"], {"knowgate.domain", "knowgate.domain.secret_text"}),
    ("knowgate.status.learned", [], {"knowgate.domain", "knowgate.domain.secret_text", "knowgate.status.learned"}),
])
def test_loads_without_the_forbidden_packages(module, extra, loaded):
    blocks = tomllib.loads((ROOT / "tools/boundaries/blocks.toml").read_text(encoding="utf-8"))
    blocked = [*blocks["core"]["forbidden_packages"], *extra]
    done = subprocess.run([sys.executable, "-I", "-c", ALONE, str(ROOT / "src"), module, *blocked],
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    assert set(done.stdout.split()) == loaded
