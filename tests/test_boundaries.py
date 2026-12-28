import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
BOUNDARIES = ROOT / "tools" / "boundaries"
CONFIG = """
[layers]
order = ["core", "plug", "ops", "host"]
isolated = ["plug", "ops"]
[core]
forbidden_packages = ["psycopg", "httpx", "fastapi", "jwt"]
[blocks.core]
layer = "core"
modules = ["knowgate", "knowgate.rules", "knowgate.jobs.plan"]
planned = ["knowgate.later"]
[blocks.shared]
layer = "plug"
shared = true
modules = ["knowgate.egress"]
[blocks.store]
layer = "plug"
modules = ["knowgate.store"]
[blocks.auth]
layer = "plug"
guarded = true
modules = ["knowgate.auth"]
[blocks.jobs]
layer = "ops"
modules = ["knowgate.jobs", "knowgate.jobs.run"]
[blocks.pages]
layer = "ops"
modules = ["knowgate.pages"]
[blocks.settings]
layer = "host"
only = ["core"]
modules = ["knowgate.config"]
[blocks.host]
layer = "host"
modules = ["knowgate.app"]
"""
FILES = {
    "__init__.py": "", "rules.py": "import re\nimport pydantic\nx = 1\n", "egress.py": "import httpx\n",
    "store.py": "import psycopg\nfrom knowgate.egress import get\nfrom knowgate import rules\n",
    "auth.py": "from .rules import x\n", "config.py": "",
    "jobs/__init__.py": "", "jobs/plan.py": "from knowgate.rules import x\n",
    "jobs/run.py": "from . import plan\nfrom ..store import pool\n",
    "pages.py": "", "app.py": "from knowgate.auth import _secure\nfrom knowgate import config, jobs, pages\n",
}


def run(root, *options):
    done = subprocess.run([sys.executable, str(ROOT / "tools" / "check_boundaries.py"), "--root", str(root), *options],
                          capture_output=True, text=True)
    return done.returncode, done.stdout + done.stderr


@pytest.fixture
def check(tmp_path):
    """Run the check on a small package that keeps every boundary, changed by the given files."""
    def check(files=(), known=(), config="", options=()):
        for name, text in {**{f"src/knowgate/{name}": text for name, text in {**FILES, **dict(files)}.items()},
                           **{f"tools/boundaries/known/{name}": text for name, text in dict(known).items()},
                           "tools/boundaries/blocks.toml": CONFIG + config}.items():
            path = tmp_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return run(tmp_path, *options)
    return check


def test_this_repository_keeps_its_boundaries():
    code, output = run(ROOT, "--runtime-check", "--json")
    result = json.loads(output)
    assert (code, result["problems"]) == (0, [])
    files = list((ROOT / "src" / "knowgate").rglob("*.py"))
    assert result["modules"] == sum(result["blocks"].values()) == len(files) >= 120
    assert {"knowgate.domain.models", "knowgate.domain.ports", "knowgate.services.prompt_builder",
            "knowgate.adapters.storage.memory_repo", "knowgate.eval.dataset"} <= set(result["runtime"]["clean"])


def test_a_package_that_keeps_every_boundary_passes(check):
    code, output = check(options=["--runtime-check"])
    assert code == 0, output
    assert "11 modules, 0 known violations" in output and "3 core modules load" in output


@pytest.mark.parametrize("name, text, problem", [
    ("rules.py", "from knowgate.jobs.run import x\n", "core block core must not import ops block jobs"),
    ("rules.py", "import knowgate.store\n", "core block core must not import plug block store"),
    ("rules.py", "import knowgate.egress\n", "core block core must not import plug block shared"),
    ("rules.py", "from knowgate import app\n", "core block core must not import host block host"),
    ("pages.py", "from knowgate.config import Settings\n", "ops block pages must not import host block settings"),
    ("store.py", "from knowgate.pages import x\n", "plug block store must not import ops block pages"),
    ("store.py", "from knowgate.auth import x\n", "plug block store must not import plug block auth"),
    ("pages.py", "from knowgate.jobs.run import x\n", "ops block pages must not import ops block jobs"),
    ("pages.py", "from knowgate.auth import _secure\n", "uses a private name of block auth"),
    ("config.py", "from knowgate.auth import x\n", "block settings may import only core, not auth"),
    ("rules.py", "import psycopg\n", "core must not import psycopg"),
    ("rules.py", "from httpx._client import Client\n", "core must not import httpx"),
    # Everywhere an import can be written.
    ("rules.py", "def f():\n    from knowgate.store import x\n", "src/knowgate/rules.py:2: core block core"),
    ("rules.py", "class A:\n    async def f(self):\n        import httpx\n", "rules.py:3: core must not import httpx"),
    ("rules.py", "try:\n    import jwt\nexcept ImportError:\n    jwt = None\n", "core must not import jwt"),
    ("jobs/plan.py", "from .run import x\n", "[knowgate.jobs.plan -> knowgate.jobs.run]"),
    ("jobs/plan.py", "from .. import store\n", "[knowgate.jobs.plan -> knowgate.store]"),
    ("rules.py", "import importlib\nimportlib.import_module('knowgate.store')\n", "[knowgate.rules -> knowgate.store]"),
    ("jobs/plan.py", "import_module('.run', __package__)\n", "[knowgate.jobs.plan -> knowgate.jobs.run]"),
    ("rules.py", "if TYPE_CHECKING:\n    pass\nelse:\n    import httpx\n", "core must not import httpx"),
    ("rules.py", "if not TYPE_CHECKING:\n    import httpx\n", "core must not import httpx"),
    ("jobs/__init__.py", "from knowgate.jobs.run import x\n", "[init knowgate.jobs]"),
    ("jobs/plan.py", "ROOT = Path(__file__).resolve().parents[2] / 'seed'\n", "[path knowgate.jobs.plan]"),
    ("app.py", "ROOT = Path(__file__).parent.parent\n", "[path knowgate.app]"),
])
def test_a_new_violation_fails(check, name, text, problem):
    code, output = check({name: text})
    assert code == 1 and problem in output and "1 boundary problem(s)" in output, output


@pytest.mark.parametrize("name, text", [
    ("rules.py", "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import httpx\n    from knowgate.app import x\n"),
    ("rules.py", "import typing\nif typing.TYPE_CHECKING:\n    from knowgate.store import x\n"),
    ("rules.py", "import httpx_not_the_same\nfrom .later import x\n"),
    ("jobs/__init__.py", "def __getattr__(name):\n    from knowgate.jobs import run\n    return run\n"),
    ("jobs/plan.py", "HERE = Path(__file__).resolve().parents[1]\n"),
])
def test_what_is_not_a_violation(check, name, text):
    code, output = check({name: text})
    assert code == 0, output


def test_a_module_without_a_block_fails(check):
    code, output = check({"jobs/new.py": ""})
    assert code == 1 and "[unassigned] knowgate.jobs.new has no block" in output


def test_a_planned_module_may_appear_and_a_listed_one_may_not_vanish(check, tmp_path):
    assert check({"later.py": ""})[0] == 0
    (tmp_path / "src/knowgate/store.py").unlink()
    code, output = run(tmp_path)
    assert code == 1 and "knowgate.store is in block store but does not exist" in output


VIOLATION = {"rules.py": "import httpx\n"}
KNOWN = "# why\nknowgate.rules -> httpx  # note\n"


def test_a_known_violation_passes_until_it_is_gone(check):
    assert check(VIOLATION, {"a.txt": KNOWN})[0] == 0
    code, output = check({}, {"a.txt": KNOWN})
    assert code == 1 and "[stale] a.txt:2: knowgate.rules -> httpx is no longer a violation" in output


@pytest.mark.parametrize("known", [{"a.txt": KNOWN, "b.txt": KNOWN}, {"a.txt": KNOWN * 2}])
def test_an_entry_listed_twice_fails(check, known):
    code, output = check(VIOLATION, known)
    assert code == 1 and "[duplicate] knowgate.rules -> httpx" in output


def test_a_line_that_is_not_an_entry_fails(check):
    code, output = check({}, {"a.txt": "knowgate.rules => httpx\n"})
    assert code == 1 and "a.txt:1 is not an entry" in output


def test_an_allowed_dependency_can_be_limited_to_functions_and_must_exist(check):
    allow = '[[allow]]\nfrom = "knowgate.pages"\nto = "knowgate.app"\nlazy = true\nreason = "public command"\n'
    assert check({"pages.py": "def main():\n    import knowgate.app\n"}, config=allow)[0] == 0
    code, output = check({"pages.py": "import knowgate.app\n"}, config=allow)
    assert code == 1 and "is allowed only inside a function" in output
    code, output = check({"pages.py": ""}, config=allow)
    assert code == 1 and "no longer needs to be allowed" in output


@pytest.mark.parametrize("files, config", [({"rules.py": "def ("}, ""), ({}, "[broken"), ({}, "[blocks.x]\nlayer = 'no'\nmodules = []")])
def test_a_check_that_cannot_run_is_not_a_pass(check, files, config):
    code, output = check(files, config=config)
    assert code == 2 and output.startswith("ERROR: ")


def test_the_runtime_check_sees_what_the_reading_cannot(check):
    hidden = {"rules.py": "import importlib\nimportlib.import_module('.'.join(['knowgate', 'store']))\n"}
    assert check(hidden)[0] == 0
    code, output = check(hidden, options=["--runtime-check"])
    assert code == 1 and "[runtime] knowgate.rules does not load" in output and "psycopg is blocked" in output
    assert "[runtime] knowgate.jobs.plan does not load" in output  # it imports rules


def test_core_task_rules_need_their_package_exception(tmp_path):
    """Without the 5.1a entries tasks.policy must fail to load, for as long as 5.1a lists its package."""
    (tmp_path / "src").symlink_to(ROOT / "src")
    shutil.copytree(BOUNDARIES, tmp_path / "tools" / "boundaries")
    listed = "\ninit knowgate.tasks" in (BOUNDARIES / "known" / "5.1a.txt").read_text(encoding="utf-8")
    (tmp_path / "tools" / "boundaries" / "known" / "5.1a.txt").write_text("", encoding="utf-8")
    result = json.loads(run(tmp_path, "--runtime-check", "--json")[1])
    failed = [item["text"] for item in result["problems"] if item["kind"] == "runtime"]
    assert any(text.startswith("knowgate.tasks.policy ") for text in failed) == listed
    assert ("knowgate.tasks.policy" in result["runtime"]["clean"]) == (not listed)
    assert "knowgate.domain.models" in result["runtime"]["clean"]
