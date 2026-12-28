import importlib.util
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
allowed_packages = ["pydantic"]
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
[blocks.types]
layer = "ops"
shared = true
modules = []
planned = ["knowgate.jobs.types"]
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


TC = "from typing import TYPE_CHECKING\n"
AS_CHECK = "from typing import TYPE_CHECKING as check\n"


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
    ("jobs/plan.py", "from importlib import import_module\nimport_module('.run', __package__)\n", "[knowgate.jobs.plan -> knowgate.jobs.run]"),
    ("rules.py", TC + "if TYPE_CHECKING:\n    pass\nelse:\n    import httpx\n", "core must not import httpx"),
    ("rules.py", TC + "if not TYPE_CHECKING:\n    import httpx\n", "core must not import httpx"),
    ("rules.py", TC + "if TYPE_CHECKING or True:\n    import httpx\n", "core must not import httpx"),
    ("rules.py", TC + "TYPE_CHECKING = True\nif TYPE_CHECKING:\n    import httpx\n", "core must not import httpx"),
    ("rules.py", "from knowgate import flags\nif flags.TYPE_CHECKING:\n    import httpx\n", "core must not import httpx"),
    # Other names and arguments for the import functions.
    ("rules.py", "from importlib import import_module as im\nim('knowgate.store')\n", "[knowgate.rules -> knowgate.store]"),
    ("rules.py", "import importlib as il\ndef f():\n    il.import_module(name='httpx')\n", "rules.py:3: core must not import httpx"),
    ("rules.py", "import importlib\nload = importlib.import_module\nload('httpx')\n", "core must not import httpx"),
    ("rules.py", "import builtins\nbuiltins.__import__(name='httpx')\n", "core must not import httpx"),
    ("rules.py", "__import__('knowgate', fromlist=['store'])\n", "[knowgate.rules -> knowgate.store]"),
    ("rules.py", "__import__('store', globals(), None, ['pool'], 1)\n", "[knowgate.rules -> knowgate.store]"),
    ("rules.py", "from importlib import import_module as im\nim(name='.run', package='knowgate.jobs')\n",
     "[knowgate.rules -> knowgate.jobs.run]"),
    # A private name reached through its module.
    ("pages.py", "from knowgate import auth\ndef f():\n    return auth._secure()\n", "pages.py:3: block pages uses a private name of block auth"),
    ("pages.py", "import knowgate.auth as a\na._secure()\n", "uses a private name of block auth"),
    ("pages.py", "import knowgate.auth\nknowgate.auth._secure()\n", "uses a private name of block auth"),
    ("pages.py", "from . import auth\ngetattr(auth, '_secure')\n", "uses a private name of block auth"),
    ("pages.py", "from importlib import import_module as im\nim(name='knowgate.auth')._secure()\n", "uses a private name of block auth"),
    # A name means what its own scope binds it to.
    ("rules.py", AS_CHECK + "def f(check=True):\n    if check:\n        import httpx\n", "rules.py:4: core must not import httpx"),
    ("rules.py", AS_CHECK + "def f(check=check):\n    if check:\n        import httpx\n", "core must not import httpx"),
    ("rules.py", AS_CHECK + "def f():\n    for check in [1]:\n        if check:\n            import httpx\n", "core must not import httpx"),
    ("rules.py", AS_CHECK + "def f():\n    check, other = 1, 2\n    def g():\n        if check:\n            import httpx\n", "core must not import httpx"),
    ("rules.py", AS_CHECK + "class A:\n    check = True\n    if check:\n        import httpx\n", "core must not import httpx"),
    ("rules.py", AS_CHECK + "def f():\n    global check\n    check = True\nif check:\n    import httpx\n", "core must not import httpx"),
    ("rules.py", AS_CHECK + "def f():\n    check = 0\n    def g():\n        nonlocal check\n        check = 1\n    if check:\n        import httpx\n",
     "core must not import httpx"),
    ("rules.py", "from importlib import import_module\ndef load_adapter(load=import_module):\n    return load('yaml')\n", "rules.py:3: core must not import yaml"),
    ("rules.py", "import importlib\nf = lambda *, load=importlib.import_module: load('yaml')\n", "core must not import yaml"),
    ("rules.py", "def f(load=__import__):\n    again = load\n    def g():\n        return again('yaml')\n", "core must not import yaml"),
    ("rules.py", "def f():\n    return load('yaml')\nfrom importlib import import_module as load\n", "core must not import yaml"),
    # Packages nobody forbade by name.
    ("rules.py", "import yaml\n", "core must not import yaml"),
    ("rules.py", "def f():\n    from anyio.abc import TaskGroup\n", "core must not import anyio"),
    ("rules.py", "import pydantic_settings\n", "core must not import pydantic_settings"),
    # A planned module is judged by its own block before it exists, not by its package's.
    ("rules.py", "from knowgate.jobs.types import Job\n", "[knowgate.rules -> knowgate.jobs.types]"),
    ("rules.py", "from knowgate.jobs import types\n", "core block core must not import ops block types"),
    ("pages.py", "from knowgate.jobs.missing import x\n", "knowgate.jobs.missing is not a module"),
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
    ("rules.py", "from typing import TYPE_CHECKING as TC\nif TC:\n    import httpx\n    from knowgate.store import x\n"),
    ("rules.py", "import typing as t\nif t.TYPE_CHECKING and True:\n    import httpx\n"),
    ("rules.py", "from typing import TYPE_CHECKING as TC\nif not TC:\n    pass\nelse:\n    import httpx\n"),
    ("rules.py", "import json, pydantic.fields\nfrom .later import x\n"),
    ("rules.py", AS_CHECK + "def f(check=True):\n    return [check for check in [check]]\ndef g():\n    if check:\n        import httpx\n"),
    ("rules.py", AS_CHECK + "class A:\n    check = True\n    def f(self):\n        if check:\n            import httpx\n"),
    ("rules.py", "from importlib import import_module as load\ndef f(load):\n    return load('yaml')\n"),
    ("pages.py", "from knowgate import auth\ndef f(auth):\n    return auth._secure\n"),
    ("pages.py", "from knowgate.jobs.types import Job\n"),
    ("pages.py", "from knowgate import auth\nauth.__name__, auth.session._row\n"),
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


HIDDEN = "import importlib\nimportlib.import_module('.'.join(['knowgate', 'store']))\n"


def test_the_runtime_check_sees_what_the_reading_cannot(check):
    assert check({"rules.py": HIDDEN})[0] == 0
    code, output = check({"rules.py": HIDDEN}, options=["--runtime-check"])
    assert code == 1 and "[runtime] knowgate.rules does not load" in output and "psycopg is blocked" in output
    assert "[runtime] knowgate.jobs.plan does not load" in output  # it imports rules


LOADS_ALL = {"jobs/__init__.py": "from knowgate.jobs.run import pool\n", "store.py": "import psycopg\npool = 1\n"}


def test_a_core_module_needs_an_exception_for_a_package_that_loads_more(check):
    code, output = check(LOADS_ALL, options=["--runtime-check"])
    assert code == 1 and "[init knowgate.jobs]" in output
    assert "[runtime] knowgate.jobs.plan does not load" in output and "psycopg is blocked" in output
    code, output = check(LOADS_ALL, {"a.txt": "init knowgate.jobs\n"}, options=["--runtime-check"])
    assert code == 0 and "2 core modules load" in output and "1 wait for a known violation" in output, output


@pytest.mark.parametrize("text, problem", [
    ("raise RuntimeError('unrelated')\nimport httpx\n", "RuntimeError: unrelated"),
    ("import httpx\nraise RuntimeError('unrelated')\n", "RuntimeError: unrelated"),
    ("from .later import x\nimport httpx\n", "No module named 'knowgate.later'"),
    ("import httpx\nfrom .later import x\n", "No module named 'knowgate.later'"),
    (HIDDEN + "import httpx\n", "psycopg is blocked"),
    ("def f():\n    import httpx\n" + HIDDEN, "psycopg is blocked"),
    ("import httpx\n" + HIDDEN, "psycopg is blocked"),
    ("import httpx, importlib\nimportlib.import_module(''.join(['fast', 'api']))\n", "fastapi is blocked"),
])
def test_a_known_violation_excuses_only_the_failure_it_causes(check, text, problem):
    code, output = check({"rules.py": text}, {"a.txt": KNOWN}, options=["--runtime-check"])
    assert code == 1 and "[runtime] knowgate.rules" in output and problem in output, output


def test_a_package_exception_does_not_hide_another_package_in_a_core_module(check):
    known = {"a.txt": "init knowgate.jobs\n"}
    two = {**LOADS_ALL, "store.py": "import psycopg\nimport httpx\npool = 1\n"}
    assert check(two, known, options=["--runtime-check"])[0] == 0  # both are on the known path
    plan = "import importlib\nimportlib.import_module(''.join(['fast', 'api']))\n"
    code, output = check({**two, "jobs/plan.py": plan}, known, options=["--runtime-check"])
    assert code == 1 and "[runtime] knowgate.jobs.plan" in output and "fastapi is blocked" in output, output


def test_a_blocked_package_inside_a_known_one_is_excused(check, tmp_path):
    config = CONFIG.replace('"fastapi", ', '"fastapi", "starlette", ')
    check({"rules.py": "import fastapi\nx = 1\n"}, {"a.txt": "knowgate.rules -> fastapi\n"})
    (tmp_path / "tools/boundaries/blocks.toml").write_text(config, encoding="utf-8")
    code, output = run(tmp_path, "--runtime-check")
    assert code == 0, output


def test_an_excuse_covers_defaults_and_importers(check):
    text = "from importlib import import_module as im\ndef f(client=im(name='httpx')):\n    return client\nx = 1\n"
    code, output = check({"rules.py": text}, {"a.txt": KNOWN}, options=["--runtime-check"])
    assert code == 0 and "2 wait for a known violation" in output, output
    allow = '[[allow]]\nfrom = "knowgate.pages"\nto = "knowgate.app"\nlazy = true\nreason = "public command"\n'
    code, output = check({"rules.py": "x = 1\n", "pages.py": "def f(app=__import__('knowgate.app')):\n    pass\n"}, {"a.txt": ""}, allow)
    assert code == 1 and "is allowed only inside a function" in output


def test_a_package_loaded_before_the_probe_is_still_blocked(check, tmp_path):
    check({"rules.py": HIDDEN.replace("['knowgate', 'store']", "['httpx']")})
    spec = importlib.util.spec_from_file_location("check_boundaries", ROOT / "tools" / "check_boundaries.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    job = {"src": str(tmp_path / "src"), "package": "knowgate", "forbidden": ["httpx"], "module": "knowgate.rules"}
    done = subprocess.run([sys.executable, "-c", "import httpx\n" + tool.PROBE], input=json.dumps(job),
                          capture_output=True, text=True, check=True)
    assert json.loads(done.stdout.splitlines()[-1])["blocked"] == "httpx"


def test_company_types_can_be_used_by_evaluation_and_skills(tmp_path):
    """The move that 5.1g makes: the planned module joins no isolated block."""
    shutil.copytree(ROOT / "src" / "knowgate", tmp_path / "src" / "knowgate", ignore=shutil.ignore_patterns("dist", "__pycache__"))
    shutil.copytree(BOUNDARIES, tmp_path / "tools" / "boundaries")
    before = json.loads(run(tmp_path, "--json")[1])["problems"]
    (tmp_path / "src/knowgate/eval/company_types.py").write_text("Reviewer = object\n", encoding="utf-8")
    for name in ("eval/company_store.py", "skills/models.py", "skills/store.py", "skills/web.py"):
        with (tmp_path / "src/knowgate" / name).open("a", encoding="utf-8") as file:
            file.write("\nfrom knowgate.eval.company_types import Reviewer\n")
    assert json.loads(run(tmp_path, "--json")[1])["problems"] == before == []


def test_core_task_rules_need_their_package_exception(tmp_path):
    """tasks.policy loads without the forbidden packages exactly when no file lists its package."""
    (tmp_path / "src").symlink_to(ROOT / "src")
    shutil.copytree(BOUNDARIES, tmp_path / "tools" / "boundaries")
    listed = False
    for path in (tmp_path / "tools" / "boundaries" / "known").glob("*.txt"):
        lines = path.read_text(encoding="utf-8").splitlines()
        kept = [line for line in lines if line.partition("#")[0].strip() != "init knowgate.tasks"]
        listed |= kept != lines
        path.write_text("\n".join(kept), encoding="utf-8")
    result = json.loads(run(tmp_path, "--runtime-check", "--json")[1])
    failed = [item["text"] for item in result["problems"] if item["kind"] == "runtime"]
    assert any(text.startswith("knowgate.tasks.policy ") for text in failed) == listed
    assert ("knowgate.tasks.policy" in result["runtime"]["clean"]) == (not listed)
