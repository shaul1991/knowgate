"""knowgate.tasks and knowgate.status expose their names lazily (PEP 562)."""

import importlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).parents[1] / "src"
FORBIDDEN = ["psycopg", "httpx", "fastapi", "jwt"]
PURE_TASKS = ["policy", "models", "plan", "evidence", "collect", "cycle_types", "drift"]
# The names both packages exposed before they became lazy, written out so that a lost name fails here.
EXPORTS = {
    "knowgate.tasks": {
        "jira_client": ["JiraClient", "JiraClientError", "TaskTrackerPort"],
        "service": ["TaskHubService"],
        "store": ["InMemoryTaskStateStore", "PostgresTaskStateStore", "TaskClaimConflict", "TaskStateStore"],
    },
    "knowgate.status": {
        "activity": ["InMemoryMcpActivityStore", "McpActivityEvent", "McpActivityStore", "PostgresMcpActivityStore"],
        "cf_access": ["CloudflareAccessVerifier", "VerifiedAccessIdentity"],
        "rules": ["InMemoryOperatingRulesStore", "OperatingRule", "OperatingRulesStore", "PostgresOperatingRulesStore"],
        "service": ["StatusService"],
        "skill_catalog": ["InMemorySkillCatalogStore", "PostgresSkillCatalogStore", "SkillCatalogEntry", "SkillCatalogStore"],
        "web": ["register_status_routes"],
    },
}
NAMES = [(package, module, name) for package, modules in EXPORTS.items() for module, names in modules.items() for name in names]
ISOLATED = """
import importlib, json, sys
job = json.load(sys.stdin)
class Blocker:
    def find_spec(self, name, path=None, target=None):
        if name.partition(".")[0] in job["forbidden"]:
            raise ImportError(f"{name} is blocked", name=name)
sys.meta_path.insert(0, Blocker())
sys.path.insert(0, job["src"])
for name in job["modules"]:
    importlib.import_module(name)
print(json.dumps(sorted(sys.modules)))
"""


def load_isolated(*modules):
    """Import modules in a process that cannot import the forbidden packages; return what was loaded."""
    job = {"src": str(SRC), "forbidden": FORBIDDEN, "modules": modules}
    done = subprocess.run([sys.executable, "-I", "-c", ISOLATED], input=json.dumps(job), capture_output=True,
                          text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    return set(json.loads(done.stdout))


@pytest.mark.parametrize(("package", "module", "name"), NAMES)
def test_a_name_is_the_object_its_module_defines(package, module, name):
    expected = getattr(importlib.import_module(f"{package}.{module}"), name)
    assert getattr(importlib.import_module(package), name) is expected
    scope = {}
    exec(f"from {package} import {name}", scope)
    assert scope[name] is expected


@pytest.mark.parametrize("package", EXPORTS)
def test_all_and_dir_list_every_name(package):
    module = importlib.import_module(package)
    names = [name for where, _, name in NAMES if where == package]
    assert sorted(module.__all__) == sorted(names)
    listed = dir(module)
    assert {*names, "__all__", "__name__", "__doc__"} <= set(listed)
    assert len(listed) == len(set(listed))
    scope = {}
    exec(f"from {package} import *", scope)
    assert scope.keys() - {"__builtins__"} == set(names)


@pytest.mark.parametrize("package", EXPORTS)
def test_a_missing_name_raises_attribute_error(package):
    module = importlib.import_module(package)
    with pytest.raises(AttributeError, match=f"^module '{package}' has no attribute 'missing'$"):
        module.missing
    assert not hasattr(module, "missing")
    with pytest.raises(ImportError):
        exec(f"from {package} import missing", {})


def test_a_patched_name_does_not_stay_in_the_package(monkeypatch):
    import knowgate.tasks
    from knowgate.tasks import service

    original = service.TaskHubService
    with monkeypatch.context() as patch:
        patch.setattr(service, "TaskHubService", object())
        assert knowgate.tasks.TaskHubService is service.TaskHubService
    assert knowgate.tasks.TaskHubService is original


@pytest.mark.parametrize("module", PURE_TASKS)
def test_a_pure_task_module_loads_without_the_forbidden_packages(module):
    loaded = load_isolated(f"knowgate.tasks.{module}")
    assert f"knowgate.tasks.{module}" in loaded
    assert not {name.partition(".")[0] for name in loaded} & set(FORBIDDEN)
    assert not loaded & {f"knowgate.tasks.{name}" for name in EXPORTS["knowgate.tasks"]}


@pytest.mark.parametrize("package", EXPORTS)
def test_the_package_alone_loads_none_of_its_modules(package):
    assert not [name for name in load_isolated(package) if name.startswith(f"{package}.")]
