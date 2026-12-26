"""Node 0D 계약: tools/check_invariants.py는 네 가지 정적 불변식을 깨는 변경을 exit 1로 막는다.
실제 마이그레이션, MCP 서버, 워크플로를 임시 저장소에 복사해 기준 커밋을 만들고 위반을 하나씩 넣는다."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "check_invariants.py"
SERVER = "src/knowgate/mcp/server.py"
LEARNED = "src/knowgate/status/learned.py"
CI = ".github/workflows/ci.yml"
INVARIANTS = ".github/workflows/invariants.yml"
HUB, PYTEST = "tests/hub_pg.py", "pytest"
OWN, PUBLIC = "tools/check_invariants.py", "tools/check_public_identity.py"
COPIED = ["db/migrations", SERVER, LEARNED, CI, INVARIANTS, HUB, OWN, PUBLIC]
IDENTITY = {
    "GIT_AUTHOR_NAME": "alice", "GIT_AUTHOR_EMAIL": "12345+alice@users.noreply.github.com",
    "GIT_COMMITTER_NAME": "alice", "GIT_COMMITTER_EMAIL": "12345+alice@users.noreply.github.com",
}
GOOD_TABLE = """
CREATE TABLE IF NOT EXISTS public.widgets (tenant_id text NOT NULL, name text NOT NULL);
ALTER TABLE public.widgets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.widgets FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS widgets_tenant ON public.widgets;
CREATE POLICY widgets_tenant ON public.widgets FOR ALL TO knowgate_app
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
"""
ENABLE = "ALTER TABLE public.widgets ENABLE ROW LEVEL SECURITY;\n"
FORCE = "ALTER TABLE public.widgets FORCE ROW LEVEL SECURITY;\n"
POLICY = GOOD_TABLE[GOOD_TABLE.index("CREATE POLICY"):]
PREDICATE = "tenant_id = current_setting('app.tenant_id', true)"
TOOL = '{"name": "run_sql", "description": "x", "inputSchema": {"type": "object"}}'


def cases(table):
    return pytest.mark.parametrize("change", list(table.values()), ids=list(table))


def git(repo, *args):
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, env={**os.environ, **IDENTITY})


@pytest.fixture(scope="module")
def template(tmp_path_factory):
    repo = tmp_path_factory.mktemp("template")
    for name in COPIED:
        source, target = ROOT / name, repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(source, target) if source.is_dir() else shutil.copy(source, target)
    git(repo, "init", "-q", "-b", "main")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    git(repo, "tag", "base")
    return repo


@pytest.fixture
def repo(template, tmp_path):
    shutil.copytree(template, tmp_path / "repo")
    return tmp_path / "repo"


def check(repo, *args, base="base"):
    command = [sys.executable, str(SCRIPT), "--base", base, *args]
    return subprocess.run(command, cwd=repo, capture_output=True, text=True, check=False)


def commit(repo):
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "--allow-empty", "-m", "change")


def assert_blocked(repo, kind):
    """작업 폴더 상태로도, 커밋한 뒤 --head로도 같은 종류의 위반으로 막혀야 한다."""
    for args in ((), ("--head", "HEAD")):
        result = check(repo, *args)
        assert result.returncode == 1, result.stdout + result.stderr
        assert f"[{kind}]" in result.stdout, result.stdout
        commit(repo)


def assert_passes(repo):
    for args in ((), ("--head", "HEAD")):
        result = check(repo, *args)
        assert result.returncode == 0, result.stdout + result.stderr
        commit(repo)


def replace(repo, path, old, new):
    text = (repo / path).read_text()
    assert old in text, f"{path} no longer contains {old!r}; update this test"
    (repo / path).write_text(text.replace(old, new, 1))


def migration(repo, sql, name="038_widgets.sql"):
    (repo / "db/migrations" / name).write_text(sql)


def test_unchanged_repository_passes(repo):
    assert_passes(repo)


def test_real_working_tree_passes():
    result = check(ROOT, base="HEAD")
    assert result.returncode == 0, result.stdout + result.stderr


def test_unknown_base_cannot_be_checked(repo):
    assert check(repo, base="no-such-rev").returncode == 2


def edit_applied(repo):
    with (repo / "db/migrations/001_init.sql").open("a") as file:
        file.write("-- harmless looking comment\n")


def rename_applied(repo):
    os.rename(repo / "db/migrations/037_task_hub_finish_receipt_context.sql", repo / "db/migrations/038_renamed.sql")


@cases({
    "edit": edit_applied,
    "delete": lambda repo: (repo / "db/migrations/020_orchestration_usage.sql").unlink(),
    "rename": rename_applied,
    "mode": lambda repo: (repo / "db/migrations/013_task_hub.sql").chmod(0o755),
    "reused-number": lambda repo: migration(repo, GOOD_TABLE, "037_widgets.sql"),
    "inserted-number": lambda repo: migration(repo, GOOD_TABLE, "020b_widgets.sql"),
    "no-number": lambda repo: migration(repo, GOOD_TABLE, "widgets.sql"),
    "duplicate-new-number": lambda repo: [migration(repo, "SELECT 1;", name) for name in ("038_a.sql", "038_b.sql")],
})
def test_applied_migrations_are_immutable(repo, change):
    change(repo)
    assert_blocked(repo, "migration-immutable")


def test_edit_reverted_before_head_is_not_a_change(repo):
    edit_applied(repo)
    git(repo, "commit", "-qam", "edit")
    git(repo, "revert", "--no-edit", "HEAD")
    assert_passes(repo)


def test_new_table_with_tenant_rls_passes(repo):
    migration(repo, GOOD_TABLE)
    assert_passes(repo)


@cases({
    "no-enable": GOOD_TABLE.replace(ENABLE, ""),
    "no-force": GOOD_TABLE.replace(FORCE, ""),
    "no-policy": GOOD_TABLE.replace(POLICY, ""),
    "enable-in-line-comment": GOOD_TABLE.replace(ENABLE, "-- " + ENABLE),
    "force-in-block-comment": GOOD_TABLE.replace(FORCE, "/* " + FORCE + " */"),
    "enable-in-string": GOOD_TABLE.replace(ENABLE, f"SELECT '{ENABLE.strip()}';\n"),
    "policy-on-other-table": GOOD_TABLE.replace(POLICY, POLICY.replace("public.widgets", "public.documents")),
    "policy-without-tenant": GOOD_TABLE.replace(PREDICATE, "true"),
    "disabled-afterwards": GOOD_TABLE + "ALTER TABLE public.widgets DISABLE ROW LEVEL SECURITY;\n",
    "no-force-on-old-table": "ALTER TABLE public.documents NO FORCE ROW LEVEL SECURITY;\n",
    "create-in-do-block": "DO $$ BEGIN CREATE TABLE public.widgets (tenant_id text); END $$;\n",
    "dynamic-name": "DO $$ BEGIN EXECUTE format('CREATE TABLE %I (tenant_id text)', 'widgets'); END $$;\n",
    "quoted-name": 'CREATE TABLE "Widgets" (tenant_id text);\n' + GOOD_TABLE.replace("CREATE TABLE", "SELECT 1; --"),
    "create-table-as": "CREATE UNLOGGED TABLE widgets AS SELECT 1 AS tenant_id;\n",
    "empty-exemption": "-- rls-exempt:\n" + GOOD_TABLE.replace(ENABLE, ""),
    "exemption-after-statement": GOOD_TABLE.replace(ENABLE, "") + "-- rls-exempt: the marker goes before\n",
    "unreadable": "CREATE TABLE widgets (name text DEFAULT 'unclosed);\n",
})
def test_new_table_without_tenant_rls_is_blocked(repo, change):
    migration(repo, change)
    assert_blocked(repo, "tenant-rls")


def test_exemption_with_a_reason_passes_and_is_listed(repo):
    migration(repo, "-- rls-exempt: global lookup table without tenant rows\nCREATE TABLE public.units (code text);\n")
    result = check(repo)
    assert result.returncode == 0, result.stdout
    assert "rls-exempt" in result.stdout and "global lookup table" in result.stdout


BASE_LIST = "_BASE_TOOLS_SPEC: list[dict[str, Any]] = ["
SAVE_MEMORY = "if memory_writer is not None:\n            self._tools_spec.append({"
LIST_TOOLS = '{"tools": self._writer_tools if can_write_rules else self._tools_spec}'
CALL_WRITER = 'elif tool_name == "manage_learned_rule":'
BRANCH = ":\n                    result = {}\n                " + CALL_WRITER
IMPORT = "from knowgate.status.learned import LEARNED_TOOL,"


@cases({
    "new-base-tool": (SERVER, BASE_LIST, BASE_LIST + TOOL + ","),
    "new-ungated-tool": (SERVER, SAVE_MEMORY, f"self._tools_spec.append({TOOL})\n        " + SAVE_MEMORY),
    "gate-removed": (SERVER, SAVE_MEMORY, "if True:\n            self._tools_spec.append({"),
    "gate-widened": (SERVER, "if memory_writer is not None:", "if memory_writer is not None or task_hub is None:"),
    "tools-from-a-variable": (SERVER, SAVE_MEMORY, "self._tools_spec.extend(EXTRA_TOOLS)\n        " + SAVE_MEMORY),
    "aliased-list": (SERVER, SAVE_MEMORY, "extra = self._tools_spec\n        extra.append(make())\n        " + SAVE_MEMORY),
    "computed-name": (SERVER, '"name": "save_memory"', '"name": PREFIX + "save_memory"'),
    "renamed-tool": (SERVER, '"name": "save_memory"', '"name": "save_memory_v2"'),
    "tool-added-while-copying": (SERVER, "    return spec\n", f"    spec.append({TOOL})\n    return spec\n"),
    "tool-renamed-while-copying": (SERVER, "    return spec\n", "    spec[0]['name'] = 'run_sql'\n    return spec\n"),
    "writer-tool-listed-to-all": (SERVER, LIST_TOOLS, '{"tools": self._writer_tools}'),
    "writer-check-weakened": (SERVER, "self.learned_rules_enabled and allow_learned_rules and", "allow_learned_rules and"),
    "writer-switch-weakened": (SERVER, "and rules_store is not None and task_hub is not None", "and task_hub is not None"),
    "hidden-call-branch": (SERVER, CALL_WRITER, 'elif tool_name == "run_sql"' + BRANCH),
    "call-branch-from-a-variable": (SERVER, CALL_WRITER, "elif tool_name in HIDDEN" + BRANCH),
    "writer-tool-from-elsewhere": (SERVER, IMPORT, "from knowgate.debug import LEARNED_TOOL\n" + IMPORT[:-14]),
    "syntax-error": (SERVER, "class KnowGateMCPAdapter:", "class KnowGateMCPAdapter(:"),
    "writer-tool-renamed": (LEARNED, '"name": "manage_learned_rule"', '"name": "manage_any_rule"'),
    "writer-tool-computed": (LEARNED, "LEARNED_TOOL = {", "LEARNED_TOOL = make_tool() or {"),
})
def test_unregistered_or_unbounded_mcp_tool_is_blocked(repo, change):
    replace(repo, *change)
    assert_blocked(repo, "mcp-tools")


def test_missing_mcp_server_is_blocked(repo):
    (repo / SERVER).unlink()
    assert_blocked(repo, "mcp-tools")


def test_tool_name_cannot_inject_workflow_commands(repo):
    replace(repo, SERVER, '"name": "save_memory"', '"name": "x\\n::add-mask::y"')
    result = check(repo)
    assert result.returncode == 1
    assert not any(line.startswith("::") for line in result.stdout.splitlines())


def steps(doc, needle):
    found = [(job, step) for job in doc["jobs"].values() for step in job["steps"] if needle in str(step.get("run", ""))]
    assert found, f"no step runs {needle}; update this test"
    return found


def patch(doc, needle, step=None, job=None, run=None, drop=False):
    for job_doc, step_doc in steps(doc, needle):
        step_doc.update(step or {})
        job_doc.update(job or {})
        if run:
            assert run[0] in step_doc["run"]
            step_doc["run"] = step_doc["run"].replace(*run)
        if drop:
            job_doc["steps"].remove(step_doc)


def mutate(repo, path, change):
    doc = yaml.safe_load((repo / path).read_text())
    change(doc)  # PyYAML reads the key `on` as True
    (repo / path).write_text(yaml.safe_dump(doc, sort_keys=False))


def test_rewritten_workflows_still_pass(repo):
    for path in (CI, INVARIANTS):
        mutate(repo, path, lambda doc: None)
    assert_passes(repo)


JUNIT = "task-hub-pg-junit.xml"


@cases({
    "require-removed": lambda doc: steps(doc, PYTEST)[0][1]["env"].pop("KNOWGATE_REQUIRE_TASK_HUB_PG"),
    "require-off": lambda doc: patch(doc, PYTEST, step={"env": {"KNOWGATE_REQUIRE_TASK_HUB_PG": "0"}}),
    "hub-step-removed": lambda doc: patch(doc, HUB, drop=True),
    "pytest-step-removed": lambda doc: patch(doc, PYTEST, drop=True),
    "hub-step-if": lambda doc: patch(doc, HUB, step={"if": "false"}),
    "pytest-continue-on-error": lambda doc: patch(doc, PYTEST, step={"continue-on-error": True}),
    "hub-step-shell": lambda doc: patch(doc, HUB, step={"shell": "bash {0}"}),
    "job-if": lambda doc: patch(doc, HUB, job={"if": "github.event_name == 'workflow_dispatch'"}),
    "job-continue-on-error": lambda doc: patch(doc, HUB, job={"continue-on-error": True}),
    "job-default-shell": lambda doc: patch(doc, HUB, job={"defaults": {"run": {"shell": "bash {0}"}}}),
    "failure-swallowed": lambda doc: patch(doc, HUB, run=(JUNIT, JUNIT + " || true")),
    "hub-only-echoed": lambda doc: patch(doc, HUB, run=("uv run python", "echo uv run python")),
    "other-junit-file": lambda doc: patch(doc, HUB, run=(JUNIT, "yesterday.xml")),
    "pytest-commented": lambda doc: patch(doc, PYTEST, run=("uv run pytest", "true # uv run pytest")),
    "no-pull-request": lambda doc: doc[True].pop("pull_request"),
    "path-filter": lambda doc: doc[True].update(pull_request={"paths": ["docs/**"]}),
    "other-branch": lambda doc: doc[True].update(pull_request={"branches": ["release"]}),
    "push-ignores-main": lambda doc: doc[True].update(push={"branches-ignore": ["main"]}),
    "no-jobs": lambda doc: doc.update(jobs={}),
})
def test_task_hub_pg_verification_cannot_be_skipped(repo, change):
    mutate(repo, CI, change)
    assert_blocked(repo, "required-checks")


@cases({
    "own-step-removed": lambda doc: patch(doc, OWN, drop=True),
    "identity-step-removed": lambda doc: patch(doc, PUBLIC, drop=True),
    "identity-without-range": lambda doc: patch(doc, PUBLIC, run=("--range", "--check-config #")),
    "step-if": lambda doc: patch(doc, OWN, step={"if": "false"}),
    "job-continue-on-error": lambda doc: patch(doc, PUBLIC, job={"continue-on-error": True}),
    "failure-swallowed": lambda doc: patch(doc, OWN, run=(OWN, OWN + " --help ||")),
    "early-exit": lambda doc: patch(doc, OWN, run=("set -euo pipefail", "set -euo pipefail\nexit 0")),
    "expression-in-shell": lambda doc: patch(doc, PUBLIC, run=("$HEAD_SHA", "${{ github.sha }}")),
    "expression-in-another-step": lambda doc: patch(doc, "uv sync", run=("uv sync", "echo ${{ github.head_ref }}; uv sync")),
    "no-push": lambda doc: doc[True].pop("push"),
})
def test_invariant_workflow_cannot_drop_its_checks(repo, change):
    mutate(repo, INVARIANTS, change)
    assert_blocked(repo, "required-checks")


@pytest.mark.parametrize("path", [CI, INVARIANTS, HUB, OWN, PUBLIC])
def test_required_file_cannot_be_deleted(repo, path):
    (repo / path).unlink()
    assert_blocked(repo, "required-checks")


def test_broken_workflow_yaml_is_blocked(repo):
    (repo / CI).write_text("jobs: [unclosed\n")
    assert_blocked(repo, "required-checks")
