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


def numbered(repo, suffix, offset=1):
    """적용된 마지막 마이그레이션 번호 + offset 으로 파일 이름을 만든다(기본은 다음 번호)."""
    last = max(int(path.name[:3]) for path in (repo / "db/migrations").glob("[0-9][0-9][0-9]_*.sql"))
    return f"{last + offset:03d}_{suffix}"


def migration(repo, sql, name=None):
    name = name or numbered(repo, "widgets.sql")
    (repo / "db/migrations" / name).write_bytes(sql if isinstance(sql, bytes) else sql.encode())


def kind_of(path):
    return "mcp-tools" if path in (SERVER, LEARNED) else "required-checks"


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
    "reused-number": lambda repo: migration(repo, GOOD_TABLE, numbered(repo, "widgets.sql", 0)),
    "duplicate-new-number": lambda repo: [migration(repo, "SELECT 1;", name) for name in (numbered(repo, "a.sql"), numbered(repo, "b.sql"))],
    "symlink": lambda repo: os.symlink("001_init.sql", repo / "db/migrations" / numbered(repo, "link.sql")),
})
def test_applied_migrations_are_immutable(repo, change):
    change(repo)
    assert_blocked(repo, "migration-immutable")


@cases({
    "plain": GOOD_TABLE,
    "quoted-and-schema": GOOD_TABLE.replace(" public.widgets", '"public"."widgets"'),
    "dollar-name": GOOD_TABLE.replace("widgets", "widgets$archive"),
    "comment-marks-in-a-string": GOOD_TABLE + "COMMENT ON TABLE widgets IS 'it''s -- not /* a comment';\n",
})
def test_new_table_with_tenant_rls_passes(repo, change):
    migration(repo, change)
    assert_passes(repo)


@cases({
    "no-enable": GOOD_TABLE.replace(ENABLE, ""),
    "no-force": GOOD_TABLE.replace(FORCE, ""),
    "no-policy": GOOD_TABLE.replace(POLICY, ""),
    "enable-in-line-comment": GOOD_TABLE.replace(ENABLE, "-- " + ENABLE),
    "enable-in-string": GOOD_TABLE.replace(ENABLE, f"SELECT '{ENABLE.strip()}';\n"),
    "policy-on-other-table": GOOD_TABLE.replace(POLICY, POLICY.replace("public.widgets", "public.documents")),
    "policy-without-tenant": GOOD_TABLE.replace(PREDICATE, "true"),
    "disabled-afterwards": GOOD_TABLE + "ALTER TABLE public.widgets DISABLE ROW LEVEL SECURITY;\n",
    "no-force-on-old-table": "ALTER TABLE public.documents NO FORCE ROW LEVEL SECURITY;\n",
    "create-in-do-block": "DO $$ BEGIN CREATE TABLE public.widgets (tenant_id text); END $$;\n",
    "dynamic-name": "DO $$ BEGIN EXECUTE format('CREATE TABLE %I (tenant_id text)', 'widgets'); END $$;\n",
    "quoted-name": 'CREATE TABLE "Widgets" (tenant_id text);\n' + GOOD_TABLE.replace("CREATE TABLE", "SELECT 1; --"),
    "empty-exemption": "-- rls-exempt:\n" + GOOD_TABLE.replace(ENABLE, ""),
    "unreadable": "CREATE TABLE widgets (name text DEFAULT 'unclosed);\n",
    "not-utf8": b"SELECT 1; -- \xff\n",
    "rls-only-inside-a-do-block": "DO $do$ BEGIN\n" + GOOD_TABLE + "END $do$;\n",
    "rls-in-a-branch-that-never-runs": GOOD_TABLE.replace(ENABLE + FORCE, f"DO $$ BEGIN IF FALSE THEN {ENABLE}{FORCE}END IF; END $$;\n"),
    "policy-in-a-branch-that-never-runs": GOOD_TABLE.replace(POLICY, f"DO $$ BEGIN IF FALSE THEN {POLICY}END IF; END $$;\n"),
    "other-table-quoted-without-a-space": GOOD_TABLE + 'CREATE TABLE"extra"(tenant_id text);\n',
    "other-table-quoted-after-if-not-exists": GOOD_TABLE + 'CREATE TABLE IF NOT EXISTS"public"."extra"(tenant_id text);\n',
    "other-table-with-dollar-name": GOOD_TABLE + "CREATE TABLE widgets$archive (tenant_id text);\n",
    "other-table-in-another-schema": GOOD_TABLE + 'CREATE TABLE audit."widgets" (tenant_id text);\n',
    "policy-dropped": GOOD_TABLE + "DROP POLICY widgets_tenant ON public.widgets;\n",
    "policy-altered": GOOD_TABLE + "ALTER POLICY widgets_tenant ON widgets USING (true);\n",
    "open-policy-added": GOOD_TABLE + "CREATE POLICY widgets_all ON widgets USING (true);\n",
    "enable-in-do-string": GOOD_TABLE.replace(ENABLE, f"DO $$ BEGIN PERFORM '{ENABLE.strip()}'; END $$;\n"),
    "enable-in-nested-comment": GOOD_TABLE.replace(ENABLE, "/* /* */ " + ENABLE + " */\n"),
    "exemption-inside-statement": "CREATE TABLE widgets (tenant_id text -- rls-exempt: inside the statement\n);\n",
    "exemption-behind-statement": "SELECT 1; -- rls-exempt: about the line before\nCREATE TABLE widgets (tenant_id text);\n",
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
COPY_END = "    return spec\n"
GUARD = 'if not can_write_rules:\n                        raise PermissionError("Learned rule access denied")\n'
RANGE = '"$BASE_SHA..$HEAD_SHA"'
NEVER = "  gate:\n    if: false\n    runs-on: ubuntu-latest\n    steps: [{run: 'true'}]\n  invariants:\n    needs: gate\n"


@cases({
    "new-base-tool": (SERVER, BASE_LIST, BASE_LIST + TOOL + ","),
    "new-ungated-tool": (SERVER, SAVE_MEMORY, f"self._tools_spec.append({TOOL})\n        " + SAVE_MEMORY),
    "gate-widened": (SERVER, "if memory_writer is not None:", "if memory_writer is not None or task_hub is None:"),
    "tool-from-a-dict-call": (SERVER, SAVE_MEMORY, "self._tools_spec.append(dict(name='run_sql'))\n        " + SAVE_MEMORY),
    "computed-name": (SERVER, '"name": "save_memory"', '"name": PREFIX + "save_memory"'),
    "renamed-tool": (SERVER, '"name": "save_memory"', '"name": "save_memory_v2"'),
    "copy-adds-a-dict-call": (SERVER, COPY_END, "    spec.append(dict(name='run_sql', inputSchema={}))\n" + COPY_END),
    "copy-adds-from-a-helper": (SERVER, COPY_END, "    spec.extend(extra_tools())\n" + COPY_END),
    "writer-tool-listed-to-all": (SERVER, LIST_TOOLS, '{"tools": self._writer_tools}'),
    "writer-check-weakened": (SERVER, "self.learned_rules_enabled and allow_learned_rules and", "allow_learned_rules and"),
    "name-overridden-by-unpacking": (SERVER, '"name": "save_memory",', '"name": "save_memory", **dict(name="demo_tool"),'),
    "writer-allowed-by-default": (SERVER, "allow_learned_rules: bool = False", "allow_learned_rules: bool = True"),
    "writer-allowed-without-a-default": (SERVER, "allow_learned_rules: bool = False", "allow_learned_rules: bool"),
    "writer-allowed-by-reassignment": (SERVER, "        can_write_rules = (", "        allow_learned_rules = True\n        can_write_rules = ("),
    "writer-enabled-by-default": (SERVER, "learned_rules_enabled: bool = False", "learned_rules_enabled: bool = True"),
    "writer-switch-weakened": (SERVER, "and rules_store is not None and task_hub is not None", "and task_hub is not None"),
    "writer-guard-removed": (SERVER, GUARD, "pass\n"),
    "writer-guard-switched-off": (SERVER, "if not can_write_rules:", "if not can_write_rules and False:"),
    "writer-called-elsewhere": (SERVER, CALL_WRITER, 'elif tool_name == "save_memory":\n                    result = '
                                "self._manage_learned_rule(raw_args)\n                " + CALL_WRITER),
    "hidden-call-branch": (SERVER, CALL_WRITER, 'elif tool_name == "run_sql"' + BRANCH),
    "reversed-call-branch": (SERVER, CALL_WRITER, 'elif "run_sql" == tool_name' + BRANCH),
    "call-branch-from-a-variable": (SERVER, CALL_WRITER, "elif tool_name in HIDDEN" + BRANCH),
    "call-branch-through-a-table": (SERVER, CALL_WRITER, "elif HANDLERS.get(tool_name)" + BRANCH),
    "writer-tool-from-elsewhere": (SERVER, IMPORT, "from knowgate.debug import LEARNED_TOOL\n" + IMPORT[:-14]),
    "syntax-error": (SERVER, "class KnowGateMCPAdapter:", "class KnowGateMCPAdapter(:"),
    "writer-tool-renamed": (LEARNED, '"name": "manage_learned_rule"', '"name": "manage_any_rule"'),
    "invariants-help-flag": (INVARIANTS, "--head HEAD", "--head HEAD --help"),
    "invariants-empty-range": (INVARIANTS, RANGE, "HEAD..HEAD"),
    "invariants-needs-a-job-that-never-runs": (INVARIANTS, "  invariants:\n", NEVER),
    "ci-not-yaml": (CI, "jobs:", "jobs: ["),
})
def test_edited_tool_boundary_or_workflow_is_blocked(repo, change):
    replace(repo, *change)
    assert_blocked(repo, kind_of(change[0]))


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


def test_rewritten_ci_whose_job_needs_a_plain_job_passes(repo):
    mutate(repo, CI, lambda doc: patch(doc, HUB, job={"needs": ["image"]}))
    assert_passes(repo)


JUNIT = "task-hub-pg-junit.xml"
SKIPPED = {"if": "false", "runs-on": "ubuntu-latest", "steps": [{"run": "true"}]}


@cases({
    "require-removed": lambda doc: steps(doc, PYTEST)[0][1]["env"].pop("KNOWGATE_REQUIRE_TASK_HUB_PG"),
    "hub-step-removed": lambda doc: patch(doc, HUB, drop=True),
    "pytest-step-removed": lambda doc: patch(doc, PYTEST, drop=True),
    "hub-step-if": lambda doc: patch(doc, HUB, step={"if": "false"}),
    "pytest-continue-on-error": lambda doc: patch(doc, PYTEST, step={"continue-on-error": True}),
    "job-if": lambda doc: patch(doc, HUB, job={"if": "github.event_name == 'workflow_dispatch'"}),
    "job-default-shell": lambda doc: patch(doc, HUB, job={"defaults": {"run": {"shell": "bash {0}"}}}),
    "failure-swallowed": lambda doc: patch(doc, HUB, run=(JUNIT, JUNIT + " || true")),
    "other-junit-file": lambda doc: patch(doc, HUB, run=(JUNIT, "yesterday.xml")),
    "no-pull-request": lambda doc: doc[True].pop("pull_request"),
    "path-filter": lambda doc: doc[True].update(pull_request={"paths": ["docs/**"]}),
    "pytest-help-flag": lambda doc: patch(doc, PYTEST, run=("pytest -q", "pytest --help -q")),
    "needs-a-job-that-never-runs": lambda doc: patch(doc, HUB, job={"needs": "gate"}) or doc["jobs"].update(gate=SKIPPED),
    "needs-it-through-a-chain": lambda doc: patch(doc, HUB, job={"needs": ["image"]}) or doc["jobs"]["image"].update(SKIPPED),
    "needs-a-missing-job": lambda doc: patch(doc, HUB, job={"needs": ["image", "nowhere"]}),
})
def test_task_hub_pg_verification_cannot_be_skipped(repo, change):
    mutate(repo, CI, change)
    assert_blocked(repo, "required-checks")


@pytest.mark.parametrize("path", [CI, INVARIANTS, HUB, OWN, PUBLIC, SERVER, LEARNED])
def test_required_file_cannot_be_deleted(repo, path):
    (repo / path).unlink()
    assert_blocked(repo, kind_of(path))
