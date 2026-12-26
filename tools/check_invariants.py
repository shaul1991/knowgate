#!/usr/bin/env python3
"""Stop a change that breaks one of four rules the rest of the project relies on.

    tools/check_invariants.py [--base <rev>] [--head <rev>]

BASE is what is already published (default origin/main). HEAD is the change; without --head
the working tree is read, so this also runs before a commit.

[migration-immutable] A migration that BASE has is never edited, deleted or renamed. A new one is
  named NNN_words.sql with a number above every one BASE has.
[tenant-rls] A table created by a new migration gets, in the same file, ENABLE and FORCE ROW LEVEL
  SECURITY and a policy that compares tenant_id with current_setting(...). A new migration does
  not turn either off. A real exception passes with a reason in a comment right before the
  statement, and is listed for the owner to confirm:
      -- rls-exempt: global lookup table without tenant rows
[mcp-tools] src/knowgate/mcp/server.py declares exactly the tools in REGISTERED_TOOLS below, each
  under its registered condition, and its tool lists are used only by the statements in WIRING.
  Adding or re-gating a tool means changing this file too, where a reviewer sees it.
[required-checks] ci.yml still runs pytest with KNOWGATE_REQUIRE_TASK_HUB_PG=1 and then
  tests/hub_pg.py on its JUnit file, and invariants.yml still runs this check and
  check_public_identity.py --range, in steps that cannot be skipped or have a failure ignored.

This reads text and runs nothing. It does not look inside SQL function bodies or follow tool lists
into other modules. A pull request can edit this file too; a reviewer has to look at that edit.

Exit status: 0 nothing found, 1 a rule is broken, 2 the check could not run.
"""

import argparse
import ast
import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    yaml = None

MIGRATIONS = "db/migrations"
MIGRATION_NAME = re.compile(MIGRATIONS + r"/(\d{3})_\w+\.sql")
EXEMPT = re.compile(r"rls-exempt:\s*(\S.*)")
POLICY = re.compile(r"\bCREATE POLICY [\w%]+ ON (?:ONLY )?([\w.%]+)(.*)", re.IGNORECASE)
QUOTED_TABLE = re.compile(r'(?i:\bTABLE\s+(?:IF\s+(?:NOT\s+)?EXISTS\s+)?(?:ONLY\s+)?)(?:[\w"]+\.)?"[^"]*[^a-z0-9_"]')
ROW_SECURITY_OFF = re.compile(r"\b(?:DISABLE|NO FORCE) ROW LEVEL SECURITY\b", re.IGNORECASE)
RLS_PARTS = {
    "ENABLE ROW LEVEL SECURITY": re.compile(r"\bENABLE ROW LEVEL SECURITY\b", re.IGNORECASE),
    "FORCE ROW LEVEL SECURITY": re.compile(r"(?<!NO )\bFORCE ROW LEVEL SECURITY\b", re.IGNORECASE),
}
TENANT_POLICY = "a policy comparing tenant_id with current_setting(...)"

SERVER = "src/knowgate/mcp/server.py"
LEARNED = "src/knowgate/status/learned.py"
LEARNED_MODULE = "knowgate.status.learned"
TASK_HUB = "task_hub is not None"
# Tool name -> the condition in KnowGateMCPAdapter.__init__ under which it is listed.
REGISTERED_TOOLS = {
    "ask_knowgate": "always",
    "list_knowgate_documents": "always",
    "verify_knowgate_document": "always",
    "report_knowgate_wrong_answer": "always",
    "get_knowgate_skills": "resolve_skills is not None",
    "list_tasks": TASK_HUB,
    "get_task_context": TASK_HUB,
    "create_task": TASK_HUB,
    "claim_task": TASK_HUB,
    "handoff_task": TASK_HUB,
    "complete_task": TASK_HUB,
    "save_memory": "memory_writer is not None",
    "get_operating_rules": "rules_store is not None",
}
WRITER_TOOL = "manage_learned_rule"  # LEARNED_TOOL, listed only as WIRING below allows
TOOL_LISTS = {"_BASE_TOOLS_SPEC", "TOOLS_SPEC", "_tools_spec", "_writer_tools", "LEARNED_TOOL"}
TOOL_LISTS |= {"learned_rules_enabled", "can_write_rules"}  # who is shown and may call the writer tool
# Every other statement that touches a tool list or the writer switch, as ast.unparse prints it.
WIRING = {
    "spec = copy.deepcopy(_BASE_TOOLS_SPEC)",
    "TOOLS_SPEC = build_tools_spec(IdentityDefaults())",
    "self._tools_spec = build_tools_spec(self.defaults, allow_multi_workspace=self.allow_multi_workspace)",
    "self.learned_rules_enabled = learned_rules_enabled and rules_store is not None and (task_hub is not None)",
    "self._writer_tools = [*self._tools_spec, LEARNED_TOOL] if self.learned_rules_enabled else self._tools_spec",
    ("self.tools_hash = hashlib.sha256(json.dumps(self._writer_tools, sort_keys=True, ensure_ascii=False)"
     ".encode('utf-8')).hexdigest()[:12]"),
    ("can_write_rules = self.learned_rules_enabled and allow_learned_rules and (caller_user == self.defaults.user_id)"
     " and (caller_tenant == self.defaults.tenant_id) and (caller_membership is None)"
     " and (caller_allowed_workspaces is None)"),
    "return self._ok(req_id, {'tools': self._writer_tools if can_write_rules else self._tools_spec})",
    "not can_write_rules",
}

CI = ".github/workflows/ci.yml"
INVARIANTS = ".github/workflows/invariants.yml"
HUB_PG = "tests/hub_pg.py"
OWN = "tools/check_invariants.py"
PUBLIC_IDENTITY = "tools/check_public_identity.py"
REQUIRE = "KNOWGATE_REQUIRE_TASK_HUB_PG"
STEP_KEYS = {"name", "id", "env", "run"}
UNSKIPPABLE = "the step may only have name, id, env and run, and its job no `if`, `continue-on-error` or `defaults`"
UV = r"(?:uv run (?:--frozen )?)?"
ARGUMENTS = r'(?: [\w./=:"$^{}~+-]+)*'  # no pipe, redirect, comment, substitution or second command
PYTEST = re.compile(UV + r"(?:python3? -m )?pytest" + ARGUMENTS)
JUNIT = re.compile(r" --junitxml=([\w./-]+)(?= |$)")
RUN_HUB_PG = re.compile(UV + r"python3? tests/hub_pg\.py ([\w./-]+)")
RUN_OWN = re.compile(UV + r"python3? tools/check_invariants\.py" + ARGUMENTS)
RUN_PUBLIC_IDENTITY = re.compile(UV + r"python3? tools/check_public_identity\.py" + ARGUMENTS)


class CannotCheck(Exception):
    pass


def git(*args):
    result = subprocess.run(["git", "-c", "core.quotePath=off", *args], capture_output=True, check=False)
    if result.returncode:
        raise CannotCheck(f"git {args[0]} failed: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout.decode(errors="replace")


class Tree:
    """The repository at a commit, or the working tree when rev is None."""

    def __init__(self, rev):
        self.rev = rev

    def read(self, path):
        if self.rev is None:
            try:
                return Path(path).read_text(errors="replace")
            except OSError:
                return None
        try:
            return git("show", f"{self.rev}:{path}")
        except CannotCheck:
            return None

    def migrations(self):
        """Return {path: mode and blob id} for every file under db/migrations."""
        if self.rev is not None:
            entries = git("ls-tree", "-r", "-z", "--full-tree", self.rev, "--", MIGRATIONS).split("\0")
            return {path: meta for meta, _, path in (entry.partition("\t") for entry in entries if entry)}
        paths = sorted(str(path) for path in Path(MIGRATIONS).rglob("*") if path.is_symlink() or path.is_file())
        ids = git("hash-object", "--", *paths).split() if paths else []
        if len(ids) != len(paths):
            raise CannotCheck("git hash-object did not return one id for each migration")
        modes = ["120000" if os.path.islink(path) else "100755" if os.access(path, os.X_OK) else "100644" for path in paths]
        return {path: f"{mode} blob {blob}" for path, mode, blob in zip(paths, modes, ids, strict=True)}


def check_migrations(base, head):
    """Return (problems, paths of the migrations HEAD adds)."""
    old, new, found = base.migrations(), head.migrations(), []
    for path in sorted(old):
        if path not in new:
            found.append((path, "an applied migration was deleted or renamed"))
        elif new[path] != old[path]:
            found.append((path, "an applied migration was edited; add a new numbered file instead"))
    last = max((int(match[1]) for match in map(MIGRATION_NAME.fullmatch, old) if match), default=0)
    added, numbers = sorted(set(new) - set(old)), {}
    for path in added:
        match = MIGRATION_NAME.fullmatch(path)
        if not match:
            found.append((path, "a new migration must be named NNN_words.sql"))
        elif int(match[1]) <= last:
            found.append((path, f"a new migration must be numbered above {last:03d}, the last applied one"))
        elif int(match[1]) in numbers:
            found.append((path, f"has the same number as {numbers[int(match[1])]}"))
        else:
            numbers[int(match[1])] = path
    return found, added


def sql_reader():
    """tools/check_new_migrations.py already splits SQL into statements, DO bodies included."""
    spec = importlib.util.spec_from_file_location("sql_reader", Path(__file__).with_name("check_new_migrations.py"))
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except (OSError, SyntaxError) as error:
        raise CannotCheck(f"tools/check_new_migrations.py cannot be loaded: {error}")
    return module


def check_rls(sql, reader):
    """Return ([problem], [exemption]) for one new migration."""
    try:
        statements = list(reader.statements(sql))
    except reader.CannotCheck as error:
        return [f"cannot be read, so its tables cannot be checked: {error}"], []
    created, have, found, notes = {}, {part: set() for part in (*RLS_PARTS, TENANT_POLICY)}, [], []
    if QUOTED_TABLE.search(sql):  # "Widgets" and widgets are two tables, and the reader cannot tell them apart
        found.append("names a table in quotes with capitals or symbols; use a plain lowercase name")

    def report(line, reason, problem):
        if reason:
            notes.append(f"line {line}: {problem} (rls-exempt: {reason}; the owner must confirm before merging)")
        else:
            found.append(f"line {line}: {problem}")

    for line, text, comments in statements:
        reason = next((match[1].strip() for comment in comments if (match := EXEMPT.search(comment))), None)
        for match in reader.CREATE_TABLE.finditer(text):
            name = reader.table_name(match[1])
            if "%" in name:
                report(line, reason, "creates a table whose name cannot be read, so its row security is unknown")
            else:
                created.setdefault(name, (line, reason))
        for match in reader.ALTER_TABLE.finditer(text):
            if ROW_SECURITY_OFF.search(match[2]):
                report(line, reason, f"turns row level security off for {match[1]}")
            for part, pattern in RLS_PARTS.items():
                if pattern.search(match[2]):
                    have[part].add(reader.table_name(match[1]))
        for match in POLICY.finditer(text):
            if re.search(r"\btenant_id\b", match[2]) and re.search(r"\bcurrent_setting\b", match[2]):
                have[TENANT_POLICY].add(reader.table_name(match[1]))
    for name, (line, reason) in created.items():
        missing = [part for part, tables in have.items() if name not in tables]
        if missing:
            report(line, reason, f"creates table {name} without " + ", ".join(missing))
    return found, notes


def is_tool(node):
    return isinstance(node, ast.Dict) and any(getattr(key, "value", None) == "inputSchema" for key in node.keys)


def tool_name(node):
    names = [value for key, value in zip(node.keys, node.values, strict=True) if getattr(key, "value", None) == "name"]
    plain = len(names) == 1 and isinstance(names[0], ast.Constant) and isinstance(names[0].value, str)
    return names[0].value if plain else None


def mentions_tool_list(node):
    return any(getattr(item, "id", getattr(item, "attr", None)) in TOOL_LISTS for item in ast.walk(node))


def registration(statement, parents):
    """Return (tool dicts, condition) when the statement lists literal tools in a known place."""
    value = getattr(statement, "value", None)
    if isinstance(statement, (ast.Assign, ast.AnnAssign)) and isinstance(parents[statement], ast.Module):
        targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
        if [ast.unparse(target) for target in targets] == ["_BASE_TOOLS_SPEC"] and isinstance(value, ast.List):
            return value.elts, "always"
    if not (isinstance(statement, ast.Expr) and isinstance(value, ast.Call) and not value.keywords
            and len(value.args) == 1 and isinstance(value.func, ast.Attribute)
            and ast.unparse(value.func) in ("self._tools_spec.append", "self._tools_spec.extend")):
        return None
    tools = [value.args[0]] if value.func.attr == "append" else getattr(value.args[0], "elts", None)
    if tools is None:
        return None
    conditions, node = [], statement
    while not isinstance(parents[node], (ast.FunctionDef, ast.Module)):
        parent = parents[node]
        if not isinstance(parent, ast.If):
            return None
        conditions.append(ast.unparse(parent.test) if node in parent.body else "else")
        node = parent
    function = parents[node]
    if getattr(function, "name", None) != "__init__" or getattr(parents[function], "name", None) != "KnowGateMCPAdapter":
        return None
    return tools, " and ".join(reversed(conditions)) or "always"


def parse(head, path):
    source = head.read(path)
    if source is None:
        return None, "is missing"
    try:
        return ast.parse(source), None
    except (SyntaxError, ValueError) as error:
        return None, f"cannot be parsed: {error.msg if isinstance(error, SyntaxError) else error}"


def check_mcp(head):
    tree, problem = parse(head, SERVER)
    if tree is None:
        return [(SERVER, problem)]
    found = []

    def add(node, message):
        found.append((SERVER, f"line {node.lineno}: {message}"))

    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    declared, accepted = {}, set()
    for statement in ast.walk(tree):
        if isinstance(statement, (ast.Import, ast.ImportFrom)):
            for alias in statement.names:
                expected = getattr(statement, "module", None) == LEARNED_MODULE and alias.name == "LEARNED_TOOL"
                if {alias.name, alias.asname} & TOOL_LISTS and not (expected and alias.asname is None):
                    add(statement, f"{alias.asname or alias.name} must be LEARNED_TOOL from {LEARNED_MODULE}")
            continue
        if not isinstance(statement, ast.stmt):
            continue
        own = [child for child in ast.iter_child_nodes(statement)
               if not isinstance(child, (ast.stmt, ast.excepthandler, ast.match_case))]
        if not any(map(mentions_tool_list, own)):
            continue
        listed = registration(statement, parents)
        if listed and all(map(is_tool, listed[0])):
            for tool in listed[0]:
                accepted.add(tool)
                name = tool_name(tool)
                if name is None:
                    add(tool, "a tool name must be a plain string")
                elif name in declared:
                    add(tool, f"tool {name} is declared twice")
                else:
                    declared[name] = (tool, listed[1])
        elif (ast.unparse(statement) if len(own) == len(list(ast.iter_child_nodes(statement)))
              else " ".join(map(ast.unparse, own))) not in WIRING:
            add(statement, "a tool list or the writer switch is used in a way that is not registered in WIRING: "
                + ast.unparse(statement).splitlines()[0][:100])
    for node in ast.walk(tree):
        if is_tool(node) and node not in accepted:
            add(node, f"tool {tool_name(node)} is defined outside the registered tool lists")
        elif (isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del))
              and isinstance(node.slice, ast.Constant) and node.slice.value in ("name", "inputSchema")):
            add(node, "a tool is renamed or reshaped after it was declared")
        elif isinstance(node, ast.Compare) and isinstance(node.left, ast.Name) and node.left.id in ("tool_name", "name"):
            for comparator in node.comparators:
                items = comparator.elts if isinstance(comparator, (ast.Tuple, ast.List, ast.Set)) else [comparator]
                for item in items:
                    if not (isinstance(item, ast.Constant) and isinstance(item.value, str)):
                        add(node, "a tool call is matched against something that is not a plain string")
                    elif item.value not in REGISTERED_TOOLS and item.value != WRITER_TOOL:
                        add(node, f"tools/call handles {item.value}, which is not a registered tool")
    for name, (tool, condition) in declared.items():
        if name not in REGISTERED_TOOLS:
            add(tool, f"tool {name} is not registered in {OWN}")
        elif condition != REGISTERED_TOOLS[name]:
            add(tool, f"tool {name} is listed when [{condition}]; it is registered for [{REGISTERED_TOOLS[name]}]")
    for name in REGISTERED_TOOLS.keys() - declared.keys():
        found.append((SERVER, f"registered tool {name} is no longer declared; update {OWN} in the same change"))

    tree, problem = parse(head, LEARNED)
    if tree is None:
        return [*found, (LEARNED, problem)]
    uses = [node for node in ast.walk(tree) if isinstance(node, ast.Name) and node.id == "LEARNED_TOOL"]
    values = [node.value for node in tree.body if isinstance(node, ast.Assign)
              and [ast.unparse(target) for target in node.targets] == ["LEARNED_TOOL"]]
    if len(uses) != 1 or len(values) != 1 or not is_tool(values[0]) or tool_name(values[0]) != WRITER_TOOL:
        found.append((LEARNED, f"LEARNED_TOOL must be defined once, as the literal tool {WRITER_TOOL}"))
    return found


def workflow(head, path):
    """Return (document, problems). The document is None when it cannot be used."""
    if yaml is None:
        raise CannotCheck("PyYAML is needed to read the workflows; run this with `uv run`")
    text = head.read(path)
    if text is None:
        return None, ["is missing"]
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return None, ["is not valid YAML"]
    if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict):
        return None, ["has no jobs"]
    found = []
    events = doc.get(True, doc.get("on"))  # YAML 1.1 reads the key `on` as true
    for event in ("push", "pull_request"):
        if not isinstance(events, dict) or event not in events:
            found.append(f"must run on {event} (write `on:` as a mapping)")
            continue
        config = events[event] or {}
        branches = config.get("branches", ["main"]) if isinstance(config, dict) else []
        if not isinstance(config, dict) or set(config) - {"branches"} or "main" not in (
            branches if isinstance(branches, list) else [branches]
        ):
            found.append(f"on.{event} may only be limited by `branches`, and that has to include main")
    return doc, found


def strict_steps(doc):
    """Yield (job, script lines, environment) for the steps that always run and whose failure counts."""
    if "defaults" in doc:
        return
    for job_id, job in doc["jobs"].items():
        if not isinstance(job, dict) or {"if", "continue-on-error", "defaults"} & set(job):
            continue
        for step in job.get("steps") or []:
            if isinstance(step, dict) and set(step) <= STEP_KEYS and isinstance(step.get("run"), str):
                levels = [level.get("env") for level in (doc, job, step)]
                env = {key: value for level in levels if isinstance(level, dict) for key, value in level.items()}
                yield job_id, [line.strip() for line in step["run"].splitlines() if line.strip()], env


def only_command(lines, pattern):
    """Match when the script is that one command, optionally after `set -euo pipefail`."""
    rest = [line for line in lines if line != "set -euo pipefail"]
    return pattern.fullmatch(rest[0]) if len(rest) == 1 and "${{" not in rest[0] else None


def check_required(head):
    found = [(path, "is missing") for path in (HUB_PG, OWN, PUBLIC_IDENTITY) if head.read(path) is None]
    doc, problems = workflow(head, CI)
    if doc:
        junit_files, verified = {}, False
        for job, lines, env in strict_steps(doc):
            if (match := only_command(lines, PYTEST)) and str(env.get(REQUIRE)) == "1":
                junit_files.setdefault(job, set()).update(JUNIT.findall(match[0]))
            elif (match := only_command(lines, RUN_HUB_PG)) and match[1] in junit_files.get(job, ()):
                verified = True
        if not verified:
            problems.append(f"needs a step that runs only pytest with {REQUIRE}=1 and --junitxml=<file>, then in "
                            f"the same job a step that runs only `python {HUB_PG} <file>`; {UNSKIPPABLE}")
    found += [(CI, problem) for problem in problems]
    doc, problems = workflow(head, INVARIANTS)
    if doc:
        scripts = [lines for _, lines, _ in strict_steps(doc)]
        if not any(only_command(lines, RUN_OWN) for lines in scripts):
            problems.append(f"needs a step that runs only {OWN}; {UNSKIPPABLE}")
        if not any((match := only_command(lines, RUN_PUBLIC_IDENTITY)) and " --range " in match[0] for lines in scripts):
            problems.append(f"needs a step that runs only {PUBLIC_IDENTITY} --range; {UNSKIPPABLE}")
        jobs = [job for job in doc["jobs"].values() if isinstance(job, dict)]
        steps = [step for job in jobs for step in job.get("steps") or [] if isinstance(step, dict)]
        if any("${{" in str(step.get("run", "")) for step in steps):
            problems.append("a `run` script must take ${{ ... }} values through `env:`, not inline")
    return found + [(INVARIANTS, problem) for problem in problems]


def check(base, head):
    """Return ([(kind, path, problem)], [(kind, path, exemption)])."""
    immutable, added = check_migrations(base, head)
    found, notes = [("migration-immutable", *item) for item in immutable], []
    reader = sql_reader() if added else None
    for path in added:
        problems, exemptions = check_rls(head.read(path) or "", reader)
        found += [("tenant-rls", path, problem) for problem in problems]
        notes += [("tenant-rls", path, exemption) for exemption in exemptions]
    found += [("mcp-tools", *item) for item in check_mcp(head)]
    found += [("required-checks", *item) for item in check_required(head)]
    return found, notes


def printable(text):
    """Keep one finding on one line, so text from the change cannot start a workflow command."""
    return re.sub(r"[\x00-\x1f\x7f\u2028\u2029]", lambda match: f"\\x{ord(match[0]):02x}", text)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", default="origin/main", metavar="REV")
    parser.add_argument("--head", metavar="REV", help="default: the working tree")
    args = parser.parse_args()
    try:
        os.chdir(git("rev-parse", "--show-toplevel").rstrip("\n"))
        for rev in filter(None, (args.base, args.head)):
            git("rev-parse", "--verify", "--quiet", "--end-of-options", f"{rev}^{{commit}}")
        found, notes = check(Tree(args.base), Tree(args.head))
    except CannotCheck as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    for kind, path, note in notes:
        print(printable(f"NOTE [{kind}] {path}: {note}"))
    for kind, path, problem in found:
        print(printable(f"[{kind}] {path}: {problem}"))
    if found:
        print(f"{len(found)} invariant violation(s). See the top of {OWN} for each rule.")
        return 1
    print(f"Invariants hold: {args.base}..{args.head or 'working tree'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
