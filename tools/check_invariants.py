#!/usr/bin/env python3
"""Stop a change that breaks one of four rules the rest of the project relies on.

    tools/check_invariants.py [--base <rev>] [--head <rev>]     (default: origin/main, the working tree)

[migration-immutable] A migration that BASE has is never edited, deleted or renamed. A new one is a
  regular UTF-8 file named NNN_words.sql with a number above every one BASE has.
[tenant-rls] A table created by a new migration gets, in the same file, ENABLE and FORCE ROW LEVEL
  SECURITY and a policy that compares tenant_id with current_setting(...). A new migration does
  not turn row security off, drop a policy without creating it again, add a policy without that
  comparison, keep statements in strings or EXECUTE, or set row security or a policy inside a DO
  block. A real exception passes with a reason on its own line right before the statement:
      -- rls-exempt: global lookup table without tenant rows
[mcp-tools] src/knowgate/mcp/server.py declares exactly the tools in REGISTERED_TOOLS below, each
  under its registered condition. Its tool lists, the writer switch and the writer call appear
  only as the statements in WIRING, and build_tools_spec is the registered one.
[required-checks] ci.yml still runs `pytest -q --junitxml=<file>` with KNOWGATE_REQUIRE_TASK_HUB_PG=1
  and then tests/hub_pg.py on that file, in a job that always runs. invariants.yml, which runs
  this check and check_public_identity.py --range, is byte for byte the registered file.

This reads text and runs nothing. It does not see SELECT ... INTO or tool lists in other modules.

Exit status: 0 nothing found, 1 a rule is broken, 2 the check could not run.
"""

import argparse
import ast
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

MIGRATIONS = "db/migrations"
MIGRATION_NAME = re.compile(MIGRATIONS + r"/(\d{3})_\w+\.sql")
EXEMPT = re.compile(r"--\s*rls-exempt:\s*(\S.*)")
SQL_TOKEN = re.compile(
    r"""(?P<line>--[^\n]*)|(?P<block>/\*)|(?P<string>(?<![\w$])[eE]'(?:[^'\\]|\\.|'')*'|'(?:[^']|'')*')"""
    r"""|(?P<dollar>(?<![\w$])\$(?:[^\W\d]\w*)?\$)|(?P<name>"(?:[^"]|"")*")|(?P<end>;)|(?P<open>['"])|.""", re.DOTALL
)
HIDDEN_SQL = re.compile(  # text in a string that could be a statement this check has to see
    r"\b(?:create|alter|drop)\s+(?:\w+\s+){0,2}?(?:table|policy)\b|\brow\s+level\s+security\b|\bexecute\b", re.IGNORECASE
)
NAME = r"([\w.$]+)"  # read_sql has removed the quotes and lowercased it
CREATE_TABLE = re.compile(rf"\bcreate (?:\w+ ){{0,2}}?table (?:if not exists )?{NAME}")
ALTER_TABLE = re.compile(rf"\balter table (?:if exists )?(?:only )?{NAME}(?: ?\*)? ([^;]*)")
POLICY = re.compile(rf"\b(create|drop) policy (?:if exists )?([\w$]+) on {NAME}([^;]*)")
RLS_PARTS = {
    "ENABLE ROW LEVEL SECURITY": re.compile(r"\benable row level security\b"),
    "FORCE ROW LEVEL SECURITY": re.compile(r"(?<!no )\bforce row level security\b"),
}
IN_DO = re.compile(r"\benable row level security\b|(?<!no )\bforce row level security\b|\bcreate policy\b")
TENANT_POLICY = "a policy comparing tenant_id with current_setting(...)"
FORBIDDEN = [(re.compile(pattern), problem) for pattern, problem in (
    (r"\b(?:disable|no force) row level security\b", "turns row level security off"),
    (r"\balter policy\b", "changes an existing policy"),
    (r"\bexecute\b(?! on\b| function\b| procedure\b)", "runs SQL built at run time, which cannot be checked"),
    ("\x01", "keeps a table, policy or EXECUTE statement in a string, which cannot be checked"),
    ("\x02", "names something in quotes with capitals or symbols; use a plain lowercase name"),
    ("\x03", "sets row security or a policy inside a DO block, where it may never run; make it a statement of its own"),
)]

SERVER = "src/knowgate/mcp/server.py"
LEARNED = "src/knowgate/status/learned.py"
LEARNED_MODULE = "knowgate.status.learned"
TASK_TOOLS = ("list_tasks", "get_task_context", "create_task", "claim_task", "handoff_task", "complete_task")
# Tool name -> the condition in KnowGateMCPAdapter.__init__ under which it is listed.
REGISTERED_TOOLS = {
    **dict.fromkeys(("ask_knowgate", "list_knowgate_documents", "verify_knowgate_document"), "always"),
    "report_knowgate_wrong_answer": "always",
    "get_knowgate_skills": "resolve_skills is not None",
    **dict.fromkeys(TASK_TOOLS, "task_hub is not None"),
    "save_memory": "memory_writer is not None",
    "get_operating_rules": "rules_store is not None",
    "record_project_log": "record_project_log is not None",
}
WRITER_TOOL = "manage_learned_rule"  # LEARNED_TOOL, listed and called only as WIRING and WRITER_BRANCH allow
WRITER_SWITCHES = ("learned_rules_enabled", "allow_learned_rules")  # parameters; both must default to False
TOOL_LISTS = {"_BASE_TOOLS_SPEC", "TOOLS_SPEC", "_tools_spec", "_writer_tools", "LEARNED_TOOL",  # and who may see or call it:
              *WRITER_SWITCHES, "can_write_rules", "_manage_learned_rule"}
# Every other statement that touches one of those, as ast.unparse prints it. Each has to be there exactly once.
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
    "result = self._manage_learned_rule(raw_args)",
}
WRITER_BRANCH = (f"if tool_name == '{WRITER_TOOL}':\n    if not can_write_rules:\n        raise PermissionError("
                 "'Learned rule access denied')\n    result = self._manage_learned_rule(raw_args)\n")
BUILD_TOOLS_SPEC = "c18790267a005e58"  # sha256 of ast.unparse(build_tools_spec), which may only fill in defaults
TOOL_NAME_CALLS = {"isinstance", "logger.warning", "self._dispatch_tool", "self._dispatch_task_tool"}

CI = ".github/workflows/ci.yml"
INVARIANTS = ".github/workflows/invariants.yml"
INVARIANTS_DIGEST = "0c575f754186966f"  # sha256 of that file; a step, flag, `if` or `needs` cannot change unseen
HUB_PG = "tests/hub_pg.py"
OWN = "tools/check_invariants.py"
PUBLIC_IDENTITY = "tools/check_public_identity.py"
REQUIRE = "KNOWGATE_REQUIRE_TASK_HUB_PG"
STEP_KEYS = {"name", "id", "env", "run"}
JOB_GUARDS = {"if", "continue-on-error", "defaults"}
UV = r"(?:uv run (?:--frozen )?)?"
PYTEST = re.compile(UV + r"pytest -q --junitxml=(\w[\w./-]*\.xml)")  # no other flag: --help would test nothing
RUN_HUB_PG = re.compile(UV + r"python3? tests/hub_pg\.py (\w[\w./-]*\.xml)")


class CannotCheck(Exception):
    pass


def git(*args):
    result = subprocess.run(["git", "-c", "core.quotePath=off", *args], capture_output=True, check=False)
    if result.returncode:
        raise CannotCheck(f"git {args[0]} failed: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout.decode()  # strict: text that is not UTF-8 is not guessed at


def read(rev, path):
    """Return the text at that commit (the working tree for None), or None when it is missing or not UTF-8."""
    try:
        return Path(path).read_text(encoding="utf-8") if rev is None else git("show", f"{rev}:{path}")
    except (OSError, ValueError, CannotCheck):
        return None


def migrations(rev):
    """Return {path: mode and blob id} for every file under db/migrations."""
    if rev is not None:
        entries = git("ls-tree", "-r", "-z", "--full-tree", rev, "--", MIGRATIONS).split("\0")
        return {path: meta for meta, _, path in (entry.partition("\t") for entry in entries if entry)}
    paths = sorted(str(path) for path in Path(MIGRATIONS).rglob("*") if path.is_symlink() or not path.is_dir())
    ids = git("hash-object", "--", *paths).split() if paths else []
    modes = ["120000" if os.path.islink(path) else "100755" if os.access(path, os.X_OK) else "100644" for path in paths]
    return {path: f"{mode} blob {blob}" for path, mode, blob in zip(paths, modes, ids, strict=True)}


def check_migrations(base, head):
    """Return (problems, paths of the migrations HEAD adds)."""
    old, new = migrations(base), migrations(head)
    found = [(path, "an applied migration was edited, deleted or renamed; add a new numbered file instead")
             for path in sorted(old) if new.get(path) != old[path]]
    last = max((int(match[1]) for match in map(MIGRATION_NAME.fullmatch, old) if match), default=0)
    added, numbers = sorted(set(new) - set(old)), {}
    for path in added:
        match = MIGRATION_NAME.fullmatch(path)
        if not match or not new[path].startswith("100"):
            found.append((path, "a new migration must be a regular file named NNN_words.sql"))
        elif int(match[1]) <= last:
            found.append((path, f"a new migration must be numbered above {last:03d}, the last applied one"))
        elif int(match[1]) in numbers:
            found.append((path, f"has the same number as {numbers[int(match[1])]}"))
        else:
            numbers[int(match[1])] = path
    return found, added


def read_sql(sql, top=True):
    """Return [(line, code, exemption)] per statement: lowercase, no comments or strings, DO bodies as code.
    \x01 stands for a string that holds HIDDEN_SQL, \x02 for a quoted name that is not plain lowercase."""
    statements, code, reason, line, position = [], [], None, None, 0
    while position <= len(sql):
        match = SQL_TOKEN.match(sql, position)
        kind, text, begin, position = (match.lastgroup, match[0], match.start(), match.end()) if match else ("end", "", 0, position + 1)
        if kind == "open":
            raise ValueError("a quote is not closed")
        if kind == "block":
            depth = 1
            while depth and (mark := re.compile(r"/\*|\*/").search(sql, position)):
                depth += 1 if mark[0] == "/*" else -1
                position = mark.end()
            if depth:
                raise ValueError("a comment is not closed")
        elif kind == "line" and top and line is None and not sql[sql.rfind("\n", 0, begin) + 1:begin].strip():
            reason = found[1].strip() if (found := EXEMPT.fullmatch(text)) else reason
        elif kind == "dollar":
            close = sql.find(text, position)
            if close < 0:
                raise ValueError(f"{text} is not closed")
            body, position = sql[position:close], close + len(text)
            if re.search(r"\bdo(?:\s+language\s+\w+)?\s*$", "".join(code), re.IGNORECASE):
                text = IN_DO.sub("\x03", " ".join(inner for _, inner, _ in read_sql(body, top=False)))
            else:
                text = "\x01" if HIDDEN_SQL.search(body) else "''"
        elif kind == "string":
            text = "\x01" if HIDDEN_SQL.search(text) else "''"
        elif kind == "name":
            text = f" {text[1:-1]} " if re.fullmatch(r'"[a-z_][a-z0-9_$]*"', text) else " \x02 "  # TABLE"x"(...) is valid
        if kind == "end" and (top or not match):
            if line is not None:
                statements.append((line, re.sub(r"\s*\.\s*", ".", " ".join("".join(code).lower().split())), reason))
            code, reason, line = [], None, None
        elif kind not in ("line", "block"):
            code.append(text)
            if line is None and text.strip():
                line = sql.count("\n", 0, begin) + 1
        else:
            code.append(" ")
    return statements


def check_rls(sql):
    """Return ([problem], [exemption]) for one new migration."""
    if sql is None:
        return ["cannot be read as UTF-8 text, so its tables cannot be checked"], []
    try:
        statements = read_sql(sql)
    except ValueError as error:
        return [f"cannot be read, so its tables cannot be checked: {error}"], []
    created, dropped, policies, issues = {}, {}, set(), []
    have = {part: set() for part in RLS_PARTS}
    for line, code, reason in statements:
        issues += [(line, reason, problem) for pattern, problem in FORBIDDEN if pattern.search(code)]
        for match in CREATE_TABLE.finditer(code):
            created.setdefault(match[1].removeprefix("public."), (line, reason))
        for match in ALTER_TABLE.finditer(code):
            for part, pattern in RLS_PARTS.items():
                if pattern.search(match[2]):
                    have[part].add(match[1].removeprefix("public."))
        for match in POLICY.finditer(code):  # in the order written, so a later DROP wins
            key = (match[3].removeprefix("public."), match[2])
            if match[1] == "drop":
                policies.discard(key)
                dropped[key] = (line, reason)
            elif re.search(r"\btenant_id\b", match[4]) and re.search(r"\bcurrent_setting\b", match[4]):
                policies.add(key)
                dropped.pop(key, None)
            else:
                issues.append((line, reason, f"creates policy {match[2]} without comparing tenant_id with current_setting(...)"))
    issues += [(*where, f"drops policy {policy} on {table} and does not create it again") for (table, policy), where in dropped.items()]
    for name, (line, reason) in created.items():
        missing = [part for part, tables in have.items() if name not in tables]
        missing += [] if any(table == name for table, _ in policies) else [TENANT_POLICY]
        if missing:
            issues.append((line, reason, f"creates table {name} without " + ", ".join(missing)))
    exempt = "(rls-exempt: {}; the owner must confirm before merging)"
    return ([f"line {line}: {problem}" for line, reason, problem in issues if not reason],
            [f"line {line}: {problem} {exempt.format(reason)}" for line, reason, problem in issues if reason])


def is_tool(node):
    return isinstance(node, ast.Dict) and any(getattr(key, "value", None) == "inputSchema" for key in node.keys)


def tool_name(node):
    names = [value for key, value in zip(node.keys, node.values, strict=True) if getattr(key, "value", None) == "name"]
    plain = None not in node.keys and len(names) == 1 and isinstance(names[0], ast.Constant) and isinstance(names[0].value, str)
    return names[0].value if plain else None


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
    source = read(head, path)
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
    declared, accepted, wired = {}, set(), []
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
        if not any(getattr(item, "id", getattr(item, "attr", None)) in TOOL_LISTS for child in own for item in ast.walk(child)):
            continue
        listed = registration(statement, parents)
        if listed and all(map(is_tool, listed[0])):
            for tool in listed[0]:
                accepted.add(tool)
                name = tool_name(tool)
                if name is None:
                    add(tool, "a tool needs one name, written as a plain string, and no ** unpacking")
                elif name in declared:
                    add(tool, f"tool {name} is declared twice")
                else:
                    declared[name] = (tool, listed[1])
            continue
        simple = len(own) == len(list(ast.iter_child_nodes(statement)))
        wired.append(ast.unparse(statement) if simple else " ".join(map(ast.unparse, own)))
        if wired[-1] not in WIRING:
            add(statement, "a tool list or the writer switch is used in a way that is not registered in WIRING: "
                + ast.unparse(statement).splitlines()[0][:100])
    found += [(SERVER, f"WIRING statement has to be there exactly once: {text[:90]}") for text in sorted(WIRING)
              if wired.count(text) != 1]
    nodes = list(ast.walk(tree))
    signatures = [ast.unparse(node) for node in nodes if isinstance(node, ast.arguments)]
    for name in WRITER_SWITCHES:
        using = [text for text in signatures if re.search(rf"\b{name}\b", text)]
        if not using or not all(re.search(rf"\b{name}: bool=False(?:,|$)", text) for text in using):
            found.append((SERVER, f"the parameter {name} has to be there and default to False"))
    if not any(isinstance(node, ast.If) and ast.unparse(node).startswith(WRITER_BRANCH) for node in nodes):
        found.append((SERVER, f"{WRITER_TOOL} must be called only right after its `if not can_write_rules: raise`"))
    builders = [hashlib.sha256(ast.unparse(node).encode()).hexdigest()[:16] for node in tree.body if getattr(node, "name", None) == "build_tools_spec"]
    if builders != [BUILD_TOOLS_SPEC]:
        found.append((SERVER, f"build_tools_spec differs from the registered one; after review register {builders}"))
    for node in nodes:
        if is_tool(node) and node not in accepted:
            add(node, f"tool {tool_name(node)} is defined outside the registered tool lists")
        elif (isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del))
              and isinstance(node.slice, ast.Constant) and node.slice.value in ("name", "inputSchema")):
            add(node, "a tool is renamed or reshaped after it was declared")
        elif not (isinstance(node, ast.Name) and node.id in ("tool_name", "name") and isinstance(node.ctx, ast.Load)):
            continue
        elif isinstance(parent := parents[node], ast.Compare):  # either side: name == "x" and "x" == name
            operands = [operand for operand in (parent.left, *parent.comparators) if operand is not node]
            for item in [item for operand in operands for item in getattr(operand, "elts", [operand])]:
                if not (isinstance(item, ast.Constant) and isinstance(item.value, str)):
                    add(node, "a tool call is matched against something that is not a plain string")
                elif item.value not in REGISTERED_TOOLS and item.value != WRITER_TOOL:
                    add(node, f"tools/call handles {item.value}, which is not a registered tool")
        elif not (isinstance(parent, ast.FormattedValue) or (isinstance(parent, ast.Call) and node in parent.args
                                                             and ast.unparse(parent.func) in TOOL_NAME_CALLS)):
            add(node, "the called tool name is used in a way this check cannot follow: " + ast.unparse(parent)[:80])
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


def always_runs(jobs, job_id, seen=()):
    """True when the job and every job it `needs` exist, and none can be skipped or have a failure ignored."""
    job = jobs.get(job_id)
    if not isinstance(job, dict) or job_id in seen or JOB_GUARDS & set(job):
        return False
    needs = job.get("needs", [])
    return all(isinstance(need, str) and always_runs(jobs, need, (*seen, job_id))
               for need in (needs if isinstance(needs, list) else [needs]))


def strict_steps(doc):
    """Yield (job, the one command of the script, environment) for steps that always run and whose failure counts."""
    for job_id, job in doc["jobs"].items():
        for step in (job.get("steps") or []) if "defaults" not in doc and always_runs(doc["jobs"], job_id) else []:
            if isinstance(step, dict) and set(step) <= STEP_KEYS and isinstance(step.get("run"), str):
                levels = [level.get("env") for level in (doc, job, step)]
                env = {key: value for level in levels if isinstance(level, dict) for key, value in level.items()}
                lines = [line.strip() for line in step["run"].splitlines() if line.strip() not in ("", "set -euo pipefail")]
                yield job_id, lines[0] if len(lines) == 1 else "", env


def check_required(head):
    import yaml  # only this rule needs it; main() reports a missing module as "could not run"

    found = [(path, "is missing or is not text") for path in (HUB_PG, OWN, PUBLIC_IDENTITY) if read(head, path) is None]
    actual = hashlib.sha256((read(head, INVARIANTS) or "").encode()).hexdigest()[:16]
    if actual != INVARIANTS_DIGEST:
        found.append((INVARIANTS, (f"is missing or differs from the registered workflow; register {actual} in {OWN} "
                                   "after reviewing that both checks still run on the whole range")))
    try:
        doc = yaml.safe_load(read(head, CI) or "")
    except yaml.YAMLError:
        doc = None
    if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict):
        return [*found, (CI, "is missing, is not valid YAML or has no jobs")]
    events = doc.get(True, doc.get("on"))  # YAML 1.1 reads the key `on` as true
    for event in ("push", "pull_request"):
        config = (events.get(event, 0) if isinstance(events, dict) else 0) or {}
        branches = config.get("branches", ["main"]) if isinstance(config, dict) else []
        if (not isinstance(events, dict) or event not in events or not isinstance(config, dict)
                or set(config) - {"branches"} or "main" not in (branches if isinstance(branches, list) else [branches])):
            found.append((CI, f"must run on {event}, limited by nothing but `branches` that include main"))
    junit, verified = {}, False
    for job, command, env in strict_steps(doc):
        if (match := PYTEST.fullmatch(command)) and str(env.get(REQUIRE)) == "1":
            junit[job] = match[1]
        elif (match := RUN_HUB_PG.fullmatch(command)) and junit.get(job) == match[1]:
            verified = True
    if not verified:
        found.append((CI, (f"needs a step that runs only `pytest -q --junitxml=<file>` with {REQUIRE}=1, then in the "
                           f"same job one that runs only `python {HUB_PG} <file>`. A step may only have name, id, env and "
                           f"run; the job and every job it needs must exist without {' or '.join(sorted(JOB_GUARDS))}")))
    return found


def check(base, head):
    """Return ([(kind, path, problem)], [(kind, path, exemption)])."""
    immutable, added = check_migrations(base, head)
    found, notes = [("migration-immutable", *item) for item in immutable], []
    for path in added:
        problems, exemptions = check_rls(read(head, path))
        found += [("tenant-rls", path, problem) for problem in problems]
        notes += [("tenant-rls", path, exemption) for exemption in exemptions]
    found += [("mcp-tools", *item) for item in check_mcp(head)]
    found += [("required-checks", *item) for item in check_required(head)]
    return found, notes


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", default="origin/main", metavar="REV")
    parser.add_argument("--head", metavar="REV", help="default: the working tree")
    args = parser.parse_args()
    try:
        os.chdir(git("rev-parse", "--show-toplevel").rstrip("\n"))
        for rev in filter(None, (args.base, args.head)):
            git("rev-parse", "--verify", "--quiet", "--end-of-options", f"{rev}^{{commit}}")
        found, notes = check(args.base, args.head)
    except (CannotCheck, ImportError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    lines = [f"NOTE [{kind}] {path}: {text}" for kind, path, text in notes]
    for line in lines + [f"[{kind}] {path}: {text}" for kind, path, text in found]:  # one finding stays on one line
        print(re.sub(r"[\x00-\x1f\x7f\u2028\u2029]", lambda match: f"\\x{ord(match[0]):02x}", line))
    if found:
        print(f"{len(found)} invariant violation(s). See the top of {OWN} for each rule.")
        return 1
    print(f"Invariants hold: {args.base}..{args.head or 'working tree'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
