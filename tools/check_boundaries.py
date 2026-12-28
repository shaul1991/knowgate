#!/usr/bin/env python3
"""Stop a change that adds a dependency across the block boundaries of src/knowgate.

    tools/check_boundaries.py [--runtime-check] [--json] [--root <dir>]

tools/boundaries/blocks.toml puts every module in one block and every block in one layer.
tools/boundaries/known/<node>.txt lists the violations that exist today, one file for each piece of
work that removes them. An entry has one of these forms; `#` starts a comment:

    knowgate.a -> knowgate.b    knowgate.a imports from knowgate.b (or from a package such as httpx)
    init knowgate.p             the __init__ of a package that holds core modules loads more than core
    path knowgate.a             the module looks for files above src/knowgate, which a wheel does not have

An import is a violation when it goes to a higher layer, to another block of an isolated layer that is
not `shared`, to a block outside the importer's `only` list, takes a _private name from a `guarded`
block (the host layer may), or brings a third-party package into core that is not in `allowed_packages`.

The check fails on: a module without a block, a violation that is neither known nor allowed, a known or
allowed entry the code no longer needs, an entry listed twice, and an import of a knowgate module that
neither exists nor is `planned`. A planned module is judged by its own block before it exists.

Imports count wherever they are written: at the top, inside a function, relative, or as a literal name
given to import_module or __import__, also under another name. An import under `if TYPE_CHECKING:` (the one
from typing, under any name) never runs, so it is reported in --json and is never a violation. A name means
what its own scope binds it to. A module name computed at run time is not seen by this reading.

--runtime-check also imports each core module in a process of its own where the forbidden packages cannot be
imported. A failure is excused only when a blocked package caused it and every step out of core on the way
there is a known entry. That one package is then let through and the module is tried again, until it loads or
fails for another reason. A second, hidden import of a package that was let through is not seen.

Exit status: 0 nothing found, 1 a boundary is broken, 2 the check could not run.
"""

import argparse
import ast
import json
import re
import subprocess
import sys
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

PACKAGE = "knowgate"
ENTRY = re.compile(r"[\w.]+ -> [\w.]+|(?:init|path) [\w.]+")
IMPORTERS = {"importlib.import_module", "importlib.__import__", "builtins.__import__", "__import__"}
TYPE_CHECKING = {"typing.TYPE_CHECKING", "typing_extensions.TYPE_CHECKING"}
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
PRIVATE = re.compile(r"_(?!_)")
# Prints why the module did not load, the blocked package behind it and the way there: project modules and packages.
PROBE = """
import importlib, json, sys
job = json.load(sys.stdin)
class Blocked(ImportError):
    pass
class Blocker:
    def find_spec(self, name, path=None, target=None):
        if name.partition(".")[0] in job["forbidden"]:
            raise Blocked(f"{name} is blocked", name=name)
def loaded(tops):
    return [name for name in sys.modules if name.partition(".")[0] in tops]
for name in loaded([job["package"], *job["forbidden"]]):  # site hooks may have loaded one already
    del sys.modules[name]
sys.meta_path.insert(0, Blocker())
sys.path.insert(0, job["src"])
result = {"error": None, "blocked": None, "path": []}
try:
    importlib.import_module(job["module"])
    if left := loaded(job["forbidden"]):
        result["error"] = f"{left[0]} was loaded although it is blocked"
except (Exception, SystemExit) as error:
    result["error"] = f"{type(error).__name__}: {error}"
    while error and not result["blocked"]:
        trace = error.__traceback__
        while trace:
            name = trace.tb_frame.f_globals.get("__name__") or ""
            top = name.partition(".")[0]
            step = name if top == job["package"] else top
            if step != "__main__" and step not in sys.stdlib_module_names and result["path"][-1:] != [step]:
                result["path"].append(step)
            trace = trace.tb_next
        if isinstance(error, Blocked):
            result["blocked"] = error.name.partition(".")[0]
        error = error.__cause__ or error.__context__
print("\\n" + json.dumps(result))
"""


def find_modules(src):
    """Return {dotted name: path}; a package is named after its directory."""
    found = {}
    for path in sorted((src / PACKAGE).rglob("*.py")):
        parts = path.relative_to(src).with_suffix("").parts
        found[".".join(parts[:-1] if parts[-1] == "__init__" else parts)] = path
    return found


def parents_of(module):
    parts = module.split(".")
    return [".".join(parts[:end]) for end in range(1, len(parts))]


def climbs(node):
    """How many directories an expression such as Path(__file__).resolve().parents[3] goes up; 0 if it is not one."""
    total = 0
    while not (isinstance(node, ast.Name) and node.id == "__file__"):
        if isinstance(node, ast.Subscript) and getattr(node.value, "attr", "") == "parents":
            if not (isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, int)):
                return 0
            total, node = total + node.slice.value + 1, node.value.value
        elif isinstance(node, ast.Attribute):
            total, node = total + (node.attr == "parent"), node.value
        elif isinstance(node, ast.Call):
            node = node.func if isinstance(node.func, ast.Attribute) else (node.args or [None])[0]
        else:
            return 0
    return total


def text(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


class Scope:
    """What the names of one module, class, function or comprehension are bound to."""

    def __init__(self, node=None, parent=None):
        self.node, self.parent, self.bound = node, parent, {}  # name -> [dotted name or (expression, its scope)]
        self.shared = {}  # name -> True for `global`, False for `nonlocal`

    def bind(self, name, meaning="?"):
        self.bound.setdefault(name, []).append(meaning)

    def outer(self, *kinds):
        """The nearest scope from here outwards that is not one of these kinds."""
        return self.parent.outer(*kinds) if isinstance(self.node, kinds) else self


class Reader:
    """Reads the imports of one module without running it."""

    def __init__(self, module, path):
        self.depth = len(module.split(".")) + (path.name == "__init__.py")
        self.package = module if path.name == "__init__.py" else module.rpartition(".")[0]
        self.tree = ast.parse(path.read_text(encoding="utf-8"), str(path))
        self.top, self.scopes, self.cache = Scope(), {}, {}
        self.collect(self.tree, self.top)
        for scope in self.scopes.values():
            for name, is_global in scope.shared.items():
                owner = self.top if is_global else scope.parent
                while not is_global and owner.parent and (
                        isinstance(owner.node, ast.ClassDef) or name in owner.shared or name not in owner.bound):
                    owner = owner.parent
                owner.bound.setdefault(name, []).extend(scope.bound.pop(name, []))

    def children(self, node, scope):
        """Yield (field, child, the scope the child is evaluated in)."""
        inner = self.scopes.get(node)
        for field, value in ast.iter_fields(node):
            for child in value if isinstance(value, list) else [value]:
                if field == "generators" and child is node.generators[0]:
                    yield field, child.iter, scope  # the first iterable is evaluated outside
                    yield from ((field, part, inner) for part in (child.target, *child.ifs))
                elif isinstance(child, ast.AST):  # decorators, defaults and base classes are evaluated outside
                    yield field, child, inner if inner and (field == "body" or isinstance(node, COMPREHENSIONS)) else scope

    def collect(self, node, scope):
        """Record every binding. One whose value cannot be followed is "?"."""
        if isinstance(node, (*FUNCTIONS, *COMPREHENSIONS, ast.ClassDef)):
            self.scopes[node] = inner = Scope(node, scope)
            if isinstance(node, FUNCTIONS):
                args = node.args
                plain = [*args.posonlyargs, *args.args]
                defaults = [*zip(reversed(plain), reversed(args.defaults)), *zip(args.kwonlyargs, args.kw_defaults)]
                for arg in filter(None, [*plain, *args.kwonlyargs, args.vararg, args.kwarg]):
                    inner.bind(arg.arg)  # a caller may pass anything
                for arg, default in defaults:
                    if default:
                        inner.bind(arg.arg, (default, scope))
            if hasattr(node, "name"):
                scope.bind(node.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.partition(".")[0]
                scope.bind(alias.asname or top, alias.name if alias.asname else top)
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                scope.bind(alias.asname or alias.name, f"{self.absolute(node.module, node.level)}.{alias.name}")
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            scope.shared |= dict.fromkeys(node.names, isinstance(node, ast.Global))
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and node.value:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            owner = scope.outer(*COMPREHENSIONS) if isinstance(node, ast.NamedExpr) else scope
            for target in targets:
                if isinstance(target, ast.Name):
                    owner.bind(target.id, (node.value, scope))
                else:
                    self.collect(target, scope)
            self.collect(node.value, scope)
            return
        elif isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            scope.bind(node.id)
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar, ast.MatchMapping)):
            if name := getattr(node, "rest" if isinstance(node, ast.MatchMapping) else "name"):
                scope.bind(name)
        for _, child, where in self.children(node, scope):
            self.collect(child, where)

    def lookup(self, name, scope, seen):
        """The dotted names a name may stand for in a scope; the name itself when nothing binds it."""
        if (scope, name) in self.cache:
            return self.cache[scope, name]
        if (scope, name) in seen:
            return set()
        found, where = set(), scope
        while where:
            if where.shared.get(name):
                where = self.top
            hidden = isinstance(where.node, ast.ClassDef) and where is not scope  # methods do not see class names
            if name in where.bound and not hidden:
                for meaning in where.bound[name]:
                    found |= {meaning} if isinstance(meaning, str) else (
                        self.names(*meaning, seen | {(scope, name)}) or {"?"})
                if not isinstance(where.node, ast.ClassDef):
                    break  # a class body falls back to the names around it
            where = where.parent
        found = found or {name}
        if not seen:
            self.cache[scope, name] = found
        return found

    def absolute(self, name, level, package=None):
        if not level:
            return name
        parts = (package or self.package).split(".")
        return ".".join([*parts[:len(parts) - level + 1], *filter(None, [name])])

    def names(self, node, scope, seen=frozenset()):
        """The dotted names an expression may stand for, such as {"knowgate.auth.web._secure"}."""
        if isinstance(node, ast.Name):
            return self.lookup(node.id, scope, seen)
        if isinstance(node, ast.Attribute):
            return {f"{name}.{node.attr}" for name in self.names(node.value, scope, seen)}
        if isinstance(node, ast.Call):
            if getattr(node.func, "id", "") == "getattr" and len(node.args) > 1 and text(node.args[1]):
                return {f"{name}.{text(node.args[1])}" for name in self.names(node.args[0], scope, seen)}
            return {base for _, base in self.imported(node, scope, seen)}
        return set()

    def imported(self, call, scope, seen=frozenset()):
        """[(full name, module)] for a call of an import function with a literal name."""
        functions = self.names(call.func, scope, seen) & IMPORTERS
        if not functions:
            return []
        plain = not any(name.endswith("import_module") for name in functions)
        order = ("name", "globals", "locals", "fromlist", "level") if plain else ("name", "package")
        given = dict(zip(order, call.args)) | {item.arg: item.value for item in call.keywords}
        name = text(given.get("name"))
        if name is None:
            return []
        bare = name.lstrip(".")
        level = getattr(given.get("level"), "value", 0) if plain else len(name) - len(bare)
        module = self.absolute(bare, level if isinstance(level, int) else 0, text(given.get("package")))
        listed = [text(item) for item in getattr(given.get("fromlist"), "elts", [])]
        return [(f"{module}.{item}", module) for item in listed if item] or [(module, module)]

    def type_checking(self, test, scope):
        """True when the test holds only for a type checker, False when it fails only there, None otherwise."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return None if (inner := self.type_checking(test.operand, scope)) is None else not inner
        if isinstance(test, ast.BoolOp):
            decides = isinstance(test.op, ast.And)
            return decides if decides in [self.type_checking(value, scope) for value in test.values] else None
        return True if (names := self.names(test, scope)) and names <= TYPE_CHECKING else None

    def read(self, node=None, scope=None, eager=True, type_only=False):
        """Yield (full name, module, line, eager, type_only) for every import. The module is None for a name that
        is only used, and both are None for a path that leaves the package."""
        node, scope = node or self.tree, scope or self.top
        found = []
        if isinstance(node, ast.Import):
            found = [(alias.name, alias.name) for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            module = self.absolute(node.module, node.level)
            found = [(f"{module}.{alias.name}", module) for alias in node.names]
        elif isinstance(node, (ast.Attribute, ast.Call)):
            found = self.imported(node, scope) if isinstance(node, ast.Call) else []
            found += [(name, None) for name in self.names(node, scope) if not found]
        if climbs(node) >= self.depth:
            yield None, None, node.lineno, eager, type_only
            return
        for full, module in found:
            yield full, module, node.lineno, eager, type_only
        guard = self.type_checking(node.test, scope) if isinstance(node, ast.If) else None
        for field, child, where in self.children(node, scope):
            typed = type_only or (guard is True and field == "body") or (guard is False and field == "orelse")
            yield from self.read(child, where, eager and not (isinstance(node, FUNCTIONS) and field == "body"), typed)


class Boundaries:
    def __init__(self, root):
        self.src, config = root / "src", root / "tools" / "boundaries"
        spec = tomllib.loads((config / "blocks.toml").read_text(encoding="utf-8"))
        self.rank = {layer: rank for rank, layer in enumerate(spec["layers"]["order"])}
        self.isolated, self.forbidden = set(spec["layers"]["isolated"]), set(spec["core"]["forbidden_packages"])
        self.third_party = set(spec["core"]["allowed_packages"])
        self.blocks, self.modules = spec["blocks"], find_modules(self.src)
        self.problems, self.block_of, self.known = [], {}, {}
        if not self.modules:
            raise ValueError(f"no modules under {self.src / PACKAGE}")
        for name, block in self.blocks.items():
            self.rank[block["layer"]]  # an unknown layer is a broken configuration
            for module in [*block["modules"], *block.get("planned", [])]:
                if module in self.block_of:
                    self.add("block", f"{module} is in both {self.block_of[module]} and {name}")
                self.block_of[module] = name
                if module not in self.modules and module in block["modules"]:
                    self.add("block", f"{module} is in block {name} but does not exist")
        self.names = self.modules.keys() | self.block_of.keys()
        for module in sorted(self.modules.keys() - self.block_of.keys()):
            self.add("unassigned", f"{module} has no block; add it to one in tools/boundaries/blocks.toml")
        self.allowed = {f"{item['from']} -> {item['to']}": item for item in spec.get("allow", [])}
        self.allowed |= {f"path {item['module']}": item for item in spec.get("allow_path", [])}
        if len(self.allowed) != len(spec.get("allow", [])) + len(spec.get("allow_path", [])):
            self.add("duplicate", "an entry is allowed twice in blocks.toml")
        for key, item in self.allowed.items():
            if not item.get("reason"):
                self.add("block", f"{key} is allowed without a reason")
        self.read_known(config / "known")
        self.read_imports()

    def add(self, kind, text):
        self.problems.append({"kind": kind, "text": text})

    def core(self, module):
        return module in self.block_of and self.rank[self.blocks[self.block_of[module]]["layer"]] == 0

    def foreign(self, target):
        """True for a package core may not import."""
        return target not in self.names and target not in sys.stdlib_module_names and target not in self.third_party

    def resolve(self, full):
        """The module that holds a dotted name; a package outside the project is named by its first part."""
        top = full.partition(".")[0]
        return next((name for name in (full, *reversed(parents_of(full))) if name in self.names), top) if top == PACKAGE else top

    def read_known(self, directory):
        self.counts = {}
        for path in sorted(directory.glob("*.txt")):
            self.counts[path.name] = 0
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                entry = " ".join(line.partition("#")[0].split())
                if not entry:
                    continue
                if not ENTRY.fullmatch(entry):
                    self.add("known", f"{path.name}:{number} is not an entry: {entry}")
                elif entry in self.known:
                    self.add("duplicate", f"{entry} is in both {self.known[entry]} and {path.name}:{number}")
                else:
                    self.known[entry] = f"{path.name}:{number}"
                    self.counts[path.name] += 1

    def read_imports(self):
        """Fill self.edges {(module, target): facts} and self.violations {entry: (place, reason)}."""
        self.edges, self.violations, self.type_only = {}, {}, set()
        for module, path in self.modules.items():
            place = path.relative_to(self.src.parent).as_posix()
            for full, base, line, eager, type_only in Reader(module, path).read():
                if full is None:
                    self.violations.setdefault(f"path {module}", (f"{place}:{line}", "looks for files above the package"))
                    continue
                target = self.resolve(full)
                rest = full[len(target) + 1:]
                private = any(map(PRIVATE.match, [*target.split("."), rest])) and target in self.names
                if base is None and not private:
                    continue
                if base and target in self.names and target not in (base, full) and not any(
                        name.startswith(f"{full}.") for name in self.names):
                    missing = full if any(name.startswith(f"{base}.") for name in self.names) else base
                    self.add("unresolved", f"{place}:{line}: {missing} is not a module")
                    continue
                if target == module:
                    continue
                if type_only:
                    self.type_only.add((module, target))
                    continue
                fact = self.edges.setdefault((module, target), {"eager": False})
                fact["eager"] |= eager
                if reason := self.judge(module, target, private):
                    self.violations.setdefault(f"{module} -> {target}", (f"{place}:{line}", reason))
        packages = {name for module in self.modules if self.core(module) for name in parents_of(module)}
        for package in sorted(packages & self.modules.keys()):
            loads = [target for (module, target), fact in self.edges.items() if module == package and fact["eager"]
                     and (self.foreign(target) or target in self.names and not self.core(target))]
            if loads and not self.core(package):
                place = self.modules[package].relative_to(self.src.parent).as_posix()
                self.violations[f"init {package}"] = (place, f"core modules in it load {', '.join(sorted(loads))} too")

    def judge(self, module, target, private):
        if target not in self.names:
            return f"core must not import {target}" if self.core(module) and self.foreign(target) else None
        if module not in self.block_of or target not in self.block_of:
            return None  # reported as unassigned
        source, dest = self.block_of[module], self.block_of[target]
        if source == dest:
            return None
        low, high = self.blocks[source]["layer"], self.blocks[dest]["layer"]
        if self.rank[high] > self.rank[low]:
            return f"{low} block {source} must not import {high} block {dest}"
        if "only" in self.blocks[source] and dest not in self.blocks[source]["only"]:
            return f"block {source} may import only {', '.join(self.blocks[source]['only'])}, not {dest}"
        if low == high and low in self.isolated and not self.blocks[dest].get("shared"):
            return f"{low} block {source} must not import {high} block {dest}"
        if private and self.blocks[dest].get("guarded") and self.rank[low] < max(self.rank.values()):
            return f"block {source} uses a private name of block {dest}"
        return None

    def check(self):
        for entry, (place, reason) in self.violations.items():
            if entry not in self.allowed and entry not in self.known:
                self.add("boundary", f"{place}: {reason} [{entry}]")
        for entry, place in self.known.items():
            if entry not in self.violations or entry in self.allowed:
                self.add("stale", f"{place}: {entry} is no longer a violation; remove the line")
        for entry, item in self.allowed.items():
            if entry not in self.violations:
                self.add("stale", f"blocks.toml: {entry} no longer needs to be allowed; remove it")
            elif item.get("lazy") and self.edges[tuple(entry.split(" -> "))]["eager"]:
                self.add("boundary", f"{entry} is allowed only inside a function")

    def excuse(self, failure):
        """Return the known entry behind a blocked package, or None. Each step that leaves core needs an entry,
        so a core module that a known path comes back to is not excused by that path."""
        if not failure["blocked"]:
            return None
        steps, entry = [None, *failure["path"], failure["blocked"]], None
        for step, following in zip(steps, steps[1:]):
            if self.core(following) or not (step is None or self.core(step)):
                continue
            entries = [f"init {following}", *(  # importing a.b runs the __init__ of a first
                f"{source} -> {target}" for source, target in self.edges
                if source == step and following in (target, *parents_of(target)))]
            entry = next((entry for entry in entries if entry in self.known), None)
            if entry is None:
                return None
        return entry

    def probe(self, module, forbidden):
        job = {"src": str(self.src.resolve()), "package": PACKAGE, "forbidden": sorted(forbidden), "module": module}
        done = subprocess.run([sys.executable, "-I", "-c", PROBE], input=json.dumps(job), capture_output=True,
                              text=True, timeout=120)
        if done.returncode:
            raise ValueError(f"the import probe of {module} stopped: {done.stderr.strip()[-500:]}")
        return json.loads(done.stdout.splitlines()[-1])

    def try_core(self, module):
        """Return (known entries that stopped the module, the problem that is left or None)."""
        blocked, entries = set(self.forbidden), []
        while True:
            result = self.probe(module, blocked)
            entry = self.excuse(result)
            if entry is None:
                released = ", ".join(sorted(self.forbidden - blocked))
                return entries, result["error"] and (
                    f"{module} does not load without the forbidden packages"
                    f"{f' (let through for known entries: {released})' if released else ''}: {result['error']}")
            entries.append(entry)
            blocked.remove(result["blocked"])  # only this one, so that the next one has to be excused too

    def check_runtime(self):
        modules = [module for module in self.modules if self.core(module)]
        with ThreadPoolExecutor() as pool:
            results = dict(zip(modules, pool.map(self.try_core, modules)))
        for _, problem in results.values():
            if problem:
                self.add("runtime", problem)
        return {"clean": [module for module, (entries, problem) in results.items() if not entries and not problem],
                "excused": {module: sorted(set(entries)) for module, (entries, problem) in results.items()
                            if entries and not problem}}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1], help="default: this repository")
    parser.add_argument("--runtime-check", action="store_true", help="also import the core modules without the forbidden packages")
    parser.add_argument("--json", action="store_true", help="print one JSON object")
    args = parser.parse_args()
    try:
        found = Boundaries(args.root)
        found.check()
        runtime = found.check_runtime() if args.runtime_check else None
    except (OSError, KeyError, TypeError, ValueError, SyntaxError, subprocess.TimeoutExpired) as error:
        print(f"ERROR: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({
            "ok": not found.problems, "problems": found.problems, "modules": len(found.modules),
            "blocks": {name: sum(module in found.modules for module in [*block["modules"], *block.get("planned", [])])
                       for name, block in found.blocks.items()},
            "known": found.counts, "allowed": sorted(found.allowed),
            "type_only": sorted(f"{module} -> {target}" for module, target in found.type_only - found.edges.keys()
                                if target in found.names),
            "runtime": runtime,
        }, ensure_ascii=False, indent=2))
        return bool(found.problems)
    for problem in found.problems:
        print(f"[{problem['kind']}] {problem['text']}")
    if found.problems:
        print(f"{len(found.problems)} boundary problem(s). See the top of tools/check_boundaries.py for the rules.")
        return 1
    print(f"Boundaries hold: {len(found.modules)} modules, {len(found.known)} known violations, {len(found.allowed)} allowed.")
    if runtime:
        print(f"Runtime: {len(runtime['clean'])} core modules load without the forbidden packages, "
              f"{len(runtime['excused'])} wait for a known violation.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
