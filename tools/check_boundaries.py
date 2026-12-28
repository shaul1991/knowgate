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
block (the host layer may), or brings a forbidden package into core.

The check fails on: a module without a block, a violation that is neither known nor allowed, a known or
allowed entry the code no longer needs, and an entry listed twice.

Imports count wherever they are written: at the top, inside a function, relative, or as a literal name
given to import_module or __import__. An import under `if TYPE_CHECKING:` never runs, so it is reported
in --json and is never a violation. A module name computed at run time is not seen by this reading.

--runtime-check also imports each core module in a separate process where the forbidden packages cannot be
imported. A module is excused only when what it loads leads to a known entry.

Exit status: 0 nothing found, 1 a boundary is broken, 2 the check could not run.
"""

import argparse
import ast
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

PACKAGE = "knowgate"
ENTRY = re.compile(r"[\w.]+ -> [\w.]+|(?:init|path) [\w.]+")
PROBE = """
import importlib, json, sys
job = json.load(sys.stdin)
class Blocker:
    def find_spec(self, name, path=None, target=None):
        if name.partition(".")[0] in job["forbidden"]:
            raise ImportError(f"{name} is blocked", name=name)
sys.meta_path.insert(0, Blocker())
sys.path.insert(0, job["src"])
failed = {}
for module in job["modules"]:
    for name in [name for name in sys.modules if name.partition(".")[0] == job["package"]]:
        del sys.modules[name]
    try:
        importlib.import_module(module)
    except (Exception, SystemExit) as error:
        failed[module] = f"{type(error).__name__}: {error}"
print("\\n" + json.dumps(failed))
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


def type_checking(test):
    """True for `TYPE_CHECKING`, False for `not TYPE_CHECKING`, None for any other condition."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return None if (inner := type_checking(test.operand)) is None else not inner
    return True if getattr(test, "id", getattr(test, "attr", None)) == "TYPE_CHECKING" else None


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


def scan(module, path):
    """Yield (full dotted name, line, eager, type_only) for every import of a module, and (None, line, ...) for a
    path that leaves the package."""
    package = module.split(".") if path.name == "__init__.py" else module.split(".")[:-1]

    def absolute(name, level):
        return ".".join([*package[:len(package) - level + 1], *filter(None, [name])]) if level else name

    def visit(node, eager, type_only):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name, node.lineno, eager, type_only
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                yield f"{absolute(node.module, node.level)}.{alias.name}", node.lineno, eager, type_only
        elif isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", "")) in (
                "import_module", "__import__"):
            name = node.args[0] if node.args else None
            if isinstance(name, ast.Constant) and isinstance(name.value, str):
                bare = name.value.lstrip(".")
                yield absolute(bare, len(name.value) - len(bare)), node.lineno, eager, type_only
        elif climbs(node) >= len(module.split(".")) + (path.name == "__init__.py"):
            yield None, node.lineno, eager, type_only
            return
        guard = type_checking(node.test) if isinstance(node, ast.If) else None
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            eager = False
        for field, value in ast.iter_fields(node):
            typed = type_only or (guard is True and field == "body") or (guard is False and field == "orelse")
            for child in value if isinstance(value, list) else [value]:
                if isinstance(child, ast.AST):
                    yield from visit(child, eager, typed)

    yield from visit(ast.parse(path.read_text(encoding="utf-8"), str(path)), True, False)


class Boundaries:
    def __init__(self, root):
        self.src, config = root / "src", root / "tools" / "boundaries"
        spec = tomllib.loads((config / "blocks.toml").read_text(encoding="utf-8"))
        self.rank = {layer: rank for rank, layer in enumerate(spec["layers"]["order"])}
        self.isolated, self.forbidden = set(spec["layers"]["isolated"]), set(spec["core"]["forbidden_packages"])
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
            for full, line, eager, type_only in scan(module, path):
                if full is None:
                    self.violations.setdefault(f"path {module}", (f"{place}:{line}", "looks for files above the package"))
                    continue
                target = full.partition(".")[0]
                if target == PACKAGE:
                    target = next(name for name in (full, *reversed(parents_of(full)), PACKAGE) if name in self.modules)
                if target == module:
                    continue
                if type_only:
                    self.type_only.add((module, target))
                    continue
                private = re.match(r"_(?!_)", full[len(target) + 1:]) is not None
                fact = self.edges.setdefault((module, target), {"eager": False})
                fact["eager"] |= eager
                if reason := self.judge(module, target, private):
                    self.violations.setdefault(f"{module} -> {target}", (f"{place}:{line}", reason))
        packages = {name for module in self.modules if self.core(module) for name in parents_of(module)}
        for package in sorted(packages & self.modules.keys()):
            loads = [target for (module, target), fact in self.edges.items() if module == package and fact["eager"]
                     and (target in self.forbidden or target in self.modules and not self.core(target))]
            if loads and not self.core(package):
                place = self.modules[package].relative_to(self.src.parent).as_posix()
                self.violations[f"init {package}"] = (place, f"core modules in it load {', '.join(sorted(loads))} too")

    def judge(self, module, target, private):
        if target not in self.modules:
            return f"core must not import {target}" if self.core(module) and target in self.forbidden else None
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

    def excuse(self, module, seen):
        """Return the known entry that importing this core module runs into, or None."""
        seen.add(module)
        for package in parents_of(module):
            if f"init {package}" in self.known:
                return f"init {package}"
        for (source, target), fact in self.edges.items():
            if source != module or not fact["eager"]:
                continue
            if f"{source} -> {target}" in self.known:
                return f"{source} -> {target}"
            if self.core(target) and target not in seen and (found := self.excuse(target, seen)):
                return found
        return None

    def check_runtime(self):
        modules = [module for module in self.modules if self.core(module)]
        job = {"src": str(self.src.resolve()), "package": PACKAGE, "forbidden": sorted(self.forbidden), "modules": modules}
        done = subprocess.run([sys.executable, "-c", PROBE], input=json.dumps(job), capture_output=True, text=True, timeout=300)
        if done.returncode:
            raise ValueError(f"the import probe stopped: {done.stderr.strip()[-500:]}")
        failed = json.loads(done.stdout.splitlines()[-1])
        excused = {module: entry for module in failed if (entry := self.excuse(module, set()))}
        for module, error in failed.items():
            if module not in excused:
                self.add("runtime", f"{module} does not load without the forbidden packages: {error}")
        return {"clean": [module for module in modules if module not in failed], "excused": excused}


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
                                if target in found.modules),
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
