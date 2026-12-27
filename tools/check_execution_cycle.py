#!/usr/bin/env python3
"""Fail unless one pytest run really executed and passed every anchor test of the execution cycle.

    uv run pytest -q --junitxml=report.xml && python tools/check_execution_cycle.py report.xml

A green pytest run does not show this: a skipped test, a deleted module or a renamed function leaves it green. Each
anchor has to be in the report exactly once, under its own module, with nothing recorded against it. pytest reports a
setup or teardown error as an error of the same test, so those count too. Run pytest from the repository root, because
the module names in the report depend on it. tests/hub_pg.py checks the older Task Hub tests in the same way.

Exit status: 0 every anchor passed, 1 anything else, including a report that cannot be read.
"""

import sys
import xml.etree.ElementTree as ET
from collections import defaultdict

ANCHORS = {
    "30": ("test_cycle_pg_30",),
    "3a": ("test_cycle_pg_3a",),
    "3b": ("test_cycle_pg_3b",),
    "3c": ("test_cycle_pg_3c",),
    "3d": ("test_cycle_pg_3d",),
    "3e": ("test_cycle_pg_3e",),
    "4b": ("test_golden_cycle", "test_evidence_gate", "test_default_compat"),
    "4c": ("test_lost_transition", "test_lost_comment", "test_alias_race"),
    "4d": ("test_p0_stop", "test_p1_ceiling", "test_one_followup"),
    "4e": ("test_stale_refresh", "test_terminal_candidates", "test_tenant_boundary"),
    "4f": ("test_status_projection", "test_inbox_boundary"),
}
REQUIRED = tuple((f"tests.test_execution_{module}", name) for module, names in ANCHORS.items() for name in names)
HARMLESS = {"properties", "system-out", "system-err"}  # any other child of a test case is an outcome


def problems(report):
    """Return one line for each anchor that did not pass exactly once. Raises when `report` is not a JUnit report."""
    root = ET.parse(report).getroot()
    if root.tag not in ("testsuites", "testsuite"):
        raise ValueError(f"the root element is <{root.tag}>")
    seen = defaultdict(list)
    for case in root.iter("testcase"):
        seen[case.get("classname"), case.get("name")].append([child.tag for child in case if child.tag not in HARMLESS])
    found = []
    for module, name in REQUIRED:
        entries = seen[module, name]
        outcomes = sorted({tag for entry in entries for tag in entry})
        if not entries:
            outcomes = ["missing"]
        elif not outcomes and len(entries) > 1:
            outcomes = [f"duplicate ({len(entries)} entries)"]
        if outcomes:
            found.append(f"{module.replace('.', '/')}.py::{name}: {', '.join(outcomes)}")
    return found


def main(argv):
    total = len(REQUIRED)
    try:
        [report] = argv
        found = problems(report)
    except (OSError, ValueError, ET.ParseError) as exc:
        print(f"Execution cycle anchors passed: 0/{total} (cannot read the JUnit report: {exc!r})", file=sys.stderr)
        return 1
    for problem in found:
        print(problem, file=sys.stderr)
    print(f"Execution cycle anchors passed: {total - len(found)}/{total}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
