#!/usr/bin/env python3
"""Turn a trusted CI result or an isolated local verification into a verified evidence bundle.

    tools/collect_checks.py --request R.json --workflow-run W.json --artifact A.json --archive A.zip [--check-run C.json]
    tools/collect_checks.py --request R.json --manifest M.json --junit report.xml

R.json is what the requester knows: {"binding": {...}, "check_name": ..., "verifier": ...} and,
when known beforehand, "run_id" and "artifact_digest". The binding has the ten fields of
EvidenceBinding (knowgate.tasks.evidence). W.json, C.json and A.json are the GitHub REST
responses for a workflow run, one of its check runs and one of its artifacts, saved as received,
and A.zip is that artifact as downloaded; it holds the knowgate-checkout.json the job wrote.
M.json and report.xml are what the isolated verifier wrote: its manifest and the JUnit report
whose SHA-256 the manifest names.

Every path, --output included, has to stay inside --root (default: the current directory): no
`..` component, no symbolic link in any component, and an absolute path only when it is under
the root. Fetching the files over a trusted path is up to the caller; this only checks that
they agree with each other and with the request (knowgate.tasks.collect).

The bundle is printed as JSON on stdout, or written to --output. When the input is refused no
bundle is written and {"error": <code>, "detail": ...} goes to stderr.

Exit status: 0 the evidence was collected and it passed, 1 the input was refused or the check
did not pass, 2 the arguments are wrong.
"""

import argparse
import json
import os
import sys
from pathlib import Path

from pydantic import ValidationError

from knowgate.tasks import collect

INPUTS = ("request", "workflow_run", "check_run", "artifact", "archive", "manifest", "junit")
MODES = ({"workflow_run", "artifact", "archive"}, {"workflow_run", "artifact", "archive", "check_run"}, {"manifest", "junit"})


def _inside(root: Path, raw: str) -> Path:
    """The path under root that raw names, refused when it leaves root or passes through a symbolic link."""
    path = Path(raw)
    try:
        parts = path.relative_to(root).parts if path.is_absolute() else path.parts
    except ValueError:
        parts = ()
    if not parts or ".." in parts:
        raise collect.CollectError("path_outside_root", "paths must stay inside --root without '..'")
    for depth in range(1, len(parts) + 1):
        if root.joinpath(*parts[:depth]).is_symlink():
            raise collect.CollectError("path_symlink", "symbolic links are not followed")
    return root.joinpath(*parts)


def _open(path: Path, flags: int) -> int:
    try:
        return os.open(path, flags | os.O_NOFOLLOW, 0o600)  # the last component cannot become a link after the check
    except OSError as exc:
        raise collect.CollectError("input_unreadable", type(exc).__name__) from None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Collect verified evidence from trusted CI or an isolated local verification.")
    parser.add_argument("--root", default=".", help="directory every path has to stay inside (default: the current directory)")
    parser.add_argument("--output", help="write the bundle to this file instead of stdout")
    for name in INPUTS:
        parser.add_argument("--" + name.replace("_", "-"), required=name == "request", help=f"{name.replace('_', ' ')} file")
    args = parser.parse_args(argv)
    if {name for name in INPUTS[1:] if getattr(args, name) is not None} not in MODES:
        parser.error("give --workflow-run, --artifact and --archive (and --check-run), or --manifest with --junit")

    try:
        root = Path(os.path.realpath(args.root))
        target = None if args.output is None else _inside(root, args.output)
        files = {}
        for name in INPUTS:
            if (raw := getattr(args, name)) is not None:
                with open(_open(_inside(root, raw), os.O_RDONLY), "rb") as handle:
                    files[name] = handle.read(collect.MAX_ARTIFACT_BYTES + 1)
        parsed = {name: collect.load_json(data) for name, data in files.items() if name not in ("archive", "junit")}
        try:
            want = collect.Expectation.model_validate(parsed["request"])
        except ValidationError as exc:
            raise collect.CollectError("expectation_invalid", f"{exc.error_count()} invalid field(s)") from None
        if "manifest" in parsed:
            record = collect.collect_local(parsed["manifest"], files["junit"], want)
        else:
            if "check_run" in parsed and parsed["check_run"] is None:  # null would read as "no check run given"
                raise collect.CollectError("field_invalid", "check run must be a JSON object")
            record = collect.collect_ci(parsed["workflow_run"], parsed["artifact"], files["archive"], want, parsed.get("check_run"))
        bundle = collect.evidence_bundle([record])
        text = json.dumps(bundle, indent=2, sort_keys=True) + "\n"
        if target is None:
            sys.stdout.write(text)
        else:
            with open(_open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC), "w", encoding="utf-8") as handle:
                handle.write(text)
    except collect.CollectError as exc:
        print(json.dumps({"error": exc.code, "detail": str(exc)}), file=sys.stderr)
        return 1
    return 0 if bundle["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
