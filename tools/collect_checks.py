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

Every path, --output included, is relative to --root (default: the current directory) and has
to stay inside it: no absolute path, no empty, `.` or `..` component, no symbolic link in any
component, and a regular file at the end. Each component is opened relative to the directory
opened before it, so swapping a directory for a link while this runs cannot lead outside.
Fetching the files over a trusted path is up to the caller; this only checks that
they agree with each other and with the request (knowgate.tasks.collect).

The bundle is printed as JSON on stdout, or written to --output. When the input is refused no
bundle is written and {"error": <code>, "detail": ...} goes to stderr.

Exit status: 0 the evidence was collected and it passed, 1 the input was refused or the check
did not pass, 2 the arguments are wrong.
"""

import argparse
import errno
import json
import os
import stat
import sys

from pydantic import ValidationError

from knowgate.tasks import collect

INPUTS = ("request", "workflow_run", "check_run", "artifact", "archive", "manifest", "junit")
MODES = ({"workflow_run", "artifact", "archive"}, {"workflow_run", "artifact", "archive", "check_run"}, {"manifest", "junit"})


def _open_inside(root_fd: int, raw: str, flags: int) -> int:
    """Open the regular file raw names under the directory root_fd, never following a symbolic link.

    Each component is opened relative to the descriptor of the one before it, so what was
    checked is what is opened; the file is never reopened by its path.
    """
    parts = raw.split("/")
    if raw.startswith("/") or any(part in ("", ".", "..") for part in parts):
        raise collect.CollectError("path_outside_root", "paths are relative to --root, without empty, '.' or '..' components")
    fd, leaf = os.dup(root_fd), -1
    try:
        for part in parts[:-1]:
            below = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = below
        # O_NONBLOCK: opening a FIFO must not wait for its other end; it is refused below.
        leaf = os.open(parts[-1], flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=fd)
        if not stat.S_ISREG(os.fstat(leaf).st_mode):
            raise collect.CollectError("path_not_regular", "expected a regular file")
        return leaf
    except BaseException as exc:
        if leaf >= 0:
            os.close(leaf)
        if not isinstance(exc, OSError):
            raise
        # A link where a directory or file was expected fails with ELOOP, ENOTDIR or (FreeBSD) EMLINK.
        linked = exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EMLINK)
        raise collect.CollectError("path_symlink" if linked else "input_unreadable", type(exc).__name__) from None
    finally:
        os.close(fd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Collect verified evidence from trusted CI or an isolated local verification.")
    parser.add_argument("--root", default=".", help="directory every path has to stay inside (default: the current directory)")
    parser.add_argument("--output", help="write the bundle to this file instead of stdout")
    for name in INPUTS:
        parser.add_argument("--" + name.replace("_", "-"), required=name == "request", help=f"{name.replace('_', ' ')} file")
    args = parser.parse_args(argv)
    if {name for name in INPUTS[1:] if getattr(args, name) is not None} not in MODES:
        parser.error("give --workflow-run, --artifact and --archive (and --check-run), or --manifest with --junit")

    root_fd = -1
    try:
        try:
            root_fd = os.open(args.root, os.O_RDONLY | os.O_DIRECTORY)
        except OSError as exc:
            raise collect.CollectError("input_unreadable", f"--root: {type(exc).__name__}") from None
        files = {}
        for name in INPUTS:
            if (raw := getattr(args, name)) is not None:
                with os.fdopen(_open_inside(root_fd, raw, os.O_RDONLY), "rb") as handle:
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
        if args.output is None:
            sys.stdout.write(text)
        else:
            # Without O_TRUNC: the file is emptied only after it is known to be a regular file inside the root.
            with os.fdopen(_open_inside(root_fd, args.output, os.O_WRONLY | os.O_CREAT), "w", encoding="utf-8") as handle:
                handle.truncate(0)
                handle.write(text)
    except collect.CollectError as exc:
        print(json.dumps({"error": exc.code, "detail": str(exc)}), file=sys.stderr)
        return 1
    finally:
        if root_fd >= 0:
            os.close(root_fd)
    return 0 if bundle["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
