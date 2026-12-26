#!/usr/bin/env python3
"""Turn a trusted CI result or an isolated local verification into a verified evidence bundle.

    tools/collect_checks.py --request R.json --check-run C.json --artifact A.json
    tools/collect_checks.py --request R.json --workflow-run W.json --artifact A.json
    tools/collect_checks.py --request R.json --manifest M.json --junit report.xml

R.json is what the requester knows: {"binding": {...}, "check_name": ..., "verifier": ...} and,
when known beforehand, "run_id" and "artifact_digest". The binding has the ten fields of
EvidenceBinding (knowgate.tasks.evidence). C.json, W.json and A.json are the GitHub REST
responses for a check run, a workflow run and one artifact of that run, saved as received.
M.json and report.xml are what the isolated verifier wrote: its manifest and the JUnit report
whose SHA-256 the manifest names.

The input files are read as given. Fetching them over a trusted path is up to the caller; this
only checks that they agree with each other and with the request (knowgate.tasks.collect).

The bundle is printed as JSON on stdout. When the input is refused nothing is printed on stdout
and {"error": <code>, "detail": ...} goes to stderr.

Exit status: 0 the evidence was collected and it passed, 1 the input was refused or the check
did not pass, 2 the arguments are wrong.
"""

import argparse
import json
import sys
from pathlib import Path

from pydantic import ValidationError

from knowgate.tasks import collect


def _read(path: str) -> bytes:
    try:
        return Path(path).read_bytes()
    except OSError as exc:
        raise collect.CollectError("input_unreadable", type(exc).__name__) from None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Collect verified evidence from trusted CI or an isolated local verification.")
    parser.add_argument("--request", required=True, help="JSON file with the binding, check_name and verifier to match")
    for flag, text in (
        ("--check-run", "GitHub check run JSON"), ("--workflow-run", "GitHub workflow run JSON"),
        ("--artifact", "GitHub artifact JSON of that run"), ("--manifest", "manifest JSON of the isolated verifier"),
        ("--junit", "JUnit XML the manifest names"),
    ):
        parser.add_argument(flag, help=text)
    args = parser.parse_args(argv)
    given = {name for name in ("check_run", "workflow_run", "artifact", "manifest", "junit") if getattr(args, name) is not None}
    if given not in ({"check_run", "artifact"}, {"workflow_run", "artifact"}, {"manifest", "junit"}):
        parser.error("give --check-run or --workflow-run with --artifact, or --manifest with --junit")

    try:
        try:
            want = collect.Expectation.model_validate(collect.load_json(_read(args.request)))
        except ValidationError as exc:
            raise collect.CollectError("expectation_invalid", f"{exc.error_count()} invalid field(s)") from None
        if args.manifest is not None:
            record = collect.collect_local(collect.load_json(_read(args.manifest)), _read(args.junit), want)
        else:
            artifact = collect.load_json(_read(args.artifact))
            if args.check_run is not None:
                record = collect.collect_check_run(collect.load_json(_read(args.check_run)), artifact, want)
            else:
                record = collect.collect_workflow_run(collect.load_json(_read(args.workflow_run)), artifact, want)
    except collect.CollectError as exc:
        print(json.dumps({"error": exc.code, "detail": str(exc)}), file=sys.stderr)
        return 1
    bundle = collect.evidence_bundle([record])
    print(json.dumps(bundle, indent=2, sort_keys=True))
    return 0 if bundle["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
