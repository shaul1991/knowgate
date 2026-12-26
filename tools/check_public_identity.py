#!/usr/bin/env python3
"""Stop commits that would publish a personal email, a home directory path, or a secret.

Before committing:  check_public_identity.py --check-config
Before a push:      check_public_identity.py --range <base>..<head>

--check-config reads the author and committer identity the next commit would carry (Git config
and GIT_* environment together) and requires a GitHub noreply address.
--range checks every commit in the range, not only the last one: author and committer email,
the commit message, new file names, and added lines.

Addresses on reserved example domains are accepted in text, never as a commit identity.
--allow-email-regex adds a whole-address pattern to both lists. Findings name the place and
the kind, not the text, because this output may be pasted somewhere public.

When tools/check_private_words.py and its word list are present, the same range is also
checked against that list. The list stays outside the repository ($KNOWGATE_PRIVATE_WORDS).

Exit status: 0 nothing found, 1 something was found, 2 the check could not run.
"""

import argparse
import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path

IDENTITY_EMAILS = [
    r"(?:\d+\+)?[A-Za-z0-9-]+(?:\[bot\])?@users\.noreply\.github\.com",
    r"noreply@github\.com",  # the committer of a merge made on github.com
]
TEXT_EMAILS = [
    r"[^@]+@(?:[A-Za-z0-9-]+\.)*example\.(?:com|org|net)",
    r"[^@]+@(?:[A-Za-z0-9-]+\.)+(?:example|test|invalid|localhost)",
    r"git@github\.com",  # an SSH remote, not a mailbox
    r"noreply@anthropic\.com",
]
EMAIL = re.compile(r"[A-Za-z0-9._%+\-\[\]]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}")
HOME_PATH = re.compile(
    r"(?<![A-Za-z0-9_.~-])/(?:Users|home)/[A-Za-z0-9._-]+|[A-Za-z]:\\+Users\\+[^\\\s\"']+"
)
SECRET = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}|AKIA[0-9A-Z]{16}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35})"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
)


class CannotCheck(Exception):
    pass


def git(*args):
    # A push sends the original objects, so do not read `git replace` substitutes.
    result = subprocess.run(
        ["git", "--no-replace-objects", "-c", "core.quotePath=off", *args], capture_output=True, check=False
    )
    if result.returncode:
        raise CannotCheck(f"git {args[0]} failed: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout.decode(errors="replace")


def allowed(email, patterns):
    return any(re.fullmatch(pattern, email) for pattern in patterns)


def masked(email):
    local, _, domain = email.partition("@")
    return f"{local[:1]}***@{domain[:1]}***"


def text_problems(text, text_emails):
    if HOME_PATH.search(text):
        yield "home directory path"
    if SECRET.search(text):
        yield "secret-like token"
    for email in EMAIL.findall(text):
        if not allowed(email, text_emails):
            yield f"email address {masked(email)}"


def config_problems(identity_emails):
    for role in ("author", "committer"):
        ident = git("var", f"GIT_{role.upper()}_IDENT")
        email = ident.rsplit(">", 1)[0].rpartition("<")[2]
        if not allowed(email, identity_emails):
            yield f"current {role} email {masked(email)} is not a noreply address"


def added_lines(patch):
    """Yield (path, line number, text) for each line a `git diff-tree -p -U0` patch adds."""
    path, number, in_hunk = "", 0, False
    for line in patch.split("\n"):
        hunk = re.match(r"@@ .*?\+(\d+)(?:,\d+)? @@", line)
        if hunk:
            in_hunk, number = True, int(hunk[1])
        elif line.startswith("diff "):
            in_hunk = False
        elif not in_hunk:
            if line.startswith("+++ "):
                path = line[4:].rstrip("\t")
        elif line.startswith("+"):
            yield path, number, line[1:]
            number += 1


def additions(commit, parent):
    """Return the (place, text) pairs that commit adds relative to parent (None for a root)."""
    trees = [parent, commit] if parent else ["--root", "--no-commit-id", commit]
    diff = ["diff-tree", "-r", "--no-renames", "--no-color"]
    names = git(*diff, "--name-only", "--diff-filter=A", "-z", *trees)
    patch = git(
        *diff, "-p", "-U0", "--text", "--no-ext-diff", "--no-textconv",
        "--src-prefix=", "--dst-prefix=", *trees,
    )
    found = {("new file name", name) for name in names.split("\0") if name}
    return found | {(f"{path}:{number}", line) for path, number, line in added_lines(patch)}


def commit_problems(commit, identity_emails, text_emails):
    author, committer, message = git(
        "show", "-s", "--no-show-signature", "--encoding=UTF-8", "--format=%ae%x00%ce%x00%B", commit
    ).split("\0", 2)
    for role, email in (("author", author), ("committer", committer)):
        if not allowed(email, identity_emails):
            yield f"{role} email", f"{masked(email)} is not a noreply address"
    texts = [(f"commit message line {n}", line) for n, line in enumerate(message.splitlines(), 1)]
    parents = git("rev-list", "--parents", "-n1", commit).split()[1:]
    # What a merge takes from one parent was checked in that parent's own commits.
    texts += sorted(set.intersection(*(additions(commit, parent) for parent in parents or [None])))
    for place, text in texts:
        if any(text_problems(place, text_emails)):
            place = "new file name (hidden)" if place == "new file name" else "(file name hidden)"
        for problem in text_problems(text, text_emails):
            yield place, problem


def range_commits(spec):
    base, dots, head = spec.partition("..")
    if not (base and dots and head) or base.startswith("-") or head.startswith("."):
        raise CannotCheck(f"--range needs <base>..<head>, got {spec!r}")
    return git("rev-list", "--reverse", "--end-of-options", spec).split()


def private_word_problems(commits):
    """Apply the optional private word list, or return None when it is not set up here."""
    script = Path(__file__).with_name("check_private_words.py")
    if not script.exists():
        return None
    spec = importlib.util.spec_from_file_location("check_private_words", script)
    words_check = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(words_check)
    default_list = Path(words_check.DEFAULT_LIST).expanduser()
    if not os.environ.get("KNOWGATE_PRIVATE_WORDS") and not default_list.exists():
        return None
    problems = []
    try:
        words = words_check.load_words()
        for commit in commits:
            for place, text in words_check.commit_texts(commit):
                haystack = words_check.normalize(text)
                shown = words_check.without_words(place, words)
                problems += [
                    f"private word (list line {number}) in {shown}"
                    for number, word in words if word in haystack
                ]
    except words_check.CannotCheck as error:
        raise CannotCheck(str(error))
    return problems


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--check-config", action="store_true")
    parser.add_argument("--range", metavar="BASE..HEAD")
    parser.add_argument("--allow-email-regex", action="append", default=[], metavar="REGEX")
    args = parser.parse_args()
    if not (args.check_config or args.range):
        parser.error("give --check-config, --range <base>..<head>, or both")
    for pattern in args.allow_email_regex:
        try:
            re.compile(pattern)
        except re.error as error:
            parser.error(f"--allow-email-regex {pattern!r}: {error}")
    identity_emails = IDENTITY_EMAILS + args.allow_email_regex
    text_emails = identity_emails + TEXT_EMAILS
    problems, notes = [], []
    try:
        if args.check_config:
            problems += config_problems(identity_emails)
            notes.append("current Git identity")
        if args.range:
            commits = range_commits(args.range)
            for commit in commits:
                problems += [
                    f"{commit[:10]} {place}: {problem}"
                    for place, problem in commit_problems(commit, identity_emails, text_emails)
                ]
            listed = private_word_problems(commits)
            problems += listed or []
            words = "not set up, skipped" if listed is None else "applied"
            notes.append(f"{len(commits)} commit(s) in {args.range} (private word list {words})")
    except CannotCheck as error:
        print(f"public identity check could not run: {error}", file=sys.stderr)
        return 2
    if problems:
        print("\n".join(problems), file=sys.stderr)
        print("Stopped. Fix the identity or text above, rewriting local commits if needed.", file=sys.stderr)
        return 1
    print("public identity check passed: " + "; ".join(notes))
    return 0


if __name__ == "__main__":
    sys.exit(main())
