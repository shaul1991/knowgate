#!/usr/bin/env python3
"""Stop commits that would publish a personal email, a home directory path, or a secret.

Before committing:  check_public_identity.py --check-config
Before a push:      check_public_identity.py --range <base>..<head>   (or <base>...<head>)

--check-config reads the author and committer identity the next commit would carry (Git config
and GIT_* environment together) and requires a GitHub noreply address.
--range checks every commit in the range, not only the last one: author and committer email,
the commit message, new file names, and added lines. Both ends must name commits.

Addresses on reserved example domains are accepted in text, never as a commit identity.
--allow-email-regex adds a whole-address pattern to both lists. Findings name the place and
the kind, not the text, and hide a file name that holds such text, because this output may
be pasted somewhere public.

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
# The local part may be quoted ("first last"@...), with the quotes themselves escaped in JSON.
EMAIL = re.compile(
    r"(?:\"(?:[^\"\\\r\n]|\\.)*\\?\"|[A-Za-z0-9._%+\-\[\]]+)@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}"
)
USER_NAME = r"[^\s/\\\"'`<>|*?:;,()\[\]{}$%]+"  # any script; not a placeholder such as $USER
UNIX_HOME = re.compile(r"/(?:Users|home)/" + USER_NAME)
WINDOWS_HOME = re.compile(r"[a-z]:[\\/]+users[\\/]+" + USER_NAME, re.IGNORECASE)
WORD_BEFORE = re.compile(r"[^\s\"'`=:,;()<>\[\]{}|]*$")
SECRET = re.compile(
    r"gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}|xox[abprs]-[A-Za-z0-9-]{10,}"
    r"|AIza[0-9A-Za-z_-]{35}|\b(?:AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,})"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
)
ESCAPE = re.compile(r"\\(u[0-9A-Fa-f]{4}|x[0-9A-Fa-f]{2}|.)")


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
    local, _, domain = email.rpartition("@")
    return local.strip('"')[:1] + "***@" + domain[:1] + "***"


def has_home_path(text):
    if WINDOWS_HOME.search(text):
        return True
    for match in UNIX_HOME.finditer(text):
        before = WORD_BEFORE.search(text[: match.start()])[0]
        # After `src` or `site.example` this continues another path; after a flag such as -I it does not.
        if before.startswith("-") or not re.search(r"[\w.~]$", before):
            return True
    return False


def text_problems(text, text_emails):
    """Return the kinds of stopped text found, never the text itself."""
    found = []
    # Read the line again with string escapes undone: in "\\n<token>" the n is not part of the token.
    unescaped = ESCAPE.sub(lambda match: match[1] if match[1] in "/\\" else " ", text)
    for variant in dict.fromkeys((text, unescaped)):
        if has_home_path(variant):
            found.append("home directory path")
        if SECRET.search(variant):
            found.append("secret-like token")
        found += [
            f"email address {masked(email)}"
            for email in EMAIL.findall(variant) if not allowed(email, text_emails)
        ]
    return list(dict.fromkeys(found))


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


def safe_place(place, is_sensitive):
    """Hide a file name that itself holds stopped text; keep the line number."""
    # Git writes a name with a quote or backslash in it C-escaped inside double quotes, which
    # a listed word would not match as written, so such a name is always hidden.
    if not place.startswith('"') and not is_sensitive(place):
        return place
    line = place.rpartition(":")[2]
    return f"(file name hidden):{line}" if line.isdigit() and ":" in place else "(file name hidden)"


def commit_problems(commit, identity_emails, text_emails, is_sensitive):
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
        for problem in text_problems(text, text_emails):
            yield safe_place(place, is_sensitive), problem


def range_commits(spec):
    """Return the commits of <base>..<head> or <base>...<head>, both ends being commits."""
    match = re.fullmatch(r"([^.:-][^:]*?)(\.\.\.?)([^.:-][^:]*)", spec)
    if not match:  # a ':' names a file inside a commit, which has no author to check
        raise CannotCheck("--range needs <base>..<head>, each naming a commit")
    base, dots, head = match.groups()
    ends = [git("rev-parse", "--verify", "--end-of-options", f"{rev}^{{commit}}").strip() for rev in (base, head)]
    return git("rev-list", "--reverse", "--end-of-options", dots.join(ends)).split()


def load_private_words():
    """Return (the check_private_words module, its word list), or None when not set up here."""
    script = Path(__file__).with_name("check_private_words.py")
    if not script.exists():
        return None
    spec = importlib.util.spec_from_file_location("check_private_words", script)
    words_check = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(words_check)
    default_list = Path(words_check.DEFAULT_LIST).expanduser()
    if not os.environ.get("KNOWGATE_PRIVATE_WORDS") and not default_list.exists():
        return None
    try:
        return words_check, words_check.load_words()
    except words_check.CannotCheck:
        # The reason names the list's local path, so it is not repeated here.
        raise CannotCheck(
            "the private word list ($KNOWGATE_PRIVATE_WORDS or its default place) is unreadable or empty"
        ) from None


def private_word_problems(commits, private, is_sensitive):
    words_check, words = private
    problems = []
    try:
        for commit in commits:
            for place, text in words_check.commit_texts(commit):
                haystack = words_check.normalize(text)
                shown = place[:11] + safe_place(place[11:], is_sensitive)  # "<10 hex> <place>"
                problems += [
                    f"private word (list line {number}) in {shown}"
                    for number, word in words if word in haystack
                ]
    except words_check.CannotCheck as error:
        raise CannotCheck(str(error)) from None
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
    problems, notes, private = [], [], None

    def is_sensitive(text):
        if text_problems(text, text_emails):
            return True
        return bool(private) and any(word in private[0].normalize(text) for _, word in private[1])

    try:
        if args.check_config:
            problems += config_problems(identity_emails)
            notes.append("current Git identity")
        if args.range:
            private = load_private_words()
            commits = range_commits(args.range)
            for commit in commits:
                found = commit_problems(commit, identity_emails, text_emails, is_sensitive)
                problems += [f"{commit[:10]} {place}: {problem}" for place, problem in found]
            if private:
                problems += private_word_problems(commits, private, is_sensitive)
            words = "applied" if private else "not set up, skipped"
            notes.append(f"{len(commits)} commit(s) in the range (private word list {words})")
    except CannotCheck as error:
        reason = "the details hold text this check stops" if is_sensitive(str(error)) else error
        print(f"public identity check could not run: {reason}", file=sys.stderr)
        return 2
    if problems:
        print("\n".join(problems), file=sys.stderr)
        print("Stopped. Fix the identity or text above, rewriting local commits if needed.", file=sys.stderr)
        return 1
    print("public identity check passed: " + "; ".join(notes))
    return 0


if __name__ == "__main__":
    sys.exit(main())
