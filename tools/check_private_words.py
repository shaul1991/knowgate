#!/usr/bin/env python3
"""Stop a push, or a PR title and body, that contains a word from your private list.

As a Git pre-push hook:  check_private_words.py <remote> <url>  (Git supplies the refs on stdin)
For any other text:      check_private_words.py --text [FILE ...]  (stdin when no FILE is given)

The list lives outside the repository: $KNOWGATE_PRIVATE_WORDS, or
~/.config/knowgate/private-words.txt. One word or phrase per line; blank lines and lines
starting with '#' are ignored. Matching is literal and case-insensitive.

Exit status: 0 nothing found, 1 a listed word was found, 2 the check could not run.
Setup and limits: CONTRIBUTING.md.
"""

import argparse
import os
import re
import subprocess
import sys
import unicodedata
from pathlib import Path

DEFAULT_LIST = "~/.config/knowgate/private-words.txt"


class CannotCheck(Exception):
    pass


def normalize(text):
    # macOS can store Hangul decomposed (NFD), which would not match a composed word.
    return unicodedata.normalize("NFC", unicodedata.normalize("NFC", text).casefold())


def git(*args):
    # A push sends the original objects, so do not read `git replace` substitutes.
    result = subprocess.run(
        ["git", "--no-replace-objects", "-c", "core.quotePath=off", *args],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if result.returncode:
        raise CannotCheck(f"git {args[0]} failed: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout


def load_words():
    path = os.environ.get("KNOWGATE_PRIVATE_WORDS") or DEFAULT_LIST
    try:
        lines = Path(path).expanduser().read_text(encoding="utf-8-sig").splitlines()
    except (OSError, UnicodeError) as error:
        raise CannotCheck(f"cannot read the private word list {path}: {type(error).__name__}")
    words = [
        (number, normalize(line.strip()))
        for number, line in enumerate(lines, 1)
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if not words:
        raise CannotCheck(f"the private word list {path} is empty")
    return words


def added_lines(patch):
    """Yield (path, line number, text) for each line a `git diff-tree -p -U0` patch adds."""
    path, number, in_hunk = "", 0, False
    for line in patch.split(b"\n"):
        hunk = re.match(rb"@@ .*?\+(\d+)(?:,\d+)? @@", line)
        if hunk:
            in_hunk, number = True, int(hunk[1])
        elif line.startswith(b"diff "):
            in_hunk = False
        elif not in_hunk:
            if line.startswith(b"+++ "):
                path = line[4:].decode(errors="replace").rstrip("\t")
        elif line.startswith(b"+"):
            yield path, number, line[1:].decode(errors="replace")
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
    found = {("new file name", n) for n in names.decode(errors="replace").split("\0") if n}
    return found | {(f"{path}:{number}", line) for path, number, line in added_lines(patch)}


def commit_texts(commit):
    short = commit[:10]
    message = git("show", "-s", "--no-show-signature", "--encoding=UTF-8", "--format=%B", commit)
    for number, line in enumerate(message.decode(errors="replace").splitlines(), 1):
        yield f"{short} commit message line {number}", line
    parents = git("rev-list", "--parents", "-n1", commit).decode().split()[1:]
    # What a merge takes from one parent was checked in that parent's own commits.
    new = set.intersection(*(additions(commit, parent) for parent in parents or [None]))
    for place, text in sorted(new):
        yield f"{short} {place}", text


def push_texts(remote, updates):
    seen = set()
    for update in updates:
        local_ref, local_sha, remote_ref, remote_sha = update.rsplit(" ", 3)
        if not local_sha.strip("0"):
            continue  # Deleting a remote ref publishes nothing.
        yield "ref name", remote_ref
        target = local_sha
        while (kind := git("cat-file", "-t", target).strip()) == b"tag":
            lines = git("cat-file", "tag", target).decode(errors="replace").splitlines()
            for number, line in enumerate(lines, 1):
                # Only the header line 4 names the tagger; the message may start a line the same way.
                if number != 4 or not line.startswith("tagger "):
                    yield f"tag object line {number}", line
            target = lines[0].split()[1]
        if kind != b"commit":
            raise CannotCheck("a pushed ref does not point to a commit")
        known = [f"--remotes={remote}"]
        if remote_sha.strip("0"):
            has_remote_sha = subprocess.run(
                ["git", "cat-file", "-e", f"{remote_sha}^{{commit}}"], stderr=subprocess.DEVNULL
            )
            if has_remote_sha.returncode == 0:
                known.append(remote_sha)
        for commit in git("rev-list", target, "--not", *known).decode().split():
            if commit not in seen:
                seen.add(commit)
                yield from commit_texts(commit)


def file_texts(paths):
    for path in paths or ["-"]:
        name = "stdin" if path == "-" else path
        try:
            data = sys.stdin.buffer.read() if path == "-" else Path(path).read_bytes()
        except OSError as error:
            raise CannotCheck(f"cannot read {name}: {type(error).__name__}")
        if not data.strip():
            raise CannotCheck(f"{name} is empty")
        for number, line in enumerate(data.decode(errors="replace").splitlines(), 1):
            yield f"{name}:{number}", line


def without_words(place, words):
    hidden = "(the location contains a listed word)"
    if not any(word in normalize(place) for _, word in words):
        return place
    commit = re.match(r"[0-9a-f]{10} ", place)
    return (commit[0] if commit else "") + hidden


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--text", nargs="*", metavar="FILE")
    parser.add_argument("remote", nargs="?")
    parser.add_argument("url", nargs="?")
    args = parser.parse_args()
    if (args.text is None) == (args.remote is None):
        parser.error("give either --text or the pre-push arguments <remote> <url>")
    try:
        words = load_words()
        if args.text is not None:
            texts = file_texts(args.text)
        else:
            texts = push_texts(args.remote, sys.stdin.buffer.read().decode().splitlines())
        found = False
        for place, text in texts:
            haystack = normalize(text)
            for number, word in words:
                if word in haystack:
                    found = True
                    # Name the list line, not the word: this output may be pasted somewhere public.
                    shown = without_words(place, words)
                    print(f"private word (list line {number}) in {shown}", file=sys.stderr)
    except CannotCheck as error:
        print(f"private word check could not run: {error}", file=sys.stderr)
        return 2
    if found:
        print("Stopped. Remove the words above, rewriting local commits if needed.", file=sys.stderr)
    return int(found)


if __name__ == "__main__":
    sys.exit(main())
