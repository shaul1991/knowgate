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
    result = subprocess.run(["git", *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode:
        raise CannotCheck(f"git {args[0]} failed: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout


def load_words():
    path = Path(os.environ.get("KNOWGATE_PRIVATE_WORDS") or DEFAULT_LIST).expanduser()
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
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
    """Yield (path, line number, text) for each line a `git diff-tree -p` patch adds."""
    path, columns, number = "", 0, 0
    for line in patch.split(b"\n"):
        hunk = re.match(rb"(@@+) .*?\+(\d+)(?:,\d+)? @@", line)
        if hunk:
            # A merge has one marker column per parent.
            columns, number = len(hunk[1]) - 1, int(hunk[2])
        elif line.startswith(b"diff "):
            columns = 0
        elif not columns:
            if line.startswith(b"+++ "):
                path = line[4:].decode(errors="replace").rstrip("\t")
        elif b"-" not in line[:columns] and not line.startswith(b"\\"):
            # In a merge, a line missing from only some parents was already checked in its own commit.
            if line[:columns] == b"+" * columns:
                yield path, number, line[columns:].decode(errors="replace")
            number += 1


def commit_texts(commit):
    short = commit[:10]
    message = git("show", "-s", "--no-show-signature", "--encoding=UTF-8", "--format=%B", commit)
    for number, line in enumerate(message.decode(errors="replace").splitlines(), 1):
        yield f"{short} commit message line {number}", line
    diff = ["diff-tree", "--root", "--no-commit-id", "-r", "-c", "--no-renames", "--no-color"]
    names = git(*diff, "--name-only", "--diff-filter=A", "-z", commit)
    for name in filter(None, names.decode(errors="replace").split("\0")):
        yield f"{short} new file name", name
    patch = git(
        *diff, "-p", "-U0", "--text", "--no-ext-diff", "--no-textconv",
        "--src-prefix=", "--dst-prefix=", commit,
    )
    for path, number, line in added_lines(patch):
        yield f"{short} {path}:{number}", line


def push_texts(remote, updates):
    seen = set()
    for update in updates:
        local_ref, local_sha, remote_ref, remote_sha = update.split()
        if not local_sha.strip("0"):
            continue  # Deleting a remote ref publishes nothing.
        yield "ref name", remote_ref
        target = local_sha
        while git("cat-file", "-t", target).strip() == b"tag":
            tag = git("cat-file", "tag", target).decode(errors="replace")
            header, _, message = tag.partition("\n\n")
            for number, line in enumerate(message.splitlines(), 1):
                yield f"tag message line {number}", line
            target = header.split("\n", 1)[0].split()[1]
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
    for shown in (place, f"{place.split(' ')[0]} {hidden}"):
        if not any(word in normalize(shown) for _, word in words):
            return shown
    return hidden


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
            texts = push_texts(args.remote, sys.stdin.read().splitlines())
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
