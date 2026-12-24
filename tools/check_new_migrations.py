#!/usr/bin/env python3
"""Fail when a newly added migration can break the previously deployed version.

    tools/check_new_migrations.py BASE      BASE is a commit, for example origin/main

A deployment does not undo migrations, so the previous image must keep working on the new
schema. Only files under db/migrations that HEAD has and BASE does not are read.

A statement that really is needed passes with a reason in a comment right before it:

    -- breaks-previous-version: the column has been unused since the last release
    ALTER TABLE documents DROP COLUMN old_name;

It is still listed, and the owner has to confirm it before the merge.

This reads statements, it does not run them. It looks inside DO blocks and the SQL text they
execute as far as it can be read, but not inside function bodies. It does not judge changed
policies, triggers, revoked privileges, the CHECK of a new column, or edits to files that
already exist.

Exit status: 0 nothing unexplained, 1 a risky statement was found, 2 the check could not run.
"""

import os
import re
import subprocess
import sys

MIGRATIONS = "db/migrations"
REASON = re.compile(r"breaks-previous-version:\s*(\S.*)")
DOLLAR = re.compile(r"\$(?:[^\W\d]\w*)?\$")
STRING = re.compile(r"'(?:[^']|'')*'")
ESCAPE_STRING = re.compile(r"[eE]'(?:[^'\\]|\\.|'')*'", re.S)
IDENTIFIER = re.compile(r'"((?:[^"]|"")*)"')

NAME = r"([\w.%]+)"
CREATE_TABLE = re.compile(rf"\bCREATE (?:\w+ ){{0,2}}?TABLE (?:IF NOT EXISTS )?{NAME}", re.I)
ALTER_TABLE = re.compile(rf"\bALTER TABLE (?:IF EXISTS )?(?:ONLY )?{NAME}(?: ?\*)? ([^;]*)", re.I)
DROP_TABLE = re.compile(r"\bDROP TABLE (?:IF EXISTS )?([\w.%]+(?: ?, ?[\w.%]+)*)", re.I)
UNIQUE_INDEX = re.compile(
    rf"\bCREATE UNIQUE INDEX (?:CONCURRENTLY )?(?:(?:IF NOT EXISTS )?[\w.%]+ )?ON (?:ONLY )?{NAME}", re.I
)
ANYWHERE = [(re.compile(pattern, re.I), reason) for pattern, reason in (
    (r"\bDROP (?:(?:MATERIALIZED )?VIEW|SCHEMA|TYPE|DOMAIN|SEQUENCE|FUNCTION|PROCEDURE|ROUTINE|AGGREGATE"
     r"|EXTENSION|OWNED|ROLE|USER)\b", "drops an object the previous version may use"),
    (r"\bDROP INDEX\b", "drops an index that ON CONFLICT may need"),
    (r"\bALTER DOMAIN [\w.%]+ (?:ADD|SET NOT NULL)\b", "adds a constraint"),
    (r"\bALTER TYPE [\w.%]+ (?:DROP|ALTER) ATTRIBUTE\b", "drops or changes an attribute of a type"),
    (r"\bTRUNCATE (?!ON\b|OR\b)\w|\bDELETE FROM\b", "deletes rows"),
    (r"\bALTER (?!TABLE\b|INDEX\b|POLICY\b|TRIGGER\b)(?:\w+ ){1,2}[\w.%]+[^;]*? (?:RENAME|SET SCHEMA)\b",
     "renames or moves an object"),
)]
ACTIONS = [(re.compile(pattern, re.I), reason) for pattern, reason in (
    (r"DROP CONSTRAINT\b", "drops a constraint that ON CONFLICT may need"),
    (r"DROP\b", "drops a column"),
    (r"RENAME\b|SET SCHEMA\b", "renames or moves a table, column or constraint"),
    (r"ALTER (?:COLUMN )?[\w%]+ (?:SET DATA )?TYPE\b", "changes a column type"),
    (r"ALTER (?:COLUMN )?[\w%]+ SET NOT NULL\b", "makes a column required"),
    (r"ALTER (?:COLUMN )?[\w%]+ (?:SET|ADD) GENERATED ALWAYS\b", "rejects values the previous version may write"),
    (r"ALTER (?:COLUMN )?[\w%]+ DROP (?:DEFAULT|IDENTITY|EXPRESSION)\b", "drops a column default"),
    (r"ADD (?:CONSTRAINT|CHECK|UNIQUE|PRIMARY KEY|FOREIGN KEY|EXCLUDE)\b", "adds a constraint"),
)]
ADD_COLUMN = re.compile(r"ADD (?:COLUMN )?(?:IF NOT EXISTS )?[\w%]+ (.*)", re.I)
HAS_DEFAULT = re.compile(r"^(?:small|big)?serial\d?\b|(?<!SET )\bDEFAULT\b(?! NULL\b)|\bGENERATED\b", re.I)
ROW_SECURITY = re.compile(r"(?:ENABLE|FORCE) ROW LEVEL SECURITY\b", re.I)


class CannotCheck(Exception):
    pass


def plain(text):
    """Put a statement on one line and reduce the ways to write the same name or value to one."""
    text = re.sub(r"%\d+\$", "%", text)
    # 'ALTER TABLE ' || quote_ident(name) || ' DROP ...': a call or variable becomes an unknown name
    text = re.sub(r"\|\|\s*(?:\w+\s*\([^()]*\)|\w+(?=\s*\|\|))", " %I ", text).replace("||", " ")
    text = re.sub(r"\s*\.\s*", ".", " ".join(text.split()))
    return re.sub(r"\bDEFAULT ?\( ?NULL ?\)", "DEFAULT NULL", text, flags=re.I)


def split(sql, first_line=1, inside_do=False):
    """Yield (line, text, comments, DO body or None) for each statement, on one line of plain words."""
    text, comments, body, start = [], [], None, None
    position, ended_on = 0, None
    while position < len(sql):
        char, line = sql[position], first_line + sql.count("\n", 0, position)
        begins_word = position == 0 or not re.match(r"[\w$]", sql[position - 1])
        end, piece = position + 1, char
        if sql.startswith("--", position):
            end = sql.find("\n", position)
            end = len(sql) if end < 0 else end
            if start or line != ended_on:  # a comment behind a finished statement is not about the next one
                comments.append(sql[position + 2:end])
            piece = " "
        elif sql.startswith("/*", position):
            depth, end = 1, position + 2
            while depth:
                mark = re.compile(r"/\*|\*/").search(sql, end)
                if not mark:
                    raise CannotCheck(f"line {line}: unclosed comment")
                depth += 1 if mark.group() == "/*" else -1
                end = mark.end()
            if start or line != ended_on:
                comments.append(sql[position + 2:end - 2])
            piece = " "
        elif char == "$" and begins_word and (tag := DOLLAR.match(sql, position)):
            close = sql.find(tag.group(), tag.end())
            if close < 0:
                raise CannotCheck(f"line {line}: unclosed {tag.group()}")
            content, end = sql[tag.end():close], close + len(tag.group())
            if inside_do:  # a quoted string such as EXECUTE $q$ALTER TABLE ...$q$
                piece = f" {content} "
            else:
                body = (content, first_line + sql.count("\n", 0, tag.end()))
                piece = " BODY "
        elif char == "'" or (char in "eE" and begins_word and sql.startswith("'", position + 1)):
            match = (STRING if char == "'" else ESCAPE_STRING).match(sql, position)
            if not match:
                raise CannotCheck(f"line {line}: unclosed string")
            end = match.end()
            if not inside_do and re.fullmatch(r"\s*DO(?:\s+LANGUAGE\s+\w+)?\s*", "".join(text), re.I):
                body = (match.group()[match.group().index("'") + 1:-1].replace("''", "'"), line)
            piece = " " + re.sub(r"^[eE]?'|'", " ", match.group()) + " " if inside_do else " STR "
        elif char == '"':
            match = IDENTIFIER.match(sql, position)
            if not match:
                raise CannotCheck(f"line {line}: unclosed quoted name")
            end, piece = match.end(), re.sub(r"[^\w%]", "_", match.group(1))
        elif char == ";":
            if start:
                yield start, plain("".join(text)), comments, body
            ended_on = line
            text, comments, body, start = [], [], None, None
            position = end
            continue
        if start is None and piece.strip():
            start = line
        text.append(piece)
        position = end
    if start:
        yield start, plain("".join(text)), comments, body


def statements(sql):
    for line, text, comments, body in split(sql):
        if body and re.match(r"DO\b", text, re.I):
            for inner_line, inner_text, inner_comments, _ in split(*body, inside_do=True):
                yield inner_line, inner_text, comments + inner_comments
        else:
            yield line, text, comments


def table_name(name):
    return name.lower().removeprefix("public.")


def created_tables(sql):
    names = {table_name(match.group(1)) for _, text, _ in statements(sql) for match in CREATE_TABLE.finditer(text)}
    return {name for name in names if "%" not in name}


def actions(text):
    """Split the actions of one ALTER TABLE at its top-level commas and drop everything in parentheses."""
    depth, current = 0, ""
    for char in text:
        if char == ")":
            depth -= 1
        if char == "," and depth <= 0:
            yield current.strip()
            current = ""
        elif depth <= 0 and char not in "()":
            current += char
        if char == "(":
            depth += 1
            current += " "
    yield current.strip()


def action_problem(action):
    for pattern, reason in ACTIONS:
        if pattern.match(action):
            return reason
    if match := ADD_COLUMN.match(action):
        definition = match.group(1)
        has_default = HAS_DEFAULT.search(definition)
        if not has_default and re.search(r"\b(?:NOT NULL|PRIMARY KEY)\b", definition, re.I):
            return "adds a required column without a default"
        constant = re.search(r"(?<!SET )\bDEFAULT (?:STR\b|[-+]?\d|true\b|false\b)", definition, re.I)
        if constant and re.search(r"\bUNIQUE\b", definition, re.I):
            return "adds a unique column that gets the same default in every row"
    return None


def problems(text, new_tables):
    for pattern, reason in ANYWHERE:
        if pattern.search(text):
            yield reason
    for match in DROP_TABLE.finditer(text):
        if any(table_name(name.strip()) not in new_tables for name in match.group(1).split(",")):
            yield "drops a table"
    for match in UNIQUE_INDEX.finditer(text):
        if table_name(match.group(1)) not in new_tables:
            yield "adds a unique constraint"
    for match in ALTER_TABLE.finditer(text):
        if table_name(match.group(1)) not in new_tables:
            yield from filter(None, map(action_problem, actions(match.group(2))))
            # A loop over new tables is the usual reason for a placeholder here.
            if "%" not in match.group(1) and any(map(ROW_SECURITY.match, actions(match.group(2)))):
                yield "hides rows from the previous version"


def git(*args):
    result = subprocess.run(["git", *args], capture_output=True)
    if result.returncode:
        raise CannotCheck(f"git {args[0]} failed: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout.decode()


def migration_names(*args):
    return [name for name in git(*args, "--", MIGRATIONS).split("\0") if name.endswith(".sql")]


def check(base):
    """Return [(path, line, problem, statement, reason or None)] for the files HEAD adds to BASE."""
    # Without rename detection, a renamed file counts as a new one.
    added = migration_names("diff", "--no-renames", "--diff-filter=A", "--name-only", "-z", base, "HEAD")
    sources = {path: git("show", f"HEAD:{path}") for path in added}
    old_tables = set()
    for path in migration_names("ls-tree", "-r", "--full-tree", "--name-only", "-z", base):
        old_tables |= created_tables(git("show", f"{base}:{path}"))
    found = []
    new_tables = set()
    for path, sql in sources.items():
        try:
            new_tables |= created_tables(sql) - old_tables
        except CannotCheck as error:
            raise CannotCheck(f"{path}: {error}")
    for path, sql in sources.items():
        for line, text, comments in statements(sql):
            reason = next((match.group(1) for comment in comments if (match := REASON.search(comment))), None)
            for problem in dict.fromkeys(problems(text, new_tables)):
                found.append((path, line, problem, text, reason))
    return added, found


def main():
    if len(sys.argv) != 2 or sys.argv[1].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        os.chdir(git("rev-parse", "--show-toplevel").rstrip("\n"))
        added, found = check(sys.argv[1])
    except CannotCheck as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    for path, line, problem, text, reason in found:
        message = f"{problem}: {text[:120]}"
        if reason:
            message += f" (reason given: {reason}; the owner must confirm before merging)"
        if os.environ.get("GITHUB_ACTIONS"):
            escaped = message.replace("%", "%25")
            print(f"::{'warning' if reason else 'error'} file={path},line={line}::{escaped}")
        else:
            print(f"{'ALLOWED' if reason else 'RISKY'} {path}:{line}: {message}")
    if any(reason is None for *_, reason in found):
        print("The previous version must keep working after this migration. See CONTRIBUTING.md.", file=sys.stderr)
        return 1
    print(f"Checked {len(added)} new migration file(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
