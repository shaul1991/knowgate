import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / "tools" / "check_new_migrations.py"


@pytest.fixture
def check(tmp_path):
    """Commit the given files on top of a base that has a `documents` table, then run the script."""
    env = {key: value for key, value in os.environ.items() if not key.startswith(("GIT_", "GITHUB_"))} | {
        "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com",
    }

    def git(*args):
        subprocess.run(["git", *args], cwd=tmp_path, env=env, check=True, capture_output=True)

    def write(files):
        for name, sql in files.items():
            path = tmp_path / "db" / "migrations" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(sql, encoding="utf-8")
        git("add", "-A")
        git("commit", "-qm", "x")

    git("init", "-q", "-b", "main")
    write({"001_init.sql": "CREATE TABLE IF NOT EXISTS public.documents (id INT, old TEXT);\n"})

    def run(files, base="HEAD^", **extra):
        write({"002_new.sql": files} if isinstance(files, str) else files)
        return subprocess.run(
            [sys.executable, str(SCRIPT), base], cwd=tmp_path, env=env | extra, capture_output=True, text=True
        )

    run.git = git
    run.path = tmp_path
    return run


@pytest.mark.parametrize("sql", [
    "ALTER TABLE documents DROP COLUMN old;",
    "alter table if exists only public.documents\n  drop old;",
    'ALTER TABLE "public"."documents" DROP COLUMN "old";',
    "ALTER TABLE documents ADD COLUMN a INT, DROP COLUMN old;",
    "DROP TABLE documents;",
    "DROP TABLE IF EXISTS scratch, public.documents CASCADE;",
    "DROP VIEW recent_documents;",
    "ALTER TABLE documents RENAME TO notes;",
    "ALTER TABLE documents RENAME COLUMN old TO new;",
    "ALTER TYPE tier RENAME VALUE 'a' TO 'b';",
    "ALTER TABLE documents ALTER COLUMN id TYPE BIGINT;",
    "ALTER TABLE documents ALTER id SET DATA TYPE BIGINT;",
    "ALTER TABLE documents ALTER COLUMN old SET NOT NULL;",
    "ALTER TABLE documents ALTER COLUMN old DROP DEFAULT;",
    "ALTER TABLE documents ADD COLUMN a INT NOT NULL;",
    "ALTER TABLE documents ADD COLUMN a INT NOT NULL DEFAULT NULL;",
    "ALTER TABLE documents ADD a INT /* DEFAULT 1 */ NOT NULL CHECK (a > 0);",
    "ALTER TABLE documents ADD CONSTRAINT positive CHECK (id > 0);",
    "ALTER TABLE documents ADD CHECK (id > 0) NOT VALID;",
    "ALTER TABLE documents DROP CONSTRAINT documents_pkey;",
    "CREATE UNIQUE INDEX IF NOT EXISTS one_id ON public.documents (id);",
    "CREATE UNIQUE INDEX ON documents (id);",
    "TRUNCATE documents;",
    "DELETE FROM documents WHERE old IS NULL;",
    # Listing an existing table again does not make it new.
    "CREATE TABLE IF NOT EXISTS documents (id INT); ALTER TABLE documents DROP COLUMN old;",
    # Inside a DO block, directly and as executed text.
    "DO $$ BEGIN IF true THEN ALTER TABLE documents DROP COLUMN old; END IF; END $$;",
    "DO $$ BEGIN EXECUTE format('ALTER TABLE public.%I DROP COLUMN old', 'documents'); END $$;",
    "DO $$ BEGIN EXECUTE $q$DROP TABLE documents$q$; END $$;",
    "DO $$ BEGIN EXECUTE 'ALTER TABLE ' || quote_ident(t) || ' DROP COLUMN old'; END $$;",
    "DO $$ BEGIN EXECUTE 'DROP TABLE ' || 'documents'; END $$;",
    "DO $$ BEGIN EXECUTE format('ALTER TABLE %1$I DROP COLUMN old', t); END $$;",
    "DO $$ BEGIN EXECUTE format('ALTER TABLE documents ALTER COLUMN %I TYPE BIGINT', c); END $$;",
    "DO $$ BEGIN EXECUTE format('ALTER TABLE documents ALTER COLUMN %I SET NOT NULL', c); END $$;",
    "DO 'BEGIN DROP TABLE documents; END';",
    "DO $$ BEGIN EXECUTE format('CREATE TABLE %I (id INT)', t);"
    " EXECUTE format('ALTER TABLE %I DROP COLUMN old', t); END $$;",
    # Names that look like a default, and other ways to write the same thing.
    "ALTER TABLE documents ADD COLUMN serial TEXT NOT NULL;",
    "ALTER TABLE documents ADD COLUMN generated BOOLEAN NOT NULL;",
    'ALTER TABLE documents ADD COLUMN "default" BOOLEAN NOT NULL;',
    "ALTER TABLE documents ADD COLUMN a INT NOT NULL DEFAULT (NULL);",
    "ALTER TABLE public . documents DROP COLUMN old;",
    "ALTER TABLE documents ADD COLUMN a INT DEFAULT 0 UNIQUE;",
    "ALTER TABLE documents ALTER COLUMN id SET GENERATED ALWAYS;",
    "ALTER TABLE documents ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY;",
    "ALTER TABLE documents ENABLE ROW LEVEL SECURITY;",
    "ALTER TABLE documents ADD COLUMN x INT, ENABLE ROW LEVEL SECURITY;",
    "ALTER TABLE documents ADD COLUMN a TEXT UNIQUE DEFAULT 'x';",
    "ALTER DOMAIN label SET NOT NULL;",
    "ALTER DOMAIN label ADD CHECK (VALUE <> '');",
    "ALTER TYPE pair DROP ATTRIBUTE a;",
])
def test_statement_that_breaks_the_previous_version_fails(check, sql):
    result = check(sql)
    assert result.returncode == 1, result.stdout + result.stderr
    assert "RISKY db/migrations/002_new.sql:" in result.stdout


@pytest.mark.parametrize("sql", [
    "ALTER TABLE documents ADD COLUMN IF NOT EXISTS a TEXT;",
    "ALTER TABLE documents ADD COLUMN a TEXT NOT NULL DEFAULT 'DROP TABLE documents;';",
    "ALTER TABLE documents ADD COLUMN a BIGSERIAL NOT NULL;",
    "ALTER TABLE documents ADD COLUMN a TEXT CHECK (a IS NOT NULL OR old IS NULL);",
    "-- DROP TABLE documents;\n/* DROP /* nested */ TABLE documents; */ SELECT 1;",
    "ALTER TABLE documents ADD COLUMN a INT UNIQUE;",
    "ALTER TABLE documents ADD COLUMN a UUID NOT NULL DEFAULT gen_random_uuid() UNIQUE;",
    "ALTER TABLE documents ADD COLUMN a BIGINT GENERATED BY DEFAULT AS IDENTITY UNIQUE;",
    "ALTER TABLE documents ADD COLUMN a INT DEFAULT NULL UNIQUE;",
    "ALTER TABLE documents ADD COLUMN a INT UNIQUE REFERENCES t(id) ON DELETE SET DEFAULT;",
    "DO $$ BEGIN EXECUTE 'ALTER TABLE ' || t || ' ENABLE ROW LEVEL SECURITY'; END $$;",
    "CREATE TABLE a (id INT); ALTER TABLE a ENABLE ROW LEVEL SECURITY;",
    "CREATE INDEX IF NOT EXISTS by_old ON documents (old);",
    "DROP POLICY IF EXISTS p ON documents; CREATE POLICY p ON documents FOR DELETE USING (true);",
    "GRANT SELECT, DELETE ON documents TO PUBLIC;",
    "CREATE TRIGGER t AFTER INSERT OR UPDATE OR DELETE ON documents FOR EACH ROW EXECUTE FUNCTION f();",
    "CREATE TABLE a (id INT NOT NULL, d INT REFERENCES documents ON DELETE CASCADE);\n"
    "CREATE UNIQUE INDEX one_a ON a (id); ALTER TABLE public.a ADD CONSTRAINT c CHECK (id > 0);",
])
def test_statement_the_previous_version_survives_passes(check, sql):
    result = check(sql)
    assert result.returncode == 0, result.stdout + result.stderr


def test_reason_allows_only_the_statement_it_precedes(check):
    drop = "-- breaks-previous-version: unused since the last release\nALTER TABLE documents DROP COLUMN old;\n"
    result = check(drop)
    assert result.returncode == 0
    assert "ALLOWED" in result.stdout and "unused since the last release" in result.stdout

    result = check({"003_more.sql": drop + "DROP TABLE documents;\n"})
    assert result.returncode == 1
    assert "RISKY db/migrations/003_more.sql:3: drops a table" in result.stdout


@pytest.mark.parametrize("sql", [
    "-- breaks-previous-version:\nDROP TABLE documents;",
    "/* breaks-previous-version: */ DROP TABLE documents;",
    "SELECT 1; -- breaks-previous-version: about the statement on this line\nDROP TABLE documents;",
])
def test_empty_or_misplaced_reason_does_not_count(check, sql):
    assert check(sql).returncode == 1


def test_tables_created_by_another_new_file_are_new(check):
    result = check({"002_a.sql": "CREATE TABLE a (id INT);", "003_b.sql": "CREATE UNIQUE INDEX one ON a (id);"})
    assert result.returncode == 0


def test_only_new_files_are_read_and_a_renamed_file_is_new(check):
    check("DROP TABLE documents;")
    assert check({"003_ok.sql": "SELECT 1;"}).returncode == 0
    check.git("mv", "db/migrations/002_new.sql", "db/migrations/004_moved.sql")
    result = check({})
    assert result.returncode == 1
    assert "004_moved.sql" in result.stdout


def test_github_annotation_points_at_the_line(check):
    result = check("SELECT 1;\n\nDROP TABLE documents;", GITHUB_ACTIONS="true")
    assert "::error file=db/migrations/002_new.sql,line=3::drops a table" in result.stdout


@pytest.mark.parametrize("sql", ["SELECT 'open;", "DO $$ BEGIN", "/* open"])
def test_unreadable_sql_is_not_a_pass(check, sql):
    assert check(sql).returncode == 2


def test_unknown_base_is_not_a_pass(check):
    assert check("SELECT 1;", base="nowhere").returncode == 2
