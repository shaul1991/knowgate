"""Back up a database that has a fake row in every table, restore the backup with deploy/restore-check.sh,
and check that a backup with something missing fails.

Runs with the other live PostgreSQL tests (KNOWGATE_LIVE_PG_ADMIN_URL set), but does not use that server.
backup.sh needs a server its own containers can reach, so each run starts one and removes it afterwards.
"""

import os
import secrets
import shutil
import signal
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psycopg
import pytest

from test_live_pg_hardening import ADMIN_URL, _ingest, _search, _svc

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository

pytestmark = pytest.mark.skipif(not ADMIN_URL, reason="Requires disposable PostgreSQL and Docker")

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "pgvector/pgvector:pg16"
QUERY = "가짜복원문서 확인"

# One row per table that a restore has to bring back. Equal values everywhere satisfy the foreign keys, which is why a
# key column gets one even if it has a default (task_execution_jira_intents.node_id would name a missing row). The
# CHECK constraints of a table are put back (unvalidated) after its row, so a new table needs no change here.
FAKE_ROWS = r"""
SET session_replication_role = replica;
DO $$
DECLARE
    t REGCLASS; c RECORD; cols TEXT; vals TEXT; checks TEXT[];
BEGIN
    FOR t IN SELECT oid::regclass FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind = 'r' LOOP
        checks := '{}';
        FOR c IN SELECT conname, pg_get_constraintdef(oid) AS def FROM pg_constraint
                 WHERE conrelid = t AND contype = 'c' LOOP
            EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I', t, c.conname);
            checks := checks || format('ALTER TABLE %s ADD CONSTRAINT %I %s NOT VALID', t, c.conname, c.def);
        END LOOP;
        SELECT string_agg(quote_ident(attname), ','),
               string_agg(CASE
                   WHEN typcategory = 'A' THEN quote_literal('{}')
                   WHEN typname IN ('json', 'jsonb') THEN quote_literal('{}')
                   WHEN typname = 'uuid' THEN quote_literal('00000000-0000-0000-0000-000000000001')
                   WHEN typname = 'vector' THEN format('array_fill(0.5, ARRAY[%s])', atttypmod)
                   WHEN typcategory = 'D' THEN 'now()'
                   WHEN typcategory = 'B' THEN 'false'
                   WHEN typcategory = 'N' THEN '1'
                   ELSE quote_literal('x') END || '::' || format_type(atttypid, atttypmod), ',')
        INTO cols, vals
        FROM pg_attribute JOIN pg_type ON pg_type.oid = atttypid
        WHERE attrelid = t AND attnum > 0 AND NOT attisdropped AND attnotnull AND attidentity = ''
          AND (NOT atthasdef OR typname = 'uuid' OR EXISTS (
              SELECT FROM pg_constraint WHERE contype = 'f'
                AND (conrelid = t AND attnum = ANY (conkey) OR confrelid = t AND attnum = ANY (confkey))));
        EXECUTE format('INSERT INTO %s (%s) VALUES (%s)', t, cols, vals);
        FOREACH cols IN ARRAY checks LOOP EXECUTE cols; END LOOP;
    END LOOP;
END $$;
"""

SUPABASE_LIKE = """
CREATE SCHEMA extensions;
CREATE EXTENSION vector SCHEMA extensions;
CREATE ROLE anon NOLOGIN; CREATE ROLE authenticated NOLOGIN; CREATE ROLE service_role NOLOGIN BYPASSRLS;
CREATE ROLE "odd-admin" NOLOGIN;
CREATE ROLE policy_only NOLOGIN;
GRANT USAGE ON SCHEMA public TO anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES FOR ROLE "odd-admin" IN SCHEMA public GRANT ALL ON TABLES TO service_role;
SET search_path = "$user", public, extensions;
"""


def docker(*args):
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True).stdout.strip()


def start(name, *args, **env):
    clean = {key: value for key, value in os.environ.items() if not key.startswith("KNOWGATE_")}
    return subprocess.Popen(
        [ROOT / "deploy" / name, *map(str, args)], env=clean | env, text=True,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )


def script(name, *args, **env):
    """Run to the end and return (exit status, output). A restore check must never leave its database behind."""
    process = start(name, *args, **env)
    output, _ = process.communicate("", timeout=300)
    assert not leftovers(process)
    return process.returncode, output


def leftovers(process):
    # restore-check.sh ends its container name with its process ID.
    return docker("ps", "-aq", "--filter", f"name=^/knowgate-restore-check-.*-{process.pid}$")


class Source:
    def __init__(self, name, password):
        self.name = name
        port = docker("port", name, "5432/tcp").splitlines()[0]
        self.url = f"postgresql://postgres:{password}@{port}/postgres"
        self.client_env = {
            "KNOWGATE_ADMIN_DATABASE_URL": f"postgresql://postgres:{password}@{name}:5432/postgres",
            "KNOWGATE_PG_DOCKER_NETWORK": name,
        }

    def dump(self, directory, *args):
        """A dump made with other options, next to the row counts of the complete backup."""
        full = next(self.backups.glob("*.dump"))
        broken = directory / "broken.dump"
        command = ["docker", "exec", self.name, "pg_dump", "-Fc", "-U", "postgres", "--schema=public", *args]
        with broken.open("wb") as out:
            subprocess.run([*command, "postgres"], stdout=out, check=True)
        broken.with_suffix(".counts").write_bytes(full.with_suffix(".counts").read_bytes())
        return broken


@pytest.fixture(scope="module", params=["plain", "supabase_like"])
def source(request, tmp_path_factory):
    name = f"knowgate-restore-source-{secrets.token_hex(4)}"
    password = secrets.token_hex(12)
    docker("network", "create", name)
    try:
        docker("run", "-d", "--name", name, "--network", name, "-p", "127.0.0.1::5432",
               "-e", f"POSTGRES_PASSWORD={password}", IMAGE)
        source = Source(name, password)
        for attempt in range(60):
            try:
                connection = psycopg.connect(source.url, autocommit=True)
                break
            except psycopg.OperationalError:
                time.sleep(1)
        with connection:
            if request.param == "supabase_like":
                connection.execute(SUPABASE_LIKE)
            for path in sorted((ROOT / "db" / "migrations").glob("*.sql")):
                connection.execute(path.read_text(encoding="utf-8"))
            if request.param == "supabase_like":
                connection.execute("CREATE POLICY extra ON public.documents FOR SELECT TO policy_only, anon USING (true)")
                connection.execute("CREATE ROLE bare_policy; CREATE POLICY bare ON public.documents FOR SELECT TO bare_policy")
            connection.execute(FAKE_ROWS)
            connection.execute(f"ALTER ROLE knowgate_app PASSWORD '{password}'")
            source.tables = {row[0] for row in connection.execute(
                "SELECT format('%s.%s', schemaname, tablename) FROM pg_tables "
                "WHERE schemaname NOT IN ('pg_catalog', 'information_schema')"
            )}
        repo = PostgresKnowledgeRepository(source.url.replace("//postgres:", "//knowgate_app:"))
        _ingest(_svc(repo), "가짜복원문서", "복원 확인용 가짜 본문", workspace="eng-ops")
        repo.close()

        source.backups = tmp_path_factory.mktemp("backups")
        status, output = script("backup.sh", KNOWGATE_BACKUP_DIR=str(source.backups), **source.client_env)
        assert status == 0, output
        yield source
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", name], capture_output=True)
        docker("network", "rm", name)


def test_backup_restores_every_table_and_the_app_can_search_it(source):
    dump = next(source.backups.glob("*.dump"))
    counts = [line.split("|") for line in dump.with_suffix(".counts").read_text().splitlines()]
    # A table outside the backed up schema, or one that got no fake row, would make this test prove nothing.
    assert {name for name, _, _ in counts} == source.tables
    assert all(int(rows) > 0 for _, rows, _ in counts)

    process = start("restore-check.sh", "--hold", KNOWGATE_BACKUP_DIR=str(source.backups))
    output = ""
    for line in process.stdout:
        output += line
        if line.startswith("KNOWGATE_DATABASE_URL="):
            break
    assert "행 수 일치" in output, output
    url = line.strip().split("=", 1)[1]
    try:
        assert "@127.0.0.1:" in url
        repo = PostgresKnowledgeRepository(url)
        found = _search(_svc(repo), "someone", "eng-ops", QUERY)
        repo.close()
        assert found and found[0].document.title == "가짜복원문서"
        with psycopg.connect(url) as connection:
            assert connection.execute("SELECT count(*) FROM documents").fetchone()[0] == 2
            # Without a tenant and workspace, row level security still hides the chunks.
            connection.execute("SELECT set_config('app.workspace_id', 'elsewhere', false)")
            assert connection.execute("SELECT count(*) FROM document_chunks").fetchone()[0] == 0
    finally:
        process.communicate("\n", timeout=60)
    assert process.returncode == 0
    assert not leftovers(process)


@pytest.mark.parametrize("option, message", [
    ("--exclude-table=public.user_tags", "< public.user_tags|1|t"),
    ("--exclude-table-data=public.user_tags", "> public.user_tags|0|t"),
    ("--no-privileges", "> public.user_tags|1|f"),
])
def test_incomplete_backup_fails(source, tmp_path, option, message):
    status, output = script("restore-check.sh", source.dump(tmp_path, option))
    assert status == 1
    assert message in output


def test_damaged_backup_fails(source, tmp_path):
    dump = source.dump(tmp_path)
    dump.write_bytes(dump.read_bytes()[:-2000])
    status, output = script("restore-check.sh", dump)
    assert status == 1
    assert "복원 실패" in output


def test_missing_row_counts_must_be_accepted_explicitly(source, tmp_path):
    dump = source.dump(tmp_path)
    dump.with_suffix(".counts").unlink()
    status, output = script("restore-check.sh", dump)
    assert status == 1 and "--without-counts" in output
    status, output = script("restore-check.sh", "--without-counts", dump)
    assert status == 0 and "행 수 비교 안 함" in output, output


def test_unreadable_tables_fail_even_without_row_counts(source, tmp_path):
    status, output = script("restore-check.sh", "--without-counts", source.dump(tmp_path, "--no-privileges"))
    assert status == 1
    assert "앱 계정이 읽을 수 있는 표가 없습니다" in output


def test_stopping_the_script_removes_the_database(source):
    process = start("restore-check.sh", next(source.backups.glob("*.dump")))
    while not leftovers(process):
        assert process.poll() is None, process.stdout.read()
        time.sleep(0.1)
    process.send_signal(signal.SIGTERM)
    process.communicate(timeout=60)
    assert process.returncode == 143
    assert not leftovers(process)


def test_failed_dump_leaves_no_backup(source, tmp_path):
    # pg_dump cannot lock the tables as this role.
    url = source.client_env["KNOWGATE_ADMIN_DATABASE_URL"].replace("//postgres:", "//knowgate_app:")
    status, _ = script("backup.sh", **source.client_env | {
        "KNOWGATE_BACKUP_DIR": str(tmp_path), "KNOWGATE_ADMIN_DATABASE_URL": url,
    })
    assert status != 0
    assert not list(tmp_path.iterdir())


def test_schema_change_during_the_backup_does_not_block_the_backup(source, tmp_path):
    def waiting(connection, table):
        for _ in range(300):
            if connection.execute("SELECT 1 FROM pg_locks WHERE NOT granted AND relation = %s::regclass",
                                  (table,)).fetchone():
                return
            time.sleep(0.1)
        raise AssertionError(f"nothing waits for {table}")

    with psycopg.connect(source.url, autocommit=True) as watch, psycopg.connect(source.url) as last_table, \
            psycopg.connect(source.url) as change:
        change.execute("SET lock_timeout = 0")
        change.commit()
        # The backup stops at this table while it already holds `documents`.
        last_table.execute("LOCK TABLE weekly_reports IN ACCESS EXCLUSIVE MODE")
        watch.execute("ALTER ROLE postgres SET lock_timeout = '1s'")
        process = None
        try:
            process = start("backup.sh", KNOWGATE_BACKUP_DIR=str(tmp_path), **source.client_env)
            waiting(watch, "weekly_reports")
            with ThreadPoolExecutor(1) as pool:
                altered = pool.submit(change.execute, "LOCK TABLE documents IN ACCESS EXCLUSIVE MODE")
                try:
                    waiting(watch, "documents")
                    last_table.rollback()
                    altered.result(timeout=20)  # the dump is finished; now the count waits for this lock
                    time.sleep(1.5)  # longer than the role's lock_timeout
                    # Tables already counted are free again, so a migration cannot deadlock with the count.
                    assert not watch.execute("SELECT 1 FROM pg_locks WHERE relation = 'approval_devices'::regclass").fetchone()
                    waiting(watch, "documents")
                    change.rollback()
                    output, _ = process.communicate("", timeout=60)
                finally:
                    watch.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                                  "WHERE state = 'idle in transaction' AND pid <> pg_backend_pid()")
        finally:
            watch.execute("ALTER ROLE postgres RESET lock_timeout")
            if process and process.poll() is None:
                process.kill()
    assert process.returncode == 0, output
    assert len(list(tmp_path.iterdir())) == 2


def test_backup_is_kept_when_only_the_count_fails(source, tmp_path):
    scripts = tmp_path / "deploy"
    shutil.copytree(ROOT / "deploy", scripts)
    (tmp_path / "db").symlink_to(ROOT / "db")
    (scripts / "lib" / "table-counts.sql").write_text("SELECT 1 / 0;\n")
    backups = tmp_path / "backups"
    status, output = script(scripts / "backup.sh", KNOWGATE_BACKUP_DIR=str(backups), **source.client_env)
    assert status == 1 and "행 수를 적지 못했습니다" in output
    (dump,) = backups.iterdir()
    status, output = script("restore-check.sh", "--without-counts", dump)
    assert status == 0, output
