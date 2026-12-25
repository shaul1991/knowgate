"""deploy/pg-client.sh must not restore over existing tables, and deploy/compose.sh must pick the right stack."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

DEPLOY = Path(__file__).resolve().parents[1] / "deploy"
RESTORE = ["pg_restore", "-n", "public", "--no-owner", "--exit-on-error", "-d", "knowgate"]


@pytest.fixture
def run(tmp_path):
    """Run a copy of a script. The fake docker logs its arguments and answers the queries of pg-client.sh."""
    shutil.copytree(DEPLOY, tmp_path / "deploy", ignore=shutil.ignore_patterns(".env.*"))
    docker = tmp_path / "bin" / "docker"
    docker.parent.mkdir()
    docker.write_text(
        "#!/bin/bash\n"
        f'echo "$*" >>"{tmp_path}/calls"\n'
        'case "$*" in\n'
        "  *server_version_num*) echo 160004 ;;\n"
        '  *pg_class*) [[ -n "$FAKE_TABLES" ]] || exit 1; echo "$FAKE_TABLES" ;;\n'
        f'  *" pg_restore "*) cat >"{tmp_path}/restored" ;;\n'
        "esac\n"
    )
    docker.chmod(0o755)

    def run(script, *args, tables="0"):
        env = {key: value for key, value in os.environ.items() if not key.startswith("KNOWGATE_")}
        env |= {
            "PATH": f"{docker.parent}:{env['PATH']}",
            "FAKE_TABLES": tables,
            "KNOWGATE_ADMIN_DATABASE_URL": "postgresql://knowgate:fake-password@postgres:5432/knowgate",
        }
        (tmp_path / "calls").write_text("")
        result = subprocess.run(
            [tmp_path / "deploy" / script, *args], env=env, input="backup", capture_output=True, text=True
        )
        result.calls = (tmp_path / "calls").read_text()
        result.restored = (tmp_path / "restored").read_text() if (tmp_path / "restored").exists() else None
        return result

    run.deploy = tmp_path / "deploy"
    return run


def test_restore_into_an_empty_database_gets_the_whole_backup(run):
    result = run("pg-client.sh", *RESTORE)
    assert result.returncode == 0, result.stderr
    assert result.restored == "backup"


@pytest.mark.parametrize("extra", [[], ["-s"], ["--schema-only"], ["-1"], ["--transaction-size=100"], ["--section=pre-data"], ["--section", "pre-data"]])
def test_restore_over_existing_tables_stops_first(run, extra):
    result = run("pg-client.sh", *RESTORE, *extra, tables="34")
    assert result.returncode == 1
    assert result.restored is None
    assert "34" in result.stderr and "자체 호스팅 복구" in result.stderr
    assert "fake-password" not in result.stdout + result.stderr
    # Only the version and the table count were read. Nothing was removed.
    assert result.calls.count("run --rm") == 2


def test_restore_stops_when_tables_cannot_be_counted(run):
    result = run("pg-client.sh", *RESTORE, tables="")
    assert result.returncode == 1
    assert result.restored is None


@pytest.mark.parametrize(
    "extra",
    [
        ["--data-only", "-t", "documents"],
        ["-at", "documents"],
        ["--table=documents"],
        ["-c", "--if-exists"],
        ["--clean"],
        ["--section=post-data"],
        ["--section", "data"],
        ["--trigger=a_trigger"],
        ["-L", "list"],
        ["-I", "an_index"],
    ],
)
def test_partial_restore_into_existing_tables_still_works(run, extra):
    result = run("pg-client.sh", *RESTORE, *extra, tables="34")
    assert result.returncode == 0, result.stderr
    assert result.restored == "backup"


def test_reading_a_backup_does_not_ask_the_database_for_tables(run):
    result = run("pg-client.sh", "pg_restore", "-l", tables="34")
    assert result.returncode == 0
    assert "pg_class" not in result.calls


@pytest.mark.parametrize(
    "files, expected",
    [
        ([".env.server"], "server"),
        ([".env.selfhost"], "selfhost"),
        ([".env.server", ".env.selfhost"], "server"),
    ],
)
def test_compose_picks_the_stack_from_its_env_file(run, files, expected):
    for name in files:
        (run.deploy / name).write_text("")
    result = run("compose.sh", "run", "--rm", "api", "knowgate", "sync", "/my docs")
    assert result.returncode == 0, result.stderr
    assert result.calls == (
        f"compose --env-file {run.deploy}/.env.{expected} -f {run.deploy}/docker-compose.{expected}.yml"
        " run --rm api knowgate sync /my docs\n"
    )


def test_compose_without_an_env_file_names_both_examples(run):
    result = run("compose.sh", "ps")
    assert result.returncode == 2
    assert "env.server.example" in result.stderr and "env.selfhost.example" in result.stderr
    assert result.calls == ""
