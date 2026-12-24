"""deploy/restore-check.sh must refuse any database address before it touches Docker."""

import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "deploy" / "restore-check.sh"
URL = "postgresql://admin:fake-password@db.example.com:5432/postgres"


@pytest.mark.parametrize("args, extra", [
    ([URL], {}),
    (["--env-file", "restore.env"], {}),
    ([], {"KNOWGATE_ADMIN_DATABASE_URL": URL}),
    ([], {"KNOWGATE_DATABASE_URL": URL}),
])
def test_database_address_is_refused(tmp_path, args, extra):
    docker = tmp_path / "docker"
    docker.write_text(f"#!/bin/sh\ntouch '{tmp_path}/docker-was-called'\n")
    docker.chmod(0o755)
    (tmp_path / "a.dump").write_text("x")
    env = {key: value for key, value in os.environ.items() if not key.startswith("KNOWGATE_")}
    env |= {"PATH": f"{tmp_path}:{env['PATH']}", "KNOWGATE_BACKUP_DIR": str(tmp_path)} | extra
    result = subprocess.run([SCRIPT, "--without-counts", *args], env=env, capture_output=True, text=True)
    assert result.returncode == 1
    assert "DB 주소를 받지 않습니다" in result.stderr
    assert "fake-password" not in result.stdout + result.stderr
    assert not (tmp_path / "docker-was-called").exists()
