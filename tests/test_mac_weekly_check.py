"""Synthetic metadata only. No Orca user data, sudo or GUI is needed."""

import importlib.util
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

spec = importlib.util.spec_from_file_location(
    "mac_check", Path(__file__).resolve().parents[1] / "deploy/weekly/mac_check.py"
)
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


def test_fresh_empty_ready(tmp_path):
    home = tmp_path.resolve()
    profile = home / "Library/Application Support/Orca"
    profile.parent.mkdir(parents=True)
    uid = os.getuid()
    check.check_tree(home, uid, "fresh", None)
    profile.mkdir()
    with pytest.raises(check.Stop):
        check.check_tree(home, uid, "fresh", None)
    check.check_tree(home, uid, "empty", None)
    bots = home / ".orca/bots"
    (bots / "example").mkdir(parents=True)
    check.check_tree(home, uid, "ready", "example")
    with pytest.raises(check.Stop):
        check.check_tree(home, uid, "ready", "other")
    with pytest.raises(check.Stop):
        check.check_tree(home, uid, "empty", None)
    (bots / "extra").mkdir()
    with pytest.raises(check.Stop):
        check.check_tree(home, uid, "ready", "example")


@pytest.mark.parametrize(
    "path", ["Library", "Library/Application Support/Orca", ".orca", ".orca/bots"]
)
def test_shared_tree_rejected(tmp_path, path):
    home = tmp_path.resolve()
    profile = home / "Library/Application Support/Orca"
    profile.mkdir(parents=True)
    (home / ".orca/bots").mkdir(parents=True)
    shared = home / "shared"
    (home / path).rename(shared)
    (home / path).symlink_to(shared)
    with pytest.raises(check.Stop):
        check.check_tree(home, os.getuid(), "empty", None)


@pytest.mark.parametrize(
    "reason", ["wrong", "admin", "redirect", "background", "override", "gui"]
)
def test_reject_login_before_any_profile_access(monkeypatch, reason):
    home = str(Path("/Users") / check.CALLERS["personal"])
    monkeypatch.setattr(check, "sys", SimpleNamespace(platform="darwin"))
    monkeypatch.setattr(
        check,
        "pwd",
        SimpleNamespace(
            getpwuid=lambda uid: SimpleNamespace(
                pw_name="kgfamily" if reason == "wrong" else "kgpersonal",
                pw_dir=home,
                pw_gid=20,
            )
        ),
    )
    monkeypatch.setattr(
        check, "grp", SimpleNamespace(getgrnam=lambda _: SimpleNamespace(gr_gid=80))
    )
    env = {"HOME": "/tmp/other" if reason == "redirect" else home}
    if reason == "override":
        env["ORCA_USER_DATA_PATH"] = "/tmp/shared"
    monkeypatch.setattr(
        check,
        "os",
        SimpleNamespace(
            getuid=lambda: 502,
            geteuid=lambda: 502,
            environ=env,
            stat=lambda _: SimpleNamespace(
                st_uid=501 if reason == "background" else 502
            ),
            getgrouplist=lambda *_: [80] if reason == "admin" else [20],
        ),
    )
    monkeypatch.setattr(check, "read", lambda *_: "override" if reason == "gui" else "")
    with pytest.raises(check.Stop):
        check.check_login("personal")


@pytest.mark.parametrize("pid_output", ["", "45", "42\n45"])
def test_wrong_profile_pid(monkeypatch, pid_output):
    def read(*args):
        if args[0].endswith("/orca"):
            return '{"result":{"target":{"kind":"local"},"runtime":{"reachable":true},"app":{"pid":42,"running":true}}}'
        return "502" if args[-1] == "uid=" else str(check.APP / "MacOS/Orca")

    monkeypatch.setattr(check, "read", read)
    monkeypatch.setattr(
        check.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=0, stderr="", stdout=pid_output),
    )
    with pytest.raises(check.Stop):
        check.check_runtime(Path("/tmp/test"), 502, "ready")
