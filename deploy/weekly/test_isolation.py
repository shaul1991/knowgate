"""Run only inside Dockerfile.test, without networking or mounted host credentials."""

import json
import os
import pwd
import secrets
import subprocess
from pathlib import Path

BIN = "/opt/knowgate/bin/publish-weekly"
HOME = Path("/home")
SOURCES = ("personal", "family")


def execute(user, *command, data=b""):
    result = subprocess.run(
        ["runuser", "-u", user, "--", *command],
        input=data,
        capture_output=True,
        timeout=15,
        check=False,
    )
    if any(
        secret.encode() in result.stdout + result.stderr
        for secret in credentials.values()
    ):
        raise RuntimeError("credential in output")
    return result.returncode


def config(source):
    return HOME / f"kg-publish-{source}" / ".config/knowgate/weekly.json"


def provision(source):
    for role in ("bot", "publish"):
        name = f"kg-{role}-{source}"
        subprocess.run(["useradd", "-m", "-s", "/usr/sbin/nologin", name], check=True)
        (HOME / name).chmod(0o700)
    user = pwd.getpwnam(f"kg-publish-{source}")
    path = config(source)
    path.parent.mkdir(parents=True)
    path.write_text(
        json.dumps(
            {
                "origin": "https://reports.example.org",
                "source": source,
                "token": credentials[source],
            }
        )
    )
    for item in (path, path.parent, path.parent.parent):
        item.chmod(0o600 if item == path else 0o700)
        os.chown(item, user.pw_uid, user.pw_gid)


def exercise(source, other):
    bot = f"kg-bot-{source}"
    writer = f"kg-publish-{source}"
    peer = f"kg-publish-{other}"
    command = ["sudo", "-n", "-u", writer, "--", BIN]
    own = reports[source]
    cross = reports[other]
    assert execute("nobody", *command, data=own) == 1
    assert execute(bot, *command, data=own) == 0
    assert (
        execute(bot, "sudo", "-n", "-u", writer, "--", "/opt/knowgate/bin/python", "-V")
        == 1
    )
    assert (
        execute(bot, "sudo", "-n", "-u", writer, "PYTHONPATH=/tmp", BIN, data=own) == 1
    )
    assert execute(bot, *command, data=b"") == 2
    assert execute(bot, *command, data=cross) == 2
    assert execute(bot, *command, data=own + cross) == 2
    assert execute(bot, *command, data=own.rstrip() + b" extra\n") == 2
    assert execute(bot, *command, data=own.replace(b"2020-W53", b"2021-W53")) == 2
    assert execute(bot, "sudo", "-n", "-u", peer, "--", BIN, data=cross) == 1
    assert execute(bot, "sudo", "-n", "-u", writer, "--", "/bin/sh", "-c", "true") == 1
    assert execute(bot, "sudo", "-n", "-u", "root", "--", BIN, data=own) == 1
    assert execute(bot, *command, "--help") == 1
    assert execute(bot, BIN, data=own) == 2
    for user, target in ((bot, source), (bot, other), (writer, other)):
        assert execute(user, "test", "-r", str(config(target))) == 1
        assert execute(user, "test", "-w", str(config(target))) == 1
    assert execute(bot, "test", "-w", BIN) == 1
    path = config(source)
    original = path.read_text()
    path.write_text(original.replace(f'"source": "{source}"', f'"source": "{other}"'))
    assert execute(bot, *command, data=own) == 2
    path.write_text(original)
    path.chmod(0o644)
    assert execute(bot, *command, data=own) == 2
    path.chmod(0o600)
    print(
        source,
        "own submission accepted; peer, file, shell, root and malformed inputs denied",
    )


if __name__ == "__main__":
    if (
        not __debug__
        or not Path("/.dockerenv").exists()
        or any(
            p.parent.name != "lo" and int(p.read_text(), 16) & 1
            for p in Path("/sys/class/net").glob("*/flags")
        )
    ):
        raise SystemExit(
            "Requires an isolated disposable Docker test container with --network none"
        )
    os.umask(0o077)
    credentials = {src: "kgw_" + secrets.token_urlsafe(32) for src in SOURCES}
    reports = {
        "personal": b"2020-W53 stable restored not_due\n",
        "family": b"2020-W53 completed\n",
    }
    for src in SOURCES:
        provision(src)
    # Only replace HTTP transport inside the disposable test venv. No real server or records.
    site = next(Path("/opt/knowgate/lib").glob("python*/site-packages"))
    hook = site / "sitecustomize.py"
    hook.write_text("""
import httpx, json
from knowgate import weekly_publish as cli

def handle(request):
    cfg = cli._configuration()
    assert request.method == "POST"
    assert str(request.url) == "https://reports.example.org/api/v1/weekly-reports"
    assert request.headers["Authorization"] == "Bearer " + cfg.token
    expected = ({"evaluation":"stable","improvement":"restored","monthly":"not_due"}
                if cfg.source == "personal" else {"execution":"completed"})
    assert json.loads(request.content) == {"week":"2020-W53", **expected}
    return httpx.Response(201)

cli._build_pinned_transport = lambda: httpx.MockTransport(handle)
""")
    hook.chmod(0o644)
    exercise("personal", "family")
    exercise("family", "personal")
