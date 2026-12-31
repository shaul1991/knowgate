"""Read-only checks for a new local macOS login. Never opens a bot file or starts Orca."""

import grp
import json
import os
import pwd
import stat
import subprocess
import sys
from pathlib import Path

APP = Path("/Applications/Orca.app/Contents")
CALLERS = {"personal": "kgpersonal", "family": "kgfamily"}


class Stop(Exception):
    """Only fixed, non-sensitive labels may be shown."""


def require(condition, label):
    if not condition:
        raise Stop(label)


def private_dir(path, uid, optional=False):
    try:
        info = path.lstat()
    except FileNotFoundError:
        require(optional, "directory missing")
        return False
    require(
        stat.S_ISDIR(info.st_mode) and info.st_uid == uid and not info.st_mode & 0o022,
        "unsafe directory owner, permissions or link",
    )
    return True


def check_tree(home, uid, phase, bot):
    # Only inspect this login's directory metadata. Reject links before descending.
    private_dir(home, uid)
    require(home.resolve(strict=True) == home, "redirected home")
    profile = home / "Library/Application Support/Orca"
    local = home / ".orca"
    for path in (profile.parent.parent, profile.parent):
        private_dir(path, uid)
    new = phase == "fresh"
    has_profile = private_dir(profile, uid, optional=new)
    has_local = private_dir(local, uid, optional=True)
    if new:
        require(
            not has_profile and not has_local, "existing data; do not reuse or delete"
        )
        return
    # Prevent other local users from traversing to either store via POSIX mode bits.
    for path in (profile, local) if has_local else (profile,):
        protected = any(
            not (d.stat().st_mode & 0o077)
            for d in (path, *path.parents)
            if d == home or home in d.parents
        )
        require(protected, "private ancestor required")
    bots = local / "bots"
    present = has_local and private_dir(bots, uid, optional=True)
    names = {p.name for p in bots.iterdir()} if present else set()
    if phase == "empty":
        require(not names, "bot already present")
    else:
        require(
            bot and not bot.startswith(".") and "/" not in bot and names == {bot},
            "unexpected bot scope",
        )
        private_dir(bots / bot, uid)


def read(*command):
    return subprocess.check_output(
        command,
        stdin=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=10,
        text=True,
    ).strip()


def check_runtime(home, uid, phase):
    if phase == "fresh":
        result = subprocess.run(
            ["/usr/bin/pgrep", "-U", str(uid), "-x", "Orca"],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        require(result.returncode == 1, "Orca already running or state unknown")
        return
    state = json.loads(
        read(
            str(APP / "Resources/bin/orca"),
            "status",
            "--environment",
            "local",
            "--json",
        )
    )["result"]
    require(
        state["target"]["kind"] == "local"
        and state["runtime"]["reachable"]
        and state["app"]["running"],
        "local app not ready",
    )
    pid = str(int(state["app"]["pid"]))
    require(
        read("/bin/ps", "-p", pid, "-o", "uid=") == str(uid)
        and read("/bin/ps", "-p", pid, "-o", "comm=") == str(APP / "MacOS/Orca"),
        "app identity mismatch",
    )
    profile = home / "Library/Application Support/Orca"
    # Darwin lsof can return 1 even with the exact PID when only some directory entries match.
    result = subprocess.run(
        ["/usr/sbin/lsof", "-nP", "-a", "-p", pid, "-t", "+d", str(profile)],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    require(
        result.returncode in (0, 1)
        and not result.stderr
        and result.stdout.strip() == pid,
        "local profile use not confirmed",
    )


def check_login(source):
    require(sys.platform == "darwin", "macOS required")
    uid = os.getuid()
    user = pwd.getpwuid(uid)
    require(
        user.pw_name == CALLERS[source] and uid == os.geteuid() and uid >= 501,
        "wrong login",
    )
    require(os.stat("/dev/console").st_uid == uid, "foreground login required")
    require(
        grp.getgrnam("admin").gr_gid not in os.getgrouplist(user.pw_name, user.pw_gid),
        "standard account required",
    )
    home = Path(user.pw_dir)
    require(
        home == Path("/Users") / user.pw_name and os.environ.get("HOME") == str(home),
        "nonstandard account home",
    )
    for key in (
        "ORCA_USER_DATA_PATH",
        "ORCA_ENVIRONMENT",
        "ORCA_PAIRING_CODE",
        "ORCA_INSTANCE_ID",
        "XDG_CONFIG_HOME",
        "CFFIXED_USER_HOME",
    ):
        require(key not in os.environ, "profile or runtime override")
    for key in (
        "ORCA_USER_DATA_PATH",
        "ORCA_ENVIRONMENT",
        "ORCA_INSTANCE_ID",
        "CFFIXED_USER_HOME",
    ):
        require(not read("/bin/launchctl", "getenv", key), "GUI profile override")
    return home, uid


def main(args):
    if (
        len(args) not in (2, 3)
        or args[0] not in CALLERS
        or args[1] not in ("fresh", "empty", "ready")
        or (args[1] == "ready") != (len(args) == 3)
    ):
        print("mac_check.py personal|family fresh|empty|ready [local-bot-folder-name]")
        return 2
    source, phase = args[:2]
    try:
        home, uid = check_login(source)
        check_tree(home, uid, phase, args[2] if len(args) == 3 else None)
        check_runtime(home, uid, phase)
    except Stop as exc:
        print("STOP:", exc)
        return 1
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        print("STOP: login, profile, runtime or bot scope not verified")
        return 1
    print("PASS:", phase, "local metadata only; publisher permissions not tested")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
