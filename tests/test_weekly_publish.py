import json
import secrets
from types import SimpleNamespace

import httpx
import pytest

from knowgate import weekly_publish as cli


@pytest.fixture
def setup_writer(tmp_path, monkeypatch):
    home = tmp_path.resolve()
    monkeypatch.setattr(cli.pwd, "getpwuid", lambda uid: SimpleNamespace(pw_dir=str(home)))
    path = home / ".config/knowgate/weekly.json"
    path.parent.mkdir(parents=True, mode=0o700)
    path.parent.parent.chmod(0o700)
    cfg = {"source": "work", "origin": "https://reports.example.org", "token": "kgw_" + secrets.token_urlsafe(32)}
    path.write_text(json.dumps(cfg))
    path.chmod(0o600)
    monkeypatch.setenv("HOME", str(home / "untrusted"))
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
    monkeypatch.setattr(cli, "_build_pinned_transport", lambda: pytest.fail("unexpected transmission"))
    return path, cfg


def invoke(monkeypatch, *args):
    monkeypatch.setattr(cli.sys, "argv", ["knowgate-weekly", *args])
    return cli.main()


@pytest.mark.parametrize(
    "bad", ["missing", "link", "mode", "directory", "http", "path", "unknown", "duplicate", "token", "empty"]
)
def test_off_before_approval(setup_writer, monkeypatch, capsys, bad):
    path, cfg = setup_writer
    if bad == "missing":
        path.unlink()
    elif bad == "link":
        path.symlink_to(path.rename(path.with_suffix(".other")))
    elif bad == "directory":
        path.parent.chmod(0o770)
    elif bad == "mode":
        path.chmod(0o640)
    elif bad == "duplicate":
        path.write_text('{"source":"family",' + json.dumps(cfg)[1:])
    elif bad == "empty":
        path.write_text("")
    else:
        changes = {
            "http": {"origin": "http://reports.example.org"},
            "path": {"origin": cfg["origin"] + "/other"},
            "unknown": {"source": "other"},
            "token": {"token": cfg["token"] + "!"},
        }
        path.write_text(json.dumps(cfg | changes[bad]))
    assert invoke(monkeypatch, "2020-W53", "completed") == 2
    assert cfg["token"] not in capsys.readouterr().err


@pytest.mark.parametrize(
    "args",
    [
        (),
        ("2020-W53",),
        ("2020-W53", ""),
        ("2020-W53", "unmeasured"),
        ("2020-W53", "../file"),
        ("2020-W53", "completed", "--source", "family"),
        ("2020-W53", "completed", "https://evil.example.org"),
        ("2020-W53", "improved", "verified", "not_due"),
        ("2021-W53", "failed"),
        ("9999-W01", "completed"),
    ],
)
def test_reject_arbitrary_input(setup_writer, monkeypatch, args):
    assert invoke(monkeypatch, *args) == 2


@pytest.mark.parametrize(
    ("status", "code"), [(201, 0), (204, 0), (409, 3), (302, 2), (401, 2), (422, 2), (500, 1), (None, 1)]
)
def test_no_redirect_no_secret_echo(setup_writer, monkeypatch, capsys, status, code):
    _, cfg = setup_writer
    calls = []

    def handle(request):
        calls.append(request.url.host)
        assert str(request.url) == cfg["origin"] + "/api/v1/weekly-reports"
        assert json.loads(request.content) == {"week": "2020-W53", "execution": "skipped"}
        if status is None:
            raise httpx.ReadTimeout(cfg["token"])
        return httpx.Response(status, headers={"location": "https://elsewhere.example.org"}, text=cfg["token"])

    monkeypatch.setattr(cli, "_build_pinned_transport", lambda: httpx.MockTransport(handle))
    assert invoke(monkeypatch, "2020-W53", "skipped") == code
    assert calls == ["reports.example.org"]
    out, err = capsys.readouterr()
    assert cfg["token"] not in out + err
    assert cfg["origin"] not in out + err


def test_submission_keeps_sunday_week_across_midnight(monkeypatch):
    from datetime import datetime
    from unittest.mock import Mock

    clock = Mock()
    monkeypatch.setattr(cli, "datetime", clock)
    args = ["2020-W53", "completed"]
    clock.now.return_value = datetime(2021, 1, 3, 22, 59, tzinfo=cli.KST)
    with pytest.raises(ValueError):
        cli._report("family", args)
    clock.now.return_value = datetime(2021, 1, 3, 23, tzinfo=cli.KST)
    original = cli._report("family", args)
    clock.now.return_value = datetime(2021, 1, 4, 0, tzinfo=cli.KST)
    assert cli._report("family", args) == original
    assert json.loads(original)["week"] == "2020-W53"
