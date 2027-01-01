"""Pool warnings forwarded as a single string must match warnings logged directly."""

import logging

import pytest
from test_hub798_api_pool_logging_contract import FAILURE, POOL, _assert_no_details
from test_hub798_api_pool_logging_contract import server, settings, sink  # noqa: F401 - fixtures


@pytest.mark.usefixtures("server")
@pytest.mark.parametrize("fallback", [False, True], ids=["root", "lastResort"])
@pytest.mark.parametrize("fmt", ["%s", "%(line)s"], ids=["positional", "mapping"])
@pytest.mark.parametrize("sensitive", [True, False], ids=["connection", "ordinary"])
def test_forwarded_pool_warning(
    fallback: bool, fmt: str, sensitive: bool, sink: logging.StreamHandler,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    if fallback:
        monkeypatch.setattr(logging.root, "handlers", [])
    line = f"error connecting in 'knowgate': {FAILURE}" if sensitive else "pool capacity at 90%"
    POOL.warning(fmt, line if fmt == "%s" else {"line": line})

    output = capsys.readouterr().err if fallback else sink.stream.getvalue()
    prefix = "" if fallback else "WARNING psycopg.pool "
    if sensitive:
        _assert_no_details(output)
        assert output.startswith(prefix + "error connecting")
    else:
        assert output == f"{prefix}{line}\n"
