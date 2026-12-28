"""Wave 5.1e: the core services load without auth, the AI providers or httpx, and answer as before."""
from __future__ import annotations

import inspect
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from knowgate.adapters.ai import failure
from knowgate.auth import membership, policy
from knowgate.domain import access
from knowgate.services import trace_service

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
REQUEST = httpx.Request("POST", "https://example.org/v1")


@pytest.mark.parametrize("name", ["RoleGrant", "MembershipSnapshot", "access_roles_for", "require_workspace"])
def test_auth_exports_the_same_objects(name):
    assert getattr(membership, name) is getattr(access, name)


def test_trace_service_uses_the_domain_check_and_the_role_lists_agree():
    assert trace_service.require_workspace is access.require_workspace
    assert access.ACCESS_ROLES is policy.ACCESS_ROLES  # defined once, in core


@pytest.mark.parametrize("status, grants, workspace, roles", [
    ("active", [("dev", "main")], "main", ["dev"]),
    ("active", [("dev", "*"), ("design", "main")], "main", ["design", "dev"]),
    ("active", [("dev", "*"), ("dev", "main")], "main", ["dev"]),
    ("active", [("dev", "other")], "main", []),
    ("active", [("admin", "*"), ("manager", "main")], "main", []),  # a capability opens no workspace
    ("active", [("sec_admin", "*")], "main", []),
    ("active", [], "main", []),
    ("suspended", [("dev", "*")], "main", []),
])
def test_access_is_decided_as_before(status, grants, workspace, roles):
    snap = membership.MembershipSnapshot("t", "a@example.com", status, tuple(membership.RoleGrant(*g) for g in grants))
    assert membership.access_roles_for(snap, workspace) == roles
    if roles:
        assert membership.require_workspace(snap, workspace) == roles
    else:
        with pytest.raises(PermissionError, match="^workspace access denied$"):
            membership.require_workspace(snap, workspace)


def test_a_session_from_before_the_revocation_is_refused():
    snap = access.MembershipSnapshot("t", "a@example.com", "active", revoked_before=NOW)
    assert [snap.allows(NOW + timedelta(seconds=s)) for s in (-1, 0, 1)] == [False, False, True]
    assert not access.MembershipSnapshot("t", "a@example.com", "suspended").allows(NOW)


def _http(status: int, body: object = None) -> httpx.HTTPStatusError:
    response = httpx.Response(status, json=body, request=REQUEST)
    return httpx.HTTPStatusError("private-detail", request=REQUEST, response=response)


def _error(message: str = "", *reasons: str) -> dict:
    return {"error": {"message": message, "details": [{"reason": r} for r in reasons]}}


@pytest.mark.parametrize("exc, expected", [
    (_http(400), ("request", 400)),
    (_http(400, _error("", "API_KEY_INVALID")), ("auth", 400)),
    (_http(400, _error("API key expired")), ("auth", 400)),
    (_http(401), ("auth", 401)),
    (_http(402), ("rate_limit", 402)),
    (_http(403, ["not an object"]), ("auth", 403)),
    (_http(404), ("request", 404)),
    (_http(408), ("timeout", 408)),
    (_http(429), ("rate_limit", 429)),
    (_http(429, _error("Monthly spending cap reached")), ("monthly_cap", 429)),
    (_http(500), ("upstream", 500)),
    (_http(503), ("upstream", 503)),
    (TimeoutError(), ("timeout", None)),
    (subprocess.TimeoutExpired("x", 1), ("timeout", None)),
    (ConnectionError(), ("unknown", None)),
    (ValueError("Empty completion"), ("unknown", None)),
    (httpx.InvalidURL("x"), ("unknown", None)),
    (httpx.StreamConsumed(), ("unknown", None)),
])
def test_failures_keep_their_reason_status_and_message(exc, expected):
    assert failure.classify(exc) == expected
    assert failure.describe(exc) is None  # not marked as an AI call
    failure.mark(exc, "chat")
    reason, status = expected
    assert failure.describe(exc) == {
        "operation": "chat", "reason": reason, "http_status": status,
        "message": f"답변 생성 실패: {failure.REASONS[reason]} 답변을 만들지 못했습니다. 자료가 없다는 뜻이 아닙니다.",
    }


def test_every_httpx_exception_is_read_as_isinstance_would():
    kinds = [k for k in vars(httpx).values() if inspect.isclass(k) and issubclass(k, Exception)]
    assert {httpx.ReadTimeout, httpx.ConnectError, httpx.HTTPStatusError} <= set(kinds)
    kinds += [type("Sub", (k,), {}) for k in kinds]  # defined outside httpx
    for kind in kinds:
        exc = kind.__new__(kind)
        for base in (httpx.HTTPStatusError, httpx.TimeoutException, httpx.RequestError):
            assert failure._is_httpx(exc, base.__name__) is isinstance(exc, base), (kind, base)
        if not isinstance(exc, httpx.HTTPStatusError):
            expected = "timeout" if isinstance(exc, httpx.TimeoutException) else (
                "network" if isinstance(exc, httpx.RequestError) else "unknown")
            assert failure.classify(exc) == (expected, None), kind


@pytest.mark.parametrize("name", ["HTTPStatusError", "TimeoutException", "RequestError"])
def test_an_exception_that_only_shares_the_name_is_unknown(name):
    for module in (__name__, "httpx.other"):
        assert failure.classify(type(name, (Exception,), {"__module__": module})()) == ("unknown", None)


class _Proxy(Exception):
    """Passes its class and attributes on to the exception it wraps, as wrapt.ObjectProxy does."""

    def __init__(self, wrapped: Exception) -> None:
        self._wrapped = wrapped

    @property
    def __class__(self):
        return self._wrapped.__class__

    def __getattr__(self, name):
        return getattr(self._wrapped, name)


@pytest.mark.parametrize("wrapped, expected", [
    (_http(429), ("rate_limit", 429)),
    (_http(429, _error("Monthly spending cap reached")), ("monthly_cap", 429)),
    (_http(403), ("auth", 403)),
    (httpx.ReadTimeout("x"), ("timeout", None)),
    (httpx.TimeoutException("x"), ("timeout", None)),
    (httpx.ConnectError("x"), ("network", None)),
])
def test_a_proxy_is_read_as_the_exception_it_wraps(wrapped, expected):
    assert failure.classify(_Proxy(wrapped)) == failure.classify(wrapped) == expected


def test_without_a_usable_httpx_nothing_is_an_httpx_exception(monkeypatch):
    with monkeypatch.context() as patch:
        patch.setattr(httpx, "RequestError", "not a class")
        assert not failure._is_httpx(httpx.ConnectError("x"), "RequestError")
    monkeypatch.delitem(sys.modules, "httpx")
    assert failure.classify(_http(429)) == ("unknown", None)
    assert failure.classify(TimeoutError()) == ("timeout", None)


ISOLATED = """
import importlib, json, sys
module, blocked = json.loads(sys.argv[1])
def hit(name):
    return any(name == b or name.startswith(b + ".") for b in blocked)
class Blocker:
    def find_spec(self, name, path=None, target=None):
        if hit(name):
            raise ImportError(f"{name} is blocked")
for name in [n for n in sys.modules if hit(n)]:
    del sys.modules[name]
sys.meta_path.insert(0, Blocker())
importlib.import_module(module)
assert not [n for n in sys.modules if hit(n)]
"""
FORBIDDEN = ["httpx", "psycopg", "psycopg_pool", "fastapi", "starlette", "uvicorn", "jwt", "webauthn", "pywebpush",
             "knowgate.auth", "knowgate.config", "knowgate.adapters.ai.jev_client"]


def _load_alone(module: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-c", ISOLATED, json.dumps([module, FORBIDDEN])],
                          capture_output=True, text=True, timeout=60)


@pytest.mark.parametrize("module", [
    "knowgate.domain.access", "knowgate.services.trace_service", "knowgate.services.jev_classifier",
    "knowgate.adapters.ai.failure", "knowgate.adapters.ai.usage",
])
def test_core_services_load_without_the_forbidden_packages(module):
    result = _load_alone(module)
    assert result.returncode == 0, result.stderr


def test_the_isolation_does_block():
    result = _load_alone("knowgate.adapters.ai.jev_client")
    assert result.returncode != 0 and "is blocked" in result.stderr
