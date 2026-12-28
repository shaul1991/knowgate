"""Wave 5.1c: the SSRF guard lives in adapters.egress and still refuses what it refused in connectors.saas."""

import importlib
import socket

import httpcore
import httpx
import pytest

from knowgate.adapters import egress
from knowgate.adapters.connectors import saas

PUBLIC = "93.184.216.34"
NAMES = [
    "FORBIDDEN_HOST_SUFFIXES", "assert_public_dns", "build_pinned_transport", "is_forbidden_ip",
    "open_safe_http_client", "resolve_public_ips", "validate_https_base_url",
]
FORBIDDEN_IPS = [
    "10.0.0.1", "172.16.0.1", "192.168.1.1", "127.0.0.1", "0.0.0.0", "169.254.1.1", "169.254.169.254",
    "100.100.100.200", "224.0.0.1", "240.0.0.1", "::1", "::", "fe80::1", "fc00::1", "fd00:ec2::254",
    "::ffff:127.0.0.1", "::ffff:169.254.169.254",
]


def answers(*ips):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)) for ip in ips]


@pytest.fixture
def dial(monkeypatch):
    """Run one connection through the pinned transport and return (lookups, dialled addresses, error)."""

    def run(url, *replies):
        lookups, dialled = [], []

        def getaddrinfo(host, port, *args, **kwargs):
            lookups.append(host)
            return answers(*replies[min(len(lookups), len(replies)) - 1])

        def connect_tcp(self, host, port, **kwargs):
            dialled.append((host, port))
            raise httpcore.ConnectError("stopped before the network")

        monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
        monkeypatch.setattr(httpcore.SyncBackend, "connect_tcp", connect_tcp)
        client, owned = egress.open_safe_http_client(url, timeout=3.0, http_client=None)
        assert owned
        with client, pytest.raises((ValueError, httpx.ConnectError)) as error:
            client.get(url)
        return lookups, dialled, error.value

    return run


@pytest.mark.parametrize("name", NAMES)
def test_saas_exports_the_same_object(name):
    assert getattr(saas, f"_{name}") is getattr(egress, name)


@pytest.mark.parametrize(("module", "names"), [
    ("knowgate.auth.oidc", ["open_safe_http_client", "validate_https_base_url"]),
    ("knowgate.auth.rustsso_oidc", ["open_safe_http_client", "validate_https_base_url"]),
    ("knowgate.integrations.slack", ["open_safe_http_client", "validate_https_base_url"]),
    ("knowgate.integrations.teams", ["open_safe_http_client", "validate_https_base_url"]),
    ("knowgate.weekly_publish", ["build_pinned_transport", "validate_https_base_url"]),
])
def test_callers_use_the_shared_guard(module, names):
    for name in names:
        assert getattr(importlib.import_module(module), f"_{name}") is getattr(egress, name)


@pytest.mark.parametrize("ip", FORBIDDEN_IPS)
def test_a_non_public_address_is_refused_as_a_literal_and_as_a_dns_answer(ip, dial):
    with pytest.raises(ValueError, match="forbidden"):
        egress.validate_https_base_url(f"https://[{ip}]" if ":" in ip else f"https://{ip}")
    # One bad answer refuses the host even when a public one comes first.
    with pytest.raises(ValueError, match="non-public IP"):
        egress.validate_https_base_url("https://a.example", resolve_dns=True,
                                       dns_resolver=lambda *args, **kwargs: answers(PUBLIC, ip))
    lookups, dialled, error = dial("https://a.example/", [PUBLIC, ip])
    assert (lookups, dialled) == (["a.example"], []) and "non-public IP" in str(error)


@pytest.mark.parametrize("url", [
    "http://a.example", "ftp://a.example", "https://", "https://user:pass@a.example", "https://localhost",
    "https://localhost.", "https://metadata.google.internal", "https://nas.local", "https://intranet",
    "https://127.1", "https://2130706433", "https://0x7f000001", "https://0177.0.0.1",
])
def test_an_unsafe_url_is_refused(url):
    with pytest.raises(ValueError):
        egress.validate_https_base_url(url)


@pytest.mark.parametrize(("url", "expected"), [
    ("https://api.notion.com", "https://api.notion.com"),
    (" https://a.example/path/ ", "https://a.example/path"),
    (f"https://{PUBLIC}", f"https://{PUBLIC}"),
    ("https://[2606:4700:4700::1111]", "https://[2606:4700:4700::1111]"),
])
def test_a_public_url_is_allowed(url, expected):
    resolver = lambda *args, **kwargs: answers(PUBLIC)  # noqa: E731
    assert egress.validate_https_base_url(url, resolve_dns=True, dns_resolver=resolver) == expected


def test_rebinding_cannot_move_a_connection_off_the_checked_address(dial):
    lookups, dialled, _ = dial("https://rebind.example/", [PUBLIC], ["127.0.0.1"])
    assert (lookups, dialled) == (["rebind.example"], [(PUBLIC, 443)])


def test_a_name_that_turns_private_after_the_url_check_is_not_dialled(dial):
    egress.validate_https_base_url("https://rebind.example", resolve_dns=True,
                                   dns_resolver=lambda *args, **kwargs: answers(PUBLIC))
    _, dialled, error = dial("https://rebind.example/", ["169.254.169.254"])
    assert dialled == [] and "non-public IP" in str(error)


def test_the_client_ignores_redirects_and_proxies_and_keeps_its_timeout(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    client, owned = egress.open_safe_http_client("https://a.example", timeout=3.0, http_client=None)
    with client:
        assert owned and client.follow_redirects is False and client.trust_env is False
        assert client.timeout == httpx.Timeout(3.0) and not client._mounts
        assert egress.open_safe_http_client("https://a.example", timeout=1.0, http_client=client) == (client, False)
