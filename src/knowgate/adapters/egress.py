"""Outgoing HTTPS with the SSRF guard: URL checks, public-only DNS and IP pinning. Any block may import it."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

import httpx

FORBIDDEN_HOST_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".localdomain",
    ".home.arpa",
    ".lan",
    ".corp",
    ".intranet",
)


def is_forbidden_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """공인 인터넷 주소가 아닌 모든 IP(루프백·사설·링크로컬·CGNAT·예약·멀티캐스트·IPv4-mapped)를 차단한다."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return is_forbidden_ip(ip.ipv4_mapped)
    return (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def resolve_public_ips(
    host: str,
    port: int,
    *,
    resolver: Callable[..., list[Any]] | None = None,
) -> list[str]:
    """호스트명을 1회 DNS 조회하고 모든 반환 주소가 공인 IP인지 검증해 IP 목록을 반환한다."""
    cleaned_host = host.strip().lower().rstrip(".")
    if not cleaned_host:
        raise ValueError("Invalid external connector host")
    getaddr = resolver or socket.getaddrinfo
    try:
        infos = getaddr(cleaned_host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"DNS resolution failed for external connector host: {cleaned_host}") from exc
    if not infos:
        raise ValueError(f"DNS resolution returned no addresses for host: {cleaned_host}")
    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        ip = ipaddress.ip_address(raw_ip)
        if is_forbidden_ip(ip):
            raise ValueError(f"Resolved non-public IP is forbidden for external connectors: {cleaned_host}")
        norm = str(ip)
        if norm not in seen:
            seen.add(norm)
            ips.append(norm)
    return ips


def assert_public_dns(
    base_url: str,
    *,
    resolver: Callable[..., list[Any]] | None = None,
) -> list[str]:
    """실제 네트워크 요청 전 DNS 조회 결과가 모두 공인 IP인지 검증한다(DNS 리바인딩·사설 DNS SSRF 방어)."""
    parsed = urlsplit(base_url)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return resolve_public_ips(host, port, resolver=resolver)


def validate_https_base_url(
    base_url: str,
    *,
    allow_http_for_tests: bool = False,
    resolve_dns: bool = False,
    dns_resolver: Callable[..., list[Any]] | None = None,
) -> str:
    """커넥터 대상 URL의 스킴·호스트·IP 표기 변형을 검증해 SSRF(사설/루프백/단축/정수 IP·비HTTPS)를 차단한다."""
    cleaned = base_url.strip().rstrip("/")
    parsed = urlsplit(cleaned)
    if not allow_http_for_tests and parsed.scheme != "https":
        raise ValueError("External connector base_url must use https")
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise ValueError("Invalid external connector base_url")
    if parsed.username or parsed.password:
        raise ValueError("Embedded credentials in external connector base_url are forbidden")
    host = parsed.hostname.lower().rstrip(".")
    if not host:
        raise ValueError("Invalid external connector base_url")
    if not allow_http_for_tests:
        if host in ("localhost", "127.0.0.1", "::1", "0.0.0.0") or host.endswith(FORBIDDEN_HOST_SUFFIXES):
            raise ValueError("Loopback/local/internal host is forbidden for external connectors")
        # 표준 IPv4/IPv6 리터럴 검증
        is_ip_literal = False
        try:
            ip = ipaddress.ip_address(host)
            is_ip_literal = True
            if is_forbidden_ip(ip):
                raise ValueError("Private or reserved IP is forbidden for external connectors")
        except ValueError as exc:
            if "forbidden" in str(exc):
                raise
        # 비표준 IPv4 축약/정수/8진/16진 표기(127.1, 2130706433, 0x7f000001, 0177.0.0.1 등) 차단
        if not is_ip_literal:
            try:
                packed = socket.inet_aton(host)
            except OSError:
                packed = None
            if packed is not None:
                canonical = ipaddress.IPv4Address(packed)
                if str(canonical) != host or is_forbidden_ip(canonical):
                    raise ValueError("Non-canonical or non-public IP is forbidden for external connectors")
            elif "." not in host:
                raise ValueError("Single-label host is forbidden for external connectors")
        if resolve_dns:
            assert_public_dns(cleaned, resolver=dns_resolver)
    return cleaned


def build_pinned_transport() -> httpx.HTTPTransport:
    """TCP 연결 시점에 DNS를 1회만 조회·검증하고 검증된 공인 IP로 직접 연결(TLS SNI 유지)해 DNS 리바인딩(TOCTOU)을 차단한다."""
    import httpcore

    class _PinnedPublicIPBackend(httpcore.SyncBackend):
        def connect_tcp(
            self,
            host: str,
            port: int,
            timeout: float | None = None,
            local_address: str | None = None,
            socket_options: Any = None,
        ) -> Any:
            verified_ips = resolve_public_ips(host, port)
            last_exc: Exception | None = None
            for ip in verified_ips:
                try:
                    return super().connect_tcp(
                        ip,
                        port,
                        timeout=timeout,
                        local_address=local_address,
                        socket_options=socket_options,
                    )
                except Exception as exc:
                    last_exc = exc
            assert last_exc is not None
            raise last_exc

    transport = httpx.HTTPTransport(trust_env=False)
    transport._pool._network_backend = _PinnedPublicIPBackend()
    return transport


def open_safe_http_client(
    base_url: str,
    *,
    timeout: float,
    http_client: httpx.Client | None,
    allow_http_for_tests: bool = False,
) -> tuple[httpx.Client, bool]:
    """외부 HTTP 클라이언트 생성 시 DNS 1회 고정(IP pinning)·리다이렉트 차단·환경 프록시 차단을 강제한다."""
    if http_client is not None:
        return http_client, False
    if allow_http_for_tests:
        return httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False), True
    return (
        httpx.Client(
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
            transport=build_pinned_transport(),
        ),
        True,
    )
