from __future__ import annotations

import json
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx
import jwt

_TEAM_DOMAIN_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,120}\.cloudflareaccess\.com$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


@dataclass(frozen=True)
class VerifiedAccessIdentity:
    email: str
    subject: str = ""
    issuer: str = ""


def normalize_team_domain(raw: str) -> str:
    cleaned = raw.strip().lower()
    if cleaned.startswith("https://"):
        cleaned = cleaned[len("https://") :]
    elif cleaned.startswith("http://"):
        cleaned = cleaned[len("http://") :]
    cleaned = cleaned.rstrip("/")
    if not _TEAM_DOMAIN_RE.fullmatch(cleaned):
        raise ValueError(
            "Invalid Cloudflare Access team domain (expected '<team>.cloudflareaccess.com')"
        )
    return cleaned


def parse_allowed_emails(raw: str) -> frozenset[str]:
    emails: set[str] = set()
    for part in raw.split(","):
        cleaned = part.strip().lower()
        if not cleaned:
            continue
        if not _EMAIL_RE.fullmatch(cleaned):
            raise ValueError(f"Invalid allowed email: {part!r}")
        emails.add(cleaned)
    return frozenset(emails)


def _fetch_jwks_http(jwks_url: str, timeout: float = 5.0) -> dict[str, Any]:
    with httpx.Client(timeout=timeout) as client:
        resp = client.get(jwks_url, headers={"Accept": "application/json"})
        resp.raise_for_status()
        data = resp.json()
    if not isinstance(data, dict) or not isinstance(data.get("keys"), list):
        raise ValueError("Invalid Cloudflare Access JWKS payload")
    return data


class CloudflareAccessVerifier:
    """Cloudflare Zero Trust Access JWT(Cf-Access-Jwt-Assertion) RS256 서명·AUD·ISS·EXP·이메일 이중 검증기."""

    def __init__(
        self,
        *,
        team_domain: str,
        aud: str,
        allowed_emails: frozenset[str],
        jwks_ttl_seconds: float = 3600.0,
        min_refresh_interval_seconds: float = 30.0,
        timeout: float = 5.0,
        jwks_fetcher: Callable[[str], dict[str, Any]] | None = None,
    ) -> None:
        self.team_domain = normalize_team_domain(team_domain)
        self.issuer = f"https://{self.team_domain}"
        self.jwks_url = f"{self.issuer}/cdn-cgi/access/certs"
        self.aud = aud.strip()
        if not self.aud:
            raise ValueError("Cloudflare Access AUD tag must be non-empty")
        self.allowed_emails = frozenset(e.strip().lower() for e in allowed_emails if e.strip())
        if not self.allowed_emails:
            raise ValueError("At least one allowed email is required for status page access")
        self.jwks_ttl_seconds = max(30.0, jwks_ttl_seconds)
        self.min_refresh_interval_seconds = max(0.0, min_refresh_interval_seconds)
        self.timeout = timeout
        self._fetcher = jwks_fetcher or (lambda url: _fetch_jwks_http(url, timeout=self.timeout))
        self._lock = threading.Lock()
        self._keys_by_kid: dict[str, Any] = {}
        self._fetched_at: float = 0.0

    def _load_keys(self, *, force_refresh: bool = False) -> dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            if self._keys_by_kid:
                age = now - self._fetched_at
                if not force_refresh and age < self.jwks_ttl_seconds:
                    return dict(self._keys_by_kid)
                if force_refresh and age < self.min_refresh_interval_seconds:
                    return dict(self._keys_by_kid)
            jwks = self._fetcher(self.jwks_url)
            parsed: dict[str, Any] = {}
            for raw_jwk in jwks.get("keys", []):
                if not isinstance(raw_jwk, dict):
                    continue
                kid = raw_jwk.get("kid")
                if not isinstance(kid, str) or not kid.strip():
                    continue
                if raw_jwk.get("kty") != "RSA":
                    continue
                parsed[kid] = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(raw_jwk))
            if not parsed:
                raise RuntimeError("Cloudflare Access JWKS contained no usable RSA keys")
            self._keys_by_kid = parsed
            self._fetched_at = now
            return dict(parsed)

    def verify_token(self, raw_token: str | None) -> tuple[VerifiedAccessIdentity, int]:
        """JWT를 검증하고 (신원, HTTP 상태코드 200)을 반환하거나 예외를 던진다.

        - 토큰 누락·형식·서명·만료·AUD·ISS 오류: ValueError (401)
        - 서명은 유효하나 허용 이메일 목록에 없음: PermissionError (403)
        """
        token = (raw_token or "").strip()
        if not token:
            raise ValueError("Cloudflare Access JWT required")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError as exc:
            raise ValueError("Invalid Cloudflare Access JWT header") from exc

        alg = header.get("alg")
        kid = header.get("kid")
        if alg != "RS256" or not isinstance(kid, str) or not kid.strip():
            raise ValueError("Unsupported JWT algorithm or missing kid")

        try:
            keys = self._load_keys(force_refresh=False)
            signing_key = keys.get(kid)
            if signing_key is None:
                # 키 로테이션 대응: 미등록 kid는 1회 강제 갱신 후 재시도
                keys = self._load_keys(force_refresh=True)
                signing_key = keys.get(kid)
        except Exception as exc:
            raise RuntimeError("Failed to fetch Cloudflare Access signing keys") from exc

        if signing_key is None:
            raise ValueError("Unknown Cloudflare Access signing key")

        try:
            claims = jwt.decode(
                token,
                signing_key,
                algorithms=["RS256"],
                audience=self.aud,
                issuer=self.issuer,
                options={"require": ["exp", "iat", "iss", "aud", "email"]},
                leeway=30,
            )
        except jwt.InvalidTokenError as exc:
            raise ValueError("Cloudflare Access JWT verification failed") from exc

        email = str(claims.get("email") or "").strip().lower()
        if not email or email not in self.allowed_emails:
            raise PermissionError("Google account is not authorized to view status")

        return (
            VerifiedAccessIdentity(
                email=email,
                subject=str(claims.get("sub") or ""),
                issuer=str(claims.get("iss") or self.issuer),
            ),
            200,
        )
