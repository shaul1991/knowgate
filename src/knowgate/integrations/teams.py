from __future__ import annotations

import json
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import jwt
from fastapi import FastAPI, HTTPException, Request

from knowgate.adapters.egress import open_safe_http_client as _open_safe_http_client
from knowgate.adapters.egress import validate_https_base_url as _validate_https_base_url
from knowgate.domain.models import AskResponse
from knowgate.integrations.common import (
    MAX_WEBHOOK_BODY_BYTES,
    MappedChatUser,
    parse_default_roles,
    parse_user_roles_map,
    resolve_chat_principal,
    should_respond_ephemeral,
)
from knowgate.services.ask_service import AskService

_TEAMS_AT_RE = re.compile(r"<at\b[^>]*>.*?</at>", re.IGNORECASE | re.DOTALL)


def strip_teams_mentions(text: str) -> str:
    """Teams `<at>KnowGate</at>` 멘션 마크업을 제거하고 질의를 정리한다."""
    cleaned = _TEAMS_AT_RE.sub("", text or "")
    return " ".join(cleaned.split()).strip()


def _fetch_teams_jwks(jwks_url: str, *, timeout: float = 5.0, allow_http_for_tests: bool = False) -> dict[str, Any]:
    client, owned = _open_safe_http_client(
        jwks_url,
        timeout=timeout,
        http_client=None,
        allow_http_for_tests=allow_http_for_tests,
    )
    try:
        resp = client.get(jwks_url, headers={"Accept": "application/json"})
        resp.raise_for_status()
        data = resp.json()
    finally:
        if owned:
            client.close()
    if not isinstance(data, dict) or not isinstance(data.get("keys"), list):
        raise ValueError("Invalid Teams Bot Framework JWKS payload")
    return data


@dataclass(frozen=True)
class VerifiedTeamsToken:
    app_id: str
    issuer: str
    service_url: str = ""


class TeamsTokenVerifier:
    """Microsoft Bot Framework Bearer JWT(RS256 JWKS·AUD·ISS·EXP) 검증기."""

    def __init__(
        self,
        *,
        app_id: str,
        jwks_url: str = "https://login.botframework.com/v1/.well-known/keys",
        issuer: str = "https://api.botframework.com",
        jwks_ttl_seconds: float = 3600.0,
        min_refresh_interval_seconds: float = 30.0,
        timeout: float = 5.0,
        jwks_fetcher: Callable[[str], dict[str, Any]] | None = None,
        allow_http_for_tests: bool = False,
    ) -> None:
        self.app_id = app_id.strip()
        if not self.app_id:
            raise ValueError("Teams app_id is required")
        self.jwks_url = _validate_https_base_url(jwks_url, allow_http_for_tests=allow_http_for_tests)
        self.issuer = issuer.strip()
        if not self.issuer:
            raise ValueError("Teams issuer is required")
        self.jwks_ttl_seconds = max(30.0, jwks_ttl_seconds)
        self.min_refresh_interval_seconds = max(0.0, min_refresh_interval_seconds)
        self.timeout = timeout
        self._fetcher = jwks_fetcher or (
            lambda url: _fetch_teams_jwks(url, timeout=self.timeout, allow_http_for_tests=allow_http_for_tests)
        )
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
                raise RuntimeError("Teams JWKS contained no usable RSA keys")
            self._keys_by_kid = parsed
            self._fetched_at = now
            return dict(parsed)

    def verify_authorization(self, authorization_header: str | None) -> VerifiedTeamsToken:
        raw = (authorization_header or "").strip()
        if not raw.startswith("Bearer "):
            raise PermissionError("Missing Bearer token for Teams Bot Framework")
        token = raw[len("Bearer ") :].strip()
        if not token:
            raise PermissionError("Empty Bearer token for Teams Bot Framework")

        try:
            header = jwt.get_unverified_header(token)
        except jwt.InvalidTokenError as exc:
            raise PermissionError("Invalid Teams JWT header") from exc

        alg = header.get("alg")
        kid = header.get("kid")
        if alg != "RS256" or not isinstance(kid, str) or not kid.strip():
            raise PermissionError("Unsupported Teams JWT algorithm or missing kid")

        try:
            keys = self._load_keys(force_refresh=False)
            signing_key = keys.get(kid)
            if signing_key is None:
                keys = self._load_keys(force_refresh=True)
                signing_key = keys.get(kid)
        except Exception as exc:
            raise RuntimeError("Failed to fetch Teams Bot Framework signing keys") from exc

        if signing_key is None:
            raise PermissionError("Unknown Teams signing key")

        try:
            claims = jwt.decode(
                token,
                signing_key,
                algorithms=["RS256"],
                audience=self.app_id,
                issuer=self.issuer,
                options={"require": ["exp", "iss", "aud"]},
                leeway=30,
            )
        except jwt.InvalidTokenError as exc:
            raise PermissionError("Teams Bot Framework JWT verification failed") from exc

        return VerifiedTeamsToken(
            app_id=str(claims.get("aud") or self.app_id),
            issuer=str(claims.get("iss") or self.issuer),
            service_url=str(claims.get("serviceurl") or ""),
        )


def format_teams_adaptive_card(
    res: AskResponse,
    *,
    dm_privacy_redirect: bool = False,
) -> dict[str, Any]:
    """AskResponse를 Microsoft Teams Bot Framework Adaptive Card v1.4 메시지로 변환한다.

    공용 채널/그룹채팅에서 L1_PERSONAL·L2_GROUP·기권 응답이 발생하면 본문 대신 1:1 DM 안내 카드를 반환해
    채널 내 사이드채널 권한 유출을 방지한다.
    """
    if dm_privacy_redirect:
        card_body: list[dict[str, Any]] = [
            {
                "type": "TextBlock",
                "text": "🔒 KnowGate 보안 안내 (1:1 채팅 필요)",
                "weight": "Bolder",
                "size": "Medium",
                "wrap": True,
            },
            {
                "type": "TextBlock",
                "text": (
                    "보안 정책상 개인/역할 제한 문서(L1/L2) 근거가 포함되었거나 확인 불가(기권) 응답은 "
                    "공용 채널에 표시하지 않습니다. KnowGate 봇과의 1:1 개인 채팅에서 다시 질문해 주세요."
                ),
                "wrap": True,
            },
        ]
        summary_text = "보안 정책상 1:1 개인 채팅에서 답변을 확인해 주세요."
    else:
        layers_label = ", ".join(res.knowledge_layers_used) if res.knowledge_layers_used else "NONE"
        card_body = [
            {
                "type": "TextBlock",
                "text": f"KnowGate · Layers: {layers_label}",
                "weight": "Bolder",
                "size": "Medium",
                "wrap": True,
            },
            {
                "type": "TextBlock",
                "text": (res.answer or "(응답 없음)")[:4000],
                "wrap": True,
            },
        ]
        if res.drift_warnings:
            card_body.append(
                {
                    "type": "Container",
                    "style": "warning",
                    "items": [
                        {
                            "type": "TextBlock",
                            "text": "⚠️ 드리프트 경고: " + " / ".join(res.drift_warnings[:3]),
                            "wrap": True,
                            "isSubtle": True,
                        }
                    ],
                }
            )
        if res.citations:
            card_body.append(
                {
                    "type": "FactSet",
                    "facts": [
                        {
                            "title": f"[{c.tier.value}] {c.document_title}",
                            "value": c.section_path,
                        }
                        for c in res.citations[:5]
                    ],
                }
            )
        summary_text = (res.answer or "")[:1000]

    card = {
        "type": "AdaptiveCard",
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "version": "1.4",
        "body": card_body,
    }
    channel_meta: dict[str, Any] = {
        "trace_id": str(res.trace_id),
        "visibility": "dm_required" if dm_privacy_redirect else "direct",
    }
    if not dm_privacy_redirect:
        channel_meta["abstained"] = res.abstained
        channel_meta["knowledge_layers_used"] = list(res.knowledge_layers_used)

    return {
        "type": "message",
        "text": summary_text,
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": card,
            }
        ],
        "channelData": {
            "knowgate": channel_meta,
        },
    }


class TeamsBotAdapter:
    """옵트인 Microsoft Teams Bot Framework 어댑터 (`/integrations/teams/messages`)."""

    def __init__(
        self,
        *,
        ask_service: AskService,
        verifier: TeamsTokenVerifier,
        tenant_id: str,
        workspace_id: str,
        user_roles_json: str = "{}",
        default_roles: str = "dev_general",
    ) -> None:
        self.ask_service = ask_service
        self.verifier = verifier
        self.tenant_id = tenant_id
        self.workspace_id = workspace_id
        self.user_roles_map: dict[str, MappedChatUser] = parse_user_roles_map(user_roles_json)
        self.default_roles: list[str] = parse_default_roles(default_roles)

    def handle_activity(
        self,
        raw_body: bytes,
        *,
        authorization_header: str | None,
    ) -> dict[str, Any]:
        self.verifier.verify_authorization(authorization_header)
        try:
            activity = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Invalid Teams activity JSON") from exc
        if not isinstance(activity, dict):
            raise ValueError("Invalid Teams activity payload")

        if str(activity.get("type") or "") != "message":
            return {"status": "ignored", "activity_type": str(activity.get("type") or "")}

        sender = activity.get("from")
        if not isinstance(sender, dict):
            raise ValueError("Missing Teams activity 'from' sender")
        external_user_id = str(sender.get("aadObjectId") or sender.get("id") or "").strip()
        if not external_user_id:
            raise ValueError("Missing Teams sender identifier")
        email = str(sender.get("email") or "").strip().lower() or None

        query = strip_teams_mentions(str(activity.get("text") or ""))
        if not query:
            return {
                "type": "message",
                "text": "질문을 입력해 주세요. 예: `@KnowGate 쿠폰 환불 정책 알려줘`",
            }

        principal = resolve_chat_principal(
            platform="teams",
            external_user_id=external_user_id,
            email=email,
            user_roles_map=self.user_roles_map,
            default_roles=self.default_roles,
            tenant_id=self.tenant_id,
            workspace_id=self.workspace_id,
        )
        res = self.ask_service.ask(principal, query)

        conv = activity.get("conversation") if isinstance(activity.get("conversation"), dict) else {}
        conv_type = str(conv.get("conversationType") or "").strip().lower()
        is_personal_dm = conv_type == "personal"
        dm_privacy_redirect = (not is_personal_dm) and should_respond_ephemeral(res)
        return format_teams_adaptive_card(res, dm_privacy_redirect=dm_privacy_redirect)


async def _read_limited_body(request: Request, max_bytes: int = MAX_WEBHOOK_BODY_BYTES) -> bytes:
    buf = bytearray()
    async for chunk in request.stream():
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise HTTPException(status_code=413, detail="Webhook payload too large")
    return bytes(buf)


def register_teams_routes(app: FastAPI, adapter: TeamsBotAdapter) -> None:
    """옵트인 Teams Bot Framework 웹훅 라우트(`/integrations/teams/messages`)를 등록한다."""

    @app.post("/integrations/teams/messages")
    async def teams_messages(request: Request) -> dict[str, Any]:
        raw_body = await _read_limited_body(request)
        try:
            return adapter.handle_activity(
                raw_body,
                authorization_header=request.headers.get("authorization"),
            )
        except PermissionError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
