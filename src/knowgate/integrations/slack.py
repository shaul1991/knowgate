from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import threading
import time
from typing import Any
from urllib.parse import parse_qs

import httpx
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

logger = logging.getLogger(__name__)

_SLACK_MENTION_RE = re.compile(r"<@[A-Z0-9_]+(?:\|[^>]+)?>")
_DEFAULT_SIGNATURE_TOLERANCE_SECONDS = 300
_EMAIL_CACHE_TTL_SECONDS = 600.0


def verify_slack_signature(
    signing_secret: str,
    timestamp_header: str | None,
    signature_header: str | None,
    raw_body: bytes,
    *,
    now: float | None = None,
    tolerance_seconds: int = _DEFAULT_SIGNATURE_TOLERANCE_SECONDS,
) -> None:
    """Slack X-Slack-Signature(HMAC-SHA256)와 5분 리플레이 방어 타임스탬프를 상수 시간으로 검증한다."""
    secret = (signing_secret or "").strip()
    if not secret:
        raise ValueError("Slack signing secret is not configured")
    ts_str = (timestamp_header or "").strip()
    sig = (signature_header or "").strip()
    if not ts_str or not sig or not sig.startswith("v0="):
        raise PermissionError("Missing or malformed Slack signature headers")
    try:
        ts_val = int(ts_str)
    except ValueError as exc:
        raise PermissionError("Invalid X-Slack-Request-Timestamp") from exc

    current = time.time() if now is None else float(now)
    if abs(current - ts_val) > tolerance_seconds:
        raise PermissionError("Slack request timestamp outside replay tolerance window")

    basestring = b"v0:" + ts_str.encode("utf-8") + b":" + raw_body
    expected = "v0=" + hmac.new(secret.encode("utf-8"), basestring, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        raise PermissionError("Invalid Slack request signature")


def strip_slack_mentions(text: str) -> str:
    """Slack `<@U12345>` 멘션 태그를 제거하고 질의 원문을 정리한다."""
    cleaned = _SLACK_MENTION_RE.sub("", text or "")
    return " ".join(cleaned.split()).strip()


def _truncate(text: str, max_len: int) -> str:
    if len(text) <= max_len:
        return text
    return text[: max_len - 1] + "…"


def format_slack_blocks(res: AskResponse, *, ephemeral: bool) -> list[dict[str, Any]]:
    """AskResponse를 Slack Block Kit(본문·인용·드리프트 경고·노출 배지)으로 변환한다."""
    blocks: list[dict[str, Any]] = []
    badge = "🔒 본인에게만 표시됨 (Ephemeral)" if ephemeral else "📢 채널 공유 (L3 전사 공개)"
    layers_label = ", ".join(res.knowledge_layers_used) if res.knowledge_layers_used else "NONE"
    blocks.append(
        {
            "type": "context",
            "elements": [
                {"type": "mrkdwn", "text": f"*KnowGate* · {badge} · Layers: `{layers_label}`"},
            ],
        }
    )
    blocks.append(
        {
            "type": "section",
            "text": {"type": "mrkdwn", "text": _truncate(res.answer or "(응답 없음)", 2900)},
        }
    )

    if res.drift_warnings:
        warn_lines = "\n".join(f"⚠️ {w}" for w in res.drift_warnings[:3])
        blocks.append(
            {
                "type": "context",
                "elements": [{"type": "mrkdwn", "text": _truncate(warn_lines, 2000)}],
            }
        )

    if res.citations:
        cite_lines = [
            f"• *{c.document_title}* (`{c.tier.value}` · `{c.section_path}`)"
            for c in res.citations[:5]
        ]
        blocks.append({"type": "divider"})
        blocks.append(
            {
                "type": "context",
                "elements": [
                    {"type": "mrkdwn", "text": _truncate("*근거 문서*\n" + "\n".join(cite_lines), 2900)},
                ],
            }
        )
    return blocks


class SlackBotAdapter:
    """옵트인 Slack 챗봇 어댑터 (`/knowgate` 슬래시 커맨드 & `app_mention` 이벤트)."""

    def __init__(
        self,
        *,
        ask_service: AskService,
        signing_secret: str,
        tenant_id: str,
        workspace_id: str,
        bot_token: str = "",
        api_base_url: str = "https://slack.com/api",
        user_roles_json: str = "{}",
        default_roles: str = "dev_general",
        timeout: float = 10.0,
        http_client: httpx.Client | None = None,
        allow_http_for_tests: bool = False,
    ) -> None:
        if not signing_secret.strip():
            raise ValueError("Slack signing_secret is required")
        self.ask_service = ask_service
        self._signing_secret = signing_secret.strip()
        self._bot_token = bot_token.strip()
        self.api_base_url = _validate_https_base_url(api_base_url, allow_http_for_tests=allow_http_for_tests)
        self._allow_http_for_tests = allow_http_for_tests
        self.tenant_id = tenant_id
        self.workspace_id = workspace_id
        self.user_roles_map: dict[str, MappedChatUser] = parse_user_roles_map(user_roles_json)
        self.default_roles: list[str] = parse_default_roles(default_roles)
        self.timeout = timeout
        self._http_client = http_client
        self._email_cache: dict[str, tuple[str | None, float]] = {}
        self._seen_events: dict[str, float] = {}
        self._cache_lock = threading.Lock()

    def _is_duplicate_event(self, event_id: str) -> bool:
        if not event_id:
            return False
        now = time.monotonic()
        with self._cache_lock:
            # 만료된 이벤트 ID 정리
            expired = [k for k, ts in self._seen_events.items() if (now - ts) > 300.0]
            for k in expired:
                self._seen_events.pop(k, None)
            if event_id in self._seen_events:
                return True
            if len(self._seen_events) >= 1000:
                oldest = min(self._seen_events.items(), key=lambda kv: kv[1])[0]
                self._seen_events.pop(oldest, None)
            self._seen_events[event_id] = now
            return False

    def _lookup_slack_email(self, slack_user_id: str) -> str | None:
        """bot_token이 설정되어 있고 이메일 기반 역할 매핑이 있을 때 Slack users.info로 검증된 이메일을 조회한다."""
        if not self._bot_token or not slack_user_id:
            return None
        if slack_user_id.lower() in self.user_roles_map:
            return None
        if not any("@" in k for k in self.user_roles_map):
            return None
        now = time.monotonic()
        with self._cache_lock:
            cached = self._email_cache.get(slack_user_id)
            if cached is not None and (now - cached[1]) < _EMAIL_CACHE_TTL_SECONDS:
                return cached[0]

        client, owned = _open_safe_http_client(
            self.api_base_url,
            timeout=self.timeout,
            http_client=self._http_client,
            allow_http_for_tests=self._allow_http_for_tests,
        )
        email: str | None = None
        try:
            resp = client.get(
                f"{self.api_base_url}/users.info",
                headers={"Authorization": f"Bearer {self._bot_token}"},
                params={"user": slack_user_id},
            )
            resp.raise_for_status()
            payload = resp.json() or {}
            if payload.get("ok"):
                raw_email = str(((payload.get("user") or {}).get("profile") or {}).get("email") or "").strip().lower()
                email = raw_email or None
        except Exception as exc:
            logger.warning("Slack users.info email lookup failed: %s", type(exc).__name__)
            return None
        finally:
            if owned:
                client.close()

        with self._cache_lock:
            self._email_cache[slack_user_id] = (email, now)
        return email

    def _post_slack_reply(
        self,
        *,
        channel: str,
        user: str,
        text: str,
        blocks: list[dict[str, Any]],
        ephemeral: bool,
        thread_ts: str | None = None,
    ) -> bool:
        if not self._bot_token or not channel:
            return False
        endpoint = "chat.postEphemeral" if ephemeral else "chat.postMessage"
        body: dict[str, Any] = {
            "channel": channel,
            "text": _truncate(text, 2900),
            "blocks": blocks,
        }
        if ephemeral:
            body["user"] = user
        if thread_ts:
            body["thread_ts"] = thread_ts

        client, owned = _open_safe_http_client(
            self.api_base_url,
            timeout=self.timeout,
            http_client=self._http_client,
            allow_http_for_tests=self._allow_http_for_tests,
        )
        try:
            resp = client.post(
                f"{self.api_base_url}/{endpoint}",
                headers={
                    "Authorization": f"Bearer {self._bot_token}",
                    "Content-Type": "application/json; charset=utf-8",
                },
                json=body,
            )
            resp.raise_for_status()
            payload = resp.json() or {}
            if not payload.get("ok"):
                raise RuntimeError(f"Slack {endpoint} failed: {payload.get('error', 'unknown')}")
            return True
        finally:
            if owned:
                client.close()

    def handle_slash_command(
        self,
        raw_body: bytes,
        *,
        timestamp_header: str | None,
        signature_header: str | None,
        now: float | None = None,
    ) -> dict[str, Any]:
        verify_slack_signature(
            self._signing_secret,
            timestamp_header,
            signature_header,
            raw_body,
            now=now,
        )
        form = parse_qs(raw_body.decode("utf-8", errors="replace"), keep_blank_values=True)
        slack_user_id = (form.get("user_id") or [""])[0].strip()
        query = strip_slack_mentions((form.get("text") or [""])[0])
        if not slack_user_id:
            raise ValueError("Missing Slack user_id")
        if not query:
            return {
                "response_type": "ephemeral",
                "text": "사용법: `/knowgate <질문>` 형태로 사내 정책·런북·문서를 검색하세요.",
            }

        email = self._lookup_slack_email(slack_user_id)
        principal = resolve_chat_principal(
            platform="slack",
            external_user_id=slack_user_id,
            email=email,
            user_roles_map=self.user_roles_map,
            default_roles=self.default_roles,
            tenant_id=self.tenant_id,
            workspace_id=self.workspace_id,
        )
        res = self.ask_service.ask(principal, query)
        ephemeral = should_respond_ephemeral(res)
        blocks = format_slack_blocks(res, ephemeral=ephemeral)
        return {
            "response_type": "ephemeral" if ephemeral else "in_channel",
            "text": _truncate(res.answer or "", 2900),
            "blocks": blocks,
            "metadata": {
                "trace_id": str(res.trace_id),
                "abstained": res.abstained,
                "abstain_reason": res.abstain_reason,
                "ephemeral": ephemeral,
                "knowledge_layers_used": list(res.knowledge_layers_used),
            },
        }

    def handle_event_callback(
        self,
        raw_body: bytes,
        *,
        timestamp_header: str | None,
        signature_header: str | None,
        now: float | None = None,
    ) -> dict[str, Any]:
        verify_slack_signature(
            self._signing_secret,
            timestamp_header,
            signature_header,
            raw_body,
            now=now,
        )
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Invalid Slack JSON payload") from exc
        if not isinstance(payload, dict):
            raise ValueError("Invalid Slack event payload")

        event_envelope_type = str(payload.get("type") or "")
        if event_envelope_type == "url_verification":
            challenge = payload.get("challenge")
            if not isinstance(challenge, str) or not challenge:
                raise ValueError("Missing Slack url_verification challenge")
            return {"challenge": challenge}

        if event_envelope_type != "event_callback":
            return {"ok": True, "handled": False}

        event_id = str(payload.get("event_id") or "").strip()
        if event_id and self._is_duplicate_event(event_id):
            return {"ok": True, "handled": False, "duplicate": True}

        event = payload.get("event")
        if not isinstance(event, dict) or event.get("type") != "app_mention":
            return {"ok": True, "handled": False}
        if event.get("bot_id") or event.get("subtype") == "bot_message":
            return {"ok": True, "handled": False}

        slack_user_id = str(event.get("user") or "").strip()
        channel = str(event.get("channel") or "").strip()
        thread_ts = str(event.get("thread_ts") or event.get("ts") or "").strip() or None
        query = strip_slack_mentions(str(event.get("text") or ""))
        if not slack_user_id or not query:
            return {"ok": True, "handled": False}

        email = self._lookup_slack_email(slack_user_id)
        principal = resolve_chat_principal(
            platform="slack",
            external_user_id=slack_user_id,
            email=email,
            user_roles_map=self.user_roles_map,
            default_roles=self.default_roles,
            tenant_id=self.tenant_id,
            workspace_id=self.workspace_id,
        )
        res = self.ask_service.ask(principal, query)
        ephemeral = should_respond_ephemeral(res)
        blocks = format_slack_blocks(res, ephemeral=ephemeral)
        posted = self._post_slack_reply(
            channel=channel,
            user=slack_user_id,
            text=res.answer or "",
            blocks=blocks,
            ephemeral=ephemeral,
            thread_ts=thread_ts,
        )
        return {
            "ok": True,
            "handled": True,
            "posted": posted,
            "ephemeral": ephemeral,
            "response_type": "ephemeral" if ephemeral else "in_channel",
            "trace_id": str(res.trace_id),
            "abstained": res.abstained,
            "blocks": blocks,
        }


async def _read_limited_body(request: Request, max_bytes: int = MAX_WEBHOOK_BODY_BYTES) -> bytes:
    buf = bytearray()
    async for chunk in request.stream():
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise HTTPException(status_code=413, detail="Webhook payload too large")
    return bytes(buf)


def register_slack_routes(app: FastAPI, adapter: SlackBotAdapter) -> None:
    """옵트인 Slack 챗봇 웹훅 라우트(`/integrations/slack/commands`, `/integrations/slack/events`)를 등록한다."""

    @app.post("/integrations/slack/commands")
    async def slack_commands(request: Request) -> dict[str, Any]:
        raw_body = await _read_limited_body(request)
        try:
            return adapter.handle_slash_command(
                raw_body,
                timestamp_header=request.headers.get("x-slack-request-timestamp"),
                signature_header=request.headers.get("x-slack-signature"),
            )
        except PermissionError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/integrations/slack/events")
    async def slack_events(request: Request) -> dict[str, Any]:
        raw_body = await _read_limited_body(request)
        try:
            return adapter.handle_event_callback(
                raw_body,
                timestamp_header=request.headers.get("x-slack-request-timestamp"),
                signature_header=request.headers.get("x-slack-signature"),
            )
        except PermissionError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
