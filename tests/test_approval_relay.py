from __future__ import annotations

import hashlib
import secrets
import json
import logging
import re
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient

from knowgate.api.app import create_app
from knowgate.approvals import (
    ApprovalRelayService,
    ExpoPushNotifier,
    InMemoryApprovalStore,
    ResendEmailNotifier,
)
from knowgate.config import Settings

MOBILE = "kgmobile_" + secrets.token_urlsafe(32)
MOBILE_HEADERS = {"Authorization": "Bearer " + MOBILE}
TOKEN_OWNER = "tok_owner_approval_test_0123456789abcdef"
TOKEN_ALLOWED_2 = "tok_carol_approval_test_0123456789abcdef"
TOKEN_NON_OWNER = "tok_other_approval_test_0123456789abcdef"
TOKENS_JSON = json.dumps(
    {
        TOKEN_OWNER: {"user_id": "owner_alice", "roles": ["dev_general"], "tenant_id": "personal"},
        TOKEN_ALLOWED_2: {
            "user_id": "owner_carol",
            "roles": ["dev_general"],
            "tenant_id": "personal",
            "allow_approvals": True,
        },
        TOKEN_NON_OWNER: {"user_id": "other_bob", "roles": ["dev_general"], "tenant_id": "personal"},
    }
)
OWNER_HEADERS = {"Authorization": f"Bearer {TOKEN_OWNER}"}
ALLOWED_2_HEADERS = {"Authorization": f"Bearer {TOKEN_ALLOWED_2}"}
NON_OWNER_HEADERS = {"Authorization": f"Bearer {TOKEN_NON_OWNER}"}


class MutableClock:
    def __init__(self, start: datetime | None = None) -> None:
        self.current = start or datetime(2026, 12, 23, 0, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.current

    def advance(self, seconds: int) -> None:
        self.current += timedelta(seconds=seconds)


def _make_app(
    *,
    enabled: bool = True,
    clock: MutableClock | None = None,
    resend_calls: list[dict[str, Any]] | None = None,
    expo_calls: list[dict[str, Any]] | None = None,
    resend_status: int = 200,
    resend_api_key: str = "re_" + "test_placeholder_0000",
    expo_enabled: bool = True,
) -> tuple[TestClient, ApprovalRelayService, MutableClock]:
    clk = clock or MutableClock()
    r_calls = resend_calls if resend_calls is not None else []
    e_calls = expo_calls if expo_calls is not None else []

    def resend_handler(request: httpx.Request) -> httpx.Response:
        r_calls.append(
            {
                "url": str(request.url),
                "auth": request.headers.get("authorization"),
                "body": json.loads(request.content.decode("utf-8")),
            }
        )
        return httpx.Response(resend_status, json={"id": "email_123"} if resend_status == 200 else {"error": "fail"})

    def expo_handler(request: httpx.Request) -> httpx.Response:
        e_calls.append(
            {
                "url": str(request.url),
                "body": json.loads(request.content.decode("utf-8")),
            }
        )
        return httpx.Response(200, json={"data": [{"status": "ok"}]})

    cfg = Settings(
        knowgate_storage_backend="memory",
        knowgate_auth_mode="token",
        knowgate_api_tokens=TOKENS_JSON,
        knowgate_default_tenant="personal",
        knowgate_default_user="owner_alice",
        knowgate_auto_seed=False,
        knowgate_approval_relay_enabled=enabled,
        approval_owner_user="owner_alice",
        approval_owner_tenant="personal",
        approval_mobile_sha256=hashlib.sha256(MOBILE.encode()).hexdigest(),
    )
    if not enabled:
        app = create_app(cfg)
        return TestClient(app), None, clk  # type: ignore[return-value]

    store = InMemoryApprovalStore()
    service = ApprovalRelayService(
        store=store,
        notifiers=[
            ResendEmailNotifier(
                api_key=resend_api_key,
                from_email="noreply@example.com",
                to_email="owner@example.com",
                public_base_url="https://knowgate.example.com",
                transport=httpx.MockTransport(resend_handler),
            ),
            ExpoPushNotifier(
                enabled=expo_enabled,
                transport=httpx.MockTransport(expo_handler),
            ),
        ],
        public_base_url="https://knowgate.example.com",
        token_pepper="test-approval-pepper-32-bytes-minimum",
        clock=clk,
    )
    app = create_app(cfg, approval_relay=service)
    return TestClient(app), service, clk


def _extract_action_url_and_token(resend_call: dict[str, Any]) -> tuple[str, str]:
    text = resend_call["body"]["text"]
    match = re.search(r"https://knowgate\.example\.com(/approvals/[^\s]+)", text)
    assert match is not None, f"Action URL not found in email text: {text}"
    path_and_query = match.group(1)
    qs = parse_qs(urlsplit(path_and_query).query)
    token = qs["token"][0]
    return path_and_query, token


def test_approvals_disabled_by_default_returns_404() -> None:
    client, _, _ = _make_app(enabled=False)
    assert client.get("/approvals", headers=OWNER_HEADERS).status_code == 404
    assert client.post("/approvals", headers=OWNER_HEADERS, json={}).status_code == 404
    assert client.post("/approvals/notice", headers=OWNER_HEADERS, json={}).status_code == 404
    assert client.post("/approvals/devices", headers=OWNER_HEADERS, json={}).status_code == 404


def test_bearer_auth_required_and_401_before_422() -> None:
    client, _, _ = _make_app()
    # Unauthenticated malformed body must return 401 (never leak schema via 422).
    assert client.post("/approvals", json={"unexpected": True}).status_code == 401
    assert client.post("/approvals/notice", json={}).status_code == 401
    assert client.get("/approvals").status_code == 401
    assert client.post("/approvals/devices", json={}).status_code == 401
    assert client.get(f"/approvals/{uuid4()}/wait").status_code == 401
    assert client.post(f"/approvals/{uuid4()}/decide", json={"decision": "approved_once"}).status_code == 401


def test_zero_secret_invariant_rejects_extra_fields_and_secret_patterns(
    caplog: pytest.LogCaptureFixture,
) -> None:
    resend_calls: list[dict[str, Any]] = []
    api_key = "re_" + "super_secret_test_key_99999999"
    client, _, _ = _make_app(resend_calls=resend_calls, resend_status=500, resend_api_key=api_key)

    # Extra secret field rejected (extra="forbid")
    resp = client.post(
        "/approvals",
        headers=OWNER_HEADERS,
        json={
            "item_name": "github-bot",
            "requester": "mac-agent",
            "target": "github.com",
            "mode": "browser",
            "password": "my-secret-password",
        },
    )
    assert resp.status_code == 422

    # Secret pattern inside reason rejected
    for bad_reason in (
        "using BW_SESSION=abcdef1234567890",
        "key " + "re_" + "live_abcdefghijklmnop12345",
        "Bearer " + "eyJhbGciOiJIUzI1NiJ9.payload.sig",
        "password=supersecretvalue",
    ):
        r = client.post(
            "/approvals",
            headers=OWNER_HEADERS,
            json={
                "item_name": "github-bot",
                "requester": "mac-agent",
                "target": "github.com",
                "mode": "cli",
                "reason": bad_reason,
            },
        )
        assert r.status_code == 422, f"Expected 422 for secret reason: {bad_reason}"

    # Even when Resend fails (500), logs and API response never contain RESEND_API_KEY or action_token.
    with caplog.at_level(logging.DEBUG):
        ok = client.post(
            "/approvals",
            headers=OWNER_HEADERS,
            json={
                "item_name": "deploy-bot",
                "requester": "mac-agent",
                "target": "staging",
                "mode": "cli",
                "reason": "run deploy",
            },
        )
    assert ok.status_code == 201
    body = ok.json()
    assert "action_token" not in body
    assert "action_token_hash" not in body
    assert api_key not in caplog.text
    assert api_key not in json.dumps(body)
    _, raw_token = _extract_action_url_and_token(resend_calls[0])
    assert raw_token not in caplog.text
    assert raw_token not in json.dumps(body)


def test_get_prefetcher_safety_and_xss_escaping() -> None:
    resend_calls: list[dict[str, Any]] = []
    client, _, _ = _make_app(resend_calls=resend_calls)

    xss_item = '<script>alert("xss")</script>'
    xss_target = '" onmouseover="alert(1)'
    resp = client.post(
        "/approvals",
        headers=OWNER_HEADERS,
        json={
            "item_name": xss_item,
            "requester": "<b>agent</b>",
            "target": xss_target,
            "mode": "browser",
            "reason": "check & verify <tag>",
        },
    )
    assert resp.status_code == 201
    approval_id = resp.json()["id"]
    assert len(resend_calls) == 1

    # Email HTML must escape all metadata
    email_html = resend_calls[0]["body"]["html"]
    assert "<script>alert" not in email_html
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in email_html

    path_and_query, _ = _extract_action_url_and_token(resend_calls[0])

    # Multiple GET requests (simulating email link prefetchers) MUST NOT mutate state
    for _ in range(3):
        page = client.get(path_and_query)
        assert page.status_code == 200
        assert "1회 허용" in page.text
        assert "10분 허용" in page.text
        assert "거부" in page.text
        assert "<script>alert" not in page.text
        assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in page.text
        assert "frame-ancestors 'none'" in page.headers["content-security-policy"]
        assert page.headers["cache-control"] == "no-store"
        assert page.headers["referrer-policy"] == "no-referrer"

    # Verify CSS endpoint works
    css_resp = client.get("/approvals/approval.css")
    assert css_resp.status_code == 200
    assert "text/css" in css_resp.headers["content-type"]

    # Confirm approval is STILL pending after repeated GETs
    listed = client.get("/approvals?status=pending", headers=MOBILE_HEADERS)
    assert listed.status_code == 200
    assert listed.json()["count"] == 1
    assert listed.json()["items"][0]["id"] == approval_id
    assert listed.json()["items"][0]["status"] == "pending"


def test_email_form_decision_replay_and_invalid_token() -> None:
    resend_calls: list[dict[str, Any]] = []
    client, _, _ = _make_app(resend_calls=resend_calls)

    created = client.post(
        "/approvals",
        headers=OWNER_HEADERS,
        json={
            "item_name": "ci-bot",
            "requester": "mac-agent",
            "target": "github.com",
            "mode": "cli",
            "reason": "push release tag",
        },
    ).json()
    approval_id = created["id"]
    _, token = _extract_action_url_and_token(resend_calls[0])

    # Invalid token rejected with 403
    bad_get = client.get(f"/approvals/{approval_id}?token=wrong-token")
    assert bad_get.status_code == 403
    bad_post = client.post(
        f"/approvals/{approval_id}/decide",
        data={"token": "wrong-token", "decision": "approved_once"},
    )
    assert bad_post.status_code == 403

    # Cross-site form POST rejected with 403
    xs_post = client.post(
        f"/approvals/{approval_id}/decide",
        headers={"Sec-Fetch-Site": "cross-site"},
        data={"token": token, "decision": "approved_once"},
    )
    assert xs_post.status_code == 403

    # Valid form POST approves for 10m
    ok_post = client.post(
        f"/approvals/{approval_id}/decide",
        headers={"Sec-Fetch-Site": "same-origin"},
        data={"token": token, "decision": "approved_10m"},
    )
    assert ok_post.status_code == 200
    assert "10분 허용됨" in ok_post.text

    # Replaying the one-time token MUST return 409 Conflict
    replay_html = client.post(
        f"/approvals/{approval_id}/decide",
        data={"token": token, "decision": "denied"},
    )
    assert replay_html.status_code == 409

    replay_json = client.post(
        f"/approvals/{approval_id}/decide",
        headers={"Accept": "application/json"},
        data={"token": token, "decision": "approved_once"},
    )
    assert replay_json.status_code == 409
    assert replay_json.json()["approval"]["status"] == "approved_10m"
    assert replay_json.json()["approval"]["decision_scope"] == "10m"
    assert replay_json.json()["approval"]["decided_by_channel"] == "email_link"
    assert replay_json.json()["approval"]["grant_expires_at"] is not None

    # GET after decision shows read-only completed state with no action buttons
    after_get = client.get(f"/approvals/{approval_id}?token={token}")
    assert after_get.status_code == 200
    assert "approved_once" not in after_get.text


def test_expired_approval_returns_410_and_wait_fails_closed() -> None:
    resend_calls: list[dict[str, Any]] = []
    clock = MutableClock()
    client, _, _ = _make_app(clock=clock, resend_calls=resend_calls)

    created = client.post(
        "/approvals",
        headers=OWNER_HEADERS,
        json={
            "item_name": "db-admin",
            "requester": "mac-agent",
            "target": "staging-db",
            "mode": "cli",
            "ttl_seconds": 30,
        },
    ).json()
    approval_id = created["id"]
    _, token = _extract_action_url_and_token(resend_calls[0])

    # Advance past TTL
    clock.advance(31)

    # GET still must not crash and must not render active buttons
    page = client.get(f"/approvals/{approval_id}?token={token}")
    assert page.status_code == 200
    assert "만료됨" in page.text
    assert 'name="decision"' not in page.text

    # POST decide on expired request returns 410 Gone
    expired_form = client.post(
        f"/approvals/{approval_id}/decide",
        data={"token": token, "decision": "approved_once"},
    )
    assert expired_form.status_code == 410

    expired_json = client.post(
        f"/approvals/{approval_id}/decide",
        headers=MOBILE_HEADERS,
        json={"decision": "approved_once", "channel": "expo_push"},
    )
    assert expired_json.status_code == 410

    # Long-poll wait fails closed with status=expired, approved=False
    wait_resp = client.get(f"/approvals/{approval_id}/wait?timeout=5", headers=OWNER_HEADERS)
    assert wait_resp.status_code == 200
    assert wait_resp.json()["status"] == "expired"
    assert wait_resp.json()["approved"] is False


def test_bearer_json_decision_and_concurrent_wait_wakeup() -> None:
    client, service, _ = _make_app()
    created = client.post(
        "/approvals",
        headers=OWNER_HEADERS,
        json={
            "item_name": "aws-console",
            "requester": "mac-agent",
            "target": "console.aws.amazon.com",
            "mode": "browser",
            "ttl_seconds": 60,
        },
    ).json()
    approval_id = created["id"]

    # Non-owner user without grant is rejected with 403 Forbidden
    assert client.get(f"/approvals/{approval_id}/wait?timeout=1", headers=NON_OWNER_HEADERS).status_code == 403
    assert (
        client.post(
            f"/approvals/{approval_id}/decide",
            headers=NON_OWNER_HEADERS,
            json={"decision": "approved_once"},
        ).status_code
        == 403
    )

    # Another authorized user (with allow_approvals grant) still cannot access owner's approval
    assert client.get(f"/approvals/{approval_id}/wait?timeout=1", headers=ALLOWED_2_HEADERS).status_code == 404
    assert (
        client.post(
            f"/approvals/{approval_id}/decide",
            headers=ALLOWED_2_HEADERS,
            json={"decision": "approved_once"},
        ).status_code
        == 403
    )

    # Trigger Bearer JSON decision shortly after wait starts
    def _approve_soon() -> None:
        time.sleep(0.15)
        service.decide_by_owner(
            tenant_id="personal",
            user_id="owner_alice",
            approval_id=uuid4() if False else __import__("uuid").UUID(approval_id),
            decision="approved_once",
            channel="expo_push",
        )

    t = threading.Thread(target=_approve_soon)
    t.start()
    t0 = time.monotonic()
    wait_resp = client.get(f"/approvals/{approval_id}/wait?timeout=5", headers=OWNER_HEADERS)
    elapsed = time.monotonic() - t0
    t.join()

    assert wait_resp.status_code == 200
    data = wait_resp.json()
    assert data["status"] == "approved_once"
    assert data["approved"] is True
    assert data["decided_by_channel"] == "expo_push"
    assert data["decision_scope"] == "once"
    assert elapsed < 3.0


def test_expo_devices_registration_push_dispatch_and_notice() -> None:
    resend_calls: list[dict[str, Any]] = []
    expo_calls: list[dict[str, Any]] = []
    client, _, _ = _make_app(resend_calls=resend_calls, expo_calls=expo_calls, expo_enabled=True)

    # Invalid Expo push token rejected
    bad_dev = client.post(
        "/approvals/devices",
        headers=MOBILE_HEADERS,
        json={"platform": "ios", "expo_push_token": "not-a-valid-token"},
    )
    assert bad_dev.status_code == 422

    # Register enabled iOS device and disabled Android device
    ios_resp = client.post(
        "/approvals/devices",
        headers=MOBILE_HEADERS,
        json={
            "platform": "ios",
            "expo_push_token": "ExponentPushToken[ios_device_token_123456]",
            "device_name": "Owner iPhone",
            "enabled": True,
        },
    )
    assert ios_resp.status_code == 201
    ios_id = ios_resp.json()["id"]
    assert "ios_device_token_123456" not in json.dumps(ios_resp.json())  # masked preview only

    android_resp = client.post(
        "/approvals/devices",
        headers=MOBILE_HEADERS,
        json={
            "platform": "android",
            "expo_push_token": "ExpoPushToken[android_disabled_123456]",
            "device_name": "Old Pixel",
            "enabled": False,
        },
    )
    assert android_resp.status_code == 201

    # Creating approval dispatches Resend email + Expo Push ONLY to enabled device
    create_resp = client.post(
        "/approvals",
        headers=OWNER_HEADERS,
        json={
            "item_name": "prod-deploy",
            "requester": "mac-agent",
            "target": "deploy-target",
            "mode": "cli",
            "reason": "verify push",
        },
    )
    assert create_resp.status_code == 201
    notifs = {n["channel"]: n for n in create_resp.json()["notifications"]}
    assert notifs["resend_email"]["sent"] is True
    assert notifs["expo_push"]["sent"] is True
    assert len(expo_calls) == 1
    assert expo_calls[0]["url"] == "https://exp.host/--/api/v2/push/send"
    assert len(expo_calls[0]["body"]) == 1
    push_msg = expo_calls[0]["body"][0]
    assert push_msg["to"] == "ExponentPushToken[ios_device_token_123456]"
    assert push_msg["data"]["approval_id"] == create_resp.json()["id"]
    assert "token" not in push_msg["data"]  # Never send email one-time token in push payload

    # Post-use notice for auto-policy item records auto_notified and dispatches notifiers
    notice_resp = client.post(
        "/approvals/notice",
        headers=OWNER_HEADERS,
        json={
            "item_name": "staging-readonly",
            "requester": "mac-agent",
            "target": "staging.example.com",
            "mode": "browser",
            "reason": "auto policy",
        },
    )
    assert notice_resp.status_code == 201
    assert notice_resp.json()["status"] == "auto_notified"
    assert notice_resp.json()["decision_scope"] == "auto"
    assert len(resend_calls) == 2
    assert len(expo_calls) == 2

    # History filter works
    auto_only = client.get("/approvals?status=auto_notified", headers=MOBILE_HEADERS)
    assert auto_only.status_code == 200
    assert auto_only.json()["count"] == 1
    assert auto_only.json()["items"][0]["item_name"] == "staging-readonly"

    # Non-owner cannot delete owner's device (403); another requester is also forbidden
    assert client.delete(f"/approvals/devices/{ios_id}", headers=NON_OWNER_HEADERS).status_code == 403
    assert client.delete(f"/approvals/devices/{ios_id}", headers=ALLOWED_2_HEADERS).status_code == 403
    # Owner can delete device
    assert client.delete(f"/approvals/devices/{ios_id}", headers=MOBILE_HEADERS).status_code == 200
    assert client.delete(f"/approvals/devices/{ios_id}", headers=MOBILE_HEADERS).status_code == 404


def test_unconfigured_resend_and_disabled_expo_degrade_cleanly() -> None:
    client, _, _ = _make_app(resend_api_key="", expo_enabled=False)
    resp = client.post(
        "/approvals",
        headers=OWNER_HEADERS,
        json={
            "item_name": "test-item",
            "requester": "mac-agent",
            "target": "local",
            "mode": "cli",
        },
    )
    assert resp.status_code == 201
    notifs = {n["channel"]: n for n in resp.json()["notifications"]}
    assert notifs["resend_email"] == {"channel": "resend_email", "sent": False, "detail": "unconfigured"}
    assert notifs["expo_push"] == {"channel": "expo_push", "sent": False, "detail": "disabled"}


def test_migration_025_passes_single_transaction_linter() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    awk_script = repo_root / "deploy" / "lib" / "check-migration.awk"
    migration = repo_root / "db" / "migrations" / "025_approval_relay.sql"
    proc = subprocess.run(
        ["awk", "-f", str(awk_script), str(migration)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Migration linter failed:\n{proc.stdout}\n{proc.stderr}"


def test_server_mode_startup_validation_fails_closed_on_http_or_short_pepper() -> None:
    # 1. server mode with http:// APPROVAL_PUBLIC_BASE_URL -> /approvals not registered (404)
    cfg_http = Settings(
        knowgate_deployment="server",
        knowgate_storage_backend="memory",
        knowgate_auth_mode="token",
        knowgate_api_tokens=TOKENS_JSON,
        knowgate_default_tenant="personal",
        knowgate_default_user="owner_alice",
        knowgate_auto_seed=False,
        knowgate_approval_relay_enabled=True,
        approval_public_base_url="http://knowgate.example.com",
        approval_token_pepper="p" * 40,
    )
    c_http = TestClient(create_app(cfg_http))
    assert c_http.get("/approvals", headers=OWNER_HEADERS).status_code == 404

    # 2. server mode with short/empty pepper -> /approvals not registered (404)
    cfg_short_pepper = Settings(
        knowgate_deployment="server",
        knowgate_storage_backend="memory",
        knowgate_auth_mode="token",
        knowgate_api_tokens=TOKENS_JSON,
        knowgate_default_tenant="personal",
        knowgate_default_user="owner_alice",
        knowgate_auto_seed=False,
        knowgate_approval_relay_enabled=True,
        approval_public_base_url="https://knowgate.example.com",
        approval_token_pepper="too-short",
    )
    c_short = TestClient(create_app(cfg_short_pepper))
    assert c_short.get("/approvals", headers=OWNER_HEADERS).status_code == 404

    # 3. local mode with unsafe scheme -> /approvals not registered (404)
    cfg_bad_scheme = Settings(
        knowgate_deployment="local",
        knowgate_storage_backend="memory",
        knowgate_auth_mode="token",
        knowgate_api_tokens=TOKENS_JSON,
        knowgate_default_tenant="personal",
        knowgate_default_user="owner_alice",
        knowgate_auto_seed=False,
        knowgate_approval_relay_enabled=True,
        approval_public_base_url="javascript:alert(1)",
    )
    c_bad = TestClient(create_app(cfg_bad_scheme))
    assert c_bad.get("/approvals", headers=OWNER_HEADERS).status_code == 404

    # 4. server mode with https:// + 32+ char pepper -> registered cleanly (200)
    cfg_valid = Settings(
        knowgate_deployment="server",
        knowgate_storage_backend="memory",
        knowgate_auth_mode="token",
        knowgate_api_tokens=TOKENS_JSON,
        knowgate_default_tenant="personal",
        knowgate_default_user="owner_alice",
        knowgate_auto_seed=False,
        knowgate_approval_relay_enabled=True,
        approval_public_base_url="https://knowgate.example.com",
        approval_token_pepper="p" * 40,
    )
    cfg_valid.approval_owner_user = "owner_alice"
    cfg_valid.approval_owner_tenant = "personal"
    from pydantic import SecretStr
    cfg_valid.approval_mobile_sha256 = SecretStr(hashlib.sha256(MOBILE.encode()).hexdigest())
    c_valid = TestClient(create_app(cfg_valid))
    assert c_valid.get("/approvals/requester", headers=OWNER_HEADERS).json() == {"authenticated": True}
    assert c_valid.get("/approvals", headers=OWNER_HEADERS).status_code == 403
    assert c_valid.get("/approvals", headers=MOBILE_HEADERS).status_code == 200
    assert c_valid.post("/approvals/devices", headers=OWNER_HEADERS, json={
        "platform":"ios","expo_push_token":"ExpoPushToken[synthetic_123456]","device_name":"demo"
    }).status_code == 403
    assert c_valid.post("/approvals/00000000-0000-0000-0000-000000000001/decide",
                        headers=OWNER_HEADERS, json={"decision":"approved_once"}).status_code == 403


def test_non_owner_caller_blocked_from_global_approval_endpoints() -> None:
    client, _, _ = _make_app()
    assert (
        client.post(
            "/approvals",
            headers=NON_OWNER_HEADERS,
            json={
                "item_name": "spoof",
                "requester": "intruder",
                "target": "prod",
                "mode": "cli",
            },
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/approvals/notice",
            headers=NON_OWNER_HEADERS,
            json={
                "item_name": "spoof",
                "requester": "intruder",
                "target": "prod",
                "mode": "cli",
            },
        ).status_code
        == 403
    )
    assert client.get("/approvals", headers=NON_OWNER_HEADERS).status_code == 403
    assert (
        client.post(
            "/approvals/devices",
            headers=NON_OWNER_HEADERS,
            json={
                "platform": "ios",
                "expo_push_token": "ExponentPushToken[intruder_device_123456]",
            },
        ).status_code
        == 403
    )


def test_expo_push_notifier_detects_ticket_error_in_200_response() -> None:
    def error_ticket_handler(request: httpx.Request) -> httpx.Response:
        del request
        return httpx.Response(
            200,
            json={"data": [{"status": "error", "message": "DeviceNotRegistered"}]},
        )

    store = InMemoryApprovalStore()
    dev = store.register_device(
        tenant_id="personal",
        user_id="owner_alice",
        platform="ios",
        expo_push_token="ExponentPushToken[stale_device_123456]",
        device_name="Old Phone",
        enabled=True,
    )
    rec = store.create_request(
        tenant_id="personal",
        user_id="owner_alice",
        item_name="deploy-key",
        requester="mac-agent",
        target="prod",
        mode="cli",
        reason="test",
        ttl_seconds=120,
        action_token_hash="h" * 64,
    )
    notifier = ExpoPushNotifier(
        enabled=True,
        transport=httpx.MockTransport(error_ticket_handler),
    )
    res = notifier.send_approval_request(rec, action_url="", devices=[dev])
    assert res.sent is False
    assert res.detail == "expo_ticket_error"


def test_wait_for_decision_uses_read_only_poll_while_pending() -> None:
    class CountingStore(InMemoryApprovalStore):
        def __init__(self) -> None:
            super().__init__()
            self.mark_expired_calls = 0

        def mark_expired_if_due(self, **kwargs: Any):  # type: ignore[override]
            self.mark_expired_calls += 1
            return super().mark_expired_if_due(**kwargs)

    store = CountingStore()
    clock = MutableClock()
    service = ApprovalRelayService(
        store=store,
        notifiers=[],
        public_base_url="https://knowgate.example.com",
        clock=clock,
    )
    rec = store.create_request(
        tenant_id="personal",
        user_id="owner_alice",
        item_name="deploy-key",
        requester="mac-agent",
        target="prod",
        mode="cli",
        reason="poll test",
        ttl_seconds=120,
        action_token_hash="a" * 64,
        now=clock(),
    )

    import asyncio

    result = asyncio.run(
        service.wait_for_decision(
            tenant_id="personal",
            user_id="owner_alice",
            approval_id=rec.id,
            timeout_seconds=0.1,
            poll_interval_seconds=2.5,
        )
    )
    assert result.status == "pending"
    assert store.mark_expired_calls == 0


def test_inbox_rejects_legacy_decisions_and_requester_without_consuming_request() -> None:
    client, service, _ = _make_app()
    service.inbox_url = "https://example.org/inbox/"
    created = client.post("/approvals", headers=OWNER_HEADERS, json={
        "item_name": "demo", "requester": "test", "target": "example.org", "mode": "browser",
    }).json()
    url = f"/approvals/{created['id']}/decide"
    items = client.get("/approvals", headers=MOBILE_HEADERS).json()["items"]
    assert items[0]["allow_10m"] is False
    assert client.post(url, data={"token": "old", "decision": "approved_10m"}).status_code == 403
    assert client.post(url, headers=OWNER_HEADERS, json={"decision": "approved_once"}).status_code == 403
    assert client.post(url, headers=MOBILE_HEADERS, json={"decision": "approved_10m"}).status_code == 403
    result = client.post(url, headers=MOBILE_HEADERS, json={"decision": "approved_once"})
    assert result.status_code == 200 and result.json()["grant_expires_at"] is None


def test_broker_reuses_a_grant_only_while_the_real_relay_confirms_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "tools" / "bw-broker"))
    from bw_broker.broker import _authorize_action
    from bw_broker.cache import ApprovalPermissionCache
    from bw_broker.policy import BrokerPolicy, ItemRule
    from bw_broker.relay import ApprovalRelayClient, RelayError

    http, service, clk = _make_app(clock=MutableClock(datetime.now(timezone.utc)))
    created: list[str] = []
    decision = "approved_10m"

    class InProcessRelay(ApprovalRelayClient):
        def _request_json(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
            resp = http.request(method, path, json=kwargs.get("body"), headers=OWNER_HEADERS)
            if resp.status_code >= 400:
                raise RelayError(f"HTTP {resp.status_code}", http_status=resp.status_code)
            return resp.json()

        def wait_for_approval(self, approval_id: str, **kwargs: Any) -> dict[str, Any]:
            created.append(approval_id)
            http.post(
                f"/approvals/{approval_id}/decide",
                json={"decision": decision, "channel": "api"},
                headers=MOBILE_HEADERS,
            )
            return super().wait_for_approval(approval_id, **kwargs)

    relay = InProcessRelay(base_url="https://knowgate.example.com", bearer_token="unused")
    cache = ApprovalPermissionCache(tmp_path / "cache.json")

    def authorize(item: str = "deploy  bot", target: str = "staging  api") -> str:
        return _authorize_action(
            policy=BrokerPolicy(requester="test  agent", items={"auto-bot": ItemRule(policy="auto")}),
            cache=cache,
            relay=relay,
            item_name=item,
            target=target,
            mode="cli",
            reason="",
            now_fn=clk,
        )

    assert authorize() == "approved_10m"
    assert authorize() == "cached_10m"
    assert len(created) == 1

    # A grant the relay never issued, or issued for something else, leads to a new approval.
    decision = "approved_once"
    for approval_id in (str(uuid4()), "not-a-uuid", created[0]):
        cache.record_grant(
            approval_id=approval_id,
            mode="cli",
            item_name="other bot",
            target="staging api",
            expires_at=clk() + timedelta(minutes=9),
            now=clk(),
        )
        assert authorize("other bot", "staging api") == "approved_once"
    assert len(created) == 4

    clk.advance(601)
    assert authorize() == "approved_once"
    assert authorize("auto-bot") == "auto"
