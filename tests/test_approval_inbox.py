import hashlib
import json
import secrets
import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock

import cbor2
import httpx
import pytest
import requests
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
from test_live_pg_hardening import ADMIN_URL, live  # noqa: F401

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.approvals import ApprovalRelayService, ExpoPushNotifier, PostgresApprovalStore
from knowgate.approvals.browser_push import (
    BrowserPush,
    InboxStore,
    encode,
    notify,
    subscription,
)
from knowgate.approvals.inbox import configure_inbox
from knowgate.approvals.models import ApprovalCreateRequest, NotificationResult
from knowgate.auth.web import BROWSER_SESSION_COOKIE
from knowgate.config import Settings

ORIGIN = "https://example.org"


def device():
    point = (
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    )
    return {
        "endpoint": "https://web.push.apple.com/" + secrets.token_urlsafe(),
        "keys": {"auth": encode(secrets.token_bytes(16)), "p256dh": encode(point)},
    }


@pytest.mark.parametrize(
    "url",
    [
        "http://web.push.apple.com/path",
        "https://127.0.0.1/push",
        "https://web.push.apple.com@localhost/private",
        "https://fcm.googleapis.com/untrusted",
        "https://web.push.apple.com/aaaaaaaaaaaaaaaa?redirect=1",
    ],
)
def test_destination(url):
    with pytest.raises(ValueError):
        subscription(dict(device(), endpoint=url))


@pytest.mark.parametrize(
    "codes,expected",
    [([], 1), ([201], 0), ([201, 410], 0), ([503, 410], 1), ([302], 1), ([0], 1)],
)
def test_delivery(monkeypatch, codes, expected):
    cipher = Fernet(Fernet.generate_key())
    rows = [
        {"digest": str(i), "payload": cipher.encrypt(json.dumps(device()).encode())}
        for i in codes
    ]
    from unittest.mock import MagicMock

    db = MagicMock(owner=("tenant", "owner"), cipher=cipher)
    db.devices.return_value = rows
    sent = []

    def send(self, request, **kwargs):
        sent.append((request, kwargs))
        response = requests.Response()
        response.status_code = codes[len(sent) - 1]
        response._content = b""
        if not response.status_code:
            raise requests.Timeout()
        return response

    monkeypatch.setattr(requests.Session, "send", send)
    push = BrowserPush(
        db,
        Settings(
            approval_vapid_private=encode(secrets.token_bytes(32)),
            approval_vapid_subject="mailto:test@example.org",
        ),
    )
    record = SimpleNamespace(
        tenant_id="tenant",
        user_id="owner",
        expires_at=datetime.now(UTC) + timedelta(seconds=60),
    )
    mail = Mock(channel="resend_email")
    expo = Mock(channel="expo_push")
    expo.send_approval_request.return_value = NotificationResult("expo_push", True)
    notify(record, push, [mail, expo], [], ORIGIN + "/inbox/")
    expo.send_approval_request.assert_called_once()
    assert len(sent) == len(codes)
    assert mail.send_inbox.call_count == expected
    for req, kw in sent:
        assert kw["allow_redirects"] is False and kw["timeout"] == 3
        assert req.headers["Authorization"].startswith("vapid ")
        assert req.headers["Content-Encoding"] == "aes128gcm"
        assert 0 < int(req.headers["TTL"]) <= 60
    assert db.cursor.call_count == codes.count(410)
    record.user_id = "other"
    assert not push.send(record)


def test_fallback():
    mail = Mock(channel="resend_email")
    expo = Mock(channel="expo_push")
    expo.send_approval_request.return_value = NotificationResult("expo_push", True)
    notify(None, None, [mail, expo], [], ORIGIN)
    mail.send_inbox.assert_called_once_with(ORIGIN)
    mail.reset_mock()
    expo.send_approval_request.side_effect = RuntimeError()
    notify(None, None, [mail, expo], [], ORIGIN)
    mail.send_inbox.assert_called_once_with(ORIGIN)


class Authenticator:
    def __init__(self):
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.raw = secrets.token_bytes(32)

    def proof(self, challenge, enroll=False, flags=5):
        client = json.dumps(
            {
                "type": "webauthn.create" if enroll else "webauthn.get",
                "challenge": challenge,
                "origin": ORIGIN,
            }
        ).encode()
        rp = hashlib.sha256(b"example.org").digest()
        auth = rp + bytes([flags | (64 if enroll else 0)]) + bytes(4)
        response = {"clientDataJSON": encode(client)}
        if enroll:
            pub = self.private.public_key().public_numbers()
            cose = cbor2.dumps(
                {
                    1: 2,
                    3: -7,
                    -1: 1,
                    -2: pub.x.to_bytes(32, "big"),
                    -3: pub.y.to_bytes(32, "big"),
                }
            )
            auth += bytes(16) + len(self.raw).to_bytes(2, "big") + self.raw + cose
            response["attestationObject"] = encode(
                cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth})
            )
        else:
            response["authenticatorData"] = encode(auth)
            response["signature"] = encode(
                self.private.sign(
                    auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256())
                )
            )
        return {
            "challenge": challenge,
            "proof": {
                "type": "public-key",
                "id": encode(self.raw),
                "rawId": encode(self.raw),
                "response": response,
            },
        }


@pytest.mark.skipif(not ADMIN_URL, reason="Isolated PG16 required")
def test_inbox(live):  # noqa: F811
    from test_live_pg_hardening import _admin, _apply_all_twice

    with _admin(live.supa_db) as c:
        c.execute("SET search_path = public,extensions")
        _apply_all_twice(c)
    owner = SimpleNamespace(email="owner@example.org", tenant_id="one")
    auth = SimpleNamespace(
        resolve_browser_session=lambda raw: owner if raw == "synthetic" else None
    )
    cfg = Settings(
        knowgate_auth_email_enabled=True,
        knowgate_public_base_url=ORIGIN,
        approval_inbox_enabled=True,
        approval_owner_user="u",
        approval_owner_email=owner.email,
        approval_owner_tenant="one",
        approval_enrollment=True,
        approval_vapid_private=encode(secrets.token_bytes(32)),
        approval_vapid_subject="mailto:test@example.org",
    )
    key = Authenticator()
    with PostgresKnowledgeRepository(
        live.app_url(live.supa_db), pool_max_size=4
    ) as repo:
        store = PostgresApprovalStore(repo)
        relay = ApprovalRelayService(
            store=store,
            notifiers=[],
            public_base_url=ORIGIN,
            token_pepper=secrets.token_urlsafe(),
        )

        def setup():
            app = FastAPI()
            configure_inbox(app, cfg, relay, auth, {})
            client = TestClient(app, base_url=ORIGIN)
            client.cookies.set(BROWSER_SESSION_COOKIE, "synthetic")
            client.headers.update({"Origin": ORIGIN, "X-KnowGate-Browser": "1"})
            return client

        client = setup()

        def call(action, **extra):
            return client.post("/inbox/action", json={"action": action, **extra})

        def signed(action, flags=5):
            challenge = call(action).json()["challenge"]
            return key.proof(challenge, action["kind"] == "enroll", flags)

        enroll = {"kind": "enroll"}
        unlock = {"kind": "open"}
        assert call(unlock).status_code == 403
        assert (
            client.post(
                "/inbox/action",
                headers={"Origin": "https://other.example.org"},
                json={"action": enroll},
            ).status_code
            == 403
        )
        cfg.approval_passkey_pin = call(enroll, **signed(enroll)).json()["fingerprint"]
        cfg.approval_enrollment = False
        client = setup()
        assert client.get("/inbox/").headers["cache-control"] == "no-store"
        assert call(enroll).status_code == 403
        assert call(unlock, **signed(unlock, 1)).status_code == 403
        assert call({"kind": "list"}).status_code == 403
        proof = signed(unlock)
        view = call(unlock, **proof).json()["view"]
        assert call(unlock, **proof).status_code == 403
        req = ApprovalCreateRequest(
            mode="browser",
            item_name="private",
            requester="test",
            target="https://example.org/private",
        )
        record, _ = relay.create_approval(tenant_id="one", user_id="u", req=req)
        listed = call({"kind": "list"}, view=view)
        assert (
            listed.json()["items"][0]["target"] == "example.org"
            and "private" not in listed.text
        )
        allow = {"kind": "approved_once", "id": str(record.id)}
        deny = dict(allow, kind="denied")
        assert call(allow, **signed(deny)).status_code == 403
        from concurrent.futures import ThreadPoolExecutor

        proofs = [signed(allow), signed(allow)]
        with ThreadPoolExecutor(max_workers=2) as pool:
            assert sorted(
                pool.map(lambda proof: call(allow, **proof).status_code, proofs)
            ) == [200, 409]
        expired, _ = relay.create_approval(tenant_id="one", user_id="u", req=req)
        expired_action = dict(allow, id=str(expired.id))
        signed_action = signed(expired_action)
        with _admin(live.supa_db) as lock, ThreadPoolExecutor(max_workers=1) as pool:
            lock.execute(
                "UPDATE approval_requests SET expires_at=clock_timestamp()+interval '2 seconds' WHERE id=%s",
                (expired.id,),
            )
            with lock.transaction():
                lock.execute("SELECT id FROM approval_requests WHERE id=%s FOR UPDATE", (expired.id,))
                result = pool.submit(call, expired_action, **signed_action)
                deadline = time.monotonic() + 5
                while not lock.execute(
                    "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE pg_backend_pid() "
                    "= ANY(pg_blocking_pids(pid))) AS blocked"
                ).fetchone()["blocked"]:
                    assert time.monotonic() < deadline
                    time.sleep(0.02)
                remaining = lock.execute(
                    "SELECT expires_at-clock_timestamp() AS ttl FROM approval_requests WHERE id=%s",
                    (expired.id,),
                ).fetchone()["ttl"].total_seconds()
                assert remaining > 0
                time.sleep(remaining + 0.05)
            assert result.result(timeout=5).status_code == 410
        saved = store.get_for_owner(tenant_id="one", user_id="u", approval_id=expired.id)
        assert saved.status == "expired" and saved.decided_at is None
        assert saved.decision_scope is None and saved.grant_expires_at is None
        assert call(deny, **signed(deny)).status_code == 409
        sub = {"kind": "subscribe", "device": device()}
        assert call(sub, **signed(sub)).status_code == 200
        db = relay.browser_push.db
        assert len(db.devices()) == 1 and "apple.com" not in db.devices()[0]["payload"]
        for tenant, user in [("two", "u"), ("one", "other")]:
            assert InboxStore(store, tenant, user, relay._pepper).devices() == []
        remove = dict(sub, kind="remove")
        assert call(remove, **signed(remove)).status_code == 200
        assert not db.devices()
        owner.email = "other@example.org"
        assert call({"kind": "list"}, view=view).status_code == 403

        # Expo acceptance never replaces browser delivery. Rebind after rotation.
        deliveries = []
        tickets = [{"status": "ok"}]

        def provider(request):
            deliveries.append(json.loads(request.content))
            return httpx.Response(200, json={"data": tickets})

        mail = Mock(channel="resend_email")
        relay.notifiers = [mail, ExpoPushNotifier(enabled=True, transport=httpx.MockTransport(provider))]
        principal = {"tenant_id": "one", "user_id": "u"}

        def register_phone(name):
            return store.register_device(
                **principal, platform="ios", expo_push_token=f"ExpoPushToken[{name}_synthetic_12345]",
                device_name=name, enabled=True,
            )

        def request():
            mail.reset_mock()
            relay.create_approval(**principal, req=req)
            mail.send_inbox.assert_called_once_with(ORIGIN + "/inbox/")

        cfg.approval_mobile_sha256 = SecretStr(secrets.token_hex(32))
        setup()
        register_phone("old")
        request()
        assert len(deliveries) == 1
        cfg.approval_mobile_sha256 = SecretStr(secrets.token_hex(32))
        setup()
        request()
        assert len(deliveries) == 1
        phone = register_phone("new")
        register_phone("new")
        tickets[:] = [{"status": "error", "details": {"error": "DeviceNotRegistered"}}]
        request()
        assert [m["to"] for m in deliveries[-1]] == [phone.expo_push_token]
        assert not store.list_devices(**principal, enabled_only=True)
        register_phone("new")
        register_phone("second")
        tickets.append({"status": "ok"})
        request()
        assert len(deliveries[-1]) == 2
        remaining = store.list_devices(**principal, enabled_only=True)
        assert [d.expo_push_token for d in remaining] == [deliveries[-1][1]["to"]]
        cfg.approval_mobile_sha256 = SecretStr("")
        setup()
        request()
        assert len(deliveries) == 3


@pytest.mark.skipif(not ADMIN_URL, reason="Isolated PG16 required")
def test_email_decision_uses_db_clock(live):  # noqa: F811
    from test_live_pg_hardening import _admin, _apply_all_twice

    from knowgate.approvals.store import ApprovalExpiredError

    with _admin(live.supa_db) as c:
        c.execute("SET search_path = public,extensions")
        _apply_all_twice(c)
    with PostgresKnowledgeRepository(live.app_url(live.supa_db)) as repo:
        store = PostgresApprovalStore(repo)
        for ttl in (0, 60):
            token_hash = secrets.token_hex(32)
            record = store.create_request(
                tenant_id="one", user_id="u", item_name="test", requester="test",
                target="example.org", mode="browser", reason="", ttl_seconds=ttl,
                action_token_hash=token_hash,
            )
            args = dict(approval_id=record.id, action_token_hash=token_hash, decision="approved_10m")
            if ttl:
                result = store.decide_by_action_token(**args, now=record.expires_at)
                assert result.grant_expires_at == result.decided_at + timedelta(minutes=10)
            else:
                with pytest.raises(ApprovalExpiredError):
                    store.decide_by_action_token(**args, now=record.created_at - timedelta(days=1))
                saved = store.get_for_owner(tenant_id="one", user_id="u", approval_id=record.id)
                assert saved.status == "expired" and saved.grant_expires_at is None
