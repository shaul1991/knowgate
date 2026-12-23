import hashlib
import json
import secrets
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock

import cbor2
import pytest
import requests
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi import FastAPI
from fastapi.testclient import TestClient
from test_live_pg_hardening import ADMIN_URL, live  # noqa: F401

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.approvals import ApprovalRelayService, PostgresApprovalStore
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
    notify(record, push, [mail], [], ORIGIN + "/inbox/")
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
    mail.send_inbox.assert_not_called()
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
        old_clock = relay._clock
        relay._clock = lambda: expired.expires_at + timedelta(seconds=1)
        assert call(expired_action, **signed(expired_action)).status_code == 410
        relay._clock = old_clock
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
