import hashlib
import json
import re
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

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
from webauthn import verify_registration_response
from webauthn.helpers import base64url_to_bytes

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.approvals import (
    ApprovalRelayService,
    ExpoPushNotifier,
    PostgresApprovalStore,
)
from knowgate.approvals.browser_push import (
    BrowserPush,
    InboxStore,
    digest,
    encode,
    notify,
    subscription,
)
from knowgate.approvals.inbox import configure_inbox
from knowgate.approvals.inbox_login import (
    ABSOLUTE,
    IDLE,
    PENDING,
    SESSION,
    InboxLogin,
)
from knowgate.approvals.models import ApprovalCreateRequest, NotificationResult
from knowgate.approvals.notifiers import ResendEmailNotifier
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

    def proof(self, challenge, enroll=False, flags=5, origin=ORIGIN):
        client = json.dumps(
            {
                "type": "webauthn.create" if enroll else "webauthn.get",
                "challenge": challenge,
                "origin": origin,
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
    messages = []

    def resend(request):
        messages.append(json.loads(request.content))
        return httpx.Response(200, json={})

    mail = ResendEmailNotifier(
        api_key="synthetic",
        from_email="test@example.org",
        to_email=owner.email,
        public_base_url=ORIGIN,
        transport=httpx.MockTransport(resend),
    )
    cfg = Settings(
        knowgate_auth_email_enabled=False,
        approval_to_email=owner.email,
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
            notifiers=[mail],
            public_base_url=ORIGIN,
            token_pepper=secrets.token_urlsafe(),
        )

        def setup():
            app = FastAPI()
            configure_inbox(app, cfg, relay, {})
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
        status = {"kind": "status"}
        send = {"kind": "request_code", "email": owner.email}
        assert call(status).status_code == 403
        assert call(dict(send, email="other@example.org")).status_code == 202
        assert not messages
        for headers in (
            {"Origin": "https://other.example.org"},
            {"Authorization": "Bearer test"},
            {"X-KnowGate-Browser": ""},
            {"Sec-Fetch-Site": "cross-site"},
        ):
            assert (
                client.post(
                    "/inbox/action", headers=headers, json={"action": send}
                ).status_code
                == 403
            )
        assert not messages

        def login():
            reply = call(send)
            assert reply.status_code == 202
            assert messages[-1]["to"] == [owner.email]
            code = re.search(r"[0-9]{8}", messages[-1]["text"])[0]
            assert code not in reply.text and owner.email not in reply.text
            assert call(send).status_code == 202
            nonce = client.cookies[PENDING]
            verify = {"kind": "verify_code", "code": code}
            other = setup()
            assert (
                other.post("/inbox/action", json={"action": verify}).status_code == 403
            )

            def attempt(_):
                browser = setup()
                browser.cookies.set(PENDING, nonce, domain="example.org", path="/")
                return browser.post("/inbox/action", json={"action": verify})

            with ThreadPoolExecutor(max_workers=2) as pool:
                responses = list(pool.map(attempt, range(2)))
            assert sorted(r.status_code for r in responses) == [200, 403]
            success = next(r for r in responses if r.status_code == 200)
            assert all(
                v in success.headers["set-cookie"]
                for v in ("Secure", "HttpOnly", "SameSite=strict")
            )
            assert code not in success.text and "token" not in success.text
            assert call(verify).status_code == 403
            client.cookies.set(
                SESSION, success.cookies[SESSION], domain="example.org", path="/"
            )
            assert call(status).status_code == 200

        login()
        assert call(unlock).status_code == 403
        assert call({"kind": "list"}).status_code == 403
        assert call({"kind": "subscribe", "device": device()}).status_code == 403
        req = ApprovalCreateRequest(
            mode="browser", item_name="test", requester="test", target="example.org"
        )

        def legacy():
            record, _ = relay.create_approval(tenant_id="one", user_id="u", req=req)
            url = re.search(
                r"https://example.org/approvals/[^\s]+", messages[-1]["text"]
            )[0]
            return {
                "approval_id": record.id,
                "raw_token": parse_qs(urlsplit(url).query)["token"][0],
                "decision": "approved_once",
            }

        assert relay.decide_by_token(**legacy()).status == "approved_once"
        recheck = {"kind": "recheck"}
        assert call(status).json()["registration"] == "enroll"
        assert call(recheck).status_code == 403
        with ThreadPoolExecutor(max_workers=2) as pool:
            starts = list(pool.map(lambda _: call(enroll), range(2)))
        assert sorted(r.status_code for r in starts) == [200, 403]
        creation = key.proof(
            next(r for r in starts if r.is_success).json()["challenge"], True
        )
        with ThreadPoolExecutor(max_workers=2) as pool:
            created = list(pool.map(lambda _: call(enroll, **creation), range(2)))
        assert sorted(r.status_code for r in created) == [200, 403]
        fingerprint = next(r for r in created if r.is_success).json()["fingerprint"]
        assert call(status).json() == {"enroll": True, "registration": "recheck"}
        assert call(enroll).status_code == 403
        assert call(enroll, **creation).status_code == 403
        assert call(recheck, **signed(recheck, 1)).status_code == 403
        options = call(recheck).json()
        assert options["userVerification"] == "required"
        assert "fingerprint" not in options and len(options["allowCredentials"]) == 1
        cross = key.proof(options["challenge"], origin="https://other.example.org")
        assert call(recheck, **cross).status_code == 403
        assert call(recheck, **key.proof(options["challenge"])).status_code == 403
        impostor = Authenticator()
        impostor.raw = key.raw
        assert (
            call(
                recheck, **impostor.proof(call(recheck).json()["challenge"])
            ).status_code
            == 403
        )
        proof = signed(recheck)
        assert call(dict(recheck, purpose="open"), **proof).status_code == 403
        assert call(recheck, **proof).status_code == 403
        db = relay.browser_push.db
        proof = signed(recheck)
        with db.cursor() as cur:
            cur.execute(
                "UPDATE approval_inbox SET expires_at=clock_timestamp() WHERE digest=%s",
                (digest(proof["challenge"]),),
            )
        assert call(recheck, **proof).status_code == 403
        proof = signed(recheck)
        other = setup()
        second_cookie = secrets.token_urlsafe()
        second_login = InboxLogin(db, mail, relay, ORIGIN, owner.email, "")
        db.put(
            "view",
            second_login._session_key(second_cookie),
            {"created": time.time()},
            300,
        )
        other.cookies.set(SESSION, second_cookie, domain="example.org", path="/")
        assert (
            other.post("/inbox/action", json={"action": recheck, **proof}).status_code
            == 403
        )
        assert call(recheck, **proof).status_code == 403
        proof = signed(recheck)
        with db.cursor() as cur:
            cur.execute("""INSERT INTO approval_inbox
                SELECT tenant_id,user_id,kind,'extra',payload,expires_at
                FROM approval_inbox WHERE kind='credential'""")
        assert call(status).json()["registration"] == "blocked"
        assert call(recheck, **proof).status_code == call(enroll).status_code == 403
        with db.cursor() as cur:
            cur.execute(
                "DELETE FROM approval_inbox WHERE kind='credential' AND digest='extra'"
            )
        assert call(recheck, **proof).status_code == 403
        proof = signed(recheck)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: call(recheck, **proof), range(2)))
        assert sorted(r.status_code for r in results) == [200, 403]
        assert next(r for r in results if r.is_success).json() == {
            "fingerprint": fingerprint
        }
        assert call(recheck, **proof).status_code == 403
        assert call(unlock).status_code == call({"kind": "list"}).status_code == 403
        cfg.approval_passkey_pin = fingerprint
        assert relay.decide_by_token(**legacy()).status == "approved_once"
        outstanding = legacy()
        cfg.approval_enrollment = False
        pinned = cfg.approval_passkey_pin
        cfg.approval_passkey_pin = "0" * 64
        with pytest.raises(RuntimeError, match="Pinned"):
            setup()
        cfg.approval_passkey_pin = pinned
        previous = client.cookies[SESSION]
        client = setup()
        with pytest.raises(PermissionError):
            relay.decide_by_token(**outstanding)
        client.cookies.set(SESSION, previous, domain="example.org", path="/")
        assert call(status).status_code == 403
        login()
        assert client.get("/inbox/").headers["cache-control"] == "no-store"
        assert call(enroll).status_code == 403
        assert call(recheck).status_code == 403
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
                lock.execute(
                    "SELECT id FROM approval_requests WHERE id=%s FOR UPDATE",
                    (expired.id,),
                )
                result = pool.submit(call, expired_action, **signed_action)
                deadline = time.monotonic() + 5
                while not lock.execute(
                    "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE pg_backend_pid() "
                    "= ANY(pg_blocking_pids(pid))) AS blocked"
                ).fetchone()["blocked"]:
                    assert time.monotonic() < deadline
                    time.sleep(0.02)
                remaining = (
                    lock.execute(
                        "SELECT expires_at-clock_timestamp() AS ttl FROM approval_requests WHERE id=%s",
                        (expired.id,),
                    )
                    .fetchone()["ttl"]
                    .total_seconds()
                )
                assert remaining > 0
                time.sleep(remaining + 0.05)
            assert result.result(timeout=5).status_code == 410
        saved = store.get_for_owner(
            tenant_id="one", user_id="u", approval_id=expired.id
        )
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
        old_session = client.cookies[SESSION]
        assert call({"kind": "logout"}).status_code == 200
        client.cookies.set(SESSION, old_session, domain="example.org", path="/")
        assert call({"kind": "list"}, view=view).status_code == 403

        # Expo acceptance never replaces browser delivery. Rebind after rotation.
        deliveries = []
        tickets = [{"status": "ok"}]

        def provider(request):
            deliveries.append(json.loads(request.content))
            return httpx.Response(200, json={"data": tickets})

        relay.notifiers = [
            mail,
            ExpoPushNotifier(enabled=True, transport=httpx.MockTransport(provider)),
        ]
        principal = {"tenant_id": "one", "user_id": "u"}

        def register_phone(name):
            return store.register_device(
                **principal,
                platform="ios",
                expo_push_token=f"ExpoPushToken[{name}_synthetic_12345]",
                device_name=name,
                enabled=True,
            )

        def request():
            messages.clear()
            relay.create_approval(**principal, req=req)
            assert len(messages) == 1 and messages[0]["text"].endswith(
                ORIGIN + "/inbox/"
            )
            assert "token=" not in messages[0]["html"]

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
                tenant_id="one",
                user_id="u",
                item_name="test",
                requester="test",
                target="example.org",
                mode="browser",
                reason="",
                ttl_seconds=ttl,
                action_token_hash=token_hash,
            )
            args = {
                "approval_id": record.id,
                "action_token_hash": token_hash,
                "decision": "approved_10m",
            }
            if ttl:
                result = store.decide_by_action_token(**args, now=record.expires_at)
                assert result.grant_expires_at == result.decided_at + timedelta(
                    minutes=10
                )
            else:
                with pytest.raises(ApprovalExpiredError):
                    store.decide_by_action_token(
                        **args, now=record.created_at - timedelta(days=1)
                    )
                saved = store.get_for_owner(
                    tenant_id="one", user_id="u", approval_id=record.id
                )
                assert saved.status == "expired" and saved.grant_expires_at is None


@pytest.mark.skipif(not ADMIN_URL, reason="Isolated PG16 required")
def test_private_login_limits_and_isolation(live, caplog):  # noqa: F811
    from test_live_pg_hardening import _admin, _apply_all_twice

    from knowgate.api.app import create_app

    with _admin(live.supa_db) as c:
        c.execute("SET search_path = public,extensions")
        _apply_all_twice(c)

    email = "only@example.org"
    codes = []
    provider_status = 200
    events = []

    def provider(request):
        events.append("provider")
        data = json.loads(request.content)
        assert data["to"] == [email]
        codes.append(re.search(r"[0-9]{8}", data["text"])[0])
        return httpx.Response(provider_status)

    mail = ResendEmailNotifier(
        api_key="synthetic",
        from_email="test@example.org",
        to_email=email,
        public_base_url=ORIGIN,
        transport=httpx.MockTransport(provider),
    )
    cfg = Settings(
        _env_file=None,
        knowgate_auth_mode="token",
        knowgate_auto_seed=False,
        knowgate_api_tokens=json.dumps(
            {
                secrets.token_urlsafe(32): {
                    "user_id": "owner",
                    "roles": ["dev_general"],
                    "tenant_id": "private",
                }
            }
        ),
        approval_inbox_enabled=True,
        approval_enrollment=True,
        approval_owner_user="owner",
        approval_owner_tenant="private",
        approval_owner_email=email,
        approval_to_email=email,
    )
    with PostgresKnowledgeRepository(live.app_url(live.supa_db)) as repo:
        relay = ApprovalRelayService(
            store=PostgresApprovalStore(repo),
            notifiers=[mail],
            public_base_url=ORIGIN,
            token_pepper=secrets.token_urlsafe(),
        )
        app = create_app(cfg, approval_relay=relay)

        async def observe(scope, receive, send):
            async def capture(message):
                await send(message)
                if message["type"] == "http.response.body" and not message.get(
                    "more_body"
                ):
                    events.append("body")

            await app(scope, receive, capture)

        client = TestClient(
            observe,
            base_url=ORIGIN,
            headers={"Origin": ORIGIN, "X-KnowGate-Browser": "1"},
        )
        db = relay.browser_push.db

        def call(kind, **data):
            return client.post("/inbox/action", json={"action": {"kind": kind, **data}})

        def age(seconds):
            # Advance only this synthetic owner's encrypted attempt ledger.
            with db.cursor() as cur:
                cur.execute(
                    "SELECT payload FROM approval_inbox WHERE digest LIKE 'login:%' FOR UPDATE"
                )
                state = json.loads(db.cipher.decrypt(cur.fetchone()["payload"]))
                state["sent"] = [t - seconds for t in state["sent"]]
                for entry in state["codes"].values():
                    entry["expires"] -= seconds
                cur.execute(
                    "UPDATE approval_inbox SET payload=%s WHERE digest LIKE 'login:%%'",
                    (db.cipher.encrypt(json.dumps(state).encode()).decode(),),
                )

        def request(address):
            events.clear()
            return call("request_code", email=address)

        def shape(response):
            return (
                response.status_code,
                response.content,
                hashlib.sha256(response.headers["set-cookie"].encode()).digest(),
            )

        unknown = request("other@example.org")
        assert events == ["body"] and not codes
        accepted = request(email)
        assert events == ["body", "provider"]
        assert accepted.status_code == 202 and shape(accepted) == shape(unknown)
        assert shape(request(email)) == shape(unknown)
        assert events == ["body"] and len(codes) == 1
        wrong = "00000000" if codes[-1] != "00000000" else "11111111"
        for _ in range(5):
            assert call("verify_code", code=wrong).status_code == 403
        assert call("verify_code", code=codes[-1]).status_code == 403
        age(61)
        assert call("request_code", email=email).status_code == 202
        age(301)
        assert call("verify_code", code=codes[-1]).status_code == 403
        provider_status = 500
        assert shape(request(email)) == shape(unknown)
        assert events == ["body", "provider"]
        assert call("verify_code", code=codes[-1]).status_code == 403
        provider_status = 200
        for _ in range(2):
            age(61)
            assert call("request_code", email=email).status_code == 202
        age(61)
        assert call("request_code", email=email).status_code == 202
        assert len(codes) == 5
        assert shape(request("other@example.org")) == shape(unknown)
        assert shape(request(email)) == shape(unknown)
        for address in ("other@example.org", email):
            limited = request(address)
            assert limited.status_code == 429 and "set-cookie" not in limited.headers
        assert len(codes) == 5
        assert client.get("/inbox/").status_code == 200
        assert call("verify_code", code=codes[-1]).status_code == 200
        assert call("status").status_code == 200
        client.headers["Origin"] = "https://other.example.org"
        assert call("status").status_code == 403
        client.headers["Origin"] = ORIGIN
        for changed in (
            {"approval_owner_user": "another"},
            {"approval_owner_tenant": "another"},
        ):
            other = TestClient(
                create_app(cfg.model_copy(update=changed), approval_relay=relay),
                base_url=ORIGIN,
                headers={"Origin": ORIGIN, "X-KnowGate-Browser": "1"},
            )
            other.cookies.set(
                SESSION, client.cookies[SESSION], domain="example.org", path="/"
            )
            assert (
                other.post(
                    "/inbox/action", json={"action": {"kind": "status"}}
                ).status_code
                == 403
            )
        assert client.get("/login").status_code == 404
        assert client.post("/auth/login/verify", json={}).status_code == 404
        assert client.get("/approvals").status_code == 401
        assert client.get("/approvals/requester").status_code == 401
        client.headers.pop("Origin")
        assert (
            client.post(
                "/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
            ).status_code
            == 401
        )
        client.headers["Origin"] = ORIGIN
        assert app.state.auth_service is None and app.state.mcp_oauth_service is None
        assert all(code not in caplog.text for code in codes)
        assert client.cookies[SESSION] not in caplog.text
        with db.cursor() as cur:
            cur.execute(
                "UPDATE approval_inbox SET expires_at=clock_timestamp() WHERE kind='view'"
            )
        assert call("status").status_code == 403
        cfg.approval_owner_email = "different@example.org"
        with pytest.raises(RuntimeError, match="Invalid approval inbox"):
            create_app(cfg, approval_relay=relay)


@pytest.mark.skipif(not ADMIN_URL, reason="Isolated PG16 required")
def test_login_stays_on_device(live):  # noqa: F811
    from test_live_pg_hardening import _admin, _apply_all_twice

    with _admin(live.supa_db) as c:
        c.execute("SET search_path = public,extensions")
        _apply_all_twice(c)
    codes = []

    def provider(request):
        text = json.loads(request.content)["text"]
        codes.append(re.search(r"[0-9]{8}", text)[0])
        return httpx.Response(200)

    def config(user="keep", **changed):
        values = {
            "approval_inbox_enabled": True,
            "approval_owner_tenant": "keep",
            "approval_owner_user": user,
            "approval_owner_email": "keep@example.org",
            "approval_to_email": "keep@example.org",
            "approval_enrollment": False,
            "approval_passkey_pin": pin,
        } | changed
        return Settings(_env_file=None, knowgate_auth_mode="token", **values)

    with PostgresKnowledgeRepository(live.app_url(live.supa_db)) as repo:
        pepper = secrets.token_urlsafe()
        store = PostgresApprovalStore(repo)
        seed = Authenticator().proof(encode(secrets.token_bytes(32)), enroll=True)
        verified = verify_registration_response(
            credential=seed["proof"],
            expected_challenge=base64url_to_bytes(seed["challenge"]),
            expected_rp_id="example.org",
            expected_origin=ORIGIN,
        )
        public = {
            "id": encode(verified.credential_id),
            "key": encode(verified.credential_public_key),
        }
        pin = digest(public)
        for user in ("keep", "neighbour"):
            assert InboxStore(store, "keep", user, pepper).register_first(public)
        db = InboxStore(store, "keep", "keep", pepper)

        def serve(cfg):
            mail = ResendEmailNotifier(
                api_key="synthetic",
                from_email="test@example.org",
                to_email=cfg.approval_to_email,
                public_base_url=ORIGIN,
                transport=httpx.MockTransport(provider),
            )
            relay = ApprovalRelayService(
                store=store,
                notifiers=[mail],
                public_base_url=ORIGIN,
                token_pepper=pepper,
            )
            app = FastAPI()
            configure_inbox(app, cfg, relay, {})
            return app

        def browser(app, cookie=None):
            client = TestClient(
                app,
                base_url=ORIGIN,
                headers={"Origin": ORIGIN, "X-KnowGate-Browser": "1"},
            )
            if cookie:
                client.cookies.set(SESSION, cookie, domain="example.org", path="/")
            return client

        def call(client, kind, **data):
            return client.post("/inbox/action", json={"action": {"kind": kind, **data}})

        def login(client, email="keep@example.org"):
            # Each synthetic sign-in starts with unused quotas.
            for user in ("keep", "neighbour"):
                with InboxStore(store, "keep", user, pepper).cursor() as cur:
                    cur.execute(
                        "DELETE FROM approval_inbox WHERE digest ~ '^(login|requests):'"
                    )
            assert call(client, "request_code", email=email).status_code == 202
            reply = call(client, "verify_code", code=codes[-1])
            assert reply.status_code == 200
            return client.cookies[SESSION], reply

        def alive(app, cookie):
            return call(browser(app, cookie), "status").status_code == 200

        def rows():
            with db.cursor() as cur:
                cur.execute(
                    """SELECT digest, payload,
                       extract(epoch FROM expires_at-clock_timestamp())::float8 AS ttl
                       FROM approval_inbox WHERE starts_with(digest,'session:')"""
                )
                return cur.fetchall()

        def travel(seconds):
            # Move the only login into the past instead of waiting.
            (row,) = rows()
            data = json.loads(db.cipher.decrypt(row["payload"]))
            data["created"] -= seconds
            with db.cursor() as cur:
                cur.execute(
                    """UPDATE approval_inbox SET payload=%s,
                       expires_at=expires_at-%s*interval '1 second' WHERE digest=%s""",
                    (
                        db.cipher.encrypt(json.dumps(data).encode()).decode(),
                        seconds,
                        row["digest"],
                    ),
                )

        app = serve(config())
        cookie, reply = login(browser(app))
        issued = next(
            v
            for v in reply.headers.get_list("set-cookie")
            if v.startswith(SESSION + "=")
        )
        for part in ("Secure", "HttpOnly", "SameSite=strict", "Path=/"):
            assert part in issued
        assert f"Max-Age={IDLE};" in issued and "Domain" not in issued
        (row,) = rows()
        assert cookie not in row["digest"]
        assert cookie not in db.cipher.decrypt(row["payload"]).decode()

        # Reopening the app, also after a server restart, keeps the login.
        app = serve(config())
        fresh = call(browser(app, cookie), "status")
        assert fresh.status_code == 200 and fresh.cookies[SESSION] == cookie

        # It never lists or decides without the passkey.
        signed_in = browser(app, cookie)
        record = store.create_request(
            tenant_id="keep",
            user_id="keep",
            item_name="t",
            requester="t",
            target="example.org",
            mode="browser",
            reason="",
            ttl_seconds=60,
            action_token_hash=secrets.token_hex(32),
        )
        assert call(signed_in, "list").status_code == 403
        for kind in ("approved_once", "denied"):
            action = {"kind": kind, "id": str(record.id)}
            challenge = call(signed_in, **action).json()["challenge"]
            forged = Authenticator()
            forged.raw = base64url_to_bytes(public["id"])
            for body in (
                {"action": action, "challenge": challenge, "proof": {}},
                {"action": action, **forged.proof(challenge)},
            ):
                reply = signed_in.post("/inbox/action", json=body)
                assert reply.status_code == 403
        saved = store.get_for_owner(
            tenant_id="keep", user_id="keep", approval_id=record.id
        )
        assert saved.status == "pending"

        # Use extends both sides to 30 days. Day 90 is final.
        for day in (29, 58, 87):
            travel(29 * 86400)
            renewed = call(browser(app, cookie), "status")
            left = min(IDLE, ABSOLUTE - day * 86400)
            age = int(re.search(r"Max-Age=(\d+)", renewed.headers["set-cookie"])[1])
            assert renewed.status_code == 200 and left - 60 < age <= left
            assert renewed.cookies[SESSION] == cookie
            for part in ("Secure", "HttpOnly", "SameSite=strict", "Path=/"):
                assert part in renewed.headers["set-cookie"]
            assert left - 60 < rows()[0]["ttl"] <= left
        travel(3 * 86400)
        assert not alive(app, cookie)
        # The deadline holds even if the stored expiry were later.
        with db.cursor() as cur:
            cur.execute(
                """UPDATE approval_inbox SET expires_at=now()+interval '1 day'
                   WHERE starts_with(digest,'session:')"""
            )
        assert not alive(app, cookie)
        db.get("view", rows()[0]["digest"], consume=True)

        # A refused first request must not use up the cookie's renewal.
        cookie, _ = login(browser(app))
        travel(86400)
        client = browser(app, cookie)
        assert call(client, "list").status_code == 403
        assert rows()[0]["ttl"] > IDLE - 60
        reply = call(client, "status")
        age = int(re.search(r"Max-Age=(\d+)", reply.headers["set-cookie"])[1])
        assert IDLE - 60 < age <= IDLE
        assert call(client, "logout").status_code == 200

        # A renewal running next to a logout never brings the login back.
        for _ in range(5):
            cookie, _ = login(browser(app))
            travel(86400)
            with ThreadPoolExecutor(max_workers=4) as pool:
                jobs = [pool.submit(alive, app, cookie) for _ in range(3)]
                done = pool.submit(call, browser(app, cookie), "logout")
                assert done.result().status_code == 200
                assert all(job.result() in (True, False) for job in jobs)
            assert not alive(app, cookie) and not rows()

        # Thirty unused days end it.
        cookie, _ = login(browser(app))
        travel(IDLE)
        assert not alive(app, cookie)

        # Signing in again replaces the value. The old one stays dead.
        client = browser(app)
        first, _ = login(client)
        second, _ = login(client)
        assert first != second
        assert not alive(app, first) and alive(app, second)

        # Logging out affects one device, or all of this owner's.
        neighbour_app = serve(config("neighbour"))
        neighbour, _ = login(browser(neighbour_app))
        assert not alive(app, neighbour) and not alive(neighbour_app, second)
        phone, _ = login(browser(app))
        assert call(client, "logout").status_code == 200
        assert not client.cookies.get(SESSION)
        assert not alive(app, second) and alive(app, phone)
        laptop, _ = login(browser(app))
        assert call(browser(app), "logout_all").status_code == 403
        assert call(browser(app, second), "logout_all").status_code == 403
        assert alive(app, phone) and alive(app, laptop)
        db.put("push", "synthetic", device(), 60)
        assert call(browser(app, laptop), "logout_all").status_code == 200
        assert len(db.devices()) == 1
        assert not alive(app, phone) and not alive(app, laptop)
        assert alive(neighbour_app, neighbour)

        # Losing the passkey refuses the login at once.
        cookie, _ = login(browser(app))
        with db.cursor() as cur:
            cur.execute(
                """UPDATE approval_inbox SET expires_at=expires_at-interval '9999 days'
                   WHERE kind='credential'"""
            )
        assert not alive(app, cookie)
        with db.cursor() as cur:
            cur.execute(
                """UPDATE approval_inbox SET expires_at=expires_at+interval '9999 days'
                   WHERE kind='credential'"""
            )

        # Another recipient or pin ends logins, and switching back does not revive them.
        for changed in (
            {
                "approval_owner_email": "new@example.org",
                "approval_to_email": "new@example.org",
            },
            {"approval_enrollment": True, "approval_passkey_pin": ""},
        ):
            cookie, _ = login(browser(app))
            other = serve(config(**changed))
            assert not alive(other, cookie)
            app = serve(config())
            assert not alive(app, cookie)
        assert alive(neighbour_app, neighbour)


def test_retry_binding_rejects_forgery_and_scope_changes():
    db = SimpleNamespace(owner=("tenant", "owner"))
    relay = ApprovalRelayService(
        store=Mock(),
        notifiers=[],
        public_base_url=ORIGIN,
        token_pepper=secrets.token_urlsafe(),
    )

    def login(origin=ORIGIN, email="owner@example.org", pin=""):
        return InboxLogin(db, Mock(), relay, origin, email, pin)

    nonce = login()._browser(None)
    assert login()._browser(nonce) == nonce
    forged = ("A" if nonce[0] != "A" else "B") + nonce[1:]
    assert login()._browser(forged) != forged
    for different in (
        login(origin="https://other.example.org"),
        login(email="other@example.org"),
        login(pin="a" * 64),
    ):
        assert different._browser(nonce) != nonce
