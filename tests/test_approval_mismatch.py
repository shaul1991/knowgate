"""A pepper or passkey pin that does not match closes approvals only, and still fails a deployment."""

import json
import secrets
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest
from fastapi.testclient import TestClient
from test_live_pg_hardening import ADMIN_URL, _admin, _apply_all_twice, live  # noqa: F401

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.api.app import create_app
from knowgate.approvals import ApprovalRelayService, PostgresApprovalStore
from knowgate.approvals.browser_push import InboxStore, digest
from knowgate.approvals.models import ApprovalCreateRequest
from knowgate.approvals.notifiers import ResendEmailNotifier
from knowgate.config import Settings
from knowgate.status.cf_access import VerifiedAccessIdentity

ORIGIN = "https://example.org"
EMAIL = "owner@example.org"
TOKEN = "synthetic-token-with-at-least-32-characters"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
TOOLS = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
LOOPBACK = ("127.0.0.1", 50000)


def settings(**changes):
    return Settings(
        _env_file=None,
        knowgate_auth_mode="token",
        knowgate_auto_seed=False,
        knowgate_api_tokens=json.dumps(
            {TOKEN: {"user_id": "owner", "roles": ["owner"], "tenant_id": "mismatch"}}
        ),
        knowgate_default_tenant="mismatch",
        knowgate_default_user="owner",
        knowgate_status_page_enabled=True,
        approval_inbox_enabled=True,
        approval_owner_user="owner",
        approval_owner_tenant="mismatch",
        approval_owner_email=EMAIL,
        approval_to_email=EMAIL,
        **changes,
    )


def build(cfg, relay):
    verifier = Mock()
    verifier.verify_token.return_value = (
        VerifiedAccessIdentity(email=EMAIL, subject="s", issuer="i"),
        {},
    )
    return create_app(cfg, approval_relay=relay, status_verifier=verifier)


@pytest.fixture
def stored(live):  # noqa: F811
    """A registered passkey, a logged-in browser and a pending request with an old email link."""
    with _admin(live.supa_db) as admin:
        admin.execute("SET search_path = public,extensions")
        _apply_all_twice(admin)
    with PostgresKnowledgeRepository(live.app_url(live.supa_db)) as repo:

        def relay(pepper):
            mail = ResendEmailNotifier(
                api_key="synthetic",
                from_email="test@example.org",
                to_email=EMAIL,
                public_base_url=ORIGIN,
                transport=httpx.MockTransport(lambda request: httpx.Response(500)),  # never reach the provider
            )
            mail.send_approval_request = Mock()
            return ApprovalRelayService(
                store=PostgresApprovalStore(repo), notifiers=[mail], public_base_url=ORIGIN, token_pepper=pepper
            )

        pepper = secrets.token_urlsafe(32)
        original = relay(pepper)
        db = InboxStore(original.store, "mismatch", "owner", pepper)
        with db.cursor() as cur:
            cur.execute("DELETE FROM public.approval_inbox")
        public = {"id": "AAAA", "key": "BBBB"}
        assert db.register_first(public)
        db.put("view", "session:earlier", {"created": 0}, 3600)
        record, _ = original.create_approval(
            tenant_id="mismatch",
            user_id="owner",
            req=ApprovalCreateRequest(mode="browser", item_name="x", requester="t", target="example.org"),
        )
        link = original.notifiers[0].send_approval_request.call_args.kwargs["action_url"]

        def rows():
            with db.cursor() as cur:
                cur.execute("SELECT * FROM public.approval_inbox ORDER BY kind, digest")
                return cur.fetchall()

        yield SimpleNamespace(
            relay=relay, pepper=pepper, pin=digest(public), rows=rows, record=record, link=link, original=original
        )


def health(app, client=LOOPBACK, **headers):
    return TestClient(app, client=client).get("/health", headers=headers)


@pytest.mark.skipif(not ADMIN_URL, reason="Isolated PG16 required")
@pytest.mark.parametrize(
    "case, changes, hint",
    [
        ("pepper", {}, "APPROVAL_TOKEN_PEPPER"),
        ("pepper", {"approval_enrollment": True, "approval_passkey_pin": ""}, "APPROVAL_TOKEN_PEPPER"),
        ("short pepper", {}, "APPROVAL_TOKEN_PEPPER"),
        ("pin", {"approval_passkey_pin": "0" * 64}, "APPROVAL_PASSKEY_PIN"),
        ("pin", {"approval_passkey_pin": "not-a-fingerprint"}, "APPROVAL_PASSKEY_PIN"),
        ("pin", {"approval_passkey_pin": ""}, "APPROVAL_PASSKEY_PIN"),
        ("pin", {"approval_enrollment": True}, "APPROVAL_PASSKEY_PIN"),
    ],
)
def test_mismatch_closes_only_approvals(stored, caplog, case, changes, hint):
    pepper = {"pepper": secrets.token_urlsafe(32), "short pepper": "tooshort", "pin": stored.pepper}[case]
    cfg = settings(**{"approval_passkey_pin": stored.pin, **changes})
    relay = stored.relay(pepper)
    before = stored.rows()
    app = build(cfg, relay)

    # Everything else works.
    client = TestClient(app, base_url=ORIGIN)
    assert client.post("/mcp", json=TOOLS).status_code == 401
    assert "tools" in client.post("/mcp", json=TOOLS, headers=AUTH).json()["result"]

    # No login, enrollment or decision path exists, whatever the caller presents.
    approval = f"/approvals/{stored.record.id}"
    decision = {"decision": "approved_once"}
    ask = {"mode": "browser", "item_name": "x", "requester": "t", "target": "example.org"}
    for response in (
        client.get("/inbox/"),
        client.get("/inbox/inbox.js"),
        client.post("/inbox/action", json={"action": {"kind": "status"}}, headers={"Origin": ORIGIN}),
        client.post("/approvals", json=ask, headers=AUTH),
        client.post("/approvals/notice", json=ask, headers=AUTH),
        client.get("/approvals", headers=AUTH),
        client.get("/approvals/requester", headers=AUTH),
        client.get(approval + "/wait", headers=AUTH),
        client.get(stored.link),
        client.post(approval + "/decide", json=decision, headers=AUTH),
        client.post(approval + "/decide", data={**decision, "token": stored.link.split("token=")[1]}),
    ):
        # The same answer as an instance that never turned approvals on.
        assert (response.status_code, response.json()) == (404, {"detail": "Not Found"})
    relay.notifiers[0].send_approval_request.assert_not_called()
    assert stored.rows() == before
    assert (
        stored.original.read_wait_state(tenant_id="mismatch", user_id="owner", approval_id=stored.record.id).status
        == "pending"
    )

    # The container's own check fails, so a deployment stops. Everyone else sees a normal answer.
    assert health(app).status_code == 503
    assert health(app).json() == {"status": "unavailable"}
    outside = health(app, client=("172.18.0.5", 50000))
    assert outside.status_code == 200 and outside.json()["status"] == "ok"
    for header in ("x-forwarded-for", "x-forwarded-proto", "x-real-ip", "forwarded", "via"):
        proxied = health(app, **{header: "127.0.0.1"})
        assert (proxied.status_code, proxied.json()) == (200, outside.json())

    # The owner can see why. No configured value is shown anywhere.
    status = client.get("/status/api").json()
    item = next(i for i in status["integrations"] if i["id"] == "approval_inbox")
    assert item["status"] == "fail" and hint in item["detail"]
    assert status["overall"] == "degraded"
    assert 'data-inbox="on"' not in client.get("/status").text
    assert hint in caplog.text
    for value in (pepper, stored.pepper, stored.pin, cfg.approval_passkey_pin, EMAIL):
        assert not value or value not in caplog.text + json.dumps(item)


@pytest.mark.skipif(not ADMIN_URL, reason="Isolated PG16 required")
def test_matching_settings_open_the_inbox(stored):
    app = build(settings(approval_passkey_pin=stored.pin), stored.relay(stored.pepper))
    client = TestClient(app, base_url=ORIGIN)
    assert health(app).status_code == 200
    assert client.get("/inbox/").status_code == 200
    assert client.get("/approvals/requester", headers=AUTH).status_code == 200
    assert all(i["id"] != "approval_inbox" for i in client.get("/status/api").json()["integrations"])


@pytest.mark.skipif(not ADMIN_URL, reason="Isolated PG16 required")
def test_database_failure_still_stops_startup(stored, monkeypatch):
    """An outage is not a mismatch. Starting closed would keep approvals off after it ends."""
    monkeypatch.setattr(InboxStore, "get", Mock(side_effect=ConnectionError("down")))
    with pytest.raises(ConnectionError):
        build(settings(approval_passkey_pin=stored.pin), stored.relay(stored.pepper))


@pytest.mark.parametrize("inbox, expected", [(True, 503), (False, 200)])
def test_missing_server_pepper(inbox, expected, caplog):
    """In server mode the relay was already left out. With the inbox on, a deployment must notice."""
    cfg = settings(
        knowgate_deployment="server",
        knowgate_approval_relay_enabled=True,
        approval_public_base_url=ORIGIN,
    ).model_copy(update={"approval_inbox_enabled": inbox})
    app = build(cfg, None)
    assert health(app).status_code == expected
    assert health(app, client=("172.18.0.5", 1)).json() == {"status": "ok"}
    assert TestClient(app).get("/inbox/").status_code == 404
    assert TestClient(app).get("/approvals/requester", headers=AUTH).status_code == 404
    assert "APPROVAL_TOKEN_PEPPER" in caplog.text
