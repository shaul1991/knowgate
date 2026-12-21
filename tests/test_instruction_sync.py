"""실행 권한과 분리된 전역 지침 현황 경계. 실제 저장 경로는 test_live_pg_hardening에서 다룬다."""

import hashlib
import json
import secrets
import time

import pytest
from fastapi.testclient import TestClient
from test_status_page import (
    CloudflareAccessVerifier,
    _base_settings,
    _make_rsa_keypair,
    _sign_cf_jwt,
    create_app,
)

from knowgate.status.instructions import InstructionStore

READ = "/status/api/ai-rules"
WRITE = "/api/v1/ai-rules"
KEYS = {name: "kgr_" + secrets.token_hex(32) for name in ("desktop", "edge")}
DEVICES = {name: hashlib.sha256(key.encode()).hexdigest() for name, key in KEYS.items()}
ROW = {"device": "desktop", "state": "current", "pending": 0, "applied": 0}


def settings(**updates):
    return _base_settings(**{
        "knowgate_storage_backend": "postgres",
        "knowgate_status_page_enabled": True,
        "knowgate_ai_rules_enabled": True,
        "knowgate_ai_rules_devices": json.dumps(DEVICES),
        "knowgate_ai_rules_publishers": "desktop",
        **updates,
    })


def batch(**changes):
    return {"observed_ms": time.time_ns() // 1_000_000, "source": "0" * 12, "devices": [ROW], **changes}


def writer(device="desktop"):
    return {"Authorization": "Bearer " + KEYS[device]}


@pytest.fixture(scope="module")
def access():
    key, jwk = _make_rsa_keypair("test")
    verifier = CloudflareAccessVerifier(
        team_domain="example.cloudflareaccess.com",
        aud="test-aud-123",
        allowed_emails=frozenset({"owner@example.com"}),
        jwks_fetcher=lambda url: {"keys": [jwk]},
    )
    viewer = {"Cf-Access-Jwt-Assertion": _sign_cf_jwt(key, kid="test", email="owner@example.com")}
    return verifier, viewer


def test_disabled_or_ambiguous_keys_hide_both_routes(access):
    verifier, _ = access
    invalid = [
        {"knowgate_ai_rules_enabled": False}, {"knowgate_status_page_enabled": False},
        {"knowgate_auth_mode": "demo"}, {"knowgate_storage_backend": "memory"},
        {"knowgate_jev_profile": "company"}, {"knowgate_ai_rules_publishers": "missing"},
        {"knowgate_ai_rules_devices": "malformed"}, {"knowgate_ai_rules_devices": "{}"},
        {"knowgate_ai_rules_devices": json.dumps({"desktop": KEYS["desktop"]})},
        {"knowgate_ai_rules_devices": json.dumps({"desktop": DEVICES["desktop"], "edge": DEVICES["desktop"]})},
        {"knowgate_ai_rules_devices": json.dumps({**DEVICES, "../": "a" * 64})},
        {"knowgate_ai_rules_devices": '{"desktop":"bad","desktop":"' + DEVICES["desktop"] + '"}'},
        {"knowgate_api_tokens": json.dumps({KEYS["edge"]: {"roles": ["owner"]}})},
        {"knowgate_orchestration_devices": {"other": DEVICES["desktop"]}},
    ]
    for changes in invalid:
        client = TestClient(create_app(settings(**changes), status_verifier=verifier))
        assert client.post(WRITE).status_code == client.get(READ).status_code == 404, changes.keys()
    client = TestClient(create_app(settings()))  # No Access verifier
    assert client.post(WRITE).status_code == client.get(READ).status_code == 404


def test_writers_cannot_read_or_give_instructions(access, monkeypatch):
    verifier, viewer = access
    client = TestClient(create_app(settings(), status_verifier=verifier))
    seen = []
    monkeypatch.setattr(InstructionStore, "save", lambda self, name, data: seen.append((name, data)) or 1)
    monkeypatch.setattr(InstructionStore, "read", lambda self, names, publishers: {"devices": [ROW]})
    assert client.get(READ, headers=writer()).status_code == 401
    assert client.post(WRITE, headers=viewer, json=batch()).status_code == 401
    assert client.post(WRITE, headers={"Authorization": "Bearer tok"}, content=b"!").status_code == 401
    assert client.post(WRITE, headers=writer("edge"), json=batch()).status_code == 403
    assert client.post(WRITE, headers=writer(), json=batch(devices=[dict(ROW, device="new")])).status_code == 403
    assert client.post(READ, headers=viewer, json={}).status_code == 405
    assert client.get(WRITE, headers=writer()).status_code == 405
    assert seen == []
    self_report = batch(devices=[dict(ROW, device="edge")])
    assert client.post(WRITE, headers=writer("edge"), json=self_report).json() == {"updated": 1}
    assert client.post(WRITE, headers=writer(), json=self_report).json() == {"updated": 1}
    assert [name for name, _ in seen] == ["edge", "desktop"]
    response = client.get(READ, headers=viewer)
    assert response.json() == {"devices": [ROW]}
    assert response.headers["cache-control"].startswith("no-store")
    page = client.get("/status", headers=viewer)
    assert 'data-instructions="on"' in page.text
    legacy_page = client.get("/status/legacy", headers=viewer)
    assert 'data-instructions="on"' in legacy_page.text
    assert "ai-rules-sync" in legacy_page.text
    for secret in (*KEYS.values(), *DEVICES.values()):
        assert secret not in page.text + legacy_page.text + response.text + client.get("/openapi.json").text


def test_report_bounds_and_safe_errors(access, monkeypatch):
    verifier, viewer = access
    client = TestClient(create_app(settings(), status_verifier=verifier))

    def unavailable(*args):
        raise RuntimeError("sensitive-data")

    monkeypatch.setattr(InstructionStore, "save", unavailable)
    monkeypatch.setattr(InstructionStore, "read", unavailable)
    for body in (
        batch(tenant_id="other"), batch(command="deploy"), batch(observed_ms=1), batch(source=None),
        batch(observed_ms=batch()["observed_ms"] + 90_000), batch(source="a" * 64), batch(devices=[]),
        batch(devices=[ROW, ROW]), batch(devices=[dict(ROW, content="sensitive-data")]),
        batch(devices=[dict(ROW, state="pending")]), batch(devices=[dict(ROW, state="run")]),
        batch(devices=[dict(ROW, pending=1)]), batch(devices=[dict(ROW, applied=-1)]),
        batch(devices=[dict(ROW, applied=True)]), batch(devices=[dict(ROW, state="error", applied=3)]),
    ):
        response = client.post(WRITE, json=body, headers=writer())
        assert response.status_code == 422
        assert "sensitive-data" not in response.text
    hdr = {**writer(), "Content-Type": "application/json"}
    assert client.post(WRITE, headers=writer(), content=b"{}").status_code == 415
    assert client.post(WRITE, headers=hdr, content=b" " * 4097).status_code == 413
    assert client.post(WRITE, headers=hdr, content=b'{"x":1,"x":0}').status_code == 422
    assert client.post(WRITE, headers=hdr, content=b"\xff").status_code == 422
    for error in (client.post(WRITE, json=batch(), headers=writer()), client.get(READ, headers=viewer)):
        assert error.status_code == 503
        assert "sensitive-data" not in error.text
