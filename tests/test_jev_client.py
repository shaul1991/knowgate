from __future__ import annotations

from unittest.mock import patch

import httpx

from knowgate.adapters.ai.jev_client import JevSystemOneClient
from knowgate.adapters.ai.registry import build_jev_client
from knowgate.config import Settings

SAMPLE_QUESTIONS = {
    "route": {
        "type": "choice",
        "instructions": "Classify the request.",
        "criteria": {
            "a": "Option A",
            "b": "Option B",
        },
    }
}


def _transport_for(body: str, status: int = 200) -> httpx.MockTransport:
    return httpx.MockTransport(lambda req: httpx.Response(status, content=body, request=req))


def test_jev_client_decide_returns_parsed_answers() -> None:
    client = JevSystemOneClient(api_key="ts_test_key")
    real_cls = httpx.Client
    transport = _transport_for('{"answers":{"route":{"choice":"a","confidence":0.94}}}')

    with patch("knowgate.adapters.ai.jev_client.httpx.Client", side_effect=lambda **kw: real_cls(transport=transport, **kw)):
        res = client.decide("샘플 입력", SAMPLE_QUESTIONS)

    assert res.ok is True
    assert res.reason == "ok"
    assert res.answers["route"].choice == "a"
    assert res.answers["route"].confidence == 0.94


def test_jev_client_sanitizes_malformed_confidence_values() -> None:
    client = JevSystemOneClient(api_key="ts_test_key")
    real_cls = httpx.Client

    cases = [
        '{"answers":{"route":{"choice":"a","confidence":true}}}',
        '{"answers":{"route":{"choice":"a","confidence":NaN}}}',
        '{"answers":{"route":{"choice":"a","confidence":1e999}}}',
        '{"answers":{"route":{"choice":"a","confidence":' + str(10**400) + '}}}',
        '{"answers":{"route":{"choice":"a","confidence":-0.1}}}',
        '{"answers":{"route":{"choice":"a","confidence":1.5}}}',
    ]
    for body in cases:
        transport = _transport_for(body)
        with patch("knowgate.adapters.ai.jev_client.httpx.Client", side_effect=lambda **kw: real_cls(transport=transport, **kw)):
            res = client.decide("샘플 입력", SAMPLE_QUESTIONS)
        assert res.ok is True
        assert res.answers["route"].choice == "a"
        assert res.answers["route"].confidence is None


def test_jev_client_blocks_secret_and_handles_missing_key_or_errors() -> None:
    # 1. Missing API key
    no_key = JevSystemOneClient(api_key="")
    assert no_key.is_configured is False
    assert no_key.decide("hello", SAMPLE_QUESTIONS).reason == "no_api_key"

    # 2. Secret in state -> never calls network (API keys & PKCS#8/RSA private keys)
    client = JevSystemOneClient(api_key="ts_test_key")
    for secret_state in (
        "key " + "AIzaSy" + "DummySecretValue1234567890",
        "-----BEGIN PRIVATE KEY-----\nMIIEvAIBADAN\n-----END PRIVATE KEY-----",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQ\n-----END RSA PRIVATE KEY-----",
    ):
        with patch("knowgate.adapters.ai.jev_client.httpx.Client") as mock_cls:
            res_sec = client.decide(secret_state, SAMPLE_QUESTIONS)
        assert mock_cls.call_count == 0
        assert res_sec.ok is False and res_sec.reason == "blocked_secret"

    # 3. Network timeout -> safe request_error
    with patch("knowgate.adapters.ai.jev_client.httpx.Client", side_effect=httpx.ConnectTimeout("timeout")):
        res_err = client.decide("hello", SAMPLE_QUESTIONS)
    assert res_err.ok is False and res_err.reason == "request_error"

    # 4. Non-dict JSON payload -> invalid_response
    real_cls = httpx.Client
    transport = _transport_for("[]")
    with patch("knowgate.adapters.ai.jev_client.httpx.Client", side_effect=lambda **kw: real_cls(transport=transport, **kw)):
        res_bad = client.decide("hello", SAMPLE_QUESTIONS)
    assert res_bad.ok is False and res_bad.reason == "invalid_response"


def test_build_jev_client_uses_jev_or_typesafe_key() -> None:
    c1 = build_jev_client(Settings(_env_file=None, typesafe_api_key="ts_fallback_key"))
    assert c1.is_configured is True
    assert c1.api_key == "ts_fallback_key"

    c2 = build_jev_client(Settings(_env_file=None, jev_api_key="jev_primary", typesafe_api_key="ts_fallback_key"))
    assert c2.api_key == "jev_primary"
