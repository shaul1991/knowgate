import json
from datetime import datetime, timezone

import httpx
import pytest

from knowgate.adapters.ai.failure import classify
from knowgate.adapters.ai.usage import ModelCall, track
from knowgate.config import Settings
from knowgate.status import incidents
from knowgate.status.usage import UsageStore


def error(code=429, message="Your project has exceeded its monthly spending cap."):
    request = httpx.Request("POST", "https://example.org/private", headers={"Authorization": "private"})
    response = httpx.Response(code, request=request, json={"error": {"message": message + " private"}})
    return httpx.HTTPStatusError("private", request=request, response=response)


def test_classification():
    assert classify(error())[0] == "monthly_cap"
    assert classify(error(429, "try later"))[0] == "rate_limit"
    assert classify(error(403))[0] == "auth"
    assert classify(error(502))[0] == "upstream"
    assert classify(httpx.ReadTimeout("private"))[0] == "timeout"
    assert classify(httpx.ConnectError("private"))[0] == "network"


def test_notifications(monkeypatch):
    sent = []
    monkeypatch.setattr(incidents, "_post", lambda host, path, body, mime: sent.append((host, body)))
    cfg = Settings(_env_file=None, knowgate_default_tenant="alpha", knowgate_status_page_enabled=True,
                   knowgate_incidents_enabled=True,
                   knowgate_sentry_dsn="https://" + "a"*32 + "@o123.ingest.us.sentry.io/42",
                   knowgate_discord_webhook="https://discord.com/api/webhooks/" + "1"*18 + "/" + "a"*68)
    store = UsageStore(cfg, None)
    monitor = store.incidents
    monitor.observe("other", ModelCall("gemini", "private", "embed", failed=True))
    assert not monitor.snapshot()["items"]
    for _ in range(2):
        with pytest.raises(httpx.HTTPStatusError), track(store.record, "gemini", "private", "embed"):
            raise error()
    monitor.queue.join()
    assert len(sent) == 2
    assert monitor.snapshot()["items"][0]["failures"] == 2
    assert "private" not in str(monitor.snapshot()) + str(sent)
    assert json.loads(sent[0][1].splitlines()[2])["tags"]["reason"] == "monthly_cap"
    for _ in range(2):
        store.record(ModelCall("gemini", "private", "embed"))
    monitor.queue.join()
    assert len(sent) == 3
    assert "복구" in json.loads(sent[-1][1])["content"]
    assert monitor.snapshot()["items"][0]["recovered_at"]
    assert json.loads(sent[-1][1])["allowed_mentions"] == {"parse": []}


def test_closed_defaults_and_separate_transports(monkeypatch):
    assert UsageStore(Settings(_env_file=None), None).incidents is None
    cfg = Settings(_env_file=None, knowgate_sentry_dsn="https://example.org/42",
                   knowgate_discord_webhook="https://discord.com.evil.example/api/webhooks/x")
    monitor = incidents.Incidents(cfg, None)
    assert not monitor.dsn and not monitor.hook
    cfg = Settings(_env_file=None, knowgate_sentry_dsn="https://"+"a"*32+"@o1.ingest.sentry.io/1",
                   knowgate_discord_webhook="https://discord.com/api/webhooks/"+"1"*18+"/"+"b"*68)
    def fake(host, *args):
        if host != "discord.com":
            raise OSError("private")
    monkeypatch.setattr(incidents, "_post", fake)
    row, _ = incidents.transition(None, ModelCall("gemini", "model", "chat", failed=True), datetime.now(timezone.utc))
    assert incidents.Incidents(cfg, None).deliver(row) == {"sentry": False, "discord": True}


def test_actual_adapter_timeout_and_repeat_use_safe_fields(monkeypatch):
    from knowgate.adapters.ai.gemini import GeminiEmbeddingAdapter
    cfg = Settings(_env_file=None, knowgate_status_page_enabled=True, knowgate_incidents_enabled=True,
                   knowgate_discord_webhook="https://discord.com/api/webhooks/"+"1"*18+"/"+"b"*68,
                   knowgate_sentry_dsn="https://"+"a"*32+"@o1.ingest.sentry.io/1")
    store = UsageStore(cfg, None)
    received = []
    class FakeConnection:
        def __init__(self, host, timeout):
            assert host in ("discord.com", "o1.ingest.sentry.io") and timeout <= 3
        def request(self, method, path, body, headers):
            assert method == "POST"
            received.append(body)
        def getresponse(self):
            return type("Response", (), {"status": 204})()
        def close(self):
            pass

    def fail(self, url, **kwargs):
        raise httpx.ReadTimeout("private response")

    monkeypatch.setattr(incidents, "HTTPSConnection", FakeConnection)
    monkeypatch.setattr(httpx.Client, "post", fail)
    adapter = GeminiEmbeddingAdapter("private key", recorder=store.record)
    with pytest.raises(httpx.ReadTimeout):
        adapter.embed_document("private input")
    store.incidents.queue.join()
    assert len(received) == 2
    assert not any(b"private" in body for body in received)
    assert json.loads(received[0].splitlines()[2])["tags"]["reason"] == "timeout"
    assert store.incidents.snapshot()["items"][0]["status"] == "fail"


def test_key_rejection_without_leaking_details():
    response = httpx.Response(400, request=httpx.Request("POST", "https://example.org"),
                              json={"error": {"status": "INVALID_ARGUMENT", "details": [
                                  {"reason": "API_KEY_INVALID", "metadata": {"key": "private"}}]}})
    with pytest.raises(httpx.HTTPStatusError) as failure:
        response.raise_for_status()
    assert classify(failure.value) == ("auth", 400)
    assert classify(error(400, "API key not valid. Please pass a valid API key.")) == ("auth", 400)
    assert classify(error(400, "bad data")) == ("request", 400)
    assert classify(error(429, "quota per minute")) == ("rate_limit", 429)


def test_operation_isolation_change_of_cause_and_simultaneous_failures(monkeypatch):
    from concurrent.futures import ThreadPoolExecutor

    cfg = Settings(_env_file=None, knowgate_default_tenant="alpha",
                   knowgate_discord_webhook="https://discord.com/api/webhooks/" + "1"*18 + "/" + "b"*68)
    monitor = incidents.Incidents(cfg, None)
    events = []
    monkeypatch.setattr(monitor, "deliver", events.append)
    failure = ModelCall("gemini", "demo", "embed", failed=True, reason="rate_limit", http_status=429)
    with ThreadPoolExecutor(max_workers=5) as pool:
        list(pool.map(lambda _: monitor.observe("alpha", failure), range(25)))
    monitor.observe("alpha", ModelCall("gemini", "demo", "chat"))
    monitor.observe("other", ModelCall("gemini", "demo", "embed"))
    monitor.observe("alpha", ModelCall("other", "demo", "embed"))
    assert monitor.snapshot()["items"][0]["failures"] == 25
    monitor.observe("alpha", ModelCall("gemini", "demo", "embed", failed=True, reason="auth", http_status=400))
    monitor.observe("alpha", ModelCall("gemini", "demo", "embed"))
    monitor.queue.join()
    assert [event["reason"] for event in events] == ["rate_limit", "auth", "auth"]
    assert events[-1]["recovered_at"]


def test_sql_observation_scopes_reads_and_writes(monkeypatch):
    from unittest.mock import MagicMock

    pg = MagicMock()
    cursor = pg._connect.return_value.__enter__.return_value.cursor.return_value.__enter__.return_value
    cursor.fetchone.return_value = None
    cfg = Settings(_env_file=None, knowgate_default_tenant="alpha")
    monitor = incidents.Incidents(cfg, pg)
    monitor.observe("beta", ModelCall("gemini", "demo", "embed", failed=True))
    pg._connect.assert_not_called()
    monitor.observe("alpha", ModelCall("gemini", "demo", "embed", failed=True, reason="timeout"))
    calls = cursor.execute.call_args_list
    assert "set_config" in calls[0].args[0] and calls[0].args[1] == ("alpha",)
    assert "pg_advisory_xact_lock" in calls[2].args[0]
    assert "WHERE tenant_id=%s AND operation=%s" in calls[3].args[0]
    assert calls[3].args[1] == ("alpha", "embed")
    assert calls[-1].args[1]["tenant"] == "alpha"
    cursor.reset_mock()
    cursor.fetchall.return_value = []
    assert monitor.snapshot()["items"] == []
    assert "WHERE tenant_id=%s" in cursor.execute.call_args.args[0]
    assert cursor.execute.call_args.args[1] == ("alpha",)
