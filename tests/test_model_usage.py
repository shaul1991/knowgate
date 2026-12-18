from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import httpx
import pytest
from pydantic import ValidationError

from knowgate.adapters.ai.registry import build_ai_ports, build_jev_client
from knowgate.adapters.ai.usage import ModelCall
from knowgate.config import Settings
from knowgate.domain.models import ChatRequest
from knowgate.status.usage import UsageStore


def response(data: dict, status: int = 200) -> httpx.Response:
    return httpx.Response(status, json=data, request=httpx.Request("POST", "https://example.org"))


def test_model_usage_across_adapters() -> None:
    cfg = Settings(
        _env_file=None, gemini_api_key="test", jev_api_key="test", knowgate_embed_provider="gemini",
        knowgate_chat_provider="gemini", knowgate_rerank_provider="gemini", gemini_chat_model="demo", gemini_embed_dim=1,
        knowgate_usage_rates={"gemini/demo": (1, 2)},
    )
    store = UsageStore(cfg, None)
    embed, rerank, chat = build_ai_ports(cfg, store.record)
    jev = build_jev_client(cfg, store.record)
    req = ChatRequest(system_prompt="private system", user_prompt="private input")
    data = {
        "usageMetadata": {"promptTokenCount": 100, "candidatesTokenCount": 20, "thoughtsTokenCount": 5,
                          "totalTokenCount": 125, "cachedContentTokenCount": 70},
        "candidates": [{"content": {"parts": [{"text": '{"scores":[{"index":0,"score":0.9}]}'}]}}],
    }
    with patch.object(httpx.Client, "post", side_effect=[
        response(data), response(data), response({"embedding": {"values": [1.0]}}),
        response({"answers": {}, "usage": {"input_tokens": 7, "output_tokens": 2}}),
        response({}, 429), response({"usageMetadata": {"totalTokenCount": 3}}),
    ]) as post:
        res = chat.complete(req)
        assert res.output_tokens == 25 and res.cost_usd == pytest.approx(0.00015)
        rerank.probe("private", [])
        assert embed.embed_query("private") == [1.0]
        assert jev.decide("private", {"a": {}}).ok
        assert not jev.decide("", {}).ok
        with pytest.raises(httpx.HTTPStatusError):
            chat.complete(req)
        with pytest.raises(KeyError):
            chat.complete(req)
        assert post.call_count == 6
    report = store.summary(cfg.knowgate_default_tenant, "24h")
    assert report["totals"] == dict(calls=6, failures=2, measured_calls=4, priced_calls=2,
                                    input_tokens=207, output_tokens=52, total_tokens=262, cost_usd=0.0003)
    assert "private" not in str(report)
    assert report["models"][0]["operations"]["chat"]["calls"] == 3
    assert report["models"][-1]["total_tokens"] is None


def test_openai_missing_invalid_and_zero_usage() -> None:
    cfg = Settings(_env_file=None, knowgate_chat_provider="openai_compat", openai_chat_model="demo",
                   knowgate_usage_rates={"openai_compat/demo": [1, 2]})
    store = UsageStore(cfg, None)
    _, _, chat = build_ai_ports(cfg, store.record)
    req = ChatRequest(system_prompt="s", user_prompt="u")
    for usage, total in [(None, None), ({"prompt_tokens": True, "completion_tokens": -3}, None),
                         ({"prompt_tokens": 0, "completion_tokens": 0}, 0),
                         ({"prompt_tokens": 2, "completion_tokens": 3, "total_tokens": 5}, 5)]:
        with patch.object(httpx.Client, "post", return_value=response(
            {"choices": [{"message": {"content": "ok"}}], "usage": usage}
        )):
            assert chat.complete(req).text == "ok"
        assert store.summary(cfg.knowgate_default_tenant, "30d")["totals"]["total_tokens"] == total
    assert store.summary(cfg.knowgate_default_tenant, "7d")["totals"]["priced_calls"] == 2


def test_usage_recording_failure_does_not_break_response(caplog: pytest.LogCaptureFixture) -> None:
    def broken(call: ModelCall) -> None:
        raise RuntimeError("private diagnostic")

    cfg = Settings(_env_file=None, knowgate_embed_provider="gemini", gemini_api_key="test", gemini_embed_dim=1)
    embed, _, _ = build_ai_ports(cfg, broken)
    with patch.object(httpx.Client, "post", return_value=response({"embedding": {"values": [2.0]}})):
        assert embed.embed_document("private input") == [2.0]
    assert "private" not in caplog.text


@pytest.mark.parametrize("bad", [-1, True, float("nan"), float("inf")])
def test_reject_invalid_rate(bad: float) -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, knowgate_usage_rates={"gemini/demo": [bad, 1]})


def test_concurrent_usage_is_tenant_scoped() -> None:
    store = UsageStore(Settings(_env_file=None), None)

    def submit(i: int) -> None:
        store.tenant.set(str(i % 2))
        store.record(ModelCall("gemini", "demo", "chat", i, 0, i))

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(submit, range(100)))
    for i in (0, 1):
        totals = store.summary(str(i), "7d")["totals"]
        assert totals["calls"] == 50 and totals["total_tokens"] == sum(range(i, 100, 2))


@pytest.mark.parametrize("provider", ["claude_cli", "agy_cli"])
def test_text_cli_tracks_calls_only(provider: str) -> None:
    from subprocess import CompletedProcess

    calls: list[ModelCall] = []
    _, _, chat = build_ai_ports(Settings(_env_file=None, knowgate_chat_provider=provider), calls.append)
    req = ChatRequest(system_prompt="private", user_prompt="private")
    with patch("shutil.which", return_value="test"), patch("subprocess.run", side_effect=[
        CompletedProcess([], 0, stdout="ok"), CompletedProcess([], 1, stderr="test"),
    ]):
        assert chat.complete(req).text == "ok"
        with pytest.raises(RuntimeError):
            chat.complete(req)
    assert [(c.provider, c.total_tokens, c.failed) for c in calls] == [(provider, None, False), (provider, None, True)]


def test_opt_in_does_not_guess_gemini_rates() -> None:
    for enabled, expected in [(True, 0.0), (False, 0.15)]:
        cfg = Settings(_env_file=None, knowgate_status_page_enabled=enabled, knowgate_chat_provider="gemini",
                       gemini_api_key="test", knowgate_usage_rates={})
        _, _, chat = build_ai_ports(cfg)
        data = {"usageMetadata": {"promptTokenCount": 1000000, "candidatesTokenCount": 0},
                "candidates": [{"content": {"parts": [{"text": "ok"}]}}]}
        with patch.object(httpx.Client, "post", return_value=response(data)):
            assert chat.complete(ChatRequest(system_prompt="s", user_prompt="u")).cost_usd == expected


def test_stdio_token_usage_follows_authenticated_tenant_and_resets(monkeypatch: pytest.MonkeyPatch) -> None:
    import io
    import json

    from knowgate.api.app import create_app
    from knowgate.mcp.server import run_stdio

    cfg = Settings(
        _env_file=None, knowgate_auth_mode="token", knowgate_status_page_enabled=True,
        knowgate_default_tenant="alpha", knowgate_storage_backend="memory", knowgate_auto_seed=False,
        knowgate_api_tokens=json.dumps({"test-stdio": {"user_id": "reader", "tenant_id": "beta"}}),
        jev_api_key="test", knowgate_embed_provider="deterministic", knowgate_chat_provider="deterministic",
        knowgate_rerank_provider="deterministic",
    )
    app = create_app(cfg)
    rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "ask_knowgate", "arguments": {"query": "sample", "tenant_id": "alpha"},
    }}
    monkeypatch.setenv("KNOWGATE_STDIO_TOKEN", "test-stdio")
    output = io.StringIO()
    with (
        patch("knowgate.config.get_settings", return_value=cfg),
        patch("knowgate.api.app.create_app", return_value=app),
        patch.object(httpx.Client, "post", return_value=response({"answers": {}, "usage": {"total_tokens": 11}})),
        patch("sys.stdin", io.StringIO(json.dumps(rpc) + "\n")),
        patch("sys.stdout", output),
    ):
        run_stdio()
    store = app.state.usage_store
    assert not json.loads(output.getvalue())["result"]["isError"]
    assert store.summary("beta", "24h")["totals"]["total_tokens"] == 11
    assert store.summary("alpha", "24h")["totals"]["calls"] == 0
    assert store.tenant.get() == "alpha"
