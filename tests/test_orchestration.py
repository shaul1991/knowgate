from __future__ import annotations

import hashlib
import json
import secrets
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient
from test_status_page import (
    CloudflareAccessVerifier,
    _base_settings,
    _make_rsa_keypair,
    _sign_cf_jwt,
    create_app,
)

from knowgate.domain.run_usage import MinimalUsage, RunUsage
from knowgate.status.orchestration import (
    DIMENSIONS,
    DuplicateConflict,
    OrchestrationStore,
)
from knowgate.usage_collect import Bindings, Destination, collect, main, send

WRITE = "/api/v1/orchestration"
READ = "/status/api/orchestration"


def event(n: int = 1, **changes: Any) -> RunUsage:
    now = datetime.now(UTC)
    base = {
        "task_key": "HUB-1",
        "event_id": f"{n:064x}",
        "step_id": f"{n:064x}",
        "source": "codex",
        "model": "gpt-5-demo",
        "role": "main",
        "effort": "high",
        "result": "success",
        "started_at": now - timedelta(minutes=2),
        "ended_at": now,
        "input_tokens": 100,
        "cached_tokens": 50,
        "cache_write_tokens": 20,
        "output_tokens": 15,
        "reasoning_tokens": 10,
    }
    return RunUsage.model_validate({**base, **changes})


def test_auth_isolation_and_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    private, jwk = _make_rsa_keypair("runs")
    verifier = CloudflareAccessVerifier(
        team_domain="example.cloudflareaccess.com",
        aud="test-aud-123",
        allowed_emails=frozenset({"owner@example.com"}),
        jwks_fetcher=lambda url: {"keys": [jwk]},
    )
    key = "kgu_" + secrets.token_urlsafe(32)
    digest = hashlib.sha256(key.encode()).hexdigest()

    def cfg(devices: dict[str, str]) -> Any:
        return _base_settings(knowgate_status_page_enabled=True, knowgate_orchestration_devices=devices)

    for disabled in ({}, {"workstation": key}, {"desktop": digest, "tablet": digest}, {"../": digest}):
        no_routes = TestClient(create_app(cfg(disabled), status_verifier=verifier))
        assert no_routes.post(WRITE).status_code == no_routes.get(READ).status_code == 404
    settings = cfg({"desktop": digest})
    assert TestClient(create_app(settings)).post(WRITE).status_code == 404
    overlap = settings.model_copy(update={"knowgate_api_tokens": json.dumps({key: {}})})
    assert TestClient(create_app(overlap, status_verifier=verifier)).post(WRITE).status_code == 404
    app = create_app(settings, status_verifier=verifier)
    client = TestClient(app)
    viewer = {"Cf-Access-Jwt-Assertion": _sign_cf_jwt(private, kid="runs", email="owner@example.com")}
    writer = {"Authorization": "Bearer " + key}
    assert client.post(WRITE, headers=viewer).status_code == 401
    assert client.post(WRITE, headers={"Authorization": "Bearer tok"}, content=b"!").status_code == 401
    assert client.get(READ, headers=writer).status_code == 401
    assert client.get(READ + "?cache=invalid", headers=writer).status_code == 401
    for query in ("cache=", "cache=unknown", "cache=exclude&cache=all"):
        assert client.get(READ + "?" + query, headers=viewer).status_code == 400
    assert client.post("/mcp", headers=writer, json={}).status_code == 401
    assert client.get("/api/v1/documents", headers=writer).status_code == 401
    assert client.post(WRITE, headers=writer, content="{}").status_code == 415
    assert client.post(WRITE, headers=writer, json={"events": ["x" * 131072]}).status_code == 413
    fields = event().model_dump(mode="json")
    for change in (
        {"prompt": "personal-text"},
        {"device": "laptop"},
        {"tenant_id": "other"},
        {"task_key": "user@example.com"},
        {"role": "secret"},
        {"model": "../tmp/private"},
        {"input_tokens": True},
        {"output_tokens": -3},
        {"reasoning_tokens": 16},
        {"cached_tokens": 81},
        {"attempt": 0},
        {"event_id": "bad"},
        {"verdict": "FAIL"},
        {"ended_at": "2020-01-01T00:00:00Z"},
        {"ended_at": "2099-01-01T00:00:00Z"},
        {"started_at": "2024-01-02T00:00:00"},
        {"reported_cost_usd": "nan"},
    ):
        res = client.post(WRITE, headers=writer, json={"events": [{**fields, **change}]})
        assert res.status_code == 422 and "personal-text" not in res.text
    for batch in ([], [fields] * 101):
        assert client.post(WRITE, headers=writer, json={"events": batch}).status_code == 422
    for q in ("window=90d", "group=title", "task=invalid", "offset=-1"):
        assert client.get(READ + "?" + q, headers=viewer).status_code == 400
    assert client.get(READ, headers=viewer).json()["totals"]["total_tokens"] is None
    assert client.post(WRITE, headers=writer, json={"events": [fields, fields]}).json() == {
        "inserted": 1,
        "duplicates": 1,
    }
    assert (
        client.post(WRITE, headers=writer, json={"events": [{**fields, "effort": "none"}]}).status_code == 409
    )
    res = client.get(READ + "?group=device&task=HUB-1", headers=viewer)
    assert "no-store" in res.headers["Cache-Control"]
    assert digest not in res.text and key not in res.text and res.json()["groups"][0]["label"] == "desktop"
    assert "selected" not in res.json()["totals"] and "cache" not in res.json()
    for cache, total in (("all", 115), ("exclude_read", 65), ("exclude", 45)):
        out = client.get(READ + "?group=device&task=HUB-1&cache=" + cache, headers=viewer)
        data = out.json()
        assert out.status_code == 200 and data["cache"] == cache
        assert data["events"][0]["selected"]["total_tokens"] == total
        assert data["totals"]["selected"]["priced"] == 0
        assert data["groups"][0]["selected"]["cost_usd"] is None
        assert data["totals"]["total_tokens"] == 115 and "no-store" in out.headers["Cache-Control"]
        assert key not in out.text and digest not in out.text
    assert app.state.orchestration_store.summary("other", "30d", None, "device")["events"] == []
    assert client.get("/status/api/usage", headers=viewer).json()["models"] == []
    assert 'data-orchestration="on"' in client.get("/status", headers=viewer).text

    def unavailable(*args: Any) -> None:
        raise RuntimeError("personal-text")

    monkeypatch.setattr(app.state.orchestration_store, "summary", unavailable)
    monkeypatch.setattr(app.state.orchestration_store, "ingest", unavailable)
    for response in (
        client.get(READ, headers=viewer),
        client.post(WRITE, headers=writer, json={"events": [fields]}),
    ):
        assert response.status_code == 503 and "personal-text" not in response.text


@pytest.mark.parametrize(
    ("mode", "inputs", "micros"), [("all", 100, 530), ("exclude_read", 50, 520), ("exclude", 30, 420)]
)
def test_cache_basis_preserves_originals_and_retries(mode: str, inputs: int, micros: int) -> None:
    store = OrchestrationStore(
        _base_settings(knowgate_orchestration_rates={"codex/gpt-5-demo": (4, 0.2, 5, 20)}), object()
    )
    first = event(reported_cost_usd=1.25, result="failed")
    second = event(2, attempt=2, step_id=first.step_id, reported_cost_usd=0.75)
    assert store.ingest("a", "desktop", [first, second]) == 2
    original = store.summary("a", "7d", "HUB-1", "model")
    for group in DIMENSIONS:
        data = store.summary("a", "7d", "HUB-1", group, cache=mode)
        for raw in (data["totals"], data["groups"][0]):
            assert {k: v for k, v in raw.items() if k not in {"label", "selected"}} == original["totals"]
            view = raw["selected"]
            assert view["measured"] == view["priced"] == 2
            assert view["total_tokens"] == 2 * (inputs + 15)
            assert view["input_tokens"] == inputs * 2 and view["output_tokens"] == 30
            assert view["reasoning_tokens"] == 20
            assert view["cost_usd"] == pytest.approx(2 * micros / 1e6)
            assert view["retry_tokens"] == inputs + 15 and view["retry_measured"] == view["retry_priced"] == 1
            assert view["retry_cost_usd"] == pytest.approx(micros / 1e6)
        assert data["totals"]["cache_ratio"] == 0.5 and data["totals"]["cost_usd"] == 2
        for row in data["events"]:
            assert row["selected"]["input_tokens"] == inputs
            assert row["selected"]["cost_usd"] == pytest.approx(micros / 1e6)
    assert store.summary("a", "7d", "HUB-1", "model") == original


def test_cache_missing_zero_and_paging() -> None:
    store = OrchestrationStore(
        _base_settings(knowgate_orchestration_rates={"codex/gpt-5-demo": (4, 0.2, 5, 20)}), object()
    )
    events = [
        event(1, task_key="HUB-2", cache_write_tokens=None),
        event(2, task_key="HUB-3", cached_tokens=None, reported_cost_usd=0.2),
        event(
            3,
            task_key="HUB-4",
            input_tokens=0,
            cached_tokens=0,
            cache_write_tokens=0,
            output_tokens=0,
            reasoning_tokens=0,
        ),
        event(4, task_key="HUB-5", model="unknown", input_tokens=400, cached_tokens=380),
        event(5, task_key="HUB-6", input_tokens=None),
        event(6, task_key="HUB-7", output_tokens=None),
    ]
    store.ingest("a", "laptop", events + [event(i) for i in range(7, 58)])
    page = store.summary("a", "30d", None, "task_key", 50, "exclude")
    assert len(page["events"]) == 7
    selected = page["totals"]["selected"]
    assert selected["measured"] == 53 and selected["priced"] == 52
    assert selected["total_tokens"] == 51 * 45 + 15
    assert selected["output_tokens"] == 52 * 15 and selected["cost_usd"] == pytest.approx(51 * 420e-6)
    assert [g["label"] for g in page["groups"]][:3] == ["HUB-1", "HUB-5", "HUB-4"]
    rows = {g["label"]: g["selected"] for g in page["groups"]}
    assert rows["HUB-4"]["cost_usd"] == rows["HUB-4"]["total_tokens"] == 0
    for key in ("HUB-2", "HUB-3", "HUB-6", "HUB-7"):
        assert rows[key]["total_tokens"] is rows[key]["cost_usd"] is None
    part = store.summary("a", "7d", "HUB-2", "model", cache="exclude_read")["totals"]["selected"]
    assert part["total_tokens"] == 65 and part["cost_usd"] is None
    assert store.summary("b", "7d", None, "model", cache="exclude")["totals"]["selected"]["measured"] == 0
    with pytest.raises(ValueError):
        store.summary("a", "30d", None, "task_key", cache="invalid")


def test_minimal_cache_per_measurement_rates_and_ambiguity() -> None:
    rates = (4, 0.2, 5, 20)
    cfg = _base_settings(knowgate_orchestration_rates={"codex/gpt-5-demo": rates})
    store = OrchestrationStore(cfg, object())
    for run in (event(), event(2, cache_write_tokens=None), event(3, task_key="HUB-2", cached_tokens=0)):
        store.ingest_minimal("a", str(uuid4()), MinimalUsage.from_run(run))
    original = store.summary("a", "24h", None, "model")["minimal"]
    assert original["total_tokens"] == 345 and "selected" not in original
    part = store.summary("a", "24h", None, "role", cache="exclude")["minimal"]
    assert [g["task_key"] for g in part["groups"]] == ["HUB-2", "HUB-1"]
    assert part["selected"]["total_tokens"] == 140 and part["selected"]["measured"] == 2
    assert part["selected"]["cost_usd"] == pytest.approx(0.00104)
    group = part["groups"][1]
    assert group["runs"] == 2 and group["selected"]["total_tokens"] == 45
    assert group["tokens"]["cache_write"] is None and group["selected"]["priced"] == 1
    assert set(group) == {"task_key", "model", "effort", "tokens", "runs", "selected"}
    cfg.knowgate_orchestration_rates["hermes/gpt-5-demo"] = rates
    matched = store.summary("a", "30d", "HUB-1", "device", cache="exclude_read")["minimal"]["selected"]
    assert matched["total_tokens"] == 130 and matched["cost_usd"] == pytest.approx(520e-6)
    cfg.knowgate_orchestration_rates["hermes/gpt-5-demo"] = (1, 2, 3, 4)
    unknown = store.summary("a", "7d", "HUB-1", "source", cache="all")["minimal"]["selected"]
    assert unknown["total_tokens"] == 230 and unknown["cost_usd"] is None and not unknown["priced"]
    assert store.summary("a", "24h", None, "model")["minimal"] == original


def test_metrics_retries_filters_and_atomic_replay() -> None:
    cfg = _base_settings(knowgate_orchestration_rates={"codex/gpt-5-demo": (1, 2, 3, 4)})
    store = OrchestrationStore(cfg, object())
    first = event(result="failed", verdict="UNKNOWN")
    second = event(
        2,
        step_id=first.step_id,
        attempt=2,
        verdict="PASS",
        role="review-codex",
        effort="medium",
        started_at=first.started_at,
        ended_at=first.ended_at,
    )
    old = datetime.now(UTC) - timedelta(days=3)
    third = event(
        3,
        task_key="HUB-2",
        result="unknown",
        model="unknown",
        source="antigravity",
        started_at=old,
        ended_at=old,
        input_tokens=None,
        output_tokens=None,
        cached_tokens=None,
        cache_write_tokens=None,
        reasoning_tokens=None,
    )
    with ThreadPoolExecutor(max_workers=4) as workers:
        assert sum(workers.map(lambda _: store.ingest("a", "desktop", [first]), range(12))) == 1
    assert store.ingest("a", "laptop", [second, third]) == 2
    with pytest.raises(DuplicateConflict):
        store.ingest("a", "desktop", [event(0), second])
    with pytest.raises(DuplicateConflict):
        store.ingest("a", "desktop", [event(4, step_id=first.step_id)])
    for dimension in DIMENSIONS:
        data = store.summary("a", "7d", None, dimension)
        groups = data["groups"]
        assert sum(g["total_tokens"] or 0 for g in groups) == 230
        assert sum(g["runs"] for g in groups) == 3
        t = data["totals"]
        assert (t["success"], t["known"], t["final_success"], t["final_known"]) == (1, 2, 1, 1)
        assert (t["task_success"], t["task_known"], t["tasks"]) == (1, 1, 2)
        assert t["cache_ratio"] == 0.5 and t["retry_tokens"] == 115 and t["retries"] == 1
        assert t["measured"] == t["priced"] == 2 and t["cost_usd"] == pytest.approx(0.0005)
        assert t["retry_cost_usd"] == pytest.approx(0.00025)
    assert store.summary("a", "24h", "HUB-2", "role")["events"] == []
    daily = store.summary("a", "24h", None, "model")["totals"]
    assert daily["duration_ms"] == 240000 and daily["elapsed_ms"] == 120000
    assert store.summary("a", "30d", "HUB-2", "role")["totals"]["cost_usd"] is None
    with pytest.raises(ValueError):
        store.ingest(
            "a", "laptop", [event(10, started_at=old - timedelta(days=30), ended_at=old - timedelta(days=30))]
        )
    store.ingest("b", "laptop", [event(i, parent_id=first.event_id) for i in range(10, 64)])
    assert store.summary("b", "24h", None, "model")["totals"]["task_known"] == 0
    assert len(store.summary("b", "24h", None, "model", 50)["events"]) == 4


def _envelope(file: Path, data: dict[str, Any]) -> None:
    hashed = hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    file.write_text(json.dumps({"sha256": hashed, "data": data}))


def _lines(file: Path, *entries: dict[str, Any]) -> None:
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text("".join(json.dumps(e) + "\n" for e in entries))


@pytest.mark.parametrize(
    ("effort", "expected"),
    [("xhigh", "xhigh"), ("ultra", "ultra"), ("unrecognized", "unknown"), (None, "unknown")],
)
def test_explicit_turn_and_dispatch_evidence(tmp_path: Path, effort: str | None, expected: str) -> None:
    sid, tid, sid2 = (str(uuid4()) for _ in range(3))
    now = datetime.now(UTC).isoformat()
    ref = {"session": sid, "turn": tid, "phase": "deployment"}
    task = "task-" + uuid4().hex
    bindings = Bindings.model_validate(
        {
            "tasks": [
                {
                    "task_key": "HUB-1",
                    "codex": [ref],
                    "parent": ref,
                    "dispatch": [task],
                    "retry_roles": ["review-claude"],
                }
            ]
        }
    )

    def entry(kind: str, **payload: Any) -> dict[str, Any]:
        return {"type": kind, "payload": dict(turn_id=tid, session_id=sid, **payload), "timestamp": now}

    def usage(n: int) -> dict[str, Any]:
        return entry(
            "token_usage_record",
            model="gpt-5-demo",
            thread_token_usage={"input_tokens": 99999},
            turn_token_usage={
                "input_tokens": n,
                "cached_input_tokens": 5,
                "cache_write_input_tokens": 0,
                "reasoning_output_tokens": 3,
                "output_tokens": 4,
            },
        )

    _lines(
        tmp_path / f".codex/sessions/2026/01/01/log-{sid}.jsonl",
        entry("event_msg", type="task_started"),
        entry("turn_context", effort=effort),
        usage(10),
        usage(40),
        {"type": "turn_context", "payload": {"turn_id": str(uuid4()), "effort": "minimal"}},
        entry("event_msg", type="task_complete", last_agent_message="personal-text"),
    )
    base = tmp_path / ".local/state/agent-team/evidence" / task
    (base / "runs").mkdir(parents=True)
    _envelope(base / "task.json", {"task_id": task, "title": "HUB-1 personal-text", "mode": "live"})
    for i in (1, 2):
        session = str(uuid4()) if i == 1 else sid2
        rid = "run-" + f"{i:032x}"
        file = base / "runs" / (rid + ".raw")
        file.write_text(
            json.dumps(
                {
                    "total_cost_usd": 0.01,
                    "result": "personal-text",
                    "usage": {"output_tokens_details": {"thinking_tokens": 2}},
                }
            )
        )
        _lines(
            tmp_path / f".claude/projects/project/{session}.jsonl",
            {"type": "assistant", "sessionId": session, "effort": "high", "message": "personal-text"},
        )
        r = {
            "task_id": task,
            "mode": "live",
            "run_id": rid,
            "state": "succeeded",
            "session_id": session,
            "provider": "claude",
            "role": "review-claude",
            "requested_model": "opus",
            "measured_model": "claude-demo",
            "started_at": now,
            "ended_at": now,
            "tokens": {
                "input_tokens": 2,
                "cache_read_input_tokens": 3,
                "cache_creation_input_tokens": 4,
                "output_tokens": 5,
            },
            "raw_sha256": hashlib.sha256(file.read_bytes()).hexdigest(),
            "verdict": {"verdict": "PASS"},
        }
        _envelope(file.with_suffix(".json"), r)
    events = collect(tmp_path, bindings)
    assert len(events) == 3 and events[0].input_tokens == 40 and events[0].effort == expected
    assert (
        events[1].input_tokens == 9
        and events[1].reported_cost_usd == 0.01
        and events[1].reasoning_tokens == 2
    )
    assert events[1].model == "claude-demo" and events[1].requested_model == "opus"
    assert events[2].parent_id == events[0].event_id and events[2].attempt == 2
    assert events[2].step_id == events[1].step_id
    assert all(s not in repr(events) for s in (tid, sid, sid2, "personal-text", str(tmp_path), task))
    file.write_text("changed")
    with pytest.raises(ValueError):
        collect(tmp_path, bindings)


def test_dry_run_and_destination(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    file = tmp_path / "binding.json"
    file.write_text(
        json.dumps({"tasks": [{"task_key": "HUB-1", "records": [event().model_dump(mode="json")]}]})
    )
    monkeypatch.setattr("sys.argv", ["knowgate-usage", str(file)])
    file.chmod(0o644)
    assert main() == 1
    file.chmod(0o600)
    assert main() == 0 and json.loads(capsys.readouterr().out)[0]["task_key"] == "HUB-1"
    key = "kgu_" + secrets.token_urlsafe(32)
    for origin in ("http://example.com", "https://user@example.com", "https://example.com/path"):
        with pytest.raises(ValueError):
            send(Destination(origin=origin, token=key), [event()])

    def post(self: Any, url: str, **kwargs: Any) -> httpx.Response:
        assert url == "https://example.com" + WRITE and not self.follow_redirects
        assert key not in repr(kwargs["json"])
        return httpx.Response(
            200,
            json={"inserted": len(kwargs["json"]["events"]), "duplicates": 0},
            request=httpx.Request("POST", url),
        )

    monkeypatch.setattr(httpx.Client, "post", post)
    assert send(Destination(origin="https://example.com", token=key), [event(i) for i in range(101)]) == {
        "inserted": 101,
        "duplicates": 0,
    }


def test_codex_dispatch_uses_turn_totals_and_detects_cross_import(tmp_path: Path) -> None:
    sid, tid = str(uuid4()), str(uuid4())
    task, run = "task-" + uuid4().hex, "run-" + uuid4().hex
    now = datetime.now(UTC).isoformat()
    base = tmp_path / ".local/state/agent-team/evidence" / task
    (base / "runs").mkdir(parents=True)
    _envelope(base / "task.json", {"task_id": task, "title": "HUB-1 demo", "mode": "live"})
    file = base / "runs" / (run + ".raw")
    file.write_bytes(b"demo")
    data = {
        "mode": "live",
        "state": "failed",
        "task_id": task,
        "run_id": run,
        "role": "review-codex",
        "provider": "codex",
        "measured_model": "unknown",
        "requested_model": "gpt-5-demo",
        "session_id": sid,
        "raw_sha256": hashlib.sha256(file.read_bytes()).hexdigest(),
        "tokens": {"input_tokens": 100, "cached_input_tokens": 70, "output_tokens": 20},
        "started_at": now,
        "ended_at": now,
        "verdict": {"verdict": "UNKNOWN"},
    }
    _envelope(file.with_suffix(".json"), data)
    _lines(
        tmp_path / f".codex/sessions/2026/01/01/log-{sid}.jsonl",
        {"type": "event_msg", "payload": {"type": "task_started", "turn_id": tid}, "timestamp": now},
        {"type": "turn_context", "payload": {"turn_id": tid, "effort": "high"}},
        {
            "type": "token_usage_record",
            "payload": {
                "session_id": sid,
                "turn_id": tid,
                "model": "gpt-5-actual",
                "turn_token_usage": {
                    "input_tokens": 100,
                    "cached_input_tokens": 70,
                    "cache_write_input_tokens": 0,
                    "output_tokens": 20,
                    "reasoning_output_tokens": 8,
                },
            },
        },
        {"type": "event_msg", "payload": {"type": "task_complete", "turn_id": tid}, "timestamp": now},
    )
    mapping = {"task_key": "HUB-1", "dispatch": [task]}
    (record,) = collect(tmp_path, Bindings.model_validate({"tasks": [mapping]}))
    assert (record.model, record.effort, record.result, record.verdict) == (
        "gpt-5-actual",
        "high",
        "failed",
        "UNKNOWN",
    )
    assert record.reasoning_tokens == 8 and record.cached_tokens == 70
    for extra in ({"codex": [{"session": sid, "turn": tid}]}, {"task_key": "HUB-2"}):
        with pytest.raises(ValueError):
            collect(tmp_path, Bindings.model_validate({"tasks": [{**mapping, **extra}]}))
    data["tokens"] = {"input_tokens": 99}
    _envelope(file.with_suffix(".json"), data)
    with pytest.raises(ValueError):
        collect(tmp_path, Bindings.model_validate({"tasks": [mapping]}))


@pytest.mark.parametrize("case", ["invalid_verdict", "no_output", "overlap", "parent"])
def test_partial_dispatch_replay(tmp_path: Path, case: str) -> None:
    task = "task-" + uuid4().hex
    binding = Bindings.model_validate(
        {"tasks": [{"task_key": "HUB-3", "dispatch": [task], "retry_roles": ["review-codex"]}]}
    )
    base = tmp_path / ".local/state/agent-team/evidence" / task
    (base / "runs").mkdir(parents=True)
    _envelope(base / "task.json", {"task_id": task, "mode": "live", "title": "HUB-3"})
    now = datetime.now(UTC)
    ids = ["run-" + uuid4().hex for _ in range(2)]

    def emit(i: int, state: str) -> None:
        path = base / "runs" / (ids[i] + ".raw")
        digest = None
        if case != "no_output" and state != "running":
            path.write_bytes(b"demo")
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
        _envelope(
            path.with_suffix(".json"),
            {
                "task_id": task,
                "run_id": ids[i],
                "mode": "live",
                "role": "review-codex",
                "provider": "codex",
                "started_at": (now - timedelta(seconds=10 - i)).isoformat(),
                "ended_at": None if state == "running" else now.isoformat(),
                "state": state,
                "requested_model": "gpt-5-demo",
                "measured_model": "unknown",
                "raw_sha256": digest,
                "parent_run_id": ids[0] if i and case == "parent" else None,
                "verdict": {"verdict": "INVALID"} if case == "invalid_verdict" and not i else None,
            },
        )

    emit(
        0, "running" if case in ("overlap", "parent") else "interrupted" if case == "no_output" else "failed"
    )
    if case != "no_output":
        emit(1, "succeeded")
    before = collect(tmp_path, binding)
    if case == "no_output":
        assert len(before) == 1 and before[0].result == "interrupted" and before[0].input_tokens is None
    elif case == "invalid_verdict":
        assert before[0].verdict == "INVALID" and before[0].result == "failed" and len(before) == 2
    else:
        emit(0, "failed")
        after = collect(tmp_path, binding)
        if case == "parent":
            assert not before and after[1].parent_id == after[0].event_id
        else:
            assert before == [after[1]] and before[0].attempt == 2
            store = OrchestrationStore(_base_settings(), None)
            assert store.ingest("a", "desktop", before) == 1
            assert store.ingest("a", "desktop", after) == 1


def test_final_step_counted_only_for_last_attempt_group() -> None:
    store = OrchestrationStore(_base_settings(), None)
    first = event(1, result="failed")
    second = event(2, step_id=first.step_id, attempt=2, model="gpt-5-alternate", effort="medium")
    store.ingest("a", "desktop", [first])
    store.ingest("a", "laptop", [second])
    for key in ("device", "model", "effort"):
        data = store.summary("a", "24h", None, key)
        assert sum(g["final_known"] for g in data["groups"]) == data["totals"]["final_known"] == 1
        assert sum(g["success"] for g in data["groups"]) == 1
        assert sum(g["runs"] for g in data["groups"]) == 2


def test_hermes_source_api_collection_and_missing_metrics() -> None:
    private, jwk = _make_rsa_keypair("agent")
    verifier = CloudflareAccessVerifier(
        team_domain="example.cloudflareaccess.com",
        aud="test-aud-123",
        allowed_emails=frozenset({"owner@example.com"}),
        jwks_fetcher=lambda url: {"keys": [jwk]},
    )
    key = "kgu_" + secrets.token_urlsafe(32)
    settings = _base_settings(
        knowgate_status_page_enabled=True,
        knowgate_orchestration_devices={"server": hashlib.sha256(key.encode()).hexdigest()},
    )
    client = TestClient(create_app(settings, status_verifier=verifier))
    viewer = {"Cf-Access-Jwt-Assertion": _sign_cf_jwt(private, kid="agent", email="owner@example.com")}
    writer = {"Authorization": "Bearer " + key}
    rows = [
        {**event().model_dump(mode="json"), "source": "hermes"},
        {
            **event(
                2,
                model="unknown",
                input_tokens=None,
                cached_tokens=None,
                output_tokens=None,
                cache_write_tokens=None,
                reasoning_tokens=None,
            ).model_dump(mode="json"),
            "source": "hermes",
        },
    ]
    for source in ("other", "agent/text"):
        assert (
            client.post(WRITE, headers=writer, json={"events": [{**rows[0], "source": source}]}).status_code
            == 422
        )
    response = client.post(WRITE, headers=writer, json={"events": rows})
    assert response.status_code == 200
    assert response.json() == {"duplicates": 0, "inserted": 2}
    records = collect(Path("."), Bindings.model_validate({"tasks": [{"task_key": "HUB-1", "records": rows}]}))
    assert all(r.source == "hermes" for r in records)
    assert client.post(WRITE, headers=writer, json={"events": rows}).json()["inserted"] == 0
    summary = client.get(READ + "?group=source", headers=viewer).json()
    (group,) = summary["groups"]
    assert (group["label"], group["runs"], group["measured"], group["total_tokens"]) == ("hermes", 2, 1, 115)
    assert group["cost_usd"] is None
    assert {e["device"] for e in summary["events"]} == {"server"}


def test_minimal_measurement_contract_and_replay() -> None:
    key = "kgu_" + secrets.token_urlsafe(32)
    cfg = _base_settings(
        knowgate_status_page_enabled=True,
        knowgate_orchestration_devices={"testdevice": hashlib.sha256(key.encode()).hexdigest()},
    )
    private, jwk = _make_rsa_keypair("nonce")
    verifier = CloudflareAccessVerifier(
        team_domain="example.cloudflareaccess.com",
        aud="test-aud-123",
        allowed_emails=frozenset({"owner@example.com"}),
        jwks_fetcher=lambda _: {"keys": [jwk]},
    )
    app = create_app(cfg, status_verifier=verifier)
    client = TestClient(app)
    reader = {"Cf-Access-Jwt-Assertion": _sign_cf_jwt(private, kid="nonce", email="owner@example.com")}
    writer = {"Authorization": "Bearer " + key}
    nonce = str(uuid4())
    headers = {**writer, "Idempotency-Key": nonce}
    sample = event(effort="ultra")
    minimal = MinimalUsage.from_run(sample).model_dump(mode="json")
    assert set(minimal) == {"task_key", "model", "effort", "tokens"}
    assert client.post(WRITE, json=minimal, headers=reader).status_code == 401
    assert client.post(WRITE, json=minimal, headers=writer).status_code == 422
    for value in ("", "sensitive-label", "f" * 64, str(uuid4()) + "-extra"):
        resp = client.post(WRITE, json=minimal, headers={**writer, "Idempotency-Key": value})
        assert resp.status_code == 422 and "sensitive-label" not in resp.text
    both = [*writer.items(), ("Idempotency-Key", nonce), ("Idempotency-Key", str(uuid4()))]
    assert client.post(WRITE, json=minimal, headers=both).status_code == 422
    for invalid in (
        {**minimal, "events": []},
        *(
            {**minimal, k: "sensitive-label"}
            for k in ("title", "device", "role", "session", "path", "ended_at")
        ),
        *(
            {**minimal, "tokens": {**minimal["tokens"], k: v}}
            for k, v in (
                ("input", True),
                ("output", "9"),
                ("input", None),
                ("cached", 90),
                ("reasoning", 16),
                ("text", "sensitive-label"),
                ("output", -1),
            )
        ),
        {**minimal, "tokens": {}},
        {**minimal, "model": "sensitive-label"},
        {**minimal, "effort": "sensitive-label"},
    ):
        resp = client.post(WRITE, json=invalid, headers=headers)
        assert resp.status_code == 422 and "sensitive-label" not in resp.text
    normal = {"events": [sample.model_dump(mode="json")]}
    assert client.post(WRITE, json=normal, headers=writer).json()["inserted"] == 1
    before = client.get(READ, headers=reader).json()
    assert client.post(WRITE, json=minimal, headers=headers).json() == {"inserted": 1, "duplicates": 0}
    assert client.post(WRITE, json=minimal, headers=headers).json() == {"inserted": 0, "duplicates": 1}
    assert client.post(WRITE, json={**minimal, "effort": "low"}, headers=headers).status_code == 409
    after = client.get(READ, headers=reader).json()
    assert before.pop("minimal")["runs"] == 0
    result = after.pop("minimal")
    assert before == after
    assert result == {"tasks": 1, "runs": 1, "total_tokens": 115, "groups": [{**minimal, "runs": 1}]}
    assert nonce not in str(app.state.orchestration_store.memory) and nonce not in str(result)
    assert client.get(READ + "?task=HUB-2", headers=reader).json()["minimal"]["runs"] == 0


def test_minimal_memory_concurrency_retention_and_isolation() -> None:
    from dataclasses import replace

    from knowgate.status.orchestration import _Received

    store = OrchestrationStore(_base_settings(), object())
    value = MinimalUsage.from_run(event())
    same = str(uuid4())
    with ThreadPoolExecutor(4) as pool:
        assert sum(pool.map(lambda _: store.ingest_minimal("a", same, value), range(12))) == 1
    assert store.ingest_minimal("b", same, value) == 1
    assert store.ingest_minimal("a", str(uuid4()), value) == 1
    assert store.summary("b", "24h", None, "source")["minimal"]["runs"] == 1
    for days, runs in [(3, 2), (31, 0)]:
        for key, (device, entry, cost) in store.memory.items():
            assert isinstance(entry, _Received) and not device and cost is None
            store.memory[key] = (
                device,
                replace(entry, ended_at=datetime.now(UTC) - timedelta(days=days)),
                cost,
            )
        for window in ("24h", "7d", "30d"):
            data = store.summary("a", window, None, "device")
            assert data["minimal"]["runs"] == runs
            assert data["minimal"]["total_tokens"] == 115 * runs
            assert not data["events"] and not data["groups"] and data["totals"]["runs"] == 0
