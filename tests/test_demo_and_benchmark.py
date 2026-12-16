from __future__ import annotations

import json

from fastapi.testclient import TestClient

from knowgate.api.app import create_app
from knowgate.config import Settings
from knowgate.eval.runner import build_benchmark_payload, check_release_gate, format_markdown_report, run_benchmark


def test_benchmark_payload_includes_latency_cost_and_failure_taxonomy() -> None:
    naive, kg, gate_cfg = run_benchmark(suite="eng_ops")
    assert check_release_gate(kg, gate_cfg) == []
    assert kg.passed == kg.total and kg.total >= 50
    assert naive.passed < kg.passed
    assert naive.acl_leak_rate > 0.0
    assert kg.acl_leak_rate == 0.0

    payload = build_benchmark_payload(naive, kg, gate_cfg)
    assert payload["gate_passed"] is True
    assert payload["suite"] == "eng_ops"
    assert len(payload["categories"]) == 7
    assert payload["naive"]["p95_ms"] >= payload["naive"]["p50_ms"] >= 0.0
    assert payload["knowgate"]["p95_ms"] >= payload["knowgate"]["p50_ms"] >= 0.0
    assert payload["naive"]["failure_count"] > 0
    assert "NO_ABSTAIN" in payload["naive"]["failure_taxonomy"]
    assert payload["knowgate"]["failure_count"] == 0

    md = format_markdown_report(naive, kg, gate_cfg)
    assert "지연시간 (P50 / P95)" in md
    assert "Baseline A 실패 분류" in md


def test_demo_console_and_evals_latest_work_in_local_demo_mode() -> None:
    app = create_app(
        Settings(
            _env_file=None,
            knowgate_deployment="local",
            knowgate_storage_backend="memory",
            knowgate_embed_provider="deterministic",
            knowgate_chat_provider="deterministic",
            knowgate_auth_mode="demo",
            knowgate_auto_seed=True,
        )
    )
    client = TestClient(app)

    r_html = client.get("/demo")
    assert r_html.status_code == 200
    assert "KnowGate — Production RAG Demo Console" in r_html.text
    assert "btn-create-doc" in r_html.text
    assert "btn-sim-drift" in r_html.text
    csp = r_html.headers.get("content-security-policy", "")
    assert "script-src 'self'" in csp
    assert "unsafe-inline" not in csp

    r_js = client.get("/demo/app.js")
    assert r_js.status_code == 200
    assert "/api/v1/evals/latest" in r_js.text

    r_css = client.get("/demo/app.css")
    assert r_css.status_code == 200

    # 데모 모드에서 일반 역할도 캐시된 최신 벤치마크 비교표 조회 가능
    r_eval = client.get("/api/v1/evals/latest?suite=eng_ops", headers={"X-Demo-Roles": "dev_general"})
    assert r_eval.status_code == 200
    body = r_eval.json()
    assert body["gate_passed"] is True
    assert body["knowgate"]["passed"] == body["knowgate"]["total"]
    assert body["naive"]["failure_count"] > 0

    # refresh=true는 sec_admin 권한 필요
    r_ref_deny = client.get("/api/v1/evals/latest?suite=eng_ops&refresh=true", headers={"X-Demo-Roles": "dev_general"})
    assert r_ref_deny.status_code == 403
    r_ref_ok = client.get("/api/v1/evals/latest?suite=eng_ops&refresh=true", headers={"X-Demo-Roles": "sec_admin"})
    assert r_ref_ok.status_code == 200


def test_demo_console_fail_closed_in_server_and_token_modes() -> None:
    api_tok = "demo-fail-closed-token-0123456789abcdef"
    app_srv = create_app(
        Settings(
            _env_file=None,
            knowgate_deployment="server",
            knowgate_storage_backend="memory",
            knowgate_embed_provider="deterministic",
            knowgate_chat_provider="deterministic",
            knowgate_auth_mode="token",
            knowgate_api_tokens=json.dumps({api_tok: {"user_id": "u1", "roles": ["dev_general"], "tenant_id": "default"}}),
            knowgate_auto_seed=False,
        )
    )
    c_srv = TestClient(app_srv)
    assert c_srv.get("/demo").status_code == 404
    assert c_srv.get("/demo/app.js").status_code == 404
    assert c_srv.get("/demo/app.css").status_code == 404
    # server 모드에서 일반 사용자 토큰은 /api/v1/evals/latest 접근 불가(403)
    assert c_srv.get("/api/v1/evals/latest", headers={"Authorization": f"Bearer {api_tok}"}).status_code == 403


def test_postgres_local_demo_auto_seeds_once_idempotently(monkeypatch) -> None:
    from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
    from knowgate.api import app as app_mod

    shared_repo = InMemoryKnowledgeRepository()
    monkeypatch.setattr(app_mod, "_build_postgres_repo", lambda *_args, **_kwargs: shared_repo)

    cfg = Settings(
        _env_file=None,
        knowgate_deployment="local",
        knowgate_storage_backend="postgres",
        knowgate_embed_provider="deterministic",
        knowgate_chat_provider="deterministic",
        knowgate_auth_mode="demo",
        knowgate_auto_seed=True,
    )

    with TestClient(create_app(cfg)) as client:
        assert client.get("/health").status_code == 200
        first_count = len(shared_repo.list_documents(tenant_id="default", workspace_id="eng-ops"))
        assert first_count == 10

    # 두 번째 기동(컨테이너 재시작) 시 기존 문서가 있으면 중복 적재하지 않는다.
    with TestClient(create_app(cfg)) as client:
        assert client.get("/health").status_code == 200
        second_count = len(shared_repo.list_documents(tenant_id="default", workspace_id="eng-ops"))
        assert second_count == first_count


def test_postgres_auto_seed_blocked_in_token_or_custom_workspace(monkeypatch) -> None:
    from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
    from knowgate.api import app as app_mod

    repo_token = InMemoryKnowledgeRepository()
    monkeypatch.setattr(app_mod, "_build_postgres_repo", lambda *_args, **_kwargs: repo_token)
    with TestClient(
        create_app(
            Settings(
                _env_file=None,
                knowgate_deployment="local",
                knowgate_storage_backend="postgres",
                knowgate_embed_provider="deterministic",
                knowgate_chat_provider="deterministic",
                knowgate_auth_mode="token",
                knowgate_auto_seed=True,
            )
        )
    ):
        assert repo_token.list_documents(tenant_id="default", workspace_id="eng-ops") == []

    repo_custom = InMemoryKnowledgeRepository()
    monkeypatch.setattr(app_mod, "_build_postgres_repo", lambda *_args, **_kwargs: repo_custom)
    with TestClient(
        create_app(
            Settings(
                _env_file=None,
                knowgate_deployment="local",
                knowgate_storage_backend="postgres",
                knowgate_embed_provider="deterministic",
                knowgate_chat_provider="deterministic",
                knowgate_auth_mode="demo",
                knowgate_default_workspace="main",
                knowgate_auto_seed=True,
            )
        )
    ):
        assert repo_custom.list_documents(tenant_id="default", workspace_id="eng-ops") == []
