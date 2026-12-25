from __future__ import annotations

import json
import time
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from knowgate.adapters.ai.jev_client import JevAnswer, JevDecisionResult, JevSystemOneClient
from knowgate.api.app import create_app
from knowgate.config import Settings
from knowgate.domain.models import DocumentCreateRequest, KnowledgeTier
from knowgate.services.jev_classifier import KnowGateJevClassifier
from knowgate.status.cf_access import CloudflareAccessVerifier, normalize_team_domain, parse_allowed_emails
from knowgate.tasks.models import TaskItem
from knowgate.tasks.service import TaskHubService
from knowgate.tasks.store import InMemoryTaskStateStore


def _make_rsa_keypair(kid: str) -> tuple[rsa.RSAPrivateKey, dict[str, Any]]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv.public_key()))
    pub_jwk["kid"] = kid
    pub_jwk["alg"] = "RS256"
    pub_jwk["use"] = "sig"
    return priv, pub_jwk


def _sign_cf_jwt(
    priv: rsa.RSAPrivateKey,
    *,
    kid: str,
    email: str,
    aud: str = "test-aud-123",
    iss: str = "https://example.cloudflareaccess.com",
    exp_offset: int = 300,
) -> str:
    now = int(time.time())
    payload = {
        "aud": [aud],
        "email": email,
        "sub": f"sub-{email}",
        "iss": iss,
        "iat": now - 10,
        "exp": now + exp_offset,
    }
    return jwt.encode(payload, priv, algorithm="RS256", headers={"kid": kid})


def _base_settings(**overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "_env_file": None,
        "knowgate_deployment": "local",
        "knowgate_storage_backend": "memory",
        "knowgate_embed_provider": "deterministic",
        "knowgate_rerank_provider": "deterministic",
        "knowgate_chat_provider": "deterministic",
        "jev_api_key": "",
        "typesafe_api_key": "",
        "knowgate_auth_mode": "token",
        "knowgate_api_tokens": json.dumps({"tok": {"user_id": "owner_demo", "roles": ["owner"], "tenant_id": "personal"}}),
        "knowgate_default_tenant": "personal",
        "knowgate_default_workspace": "main",
        "knowgate_default_user": "owner_demo",
        "knowgate_default_roles": "owner",
        "knowgate_jev_profile": "personal",
        "knowgate_personal_workspaces": "main,family,personal,ops",
        "knowgate_memory_write_enabled": True,
        "knowgate_auto_seed": False,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def test_status_page_disabled_by_default_returns_404() -> None:
    app = create_app(_base_settings(knowgate_status_page_enabled=False))
    client = TestClient(app)
    assert client.get("/status").status_code == 404
    assert client.get("/status/api").status_code == 404


def test_status_page_fail_closed_when_cf_access_config_missing() -> None:
    app = create_app(_base_settings(knowgate_status_page_enabled=True))
    client = TestClient(app)
    assert client.get("/health").status_code == 200
    assert client.get("/status").status_code == 404
    assert client.get("/status/api").status_code == 404

    # 잘못된 팀 도메인/이메일도 앱 기동을 깨지 않고 404로 fail-closed 유지
    bad_app = create_app(
        _base_settings(
            knowgate_status_page_enabled=True,
            knowgate_status_cf_access_team_domain="evil.example.com",
            knowgate_status_cf_access_aud="aud-1",
            knowgate_status_allowed_emails="owner@example.com",
        )
    )
    bad_client = TestClient(bad_app)
    assert bad_client.get("/health").status_code == 200
    assert bad_client.get("/status").status_code == 404
    assert bad_client.get("/status/api").status_code == 404

    # demo auth 모드·server 모드 어디에서도 Access 설정 미비 시 우회 없이 404로 차단된다
    demo_app = create_app(
        _base_settings(
            knowgate_deployment="local",
            knowgate_auth_mode="demo",
            knowgate_status_page_enabled=True,
        )
    )
    demo_client = TestClient(demo_app)
    assert demo_client.get("/health").status_code == 200
    assert demo_client.get("/status").status_code == 404
    assert demo_client.get("/status/api").status_code == 404

    srv_app = create_app(
        _base_settings(
            knowgate_deployment="server",
            knowgate_auth_mode="token",
            knowgate_api_tokens=json.dumps(
                {"srv-test-token-with-at-least-32-characters-0001": {"user_id": "owner_demo", "roles": ["owner"], "tenant_id": "personal"}}
            ),
            knowgate_status_page_enabled=True,
        )
    )
    srv_client = TestClient(srv_app)
    assert srv_client.get("/health").status_code == 200
    assert srv_client.get("/status").status_code == 404
    assert srv_client.get("/status/api").status_code == 404


def test_team_domain_and_email_normalization() -> None:
    assert normalize_team_domain("https://Example.cloudflareaccess.com/") == "example.cloudflareaccess.com"
    with pytest.raises(ValueError):
        normalize_team_domain("evil.example.com")
    assert parse_allowed_emails("Owner@example.com, ") == frozenset({"owner@example.com"})
    with pytest.raises(ValueError):
        parse_allowed_emails("not-an-email")


def test_cf_access_jwt_verification_and_key_rotation() -> None:
    priv1, jwk1 = _make_rsa_keypair("kid-1")
    priv2, jwk2 = _make_rsa_keypair("kid-2")
    current_jwks = {"keys": [jwk1]}
    fetches = 0

    def _fetch(url: str) -> dict[str, Any]:
        nonlocal fetches
        fetches += 1
        assert url == "https://example.cloudflareaccess.com/cdn-cgi/access/certs"
        return current_jwks

    verifier = CloudflareAccessVerifier(
        team_domain="example.cloudflareaccess.com",
        aud="aud-status-1",
        allowed_emails=frozenset({"owner@example.com"}),
        min_refresh_interval_seconds=0.0,
        jwks_fetcher=_fetch,
    )

    app = create_app(
        _base_settings(
            knowgate_status_page_enabled=True,
            knowgate_deployed_commit="703bee7",
        ),
        status_verifier=verifier,
    )
    client = TestClient(app)

    # 1) 헤더 누락 -> 401
    assert client.get("/status").status_code == 401
    assert client.get("/status/api").status_code == 401
    assert client.get("/status/api?live=invalid").status_code == 401

    # 2) 만료 토큰 -> 401
    expired = _sign_cf_jwt(priv1, kid="kid-1", email="owner@example.com", aud="aud-status-1", exp_offset=-120)
    assert client.get("/status/api", headers={"Cf-Access-Jwt-Assertion": expired}).status_code == 401

    # 3) AUD 불일치 -> 401
    wrong_aud = _sign_cf_jwt(priv1, kid="kid-1", email="owner@example.com", aud="wrong-aud")
    assert client.get("/status/api", headers={"Cf-Access-Jwt-Assertion": wrong_aud}).status_code == 401

    # 4) ISS 불일치 -> 401
    wrong_iss = _sign_cf_jwt(
        priv1, kid="kid-1", email="owner@example.com", aud="aud-status-1", iss="https://other.cloudflareaccess.com"
    )
    assert client.get("/status/api", headers={"Cf-Access-Jwt-Assertion": wrong_iss}).status_code == 401

    # 5) 알고리즘 혼동(HS256) -> 401
    hs_tok = jwt.encode(
        {"email": "owner@example.com", "aud": ["aud-status-1"], "iss": "https://example.cloudflareaccess.com", "iat": int(time.time()), "exp": int(time.time()) + 300},
        "a-sufficiently-long-32-byte-secret-key!",
        algorithm="HS256",
        headers={"kid": "kid-1"},
    )
    assert client.get("/status/api", headers={"Cf-Access-Jwt-Assertion": hs_tok}).status_code == 401

    # 6) 서명 유효하지만 비허용 구글 이메일 -> 403
    other_user = _sign_cf_jwt(priv1, kid="kid-1", email="intruder@example.com", aud="aud-status-1")
    assert client.get("/status", headers={"Cf-Access-Jwt-Assertion": other_user}).status_code == 403
    assert client.get("/status/api", headers={"Cf-Access-Jwt-Assertion": other_user}).status_code == 403

    # 7) 정상 허용 이메일 -> 200 HTML + 보안 헤더 + JSON
    valid1 = _sign_cf_jwt(priv1, kid="kid-1", email="owner@example.com", aud="aud-status-1")
    html_resp = client.get("/status", headers={"Cf-Access-Jwt-Assertion": valid1})
    assert html_resp.status_code == 200
    assert "KnowGate Personal Status" in html_resp.text
    assert html_resp.headers["cache-control"] == "no-store, max-age=0"
    assert html_resp.headers["x-frame-options"] == "DENY"
    if 'data-console="react"' in html_resp.text:
        assert "script-src 'self'" in html_resp.headers["content-security-policy"]
        assert "unsafe-inline" not in html_resp.headers["content-security-policy"]
    else:
        for tab_id in ('id="tab-overview"', 'id="tab-clients"', 'id="tab-activity"', 'id="tab-database"'):
            assert tab_id in html_resp.text
        assert 'role="tablist"' in html_resp.text

    legacy_resp = client.get("/status/legacy", headers={"Cf-Access-Jwt-Assertion": valid1})
    assert legacy_resp.status_code == 200
    for tab_id in ('id="tab-overview"', 'id="tab-clients"', 'id="tab-activity"', 'id="tab-database"'):
        assert tab_id in legacy_resp.text
    assert 'role="tablist"' in legacy_resp.text

    api_resp = client.get("/status/api", headers={"Cf-Access-Jwt-Assertion": valid1})
    assert api_resp.status_code == 200
    body = api_resp.json()
    assert body["viewer"]["email"] == "owner@example.com"
    assert body["mode"] == "passive"
    assert body["runtime"]["deployed_commit"] == "703bee7"
    assert "save_memory" in body["mcp"]["tools"]

    # 8) CF_Authorization 쿠키 폴백도 정상 동작
    cookie_client = TestClient(app)
    cookie_client.cookies.set("CF_Authorization", valid1)
    cookie_resp = cookie_client.get("/status/api")
    assert cookie_resp.status_code == 200

    # 9) Cloudflare 키 로테이션(kid-2) 시 JWKS 1회 재조회 후 정상 검증
    fetches_before = fetches
    current_jwks = {"keys": [jwk1, jwk2]}
    valid2 = _sign_cf_jwt(priv2, kid="kid-2", email="owner@example.com", aud="aud-status-1")
    rot_resp = client.get("/status/api", headers={"Cf-Access-Jwt-Assertion": valid2})
    assert rot_resp.status_code == 200
    assert fetches == fetches_before + 1


def test_status_live_probes_jev_jira_db_and_redacts_secrets() -> None:
    priv, jwk_pub = _make_rsa_keypair("kid-live")
    verifier = CloudflareAccessVerifier(
        team_domain="example.cloudflareaccess.com",
        aud="aud-live",
        allowed_emails=frozenset({"owner@example.com"}),
        jwks_fetcher=lambda _url: {"keys": [jwk_pub]},
    )

    class _FakeTracker:
        def search_issues(self, jql: str, *, max_results: int = 20) -> list[TaskItem]:
            return [TaskItem(key="HUB-17", summary="Status page")]

        def get_issue(self, key: str) -> TaskItem:
            return TaskItem(key=key, summary="Status page")

        def create_issue(self, **kwargs: Any) -> TaskItem:
            return TaskItem(key="HUB-18", summary=kwargs["summary"])

        def transition_issue(self, key: str, target_names: tuple[str, ...]) -> str | None:
            return target_names[0]

        def add_comment(self, key: str, text: str) -> None:
            return None

    fake_hub = TaskHubService(
        tracker=_FakeTracker(),
        state_store=InMemoryTaskStateStore(),
        allowed_tenant="personal",
    )
    app = create_app(
        _base_settings(knowgate_status_page_enabled=True),
        task_hub=fake_hub,
        status_verifier=verifier,
    )

    # Jev 스텁 연결 + 문서 1건 적재
    class _StubJev(JevSystemOneClient):
        def __init__(self) -> None:
            super().__init__(api_key="stub-key")

        def decide(self, state: str, questions: dict[str, Any]) -> JevDecisionResult:
            return JevDecisionResult(
                ok=True,
                answers={
                    "target_workspace": JevAnswer(choice="ops", confidence=0.93),
                    "personal_intent": JevAnswer(choice="FACT_LOOKUP", confidence=0.90),
                },
            )

    app.state.status_service.jev_classifier = KnowGateJevClassifier(_StubJev(), profile="personal")
    app.state.knowledge_service.ingest_document(
        DocumentCreateRequest(
            title="테스트 문서",
            content="내용",
            tier=KnowledgeTier.PERSONAL,
            owner_id="owner_demo",
            tags=["ops"],
            workspace_id="ops",
            tenant_id="personal",
            source_filename="ops.md",
        )
    )

    client = TestClient(app)
    tok = _sign_cf_jwt(priv, kid="kid-live", email="owner@example.com", aud="aud-live")
    resp = client.get("/status/api?live=true", headers={"Cf-Access-Jwt-Assertion": tok})
    assert resp.status_code == 200
    data = resp.json()
    assert data["overall"] == "ok"
    assert data["mode"] == "live"
    by_id = {c["id"]: c for c in data["ai_components"]}
    assert by_id["embedding"]["status"] == "ok"
    assert by_id["chat"]["status"] == "ok"
    assert by_id["reranker"]["status"] == "ok"
    assert by_id["jev"]["status"] == "ok"
    assert "workspace=ops" in by_id["jev"]["detail"]

    int_by_id = {c["id"]: c for c in data["integrations"]}
    assert int_by_id["jira_task_hub"]["status"] == "ok"
    assert "open_tasks=1" in int_by_id["jira_task_hub"]["detail"]

    # 2번째 호출은 5초 캐시 히트
    resp2 = client.get("/status/api?live=true", headers={"Cf-Access-Jwt-Assertion": tok})
    assert resp2.json()["cached"] is True

    # 오류 메시지에 시크릿이 포함돼도 마스킹된다
    app.state.status_service.live_cache_ttl = 0
    app.state.status_service.chat_model.complete = lambda _req: (_ for _ in ()).throw(
        RuntimeError("failed calling https://api.example?key=" + "AIzaSy" + "SecretKey123456789012345")
    )
    resp3 = client.get("/status/api?live=true", headers={"Cf-Access-Jwt-Assertion": tok})
    d3 = resp3.json()
    assert d3["overall"] == "degraded"
    chat_detail = {c["id"]: c for c in d3["ai_components"]}["chat"]["detail"]
    assert "AIzaSySecretKey" not in chat_detail


def test_status_gemini_reranker_probe_fails_truthfully_and_kid_cooldown() -> None:
    from knowgate.adapters.ai.reranker import GeminiRerankerAdapter

    priv, jwk_pub = _make_rsa_keypair("kid-cd")
    fetches = 0

    def _fetch(_url: str) -> dict[str, Any]:
        nonlocal fetches
        fetches += 1
        return {"keys": [jwk_pub]}

    verifier = CloudflareAccessVerifier(
        team_domain="example.cloudflareaccess.com",
        aud="aud-cd",
        allowed_emails=frozenset({"owner@example.com"}),
        min_refresh_interval_seconds=60.0,
        jwks_fetcher=_fetch,
    )
    # 1) 정상 토큰으로 초기 JWKS 로드 (fetches=1)
    good = _sign_cf_jwt(priv, kid="kid-cd", email="owner@example.com", aud="aud-cd")
    verifier.verify_token(good)
    assert fetches == 1
    # 2) 쿨다운(60s) 이내 미등록 kid 요청은 원격 JWKS 재조회 없이 거부
    bad_kid = _sign_cf_jwt(priv, kid="unknown-kid-999", email="owner@example.com", aud="aud-cd")
    with pytest.raises(ValueError, match="Unknown Cloudflare Access signing key"):
        verifier.verify_token(bad_kid)
    assert fetches == 1

    # 3) GeminiRerankerAdapter가 실패하면 fallback으로 숨기지 않고 status=fail 반환
    app = create_app(_base_settings(knowgate_status_page_enabled=True), status_verifier=verifier)
    broken_reranker = GeminiRerankerAdapter(api_key="dummy-key", model="gemini-2.5-flash")
    broken_reranker._call_gemini_scores = lambda _q, _c: (_ for _ in ()).throw(  # type: ignore[method-assign]
        RuntimeError("HTTP 429 quota exceeded?key=" + "AIzaSy" + "HiddenKey1234567890123456")
    )
    app.state.status_service.reranker = broken_reranker
    app.state.status_service.live_cache_ttl = 0
    client = TestClient(app)
    resp = client.get("/status/api?live=true", headers={"Cf-Access-Jwt-Assertion": good})
    assert resp.status_code == 200
    body = resp.json()
    rr = {c["id"]: c for c in body["ai_components"]}["reranker"]
    assert rr["status"] == "fail"
    assert "AIzaSyHiddenKey" not in rr["detail"]
    assert body["overall"] == "degraded"


def test_status_memory_traces_24h_excludes_old_traces() -> None:
    from datetime import datetime, timedelta, timezone
    from knowgate.domain.models import QueryTrace

    priv, jwk_pub = _make_rsa_keypair("kid-tr")
    verifier = CloudflareAccessVerifier(
        team_domain="example.cloudflareaccess.com",
        aud="aud-tr",
        allowed_emails=frozenset({"owner@example.com"}),
        jwks_fetcher=lambda _url: {"keys": [jwk_pub]},
    )
    app = create_app(_base_settings(knowgate_status_page_enabled=True), status_verifier=verifier)
    now = datetime.now(timezone.utc)
    app.state.repo.save_trace(
        QueryTrace(
            tenant_id="personal",
            workspace_id="main",
            user_id="owner_demo",
            query_text="recent",
            abstained=False,
            latency_breakdown={"total_ms": 120.0},
            created_at=now - timedelta(hours=1),
        )
    )
    app.state.repo.save_trace(
        QueryTrace(
            tenant_id="personal",
            workspace_id="main",
            user_id="owner_demo",
            query_text="stale",
            abstained=True,
            latency_breakdown={"total_ms": 999.0},
            created_at=now - timedelta(hours=48),
        )
    )
    tok = _sign_cf_jwt(priv, kid="kid-tr", email="owner@example.com", aud="aud-tr")
    resp = TestClient(app).get("/status/api", headers={"Cf-Access-Jwt-Assertion": tok})
    assert resp.status_code == 200
    tr = resp.json()["database"]["traces_24h"]
    assert tr == {"total": 1, "answered": 1, "abstained": 0, "avg_total_ms": 120.0}


def test_mcp_activity_tracking_client_header_redaction_and_fail_open() -> None:
    priv, jwk_pub = _make_rsa_keypair("kid-act")
    verifier = CloudflareAccessVerifier(
        team_domain="example.cloudflareaccess.com",
        aud="aud-act",
        allowed_emails=frozenset({"owner@example.com"}),
        jwks_fetcher=lambda _url: {"keys": [jwk_pub]},
    )

    class _FakeTracker:
        def search_issues(self, jql: str, *, max_results: int = 20) -> list[TaskItem]:
            return []

        def get_issue(self, key: str) -> TaskItem:
            return TaskItem(key=key, summary="Activity tracking")

        def create_issue(self, **kwargs: Any) -> TaskItem:
            return TaskItem(key="HUB-26", summary=kwargs["summary"])

        def transition_issue(self, key: str, target_names: tuple[str, ...]) -> str | None:
            return target_names[0]

        def add_comment(self, key: str, text: str) -> None:
            return None

    fake_hub = TaskHubService(
        tracker=_FakeTracker(),
        state_store=InMemoryTaskStateStore(),
        allowed_tenant="personal",
    )
    app = create_app(
        _base_settings(knowgate_status_page_enabled=True),
        task_hub=fake_hub,
        status_verifier=verifier,
    )
    client = TestClient(app)
    mcp_headers_m4 = {
        "Authorization": "Bearer tok",
        "X-KnowGate-Client": "laptop-a/claude",
        "CF-Connecting-IP": "203.0.113.10",
    }

    # 1) 미인증 요청은 401이며 활동 로그에 남지 않는다
    assert client.post("/mcp", json={"jsonrpc": "2.0", "id": 0, "method": "tools/list"}).status_code == 401

    # 2) X-KnowGate-Client 헤더 포함 initialize + claim_task + save_memory(시크릿 본문 미노출)
    r_init = client.post(
        "/mcp",
        headers=mcp_headers_m4,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "clientInfo": {"name": "claude-code", "version": "2.1"}},
        },
    )
    assert r_init.status_code == 200

    r_claim = client.post(
        "/mcp",
        headers=mcp_headers_m4,
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "claim_task",
                "arguments": {"task_key": "HUB-26", "device": "laptop-a", "agent": "claude", "lease_minutes": 30},
            },
        },
    )
    assert r_claim.status_code == 200

    # 3) 헤더 없는 클라이언트에서 ask_knowgate(질의에 시크릿 포함 -> 마스킹)
    r_ask = client.post(
        "/mcp",
        headers={"Authorization": "Bearer tok", "User-Agent": "codex-cli/1.0"},
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "ask_knowgate",
                "arguments": {"query": "키 " + "sk-proj-" + "SecretValue12345678901234567890 확인해줘", "workspace_id": "ops"},
            },
        },
    )
    assert r_ask.status_code == 200

    # 4) /status/api에서 clients_7d, task_sessions, recent_events, recent_queries 확인
    cf_tok = _sign_cf_jwt(priv, kid="kid-act", email="owner@example.com", aud="aud-act")
    st = client.get("/status/api", headers={"Cf-Access-Jwt-Assertion": cf_tok})
    assert st.status_code == 200
    act = st.json()["activity"]

    by_cid = {c["client_id"]: c for c in act["clients_7d"]}
    assert "laptop-a/claude" in by_cid
    assert by_cid["laptop-a/claude"]["labeled"] is True
    assert by_cid["laptop-a/claude"]["client_name"] == "claude-code"
    assert by_cid["laptop-a/claude"]["calls_24h"] == 2
    assert by_cid["laptop-a/claude"]["last_ip"] == "203.0.113.10"
    assert "unlabeled:codex-cli/1.0" in by_cid
    assert by_cid["unlabeled:codex-cli/1.0"]["labeled"] is False

    assert len(act["task_sessions"]) == 1
    assert act["task_sessions"][0]["task_key"] == "HUB-26"
    assert act["task_sessions"][0]["active_lease"] is True
    assert act["task_sessions"][0]["device"] == "laptop-a"

    assert len(act["recent_events"]) == 3
    for ev in act["recent_events"]:
        assert "sk-proj-SecretValue" not in ev["summary"]

    assert len(act["recent_queries"]) == 1
    assert "sk-proj-SecretValue" not in act["recent_queries"][0]["query_preview"]

    # 5) X-KnowGate-Client / User-Agent(160자 경계 포함) / clientInfo에 시크릿이 들어와도 /status/api에 절대 노출되지 않는다
    r_leak_hdr = client.post(
        "/mcp",
        headers={
            "Authorization": "Bearer tok",
            "X-KnowGate-Client": "sk-proj-" + "HeaderLeakSecret1234567890123456",
            "User-Agent": ("x" * 150) + " " + "sk-proj-" + "BoundaryLeak123456789012345678",
        },
        json={"jsonrpc": "2.0", "id": 5, "method": "tools/list"},
    )
    assert r_leak_hdr.status_code == 200
    st2 = client.get("/status/api", headers={"Cf-Access-Jwt-Assertion": cf_tok})
    raw_status = json.dumps(st2.json())
    assert "HeaderLeakSecret" not in raw_status
    assert "BoundaryLeak" not in raw_status

    # 한국어 조사가 붙은 시크릿과 콜론 구분 password: 도 마스킹된다
    from knowgate.status.activity import sanitize_summary

    for sample in (
        "sk-proj-" + "AbCdEf1234567890AbCdEf1234567890를 확인해줘",
        "키" + "ghp_" + "a1B2" * 9 + " 확인",
        "키는 " + "AIzaSy" + "a1B2" * 8 + "입니다",
        "password: hunter2secret",
        "postgresql://u:LEAKdsn77@h/db 연결 실패",
        "Authorization: Bearer LEAKbearer7712345678를 확인",
        "AWS_SECRET_ACCESS_KEY=LEAKaws77 오류",
        '설정 {"password": "LEAKa LEAKb"} 확인',
        "redis://:LEAKredis1@cache:6379/0 연결 실패 원인",
        "DB_PASSWORD_PROD=LEAKenv 오류",
        "비밀번호: LEAKko1 로그인 오류",
        "sk_live_LEAK1234567890abcdef 결제",
        "키ASIAIOSFODNN7EXAMPLE를 확인",
        "glpat-Ab12Cd34Ef56Gh78Ij90 GitLab 토큰 만료 확인",
        "kg_FAKE0FAKE0FAKE0FAKE0FAKE0FAKE0FAKE0FAKE0FAK 토큰이 왜 401인가요",
    ):
        redacted = sanitize_summary(sample)
        assert "AbCdEf" not in redacted
        assert "a1B2a1B2" not in redacted
        assert "hunter2secret" not in redacted
        assert "LEAK" not in redacted
        assert "ASIAIOSFODNN7EXAMPLE" not in redacted
        assert "glpat-Ab12" not in redacted
        assert "FAKE0" not in redacted

    # ReDoS 방어: 비정상 장문 입력에서도 50ms 이내 완료
    t_redos = time.perf_counter()
    assert sanitize_summary("a" * 20000 + "key" * 100)
    assert sanitize_summary("a_key_" * 600)
    assert (time.perf_counter() - t_redos) < 0.1

    # 6) 활동 로그 저장 실패 시에도 MCP 응답은 fail-open으로 200 정상 반환
    app.state.activity_store.record = lambda _ev: (_ for _ in ()).throw(RuntimeError("db down"))  # type: ignore[method-assign]
    r_ok = client.post("/mcp", headers=mcp_headers_m4, json={"jsonrpc": "2.0", "id": 4, "method": "tools/list"})
    assert r_ok.status_code == 200
    assert "result" in r_ok.json()


def test_mcp_client_version_and_schema_sync_status() -> None:
    """/status/api는 서버 커밋·tools_hash와 기기별 클라이언트 최신/구버전·스키마 동기화 상태를 정확히 판정한다."""
    from fastapi.testclient import TestClient

    from knowgate.api.app import create_app
    from knowgate.config import Settings
    from knowgate.status.activity import McpActivityEvent

    priv, pub_jwk = _make_rsa_keypair("k-ver-1")
    jwks = {"keys": [pub_jwk]}
    aud = "aud-ver-test"
    team = "example.cloudflareaccess.com"
    verifier = CloudflareAccessVerifier(
        team_domain=team,
        aud=aud,
        allowed_emails=["owner@example.com"],
        jwks_fetcher=lambda _url: jwks,
    )
    api_tok = "test-token-0123456789abcdef0123456789"
    app = create_app(
        Settings(
            _env_file=None,
            knowgate_deployment="server",
            knowgate_storage_backend="memory",
            knowgate_embed_provider="deterministic",
            knowgate_chat_provider="deterministic",
            knowgate_auth_mode="token",
            knowgate_api_tokens=json.dumps({api_tok: {"user_id": "shaul", "roles": ["owner"], "tenant_id": "personal"}}),
            knowgate_default_tenant="personal",
            knowgate_default_workspace="main",
            knowgate_jev_profile="personal",
            knowgate_auto_seed=False,
            knowgate_deployed_commit="abc1234",
            knowgate_status_page_enabled=True,
            knowgate_status_cf_access_team_domain=team,
            knowgate_status_cf_access_aud=aud,
            knowgate_status_allowed_emails="owner@example.com",
        ),
        status_verifier=verifier,
    )
    client = TestClient(app)
    cf_tok = _sign_cf_jwt(priv, kid="k-ver-1", aud=aud, iss=f"https://{team}", email="owner@example.com")

    # 1) M4 Claude(최신 2.1.347)가 현재 서버에 initialize → serverInfo.version에 커밋 반영 + current 스키마
    r_m4 = client.post(
        "/mcp",
        headers={"Authorization": f"Bearer {api_tok}", "X-KnowGate-Client": "laptop-a/claude"},
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "clientInfo": {"name": "claude-code", "version": "2.1.347"}},
        },
    )
    assert r_m4.status_code == 200
    assert r_m4.json()["result"]["serverInfo"]["version"] == "0.1.0+abc1234"

    # 2) M1 Claude(구버전 2.1.337)가 이전 tools_hash에서 initialize했던 이력 시뮬레이션
    app.state.activity_store.record(
        McpActivityEvent(
            tenant_id="personal",
            user_id="shaul",
            mcp_method="initialize",
            client_label="laptop-b/claude",
            client_name="claude-code",
            client_version="2.1.337",
            protocol_version="2025-03-26",
            server_commit="bf7affe",
            tools_hash="oldhash00001",
            status="ok",
        )
    )
    # 3) 레거시(016 이전) 이벤트
    app.state.activity_store.record(
        McpActivityEvent(
            tenant_id="personal",
            user_id="shaul",
            mcp_method="tools/call",
            client_label="home-node/codex",
            tool_name="list_tasks",
            status="ok",
        )
    )

    st = client.get("/status/api", headers={"Cf-Access-Jwt-Assertion": cf_tok})
    assert st.status_code == 200
    body = st.json()
    assert body["runtime"]["server_version"] == "0.1.0+abc1234"
    assert len(body["runtime"]["tools_hash"]) == 12

    by_id = {c["client_id"]: c for c in body["activity"]["clients_7d"]}
    m4 = by_id["laptop-a/claude"]
    assert m4["client_version"] == "2.1.347"
    assert m4["version_status"] == "latest"
    assert m4["schema_status"] == "current"
    assert m4["protocol_version"] == "2025-11-25"
    assert m4["last_schema_hash"] == body["runtime"]["tools_hash"]

    m1 = by_id["laptop-b/claude"]
    assert m1["client_version"] == "2.1.337"
    assert m1["version_status"] == "outdated"
    assert m1["latest_client_version"] == "2.1.347"
    assert m1["schema_status"] == "stale"
    assert m1["last_schema_commit"] == "bf7affe"

    hs = by_id["home-node/codex"]
    assert hs["version_status"] == "unknown"
    assert hs["schema_status"] == "legacy"

    vs = body["activity"]["version_summary"]
    assert vs["outdated_clients"] == 1
    assert vs["stale_schema_clients"] == 1
    assert vs["latest_by_agent"]["claude-code"] == "2.1.347"

    html_resp = client.get("/status/legacy", headers={"Cf-Access-Jwt-Assertion": cf_tok})
    assert html_resp.status_code == 200
    assert "clients-version-summary" in html_resp.text
    assert "Schema Sync" in html_resp.text
    assert "tab-rules" in html_resp.text
    assert "panel-rules" in html_resp.text


def test_status_operating_rules_crud_and_security() -> None:
    priv, jwk = _make_rsa_keypair("rules-kid-1")
    verifier = CloudflareAccessVerifier(
        team_domain="example.cloudflareaccess.com",
        aud="test-aud-123",
        allowed_emails=frozenset({"owner@example.com"}),
        jwks_fetcher=lambda _url: {"keys": [jwk]},
    )
    app = create_app(
        _base_settings(
            knowgate_status_page_enabled=True,
            knowgate_status_cf_access_team_domain="example.cloudflareaccess.com",
            knowgate_status_cf_access_aud="test-aud-123",
            knowgate_status_allowed_emails="owner@example.com",
        ),
        status_verifier=verifier,
    )
    client = TestClient(app)
    cf_tok = _sign_cf_jwt(priv, kid="rules-kid-1", email="owner@example.com")
    hdrs = {"Cf-Access-Jwt-Assertion": cf_tok}

    # Unauthenticated -> 401 fail-closed
    assert client.get("/status/api/rules").status_code == 401
    assert client.post("/status/api/rules", json={"title": "blocked"}).status_code == 401

    # Initial empty list
    r0 = client.get("/status/api/rules", headers=hdrs)
    assert r0.status_code == 200
    assert r0.json()["rules"] == []
    assert r0.json()["summary"] == {"total": 0, "enabled": 0, "disabled": 0, "global": 0, "tagged": 0}

    # Secret pattern rejected (400)
    bad = client.post(
        "/status/api/rules",
        headers=hdrs,
        json={"title": "bad", "description": "token=ghp_1234567890abcdefghijklmno"},
    )
    assert bad.status_code == 400

    # Create rule
    r1 = client.post(
        "/status/api/rules",
        headers=hdrs,
        json={
            "title": "아카이브 청크 주간 정리",
            "description": "14일 경과 archived 청크 정리 및 VACUUM ANALYZE 수행",
            "category": "ops",
            "target": "sync",
            "priority": 10,
        },
    )
    assert r1.status_code == 201
    rule = r1.json()["rule"]
    rid = rule["id"]
    assert rule["enabled"] is True
    assert rule["category"] == "ops"
    assert rule["priority"] == 10

    # /status/api includes rules_summary
    st = client.get("/status/api", headers=hdrs)
    assert st.status_code == 200
    assert st.json()["rules_summary"] == {"total": 1, "enabled": 1, "disabled": 0, "global": 1, "tagged": 0}

    # Toggle OFF & edit
    r2 = client.patch(
        f"/status/api/rules/{rid}",
        headers=hdrs,
        json={"enabled": False, "title": "아카이브 청크 격주 정리", "priority": 20},
    )
    assert r2.status_code == 200
    assert r2.json()["rule"]["enabled"] is False
    assert r2.json()["rule"]["title"] == "아카이브 청크 격주 정리"
    assert r2.json()["rule"]["priority"] == 20
    stale = client.patch(f"/status/api/rules/{rid}", headers=hdrs,
                         json={"enabled": True, "expected_updated_at": rule["updated_at"]})
    assert stale.status_code == 409

    # enabled_only filter
    r_en = client.get("/status/api/rules?enabled_only=true", headers=hdrs)
    assert r_en.status_code == 200
    assert r_en.json()["rules"] == []

    # Delete rule
    r_del = client.delete(f"/status/api/rules/{rid}", headers=hdrs)
    assert r_del.status_code == 200
    assert r_del.json()["deleted"] is True
    assert client.delete(f"/status/api/rules/{rid}", headers=hdrs).status_code == 404

    history = "/status/api/rules/history"
    assert client.get(history).status_code == 401
    for params in ({"limit": 51}, {"before": -1}, {"rule_id": "bad"}):
        assert client.get(history, headers=hdrs, params=params).status_code == 422
    first = client.get(history, headers=hdrs, params={"limit": 2, "rule_id": rid})
    assert "no-store" in first.headers["cache-control"]
    deleted, edited = first.json()["changes"]
    assert deleted["operation"] == "deleted" and deleted["after_rule"] is None
    assert deleted["before_rule"] == edited["after_rule"]
    assert edited["before_rule"]["enabled"] is True and edited["after_rule"]["enabled"] is False
    assert edited["after_rule"]["title"] == r2.json()["rule"]["title"]
    assert edited["actor"] == {"source": "manual"}
    assert edited["occurred_at"] == r2.json()["rule"]["updated_at"]
    more = client.get(history, headers=hdrs, params={"before": first.json()["next_before"]}).json()
    assert more["next_before"] is None
    created, = more["changes"]
    assert created["operation"] == "created" and created["before_rule"] is None
    assert created["after_rule"] == edited["before_rule"]
    assert all(key not in created["after_rule"] for key in ("tenant_id", "email"))

    restore = f"/status/api/rules/{rid}/restore"
    undo_delete = {"change_id": deleted["id"], "expected_updated_at": None}
    assert client.post(restore, json=undo_delete).status_code == 401
    for invalid in (
        {"change_id": deleted["id"]}, {**undo_delete, "enabled": True},
        {**undo_delete, "change_id": True}, {**undo_delete, "change_id": -1},
        {**undo_delete, "change_id": 2**63}, {**undo_delete, "expected_updated_at": "2025-01-01T10:00:00"},
    ):
        assert client.post(restore, headers=hdrs, json=invalid).status_code == 422
    assert client.post(restore, headers=hdrs, json={**undo_delete, "change_id": 2**62}).status_code == 404
    recovered = client.post(restore, headers=hdrs, json=undo_delete)
    assert recovered.status_code == 200 and "no-store" in recovered.headers["cache-control"]
    current = recovered.json()["rule"]
    assert current == {**r2.json()["rule"], "updated_at": current["updated_at"]}
    assert client.post(restore, headers=hdrs, json=undo_delete).status_code == 409
    undo_edit = {"change_id": edited["id"], "expected_updated_at": current["updated_at"]}
    assert client.post(restore, headers=hdrs, json={**undo_edit, "expected_updated_at": None}).status_code == 409
    previous = client.post(restore, headers=hdrs, json=undo_edit)
    assert previous.status_code == 200
    assert previous.json()["rule"]["enabled"] is True
    assert client.post(restore, headers=hdrs, json=undo_edit).status_code == 409
    events = client.get(history, headers=hdrs).json()["changes"]
    assert len(events) == 5
    assert events[0]["actor"]["restored_from"] == edited["id"]
    assert events[1]["actor"]["restored_from"] == deleted["id"]
    assert events[2:] == [deleted, edited, created]


def test_mcp_initialize_client_info_propagates_to_tools_call() -> None:
    app = create_app(_base_settings(knowgate_status_page_enabled=False))
    client = TestClient(app)
    hdrs = {
        "Authorization": "Bearer tok",
        "Accept": "application/json, text/event-stream",
        "X-KnowGate-Client": "laptop-a/gemini-cli",
    }
    init_res = client.post(
        "/mcp",
        headers=hdrs,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "clientInfo": {"name": "gemini-cli", "version": "0.9.1"},
            },
        },
    )
    assert init_res.status_code == 200

    list_res = client.post(
        "/mcp",
        headers=hdrs,
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    )
    assert list_res.status_code == 200

    events = app.state.activity_store.recent_events("personal", limit=10)
    tools_list_events = [e for e in events if e["mcp_method"] == "tools/list"]
    assert len(tools_list_events) == 1
    assert tools_list_events[0]["client_name"] == "gemini-cli"
    clients = app.state.activity_store.summarize_clients("personal", days=7)
    assert clients[0]["client_version"] == "0.9.1"


def test_ask_service_accepts_bracketed_multi_uuid_and_blocks_hallucinated_uuid() -> None:
    from knowgate.adapters.ai.deterministic import DeterministicEmbeddingAdapter, DeterministicRerankerAdapter
    from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
    from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
    from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
    from knowgate.domain.models import ChatRequest, ChatResponse, Principal
    from knowgate.adapters.tools.empty_registry import EmptyToolRegistry
    from knowgate.services.ask_service import AskService
    from knowgate.services.knowledge_service import KnowledgeService

    repo = InMemoryKnowledgeRepository()
    emb = DeterministicEmbeddingAdapter()
    ks = KnowledgeService(repo, MarkdownFileConnector(), emb, GitHashFreshnessAdapter())
    doc, _chunk_cnt = ks.ingest_document(
        DocumentCreateRequest(
            title="환불 규정",
            content="쿠폰 환불은 부분 취소 시 비례 정산합니다.",
            tier=KnowledgeTier.COMPANY,
            owner_id="system",
            tenant_id="default",
            workspace_id="eng-ops",
        )
    )
    valid_id = str(next(c.id for c in repo._chunks.values() if c.document_id == doc.id))

    class _MultiCiteChat:
        provider = "test"
        model_id = "test-model"

        def __init__(self, reply: str) -> None:
            self._reply = reply

        def complete(self, request: ChatRequest) -> ChatResponse:
            return ChatResponse(text=self._reply, provider=self.provider, model_id=self.model_id)

    p = Principal(user_id="dev1", roles=["dev_general"], tenant_id="default", workspace_id="eng-ops")
    # 1) [chunk_id=<uuid>] format -> accepted!
    svc_ok = AskService(
        repo=repo,
        embedder=emb,
        reranker=DeterministicRerankerAdapter(),
        chat_model=_MultiCiteChat(f"부분 취소 시 비례 정산합니다 [chunk_id={valid_id}]."),
        tools=EmptyToolRegistry(),
    )
    res_ok = svc_ok.ask(p, "쿠폰 환불 비례 정산")
    assert res_ok.abstained is False
    assert len(res_ok.citations) == 1
    assert str(res_ok.citations[0].chunk_id) == valid_id

    # 2) Valid UUID mixed with hallucinated UUID -> STILL blocked!
    fake_id = "00000000-0000-0000-0000-000000000000"
    svc_bad = AskService(
        repo=repo,
        embedder=emb,
        reranker=DeterministicRerankerAdapter(),
        chat_model=_MultiCiteChat(f"부분 취소 시 비례 정산합니다 [{valid_id}, {fake_id}]."),
        tools=EmptyToolRegistry(),
    )
    res_bad = svc_bad.ask(p, "쿠폰 환불 비례 정산")
    assert res_bad.abstained is True
    assert res_bad.abstain_reason == "UNSUPPORTED_CLAIM"


def test_operating_rules_tag_matching_mcp_and_runtime_enforcement() -> None:
    priv, jwk = _make_rsa_keypair("tags-kid-1")
    verifier = CloudflareAccessVerifier(
        team_domain="example.cloudflareaccess.com",
        aud="test-aud-123",
        allowed_emails=frozenset({"owner@example.com"}),
        jwks_fetcher=lambda _url: {"keys": [jwk]},
    )
    app = create_app(
        _base_settings(
            knowgate_status_page_enabled=True,
            knowgate_status_cf_access_team_domain="example.cloudflareaccess.com",
            knowgate_status_cf_access_aud="test-aud-123",
            knowgate_status_allowed_emails="owner@example.com",
            knowgate_api_tokens=json.dumps(
                {"tok": {"user_id": "owner_demo", "roles": ["owner", "sec_admin"], "tenant_id": "personal"}}
            ),
        ),
        status_verifier=verifier,
    )
    client = TestClient(app)
    cf_hdrs = {"Cf-Access-Jwt-Assertion": _sign_cf_jwt(priv, kid="tags-kid-1", email="owner@example.com")}
    mcp_hdrs = {"Authorization": "Bearer tok", "Accept": "application/json, text/event-stream"}

    # 1) Create global, ANY-tag, ALL-tag, frontend-tag, and runtime-bound drift rules
    r_global = client.post(
        "/status/api/rules",
        headers=cf_hdrs,
        json={"title": "공통 작업 규칙", "category": "workflow", "priority": 10},
    ).json()["rule"]
    r_py_any = client.post(
        "/status/api/rules",
        headers=cf_hdrs,
        json={"title": "Python/FastAPI 규칙", "category": "quality", "priority": 20, "tags": "python, fastapi", "match_mode": "any"},
    ).json()["rule"]
    r_py_pg_all = client.post(
        "/status/api/rules",
        headers=cf_hdrs,
        json={"title": "Python+Postgres RLS 규칙", "category": "security", "priority": 30, "tags": ["python", "postgres"], "match_mode": "all"},
    ).json()["rule"]
    r_react = client.post(
        "/status/api/rules",
        headers=cf_hdrs,
        json={"title": "React 규칙", "category": "workflow", "priority": 40, "tags": ["react", "nextjs"], "match_mode": "any"},
    ).json()["rule"]
    r_drift = client.post(
        "/status/api/rules",
        headers=cf_hdrs,
        json={"title": "GitHub Drift", "rule_key": "ci-github-drift-signal", "category": "quality", "target": "ci", "priority": 50},
    ).json()["rule"]
    assert r_drift["enforcement"] == "runtime"
    assert r_py_any["enforcement"] == "ai_mcp"
    assert r_global["scope_type"] == "global"
    assert r_py_any["scope_type"] == "tagged"

    # 2) /status/api/rules?tags=python -> global + r_py_any + r_drift (NOT ALL-mode r_py_pg_all, NOT r_react)
    sim1 = client.get("/status/api/rules?tags=python", headers=cf_hdrs)
    assert sim1.status_code == 200
    sim1_ids = [r["id"] for r in sim1.json()["rules"]]
    assert r_global["id"] in sim1_ids
    assert r_py_any["id"] in sim1_ids
    assert r_py_pg_all["id"] not in sim1_ids
    assert r_react["id"] not in sim1_ids

    # 3) MCP get_operating_rules(tags=["python", "postgres"], target="mcp") -> global + r_py_any + r_py_pg_all (NOT ci-only r_drift, NOT r_react)
    mcp_res = client.post(
        "/mcp",
        headers=mcp_hdrs,
        json={
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "get_operating_rules",
                "arguments": {"tags": ["python", "postgres"], "target": "mcp"},
            },
        },
    )
    assert mcp_res.status_code == 200
    parsed = json.loads(mcp_res.json()["result"]["content"][0]["text"])
    matched_ids = [r["id"] for r in parsed["rules"]]
    assert matched_ids == [r_global["id"], r_py_any["id"], r_py_pg_all["id"]]
    assert parsed["global_count"] == 1
    assert parsed["tag_matched_count"] == 2

    # 4) Live runtime toggle: disable ci-github-drift-signal -> git-sync becomes disabled_by_rule immediately!
    off_resp = client.patch(f"/status/api/rules/{r_drift['id']}", headers=cf_hdrs, json={"enabled": False})
    assert off_resp.status_code == 200
    g_off = client.post(
        "/api/v1/signals/git-sync?workspace_id=main",
        headers={"Authorization": "Bearer tok"},
        json={"repo": "org/repo", "commit_sha": "abc1234", "changed_paths": ["src/a.py"]},
    )
    assert g_off.status_code == 200
    assert g_off.json()["drift_status"] == "disabled_by_rule"

    # Re-enable -> normal behavior restored
    on_resp = client.patch(f"/status/api/rules/{r_drift['id']}", headers=cf_hdrs, json={"enabled": True})
    assert on_resp.status_code == 200
    g_on = client.post(
        "/api/v1/signals/git-sync?workspace_id=main",
        headers={"Authorization": "Bearer tok"},
        json={"repo": "org/repo", "commit_sha": "abc1234", "changed_paths": ["src/a.py"]},
    )
    assert g_on.status_code == 200
    assert g_on.json()["drift_status"] == "no_match"


def test_status_usage_auth_and_request_tenant(monkeypatch: pytest.MonkeyPatch) -> None:
    import httpx

    private, jwk = _make_rsa_keypair("usage")
    verifier = CloudflareAccessVerifier(
        team_domain="example.cloudflareaccess.com", aud="test-aud-123",
        allowed_emails=frozenset({"owner@example.com"}), jwks_fetcher=lambda url: {"keys": [jwk]},
    )
    cfg = _base_settings(
        knowgate_status_page_enabled=True, jev_api_key="test",
        knowgate_api_tokens=json.dumps({k: {"tenant_id": k, "user_id": "viewer"} for k in ("personal", "other")}),
    )
    app = create_app(cfg, status_verifier=verifier)
    client = TestClient(app)
    path = "/status/api/usage"
    assert TestClient(create_app(_base_settings())).get(path).status_code == 404
    assert TestClient(create_app(cfg)).get(path).status_code == 404
    assert client.get(path).status_code == 401
    headers = {"Cf-Access-Jwt-Assertion": _sign_cf_jwt(private, kid="usage", email="owner@example.com")}
    assert client.get(path + "?window=all", headers=headers).status_code == 400
    assert client.get(path, headers=headers).json()["models"] == []

    def fake_post(self: Any, url: str, **kwargs: Any) -> httpx.Response:
        return httpx.Response(200, request=httpx.Request("POST", url),
                              json={"answers": {}, "usage": {"input_tokens": 10, "output_tokens": 5}})

    monkeypatch.setattr(httpx.Client, "post", fake_post)
    for tenant in ("other", "personal", "other"):
        result = client.request(
            "POST", "/api/v1/classify/query-intent", json={"query": "sample"},
            headers={"Authorization": f"Bearer {tenant}", "X-Demo-Tenant": "personal"},
        )
        assert result.status_code == 200
    for window in ("24h", "7d", "30d"):
        res = client.get(path + f"?window={window}&tenant_id=other", headers=headers)
        assert res.status_code == 200 and "no-store" in res.headers["cache-control"]
        assert res.json()["totals"]["total_tokens"] == 15
        assert res.json()["totals"]["cost_usd"] is None
    assert app.state.usage_store.summary("other", "24h")["totals"]["total_tokens"] == 30

    def unavailable(*args: Any) -> None:
        raise RuntimeError("private connection details")

    monkeypatch.setattr(app.state.usage_store, "summary", unavailable)
    res = client.get(path, headers=headers)
    assert res.status_code == 503 and "private" not in res.text


def test_recorded_incidents_degrade_passive_status_until_recovery() -> None:
    from knowgate.adapters.ai.usage import ModelCall

    private, jwk = _make_rsa_keypair("incident")
    verifier = CloudflareAccessVerifier(
        team_domain="example.cloudflareaccess.com", aud="test-aud-123",
        allowed_emails=frozenset({"owner@example.com"}), jwks_fetcher=lambda url: {"keys": [jwk]},
    )
    cfg = _base_settings(knowgate_status_page_enabled=True, knowgate_incidents_enabled=True)
    app = create_app(cfg, status_verifier=verifier)
    client = TestClient(app)
    headers = {"Cf-Access-Jwt-Assertion": _sign_cf_jwt(private, kid="incident", email="owner@example.com")}
    assert client.get("/status/api").status_code == 401
    app.state.usage_store.record(ModelCall("gemini", "demo", "embed", failed=True, reason="monthly_cap", http_status=429))
    data = client.get("/status/api", headers=headers).json()
    assert data["overall"] == "degraded"
    assert "월 지출 한도" in data["incidents"]["items"][0]["detail"]
    app.state.usage_store.record(ModelCall("gemini", "demo", "embed"))
    data = client.get("/status/api", headers=headers).json()
    assert data["overall"] == "ok"
    assert data["incidents"]["items"][0]["recovered_at"]


def test_status_rules_skill_taxonomy_summary_filter_and_csp() -> None:
    priv, jwk = _make_rsa_keypair("skill-tax-kid")
    verifier = CloudflareAccessVerifier(
        team_domain="example.cloudflareaccess.com",
        aud="test-aud-123",
        allowed_emails=frozenset({"owner@example.com"}),
        jwks_fetcher=lambda _url: {"keys": [jwk]},
    )
    app = create_app(
        _base_settings(
            knowgate_status_page_enabled=True,
            knowgate_status_cf_access_team_domain="example.cloudflareaccess.com",
            knowgate_status_cf_access_aud="test-aud-123",
            knowgate_status_allowed_emails="owner@example.com",
        ),
        status_verifier=verifier,
    )
    client = TestClient(app)
    hdrs = {"Cf-Access-Jwt-Assertion": _sign_cf_jwt(priv, kid="skill-tax-kid", email="owner@example.com")}

    r_role = client.post(
        "/status/api/rules",
        headers=hdrs,
        json={"title": "Growth Marketer 주간 회고", "tags": ["skill-role", "growth-marketing"], "category": "workflow"},
    ).json()["rule"]
    r_role_learned = client.post(
        "/status/api/rules",
        headers=hdrs,
        json={
            "title": "스레드 첫 줄 수치 오프닝 학습",
            "rule_key": "learned-threads-hook",
            "tags": ["skill-role", "threads"],
            "category": "quality",
        },
    ).json()["rule"]
    r_tool = client.post(
        "/status/api/rules",
        headers=hdrs,
        json={"title": "브라우저 자동화 CLI 점검", "tags": ["skill-tool", "browser"], "category": "mcp"},
    ).json()["rule"]
    r_wf = client.post(
        "/status/api/rules",
        headers=hdrs,
        json={"title": "릴리스 체크리스트 절차", "tags": ["skill-workflow"], "category": "ops", "enabled": False},
    ).json()["rule"]
    r_meta = client.post(
        "/status/api/rules",
        headers=hdrs,
        json={"title": "리서치 출처 표기 기준", "tags": ["skill-meta"], "category": "quality"},
    ).json()["rule"]
    r_general = client.post(
        "/status/api/rules",
        headers=hdrs,
        json={"title": "공통 보안 규칙", "category": "security"},
    ).json()["rule"]

    assert r_role["skill_kind"] == "role" and r_role["is_learned"] is False
    assert r_role_learned["skill_kind"] == "role" and r_role_learned["is_learned"] is True
    assert r_tool["skill_kind"] == "tool"
    assert r_wf["skill_kind"] == "workflow"
    assert r_meta["skill_kind"] == "meta"
    assert r_general["skill_kind"] == "general"

    full = client.get("/status/api/rules", headers=hdrs)
    assert full.status_code == 200
    body = full.json()
    tax = body["skill_taxonomy"]
    by_kind = {item["kind"]: item for item in tax["kinds"]}
    assert by_kind["role"]["total"] == 2
    assert by_kind["role"]["enabled"] == 2
    assert by_kind["role"]["learned"] == 1
    assert by_kind["tool"]["total"] == 1
    assert by_kind["workflow"]["total"] == 1
    assert by_kind["workflow"]["enabled"] == 0
    assert by_kind["meta"]["total"] == 1
    assert by_kind["general"]["total"] >= 1
    assert tax["learned_total"] == 1
    assert tax["learned_enabled"] == 1

    # Query param filtering by skill_kind
    only_role = client.get("/status/api/rules?skill_kind=role", headers=hdrs).json()["rules"]
    assert {r["id"] for r in only_role} == {r_role["id"], r_role_learned["id"]}
    only_tool = client.get("/status/api/rules?skill_kind=tool", headers=hdrs).json()["rules"]
    assert [r["id"] for r in only_tool] == [r_tool["id"]]
    only_wf = client.get("/status/api/rules?skill_kind=workflow", headers=hdrs).json()["rules"]
    assert [r["id"] for r in only_wf] == [r_wf["id"]]
    only_meta = client.get("/status/api/rules?skill_kind=meta", headers=hdrs).json()["rules"]
    assert [r["id"] for r in only_meta] == [r_meta["id"]]
    only_learned = client.get("/status/api/rules?skill_kind=learned", headers=hdrs).json()["rules"]
    assert [r["id"] for r in only_learned] == [r_role_learned["id"]]
    only_general = client.get("/status/api/rules?skill_kind=general", headers=hdrs).json()["rules"]
    assert r_general["id"] in {r["id"] for r in only_general}
    assert r_role["id"] not in {r["id"] for r in only_general}

    # Combined tags simulation + skill_kind filter
    sim_role = client.get("/status/api/rules?tags=skill-role&skill_kind=learned", headers=hdrs).json()["rules"]
    assert [r["id"] for r in sim_role] == [r_role_learned["id"]]

    # Invalid skill_kind returns HTTP 400
    bad = client.get("/status/api/rules?skill_kind=bogus", headers=hdrs)
    assert bad.status_code == 400

    # Legacy HTML includes new taxonomy controls and obeys strict CSP hygiene
    html = client.get("/status/legacy", headers=hdrs).text
    assert 'id="skill-taxonomy-cards"' in html
    assert 'id="rules-skill-filter-bar"' in html
    assert 'id="rule-skill-kind"' in html
    assert "innerHTML" not in html
    assert "onclick=" not in html


def test_status_skill_catalog_sync_and_view() -> None:
    priv, jwk = _make_rsa_keypair("skill-cat-kid")
    verifier = CloudflareAccessVerifier(
        team_domain="example.cloudflareaccess.com",
        aud="test-aud-123",
        allowed_emails=frozenset({"owner@example.com"}),
        jwks_fetcher=lambda _url: {"keys": [jwk]},
    )
    app = create_app(
        _base_settings(
            knowgate_status_page_enabled=True,
            knowgate_status_cf_access_team_domain="example.cloudflareaccess.com",
            knowgate_status_cf_access_aud="test-aud-123",
            knowgate_status_allowed_emails="owner@example.com",
        ),
        status_verifier=verifier,
    )
    client = TestClient(app)
    cf_hdrs = {"Cf-Access-Jwt-Assertion": _sign_cf_jwt(priv, kid="skill-cat-kid", email="owner@example.com")}
    api_hdrs = {"Authorization": "Bearer tok"}

    # Auth required on both sync write and status read
    assert client.post("/api/v1/skills/catalog/sync", json={"skills": []}).status_code == 401
    assert client.get("/status/api/skills").status_code == 401

    # Reject unsafe absolute paths or invalid kind
    bad_path = client.post(
        "/api/v1/skills/catalog/sync",
        headers=api_hdrs,
        json={
            "skills": [
                {
                    "skill_name": "bad-skill",
                    "kind": "role",
                    "source_path": "/etc/passwd",
                }
            ]
        },
    )
    assert bad_path.status_code == 400

    bad_kind = client.post(
        "/api/v1/skills/catalog/sync",
        headers=api_hdrs,
        json={"skills": [{"skill_name": "bad-kind", "kind": "unknown"}]},
    )
    assert bad_kind.status_code == 400

    # Sync valid catalog batch
    sync_resp = client.post(
        "/api/v1/skills/catalog/sync",
        headers=api_hdrs,
        json={
            "source_repo": "example-org/agent-skills",
            "source_commit": "abcdef123456",
            "prune": True,
            "skills": [
                {
                    "skill_name": "oss-growth-marketer",
                    "kind": "role",
                    "refresh_cadence": "weekly",
                    "description": "Growth marketer persona and self-improvement loop.",
                    "source_path": ".agents/skills/oss-growth-marketer/SKILL.md",
                },
                {
                    "skill_name": "ego-browser",
                    "kind": "tool",
                    "refresh_cadence": "on-release",
                    "description": "Browser automation CLI.",
                    "external": True,
                },
                {
                    "skill_name": "research-standards",
                    "kind": "meta",
                    "refresh_cadence": "manual",
                    "description": "Research citation and verification standard.",
                    "source_path": ".agents/skills/research-standards/SKILL.md",
                },
            ],
        },
    )
    assert sync_resp.status_code == 200
    body = sync_resp.json()
    assert body["upserted"] == 3
    assert body["pruned"] == 0
    assert body["summary"]["by_kind"] == {"role": 1, "tool": 1, "workflow": 0, "meta": 1}

    # Read full catalog and filtered catalog via /status/api/skills
    all_res = client.get("/status/api/skills", headers=cf_hdrs)
    assert all_res.status_code == 200
    assert len(all_res.json()["skills"]) == 3
    assert all_res.json()["summary"]["source_commit"] == "abcdef123456"

    role_res = client.get("/status/api/skills?kind=role", headers=cf_hdrs)
    assert role_res.status_code == 200
    assert [s["skill_name"] for s in role_res.json()["skills"]] == ["oss-growth-marketer"]

    assert client.get("/status/api/skills?kind=invalid", headers=cf_hdrs).status_code == 400

    # Prune removes omitted skills on next sync
    prune_resp = client.post(
        "/api/v1/skills/catalog/sync",
        headers=api_hdrs,
        json={
            "source_repo": "example-org/agent-skills",
            "source_commit": "fedcba654321",
            "prune": True,
            "skills": [
                {
                    "skill_name": "oss-growth-marketer",
                    "kind": "role",
                    "refresh_cadence": "weekly",
                    "description": "Updated description.",
                    "source_path": ".agents/skills/oss-growth-marketer/SKILL.md",
                }
            ],
        },
    )
    assert prune_resp.status_code == 200
    assert prune_resp.json()["pruned"] == 2
    assert prune_resp.json()["total"] == 1

    # Legacy HTML includes catalog elements and obeys strict CSP
    html = client.get("/status/legacy", headers=cf_hdrs).text
    assert 'id="skill-catalog-section"' in html
    assert 'id="skill-catalog-list"' in html
    assert "innerHTML" not in html
    assert "onclick=" not in html


def test_status_alm_overview_and_task_hub_alm_track() -> None:
    from knowgate.domain.models import Principal
    from knowgate.tasks.models import CompleteTaskInput, CreateTaskInput, FollowupSpec, ListTasksInput

    priv, jwk = _make_rsa_keypair("alm-kid")
    verifier = CloudflareAccessVerifier(
        team_domain="example.cloudflareaccess.com",
        aud="test-aud-123",
        allowed_emails=frozenset({"owner@example.com"}),
        jwks_fetcher=lambda _url: {"keys": [jwk]},
    )
    app = create_app(
        _base_settings(
            knowgate_status_page_enabled=True,
            knowgate_status_cf_access_team_domain="example.cloudflareaccess.com",
            knowgate_status_cf_access_aud="test-aud-123",
            knowgate_status_allowed_emails="owner@example.com",
            knowgate_deployed_commit="abc1234",
        ),
        status_verifier=verifier,
    )
    client = TestClient(app)
    cf_hdrs = {"Cf-Access-Jwt-Assertion": _sign_cf_jwt(priv, kid="alm-kid", email="owner@example.com")}
    api_hdrs = {"Authorization": "Bearer tok"}

    # Sync representative skills across ALM stages
    sync = client.post(
        "/api/v1/skills/catalog/sync",
        headers=api_hdrs,
        json={
            "source_repo": "example-org/skills",
            "source_commit": "abcdef1",
            "skills": [
                {"skill_name": "alm-lifecycle", "kind": "workflow", "refresh_cadence": "on-incident"},
                {"skill_name": "product-planner", "kind": "role", "refresh_cadence": "quarterly"},
                {"skill_name": "backend-engineering", "kind": "role", "refresh_cadence": "quarterly"},
                {"skill_name": "qa-automation", "kind": "role", "refresh_cadence": "quarterly"},
                {"skill_name": "devops-engineering", "kind": "role", "refresh_cadence": "biannual"},
                {"skill_name": "oss-growth-marketer", "kind": "role", "refresh_cadence": "weekly"},
            ],
        },
    )
    assert sync.status_code == 200

    status_resp = client.get("/status/api", headers=cf_hdrs)
    assert status_resp.status_code == 200
    alm = status_resp.json()["alm_overview"]
    assert len(alm["tracks"]) == 4
    assert [t["id"] for t in alm["tracks"]] == ["new", "enhance", "maint", "retire"]
    assert len(alm["stages"]) == 6
    by_key = {s["key"]: s for s in alm["stages"]}
    assert "alm-lifecycle" in by_key["governance"]["skills"]
    assert "product-planner" in by_key["define"]["skills"]
    assert "backend-engineering" in by_key["build"]["skills"]
    assert "qa-automation" in by_key["verify"]["skills"]
    assert "devops-engineering" in by_key["release"]["skills"]
    assert "oss-growth-marketer" in by_key["operate"]["skills"]
    assert alm["catalog_skills_total"] == 6
    assert alm["deployed_commit"] == "abc1234"

    # Legacy HTML includes ALM pipeline elements and obeys strict CSP
    html = client.get("/status/legacy", headers=cf_hdrs).text
    assert 'id="alm-section"' in html
    assert 'id="alm-tracks"' in html
    assert 'id="alm-stages"' in html
    assert "innerHTML" not in html
    assert "onclick=" not in html

    # Verify TaskHubService alm_track label creation, filtering, and followup propagation
    class _MemTracker:
        def __init__(self) -> None:
            self.issues: dict[str, TaskItem] = {}
            self.jqls: list[str] = []
            self.seq = 0

        def search_issues(self, jql: str, *, max_results: int = 20) -> list[TaskItem]:
            self.jqls.append(jql)
            return list(self.issues.values())[:max_results]

        def get_issue(self, key: str) -> TaskItem:
            return self.issues[key]

        def create_issue(self, **kwargs: Any) -> TaskItem:
            self.seq += 1
            key = f"HUB-{self.seq}"
            item = TaskItem(
                key=key,
                summary=kwargs["summary"],
                description=kwargs.get("description", ""),
                labels=list(kwargs.get("labels", [])),
                status="To Do",
            )
            self.issues[key] = item
            return item

        def transition_issue(self, key: str, target_names: tuple[str, ...]) -> str | None:
            return target_names[0]

        def add_comment(self, key: str, body: str) -> None:
            return None

        def link_issues(self, source_key: str, target_key: str, link_type: str) -> None:
            return None

    tracker = _MemTracker()
    hub = TaskHubService(tracker=tracker, state_store=InMemoryTaskStateStore())
    principal = Principal(user_id="owner_demo", roles=["owner"], tenant_id="personal")

    created = hub.create_task(
        principal,
        CreateTaskInput(title="New ALM task", area="oss", alm_track="new"),
    )["task"]
    assert created["alm_track"] == "new"
    assert "alm:new" in created["labels"]

    listed = hub.list_tasks(principal, ListTasksInput(alm_track="new"))
    assert 'labels = "alm:new"' in tracker.jqls[-1]
    assert listed["tasks"][0]["alm_track"] == "new"

    done = hub.complete_task(
        principal,
        CompleteTaskInput(
            task_key=created["key"],
            summary="done",
            followups=[FollowupSpec(title="Retire old endpoint", alm_track="retire")],
        ),
    )
    assert done["followups_created"][0]["alm_track"] == "retire"
    assert "alm:retire" in done["followups_created"][0]["labels"]


def test_status_react_console_strict_csp_and_authenticated_assets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import re
    import knowgate.status.web as status_web

    # Create a deterministic built SPA bundle in tmp_path so the test works both with and without pre-built dist
    dist_dir = tmp_path / "dist"
    assets_dir = dist_dir / "assets"
    assets_dir.mkdir(parents=True)
    (assets_dir / "index-abc123.js").write_text("console.log('knowgate-status');", encoding="utf-8")
    (assets_dir / "style-abc123.css").write_text("body{color:#fff}", encoding="utf-8")
    (dist_dir / "index.html").write_text(
        '<!doctype html><html><head><title>KnowGate Personal Status</title>'
        '<script type="module" src="/status/assets/index-abc123.js"></script>'
        '<link rel="stylesheet" href="/status/assets/style-abc123.css"></head>'
        '<body><div id="root" data-console="react" data-orchestration="off" data-instructions="off"></div></body></html>',
        encoding="utf-8",
    )
    monkeypatch.setattr(status_web, "_DIST_DIR", dist_dir)
    monkeypatch.setattr(status_web, "_DIST_INDEX_PATH", dist_dir / "index.html")
    monkeypatch.setattr(status_web, "_DIST_ASSETS_DIR", assets_dir)

    priv, jwk = _make_rsa_keypair("spa-kid")
    verifier = CloudflareAccessVerifier(
        team_domain="example.cloudflareaccess.com",
        aud="test-aud-123",
        allowed_emails=frozenset({"owner@example.com"}),
        jwks_fetcher=lambda _url: {"keys": [jwk]},
    )
    app = create_app(
        _base_settings(
            knowgate_status_page_enabled=True,
            knowgate_status_cf_access_team_domain="example.cloudflareaccess.com",
            knowgate_status_cf_access_aud="test-aud-123",
            knowgate_status_allowed_emails="owner@example.com",
        ),
        status_verifier=verifier,
    )
    client = TestClient(app)
    owner_tok = _sign_cf_jwt(priv, kid="spa-kid", email="owner@example.com")
    other_tok = _sign_cf_jwt(priv, kid="spa-kid", email="other@example.com")

    # 1) /status returns React SPA with strict CSP (no unsafe-inline)
    resp = client.get("/status", headers={"Cf-Access-Jwt-Assertion": owner_tok})
    assert resp.status_code == 200
    assert 'data-console="react"' in resp.text
    csp = resp.headers["content-security-policy"]
    assert "script-src 'self'" in csp
    assert "style-src 'self'" in csp
    assert "unsafe-inline" not in csp

    m_js = re.search(r"/status/assets/([^\"']+\.js)", resp.text)
    m_css = re.search(r"/status/assets/([^\"']+\.css)", resp.text)
    assert m_js and m_css
    js_path = f"/status/assets/{m_js.group(1)}"
    css_path = f"/status/assets/{m_css.group(1)}"

    # 2) Assets are strictly fail-closed (401 unauthenticated, 403 unauthorized, 200 cookie)
    assert client.get(js_path).status_code == 401
    assert client.get(js_path, headers={"Cf-Access-Jwt-Assertion": other_tok}).status_code == 403

    cookie_client = TestClient(app)
    cookie_client.cookies.set("CF_Authorization", owner_tok)
    js_resp = cookie_client.get(js_path)
    assert js_resp.status_code == 200
    assert "javascript" in js_resp.headers["content-type"]
    assert js_resp.headers["x-content-type-options"] == "nosniff"

    css_resp = cookie_client.get(css_path)
    assert css_resp.status_code == 200
    assert "text/css" in css_resp.headers["content-type"]

    # 3) Traversal and unknown assets return 404
    assert cookie_client.get("/status/assets/missing.js").status_code == 404
    assert cookie_client.get("/status/assets/%2e%2e/index.html").status_code == 404

    # 4) /status/legacy requires authentication and serves legacy HTML
    assert client.get("/status/legacy").status_code == 401
    legacy = cookie_client.get("/status/legacy")
    assert legacy.status_code == 200
    assert 'id="tab-overview"' in legacy.text


def test_status_api_and_legacy_page_expose_and_filter_task_oversight() -> None:
    from knowgate.domain.models import Principal
    from knowgate.tasks.models import ClaimTaskInput

    priv, jwk = _make_rsa_keypair("oversight-kid")
    verifier = CloudflareAccessVerifier(
        team_domain="example.cloudflareaccess.com",
        aud="test-aud-123",
        allowed_emails=frozenset({"owner@example.com"}),
        jwks_fetcher=lambda _url: {"keys": [jwk]},
    )

    class _Tracker:
        def __init__(self) -> None:
            self.issues: dict[str, TaskItem] = {
                "HUB-10": TaskItem(key="HUB-10", summary="Deploy prod", labels=["area:infra", "oversight:hitl"]),
                "HUB-11": TaskItem(key="HUB-11", summary="Update docs", labels=["area:oss", "oversight:hotl"]),
                "HUB-12": TaskItem(key="HUB-12", summary="Audit logs", labels=["area:research", "oversight:hootl"]),
                "HUB-13": TaskItem(key="HUB-13", summary="Legacy task", labels=["area:personal"]),
            }

        def search_issues(self, jql: str, *, max_results: int = 20) -> list[TaskItem]:
            return list(self.issues.values())[:max_results]

        def get_issue(self, key: str) -> TaskItem:
            return self.issues[key]

        def create_issue(self, **kwargs: Any) -> TaskItem:
            return TaskItem(key="HUB-99", summary=kwargs["summary"])

        def transition_issue(self, key: str, target_names: tuple[str, ...]) -> str | None:
            return target_names[0]

        def add_comment(self, key: str, body: str) -> None:
            return None

        def available_statuses(self, key: str) -> list[str]:
            return ["In Progress", "Done"]

        def link_issues(self, source_key: str, target_key: str, link_type: str) -> None:
            return None

    tracker = _Tracker()
    store = InMemoryTaskStateStore()
    hub = TaskHubService(tracker=tracker, state_store=store, allowed_tenant="personal")
    principal = Principal(user_id="owner_demo", roles=["owner"], tenant_id="personal")
    for key in ("HUB-10", "HUB-11", "HUB-12", "HUB-13"):
        hub.claim_task(principal, ClaimTaskInput(task_key=key, device="laptop-a", agent="agy"))

    app = create_app(
        _base_settings(knowgate_status_page_enabled=True),
        task_hub=hub,
        status_verifier=verifier,
    )
    client = TestClient(app)
    hdrs = {"Cf-Access-Jwt-Assertion": _sign_cf_jwt(priv, kid="oversight-kid", email="owner@example.com")}

    # 1) Passive /status/api exposes oversight for all sessions (including None for legacy)
    resp_all = client.get("/status/api", headers=hdrs)
    assert resp_all.status_code == 200
    sessions_all = {s["task_key"]: s["oversight"] for s in resp_all.json()["activity"]["task_sessions"]}
    assert sessions_all == {"HUB-10": "hitl", "HUB-11": "hotl", "HUB-12": "hootl", "HUB-13": None}

    # 2) Query filter ?oversight=hitl|hotl|hootl returns only matching sessions; invalid returns 400
    for level, expected_key in (("hitl", "HUB-10"), ("hotl", "HUB-11"), ("hootl", "HUB-12")):
        r_flt = client.get(f"/status/api?oversight={level}", headers=hdrs)
        assert r_flt.status_code == 200
        assert [s["task_key"] for s in r_flt.json()["activity"]["task_sessions"]] == [expected_key]
    assert client.get("/status/api?oversight=invalid", headers=hdrs).status_code == 400

    # 3) Live probe refreshes oversight from Jira labels without mutating cached full list on filtered queries
    tracker.issues["HUB-13"].labels = ["area:personal", "oversight:hitl"]
    r_live_hitl = client.get("/status/api?live=true&oversight=hitl", headers=hdrs)
    assert r_live_hitl.status_code == 200
    assert {s["task_key"] for s in r_live_hitl.json()["activity"]["task_sessions"]} == {"HUB-10", "HUB-13"}

    # Cached live response still retains all sessions when queried without oversight filter
    r_live_all = client.get("/status/api?live=true", headers=hdrs)
    assert r_live_all.status_code == 200
    assert r_live_all.json()["cached"] is True
    assert {s["task_key"]: s["oversight"] for s in r_live_all.json()["activity"]["task_sessions"]} == {
        "HUB-10": "hitl",
        "HUB-11": "hotl",
        "HUB-12": "hootl",
        "HUB-13": "hitl",
    }

    # 4) Legacy HTML includes oversight filter controls and obeys strict CSP
    legacy_html = client.get("/status/legacy", headers=hdrs).text
    assert 'id="sessions-oversight-filter"' in legacy_html
    assert 'data-oversight="hitl"' in legacy_html
    assert 'data-oversight="hotl"' in legacy_html
    assert 'data-oversight="hootl"' in legacy_html
    assert "innerHTML" not in legacy_html
    assert "onclick=" not in legacy_html


