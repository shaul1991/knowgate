from __future__ import annotations

from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from knowgate.adapters.ai.jev_client import JevSystemOneClient
from knowgate.api.app import create_app
from knowgate.config import Settings
from knowgate.domain.models import KnowledgeTier
from knowgate.services.jev_classifier import KnowGateJevClassifier, QueryIntent


def _mock_transport(body: str) -> httpx.MockTransport:
    return httpx.MockTransport(lambda req: httpx.Response(200, content=body, request=req))


def test_classify_query_intent_high_and_low_confidence() -> None:
    classifier = KnowGateJevClassifier(JevSystemOneClient(api_key="ts_test_key"))
    real_cls = httpx.Client

    # High confidence -> exact intent
    t_ok = _mock_transport('{"answers":{"query_intent":{"choice":"FACT_LOOKUP","confidence":0.92}}}')
    with patch("knowgate.adapters.ai.jev_client.httpx.Client", side_effect=lambda **kw: real_cls(transport=t_ok, **kw)):
        r1 = classifier.classify_query_intent("ERR_COUPON_LOCK_TIMEOUT 의미 알려줘")
    assert r1.intent == QueryIntent.FACT_LOOKUP
    assert r1.confidence == 0.92
    assert r1.source == "jev"

    # Below threshold (0.70) -> UNKNOWN
    t_low = _mock_transport('{"answers":{"query_intent":{"choice":"FACT_LOOKUP","confidence":0.55}}}')
    with patch("knowgate.adapters.ai.jev_client.httpx.Client", side_effect=lambda **kw: real_cls(transport=t_low, **kw)):
        r2 = classifier.classify_query_intent("애매한 질문")
    assert r2.intent == QueryIntent.UNKNOWN
    assert r2.source == "low_confidence"


def test_recommend_document_classification_enforces_fail_closed_governance() -> None:
    classifier = KnowGateJevClassifier(JevSystemOneClient(api_key="ts_test_key"))
    real_cls = httpx.Client

    # 1. company tier (even with 0.99 confidence) MUST ALWAYS require human approval
    t_comp = _mock_transport(
        '{"answers":{"tier":{"choice":"company","confidence":0.99},"domain":{"choice":"payment","confidence":0.95}}}'
    )
    with patch("knowgate.adapters.ai.jev_client.httpx.Client", side_effect=lambda **kw: real_cls(transport=t_comp, **kw)):
        r_comp = classifier.recommend_document_classification("쿠폰 정책 v2", "정률 쿠폰은 FLOOR 버림 처리합니다.")
    assert r_comp.recommended_tier == KnowledgeTier.COMPANY
    assert r_comp.recommended_scope_labels == {"domain": "payment"}
    assert r_comp.requires_human_approval is True

    # 2. security domain (even group tier with 0.98 confidence) MUST ALWAYS require human approval
    t_sec = _mock_transport(
        '{"answers":{"tier":{"choice":"group","confidence":0.98},"domain":{"choice":"security","confidence":0.96}}}'
    )
    with patch("knowgate.adapters.ai.jev_client.httpx.Client", side_effect=lambda **kw: real_cls(transport=t_sec, **kw)):
        r_sec = classifier.recommend_document_classification("Break-glass 기준", "2인 동시 승인 필요")
    assert r_sec.recommended_tier == KnowledgeTier.GROUP
    assert r_sec.recommended_scope_labels == {"domain": "security"}
    assert r_sec.requires_human_approval is True

    # 3. Low tier confidence (<0.85) -> Fail-Closed to personal + human approval
    t_low = _mock_transport(
        '{"answers":{"tier":{"choice":"company","confidence":0.60},"domain":{"choice":"order","confidence":0.80}}}'
    )
    with patch("knowgate.adapters.ai.jev_client.httpx.Client", side_effect=lambda **kw: real_cls(transport=t_low, **kw)):
        r_low = classifier.recommend_document_classification("초안 메모", "검토 중")
    assert r_low.recommended_tier == KnowledgeTier.PERSONAL
    assert r_low.requires_human_approval is True

    # 4. High-confidence non-security group doc -> auto recommendation eligible
    t_grp = _mock_transport(
        '{"answers":{"tier":{"choice":"group","confidence":0.93},"domain":{"choice":"settlement","confidence":0.91}}}'
    )
    with patch("knowgate.adapters.ai.jev_client.httpx.Client", side_effect=lambda **kw: real_cls(transport=t_grp, **kw)):
        r_grp = classifier.recommend_document_classification("정산 런북", "ERR_SETTLE_409 복구 절차")
    assert r_grp.recommended_tier == KnowledgeTier.GROUP
    assert r_grp.recommended_scope_labels == {"domain": "settlement"}
    assert r_grp.requires_human_approval is False

    # 5. Fail-Closed domain edge cases (high-confidence group tier must STILL require human approval):
    #    - security with low confidence (0.69)
    #    - security with missing confidence
    #    - missing domain answer
    #    - unrecognized domain choice
    for payload in [
        '{"answers":{"tier":{"choice":"group","confidence":0.99},"domain":{"choice":"security","confidence":0.69}}}',
        '{"answers":{"tier":{"choice":"group","confidence":0.99},"domain":{"choice":"security"}}}',
        '{"answers":{"tier":{"choice":"group","confidence":0.99}}}',
        '{"answers":{"tier":{"choice":"group","confidence":0.99},"domain":{"choice":"unrecognized","confidence":0.99}}}',
    ]:
        t_edge = _mock_transport(payload)
        with patch("knowgate.adapters.ai.jev_client.httpx.Client", side_effect=lambda **kw: real_cls(transport=t_edge, **kw)):
            r_edge = classifier.recommend_document_classification("민감 운영 문서", "권한 경계 확인 필요")
        assert r_edge.requires_human_approval is True, f"Fail-Closed violated for payload: {payload}"


def test_classify_api_endpoints_require_auth_and_fallback_when_no_key() -> None:
    app = create_app(
        Settings(
            _env_file=None,
            knowgate_storage_backend="memory",
            knowgate_embed_provider="deterministic",
            knowgate_chat_provider="deterministic",
            knowgate_auth_mode="token",
            knowgate_api_tokens='{"tok_dev":{"user_id":"dev_1","roles":["dev_general"],"tenant_id":"default"}}',
            knowgate_auto_seed=False,
        )
    )
    client = TestClient(app)

    # Unauthenticated -> 401
    assert client.post("/api/v1/classify/query-intent", json={"query": "hello"}).status_code == 401
    assert client.post(
        "/api/v1/classify/document-recommendation",
        json={"title": "t", "excerpt": "e"},
    ).status_code == 401

    # Authenticated without JEV_API_KEY -> safe Fail-Closed fallback
    headers = {"Authorization": "Bearer tok_dev"}
    r_intent = client.post("/api/v1/classify/query-intent", json={"query": "hello"}, headers=headers)
    assert r_intent.status_code == 200
    assert r_intent.json()["intent"] == "UNKNOWN"

    r_doc = client.post(
        "/api/v1/classify/document-recommendation",
        json={"title": "테스트 문서", "excerpt": "내용"},
        headers=headers,
    )
    assert r_doc.status_code == 200
    body = r_doc.json()
    assert body["recommended_tier"] == "personal"
    assert body["requires_human_approval"] is True


def test_ask_pipeline_wires_jev_intent_early_gating_and_failsafe() -> None:
    app = create_app(
        Settings(
            _env_file=None,
            knowgate_storage_backend="memory",
            knowgate_embed_provider="deterministic",
            knowgate_chat_provider="deterministic",
            knowgate_auth_mode="demo",
            knowgate_auto_seed=True,
            jev_api_key="ts_test_key",
        )
    )
    client = TestClient(app)
    real_cls = httpx.Client
    headers = {"X-Demo-User": "dev_minsu", "X-Demo-Roles": "dev_general"}

    # 1. OUT_OF_SCOPE -> early abstain before embed/retrieve/LLM
    t_oos = _mock_transport('{"answers":{"query_intent":{"choice":"OUT_OF_SCOPE","confidence":0.95}}}')
    with patch("knowgate.adapters.ai.jev_client.httpx.Client", side_effect=lambda **kw: real_cls(transport=t_oos, **kw)):
        r_oos = client.post("/api/v1/ask", json={"query": "오늘 점심 메뉴 추천해줘"}, headers=headers).json()
    assert r_oos["abstained"] is True
    assert r_oos["abstain_reason"] == "OUT_OF_SCOPE"
    assert r_oos["query_intent"] == "OUT_OF_SCOPE"
    assert "embed_ms" not in r_oos["latency_ms"]
    assert "intent_ms" in r_oos["latency_ms"]

    # 2. LIVE_METRICS (phrasing not matched by regex) -> early abstain OUT_OF_SCOPE_LIVE
    t_live = _mock_transport('{"answers":{"query_intent":{"choice":"LIVE_METRICS","confidence":0.94}}}')
    with patch("knowgate.adapters.ai.jev_client.httpx.Client", side_effect=lambda **kw: real_cls(transport=t_live, **kw)):
        r_live = client.post("/api/v1/ask", json={"query": "결제 서비스 방금 응답 지연 어때?"}, headers=headers).json()
    assert r_live["abstained"] is True
    assert r_live["abstain_reason"] == "OUT_OF_SCOPE_LIVE"
    assert r_live["query_intent"] == "LIVE_METRICS"
    assert "embed_ms" not in r_live["latency_ms"]

    # 3. FACT_LOOKUP -> proceeds to normal RAG and attaches intent metadata
    t_fact = _mock_transport('{"answers":{"query_intent":{"choice":"FACT_LOOKUP","confidence":0.96}}}')
    with patch("knowgate.adapters.ai.jev_client.httpx.Client", side_effect=lambda **kw: real_cls(transport=t_fact, **kw)):
        r_fact = client.post("/api/v1/ask", json={"query": "쿠폰 중복 할인 소수점 처리 규칙"}, headers=headers).json()
    assert r_fact["abstained"] is False
    assert r_fact["query_intent"] == "FACT_LOOKUP"
    assert r_fact["query_intent_source"] == "jev"
    assert "intent_ms" in r_fact["latency_ms"]
    assert "embed_ms" in r_fact["latency_ms"]

    # 4. Classifier raises unexpected error -> Fail-Safe fallback continues to normal RAG
    with patch.object(app.state.jev_classifier, "classify_query_intent", side_effect=RuntimeError("boom")):
        r_err = client.post("/api/v1/ask", json={"query": "쿠폰 중복 할인 소수점 처리 규칙"}, headers=headers).json()
    assert r_err["abstained"] is False
    assert r_err["query_intent"] == "UNKNOWN"
    assert r_err["query_intent_source"] == "fallback:classifier_error"


def test_upload_endpoint_returns_fail_closed_jev_recommendation_without_mutating_tier() -> None:
    app = create_app(
        Settings(
            _env_file=None,
            knowgate_storage_backend="memory",
            knowgate_embed_provider="deterministic",
            knowgate_chat_provider="deterministic",
            knowgate_auth_mode="demo",
            knowgate_auto_seed=False,
            jev_api_key="ts_test_key",
        )
    )
    client = TestClient(app)
    real_cls = httpx.Client

    # Non-admin uploads personal draft; Jev recommends company -> document MUST stay personal, recommendation Fail-Closed
    t_rec = _mock_transport(
        '{"answers":{"tier":{"choice":"company","confidence":0.97},"domain":{"choice":"payment","confidence":0.95}}}'
    )
    with patch("knowgate.adapters.ai.jev_client.httpx.Client", side_effect=lambda **kw: real_cls(transport=t_rec, **kw)):
        r_up = client.post(
            "/api/v1/documents/upload",
            files={"file": ("coupon_draft.md", b"# Coupon Draft\nFLOOR rounding", "text/markdown")},
            data={"title": "쿠폰 초안", "tier": "personal"},
            headers={"X-Demo-User": "dev_minsu", "X-Demo-Roles": "dev_general"},
        )
    assert r_up.status_code == 200
    body = r_up.json()
    assert body["document"]["tier"] == "personal"
    assert body["document"]["owner_id"] == "dev_minsu"
    rec = body["classification_recommendation"]
    assert rec["recommended_tier"] == "company"
    assert rec["recommended_scope_labels"] == {"domain": "payment"}
    assert rec["requires_human_approval"] is True

    # Opt-out flag recommend_classification=false -> None
    r_optout = client.post(
        "/api/v1/documents/upload",
        files={"file": ("memo.md", b"local tip", "text/markdown")},
        data={"title": "로컬 메모", "tier": "personal", "recommend_classification": "false"},
        headers={"X-Demo-User": "dev_minsu", "X-Demo-Roles": "dev_general"},
    )
    assert r_optout.status_code == 200
    assert r_optout.json()["classification_recommendation"] is None
