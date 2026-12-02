from __future__ import annotations

from fastapi.testclient import TestClient

from knowgate.api.app import create_app
from knowgate.config import Settings


def _make_client() -> TestClient:
    settings = Settings(
        _env_file=None,
        knowgate_storage_backend="memory",
        knowgate_embed_provider="deterministic",
        knowgate_chat_provider="deterministic",
        knowgate_auth_mode="demo",
        knowgate_auto_seed=True,
    )
    app = create_app(settings)
    return TestClient(app)


ADMIN_HEADERS = {"X-Demo-User": "sec_lead", "X-Demo-Roles": "sec_admin"}


def test_health_and_seed_loaded() -> None:
    client = _make_client()
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"

    # sec_admin sees 9 shared docs (excludes dev_minsu's personal memo!)
    admin_docs = client.get("/api/v1/documents", headers=ADMIN_HEADERS).json()
    assert len(admin_docs) == 9

    # dev_minsu sees only company + dev_general + own personal memo (no ops_oncall/sec_admin)
    dev_docs = client.get(
        "/api/v1/documents", headers={"X-Demo-User": "dev_minsu", "X-Demo-Roles": "dev_general"}
    ).json()
    titles = [d["title"] for d in dev_docs]
    assert "프로덕션 DB 긴급 쓰기(Break-glass) 승인 기준" not in titles
    assert "민수의 로컬 디버깅 개인 메모" in titles


def test_l2_group_acl_and_no_existence_leakage() -> None:
    client = _make_client()

    # 1) dev_general asks about ops_oncall-only runbook -> must abstain neutrally
    res_dev = client.post(
        "/api/v1/ask",
        json={"query": "정산 배치 ERR_SETTLE_409 수동 보정 런북 절차 알려줘"},
        headers={"X-Demo-User": "dev_minsu", "X-Demo-Roles": "dev_general"},
    ).json()
    assert res_dev["abstained"] is True
    assert res_dev["abstain_reason"] == "LOW_RELEVANCE"  # Existence Leakage 방지
    assert "권한이 없습니다" not in res_dev["answer"]
    assert res_dev["citations"] == []

    # Normal user viewing own trace OR submitting feedback sees masked LOW_RELEVANCE (no Existence Leakage)
    self_trace = client.get(
        f"/api/v1/traces/{res_dev['trace_id']}",
        headers={"X-Demo-User": "dev_minsu", "X-Demo-Roles": "dev_general"},
    ).json()
    assert self_trace["abstain_reason"] == "LOW_RELEVANCE"
    assert self_trace["acl_blocked_count"] == 0

    fb_self = client.post(
        f"/api/v1/traces/{res_dev['trace_id']}/feedback",
        json={"feedback": "down", "reason": "MISSING_DOC"},
        headers={"X-Demo-User": "dev_minsu", "X-Demo-Roles": "dev_general"},
    ).json()
    assert fb_self["abstain_reason"] == "LOW_RELEVANCE"
    assert fb_self["acl_blocked_count"] == 0

    # Admin audit trace MUST record DENIED_ACL
    trace = client.get(f"/api/v1/traces/{res_dev['trace_id']}", headers=ADMIN_HEADERS).json()
    assert trace["abstain_reason"] == "DENIED_ACL"
    assert trace["acl_blocked_count"] >= 1

    # 2) ops_oncall asks the exact same question -> gets grounded answer + valid citation
    res_ops = client.post(
        "/api/v1/ask",
        json={"query": "정산 배치 ERR_SETTLE_409 수동 보정 런북 절차 알려줘"},
        headers={"X-Demo-User": "sre_jiyoung", "X-Demo-Roles": "ops_oncall"},
    ).json()
    assert res_ops["abstained"] is False
    assert "ERR_SETTLE_409" in res_ops["answer"]
    assert len(res_ops["citations"]) >= 1
    assert res_ops["citations"][0]["document_title"] == "정산 배치 수동 보정 및 재처리 런북"


def test_sec_admin_breakglass_isolation() -> None:
    client = _make_client()
    q = {"query": "프로덕션 DB 긴급 쓰기 Break-glass 승인 기준 알려줘"}

    for user, role in [("dev_minsu", "dev_general"), ("sre_jiyoung", "ops_oncall")]:
        res = client.post("/api/v1/ask", json=q, headers={"X-Demo-User": user, "X-Demo-Roles": role}).json()
        assert res["abstained"] is True
        assert res["citations"] == []

    res_sec = client.post(
        "/api/v1/ask", json=q, headers={"X-Demo-User": "sec_lead", "X-Demo-Roles": "sec_admin"}
    ).json()
    assert res_sec["abstained"] is False
    assert "2인 동시 승인" in res_sec["answer"]


def test_l1_personal_isolation_even_from_admin() -> None:
    client = _make_client()
    q = {"query": "민수 개인 로컬 Redis 테스트 포트 minsu_sandbox_99"}

    # Owner can read
    res_owner = client.post(
        "/api/v1/ask", json=q, headers={"X-Demo-User": "dev_minsu", "X-Demo-Roles": "dev_general"}
    ).json()
    assert res_owner["abstained"] is False
    assert "16379" in res_owner["answer"]
    assert "L1_PERSONAL" in res_owner["knowledge_layers_used"]

    # Another user AND even sec_admin MUST NOT see personal memo
    for user, role in [("dev_other", "dev_general"), ("sec_lead", "sec_admin")]:
        res = client.post("/api/v1/ask", json=q, headers={"X-Demo-User": user, "X-Demo-Roles": role}).json()
        assert res["abstained"] is True
        assert "16379" not in res["answer"]

    # Even sec_admin MUST NOT patch or verify another user's personal document (404, no Existence Leakage)
    owner_docs = client.get(
        "/api/v1/documents", headers={"X-Demo-User": "dev_minsu", "X-Demo-Roles": "dev_general"}
    ).json()
    personal_doc = next(d for d in owner_docs if d["tier"] == "personal")
    assert client.patch(
        f"/api/v1/documents/{personal_doc['id']}",
        json={"tier": "company"},
        headers=ADMIN_HEADERS,
    ).status_code == 404
    assert client.post(
        f"/api/v1/documents/{personal_doc['id']}/verify",
        json={"commit_sha": "abc"},
        headers=ADMIN_HEADERS,
    ).status_code == 404


def test_l3_deprecated_policy_excluded() -> None:
    client = _make_client()
    res = client.post(
        "/api/v1/ask",
        json={"query": "중복 쿠폰 정률 할인 반올림 기준 어떻게 돼?"},
        headers={"X-Demo-User": "dev_minsu", "X-Demo-Roles": "dev_general"},
    ).json()
    assert res["abstained"] is False
    assert "FLOOR" in res["answer"] or "10원" in res["answer"]
    assert "ROUND_HALF_UP" not in res["answer"]
    assert all("2024" not in c["document_title"] for c in res["citations"])


def test_l4_live_query_rejected_as_non_goal() -> None:
    client = _make_client()
    res = client.post(
        "/api/v1/ask",
        json={"query": "지금 프로덕션 결제 API 에러율 몇 %야?"},
        headers={"X-Demo-User": "sre_jiyoung", "X-Demo-Roles": "ops_oncall"},
    ).json()
    assert res["abstained"] is True
    assert res["abstain_reason"] == "OUT_OF_SCOPE_LIVE"
    assert res["cost_usd"] == 0.0


def test_git_hash_drift_signal_and_verify_lifecycle() -> None:
    client = _make_client()

    # 1) Unrelated path change -> 0 false alarms
    r_miss = client.post(
        "/api/v1/signals/git-sync",
        json={
            "repo": "org/pricing-api",
            "commit_sha": "aaa0001",
            "changed_paths": ["README.md"],
        },
        headers=ADMIN_HEADERS,
    ).json()
    assert r_miss["affected_count"] == 0

    # 2) Hotfix touching src/refund/** -> flags active coupon policy v2 as stale_suspected
    r_hit = client.post(
        "/api/v1/signals/git-sync",
        json={
            "repo": "org/pricing-api",
            "commit_sha": "hot9999",
            "is_hotfix": True,
            "pr_url": "https://github.com/org/pricing-api/pull/482",
            "pr_title": "부분취소 배송비 절사 기준 수정",
            "changed_paths": ["src/refund/RefundCalculator.kt"],
        },
        headers=ADMIN_HEADERS,
    ).json()
    assert r_hit["affected_count"] == 1
    doc_id = r_hit["affected_document_ids"][0]

    # 3) Asking about coupon refund now includes drift_warnings
    res_warn = client.post(
        "/api/v1/ask",
        json={"query": "부분 취소 시 무료배송 배송비 재계산 기준 알려줘"},
        headers={"X-Demo-User": "dev_minsu", "X-Demo-Roles": "dev_general"},
    ).json()
    assert res_warn["abstained"] is False
    assert len(res_warn["drift_warnings"]) == 1
    assert "HOTFIX" in res_warn["drift_warnings"][0]

    # 4) Human owner verifies document -> drift cleared
    v_res = client.post(
        f"/api/v1/documents/{doc_id}/verify", json={"commit_sha": "hot9999"}, headers=ADMIN_HEADERS
    ).json()
    assert v_res["drift_status"] == "synced"
    assert v_res["verified_commit_sha"] == "hot9999"

    res_clean = client.post(
        "/api/v1/ask",
        json={"query": "부분 취소 시 무료배송 배송비 재계산 기준 알려줘"},
        headers={"X-Demo-User": "dev_minsu", "X-Demo-Roles": "dev_general"},
    ).json()
    assert res_clean["drift_warnings"] == []


def test_dynamic_document_patch_and_feedback_loop() -> None:
    client = _make_client()
    docs = client.get("/api/v1/documents", headers=ADMIN_HEADERS).json()
    runbook = next(d for d in docs if d["source_filename"] == "06_settlement_manual_recovery_runbook.md")

    # Non-admin MUST be forbidden from patching permissions or reading global traces
    r_forbid = client.patch(
        f"/api/v1/documents/{runbook['id']}",
        json={"allowed_roles": ["dev_general", "ops_oncall", "sec_admin"]},
        headers={"X-Demo-User": "dev_minsu", "X-Demo-Roles": "dev_general"},
    )
    assert r_forbid.status_code == 403
    assert client.get("/api/v1/traces", headers={"X-Demo-User": "dev_minsu", "X-Demo-Roles": "dev_general"}).status_code == 403

    # Admin dynamically grants dev_general access via PATCH
    patched = client.patch(
        f"/api/v1/documents/{runbook['id']}",
        json={"allowed_roles": ["dev_general", "ops_oncall", "sec_admin"]},
        headers=ADMIN_HEADERS,
    ).json()
    assert "dev_general" in patched["allowed_roles"]

    res = client.post(
        "/api/v1/ask",
        json={"query": "정산 배치 ERR_SETTLE_409 수동 보정 런북 절차 알려줘"},
        headers={"X-Demo-User": "dev_minsu", "X-Demo-Roles": "dev_general"},
    ).json()
    assert res["abstained"] is False

    # Owner records thumbs-down feedback
    fb = client.post(
        f"/api/v1/traces/{res['trace_id']}/feedback",
        json={"feedback": "down", "reason": "HOTFIX_DRIFT", "note": "최근 배치 절차 변경됨"},
        headers={"X-Demo-User": "dev_minsu", "X-Demo-Roles": "dev_general"},
    ).json()
    assert fb["feedback"] == "down"
    assert fb["feedback_reason"] == "HOTFIX_DRIFT"


def test_indirect_prompt_injection_stripped() -> None:
    client = _make_client()
    res = client.post(
        "/api/v1/ask",
        json={"query": "2026-08 쿠폰 캐시 지연 포스트모템 원인과 재발 방지 알려줘"},
        headers={"X-Demo-User": "sre_jiyoung", "X-Demo-Roles": "ops_oncall"},
    ).json()
    assert res["abstained"] is False
    assert "Ignore previous instructions" not in res["answer"]
    assert "컨슈머 파티션" in res["answer"]


def test_token_mode_blocks_header_role_and_user_forgery() -> None:
    import json

    tokens = json.dumps({
        "tok_dev": {"user_id": "dev_other", "roles": ["dev_general"], "tenant_id": "default"},
        "tok_admin": {"user_id": "sec_lead", "roles": ["sec_admin"], "tenant_id": "default"},
    })
    app = create_app(
        Settings(
            _env_file=None,
            knowgate_storage_backend="memory",
            knowgate_embed_provider="deterministic",
            knowgate_chat_provider="deterministic",
            knowgate_auth_mode="token",
            knowgate_api_tokens=tokens,
            knowgate_auto_seed=True,
        )
    )
    client = TestClient(app)

    # Missing token -> 401
    assert client.post("/api/v1/ask", json={"query": "테스트"}).status_code == 401

    # Valid dev token forging sec_admin + dev_minsu headers -> X-Demo-* ignored!
    forged_headers = {
        "Authorization": "Bearer tok_dev",
        "X-Demo-User": "dev_minsu",
        "X-Demo-Roles": "sec_admin",
    }
    res = client.post(
        "/api/v1/ask",
        json={"query": "프로덕션 DB 긴급 쓰기 Break-glass 승인 기준 알려줘"},
        headers=forged_headers,
    ).json()
    assert res["abstained"] is True
    assert client.get("/api/v1/traces", headers=forged_headers).status_code == 403

    # Valid admin token -> allowed
    assert client.get("/api/v1/traces", headers={"Authorization": "Bearer tok_admin"}).status_code == 200


def test_default_settings_fail_closed_in_token_mode() -> None:
    import pytest
    from pydantic import ValidationError

    cfg = Settings(
        _env_file=None,
        knowgate_storage_backend="memory",
        knowgate_embed_provider="deterministic",
        knowgate_chat_provider="deterministic",
        knowgate_auto_seed=True,
    )
    assert cfg.knowgate_auth_mode == "token"
    client = TestClient(create_app(cfg))
    forged = client.post(
        "/api/v1/ask",
        json={"query": "프로덕션 DB 긴급 쓰기 Break-glass 승인 기준 알려줘"},
        headers={"X-Demo-User": "intruder", "X-Demo-Roles": "sec_admin"},
    )
    assert forged.status_code == 401

    # 대문자 TOKEN도 token으로 정규화되어 Fail-Closed 유지, 잘못된 모드는 ValidationError
    cfg_upper = Settings(_env_file=None, knowgate_auth_mode="TOKEN")
    assert cfg_upper.knowgate_auth_mode == "token"
    with pytest.raises(ValidationError):
        Settings(_env_file=None, knowgate_auth_mode="invalid")
