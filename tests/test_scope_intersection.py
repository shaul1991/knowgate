from __future__ import annotations

from fastapi.testclient import TestClient

from knowgate.api.app import create_app
from knowgate.config import Settings


def test_abac_and_scope_intersection_and_specificity() -> None:
    app = create_app(
        Settings(
            _env_file=None,
            knowgate_storage_backend="memory",
            knowgate_embed_provider="deterministic",
            knowgate_chat_provider="deterministic",
            knowgate_auth_mode="demo",
            knowgate_auto_seed=True,
        )
    )
    client = TestClient(app)

    admin_headers = {"X-Demo-User": "sec_lead", "X-Demo-Roles": "sec_admin"}

    # 1) Add staging-only test exception document
    client.post(
        "/api/v1/documents",
        json={
            "title": "스테이징 테스트 전용 부분취소 예외",
            "content": "# 스테이징 예외\n스테이징 테스트 환경에서는 부분 취소 배송비를 999원으로 모의 계산합니다.",
            "tier": "company",
            "scope_labels": {"env": "staging", "domain": "payment"},
        },
        headers=admin_headers,
    )

    # 2) Add prod + bigsmile-2026 + payment 3-condition exception document
    client.post(
        "/api/v1/documents",
        json={
            "title": "빅스마일 2026 프로덕션 결제 예외 정책",
            "content": "# 부분 취소 배송비 면제 예외\n빅스마일 행사 기간 중 첫 1회 부분 취소 시 무료배송 기준 미달이어도 원배송비 3,000원을 면제합니다.",
            "tier": "company",
            "scope_labels": {"env": "prod", "project": "bigsmile-2026", "domain": "payment"},
        },
        headers=admin_headers,
    )

    # Case A: Prod + bigsmile-2026 + payment -> specificity 3 exception ranks #1, staging MUST NOT leak
    res_prod = client.post(
        "/api/v1/ask",
        json={
            "query": "부분 취소 무료배송 기준 미달 원배송비 기준 알려줘",
            "context": {"env": "prod", "project": "bigsmile-2026", "domain": "payment"},
        },
        headers={"X-Demo-User": "dev_minsu", "X-Demo-Roles": "dev_general"},
    ).json()
    assert res_prod["abstained"] is False
    assert "999원" not in res_prod["answer"]
    assert res_prod["citations"][0]["document_title"] == "빅스마일 2026 프로덕션 결제 예외 정책"

    # Case B: General prod query (no project) -> neither staging nor bigsmile exception contaminates company baseline
    res_general = client.post(
        "/api/v1/ask",
        json={
            "query": "부분 취소 무료배송 기준 미달 원배송비 기준 알려줘",
            "context": {"env": "prod"},
        },
        headers={"X-Demo-User": "dev_minsu", "X-Demo-Roles": "dev_general"},
    ).json()
    assert res_general["abstained"] is False
    assert "999원" not in res_general["answer"]
    assert all("빅스마일" not in c["document_title"] for c in res_general["citations"])
    assert "3,000원" in res_general["answer"]

    # Case C: Staging + payment query -> staging test exception IS visible
    res_stg = client.post(
        "/api/v1/ask",
        json={
            "query": "스테이징 테스트 부분 취소 배송비 모의 계산",
            "context": {"env": "staging", "domain": "payment"},
        },
        headers={"X-Demo-User": "dev_minsu", "X-Demo-Roles": "dev_general"},
    ).json()
    assert res_stg["abstained"] is False
    assert "999원" in res_stg["answer"]
