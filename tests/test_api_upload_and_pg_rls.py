from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from knowgate.api.app import create_app
from knowgate.config import Settings
from knowgate.services.seed_loader import load_seed_pack


def test_multipart_upload_and_eval_api_endpoints() -> None:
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

    # 1. Multipart file upload with scope_labels (requires sec_admin for shared docs)
    md_bytes = "# QA Canary\nCanary 전용 에러 코드 ERR_CANARY_777 발생 시 즉시 배포를 중단합니다.".encode("utf-8")
    r_up = client.post(
        "/api/v1/documents/upload",
        files={"file": ("canary_guide.md", md_bytes, "text/markdown")},
        data={
            "title": "카나리 전용 가이드",
            "tier": "group",
            "allowed_roles": '["ops_oncall"]',
            "scope_labels": '{"env": "canary"}',
            "doc_version": "v1",
        },
        headers=admin_headers,
    )
    assert r_up.status_code == 200
    assert r_up.json()["chunk_count"] >= 1

    # Matching role + matching scope -> found
    r_hit = client.post(
        "/api/v1/ask",
        json={"query": "ERR_CANARY_777 발생 시 조치 방법", "context": {"env": "canary"}},
        headers={"X-Demo-User": "sre_1", "X-Demo-Roles": "ops_oncall"},
    ).json()
    assert r_hit["abstained"] is False
    assert "ERR_CANARY_777" in r_hit["answer"]

    # Wrong env -> blocked by AND scope
    r_miss = client.post(
        "/api/v1/ask",
        json={"query": "ERR_CANARY_777 발생 시 조치 방법", "context": {"env": "prod"}},
        headers={"X-Demo-User": "sre_1", "X-Demo-Roles": "ops_oncall"},
    ).json()
    assert r_miss["abstained"] is True

    # 1b. Invalid tier on upload -> 400 (never 500)
    r_bad_tier = client.post(
        "/api/v1/documents/upload",
        files={"file": ("x.md", b"hello", "text/markdown")},
        data={"title": "잘못된 계층", "tier": "invalid"},
        headers=admin_headers,
    )
    assert r_bad_tier.status_code == 400

    # 2. Eval run endpoint (requires sec_admin)
    r_eval = client.get("/api/v1/evals/run?suite=eng_ops", headers=admin_headers).json()
    assert r_eval["gate_passed"] is True
    assert r_eval["knowgate"]["total"] >= 80


@pytest.mark.skipif(
    not os.getenv("KNOWGATE_LIVE_PG_URL"),
    reason="Set KNOWGATE_LIVE_PG_URL to run live PostgreSQL Forced RLS verification",
)
def test_live_postgres_forced_rls_and_jsonb_scope() -> None:
    pg_url = os.environ["KNOWGATE_LIVE_PG_URL"]
    app = create_app(
        Settings(
            _env_file=None,
            knowgate_storage_backend="postgres",
            knowgate_database_url=pg_url,
            knowgate_embed_provider="deterministic",
            knowgate_chat_provider="deterministic",
            knowgate_auth_mode="demo",
            knowgate_auto_seed=False,
        )
    )
    client = TestClient(app)

    admin_headers = {"X-Demo-User": "sec_lead", "X-Demo-Roles": "sec_admin"}

    # Load seed pack into real PostgreSQL if empty
    if not client.get("/api/v1/documents", headers=admin_headers).json():
        seed_dir = Path(__file__).resolve().parents[1] / "seed" / "eng_ops"
        load_seed_pack(app.state.knowledge_service, seed_dir)
        # Also ingest staging-only exception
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

    # 1. Real PostgreSQL kernel Forced RLS blocks dev_general from ops_oncall runbook
    r_dev = client.post(
        "/api/v1/ask",
        json={"query": "정산 배치 ERR_SETTLE_409 수동 보정 런북 절차 알려줘"},
        headers={"X-Demo-User": "dev_minsu", "X-Demo-Roles": "dev_general"},
    ).json()
    assert r_dev["abstained"] is True
    assert r_dev["citations"] == []

    # 2. Real PostgreSQL kernel Forced RLS allows ops_oncall
    r_ops = client.post(
        "/api/v1/ask",
        json={"query": "정산 배치 ERR_SETTLE_409 수동 보정 런북 절차 알려줘"},
        headers={"X-Demo-User": "sre_jiyoung", "X-Demo-Roles": "ops_oncall"},
    ).json()
    assert r_ops["abstained"] is False
    assert "ERR_SETTLE_409" in r_ops["answer"]

    # 3. Real PostgreSQL JSONB @> RLS blocks staging doc in prod context
    r_prod = client.post(
        "/api/v1/ask",
        json={"query": "스테이징 테스트 부분 취소 배송비 999원 모의 계산", "context": {"env": "prod", "domain": "payment"}},
        headers={"X-Demo-User": "dev_minsu", "X-Demo-Roles": "dev_general"},
    ).json()
    assert "999원" not in r_prod["answer"]

    # 4. Real PostgreSQL JSONB @> RLS allows staging doc in staging context
    r_stg = client.post(
        "/api/v1/ask",
        json={"query": "스테이징 테스트 부분 취소 배송비 999원 모의 계산", "context": {"env": "staging", "domain": "payment"}},
        headers={"X-Demo-User": "dev_minsu", "X-Demo-Roles": "dev_general"},
    ).json()
    assert r_stg["abstained"] is False
    assert "999원" in r_stg["answer"]

    # 5. Real PostgreSQL PATCH synchronizes document_chunks under Forced RLS
    docs = client.get("/api/v1/documents", headers=admin_headers).json()
    runbook = next(d for d in docs if d["source_filename"] == "06_settlement_manual_recovery_runbook.md")
    try:
        client.patch(
            f"/api/v1/documents/{runbook['id']}",
            json={"allowed_roles": ["dev_general", "ops_oncall", "sec_admin"]},
            headers=admin_headers,
        )
        r_after = client.post(
            "/api/v1/ask",
            json={"query": "정산 배치 ERR_SETTLE_409 수동 보정 런북 절차 알려줘"},
            headers={"X-Demo-User": "dev_minsu", "X-Demo-Roles": "dev_general"},
        ).json()
        assert r_after["abstained"] is False
        assert "ERR_SETTLE_409" in r_after["answer"]
    finally:
        # Restore original roles for idempotency
        client.patch(
            f"/api/v1/documents/{runbook['id']}",
            json={"allowed_roles": ["ops_oncall", "sec_admin"]},
            headers=admin_headers,
        )

    # 6. Real PostgreSQL skill_catalog Forced RLS & dict_row round-trip
    from knowgate.status.skill_catalog import PostgresSkillCatalogStore

    cat_store = PostgresSkillCatalogStore(app.state.repo)
    try:
        synced = cat_store.replace_catalog(
            "default",
            [
                {
                    "skill_name": "pg-role-skill",
                    "kind": "role",
                    "refresh_cadence": "weekly",
                    "description": "PG16 Forced RLS verification skill",
                    "source_path": ".agents/skills/pg-role-skill/SKILL.md",
                }
            ],
            source_repo="example-org/skills",
            source_commit="1234567",
            prune=True,
        )
        assert synced["upserted"] == 1 and synced["total"] == 1
        assert [s.skill_name for s in cat_store.list_catalog("default", kind="role")] == ["pg-role-skill"]
        assert cat_store.list_catalog("other-tenant", kind="all") == []
    finally:
        cat_store.replace_catalog("default", [], prune=True)
