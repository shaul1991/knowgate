"""Optional feedback persistence checks on the existing disposable pgvector fixture.

Set KNOWGATE_LIVE_PG_ADMIN_URL only to a disposable cluster. The fixture refuses
clusters with an existing application role and never uses a deployed database.
"""
from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import UUID

import pytest
from fastapi.testclient import TestClient

from test_live_pg_hardening import ADMIN_URL, live  # noqa: F401 - shared isolated cluster fixture
from test_mcp_feedback import TOKENS
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.api.app import create_app
from knowgate.config import Settings
from knowgate.domain.models import FeedbackRequest, Principal, QueryTrace
from knowgate.services.trace_service import TraceService


pytestmark = pytest.mark.skipif(not ADMIN_URL, reason="Set KNOWGATE_LIVE_PG_ADMIN_URL to a disposable pgvector cluster")


@pytest.mark.parametrize("kind", ["plain", "supa"])
def test_feedback_persists_and_concurrent_reports_replace_one_row(live, kind):
    cfg = Settings(
        _env_file=None, knowgate_storage_backend="postgres", knowgate_database_url=live.app_url(live.db(kind)),
        knowgate_db_pool_max=4, knowgate_auto_seed=False,
        knowgate_embed_provider="deterministic", knowgate_chat_provider="deterministic",
        knowgate_auth_mode="token", knowgate_api_tokens=json.dumps(TOKENS), jev_api_key="", typesafe_api_key="",
    )
    app = create_app(cfg)
    repo = app.state.repo
    try:
        trace = repo.save_trace(QueryTrace(
            user_id="reader", tenant_id="tenant-a", query_text="Synthetic regression query", abstained=True,
            abstain_reason="DENIED_ACL", acl_blocked_count=2,
        ))
        trace_id = str(trace.trace_id)
        call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "report_knowgate_wrong_answer", "arguments": {
                "trace_id": trace_id, "reason": "WRONG_REPOSITORY", "roles": ["sec_admin"], "user_id": "reader",
            },
        }}
        with TestClient(app) as client:
            for token in ("synthetic-peer", "synthetic-other"):
                result = client.post("/mcp", json=call, headers={"Authorization": f"Bearer {token}"}).json()["result"]
                assert result == {"isError": True, "content": [{"type": "text", "text": "Error: Trace not found"}]}
                assert repo.get_trace(trace.trace_id).feedback is None
            for _ in range(2):
                result = client.post("/mcp", json=call, headers={"Authorization": "Bearer synthetic-owner"}).json()["result"]
                assert result["isError"] is False
                assert json.loads(result["content"][0]["text"]) == {"reported": True, "trace_id": trace_id}
            response = client.post(f"/api/v1/traces/{trace_id}/feedback", json={
                "feedback": "down", "reason": "MISSING_DOC", "note": "Synthetic note",
            }, headers={"Authorization": "Bearer synthetic-admin"})
            assert response.status_code == 200

        with PostgresKnowledgeRepository(cfg.knowgate_database_url) as independent:
            stored = independent.get_trace(UUID(trace_id))
            assert (stored.feedback, stored.feedback_reason, stored.feedback_note) == ("down", "MISSING_DOC", "Synthetic note")
            assert stored.abstain_reason == "DENIED_ACL" and stored.query_text == trace.query_text

        service = TraceService(repo)
        principal = Principal(user_id="reader", tenant_id="tenant-a", roles=[])
        barrier = Barrier(4)

        def submit(index):
            barrier.wait(timeout=10)
            return service.submit_feedback(trace.trace_id, FeedbackRequest(
                feedback="down", reason="WRONG_CITATION", note=f"Synthetic report {index}",
            ), principal)

        with ThreadPoolExecutor(max_workers=4) as executor:
            updates = list(executor.map(submit, range(4)))
        assert all(t.trace_id == trace.trace_id and t.feedback == "down" for t in updates)
        stored = repo.get_trace(trace.trace_id)
        assert stored.feedback_reason == "WRONG_CITATION"
        assert stored.feedback_note in {f"Synthetic report {i}" for i in range(4)}
        with repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT count(*) AS n FROM query_traces WHERE trace_id = %s", (trace.trace_id,))
            assert cur.fetchone()["n"] == 1
    finally:
        repo.close()
