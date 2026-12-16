"""Exercise both HTTP transports with deterministic adapters and a disposable pgvector database."""

import json

import pytest

from test_live_pg_hardening import ADMIN_URL, _admin, _apply_all_twice, live  # noqa: F401

from knowgate.adapters.ai.deterministic import (
    DeterministicChatAdapter,
    DeterministicEmbeddingAdapter,
    DeterministicRerankerAdapter,
)
from knowgate.config import Settings
from knowgate.eval import live_answer_targeting as targeting


@pytest.mark.skipif(not ADMIN_URL, reason="Requires disposable PostgreSQL")
def test_targeting_cli_persists_only_synthetic_data_and_compares_both_transports(live, monkeypatch, capsys):
    with _admin(live.plain_db) as conn:
        _apply_all_twice(conn)
    monkeypatch.setattr("knowgate.api.app.build_ai_ports", lambda *_: (
        DeterministicEmbeddingAdapter(), DeterministicRerankerAdapter(), DeterministicChatAdapter(),
    ))
    monkeypatch.setattr(targeting, "get_settings", lambda: Settings(
        _env_file=None, knowgate_embed_provider="gemini", knowgate_chat_provider="gemini",
        knowgate_default_tenant="ordinary", knowgate_database_url="unused",
    ))
    monkeypatch.setenv(targeting.DATABASE_ENV, live.app_url(live.plain_db))
    code = targeting.main()
    report = json.loads(capsys.readouterr().out)
    assert report["database"]["forced_rls"] is True
    assert report["seeded_documents"] == 2 and report["total"] == 6
    assert code == int(report["passed"] != report["total"])
    rows = {(r["transport"], r["id"]): r for r in report["results"]}
    assert len(rows) == 6
    for case in ("target-001", "target-002", "target-003"):
        rest, mcp = rows["rest", case], rows["mcp", case]
        assert rest["stage"] != "request_error" and rest["candidates"] and rest["reranked"]
        for field in ("passed", "stage", "reason", "generation", "citations"):
            assert rest[field] == mcp[field]
    with _admin(live.plain_db) as conn:
        tenants = conn.execute("SELECT DISTINCT tenant_id FROM documents").fetchall()
        assert len(tenants) == 1 and tenants[0]["tenant_id"].startswith("eval-")
        assert conn.execute("SELECT count(*) AS n FROM query_traces WHERE tenant_id = %s",
                            (tenants[0]["tenant_id"],)).fetchone()["n"] == 6
