"""HUB-797 (2). Pending memo versions, work before ANALYZE, and the owner's recovery choices."""

# ruff: noqa: F811 - pytest fixtures
from __future__ import annotations

from contextlib import nullcontext
from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from detect_box import DAY, HOUR, Box
from healing_pg import pg  # noqa: F401
from test_hub778_pr3_heal_cli_contract import box as budget  # noqa: F401
from test_hub778_pr3_heal_cli_contract import heal  # noqa: F401
from test_hub778_pr5_heal_detect_contract import ALL, TOKEN, cfg, docs, no_network  # noqa: F401
from test_memory_github_sync import OWNER, PATH, Env, FakeGitHub, github  # noqa: F401

from knowgate.domain.models import GITHUB_PENDING_PREFIX
from knowgate.status.healing_probe import MemoryPublishHealthProbe


def test_pg_late_confirmation_of_archived_version_cannot_hide_failed_write(
        pg: SimpleNamespace, github: FakeGitHub, monkeypatch: pytest.MonkeyPatch) -> None:
    """The transaction that starts first saves last. Confirm the first PUT only after the second PUT failed."""
    env = Env(pg.repo, github)
    box = Box(pg, OWNER.tenant_id)
    verify = pg.repo.verify_document
    later: dict[str, Any] = {}
    with pg.repo._connect() as delayed:
        delayed.execute("SELECT 1")  # fix this transaction's now() before the other writer takes the lock

        def confirm(*args: Any, **kwargs: Any) -> Any:
            github.fail_writes = True
            with monkeypatch.context() as second:
                second.setattr(pg.repo, "_connect", lambda: nullcontext(delayed))
                later.update(env.save("second version"))
            return verify(*args, **kwargs)

        with monkeypatch.context() as first:
            first.setattr(pg.repo, "verify_document", confirm)
            earlier = env.save("first version")

    assert earlier["github_synced"] and len(github.commits) == 1 and "first version" in github.files[PATH]
    assert later["saved"] and later["github_deferred"]["reason"] == "github_write_failed"
    assert env.body() == "second version"
    assert [(r["document_id"], r["result"]) for r in env.writer.publish_deferred(box.tenant)] == [
        (later["document_id"], "ready")]
    assert box.found("memory_publish", workspaces=("main",)) == {}
    box.sql("""UPDATE public.documents SET created_at = created_at - interval '2 days',
               updated_at = updated_at - interval '2 days' WHERE tenant_id = %s""", box.tenant)
    assert box.found("memory_publish", workspaces=("main",)) == {later["document_id"]: "publish_deferred"}


def test_pg_only_uninterrupted_waits_carry_over_to_a_recent_version(pg: SimpleNamespace) -> None:
    box = Box(pg)
    for name in ("interrupted", "continuous"):
        box.memo(name, age=4 * DAY, status="archived")
    box.replaced(box.memo("interrupted", age=2 * DAY, status="archived", waits=False), box.memo("interrupted", age=HOUR))
    held = box.memo("continuous", age=HOUR, classifier=True)
    box.memo("published", age=4 * DAY, status="archived")
    box.memo("published", age=2 * DAY, waits=False)
    assert box.found("memory_publish") == {held: "review_deferred"}


def _row_visits(node: dict[str, Any]) -> int:
    """EXPLAIN gives averages per loop. Include rows discarded inside a join or scan."""
    rows = sum(node.get(key, 0) for key in ("Actual Rows", "Rows Removed by Join Filter", "Rows Removed by Filter"))
    return rows * node["Actual Loops"] + sum(_row_visits(child) for child in node.get("Plans", []))


def test_pg_three_thousand_pending_memos_without_statistics_do_not_require_pairwise_work(pg: SimpleNamespace) -> None:
    tenant = Box(pg).tenant
    size = 3000
    probe = MemoryPublishHealthProbe(pg.repo, workspaces=("w",), statement_timeout=timedelta(minutes=1))
    with pg.repo._connect() as conn:
        conn.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant,))
        # The batch stays uncommitted through EXPLAIN so autoanalyze cannot sample it.
        made = conn.execute(
            """INSERT INTO public.documents
                   (tenant_id, workspace_id, owner_id, title, tier, source_type, source_filename, latest_code_sha, created_at)
               SELECT %s, 'w', 'ann', 'memo', 'personal', 'mcp_memory', 'memo-' || n || '.md', %s,
                      now() - interval '2 days' - n * interval '1 second'
               FROM generate_series(1, %s) n RETURNING id, created_at""", (tenant, GITHUB_PENDING_PREFIX + "-:", size)).fetchall()
        assert not conn.execute("SELECT 1 FROM pg_stats WHERE schemaname = 'public' AND tablename = 'documents'").fetchone()
        plan = conn.execute(
            "EXPLAIN (ANALYZE, TIMING OFF, FORMAT JSON) " + probe._statement,
            {"tenant": tenant, "limit": 101, **probe._values()}).fetchone()["QUERY PLAN"][0]["Plan"]

    seen = probe.probe(tenant)
    assert (seen.status, seen.examined, seen.truncated) == ("anomalous", size, True)
    oldest = sorted(made, key=lambda row: row["created_at"])[:100]
    assert [(a.target_key, a.detail_code) for a in seen.anomalies] == [(str(row["id"]), "publish_deferred") for row in oldest]
    # Allow 100 visits per memo across all nodes. The repeated join alone discarded 4,498,500 rows on PG16.
    assert _row_visits(plan) < 100 * size


@pytest.mark.parametrize("text", [False, True], ids=["json", "text"])
def test_pg_heal_explains_how_to_resolve_missing_repositories(
        budget: SimpleNamespace, docs: Box, cfg: Any, no_network: None, text: bool) -> None:
    lost = docs.memo("first", workspace_id="lost")
    held = docs.memo("second", workspace_id="lost", classifier=True)
    before = docs.everything()
    answer = budget.heal(cfg(), *ALL, text=text)
    assert answer.code == 1 and docs.everything() == before
    if text:
        assert lost in answer.out and held in answer.out and "no_repository" in answer.out
        assert TOKEN not in answer.out + answer.err
        # The three alternatives in the operations guide, section 10-6.
        assert "매핑" in answer.out or "KNOWGATE_MEMORY_GITHUB_REPOS" in answer.out
        assert "save_memory" in answer.out and "보관" in answer.out
    else:
        assert {item["target_key"]: item["detail_code"] for item in answer.json["items"]} == {
            lost: "no_repository", held: "no_repository"}
        assert answer.json["next_steps"] == ["resolve_memory_repository"]


def test_pg_connected_memos_do_not_need_a_repository_change(
        budget: SimpleNamespace, docs: Box, cfg: Any, no_network: None) -> None:
    docs.memo("first")
    docs.memo("second", classifier=True)
    answer = budget.heal(cfg(), *ALL)
    assert answer.code == 1
    assert {item["detail_code"] for item in answer.json["items"]} == {"publish_deferred", "review_deferred"}
    assert "resolve_memory_repository" not in answer.json["next_steps"]
    plain = budget.heal(cfg(), *ALL, text=True)
    assert plain.code == 1 and "publish_deferred" in plain.out and "review_deferred" in plain.out
    assert all(word not in plain.out for word in ("no_repository", "매핑", "KNOWGATE_MEMORY_GITHUB_REPOS"))
