"""HUB-797. Archived changes cannot reorder saves, and a reset cannot repair an unreadable key."""

# ruff: noqa: F811 - pytest fixtures
from __future__ import annotations

import time
from collections.abc import Iterator
from datetime import timedelta
from types import SimpleNamespace
from typing import Any
from uuid import UUID

import pytest
from detect_box import DAY, HOUR, Box
from healing_api import EVENTS, SUMMARY, host
from healing_pg import pg  # noqa: F401
from pydantic import ValidationError
from test_hub778_pr6_healing_history_contract import BACKFILL, COLUMNS, box, closed  # noqa: F401
from test_memory_github_sync import OWNER, PATH, Env, FakeGitHub, github  # noqa: F401

from knowgate.domain.models import DocumentPatchRequest


@pytest.fixture(autouse=True)
def separate_saves(pg: SimpleNamespace) -> Iterator[None]:
    """Env saves to one fixed filename in the disposable database shared by this module."""
    yield
    pg.admin.execute("DELETE FROM public.documents WHERE tenant_id = %s AND source_type = 'mcp_memory'", (OWNER.tenant_id,))


def test_archived_tag(pg, github):
    env, data = Env(pg.repo, github), Box(pg, OWNER.tenant_id)
    first = env.save("A")
    assert first["github_synced"]
    github.fail_writes = True
    assert env.save("B")["github_deferred"]["reason"] == "github_write_failed"
    data.sql("""UPDATE documents SET created_at=created_at-interval '2 days',
                updated_at=updated_at-interval '2 days' WHERE tenant_id=%s""", data.tenant)
    current = env.save("C")
    assert current["github_deferred"]["reason"] == "github_write_failed"
    expected = {current["document_id"]: "publish_deferred"}
    assert data.found("memory_publish", workspaces=("main",)) == expected
    env.svc.patch_document(UUID(first["document_id"]), DocumentPatchRequest(tags=["history"]))
    assert data.found("memory_publish", workspaces=("main",)) == expected


def test_cleared_invalid_key(box, closed):
    box.put("failed", "old\nkey", age=timedelta(days=20))
    box.put("breaker_reset", "old\nkey", age=timedelta(days=19))
    api = host(box.tenant, box.pg.dsn)
    assert api.get(EVENTS).status_code == 503
    assert api.get(SUMMARY).status_code == 503


@pytest.mark.parametrize("first_failed", [False, True], ids=["continuous", "interrupted"])
def test_tagging_a_replaced_save_does_not_change_the_wait(
        pg: SimpleNamespace, github: FakeGitHub, first_failed: bool) -> None:
    env, data = Env(pg.repo, github), Box(pg, OWNER.tenant_id)
    github.fail_writes = first_failed
    first = env.save("A")
    github.fail_writes = not first_failed
    second = env.save("B")
    assert (first["github_synced"], second["github_synced"]) == (not first_failed, first_failed)
    data.sql("""UPDATE public.documents SET created_at = created_at - interval '2 days',
                updated_at = updated_at - interval '2 days' WHERE tenant_id = %s""", data.tenant)
    github.fail_writes = True
    current = env.save("C")
    assert current["github_deferred"]["reason"] == "github_write_failed"
    expected = {} if first_failed else {current["document_id"]: "publish_deferred"}
    assert data.found("memory_publish", workspaces=("main",)) == expected
    env.svc.patch_document(UUID(first["document_id"]), DocumentPatchRequest(tags=["history"]))
    assert [item["document_id"] for item in env.writer.publish_deferred(data.tenant)] == [current["document_id"]]
    assert len(github.commits) == 1 and env.body() == "C"
    assert data.found("memory_publish", workspaces=("main",)) == expected


def test_late_put_confirmation_across_the_day_boundary(
        pg: SimpleNamespace, github: FakeGitHub, monkeypatch: pytest.MonkeyPatch) -> None:
    env, data = Env(pg.repo, github), Box(pg, OWNER.tenant_id)
    verify = pg.repo.verify_document
    failed = []

    def confirm(*args: Any, **kwargs: Any) -> Any:
        assert len(github.commits) == 1
        github.fail_writes = True
        failed.append(env.save("B"))
        time.sleep(2.5)
        failed.append(env.save("C"))
        return verify(*args, **kwargs)

    with monkeypatch.context() as delayed:
        delayed.setattr(pg.repo, "verify_document", confirm)
        first = env.save("A")
    assert first["github_synced"] and len(github.commits) == 1 and "A" in github.files[PATH]
    second, current = failed
    assert all(item["github_deferred"]["reason"] == "github_write_failed" for item in failed)
    assert env.body() == "C" and data.found("memory_publish", workspaces=("main",)) == {}
    # Move all three transactions equally so that the midpoint of B and C is exactly one day ago.
    data.sql("""WITH shift AS (
                    SELECT b.created_at + (c.created_at - b.created_at) / 2 - (now() - interval '1 day') AS delta
                    FROM public.documents b, public.documents c WHERE b.id = %s AND c.id = %s)
                UPDATE public.documents SET created_at = created_at - delta, updated_at = updated_at - delta
                FROM shift WHERE tenant_id = %s""", second["document_id"], current["document_id"], data.tenant)
    seen = data.found("memory_publish", workspaces=("main",))
    assert data.sql("""SELECT b.created_at < now() - interval '1 day' AND c.created_at > now() - interval '1 day'
                              AND a.updated_at > c.created_at AS straddles
                       FROM public.documents a, public.documents b, public.documents c
                       WHERE a.id = %s AND b.id = %s AND c.id = %s""",
                    first["document_id"], second["document_id"], current["document_id"]) == [{"straddles": True}]
    assert seen == {current["document_id"]: "publish_deferred"}


def test_an_unrelated_archive_edit_before_the_active_save_does_not_revive_a_wait(pg: SimpleNamespace) -> None:
    data = Box(pg)
    old = data.memo("note", age=4 * DAY, status="archived")
    data.replaced(old, data.memo("note", age=2 * DAY, status="archived", waits=False), data.memo("note", age=HOUR))
    assert data.found("memory_publish") == {}
    data.sql("UPDATE public.documents SET updated_at = now() - interval '2 hours' WHERE id = %s", old)
    assert data.found("memory_publish") == {}


@pytest.mark.parametrize("first_failed", [False, True])
@pytest.mark.parametrize("edited", [False, True])
def test_replacements_outlast_an_inverted_pair_of_transactions(
        pg: SimpleNamespace, first_failed: bool, edited: bool) -> None:
    """B began before A but replaced it. B and C still identify their immediate successors."""
    data = Box(pg)
    a = data.memo("note", status="archived", waits=first_failed)
    b = data.memo("note", status="archived", waits=not first_failed)
    c = data.memo("note", status="archived")
    d = data.memo("note")
    data.sql("""UPDATE public.documents AS doc
                SET created_at = now() - began, updated_at = now() - changed
                FROM (VALUES (%s::uuid, %s, %s), (%s, %s, %s), (%s, %s, %s), (%s, %s, %s)) v(id, began, changed)
                WHERE doc.id = v.id""",
             a, 2 * DAY, timedelta(0) if edited else 2 * DAY + HOUR,
             b, 2 * DAY + HOUR, 23 * HOUR, c, 23 * HOUR, HOUR, d, HOUR, HOUR)
    assert data.found("memory_publish") == ({} if first_failed else {d: "publish_deferred"})


@pytest.mark.parametrize("cleared", ["breaker_reset", "healed"])
def test_summary_rejects_invalid_historical_keys_like_events_and_breakers(
        box: SimpleNamespace, closed: None, cleared: str) -> None:
    for kind, age in (("failed", 20), (cleared, 19)):
        box.put(kind, "old\nkey", age * DAY)
    with pytest.raises(ValidationError):
        box.ledger.breakers(box.tenant)
    api = host(box.tenant, box.pg.dsn)
    assert api.get(EVENTS).status_code == 503
    answer = api.get(SUMMARY)
    assert answer.status_code == 503
    assert answer.json()["errors"] == ["ledger_unreadable"]
    assert answer.json()["status"] == "incomplete"


def test_many_cleared_targets_do_not_count_against_the_limit(box: SimpleNamespace) -> None:
    box.pg.admin.execute(
        f"""INSERT INTO public.healing_events ({COLUMNS})
            SELECT %s, gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), kind, %s,
                   'cleared-' || n, 'ok', 'loop', NULL, now() - age * interval '1 day'
            FROM generate_series(1, 10001) n CROSS JOIN (VALUES ('failed', 20), ('healed', 19)) e(kind, age)""",
        (box.tenant, BACKFILL))
    box.put("failed", "active")
    seen = box.history(max_events=1).overview(box.tenant)
    assert [target.breaker.target_key for target in seen.failed_targets] == ["active"]
    box.put("started", "unfinished\nkey", 20 * DAY)
    box.put("breaker_reset", "unfinished\nkey", 19 * DAY)
    assert box.summary(code=503)["errors"] == ["ledger_unreadable"]
