"""HUB-797. A lost replacement time must not erase a missing parent or reopen a proven publication."""

# ruff: noqa: F811 - pytest fixtures
from __future__ import annotations

from datetime import timedelta

import pytest
from healing_pg import pg  # noqa: F401
from test_hub778_pr3_heal_cli_contract import _settings, heal  # noqa: F401
from test_hub778_pr5_heal_detect_contract import ALL
from test_hub797_memory_order import (
    BODY,
    CHECK,
    CLEAR,
    LATE,
    TENANT,
    clean,
    current,
    edit,
    memory,  # noqa: F401
    preview,
    retry,
    save,
)
from test_memory_github_sync import github  # noqa: F401

from knowgate.domain.models import GITHUB_PENDING_PREFIX, DocumentPatchRequest


def legacy_save(pg, env, monkeypatch, posted=False):
    # Same pre-052 write contract as the existing memory order tests.
    with monkeypatch.context() as old:
        old.setattr(pg.repo, "has_memory_order", lambda cur: False)
        return save(env, BODY, posted)


def restore(pg, env, monkeypatch, active, parent, method="restore", legacy=True):
    assert env.svc.patch_document(active, DocumentPatchRequest(status="archived")).status == "archived"
    with monkeypatch.context() as old:
        if legacy:
            old.setattr(pg.repo, "restoration_sql", lambda cur, status: "")
        if method == "restore":
            assert pg.repo.restore_archived_documents(TENANT, "main", [parent]) == [parent]
        else:
            assert pg.repo.patch_document(parent, DocumentPatchRequest(status="active")).status == "active"


def observe(pg, box, github, heal, active):
    """Check the probe and both user-visible reports before comparing with the independent expectation."""
    cfg = _settings(healing_mode="heal", metabolism_mode="off", knowgate_database_url=pg.dsn,
                    knowgate_default_tenant=TENANT, knowgate_memory_github_repos='{"main":"example-org/k"}',
                    knowgate_memory_github_token="offline-fixture")
    before = box.everything(), dict(github.files), list(github.commits)
    result = current(pg, active)
    report = heal(cfg, *ALL, "--apply")
    human = heal(cfg, *ALL, "--apply", text=True)
    assert before == (box.everything(), github.files, github.commits)
    assert report.code == human.code == int(result != CLEAR) and not report.json["errors"]
    assert ("review_memory_order" in report.json["next_steps"]) == (result == CHECK)
    assert ("장기 대기 0건, 확인 필요 1건" in human.out) == (result == CHECK)
    if result == CLEAR:
        assert not report.json["items"] and str(active) not in human.out
    else:
        item, = report.json["items"]
        assert (item["target_key"], item["action"], item["verdict"]) == (str(active), None, "escalate")
        assert item["detail_code"] == ("order_unknown" if result == CHECK else "publish_deferred")
        assert str(active) in human.out and item["detail_code"] in human.out
    return result


def snapshot(box, github, ids, now, missing=None):
    """Compare all columns and all chunks. Only rename IDs and align clocks, preserving ties and ages."""
    rows = box.sql("SELECT id, created_at, updated_at FROM documents WHERE tenant_id=%s", TENANT)
    assert {r["id"] for r in rows} == set(ids.values())
    times = sorted({r[field] for r in rows for field in ("created_at", "updated_at")})
    aligned = {t: now - timedelta(days=2 if t < now - timedelta(days=1) else 0, minutes=len(times) - i)
               for i, t in enumerate(times)}
    for row in rows:
        box.sql("UPDATE documents SET created_at=%s,updated_at=%s WHERE id=%s",
                aligned[row["created_at"]], aligned[row["updated_at"]], row["id"])

    def read(table):
        return [r["v"] for r in box.sql(f"SELECT to_jsonb(t) v FROM {table} t WHERE tenant_id=%s", TENANT)]

    names = {str(key): name for name, key in ids.items()}
    if missing is not None:
        names[str(missing)] = "missing"
    docs, chunks = {}, {}
    for doc in read("documents"):
        name = names[doc["id"]]
        doc["id"] = name
        if doc["memory_predecessor"]:
            doc["memory_predecessor"] = [names[key] if key is not None else None for key in doc["memory_predecessor"]]
        docs[name] = doc
    for chunk in read("document_chunks"):
        owner = names[chunk["document_id"]]
        key = (owner, chunk["chunk_index"])
        assert key not in chunks
        chunk["id"], chunk["document_id"] = key, owner
        chunks[key] = chunk
    assert set(docs) == {name for name, _ in chunks} == set(ids)
    return docs, chunks, dict(github.files), list(github.commits)


@pytest.mark.parametrize("case, expected", [
    ("legacy", CHECK), ("legacy_then_new", CHECK), ("recorded", CHECK),
    ("published_b", CLEAR), ("published_d", CLEAR), ("old_d", LATE),
], ids=["legacy", "legacy-then-new", "recorded", "published-b", "published-d", "old-d"])
def test_missing_parent_after_archive_tag(pg, github, memory, monkeypatch, heal, case, expected):
    """M -> B -> D [-> E]. B still points to M after the purge, even when its tag overwrites B -> D."""
    box, env = memory
    now = box.sql("SELECT now() AS t")[0]["t"]

    def run(old_m):
        github.files.clear()
        github.commits.clear()
        m = save(env, "waiting", False)
        if old_m:
            box.sql("UPDATE documents SET created_at=created_at-interval '2 days' WHERE id=%s", m)
        b = save(env, "continued", case == "published_b")
        d = save(env, BODY, False) if case == "recorded" else legacy_save(pg, env, monkeypatch, case == "published_d")
        ids = {"B": b, "D": d}
        if case == "legacy_then_new":
            ids["E"] = save(env, "latest", False)
        anchor = ids.get("E", d)
        assert box.sql("SELECT id FROM documents WHERE tenant_id=%s AND status='archived' AND "
                       "updated_at=(SELECT created_at FROM documents WHERE id=%s)", TENANT, d) == [{"id": b}]
        if case == "old_d":
            box.sql("UPDATE documents SET created_at=created_at-interval '2 days' WHERE id=%s", d)

        truth = CLEAR if case in ("published_b", "published_d") else LATE if old_m or case == "old_d" else CLEAR
        assert current(pg, anchor) == truth
        for dry_run in (True, False):
            assert pg.repo.purge_archived_documents(TENANT, "main", doc_ids=[m], dry_run=dry_run) == {
                "documents": 1, "chunks": 1}
            assert bool(box.sql("SELECT id FROM documents WHERE id=%s", m)) == dry_run
        intact = current(pg, anchor)
        edit(env, b)
        assert box.sql("SELECT b.updated_at<>d.created_at AS changed FROM documents b, documents d "
                       "WHERE b.id=%s AND d.id=%s", b, d) == [{"changed": True}]
        seen = observe(pg, box, github, heal, anchor)
        if case != "published_d":
            preview(env, anchor)
        else:
            assert env.writer.publish_deferred(TENANT) == []
        data = snapshot(box, github, ids, now, missing=m)
        docs = data[0]
        assert docs["B"]["memory_predecessor"] == ["missing"]
        assert docs["D"]["memory_predecessor"] == (["B"] if case == "recorded" else None)
        if "E" in ids:
            assert docs["E"]["memory_predecessor"] == ["D"]
        assert current(pg, anchor) == seen
        clean(box)
        return data, (intact, seen)

    recent, old = run(False), run(True)
    assert recent[0] == old[0]
    assert (recent[1], old[1]) == ((expected, expected), (expected, expected))


@pytest.mark.parametrize("legacy", [True, False], ids=["no-missing-reference", "explicit-gap"])
def test_recent_reactivation_evidence(pg, memory, monkeypatch, legacy):
    box, env = memory
    a = save(env, "first", False)
    sibling = save(env, "sibling", False)
    restore(pg, env, monkeypatch, sibling, a, legacy=legacy)
    d = save(env, BODY, False)
    edit(env, a)
    links = {r["id"]: r["p"] for r in box.sql(
        "SELECT id, memory_predecessor AS p FROM documents WHERE tenant_id=%s", TENANT)}
    assert links == {a: [] if legacy else [None], sibling: [a], d: [a]}
    assert current(pg, d) == (CLEAR if legacy else CHECK)


@pytest.mark.parametrize("method", ["restore", "patch"])
@pytest.mark.parametrize("first_fork", [True, False], ids=["nested", "single"])
@pytest.mark.parametrize("posted_x", [False, True], ids=["waiting-x", "posted-x"])
def test_published_boundary_with_unique_last_uses(pg, github, memory, heal, monkeypatch, method, first_fork, posted_x):
    """The only old X was last used by published P. Later restorations reuse P and C, not X."""
    box, env = memory
    x = save(env, "older", posted_x)
    box.sql("UPDATE documents SET created_at=created_at-interval '6 days' WHERE id=%s", x)
    p = save(env, "posted", True)
    links = {x: [], p: [x]}
    if first_fork:
        s = save(env, "fork", False)
        links[s] = [p]
        restore(pg, env, monkeypatch, s, p, method)
    c = save(env, "pivot", False)
    t = save(env, "tail", False)
    assert current(pg, t) == CLEAR
    restore(pg, env, monkeypatch, t, c, method)
    d = save(env, BODY, False)
    links.update({c: [p], t: [c], d: [c]})
    rows = box.sql("SELECT id, created_at, updated_at, status, memory_predecessor, latest_code_sha "
                   "FROM documents WHERE tenant_id=%s", TENANT)
    assert {r["id"]: r["memory_predecessor"] for r in rows} == links
    assert [r["id"] for r in rows if r["status"] == "active"] == [d]
    assert {r["id"] for r in rows if not r["latest_code_sha"].startswith(GITHUB_PENDING_PREFIX)} == (
        {x, p} if posted_x else {p})
    for parent, child in ((x, p), (p, c), (c, d)):
        stamp = next(r["created_at"] for r in rows if r["id"] == child)
        assert [r["id"] for r in rows if r["created_at"] == stamp] == [child]
        assert [r["id"] for r in rows if r["status"] == "archived" and r["updated_at"] == stamp] == [parent]
    seen = observe(pg, box, github, heal, d)
    retry(env, d, 1 + int(posted_x))
    assert current(pg, d) == CLEAR
    assert seen == CLEAR


def test_unknown_last_use_can_cross_the_publication(pg, github, memory, monkeypatch, heal):
    """A posted P cannot exclude reuse of X when both possible last-use stamps are gone."""
    box, env = memory
    now = box.sql("SELECT now() AS t")[0]["t"]

    def run(reuse_x):
        github.files.clear()
        github.commits.clear()
        x = save(env, "shared", False)
        box.sql("UPDATE documents SET created_at=created_at-interval '6 days' WHERE id=%s", x)
        p = save(env, "shared", True)
        s = save(env, "shared", False)
        restore(pg, env, monkeypatch, s, p)
        c = save(env, "shared", False)
        t = save(env, "shared", False)
        restore(pg, env, monkeypatch, t, c)
        if reuse_x:
            restore(pg, env, monkeypatch, c, x)
        parent = x if reuse_x else c
        d = legacy_save(pg, env, monkeypatch)
        assert box.sql("SELECT id FROM documents WHERE tenant_id=%s AND status='archived' AND "
                       "updated_at=(SELECT created_at FROM documents WHERE id=%s)", TENANT, d) == [{"id": parent}]
        edit(env, x)
        edit(env, c)
        preview(env, d)
        result = observe(pg, box, github, heal, d)
        data = snapshot(box, github, {"X": x, "P": p, "S": s, "C": c, "T": t, "D": d}, now)
        assert data[0]["D"]["memory_predecessor"] is None
        assert current(pg, d) == result
        clean(box)
        return data, result

    recent, reused = run(False), run(True)
    assert recent[0] == reused[0]
    assert (recent[1], reused[1]) == (CHECK, CHECK)
