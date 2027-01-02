"""A publication ends the wait on its own path. A known body need not be a predecessor."""

# ruff: noqa: F811 - pytest fixtures
from __future__ import annotations

from datetime import timedelta
from itertools import product
from uuid import UUID

import psycopg
import pytest
from healing_pg import pg  # noqa: F401
from test_hub778_pr3_heal_cli_contract import heal  # noqa: F401
from test_hub797_legacy_wait import write
from test_hub797_memory_gaps import observe, restore, snapshot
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
)
from test_hub797_memory_sequences import rank_controls, reported
from test_memory_github_sync import OWNER, PATH, github  # noqa: F401

from knowgate.domain.models import (
    GITHUB_PENDING_PREFIX,
    DocumentCreateRequest,
    DocumentPatchRequest,
    KnowledgeTier,
)
from knowgate.services.memory_writer import _parse_pending
from knowgate.status.healing_probe import MemoryPublishHealthProbe


def root(pg, memory, monkeypatch):
    box, env = memory
    a = write(pg.repo, env, monkeypatch, None, legacy=False, body="alpha")
    box.sql(
        "UPDATE documents SET created_at=created_at-interval '3 days', updated_at=updated_at-interval '3 days' WHERE id=%s",
        a,
    )
    return a


def fork(pg, memory, monkeypatch, case, method="restore"):
    """Both B and C replace A. B alone can publish. A legacy restore retains the saved parent."""
    box, env = memory
    a = root(pg, memory, monkeypatch)
    posted = case != "pending"
    if case == "posted-first":
        b = write(pg.repo, env, monkeypatch, a, legacy=False, posted=True, body=BODY)
        restore(pg, env, monkeypatch, b, a, method)
        c = write(pg.repo, env, monkeypatch, a, legacy=False, body=BODY)
        first, last = b, c
    else:
        c = write(pg.repo, env, monkeypatch, a, legacy=False, body="beta")
        restore(pg, env, monkeypatch, c, a, method)
        b = write(pg.repo, env, monkeypatch, a, legacy=False, posted=posted, body=BODY)
        if case != "via-b":
            restore(pg, env, monkeypatch, b, c, method)
        first, last = c, b

    links = {a: [], b: [a], c: [a]}
    active = c
    if case in ("grandchild", "via-b"):
        parent = b if case == "via-b" else c
        active = write(pg.repo, env, monkeypatch, parent, legacy=False, body=BODY)
        links[active] = [parent]
    rows = {
        r["id"]: r
        for r in box.sql(
            "SELECT id, status, memory_predecessor, latest_code_sha, created_at, updated_at FROM documents WHERE tenant_id=%s",
            TENANT,
        )
    }
    assert {k: r["memory_predecessor"] for k, r in rows.items()} == links
    assert [k for k, r in rows.items() if r["status"] == "active"] == [active]
    assert rows[a]["created_at"] < rows[first]["created_at"] < rows[last]["created_at"] == rows[a]["updated_at"]
    published = {k for k, r in rows.items() if not r["latest_code_sha"].startswith(GITHUB_PENDING_PREFIX)}
    assert published == ({b} if posted else set())
    assert len(env.github.commits) == int(posted)
    return a, active


@pytest.mark.parametrize("method", ["restore", "patch"])
@pytest.mark.parametrize("case", ["sibling", "grandchild", "pending", "posted-first", "via-b"])
def test_publication_is_local_to_its_branch(pg, memory, monkeypatch, github, heal, case, method):
    box, env = memory
    a, active = fork(pg, memory, monkeypatch, case, method)
    before = observe(pg, box, github, heal, active)
    edit(env, a)
    after = observe(pg, box, github, heal, active)
    # Only the child of published B reaches a publication before the old pending A.
    expected = CLEAR if case == "via-b" else LATE
    assert (before, after) == (expected, expected)


def save_c(pg, memory, monkeypatch, ids, source, attached, recorded):
    box, env = memory
    github = env.github
    if not attached:
        assert env.svc.patch_document(ids["A"], DocumentPatchRequest(status="archived")).status == "archived"
    if source == "sync":
        env.svc.ingest_document(
            DocumentCreateRequest(
                tenant_id=TENANT,
                workspace_id="main",
                title="note",
                tier=KnowledgeTier.PERSONAL,
                owner_id=OWNER.user_id,
                source_type="local_sync",
                source_filename=PATH,
                content="alpha",
            )
        )
        (doc,) = box.sql(
            "SELECT id FROM documents WHERE tenant_id=%s AND source_type='local_sync'",
            TENANT,
        )
        ids["R"] = doc["id"]
    elif source == "retry":
        github.files[PATH] = "alpha\n"

    with monkeypatch.context() as old:
        if not recorded:
            old.setattr(pg.repo, "has_memory_order", lambda cur: False)
        opts = {"effective_date": "2026-09-01"}
        if source == "retry" and not attached:
            before = box.everything(), dict(github.files), list(github.commits)
            refused = env.save("beta", **opts)
            assert not refused["saved"] and not refused["github_synced"] and refused["conflict"] == "github_changed"
            assert before == (box.everything(), github.files, github.commits)
            opts["accept_github_sha"] = refused["retry_with"]["accept_github_sha"]
        live = box.sql(
            "SELECT id FROM documents WHERE tenant_id=%s AND source_type='mcp_memory' AND status='active'",
            TENANT,
        )
        assert live == ([{"id": ids["A"]}] if attached else [])
        result = env.save("beta", **opts)
    assert result["saved"] and not result["github_synced"]
    assert result["github_deferred"]["reason"] == "github_write_failed"
    assert result["archived_previous"] == int(attached) + int(source == "sync")
    ids["C"] = UUID(result["document_id"])


@pytest.fixture
def reset_history(memory):
    box, env = memory

    def reset():
        clean(box)
        box.sql(
            "DELETE FROM documents WHERE tenant_id=%s AND source_type='local_sync'",
            TENANT,
        )
        env.github.files.clear()
        env.github.commits.clear()

    try:
        yield reset
    finally:
        reset()


@pytest.mark.parametrize("source", ["retry", "sync"])
@pytest.mark.parametrize("recorded", [False, True], ids=["legacy", "explicit"])
@pytest.mark.parametrize("tail", ["C", "D", "fork-C", "fork-D"])
def test_same_digest_with_and_without_a_parent(
    pg, memory, monkeypatch, github, heal, reset_history, source, recorded, tail
):
    """Actual parents differ. The old writer loses that fact even if a later save records C."""
    box, env = memory
    now = box.sql("SELECT now() t")[0]["t"]
    records, outcomes = [], []
    for attached in (False, True):
        reset_history()
        ids = {"A": root(pg, memory, monkeypatch)}
        save_c(pg, memory, monkeypatch, ids, source, attached, recorded)
        a, c = ids["A"], ids["C"]
        if tail.startswith("fork"):
            # Reuse A for a posted B, then reactivate C. Both executions retain the same last use of A.
            restore(pg, env, monkeypatch, c, a)
            ids["B"] = write(pg.repo, env, monkeypatch, a, legacy=False, posted=True, body=BODY)
            restore(pg, env, monkeypatch, ids["B"], c)
        if tail.endswith("D"):
            ids["D"] = write(pg.repo, env, monkeypatch, c, legacy=False, body=BODY)
        if "B" not in ids:
            edit(env, a)
        record = snapshot(box, github, ids, now)
        docs = record[0]
        assert [k for k, v in docs.items() if v["status"] == "active"] == [tail[-1]]
        assert docs["A"]["memory_predecessor"] == []
        if "B" in ids:
            assert docs["B"]["memory_predecessor"] == ["A"]
            assert docs["A"]["updated_at"] == docs["B"]["created_at"] > docs["C"]["created_at"]
        if "D" in ids:
            assert docs["D"]["memory_predecessor"] == ["C"]
        assert len(_parse_pending(docs["C"]["latest_code_sha"])[1]) == 1
        if recorded:
            # Check the distinguishing field before comparing the remaining columns.
            assert docs["C"].pop("memory_predecessor") == (["A"] if attached else [])
        else:
            assert docs["C"]["memory_predecessor"] is None
        records.append(record)
        outcomes.append(observe(pg, box, github, heal, ids[tail[-1]]))
    assert records[0] == records[1]
    assert outcomes == ([CLEAR, LATE] if recorded else [CHECK, CHECK])


def fresh(pg, memory, monkeypatch, case, *, tag=True):
    box, env = memory
    ids = {"A": root(pg, memory, monkeypatch)}
    save_c(
        pg,
        memory,
        monkeypatch,
        ids,
        "retry" if case == "retry" else "plain",
        False,
        False,
    )
    a, c = ids["A"], ids["C"]
    if tag:
        edit(env, a)
    if case in ("verify-A", "verify-C"):
        assert current(pg, c) == CLEAR
        key = ids[case[-1]]
        query = "SELECT status, raw_content, verified_commit_sha, latest_code_sha, memory_predecessor FROM documents WHERE id=%s"
        (before,) = box.sql(query, key)
        env.svc.verify_document(key, "abc1234")
        (after,) = box.sql(query, key)
        assert after == {**before, "verified_commit_sha": before["latest_code_sha"]}
        assert after != before and not env.github.commits
    return a, c


@pytest.mark.parametrize("case", ["verify-A", "verify-C"])
def test_verification_cannot_prove_an_old_wait(pg, memory, monkeypatch, github, heal, case):
    """One witness only. Do not require the reader to distinguish a fresh start from uncertainty."""
    _, c = fresh(pg, memory, monkeypatch, case, tag=False)
    assert observe(pg, memory[0], github, heal, c) in (CLEAR, CHECK)


# Each set contains the allowed reports when only A exceeds a day. The verification
# witness rules out a definite long wait but does not establish the unique answer.
ALLOWED = {
    "sibling": (LATE,),
    "grandchild": (LATE,),
    "pending": (LATE,),
    "via-b": (CLEAR,),
    "retry": (CHECK,),
    "plain": (CLEAR,),
    "verify-C": (CLEAR, CHECK),
}
DETAIL = {CLEAR: None, CHECK: "order_unknown", LATE: "publish_deferred"}


def example(pg, memory, monkeypatch, case):
    if case in ("retry", "plain", "verify-C"):
        return fresh(pg, memory, monkeypatch, case)
    return fork(pg, memory, monkeypatch, case)


@pytest.mark.parametrize("case", ALLOWED)
def test_exact_day(pg, memory, monkeypatch, case):
    """Anchor the fixture and the reader to the same PG statement clock, then roll back."""
    a, active = example(pg, memory, monkeypatch, case)
    probe = MemoryPublishHealthProbe(pg.repo, workspaces=("main",))
    adjust = """
        UPDATE documents SET created_at=statement_timestamp()-interval '24 hours'-%(us)s * interval '1 microsecond'
        WHERE tenant_id=%(tenant)s AND id=%(a)s RETURNING created_at;
    """
    errors = []
    for zone, us in product(("UTC", "Asia/Seoul", "America/New_York"), (-1, 0, 1)):
        params = dict(tenant=TENANT, a=a, us=us, limit=101, **probe._values())
        with pg.repo._connect() as db, db.transaction(force_rollback=True):
            db.execute(
                "SELECT set_config('app.tenant_id',%s,true), set_config('TimeZone',%s,true)",
                (TENANT, zone),
            )
            with psycopg.ClientCursor(db, row_factory=psycopg.rows.dict_row) as cur:
                cur.execute(adjust + probe._query(cur), params)
                (stamp,) = cur.fetchall()
                assert cur.nextset()
                (row,) = cur.fetchall()
        assert row["examined"] == 1
        assert row["read_at"] - stamp["created_at"] == timedelta(days=1, microseconds=us)
        assert row["target_key"] == (active if row["detail_code"] else None)
        allowed = (CLEAR,) if us <= 0 else ALLOWED[case]
        if row["detail_code"] not in {DETAIL[k] for k in allowed}:
            errors.append((zone, us, row["detail_code"], allowed))
    assert not errors, errors


@pytest.mark.parametrize("case", ["sibling", "via-b", "retry", "plain", "verify-C"])
@pytest.mark.parametrize("size", [99, 100, 101])
def test_real_waits_at_limit(pg, memory, monkeypatch, github, heal, case, size):
    box, _ = memory
    _, active = example(pg, memory, monkeypatch, case)
    alone = observe(pg, box, github, heal, active)
    now = box.sql("SELECT now() t")[0]["t"]
    controls = rank_controls(box, now, size, tied=case in ("sibling", "via-b"))
    seen, more = reported(pg, box, github, heal, size + 1)
    # A is three days old, controls two. Ambiguous C is last if visible at all.
    allowed = []
    for outcome in ALLOWED[case]:
        expected = [(key, DETAIL[LATE]) for key in controls]
        if outcome == LATE:
            expected.insert(0, (str(active), DETAIL[LATE]))
        elif outcome == CHECK:
            expected.append((str(active), DETAIL[CHECK]))
        allowed.append((outcome, expected[:100], len(expected) > 100))
    positions = {key: i for i, (key, _) in enumerate(seen, 1)}
    assert (alone, seen, more) in allowed, {
        "alone": alone,
        "subject": positions.get(str(active)),
        "controls_99_to_101": [(key, positions.get(key)) for key in controls[98:]],
        "more": more,
    }
