"""Legacy memo waits. Compare full observations before classifying a lost replacement."""

# ruff: noqa: F811 - pytest fixtures
from __future__ import annotations

import json
from contextlib import ExitStack
from datetime import timedelta
from uuid import UUID

import pytest
from healing_pg import pg  # noqa: F401
from test_hub778_pr3_heal_cli_contract import heal  # noqa: F401
from test_hub797_archive_rank import purge
from test_hub797_memory_gaps import observe, restore
from test_hub797_memory_order import (
    BODY,
    CHECK,
    CLEAR,
    LATE,
    TENANT,
    clean,
    earlier_transaction,
    edit,
    memory,  # noqa: F401
)
from test_hub797_memory_sequences import rank_controls, reported, retained
from test_memory_github_sync import github  # noqa: F401

from knowgate.domain.models import DocumentPatchRequest
from knowgate.services.memory_writer import _parse_pending


def write(repo, env, monkeypatch, previous, *, legacy, posted=False, body="shared"):
    env.github.fail_writes = not posted
    with monkeypatch.context() as old:
        if legacy:
            old.setattr(repo, "has_memory_order", lambda cur: False)
        result = env.save(body, effective_date="2026-09-01")
    assert result["saved"] and result["github_synced"] is posted
    assert result["archived_previous"] == int(previous is not None)
    if not posted:
        assert result["github_deferred"]["reason"] == "github_write_failed"
    return UUID(result["document_id"])


def align(box, ids, starts, now):
    """Move the four transaction starts and later edits together. Preserve every tie and strict comparison."""
    rows = box.sql(
        "SELECT id, created_at, updated_at, memory_predecessor, status FROM documents WHERE tenant_id=%s", TENANT
    )
    assert [r["id"] for r in rows if r["status"] == "active"] == [ids["D"]]
    assert {r["id"]: r["memory_predecessor"] for r in rows} == {uid: [] if k == "A" else None for k, uid in ids.items()}
    times = {uid: starts[k] for k, uid in ids.items()}
    clock = {r["created_at"]: times[r["id"]] for r in rows}
    assert len(clock) == len(ids)
    changes = sorted({r["updated_at"] for r in rows} - clock.keys())
    for i, stamp in enumerate(reversed(changes), 1):
        clock[stamp] = now - timedelta(minutes=i)
    assert [clock[k] for k in sorted(clock)] == sorted(set(clock.values()))
    for row in rows:
        box.sql(
            "UPDATE documents SET created_at=%s, updated_at=%s WHERE id=%s",
            clock[row["created_at"]],
            clock[row["updated_at"]],
            row["id"],
        )


def replay(pg, memory, monkeypatch, now, sequence, *, old_a=False, posted_a=False, edits="B"):
    """Each step names the new save and the active document it actually replaced. None starts a fresh wait."""
    box, env = memory
    clean(box)
    env.github.files.clear()
    env.github.commits.clear()
    starts = {
        k: now - timedelta(hours=48 if k == "B" or (k == "A" and old_a) else 1, seconds=i) for i, k in enumerate("ABCD")
    }
    active = None
    ids, waits = {}, {}
    with ExitStack() as stack:
        # B can start before C but commit after C. These are separate real transactions.
        run = {
            k: stack.enter_context(earlier_transaction(pg, env.github, monkeypatch))
            for k in sorted(starts, key=starts.get)
        }
        for name, parent in sequence:
            if parent != active:
                if parent is None:
                    assert (
                        env.svc.patch_document(ids[active], DocumentPatchRequest(status="archived")).status
                        == "archived"
                    )
                else:
                    restore(pg, env, monkeypatch, ids[active], ids[parent])
            live = box.sql("SELECT id FROM documents WHERE tenant_id=%s AND status='active'", TENANT)
            assert [r["id"] for r in live] == ([] if parent is None else [ids[parent]])
            posted = name == "A" and posted_a

            def save_step(repo, writer, key=name, prior=parent, publish=posted):
                return write(repo, writer, monkeypatch, prior, legacy=key != "A", posted=publish)

            ids[name] = run[name](save_step)
            inherited = waits.get(parent)
            waits[name] = None if posted else min(starts[name], inherited or starts[name])
            active = name

    for name in "D" + edits:
        env.svc.patch_document(ids[name], DocumentPatchRequest(tags=["late"]))
    align(box, ids, starts, now)
    return ids, retained(box, env.github, ids), LATE if now - waits["D"] > timedelta(hours=24) else CLEAR


def display(pg, box, github, heal, now, size, active, expected, *, remove=None):
    # rank_controls creates tied first saves two days before its anchor. Put them between B and recent D.
    controls = rank_controls(box, now + timedelta(hours=12), size, tied=True)
    wanted = [(key, "publish_deferred") for key in controls]
    if expected == CHECK:
        wanted.append((str(active), "order_unknown"))
    elif expected == LATE:
        wanted.insert(0, (str(active), "publish_deferred"))
    result = reported(pg, box, github, heal, size + 1)
    if remove is not None:
        purge(pg, box, remove)
        assert reported(pg, box, github, heal, size + 1) == (wanted[:100], len(wanted) > 100)
    actual, more = result
    indices = {key: i for i, (key, _) in enumerate(actual, 1)}
    positions = [indices.get(key) for key in controls[98:]]
    assert result == (wanted[:100], len(wanted) > 100), {
        "confirmed_99_to_101": positions,
        "subject": indices.get(str(active)),
        "more": more,
    }


@pytest.mark.parametrize(
    "old_a,posted_a", [(False, False), (False, True), (True, True)], ids=["recent-a", "posted-a", "old-posted-a"]
)
@pytest.mark.parametrize("size", [99, 100, 101])
def test_same_records_allow_two_waits(pg, memory, github, heal, monkeypatch, old_a, posted_a, size):
    """A's last use by B does not exclude an earlier use by C followed by a restore of C."""
    box, _ = memory
    now = box.sql("SELECT now() t")[0]["t"]
    chain = [("A", None), ("B", "A"), ("C", "B"), ("D", "C")]
    revisit = [("A", None), ("C", "A"), ("B", "A"), ("D", "C")]
    records, truth, seen = [], [], []
    for sequence in (chain, revisit):
        ids, record, wait = replay(pg, memory, monkeypatch, now, sequence, old_a=old_a, posted_a=posted_a)
        records.append(record)
        truth.append(wait)
        seen.append(observe(pg, box, github, heal, ids["D"]))
    assert truth == [LATE, CLEAR]
    assert records[0] == records[1]
    docs = json.loads(records[0])[0]
    assert docs["A"]["updated_at"] == docs["B"]["created_at"]
    assert docs["C"]["updated_at"] == docs["D"]["created_at"]
    assert docs["B"]["updated_at"] > docs["D"]["updated_at"] > docs["C"]["created_at"]
    display(pg, box, github, heal, now, size, ids["D"], CHECK)
    assert seen == [CHECK, CHECK]


@pytest.mark.parametrize("case", ["alone", "legacy-tail", "new-tail", "explicit-first", "attached", "reused", "posted"])
@pytest.mark.parametrize("size", [99, 100, 101])
def test_first_save_after_archive(pg, memory, github, monkeypatch, heal, case, size):
    """Only A is old. Replacing A puts its hash in pending C, but a hash alone does not name A."""
    box, env = memory
    now = box.sql("SELECT now() t")[0]["t"]
    a = write(pg.repo, env, monkeypatch, None, legacy=False)
    attached = case == "attached"
    if not attached:
        assert env.svc.patch_document(a, DocumentPatchRequest(status="archived")).status == "archived"
    box.sql(
        "UPDATE documents SET created_at=created_at-interval '3 days', updated_at=updated_at-interval '3 days' WHERE id=%s",
        a,
    )
    c = write(
        pg.repo, env, monkeypatch, a if attached else None, legacy=case != "explicit-first", posted=case == "posted"
    )
    if attached:
        edit(env, a)  # Overwrite the A -> C time. Nothing else tells which memo C replaced.
    (row,) = box.sql("SELECT memory_predecessor, latest_code_sha FROM documents WHERE id=%s", c)
    assert row["memory_predecessor"] == ([] if case == "explicit-first" else None)
    pending = _parse_pending(row["latest_code_sha"])
    if case == "posted":
        assert pending is None
    else:
        assert pending is not None and bool(pending[1]) == attached

    active = c
    if case != "alone":
        parent = c
        if case == "reused":
            restore(pg, env, monkeypatch, c, a)
            parent = a
        active = write(pg.repo, env, monkeypatch, parent, legacy=case == "legacy-tail", body=BODY)
        assert box.sql(
            "SELECT id FROM documents WHERE tenant_id=%s AND status='archived' "
            "AND updated_at=(SELECT created_at FROM documents WHERE id=%s)",
            TENANT,
            active,
        ) == [{"id": parent}]
        (link,) = box.sql("SELECT memory_predecessor p FROM documents WHERE id=%s", active)
        assert link["p"] == (None if case == "legacy-tail" else [parent])
    expected = CHECK if attached else LATE if case == "reused" else CLEAR
    seen = observe(pg, box, github, heal, active)
    display(pg, box, github, heal, now, size, active, expected, remove=a if expected == CLEAR else None)
    assert seen == expected
