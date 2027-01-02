"""Which retained rows prove an old wait when the recovery that fed a legacy save may be gone.

Every pair runs two real histories and compares all document and chunk columns and the fake
remote before it looks at the answer. The truth comes from the active memo each save replaced.
"""

# ruff: noqa: F811 - pytest fixtures
from __future__ import annotations

from datetime import timedelta
from uuid import UUID

import pytest
from healing_pg import pg  # noqa: F401
from test_hub778_pr3_heal_cli_contract import heal  # noqa: F401
from test_hub797_archive_rank import purge
from test_hub797_memory_branches import reset_history  # noqa: F401
from test_hub797_memory_gaps import observe, snapshot
from test_hub797_memory_order import (
    BODY,
    CHECK,
    CLEAR,
    LATE,
    TAG,
    TENANT,
    current,
    earlier_transaction,
    edit,
    memory,  # noqa: F401
    outcome,
    save,
    signals,
)
from test_hub797_memory_publish_contract import _row_visits
from test_hub797_memory_sequences import rank_controls, reported
from test_memory_github_sync import OWNER, PATH, github  # noqa: F401

from knowgate.domain.models import GITHUB_PENDING_PREFIX, DocumentPatchRequest
from knowgate.services.folder_sync import sync_markdown_folder
from knowgate.services.memory_writer import _body_hash, _parse_pending
from knowgate.status.healing_probe import MemoryPublishHealthProbe

ALIAS = "mcp/main/ssot/note.md"


def patch(env, key, **changes):
    assert env.svc.patch_document(key, DocumentPatchRequest(**changes)) is not None


def recover(box, env, folder, body, *, path=PATH, owner=OWNER.user_id):
    """Index one file through the real folder sync. It must be the only active recovery."""
    file = folder / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(body + "\n")
    report = sync_markdown_folder(env.svc, folder, tenant_id=TENANT, workspace_id="main", owner_id=owner)
    assert report.created == 1
    (row,) = box.sql(
        "SELECT id, owner_id, source_filename FROM documents "
        "WHERE tenant_id=%s AND source_type='local_sync' AND status='active'",
        TENANT,
    )
    assert (row["owner_id"], row["source_filename"]) == (owner, path)
    return row["id"]


def store(pg, box, env, monkeypatch, body, parent, *, legacy=False, recovery=None, accept=False, posted=False):
    """Save once and check what it really replaced. `parent` is the only evidence of the true order."""
    live = box.sql(
        "SELECT id FROM documents WHERE tenant_id=%s AND source_type='mcp_memory' AND status='active'", TENANT
    )
    assert live == ([] if parent is None else [{"id": parent}])
    env.github.fail_writes = not posted
    options = {"effective_date": "2026-09-01"}
    with monkeypatch.context() as old:
        if legacy:
            old.setattr(pg.repo, "has_memory_order", lambda cur: False)
        if accept:
            before = box.everything(), dict(env.github.files), list(env.github.commits)
            refused = env.save(body, **options)
            assert not refused["saved"] and refused["conflict"] == "github_changed"
            assert before == (box.everything(), env.github.files, env.github.commits)
            options["accept_github_sha"] = refused["retry_with"]["accept_github_sha"]
        result = env.save(body, **options)
    assert result["saved"] and result["github_synced"] is posted
    assert posted or result["github_deferred"]["reason"] == "github_write_failed"
    assert result["archived_previous"] == (parent is not None) + (recovery is not None)
    if recovery is not None:
        assert box.sql("SELECT status FROM documents WHERE id=%s", recovery) == [{"status": "archived"}]
    key = UUID(result["document_id"])
    (row,) = box.sql("SELECT memory_predecessor p FROM documents WHERE id=%s", key)
    assert row["p"] == (None if legacy else [] if parent is None else [parent])
    return key


def legacy_restore(pg, monkeypatch, key):
    """Folder sync skips the file of an active memo, so the memo is archived first and comes back afterwards."""
    with monkeypatch.context() as old:
        old.setattr(pg.repo, "restoration_sql", lambda cur, status: "")
        assert pg.repo.restore_archived_documents(TENANT, "main", [key]) == [key]


def backdate(box, *keys):
    box.sql(
        "UPDATE documents SET created_at=created_at-interval '3 days', updated_at=updated_at-interval '3 days' "
        "WHERE id=ANY(%s)",
        list(keys),
    )


def purge_archive(box, env, keep, gone):
    """The service call behind `--all-ages --yes`. It deletes archived rows only, so `keep` is parked as deprecated."""

    def rows():
        return {r["id"] for r in box.sql("SELECT id FROM documents WHERE tenant_id=%s", TENANT)}

    patch(env, keep, status="deprecated", tags=[TAG])
    before = rows()
    for dry_run in (True, False):
        assert env.svc.purge_archived_documents(TENANT, "main", dry_run=dry_run) == {
            "documents": len(gone),
            "chunks": len(gone),
        }
        assert rows() == (before if dry_run else before - set(gone))
    patch(env, keep, status="archived")


def hashes(box, key):
    (row,) = box.sql("SELECT latest_code_sha h FROM documents WHERE id=%s", key)
    return _parse_pending(row["h"])[1]


def truth(box, chain):
    """`chain` holds the unposted saves that really followed one another up to the active one."""
    (row,) = box.sql("SELECT now()-min(created_at) AS age FROM documents WHERE id=ANY(%s)", chain)
    return LATE if row["age"] > timedelta(hours=24) else CLEAR


def ranked(pg, box, github, heal, now, size, active, expected):
    """Put the subject among `size` other confirmed waits. Return the reported and the required list."""
    wanted = [(key, "publish_deferred") for key in rank_controls(box, now + timedelta(hours=12), size, tied=True)]
    if expected == LATE:
        wanted.insert(0, (str(active), "publish_deferred"))
    elif expected == CHECK:
        wanted.append((str(active), "order_unknown"))
    return reported(pg, box, github, heal, size + 1), (wanted[:100], len(wanted) > 100)


@pytest.fixture
def clock(memory):
    return memory[0].sql("SELECT now() t")[0]["t"]


@pytest.mark.parametrize("size", [99, 100, 101])
def test_replacement_and_recovery_leave_the_same_rows(
    pg, memory, github, heal, monkeypatch, tmp_path, reset_history, clock, size
):
    """The rows of test_first_save_after_archive[attached]. C replaced old A, or started from a recovery since purged."""
    box, env = memory
    records, truths, seen, lists = [], [], [], []
    for attached in (True, False):
        reset_history()
        a = store(pg, box, env, monkeypatch, "shared", None)
        backdate(box, a)
        if attached:
            c = store(pg, box, env, monkeypatch, "shared", a, legacy=True)
            edit(env, a)
        else:
            patch(env, a, status="archived")
            r = recover(box, env, tmp_path, "shared")
            c = store(pg, box, env, monkeypatch, "shared", None, legacy=True, recovery=r)
            purge_archive(box, env, a, [r])
        d = store(pg, box, env, monkeypatch, BODY, c)
        records.append(snapshot(box, github, {"A": a, "C": c, "D": d}, clock))
        assert hashes(box, c) == {_body_hash("shared")}
        truths.append(truth(box, [a, c, d] if attached else [c, d]))
        seen.append(observe(pg, box, github, heal, d))
        lists.append(ranked(pg, box, github, heal, clock, size, d, CHECK))
    assert records[0] == records[1] and len(records[0][0]) == len(records[0][1]) == 3
    assert truths == [LATE, CLEAR]
    assert seen == [CHECK, CHECK]
    assert all(actual == wanted for actual, wanted in lists)


def recovered_save(pg, memory, monkeypatch, folder, attached, evidence, count, path=PATH):
    """A is old. C follows the restored A or only the recovery R, which then drops out of the evidence."""
    box, env = memory
    first, body = ("shared", "shared") if count == 1 else ("alpha", "beta")
    a = store(pg, box, env, monkeypatch, first, None)
    backdate(box, a)
    patch(env, a, status="archived")
    r = recover(box, env, folder, first, path=path, owner="other_demo" if evidence == "other-owner" else OWNER.user_id)
    if attached:
        legacy_restore(pg, monkeypatch, a)
    if count == 2:
        env.github.files[PATH] = "remote\n"
    c = store(
        pg, box, env, monkeypatch, body, a if attached else None,
        legacy=evidence != "recorded", recovery=r, accept=count == 2,
    )  # fmt: skip
    ids = {"A": a, "C": c, "R": r}
    assert hashes(box, c) == {_body_hash(t) for t in (first, "remote")[:count]}
    if evidence == "purged":
        purge_archive(box, env, a, [r])
        del ids["R"]
    else:
        edit(env, a)
    if evidence == "reactivated":
        patch(env, r, status="active")
    if evidence == "posted":
        ids["D"] = store(pg, box, env, monkeypatch, BODY, c, posted=True)
    return ids, [a, c] if attached else [c]


@pytest.mark.parametrize(
    "count,path", [(1, PATH), (1, ALIAS), (2, PATH)], ids=["one-hash", "one-hash-alias", "two-hashes"]
)
@pytest.mark.parametrize("evidence", ["other-owner", "reactivated", "purged"])
def test_lost_recovery_evidence_is_not_an_old_wait(
    pg, memory, github, heal, monkeypatch, tmp_path, reset_history, clock, evidence, count, path
):
    box, _ = memory
    records, truths, seen = [], [], []
    for attached in (False, True):
        reset_history()
        ids, chain = recovered_save(pg, memory, monkeypatch, tmp_path, attached, evidence, count, path)
        records.append(snapshot(box, github, ids, clock))
        truths.append(truth(box, chain))
        seen.append(observe(pg, box, github, heal, ids["C"]))
    assert records[0] == records[1]
    assert truths == [CLEAR, LATE]
    assert seen == [CHECK, CHECK]


@pytest.mark.parametrize("size", [99, 100, 101])
def test_lost_recovery_evidence_at_the_limit(
    pg, memory, github, heal, monkeypatch, tmp_path, reset_history, clock, size
):
    """No deletion at all: folder sync stored R for its default owner, so the memo's owner does not match."""
    box, _ = memory
    reset_history()
    ids, _ = recovered_save(pg, memory, monkeypatch, tmp_path, False, "other-owner", 1)
    actual, wanted = ranked(pg, box, github, heal, clock, size, ids["C"], CHECK)
    assert actual == wanted


@pytest.mark.parametrize("evidence,expected", [("recorded", [CLEAR, LATE]), ("posted", [CLEAR, CLEAR])])
def test_recorded_parent_or_publication_settles_it(
    pg, memory, github, heal, monkeypatch, tmp_path, reset_history, clock, evidence, expected
):
    box, _ = memory
    seen = []
    for attached in (False, True):
        reset_history()
        ids, _ = recovered_save(pg, memory, monkeypatch, tmp_path, attached, evidence, 1)
        seen.append(observe(pg, box, github, heal, ids.get("D", ids["C"])))
    assert seen == expected


def three_hashes(pg, memory, monkeypatch, folder, origin):
    """C carries three hashes. A save without an active memo adds two at most: one recovery and one accepted remote."""
    box, env = memory
    if origin == "accepted":
        r = recover(box, env, folder, "first")
        env.github.files[PATH] = "remote\n"
        p = store(pg, box, env, monkeypatch, "alpha", None, recovery=r, accept=True)
        old, known = [p, r], ("first", "remote", "alpha")
    elif origin == "first-save":
        r = recover(box, env, folder, "first")
        a = store(pg, box, env, monkeypatch, "alpha", None, recovery=r)
        p = store(pg, box, env, monkeypatch, "beta", a)
        old, known = [a, p, r], ("first", "alpha", "beta")
    else:
        if origin == "before":
            r = recover(box, env, folder, "different")
            patch(env, r, status="archived")
        x = store(pg, box, env, monkeypatch, "x", None)
        a = store(pg, box, env, monkeypatch, "alpha", x)
        p = store(pg, box, env, monkeypatch, "beta", a)
        old, known = [x, a, p], ("x", "alpha", "beta")
    backdate(box, *old)
    c = store(pg, box, env, monkeypatch, "gamma", p, legacy=True)
    edit(env, p)
    if origin == "after":
        patch(env, c, status="archived")
        r = recover(box, env, folder, "different")
        patch(env, r, status="archived")
        legacy_restore(pg, monkeypatch, c)
    assert hashes(box, c) == {_body_hash(t) for t in known}
    assert truth(box, [p, c]) == LATE
    return r, c


@pytest.mark.parametrize("origin", ["accepted", "first-save", "before", "after"])
def test_three_hashes_do_not_name_the_replaced_memo(
    pg, memory, github, heal, monkeypatch, tmp_path, reset_history, origin
):
    """C replaced some waiting memo. The rows do not say it was P, and a recovery that is still there changes nothing."""
    box, _ = memory
    reset_history()
    r, c = three_hashes(pg, memory, monkeypatch, tmp_path, origin)
    kept = observe(pg, box, github, heal, c)
    purge(pg, box, r)
    assert (kept, observe(pg, box, github, heal, c)) == (CHECK, CHECK)


@pytest.mark.parametrize("size", [99, 100, 101])
def test_three_hashes_at_the_limit(pg, memory, github, heal, monkeypatch, tmp_path, reset_history, clock, size):
    box, _ = memory
    reset_history()
    _, c = three_hashes(pg, memory, monkeypatch, tmp_path, "accepted")
    actual, wanted = ranked(pg, box, github, heal, clock, size, c, CHECK)
    assert actual == wanted


def test_three_hashes_do_not_date_the_start_of_the_chain(
    pg, memory, github, heal, monkeypatch, tmp_path, reset_history, clock
):
    """D must have replaced C, but that says nothing about B, the first recent save of the same chain."""
    box, env = memory
    records, truths, seen = [], [], []
    for attached in (False, True):
        reset_history()
        a = store(pg, box, env, monkeypatch, "alpha", None)
        backdate(box, a)
        if attached:
            b = store(pg, box, env, monkeypatch, "beta", a, legacy=True)
            edit(env, a)
        else:
            patch(env, a, status="archived")
            r = recover(box, env, tmp_path, "alpha")
            b = store(pg, box, env, monkeypatch, "beta", None, legacy=True, recovery=r)
            purge_archive(box, env, a, [r])
        c = store(pg, box, env, monkeypatch, "gamma", b, legacy=True)
        d = store(pg, box, env, monkeypatch, BODY, c, legacy=True)
        records.append(snapshot(box, github, {"A": a, "B": b, "C": c, "D": d}, clock))
        assert hashes(box, d) == {_body_hash(t) for t in ("alpha", "beta", "gamma")}
        truths.append(truth(box, [a, b, c, d] if attached else [b, c, d]))
        seen.append(observe(pg, box, github, heal, d))
    assert records[0] == records[1]
    assert truths == [CLEAR, LATE]
    assert seen == [CHECK, CHECK]


@pytest.mark.parametrize("proof", ["recorded", "replacement-time", "own-age"])
@pytest.mark.parametrize("size", [99, 100, 101])
def test_proven_waits_stay_first(pg, memory, github, heal, monkeypatch, tmp_path, reset_history, clock, proof, size):
    """Same bodies and hash as the ambiguous pair, each with one fact that needs no recovery evidence."""
    box, env = memory
    reset_history()
    a = store(pg, box, env, monkeypatch, "shared", None)
    backdate(box, a)
    if proof == "own-age":
        patch(env, a, status="archived")
        r = recover(box, env, tmp_path, "shared")
        c = store(pg, box, env, monkeypatch, "shared", None, legacy=True, recovery=r)
        purge_archive(box, env, a, [r])
        backdate(box, c)
        chain = [c]
    else:
        c = store(pg, box, env, monkeypatch, "shared", a, legacy=proof != "recorded")
        if proof == "recorded":
            edit(env, a)
        chain = [a, c]
    same = box.sql("SELECT a.updated_at=c.created_at ok FROM documents a, documents c WHERE a.id=%s AND c.id=%s", a, c)
    assert same == [{"ok": proof == "replacement-time"}]
    assert truth(box, chain) == LATE
    seen = observe(pg, box, github, heal, c)
    actual, wanted = ranked(pg, box, github, heal, clock, size, c, LATE)
    assert seen == LATE and actual == wanted


def put_back(pg, env, monkeypatch, active, key):
    """Archive the active memo by hand and let an earlier app restore another one. Nothing records that."""
    patch(env, active, status="archived")
    legacy_restore(pg, monkeypatch, key)


def test_three_hashes_after_a_cleanup_leave_equal_rows(
    pg, memory, github, heal, monkeypatch, tmp_path, reset_history, clock
):
    """C replaced old A, or a second memo with the text of A that `--all-ages --yes` removed."""
    box, env = memory
    records, truths, seen = [], [], []
    for second in (False, True):
        reset_history()
        gone = [recover(box, env, tmp_path, "first")]
        env.github.files[PATH] = "remote\n"
        parent = a = store(pg, box, env, monkeypatch, "alpha", None, recovery=gone[0], accept=True)
        backdate(box, a, *gone)
        if second:
            patch(env, a, status="archived")
            gone.append(recover(box, env, tmp_path, "first"))
            parent = store(pg, box, env, monkeypatch, "alpha", None, recovery=gone[1], accept=True)
            gone.append(parent)
        c = store(pg, box, env, monkeypatch, "gamma", parent, legacy=True)
        assert len(hashes(box, c)) == 3
        truths.append(truth(box, [parent, c]))
        purge_archive(box, env, a, gone)
        records.append(snapshot(box, github, {"A": a, "C": c}, clock))
        seen.append(observe(pg, box, github, heal, c))
    assert records[0] == records[1]
    assert truths == [LATE, CLEAR]
    assert seen == [CHECK, CHECK]


def test_three_hashes_without_a_deletion_leave_equal_rows(
    pg, memory, github, heal, monkeypatch, tmp_path, reset_history, clock
):
    """Nothing is removed. D replaced old C, or the restored A that memory-publish had just put on GitHub."""
    box, env = memory
    records, truths, seen = [], [], []
    for restored in (False, True):
        reset_history()
        r = recover(box, env, tmp_path, "b0")
        env.github.files[PATH] = "g\n"
        a = store(pg, box, env, monkeypatch, "b1", None, recovery=r, accept=True, posted=not restored)
        b = store(pg, box, env, monkeypatch, "b1", a, posted=True)
        c = store(pg, box, env, monkeypatch, "b0", b)
        backdate(box, r, a, b, c)
        if restored:
            put_back(pg, env, monkeypatch, c, a)
            confirm, made = pg.repo.verify_document, []

            def replaced_first(*args, confirm=confirm, made=made, a=a, **kwargs):
                monkeypatch.setattr(pg.repo, "verify_document", confirm)
                made.append(store(pg, box, env, monkeypatch, "b1", a, legacy=True))
                return confirm(*args, **kwargs)

            monkeypatch.setattr(pg.repo, "verify_document", replaced_first)
            env.github.fail_writes = False
            (done,) = env.writer.publish_deferred(TENANT, apply=True)
            assert (done["result"], done["document_id"]) == ("published", str(a))
            (d,) = made
        else:
            published, env.github.files[PATH] = env.github.files[PATH], "g\n"
            d = store(pg, box, env, monkeypatch, "b1", c, legacy=True, accept=True)
            env.github.files[PATH] = published
        assert hashes(box, d) == {_body_hash(t) for t in ("b0", "b1", "g")}
        edit(env, a)
        edit(env, c)
        truths.append(truth(box, [d] if restored else [c, d]))
        records.append(snapshot(box, github, {"R": r, "A": a, "B": b, "C": c, "D": d}, clock))
        seen.append(observe(pg, box, github, heal, d))
    assert records[0] == records[1]
    assert truths == [LATE, CLEAR]
    assert seen == [CHECK, CHECK]


def test_a_restored_parent_leaves_equal_rows(pg, memory, github, heal, monkeypatch, reset_history, clock):
    """D replaced B, which an earlier app had put back and which carries the wait of old A, or the posted C."""
    box, env = memory
    records, truths, seen = [], [], []
    for restored in (True, False):
        reset_history()
        a = store(pg, box, env, monkeypatch, "shared", None)
        backdate(box, a)
        b = store(pg, box, env, monkeypatch, "shared", a, legacy=True)
        c = store(pg, box, env, monkeypatch, "shared", b, posted=True)
        if restored:
            put_back(pg, env, monkeypatch, c, b)
        d = store(pg, box, env, monkeypatch, "shared", b if restored else c, legacy=True)
        edit(env, c)
        edit(env, b)
        truths.append(truth(box, [a, b, d] if restored else [d]))
        records.append(snapshot(box, github, {"A": a, "B": b, "C": c, "D": d}, clock))
        seen.append(observe(pg, box, github, heal, d))
    assert records[0] == records[1]
    assert truths == [LATE, CLEAR]
    assert seen == [CHECK, CHECK]


@pytest.mark.parametrize("case", ["tagged-parent", "restored-twice", "blank-first-text"])
def test_an_old_wait_behind_a_restored_memo_is_not_hidden(
    pg, memory, github, heal, monkeypatch, reset_history, case
):
    """B inherited the wait of old A. Posted saves came in between, then an earlier app put B back."""
    box, env = memory
    reset_history()
    a = store(pg, box, env, monkeypatch, " " if case == "blank-first-text" else "alpha", None)
    backdate(box, a)
    b = store(pg, box, env, monkeypatch, "beta", a, legacy=case != "restored-twice")
    if case == "tagged-parent":
        c = store(pg, box, env, monkeypatch, "gamma", b, posted=True)
    else:
        put_back(pg, env, monkeypatch, b, a)
        c = store(pg, box, env, monkeypatch, " " if case == "blank-first-text" else "gamma", a, posted=True,
                  legacy=case == "blank-first-text")
    put_back(pg, env, monkeypatch, c, b)
    if case == "restored-twice":
        d = store(pg, box, env, monkeypatch, "delta", b, posted=True, accept=True)
        put_back(pg, env, monkeypatch, d, b)
        last = store(pg, box, env, monkeypatch, BODY, b, accept=True)
        chain = [a, b, last]
    elif case == "tagged-parent":
        last = store(pg, box, env, monkeypatch, BODY, b, legacy=True, accept=True)
        edit(env, b)
        chain = [a, b, last]
    else:
        d = store(pg, box, env, monkeypatch, "delta", b, legacy=True, accept=True)
        last = store(pg, box, env, monkeypatch, BODY, d, legacy=True)
        chain = [a, b, d, last]
    assert truth(box, chain) == LATE
    assert observe(pg, box, github, heal, last) == CHECK


@pytest.mark.parametrize("tail", ["C", "D-recorded", "D-legacy"])
def test_a_third_hash_proves_that_a_waiting_memo_is_gone(
    pg, memory, github, heal, monkeypatch, reset_history, clock, tail
):
    """One save adds two hashes at most. A cleanup must not turn a known long wait into nothing to report."""
    box, env = memory
    records, seen = [], []
    for old in (True, False):
        reset_history()
        chain = []
        for body in ("x", "alpha", "beta"):
            chain.append(store(pg, box, env, monkeypatch, body, chain[-1] if chain else None, legacy=True))
        if old:
            backdate(box, *chain)
        last = c = store(pg, box, env, monkeypatch, "gamma", chain[-1], legacy=True)
        assert len(hashes(box, c)) == 3
        wait = truth(box, [*chain, c])
        assert wait == (LATE if old else CLEAR) == observe(pg, box, github, heal, c)
        assert env.svc.purge_archived_documents(TENANT, "main") == {"documents": 3, "chunks": 3}
        left = {"C": c}
        if tail != "C":
            last = left["D"] = store(pg, box, env, monkeypatch, BODY, c, legacy=tail == "D-legacy")
        records.append(snapshot(box, github, left, clock))
        seen.append(observe(pg, box, github, heal, last))
    assert records[0] == records[1]
    assert seen == [CHECK, CHECK]


@pytest.mark.parametrize("edited", [False, True], ids=["untouched", "edited"])
def test_a_complete_recent_history_needs_no_review(pg, memory, github, heal, monkeypatch, reset_history, edited):
    box, env = memory
    reset_history()
    chain = []
    for body in ("x", "alpha", "beta", "gamma"):
        chain.append(store(pg, box, env, monkeypatch, body, chain[-1] if chain else None, legacy=True))
    if edited:
        for key in chain[:-1]:
            edit(env, key)
    assert len(hashes(box, chain[-1])) == 3
    assert truth(box, chain) == CLEAR == observe(pg, box, github, heal, chain[-1])


@pytest.mark.parametrize("commit", [None, "a1b2c3d" * 5], ids=["text-digest", "commit"])
def test_a_commit_in_place_of_the_text_digest_is_no_old_wait(
    pg, memory, github, heal, monkeypatch, reset_history, commit
):
    """C found no active memo, so it has no hash. That shows a start of its own only while every text digest is there."""
    box, env = memory
    reset_history()
    x = store(pg, box, env, monkeypatch, "posted", None, posted=True)
    assert env.svc.verify_document(x, commit_sha=commit) is not None
    a = store(pg, box, env, monkeypatch, "alpha", x)
    backdate(box, x, a)
    patch(env, a, status="archived")
    c = store(pg, box, env, monkeypatch, "posted", None, legacy=True)
    assert hashes(box, c) == set() and truth(box, [c]) == CLEAR
    seen = observe(pg, box, github, heal, c)
    assert seen != LATE and (commit or seen == CLEAR)


def legacy_chain(pg, memory, monkeypatch, *bodies, parent=None):
    box, env = memory
    chain = []
    for body in bodies:
        parent = store(pg, box, env, monkeypatch, body, parent, legacy=True)
        chain.append(parent)
    return chain


def test_two_hashes_fit_in_one_save(pg, memory, monkeypatch):
    box, env = memory
    p = store(pg, box, env, monkeypatch, "posted", None, posted=True)
    env.github.files[PATH] = "remote\n"
    c = store(pg, box, env, monkeypatch, "gamma", p, legacy=True, accept=True)
    edit(env, p)
    assert len(hashes(box, c)) == 2
    assert truth(box, [c]) == CLEAR == current(pg, c)


def test_a_posted_memo_does_not_explain_a_third_hash(pg, memory, monkeypatch):
    box, env = memory
    p = store(pg, box, env, monkeypatch, "posted", None, posted=True)
    gone = legacy_chain(pg, memory, monkeypatch, "alpha", "beta", parent=p)
    backdate(box, p, *gone)
    c = store(pg, box, env, monkeypatch, "gamma", gone[-1], legacy=True)
    assert truth(box, [*gone, c]) == LATE == current(pg, c)
    purge_archive(box, env, p, gone)
    assert current(pg, c) == CHECK


def test_a_third_hash_in_another_run_still_needs_review(pg, memory, monkeypatch):
    """The link from C to D is gone too, so C ends a run of its own."""
    box, env = memory
    gone = legacy_chain(pg, memory, monkeypatch, "x", "alpha", "beta")
    backdate(box, *gone)
    c = store(pg, box, env, monkeypatch, "gamma", gone[-1], legacy=True)
    assert env.svc.purge_archived_documents(TENANT, "main") == {"documents": 3, "chunks": 3}
    d = store(pg, box, env, monkeypatch, BODY, c, legacy=True)
    edit(env, c)
    assert current(pg, d) == CHECK


def old_accepted_save(pg, memory, monkeypatch):
    """A waits for three days with two hashes: the posted text it replaced and the remote text it accepted."""
    box, env = memory
    p = store(pg, box, env, monkeypatch, "posted", None, posted=True)
    env.github.files[PATH] = "remote\n"
    a = store(pg, box, env, monkeypatch, "alpha", p, legacy=True, accept=True)
    backdate(box, p, a)
    return a


def test_a_held_classification_is_a_wait_too(pg, memory, monkeypatch):
    box, env = memory
    a = old_accepted_save(pg, memory, monkeypatch)
    env.jev.result = None
    with monkeypatch.context() as old:
        old.setattr(pg.repo, "has_memory_order", lambda cur: False)
        held = env.save("gamma", effective_date="2026-09-01")
    assert held["github_deferred"]["reason"] == "classifier_failed" and held["archived_previous"] == 1
    c = UUID(held["document_id"])
    assert len(hashes(box, c)) == 3 and truth(box, [a, c]) == LATE
    assert env.svc.purge_archived_documents(TENANT, "main") == {"documents": 2, "chunks": 2}
    assert current(pg, c) == CHECK


def test_another_owner_does_not_answer_for_this_memo(pg, memory, monkeypatch):
    """An older wait at the same path belongs to somebody else, so it cannot be the memo that C replaced."""
    box, env = memory
    a = old_accepted_save(pg, memory, monkeypatch)
    c = store(pg, box, env, monkeypatch, "gamma", a, legacy=True)
    assert len(hashes(box, c)) == 3 and truth(box, [a, c]) == LATE
    assert env.svc.purge_archived_documents(TENANT, "main") == {"documents": 2, "chunks": 2}
    del env.github.files[PATH]  # Otherwise the other owner meets a conflict.
    with monkeypatch.context() as somebody:
        somebody.setattr("test_memory_github_sync.OWNER", OWNER.model_copy(update={"user_id": "other_demo"}))
        other = save(env, "another text", False)
    backdate(box, other)
    rows = box.sql("SELECT owner_id, source_filename FROM documents WHERE tenant_id=%s ORDER BY created_at", TENANT)
    assert rows == [{"owner_id": o, "source_filename": PATH} for o in ("other_demo", OWNER.user_id)]
    seen = signals(pg.repo, TENANT, "main", 2)
    assert {key: outcome(signal) for key, signal in seen.items()} == {str(other): LATE, str(c): CHECK}


def test_an_interrupted_memo_can_have_been_put_back(pg, memory, monkeypatch):
    """K inherited the wait of old A. Its restoration is recorded, its replacement by D is not."""
    box, env = memory
    a = store(pg, box, env, monkeypatch, "alpha", None)
    backdate(box, a)
    k = store(pg, box, env, monkeypatch, "kappa", a)
    put_back(pg, env, monkeypatch, k, a)
    b = store(pg, box, env, monkeypatch, "beta", a)
    c = store(pg, box, env, monkeypatch, "posted", b, posted=True)
    patch(env, c, status="archived")
    assert pg.repo.restore_archived_documents(TENANT, "main", [k]) == [k]
    d = store(pg, box, env, monkeypatch, BODY, k, legacy=True, accept=True)
    edit(env, k)
    edit(env, c)
    assert truth(box, [a, k, d]) == LATE
    assert current(pg, d) == CHECK


@pytest.mark.parametrize("commit", [None, "a1b2c3d" * 5], ids=["by-hand", "commit"])
def test_a_verified_blank_memo_is_not_taken_for_a_text(pg, memory, monkeypatch, commit):
    """A blank text leaves no hash in C. Verifying A, with a commit or not, copies its marker over the digest."""
    box, env = memory
    a = store(pg, box, env, monkeypatch, " ", None)
    backdate(box, a)
    assert env.svc.verify_document(a, commit_sha=commit) is not None
    c = store(pg, box, env, monkeypatch, "gamma", a, legacy=True)
    edit(env, a)
    assert hashes(box, c) == set() and truth(box, [a, c]) == LATE
    assert current(pg, c) == CHECK


def test_a_parent_that_started_later_leaves_equal_rows(pg, memory, github, monkeypatch, reset_history, clock):
    """C began first but replaced P, or old M that was put back after P and purged since. Do not clear this one."""
    box, env = memory
    records, truths, seen = [], [], []
    for restored in (False, True):
        reset_history()
        f = store(pg, box, env, monkeypatch, "first", None, posted=True)
        env.github.files[PATH] = "remote\n"
        if restored:
            m = store(pg, box, env, monkeypatch, "beta", f, accept=True)
            put_back(pg, env, monkeypatch, m, f)
        with earlier_transaction(pg, github, monkeypatch) as run:
            p = store(pg, box, env, monkeypatch, "beta", f, accept=True)
            if restored:
                put_back(pg, env, monkeypatch, p, m)

            def replace(repo, other):
                with monkeypatch.context() as old:
                    old.setattr(repo, "has_memory_order", lambda cur: False)
                    return save(other, "gamma", False)

            c = run(replace)
        assert len(hashes(box, c)) == 3
        assert box.sql("SELECT c.created_at < p.created_at ok FROM documents c, documents p WHERE c.id=%s AND p.id=%s",
                       c, p) == [{"ok": True}]
        if restored:
            backdate(box, m)
            truths.append(truth(box, [m, c]))
            purge(pg, box, m)
        else:
            truths.append(truth(box, [p, c]))
            assert current(pg, c) == CLEAR
        edit(env, p)
        records.append(snapshot(box, github, {"F": f, "P": p, "C": c}, clock))
        seen.append(current(pg, c))
    assert records[0] == records[1]
    assert truths == [CLEAR, LATE]
    assert seen == [CHECK, CHECK]


def test_a_database_before_052_has_all_three_answers(pg, memory, monkeypatch, reset_history):
    """052 only adds the column. Without it the writer and the probe take their earlier paths by themselves."""
    box, env = memory
    pg.admin.execute("ALTER TABLE documents RENAME memory_predecessor TO added_by_052")
    try:
        for old in (True, False):
            reset_history()
            a = save(env, "alpha", False)
            if old:
                backdate(box, a)
            c = save(env, "beta", False)
            assert current(pg, c) == (LATE if old else CLEAR)
            edit(env, a)
            assert current(pg, c) == (CHECK if old else CLEAR)
    finally:
        pg.admin.execute("ALTER TABLE documents RENAME added_by_052 TO memory_predecessor")


@pytest.mark.parametrize("versions", [1, 2], ids=["alone", "with-an-old-one"])
def test_three_thousand_saves_with_three_hashes_need_no_pairwise_work(pg, versions):
    size, tenant = 3000, "hub797-three-hashes"
    probe = MemoryPublishHealthProbe(pg.repo, workspaces=("w",), statement_timeout=timedelta(minutes=1))
    with pg.repo._connect() as conn, conn.transaction(force_rollback=True):
        conn.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant,))
        conn.execute(
            """INSERT INTO public.documents
                   (tenant_id, workspace_id, owner_id, title, tier, source_type, source_filename, status, latest_code_sha,
                    verified_commit_sha, created_at, updated_at)
               SELECT %s, 'w', 'ann', 'memo', 'personal', 'mcp_memory', 'memo-' || n || '.md',
                      CASE WHEN v = 0 THEN 'active' ELSE 'archived' END,
                      %s || (SELECT string_agg(substr(md5(h || '/' || n), 1, 16), ',')
                             FROM generate_series(1, 3) h),
                      'mcp-sha256:' || substr(md5(n || '/' || v), 1, 16),
                      now() - interval '1 hour' - v * interval '3 days' - n * interval '1 second',
                      now() - n * interval '1 second'
               FROM generate_series(1, %s) n, generate_series(0, %s) v""",
            (tenant, GITHUB_PENDING_PREFIX + "-:", size // versions, versions - 1))
        plan = conn.execute(
            "EXPLAIN (ANALYZE, TIMING OFF, FORMAT JSON) " + probe._statement,
            {"tenant": tenant, "limit": 101, **probe._values()}).fetchone()["QUERY PLAN"][0]["Plan"]
    assert _row_visits(plan) < 100 * size
