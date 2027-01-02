"""HUB-797. Removing unrelated archives must preserve the answer and the 100 displayed IDs.

Use the writer, simulated pre-052 saves/restores, archive cleanup and tag edits on one memo.
The separate ranked controls are independent first saves with distinct, synthetic ages.
"""

# ruff: noqa: F811 - pytest fixtures
from __future__ import annotations

import pytest
from healing_pg import pg  # noqa: F401
from test_hub778_pr3_heal_cli_contract import _settings, heal  # noqa: F401
from test_hub778_pr5_heal_detect_contract import ALL
from test_hub797_memory_gaps import legacy_save, observe, restore, snapshot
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
    save,
)
from test_memory_github_sync import github  # noqa: F401

from knowgate.domain.models import GITHUB_PENDING_PREFIX, DocumentPatchRequest
from knowgate.status.healing_probe import MemoryPublishHealthProbe


def purge(pg, box, key):
    """Drop exactly one archived memo and its chunk. Keep every field of every other row."""

    def rows():
        docs = box.sql("SELECT id AS owner, to_jsonb(t) v FROM documents t WHERE tenant_id=%s ORDER BY id", TENANT)
        chunks = box.sql(
            "SELECT document_id AS owner, to_jsonb(t) v FROM document_chunks t WHERE tenant_id=%s ORDER BY id", TENANT
        )
        return docs + chunks

    expected = rows()
    for dry in True, False:
        assert pg.repo.purge_archived_documents(TENANT, "main", doc_ids=[key], dry_run=dry) == {
            "documents": 1,
            "chunks": 1,
        }
        if not dry:
            assert sum(r["owner"] == key for r in expected) == 2
            expected = [r for r in expected if r["owner"] != key]
        assert rows() == expected


def history(box):
    return {
        r["id"]: r
        for r in box.sql(
            "SELECT id, status, memory_predecessor AS parent, created_at, updated_at, latest_code_sha "
            "FROM documents WHERE tenant_id=%s",
            TENANT,
        )
    }


def unique_use(rows, parent, child):
    stamp = rows[child]["created_at"]
    assert [k for k, r in rows.items() if r["created_at"] == stamp] == [child]
    assert [k for k, r in rows.items() if r["status"] == "archived" and r["updated_at"] == stamp] == [parent]


def earlier_starts(pg, box, env, monkeypatch, order, legacy):
    """Each A was saved with no active memo. Restore in either order, then archive before M."""
    roots = []
    for index in range(len(order)):
        if roots:
            assert env.svc.patch_document(roots[-1], DocumentPatchRequest(status="archived")).status == "archived"
        roots.append(legacy_save(pg, env, monkeypatch) if legacy else save(env, f"separate-{index}", False))
    active = roots[-1]
    if len(order) > 1:
        for index in order:
            restore(pg, env, monkeypatch, active, roots[index])
            active = roots[index]
    assert env.svc.patch_document(active, DocumentPatchRequest(status="archived")).status == "archived"
    box.sql(
        "UPDATE documents SET created_at=created_at-interval '7 days', updated_at=updated_at-interval '7 days' "
        "WHERE id=ANY(%s)",
        roots,
    )
    return roots


def gap(pg, box, env, monkeypatch, order, case, old_m=False):
    """A* archived separately, then M -> B -> D [-> E]. The missing reference B -> M is real."""
    legacy_root = case == "legacy_start"
    roots = earlier_starts(pg, box, env, monkeypatch, order, legacy_root)
    m = save(env, "waiting", False)
    if old_m:
        box.sql("UPDATE documents SET created_at=created_at-interval '2 days' WHERE id=%s", m)
    b = save(env, "continued", False)
    d = save(env, BODY, False) if case == "recorded" else legacy_save(pg, env, monkeypatch)
    ids = {f"A{i}": key for i, key in enumerate(roots)}
    ids.update(B=b, D=d)
    if case == "old_parent":
        # Age the whole live segment together, keeping both replacement timestamps intact.
        box.sql(
            "UPDATE documents SET created_at=created_at-interval '2 days', updated_at=updated_at-interval '2 days' "
            "WHERE id=ANY(%s)",
            [m, b, d],
        )
    if case in ("new_tail", "old_parent"):
        ids["E"] = save(env, "end", False)
    active = ids.get("E", d)
    rows = history(box)
    assert [key for key, r in rows.items() if r["status"] == "active"] == [active]
    assert all(rows[k]["parent"] == (None if legacy_root else []) for k in roots)
    assert all(rows[k]["updated_at"] < rows[m]["created_at"] for k in roots)
    assert sorted(roots, key=lambda k: rows[k]["updated_at"]) == [roots[i] for i in order]
    assert rows[m]["parent"] == [] and rows[b]["parent"] == [m]
    assert rows[d]["parent"] == ([b] if case == "recorded" else None)
    if active != d:
        assert rows[active]["parent"] == [d]
    unique_use(rows, m, b)
    unique_use(rows, b, d)
    assert current(pg, active) == (LATE if old_m or case == "old_parent" else CLEAR)
    purge(pg, box, m)
    assert current(pg, active) == (LATE if case == "old_parent" else CHECK)
    return roots, m, ids, active


@pytest.mark.parametrize(
    "order,case",
    [
        ((0,), "legacy"),
        ((0,), "legacy_start"),
        ((0, 1, 2), "legacy"),
        ((2, 1, 0), "legacy"),
        ((2, 0, 1), "new_tail"),
        ((1, 0), "recorded"),
    ],
    ids=["one", "legacy-start", "forward", "reverse", "new-tail", "recorded"],
)
def test_old_archives_cannot_resolve_missing_start(pg, memory, github, heal, monkeypatch, order, case):
    """Recent M and late M leave identical evidence. Neither the order nor the count of A proves a late start."""
    box, env = memory
    now = box.sql("SELECT now() t")[0]["t"]

    def run(old_m):
        github.files.clear()
        github.commits.clear()
        roots, missing, ids, active = gap(pg, box, env, monkeypatch, order, case, old_m)
        edit(env, ids["B"])
        rows = history(box)
        assert rows[ids["B"]]["updated_at"] > rows[ids["D"]]["created_at"]
        answers = [observe(pg, box, github, heal, active)]
        data = snapshot(box, github, ids, now, missing=missing)
        assert data[0]["B"]["memory_predecessor"] == ["missing"]
        assert current(pg, active) == answers[0]
        for i in order:
            purge(pg, box, roots[i])
            answers.append(current(pg, active))
        clean(box)
        return data, answers

    recent, late = run(False), run(True)
    assert recent[0] == late[0]
    assert recent[1] == late[1] == [CHECK] * (len(order) + 1), (recent[1], late[1])


def test_confirmed_wait_inside_active_segment(pg, memory, github, heal, monkeypatch):
    """Recent E explicitly replaced a two-day pending D, regardless of what was purged before B."""
    box, env = memory
    roots, _, ids, active = gap(pg, box, env, monkeypatch, (1, 0), "old_parent")
    edit(env, ids["B"])
    assert observe(pg, box, github, heal, active) == LATE
    for key in roots:
        purge(pg, box, key)
        assert current(pg, active) == LATE


def before_publication(pg, box, env, monkeypatch, method, widths):
    """Each earlier branch starts at X, is archived, and yields back to X before posting P."""
    x = save(env, "shared", False)
    box.sql("UPDATE documents SET created_at=created_at-interval '6 days' WHERE id=%s", x)
    links = {x: []}
    earlier = []
    for width in widths:
        parent = x
        for _ in range(width):
            child = save(env, "shared", False)
            earlier.append(child)
            links[child] = [parent]
            parent = child
        restore(pg, env, monkeypatch, parent, x, method)
    p = save(env, "shared", True)
    c = save(env, "shared", False)
    t = save(env, "shared", False)
    restore(pg, env, monkeypatch, t, c, method)
    links.update({p: [x], c: [p], t: [c]})
    rows = history(box)
    assert {k: r["parent"] for k, r in rows.items()} == links
    assert sorted(rows, key=lambda k: rows[k]["created_at"]) == [x, *earlier, p, c, t]
    assert {k for k, r in rows.items() if not r["latest_code_sha"].startswith(GITHUB_PENDING_PREFIX)} == {p}
    assert all(rows[k]["updated_at"] < rows[p]["created_at"] for k in earlier)
    unique_use(rows, x, p)
    unique_use(rows, p, c)
    return x, earlier, p, c, t


@pytest.mark.parametrize(
    "method,widths",
    [("restore", (1,)), ("patch", (1,)), ("restore", (1, 1, 1)), ("patch", (2, 1)), ("restore", (1, 2))],
    ids=["single", "patch", "three", "deep-first", "deep-last"],
)
def test_earlier_branches_do_not_reopen_posted_wait(pg, memory, github, heal, monkeypatch, method, widths):
    """Only X is old. P proves its last use. Remove each pre-publication branch from the leaves up."""
    box, env = memory
    x, earlier, p, c, _ = before_publication(pg, box, env, monkeypatch, method, widths)
    d = save(env, BODY, False)
    rows = history(box)
    assert [key for key, r in rows.items() if r["status"] == "active"] == [d]
    for parent, child in ((x, p), (p, c), (c, d)):
        assert rows[child]["parent"] == [parent]
        unique_use(rows, parent, child)
    answers = [observe(pg, box, github, heal, d)]
    for key in reversed(earlier):
        purge(pg, box, key)
        answers.append(current(pg, d))
    assert observe(pg, box, github, heal, d) == answers[-1]
    assert answers == [CLEAR] * (len(earlier) + 1), answers


@pytest.mark.parametrize("method", ["restore", "patch"])
def test_actual_reuse_is_possible_after_last_use_times_are_lost(pg, memory, github, heal, monkeypatch, method):
    """With the same earlier sibling, legacy D can replace recent C or reused X. Edits hide which."""
    box, env = memory
    now = box.sql("SELECT now() t")[0]["t"]

    def run(reuse_x):
        github.files.clear()
        github.commits.clear()
        x, (y,), p, c, t = before_publication(pg, box, env, monkeypatch, method, (1,))
        if reuse_x:
            restore(pg, env, monkeypatch, c, x, method)
        d = legacy_save(pg, env, monkeypatch)
        rows = history(box)
        assert rows[d]["parent"] is None
        unique_use(rows, x if reuse_x else c, d)
        edit(env, x)
        edit(env, c)
        seen = observe(pg, box, github, heal, d)
        data = snapshot(box, github, {"X": x, "Y": y, "P": p, "C": c, "T": t, "D": d}, now)
        assert current(pg, d) == seen
        clean(box)
        return data, seen

    recent, old = run(False), run(True)
    assert recent[0] == old[0]
    assert recent[1] == old[1] == CHECK


def ranked_controls(box, size):
    """Different memo keys, pending first saves with no missing parents. Number 1 is the oldest."""
    rows = box.sql(
        """
        INSERT INTO documents(tenant_id, workspace_id, owner_id, title, tier, source_type, source_filename,
                              status, latest_code_sha, created_at, updated_at, memory_predecessor)
        SELECT %s, 'main', 'owner', 'memo', 'personal', 'mcp_memory', 'confirmed-'||n||'.md',
               'active', %s, now()-interval '2 days'+n*interval '1 second', now(), '{}'::uuid[]
        FROM generate_series(1, %s) n RETURNING id, created_at
    """,
        TENANT,
        GITHUB_PENDING_PREFIX + "-:",
        size,
    )
    assert len({r["created_at"] for r in rows}) == size
    return [str(r["id"]) for r in sorted(rows, key=lambda r: r["created_at"])]


def displayed(pg, box, github, heal, total):
    """Compare actual IDs and reasons in the probe, JSON and text, including omissions at the cap."""
    cfg = _settings(
        healing_mode="heal",
        metabolism_mode="off",
        knowgate_database_url=pg.dsn,
        knowgate_default_tenant=TENANT,
        knowgate_memory_github_repos='{"main":"example-org/k"}',
        knowgate_memory_github_token="offline-fixture",
    )
    before = box.everything(), dict(github.files), list(github.commits)
    probe = MemoryPublishHealthProbe(pg.repo, workspaces=("main",)).probe(TENANT)
    report = heal(cfg, *ALL, "--apply")
    human = heal(cfg, *ALL, "--apply", text=True)
    assert before == (box.everything(), github.files, github.commits)
    assert report.code == human.code == 1 and not report.json["errors"]
    (summary,) = [p for p in report.json["probes"] if p["probe"] == "memory_publish"]
    for status, examined, more, count in (
        (probe.status, probe.examined, probe.truncated, len(probe.anomalies)),
        (summary["status"], summary["examined"], summary["truncated"], summary["anomaly_count"]),
    ):
        assert (status, examined, more, count) == ("anomalous", total, total > 100, 100)

    kind = "memory_publish_deferred"
    assert all(r.kind == kind and r.count == 1 for r in probe.anomalies)
    found = {r.target_key: r.detail_code for r in probe.anomalies}
    items = [r for r in report.json["items"] if r["kind"] == kind]
    assert all(r["count"] == 1 and r["action"] is None and r["verdict"] == "escalate" for r in items)
    assert {r["target_key"]: r["detail_code"] for r in items} == found
    lines = human.out.splitlines()
    printed = [line.strip() for line in lines if f"[{kind}," in line]
    assert len(printed) == len(items) == len(found) == 100
    assert {line.split(": ", 1)[0] for line in printed} == {
        f"{'확인 필요 ' if code == 'order_unknown' else ''}{key} [{kind}, {code}]" for key, code in found.items()
    }

    reviews = list(found.values()).count("order_unknown")
    assert ("review_memory_order" in report.json["next_steps"]) == bool(reviews)
    assert ("메모의 교체 순서" in human.out) == bool(reviews)
    (heading,) = [line for line in lines if "memory_publish:" in line]
    assert ("더 있음" in heading) == (total > 100)
    assert f"살펴봄 {total}건" in heading
    if reviews:
        assert f"장기 대기 {100 - reviews}건, 확인 필요 {reviews}건" in heading
    else:
        assert "이상 100건" in heading
    return found


@pytest.mark.parametrize("size", [99, 100, 101])
@pytest.mark.parametrize("stage", ["intact", "edited", "pruned"])
def test_exact_rank_boundary(pg, memory, github, heal, monkeypatch, size, stage):
    """The uncertain memo gets the last slot only at 99, even after editing B or removing A."""
    box, env = memory
    roots, _, ids, active = gap(pg, box, env, monkeypatch, (0,), "legacy")
    confirmed = ranked_controls(box, size)
    expected = dict.fromkeys(confirmed[:100], "publish_deferred")
    if size == 99:
        expected[str(active)] = "order_unknown"
    if stage == "edited":
        assert displayed(pg, box, github, heal, size + 1) == expected
    if stage != "intact":
        edit(env, ids["B"])
    if stage == "pruned":
        purge(pg, box, roots[0])
    actual = displayed(pg, box, github, heal, size + 1)
    missing = [index for index, key in enumerate(confirmed[:100], 1) if key not in actual]
    assert actual == expected, (stage, size, missing, actual.get(str(active)))
