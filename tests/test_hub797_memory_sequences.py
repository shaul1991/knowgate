"""Generate short save histories, then compare indistinguishable observations.

Only the event trace knows the replaced active document. The probe never supplies
the truth. A one-sided sample is insufficient without a proof from retained rows.
"""

# ruff: noqa: F811 - pytest fixtures
from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from itertools import permutations, product
from uuid import UUID, uuid4

import psycopg
import pytest
from healing_pg import pg  # noqa: F401
from test_hub778_pr3_heal_cli_contract import _settings, heal  # noqa: F401
from test_hub778_pr5_heal_detect_contract import ALL
from test_hub797_archive_rank import purge
from test_hub797_memory_gaps import observe
from test_hub797_memory_order import (
    BODY,
    CHECK,
    CLEAR,
    LATE,
    TENANT,
    clean,
    edit,
    memory,  # noqa: F401
    outcome,
    signals,
)
from test_memory_github_sync import github  # noqa: F401

from knowgate.domain.models import GITHUB_PENDING_PREFIX, DocumentPatchRequest
from knowgate.status.healing_probe import MemoryPublishHealthProbe

DAY = timedelta(hours=24)
# Minutes before one common observation. Keep holes when a step is absent.
AGE = {"A": 10080, "M": 4380, "B": 4320, "X": 4380, "Y": 4320, "P": 180, "C": 120, "T": 90, "D": 60}


@dataclass(frozen=True)
class Save:
    name: str
    legacy: bool = False
    posted: bool = False
    minutes: int | None = None
    body: str = "shared"


def switch(current, previous):
    return [("archive", current), ("restore", previous)]


def separate():
    return [Save("A"), ("archive", "A")]


def pair(reuse, old_first=True, old_last=True, posted="", variant="purge"):
    """Old M -> B, then C is a first save. D replaces C or a restored B."""
    steps = separate() if variant == "extra" else []
    steps += [Save("M"), Save("B"), ("archive", "B")]
    if variant == "purge":
        steps.append(("purge", "M"))
    steps.append(Save("C", old_first, posted == "C"))
    if reuse:
        steps += switch("C", "B")
    steps.append(Save("D", old_last, posted == "D", body=BODY))
    if variant == "extra":
        steps.append(("purge", "M"))
    if variant != "intact":
        steps += [("tag", "B"), ("tag", "C")]
    return steps


def detached(mode, reuse, old_last=False, tags=()):
    """Old Y is either separate or an earlier child of X. C is first or follows a posted P."""
    steps = [Save("Y"), ("archive", "Y")]
    if mode == "sibling":
        steps = [Save("X"), Save("Y"), *switch("Y", "X")]
    if mode != "first":
        steps.append(Save("P", posted=True))
    steps += [Save("C"), Save("T"), *switch("T", "C")]
    if reuse:
        steps += switch("C", "Y")
    return steps + [Save("D", old_last, body=BODY)] + [("tag", name) for name in tags]


def programs():
    bits = (False, True)
    for args in product(bits, bits, bits, ("", "C", "D"), ("intact", "tags", "purge", "extra")):
        yield "pair", args, pair(*args)
    for args in product(("first", "posted", "sibling"), bits, bits, ((), *permutations("YC"))):
        yield "fork", args, detached(*args)
    # B retains M's actual ID after cleanup. Its age could be inherited or recent.
    for late, old_last, early, extra in product(bits, bits, bits, ("absent", "kept", "removed")):
        steps = separate() if extra != "absent" else []
        steps += [Save("M", minutes=4380 if late else 150), Save("B", minutes=120)]
        if early:
            steps.append(("purge", "M"))
        steps.append(Save("D", old_last, body=BODY))
        if not early:
            steps.append(("purge", "M"))
        steps.append(("tag", "B"))
        if extra == "removed":
            steps.append(("purge", "A"))
        yield "missing", (late, old_last, early, extra), steps
    # Two independent old roots in both creation orders. Visit all three possible
    # parents once, in all six orders, before the final save. Tag order is fixed.
    for roots, visits, old_last, reset in product(permutations("XY"), permutations("XYC"), bits, bits):
        steps = []
        for name, age in zip(roots, (4380, 4320), strict=True):
            steps += [Save(name, minutes=age), ("archive", name)]
        steps += [Save("C"), Save("T")]
        active = "T"
        for name in visits:
            steps += [("archive", active), ("reset" if reset else "restore", name)]
            active = name
        steps.append(Save("D", old_last, body=BODY))
        steps += [("tag", name) for name in "XYC"]
        yield "visits", ("".join(roots), "".join(visits), old_last, reset), steps
    for legacy in bits:
        # An incompatible remote body blocks even a first save. It contributes no truth.
        yield "conflict", (legacy,), [Save("A", posted=True, body="other"), ("archive", "A"), Save("C", legacy)]


def fix_clock(box, ids, created, touched, active):
    """Inject the planned times, requiring the same strict order and every original equality."""
    rows = box.sql("SELECT id, created_at, updated_at, status FROM documents WHERE tenant_id=%s", TENANT)
    assert [r["id"] for r in rows if r["status"] == "active"] == [ids[active]]
    names = {key: name for name, key in ids.items()}
    clock = {}
    for r in rows:
        name = names[r["id"]]
        if name == active and r["updated_at"] != r["created_at"]:
            # Acknowledgement of the last publication has its own timestamp.
            touched[name] = created[name] + timedelta(seconds=1)
        for col, stamp in (("created_at", created[name]), ("updated_at", touched[name])):
            assert clock.setdefault(r[col], stamp) == stamp
    assert [clock[k] for k in sorted(clock)] == sorted(set(clock.values()))
    for r in rows:
        box.sql(
            "UPDATE documents SET created_at=%s, updated_at=%s WHERE id=%s",
            clock[r["created_at"]],
            clock[r["updated_at"]],
            r["id"],
        )


def execute(pg, memory, monkeypatch, now, steps, *, conflict=False):
    """On success, a replacement inherits the pending start. A restore reactivates the saved state."""
    box, env = memory
    clean(box)
    env.github.files.clear()
    env.github.commits.clear()
    active = None
    ids, created, touched, pending, links = {}, {}, {}, {}, {}
    for step in steps:
        if isinstance(step, Save):
            name = step.name
            assert name not in ids
            live = box.sql("SELECT id FROM documents WHERE tenant_id=%s AND status='active'", TENANT)
            assert [r["id"] for r in live] == ([] if active is None else [ids[active]])
            env.github.fail_writes = not step.posted
            if conflict and name == "C":
                before = box.everything(), dict(env.github.files), list(env.github.commits)
            with monkeypatch.context() as old:
                if step.legacy:
                    old.setattr(pg.repo, "has_memory_order", lambda cur: False)
                result = env.save(step.body, effective_date="2026-09-01")
            if not result["saved"]:
                assert conflict and name == "C" and result["conflict"] == "github_changed"
                assert not result["github_synced"] and before == (
                    box.everything(),
                    env.github.files,
                    env.github.commits,
                )
                return None
            assert result["archived_previous"] == int(active is not None)
            assert result["github_synced"] is step.posted
            if not step.posted:
                assert result["github_deferred"]["reason"] == "github_write_failed"
            ids[name] = UUID(result["document_id"])
            tick = now - timedelta(minutes=step.minutes or AGE[name])
            created[name] = touched[name] = tick
            previous = [] if active is None else [ids[active]]
            links[ids[name]] = None if step.legacy else previous
            if active is not None:
                touched[active] = tick
            prior = pending.get(active)
            start = min(tick, prior) if prior else tick
            pending[name] = None if step.posted else start
            active = name
            continue
        op, name = step
        tick += timedelta(seconds=2)
        if op == "archive":
            assert active == name
            assert env.svc.patch_document(ids[name], DocumentPatchRequest(status="archived")).status == "archived"
            active = None
        elif op in ("restore", "reset"):
            assert active is None
            with monkeypatch.context() as old:
                if op == "restore":
                    old.setattr(pg.repo, "restoration_sql", lambda cur, status: "")
                assert pg.repo.restore_archived_documents(TENANT, "main", [ids[name]]) == [ids[name]]
            if op == "reset":
                links[ids[name]] = [None]
            active = name
        elif op == "tag":
            assert name != active
            edit(env, ids[name])
        else:
            assert op == "purge" and name != active
            purge(pg, box, ids[name])
            del links[ids[name]]
            continue
        touched[name] = tick
    assert not conflict and active == "D"
    rows = box.sql("SELECT id, memory_predecessor, latest_code_sha FROM documents WHERE tenant_id=%s", TENANT)
    assert {r["id"]: r["memory_predecessor"] for r in rows} == links
    assert {r["id"] for r in rows if r["latest_code_sha"].startswith(GITHUB_PENDING_PREFIX)} == {
        ids[k] for k, since in pending.items() if since is not None and ids[k] in links
    }
    fix_clock(box, ids, created, touched, active)
    since = pending[active]
    truth = LATE if since is not None and abs(now - since) > DAY else CLEAR
    return ids, truth


def retained(box, github, ids):
    """All document/chunk fields, including the complete reference, plus the fake remote state."""
    names = {str(value): name for name, value in ids.items()}
    docs, chunks = {}, {}
    for r in box.sql("SELECT to_jsonb(d) v FROM documents d WHERE tenant_id=%s", TENANT):
        doc = r["v"]
        doc["id"] = names[doc["id"]]
        if doc["memory_predecessor"]:
            doc["memory_predecessor"] = [names[key] if key else None for key in doc["memory_predecessor"]]
        docs[doc["id"]] = doc
    for r in box.sql("SELECT to_jsonb(c) v FROM document_chunks c WHERE tenant_id=%s", TENANT):
        chunk = r["v"]
        owner = names[chunk["document_id"]]
        pos = f"{owner}/{chunk['chunk_index']}"
        assert pos not in chunks
        chunk["id"], chunk["document_id"] = pos, owner
        chunks[pos] = chunk
    assert set(docs) == {r["document_id"] for r in chunks.values()}
    return json.dumps([docs, chunks, github.files, github.commits], sort_keys=True)


def certified(record, now):
    """A sufficient proof only. Never invent an old predecessor or a purge for an unrecorded link."""
    docs = json.loads(record)[0]
    starts = Counter(r["created_at"] for r in docs.values())
    ends = defaultdict(list)
    for key, row in docs.items():
        if row["status"] == "archived":
            ends[row["updated_at"]].append(key)
    (key,) = [k for k, row in docs.items() if row["status"] == "active"]
    seen = set()
    while key in docs and key not in seen:
        seen.add(key)
        row = docs[key]
        if not row["latest_code_sha"].startswith(GITHUB_PENDING_PREFIX):
            return CLEAR
        stamp = row["created_at"]
        if now - datetime.fromisoformat(stamp) > DAY:
            return LATE
        link = row["memory_predecessor"]
        if link == []:
            return CLEAR
        if link is not None:
            (key,) = link
        elif starts[stamp] == 1 and len(ends[stamp]) == 1:
            # The generated clocks have no accidental coincidences.
            (key,) = ends[stamp]
        else:
            return None
    return None


def read(pg, active):
    seen = signals(pg.repo, TENANT, "main", 1)
    assert seen.keys() <= {str(active)}
    return outcome(seen.get(str(active)))


def test_generated_sequences(pg, memory, github, monkeypatch):
    box, _ = memory
    now = box.sql("SELECT now() t")[0]["t"]
    groups = defaultdict(list)
    results = Counter()
    for family, args, steps in programs():
        results["generated"] += 1
        path = execute(pg, memory, monkeypatch, now, steps, conflict=family == "conflict")
        if path is None:
            results["rejected"] += 1
            continue
        ids, truth = path
        groups[retained(box, github, ids)].append((family, args, truth, read(pg, ids["D"])))
        results["accepted"] += 1

    errors = []
    undecided = []
    for record, samples in groups.items():
        truths = {truth for _, _, truth, _ in samples}
        proven = certified(record, now)
        assert proven is None or truths == {proven}, samples
        expected = CHECK if len(truths) > 1 else proven
        if expected is None:
            undecided.append(samples[0][:2])
            results["undecided"] += 1
            results["undecided_paths"] += len(samples)
            continue
        results[expected] += 1
        wrong = [s for s in samples if s[-1] != expected]
        results["failed" if wrong else "passed"] += 1
        results["failed_paths"] += len(wrong)
        results["passed_paths"] += len(samples) - len(wrong)
        if wrong:
            results[f"{wrong[0][0]}: {expected} -> {wrong[0][-1]}"] += 1
            errors.append((expected, wrong[0], len(wrong)))
    print("GENERATED", len(groups), dict(results))
    print("UNDECIDED", undecided)
    for expected, example, count in errors:
        print("DIFFERENCE", expected, example, count)
    assert results["generated"] == 206 and results["rejected"] == 2
    # Guard the witness set separately from the probe. All four counts come from the traces and proof.
    assert (results[CHECK], results[CLEAR], results[LATE], results["undecided"]) == (30, 55, 40, 7)
    assert not errors, errors


@pytest.mark.parametrize("prefix", ["bare", "removed", "retained"])
def test_legacy_first_or_restored_old(pg, memory, monkeypatch, github, heal, prefix):
    """Even a single independent old B suffices. No arm may use the pre-edit probe as ground truth."""
    box, _ = memory
    now = box.sql("SELECT now() t")[0]["t"]
    records, truths, actual = [], [], []
    for reuse in (False, True):
        steps = pair(reuse, variant="purge" if prefix == "removed" else "tags")
        if prefix == "bare":
            steps = steps[1:]  # B itself was a first save
        ids, truth = execute(pg, memory, monkeypatch, now, steps)
        record = retained(box, github, ids)
        docs = json.loads(record)[0]
        assert docs["B"]["memory_predecessor"] == ([] if prefix == "bare" else ["M"])
        assert ("M" in docs) == (prefix == "retained")
        assert docs["C"]["memory_predecessor"] is docs["D"]["memory_predecessor"] is None
        records.append(record)
        truths.append(truth)
        actual.append(observe(pg, box, github, heal, ids["D"]))
    assert records[0] == records[1]
    assert truths == [CLEAR, LATE]
    assert actual == [CHECK, CHECK]


@pytest.mark.parametrize("mode", ["first", "posted", "sibling"])
@pytest.mark.parametrize("reuse", [False, True], ids=["separate", "reused"])
def test_detached_or_reused(pg, memory, monkeypatch, github, heal, mode, reuse):
    """An explicit D -> C -> first/posted excludes Y. An explicit D -> Y proves the old wait."""
    box, _ = memory
    now = box.sql("SELECT now() t")[0]["t"]
    ids, truth = execute(pg, memory, monkeypatch, now, detached(mode, reuse))
    record = retained(box, github, ids)
    assert certified(record, now) == truth == (LATE if reuse else CLEAR)
    docs = json.loads(record)[0]
    assert docs["D"]["memory_predecessor"] == ["Y" if reuse else "C"]
    assert docs["C"]["memory_predecessor"] == ([] if mode == "first" else ["P"])
    before = observe(pg, box, github, heal, ids["D"])
    if not reuse:
        assert all(r["memory_predecessor"] != ["Y"] for r in docs.values())
        purge(pg, box, ids["Y"])
        assert observe(pg, box, github, heal, ids["D"]) == CLEAR
    assert before == truth


def rank_controls(box, now, size, tied):
    """Insert first saves in descending UUID order so time and UUID order disagree unless tied."""
    rows = box.sql(
        """
        INSERT INTO documents(id, tenant_id, workspace_id, owner_id, title, tier, source_type, source_filename,
                              status, latest_code_sha, created_at, updated_at, memory_predecessor)
        SELECT ('00000000-0000-4000-8000-' || lpad((102-n)::text, 12, '0'))::uuid,
               %s, 'main', 'owner', 'memo', 'personal', 'mcp_memory', 'control-'||n||'.md',
               'active', %s, %s::timestamptz + n * %s::interval, now(), '{}'::uuid[]
        FROM generate_series(1, %s) n RETURNING id, created_at
    """,
        TENANT,
        GITHUB_PENDING_PREFIX + "-:",
        now - 2 * DAY,
        timedelta(seconds=0 if tied else 1),
        size,
    )
    assert len({r["created_at"] for r in rows}) == (1 if tied else size)
    return [str(r["id"]) for r in sorted(rows, key=lambda row: (row["created_at"], row["id"]))]


def reported(pg, box, github, heal, examined):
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
    assert probe.examined == summary["examined"] == examined
    assert probe.status == summary["status"] == "anomalous"
    kind = "memory_publish_deferred"
    items = [item for item in report.json["items"] if item["kind"] == kind]
    assert all(r.kind == kind and r.count == 1 for r in probe.anomalies)
    assert all(i["count"] == 1 and i["verdict"] == "escalate" and i["action"] is None for i in items)
    assert all(i["status"] == "skipped" and i["reason_code"] == "no_automatic_action" for i in items)
    seen = [(r.target_key, r.detail_code) for r in probe.anomalies]
    assert len({key for key, _ in seen}) == len(seen) == summary["anomaly_count"] <= 100
    assert seen == [(i["target_key"], i["detail_code"]) for i in items]
    lines = human.out.splitlines()
    assert [line.strip().split(": ", 1)[0] for line in lines if f"[{kind}," in line] == [
        f"{'확인 필요 ' if code == 'order_unknown' else ''}{key} [{kind}, {code}]" for key, code in seen
    ]
    (heading,) = [line for line in lines if "memory_publish:" in line]
    assert f"살펴봄 {examined}건" in heading
    assert probe.truncated == summary["truncated"] == ("더 있음" in heading)
    reviews = sum(code == "order_unknown" for _, code in seen)
    assert ("review_memory_order" in report.json["next_steps"]) == ("메모의 교체 순서" in human.out) == bool(reviews)
    if reviews:
        assert f"장기 대기 {len(seen) - reviews}건, 확인 필요 {reviews}건" in heading
    else:
        assert f"이상 {len(seen)}건" in heading
    return seen, probe.truncated


@pytest.mark.parametrize("size", [99, 100, 101])
@pytest.mark.parametrize("tied", [True, False], ids=["tied", "distinct"])
@pytest.mark.parametrize("case", ["ambiguous", "detached", "reused"])
def test_ordered_display(pg, memory, github, heal, monkeypatch, size, tied, case):
    """Verify every ID before and after removing the independent A, keeping control IDs fixed."""
    box, _ = memory
    now = box.sql("SELECT now() t")[0]["t"]
    if case == "ambiguous":
        # The same observation as restoring B is independently demonstrated by the paired test.
        steps = pair(False, variant="extra")
        code = "order_unknown"
    else:
        steps = separate() + detached("first", case == "reused")
        code = "publish_deferred" if case == "reused" else None
    ids, truth = execute(pg, memory, monkeypatch, now, steps)
    assert truth == (LATE if case == "reused" else CLEAR)
    controls = rank_controls(box, now, size, tied)
    expected = [(key, "publish_deferred") for key in controls]
    if code is not None:
        expected.insert(0 if case == "reused" else size, (str(ids["D"]), code))
    wanted = (expected[:100], len(expected) > 100)
    first = reported(pg, box, github, heal, size + 1)
    purge(pg, box, ids["A"])
    after = reported(pg, box, github, heal, size + 1)
    for label, result in (("with", first), ("without", after)):
        visible, more = result
        shown = dict(visible)
        lost = [i for i, key in enumerate(controls[:100], 1) if key not in shown]
        print("RANK", case, tied, size, label, shown.get(str(ids["D"])), lost, len(visible), more)
    if case == "detached":
        purge(pg, box, ids["Y"])
        assert reported(pg, box, github, heal, size + 1) == wanted
    assert first == after == wanted


@pytest.mark.parametrize("zone", ["UTC", "Asia/Seoul", "America/New_York"])
@pytest.mark.parametrize("shape", ["single", "attached", "detached"])
def test_day_boundary(pg, memory, zone, shape):
    """Both statements use one PG statement clock. Compare edges in Python without a ticking deadline."""
    probe = MemoryPublishHealthProbe(pg.repo, workspaces=("main",))
    # Y alone, Y -> C -> D, or archived Y followed by first C -> T, restore C -> D.
    insert = """
        WITH base AS (SELECT statement_timestamp() AS t)
        INSERT INTO documents(tenant_id, workspace_id, owner_id, title, tier, source_type,
                              source_filename, status, latest_code_sha, id, created_at, updated_at, memory_predecessor)
        SELECT %(tenant)s, 'main', 'tester', 'memo', 'personal', 'mcp_memory', 'edge.md',
               CASE WHEN id=%(active)s THEN 'active' ELSE 'archived' END, %(wait)s, v.*
        FROM base CROSS JOIN LATERAL (VALUES
          (%(y)s, t + %(micros)s * interval '1 microsecond', CASE WHEN %(single)s THEN t + %(micros)s * interval '1 microsecond'
               WHEN %(attached)s THEN t-interval '2 hours' ELSE t-interval '22 hours' END, '{}'::uuid[]),
          (%(c)s, t-interval '2 hours', t-interval '30 minutes',
               CASE WHEN %(attached)s THEN ARRAY[%(y)s] ELSE '{}'::uuid[] END),
          (%(t)s, t-interval '90 minutes', t-interval '1 hour', ARRAY[%(c)s]),
          (%(d)s, t-interval '30 minutes', t-interval '30 minutes', ARRAY[%(c)s])
        ) v(id, created, updated, link)
        WHERE id=%(y)s OR (NOT %(single)s AND (id<>%(t)s OR NOT %(attached)s))
        RETURNING id, created_at;
    """
    outcomes, expected = {}, {}
    for sign, us in product((-1, 1) if shape == "single" else (-1,), (-1, 0, 1)):
        y, c, t, d = (uuid4() for _ in range(4))
        active = y if shape == "single" else d
        offset = sign * (DAY + timedelta(microseconds=us))
        params = dict(
            tenant=TENANT,
            limit=101,
            y=y,
            c=c,
            t=t,
            d=d,
            active=active,
            single=shape == "single",
            attached=shape == "attached",
            micros=offset // timedelta(microseconds=1),
            wait=GITHUB_PENDING_PREFIX + "-:",
            **probe._values(),
        )
        with pg.repo._connect() as db, db.transaction(force_rollback=True):
            db.execute("SELECT set_config('app.tenant_id',%s,true), set_config('TimeZone',%s,true)", (TENANT, zone))
            with psycopg.ClientCursor(db, row_factory=psycopg.rows.dict_row) as cur:
                query = probe._query(cur)
                cur.execute(insert + query, params)
                made = {r["id"]: r["created_at"].astimezone(UTC) for r in cur.fetchall()}
                assert cur.nextset()
                (row,) = cur.fetchall()
                read_at = row["read_at"].astimezone(UTC)
                assert made[y] - read_at == offset
                assert row["examined"] == 1
                outcomes[sign, us] = row["target_key"], row["detail_code"]
                since = made[c] if shape == "detached" else made[y]
                late = abs(read_at - since) > DAY
                expected[sign, us] = (active, "publish_deferred") if late else (None, None)
    print("CLOCK", zone, shape, {key: value[1] for key, value in outcomes.items()})
    assert outcomes == expected
