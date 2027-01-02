"""HUB-797. Keep the replacement order of new saves, preserve uncertainty in old data.

The legacy oracle assumes a complete history and no accidental match between an edit and a save.
It sees only the old columns. The new writer must also distinguish two real save orders with the
same legacy projection and the same remote state.
"""

# ruff: noqa: F811 - pytest fixtures
from __future__ import annotations

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from datetime import timedelta
from itertools import combinations, pairwise, permutations
from threading import Event
from uuid import UUID, uuid4

import pytest
from detect_box import DAY, HOUR, Box
from healing_pg import pg  # noqa: F401
from psycopg import sql
from psycopg.types.json import Jsonb
from test_hub778_pr3_heal_cli_contract import box as budget  # noqa: F401
from test_hub778_pr3_heal_cli_contract import heal  # noqa: F401
from test_hub778_pr5_heal_detect_contract import ALL, cfg, no_network  # noqa: F401
from test_memory_github_sync import OWNER, PATH, Env, github  # noqa: F401

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain.models import GITHUB_PENDING_PREFIX, DocumentPatchRequest
from knowgate.status.healing_probe import MemoryPublishHealthProbe

CLEAR, LATE, CHECK = "no long wait", "long wait", "check order"
OLD_KIND = "memory_publish_deferred"
ORDINARY = (OLD_KIND, "publish_deferred")
HELD = (OLD_KIND, "review_deferred")
UNMAPPED = (OLD_KIND, "no_repository")
OLD_SIGNALS = {ORDINARY, HELD, UNMAPPED}
TENANT = OWNER.tenant_id
BODY = "sample-edit-719"
TAG = "historytag719"


def signals(repo, tenant, workspace, count):
    """Adapter for the existing per-target output. A failed read can never mean clear."""
    report = MemoryPublishHealthProbe(repo, workspaces=(workspace,)).probe(tenant)
    assert report.probe == "memory_publish" and report.status != "unavailable"
    assert not report.truncated and report.examined == count
    assert all(text not in report.model_dump_json() for text in (OWNER.user_id, BODY, TAG))
    seen = {}
    for item in report.anomalies:
        assert item.target_key not in seen and item.count == 1
        seen[item.target_key] = (item.kind.value, item.detail_code)
    return seen


def outcome(signal):
    # A new actionable discriminator is allowed in either kind or detail. The CLI checks
    # it is actually shown separately, with escalation only. Never reuse classifier review.
    if signal is None:
        return CLEAR
    if signal == ORDINARY:
        return LATE
    assert signal not in OLD_SIGNALS and all(signal), signal
    assert signal == (OLD_KIND, "order_unknown")
    return CHECK


def current(pg, key):
    # Close and reopen the reader. In-process insertion order is not durable evidence.
    with PostgresKnowledgeRepository(pg.dsn) as repo:
        result = signals(repo, TENANT, "main", 1)
    assert set(result) <= {str(key)}
    return outcome(result.get(str(key)))


@pytest.fixture
def memory(pg, github):
    box = Box(pg, TENANT)
    assert not box.sql("SELECT id FROM documents WHERE tenant_id=%s", TENANT)
    try:
        yield box, Env(pg.repo, github)
    finally:
        clean(box)


def clean(box):
    box.sql("DELETE FROM documents WHERE tenant_id=%s AND source_type='mcp_memory'", TENANT)


def save(env, text, succeeds):
    env.github.fail_writes = not succeeds
    result = env.save(text, effective_date="2026-09-01")
    assert result["saved"] and result["github_synced"] is succeeds
    if not succeeds:
        assert result["github_deferred"]["reason"] == "github_write_failed"
    return UUID(result["document_id"])


def edit(env, key):
    changed = env.svc.patch_document(key, DocumentPatchRequest(tags=[TAG]))
    assert changed.status == "archived"


@contextmanager
def earlier_transaction(pg, github, monkeypatch):
    """B enters a real transaction on a different connection before A. No sleeps."""
    active, resume = Event(), Event()

    def worker():
        with PostgresKnowledgeRepository(pg.dsn) as repo, repo._connect() as connection:
            connection.execute("SELECT 1")
            with monkeypatch.context() as m:
                m.setattr(repo, "_connect", lambda: nullcontext(connection))
                active.set()
                assert resume.wait(20)
                return operation[0](repo, Env(repo, github))

    operation = []
    with ThreadPoolExecutor(1) as pool:
        job = pool.submit(worker)
        try:
            assert active.wait(20)

            def run(fn):
                assert not operation
                operation.append(fn)
                resume.set()
                return job.result(timeout=20)

            yield run
        finally:
            resume.set()


def preview(env, key):
    pending = env.writer.publish_deferred(TENANT)
    assert [(r["document_id"], r["result"], r["held_by_classifier"]) for r in pending] == [
        (str(key), "ready", False)
    ]


def retry(env, key, expected_commits):
    """No new checks may gate the manual retry, add a PUT, or revive archived versions."""
    fake = env.github
    preview(env, key)
    assert len(fake.commits) == expected_commits
    fake.fail_writes = True
    failed = env.writer.publish_deferred(TENANT, apply=True)
    assert [(r["document_id"], r["result"]) for r in failed] == [(str(key), "github_write_failed")]
    assert len(fake.commits) == expected_commits
    preview(env, key)
    fake.fail_writes = False
    applied = env.writer.publish_deferred(TENANT, apply=True)
    assert [(r["document_id"], r["result"]) for r in applied] == [(str(key), "published")]
    assert len(fake.commits) == expected_commits + 1 and BODY in fake.files[PATH]
    assert env.writer.publish_deferred(TENANT, apply=True) == []
    assert len(fake.commits) == expected_commits + 1


@pytest.mark.parametrize("publish_a", [True, False], ids=["continuous", "interrupted"])
@pytest.mark.parametrize("clock", ["inverted", "tied"])
def test_new_concurrent_save(pg, github, monkeypatch, memory, publish_a, clock):
    """B starts first but replaces A. Only B's publication can break this wait."""
    box, env = memory
    second = []
    verify = pg.repo.verify_document
    with earlier_transaction(pg, github, monkeypatch) as run_b, monkeypatch.context() as delayed:
        def confirm(*args, **kwargs):
            assert publish_a and len(github.commits) == 1
            second.append(run_b(lambda repo, other: save(other, "version B", False)))
            return verify(*args, **kwargs)

        delayed.setattr(pg.repo, "verify_document", confirm)
        a = save(env, "version A", publish_a)
        if not publish_a:
            second.append(run_b(lambda repo, other: save(other, "version B", True)))
            edit(env, a)
    b, = second
    assert [x["id"] for x in box.sql("SELECT id FROM documents WHERE tenant_id=%s ORDER BY created_at", TENANT)] == [b, a]
    box.sql("""UPDATE documents SET created_at=created_at-interval '2 days',
               updated_at=updated_at-interval '2 days' WHERE tenant_id=%s""", TENANT)
    if clock == "tied":
        box.sql("UPDATE documents SET created_at=(SELECT created_at FROM documents WHERE id=%s) WHERE id=%s", a, b)
    c = save(env, BODY, False)
    before = current(pg, c)
    edit(env, b)
    after = current(pg, c)
    assert env.body() == BODY
    retry(env, c, 1)
    assert current(pg, c) == CLEAR
    expected = LATE if publish_a else CLEAR
    print("NEW", clock, "publish_a", publish_a, "want", expected, "before", before, "after", after)
    assert (before, after) == (expected, expected)


# Columns as of migration 051, before memory_predecessor. Do not add later order evidence to legacy input.
DOCUMENT = """id tenant_id workspace_id title tier owner_id allowed_roles scope_labels status doc_version
              effective_date valid_until source_type source_filename linked_repo linked_paths verified_commit_sha
              latest_code_sha drift_status drift_pr_url drift_summary created_at updated_at raw_content tags
              metabolism_status""".split()  # noqa: SIM905
CHUNK = """id document_id tenant_id workspace_id chunk_index section_path page_number raw_text contextual_text
           embedding embedding_model fts_vector tier owner_id allowed_roles scope_labels doc_status tags""".split()  # noqa: SIM905


def legacy_snapshot(box, ids, labels):
    """Give both histories identical old IDs after saving, without changing the writer."""
    keys = {str(key): name for name, key in ids.items()}
    records = {}
    for table, columns in (("documents", DOCUMENT), ("document_chunks", CHUNK)):
        rows = box.sql(f"SELECT to_jsonb(d) AS obj FROM {table} d WHERE tenant_id=%s", TENANT)
        projected = {}
        for row in rows:
            record = {k: row["obj"][k] for k in columns}
            name = keys[record.get("document_id", record["id"])]
            if table == "document_chunks":
                record["document_id"] = labels[name]
                record["id"] = labels[name + "_chunk"]
            else:
                record["id"] = labels[name]
            projected[name] = record
        assert len(rows) == len(projected) == 4
        records[table] = projected
    return records


def import_legacy(box, snapshot, insertion):
    """Same four legacy rows even when the physical insert order differs."""
    for table, columns in (("documents", DOCUMENT), ("document_chunks", CHUNK)):
        fields = ", ".join(k for k in columns if k != "fts_vector")
        rows = [snapshot[table][k] for k in insertion]
        box.sql(f"""INSERT INTO {table} ({fields})
                    SELECT {fields} FROM jsonb_populate_recordset(NULL::public.{table}, %s)""", Jsonb(rows))


def check_minimization(box):
    """Synthetic body, tag and user canaries must not be copied into new logical storage."""
    old = {
        "documents": ["owner_id", "title", "raw_content", "tags"],
        "document_chunks": ["owner_id", "raw_text", "contextual_text", "fts_vector", "tags"],
    }
    for row in box.sql("SELECT tablename FROM pg_tables WHERE schemaname='public'"):
        table = row["tablename"]
        query = sql.SQL("""SELECT 1 FROM public.{} t WHERE EXISTS (
                       SELECT FROM unnest(%s::text[]) n WHERE strpos((to_jsonb(t) - %s::text[])::text, n) > 0)
                       LIMIT 1""").format(sql.Identifier(table))
        assert not box.sql(query, [OWNER.user_id, BODY, TAG, "노트"], old.get(table, [])), table


def paired_histories(pg, github, monkeypatch, box, env):
    """New saves in two real serializations. Only P -> A survives in the old projection."""
    labels = {k + suffix: str(uuid4()) for k in "BPAC" for suffix in ("", "_chunk")}
    boundary = box.sql("SELECT now() - interval '24 hours' t")[0]["t"]
    target = [boundary + timedelta(minutes=i) for i in (-9, -6, -3, 3, 6, 9)]

    def observe(b_first):
        github.commits.clear()
        github.files.clear()
        ids = {}

        def p_a():
            ids["P"] = save(env, "shared", True)
            ids["A"] = save(env, "other change", False)

        if b_first:
            ids["B"] = save(env, "shared", True)
            p_a()
            ids["C"] = save(env, BODY, False)
        else:
            with earlier_transaction(pg, github, monkeypatch) as run_b:
                p_a()

                def late_b(repo, other):
                    verify = repo.verify_document

                    def confirm(*args, **kwargs):
                        assert len(github.commits) == 2
                        ids["C"] = save(env, BODY, False)
                        return verify(*args, **kwargs)

                    with monkeypatch.context() as m:
                        m.setattr(repo, "verify_document", confirm)
                        return save(other, "shared", True)

                ids["B"] = run_b(late_b)
        assert len(github.commits) == 2
        preview(env, ids["C"])
        for key in "AB":
            edit(env, ids[key])
        rows = box.sql("SELECT id,created_at,updated_at FROM documents WHERE tenant_id=%s ORDER BY created_at", TENANT)
        assert [r["id"] for r in rows] == [ids[x] for x in "BPAC"]
        b, p, a, c = rows
        actual = [r["created_at"] for r in rows] + [a["updated_at"], b["updated_at"]]
        assert sorted(set(actual)) == actual
        assert p["updated_at"] == a["created_at"] and c["updated_at"] == c["created_at"]
        clocks = dict(zip(actual, target, strict=True))
        for row in rows:
            box.sql("UPDATE documents SET created_at=%s,updated_at=%s WHERE id=%s",
                    clocks[row["created_at"]], clocks[row["updated_at"]], row["id"])
        snapshot = legacy_snapshot(box, ids, labels)
        assert box.sql("SELECT count(*) n FROM knowledge_events WHERE tenant_id=%s", TENANT) == [{"n": 0}]
        remote = dict(github.files), list(github.commits)
        seen = current(pg, ids["C"])
        assert remote == (github.files, github.commits)
        clean(box)
        return snapshot, remote, seen

    left, right = observe(True), observe(False)
    for table in ("documents", "document_chunks"):
        for version in "BPAC":
            a, b = left[0][table][version], right[0][table][version]
            assert not [field for field in a if a[field] != b[field]], (table, version)
    assert left[1] == right[1]
    print("MATCH old projection 4x26 documents, 4x18 chunks, remote. New BPAC/PABC", left[2], right[2])
    return left[0], (left[2], right[2])


def test_new_identical_old_projection(pg, github, monkeypatch, memory):
    # BPAC has pending suffix AC (old); PABC has pending C only (recent).
    _, seen = paired_histories(pg, github, monkeypatch, *memory)
    assert seen == (LATE, CLEAR)


def test_legacy_identical_projection_must_not_guess(pg, github, monkeypatch, memory):
    box, env = memory
    snapshot, _ = paired_histories(pg, github, monkeypatch, box, env)
    c = UUID(snapshot["documents"]["C"]["id"])
    outcomes = []
    for order in ("BPAC", "PABC"):
        import_legacy(box, snapshot, order)
        for table, columns in (("documents", DOCUMENT), ("document_chunks", CHUNK)):
            stored = box.sql(f"SELECT to_jsonb(t) AS entry FROM {table} t WHERE tenant_id=%s", TENANT)
            by_id = {r["id"]: r for r in snapshot[table].values()}
            assert len(stored) == 4
            for item in stored:
                row = item["entry"]
                assert not [col for col in columns if by_id[row["id"]][col] != row[col]]
        preview(env, c)
        outcomes.append(current(pg, c))
        preview(env, c)
        assert len(github.commits) == 2
        clean(box)
    print("LEGACY identical BPAC/PABC want check order twice, observed", outcomes)
    assert outcomes == [CHECK, CHECK]


def test_legacy_check_preserves_retry_and_remote_conflict(pg, github, monkeypatch, memory):
    box, env = memory
    snapshot, _ = paired_histories(pg, github, monkeypatch, box, env)
    import_legacy(box, snapshot, "PABC")
    key = UUID(snapshot["documents"]["C"]["id"])
    current(pg, key)  # The separate contract above checks the classification itself.
    preview(env, key)
    original = github.files[PATH]
    env.edit("shared", "independent change")
    github.fail_writes = False
    blocked, = env.writer.publish_deferred(TENANT, apply=True)
    assert blocked["result"] == "github_changed" and len(github.commits) == 2
    assert "independent change" in github.files[PATH]
    github.files[PATH] = original
    retry(env, key, 2)
    assert current(pg, key) == CLEAR


def test_new_keeps_only_order_and_existing_publication_inputs(pg, memory):
    box, env = memory
    a = save(env, BODY, True)
    b = save(env, BODY + "-b", False)
    edit(env, a)
    check_minimization(box)
    before = box.sql("SELECT id, latest_code_sha, verified_commit_sha FROM documents WHERE tenant_id=%s ORDER BY id", TENANT)
    assert current(pg, b) == CLEAR
    preview(env, b)
    assert before == box.sql("SELECT id, latest_code_sha, verified_commit_sha FROM documents WHERE tenant_id=%s ORDER BY id", TENANT)
    retry(env, b, 1)
    assert current(pg, b) == CLEAR


def test_classifier_hold_still_needs_explicit_selection(pg, github, memory):
    box, env = memory
    save(env, "first version", True)
    env.jev.result = None
    held = env.save(BODY)
    assert held["github_deferred"]["reason"] == "classifier_failed"
    key = UUID(held["document_id"])
    box.sql("""UPDATE documents SET created_at=created_at-interval '2 days',
               updated_at=updated_at-interval '2 days' WHERE tenant_id=%s""", TENANT)
    assert signals(pg.repo, TENANT, "main", 1) == {str(key): HELD}
    blocked, = env.writer.publish_deferred(TENANT, apply=True)
    assert blocked["result"] == "needs_review" and len(github.commits) == 1
    done, = env.writer.publish_deferred(TENANT, document_ids={key}, apply=True)
    assert done["result"] == "published" and len(github.commits) == 2
    assert current(pg, key) == CLEAR


def test_legacy_uncertainty_ends_at_a_real_publication(pg, github, monkeypatch, memory):
    box, env = memory
    snapshot, _ = paired_histories(pg, github, monkeypatch, box, env)
    import_legacy(box, snapshot, "BPAC")
    d = save(env, "recent D", False)
    preview(env, d)
    inherited = current(pg, d)
    e = save(env, "fresh E", True)
    assert current(pg, e) == CLEAR
    f = save(env, "recent F", False)
    assert current(pg, f) == CLEAR
    preview(env, f)
    assert inherited == CHECK, "a new failure cannot disambiguate the older suffix"


# Legacy-only SQL fixtures. The empty synthetic hash sets are publication flags, not
# assertions about what the writer could have emitted. No new order field is populated.
WAIT = GITHUB_PENDING_PREFIX + "-:"
PUBLISHED = "mcp-sha256:1"


def load_rows(box, rows):
    with box.admin.cursor() as cur, cur.copy("""
        COPY documents (tenant_id,workspace_id,owner_id,id,title,tier,source_type,
                        source_filename,status,latest_code_sha,created_at,updated_at) FROM STDIN
    """) as copy:
        for key, memo, active, marker, start, end, ws in rows:
            copy.write_row((box.tenant, ws, "synthetic", key, "fixture", "personal", "mcp_memory",
                            memo, "active" if active else "archived", marker, start, end))


def legacy_oracle(rows, now):
    """Enumerate orders from timestamps alone. No access to insertion order, hidden truth or UUID sort."""
    versions = {key: (active, marker, start, end) for key, _, active, marker, start, end, _ in rows}
    active, = [k for k, row in versions.items() if row[0]]
    starts = Counter(row[2] for row in versions.values())
    changed = Counter(row[3] for row in versions.values() if not row[0])
    links = set()
    for key, (live, _, start, end) in versions.items():
        if not live and end != start and starts[end] == changed[end] == 1:
            successor, = [k for k, row in versions.items() if row[2] == end]
            links.add((key, successor))
    decisions = []
    for head in permutations(set(versions) - {active}):
        order = head + (active,)
        if not links.issubset(zip(order, order[1:])):  # noqa: RUF007
            continue
        waiting = []
        for key in reversed(order):
            _, marker, start, _ = versions[key]
            if not marker.startswith(GITHUB_PENDING_PREFIX):
                break
            waiting.append(start)
        decisions.append(LATE if waiting and min(waiting) < now - DAY else CLEAR)
    assert decisions, "the fixture must admit at least one order"
    return (decisions[0] if len(set(decisions)) == 1 else CHECK), len(decisions)


def four_rows(now, perm, pub, lost):
    starts = [now - 2 * DAY + timedelta(seconds=i) for i in perm] + [now - HOUR]
    memo = str(uuid4())
    rows = []
    for i, start in enumerate(starts):
        end = now - timedelta(minutes=3 - i) if i in lost else starts[min(i + 1, 3)]
        rows.append((uuid4(), memo, i == 3, PUBLISHED if i == pub else WAIT, start, end, "w"))
    return rows


GAPS = [lost for n in range(4) for lost in combinations(range(3), n)]


@pytest.mark.parametrize("lost", GAPS, ids=["".join("ABC"[i] for i in x) or "none" for x in GAPS])
def test_legacy_matrix(pg, lost):
    """6 start permutations x 5 sole publications (including none) x 8 link masks."""
    box = Box(pg)
    now = box.sql("SELECT statement_timestamp() t")[0]["t"]
    cases, all_rows = {}, []
    for perm in permutations((1, 2, 3)):
        for pub in range(-1, 4):
            rows = four_rows(now, perm, pub, lost)
            expected, orders = legacy_oracle(rows, now)
            truth = LATE if pub < 2 else CLEAR  # only the hidden order A -> B -> C -> D
            if expected != CHECK:
                assert expected == truth
            cases[str(rows[-1][0])] = (perm, pub, expected, orders)
            all_rows.extend(rows)
    load_rows(box, all_rows)
    actual = signals(pg.repo, box.tenant, "w", len(cases))
    assert actual.keys() <= cases.keys()
    errors, group, checks = [], Counter(), Counter()
    for key, (perm, pub, expected, orders) in cases.items():
        observed = outcome(actual.get(key))
        if expected == CHECK:
            checks[observed] += 1
        group["one" if orders == 1 else "diverge" if expected == CHECK else "agree"] += 1
        if observed != expected:
            errors.append((perm, pub, expected, observed))
    # Over all parameters the one / agree / diverge totals must be 120 / 78 / 42.
    want = (30, 0, 0) if len(lost) <= 1 else (
        (0, 30, 0) if lost == (0, 1) else (0, 18, 12) if len(lost) == 2 else (0, 12, 18))
    assert (group["one"], group["agree"], group["diverge"]) == want
    print("MATRIX", lost, "one/agree/diverge", want, "divergent observed", dict(checks), "wrong", len(errors))
    assert not errors, errors


@pytest.mark.parametrize("published", ["a", "b"])
def test_legacy_source_tie_with_one_successor(pg, published):
    box = Box(pg)
    now = box.sql("SELECT now() t")[0]["t"]
    old, fresh = now - 2 * DAY, now - HOUR
    rows = [(uuid4(), "tie", False, PUBLISHED if published == "a" else WAIT, old, old, "w"),
            (uuid4(), "tie", False, PUBLISHED if published == "b" else WAIT, old, fresh, "w"),
            (uuid4(), "tie", True, WAIT, fresh, fresh, "w")]
    expected = LATE if published == "a" else CLEAR
    assert legacy_oracle(rows, now) == (expected, 1)
    load_rows(box, rows)
    result = signals(pg.repo, box.tenant, "w", 1)
    assert result == ({str(rows[-1][0]): ORDINARY} if expected == LATE else {})


def test_legacy_multiple_orders_with_one_conclusion(pg):
    box = Box(pg)
    now = box.sql("SELECT now() t")[0]["t"]
    old, fresh = now - 2 * DAY, now - HOUR
    expected = {}
    for name, starts, pub, decision in (
        ("all-recent", (fresh, fresh, fresh), 1, CLEAR),
        ("old-active", (old, old, old), 1, LATE),
        ("active-published", (old, old, fresh), 2, CLEAR),
        ("continuous", (old, old, fresh), -1, LATE),
    ):
        rows = [(uuid4(), name, i == 2, PUBLISHED if i == pub else WAIT, start,
                 now - timedelta(minutes=i + 1), "w") for i, start in enumerate(starts)]
        assert legacy_oracle(rows, now) == (decision, 2)
        load_rows(box, rows)
        if decision == LATE:
            expected[str(rows[-1][0])] = ORDINARY
    assert signals(pg.repo, box.tenant, "w", 4) == expected


@pytest.mark.parametrize("apply", [False, True], ids=["preview", "apply"])
def test_legacy_cli_shows_check_separately(pg, budget, cfg, no_network, apply):
    """Known long wait, classifier hold, missing repository, clear and uncertain coexist."""
    box = Box(pg, budget.tenant)
    now = box.sql("SELECT now() t")[0]["t"]
    old, fresh = now - 2 * DAY, now - HOUR
    late, held, lost, clear, unknown = (uuid4() for _ in range(5))
    load_rows(box, [
        (late, "late", True, WAIT, old, old, "w"),
        (held, "held", True, GITHUB_PENDING_PREFIX + "classifier:", old, old, "w"),
        (lost, "lost", True, WAIT, old, old, "unmapped"),
        (clear, "young", True, WAIT, fresh, fresh, "w"),
        (uuid4(), "mixed", False, WAIT, old, now - timedelta(minutes=2), "w"),
        (uuid4(), "mixed", False, PUBLISHED, old + timedelta(seconds=1), now - timedelta(minutes=1), "w"),
        (unknown, "mixed", True, WAIT, fresh, fresh, "w"),
    ])
    before = box.everything()
    options = (*ALL, "--apply") if apply else ALL
    settings = cfg(metabolism="off")
    answer = budget.heal(settings, *options)
    text = budget.heal(settings, *options, text=True)
    assert box.everything() == before
    assert answer.code == text.code == 1 and answer.json["errors"] == []
    items = answer.json["items"]
    assert all(i["action"] is None and i["verdict"] == "escalate" for i in items)
    observed = {i["target_key"]: (i["kind"], i["detail_code"]) for i in items}
    assert len(observed) == len(items) and str(clear) not in observed and str(clear) not in text.out
    for target, signal in ((late, ORDINARY), (held, HELD), (lost, UNMAPPED)):
        assert observed[str(target)] == signal and str(target) in text.out
    assert "resolve_memory_repository" in answer.json["next_steps"]
    review = observed.get(str(unknown))
    print("CLI", "apply" if apply else "preview", "mixed expected separate check, got", review)
    assert outcome(review) == CHECK
    assert set(observed) == {str(x) for x in (late, held, lost, unknown)}
    line, = [line for line in text.out.splitlines() if str(unknown) in line]
    assert (review[0] != OLD_KIND and review[0] in line) or (review[1] not in {s[1] for s in OLD_SIGNALS}
                                                           and review[1] in line)
    assert "확인 필요" in line
    assert "장기 대기 3건, 확인 필요 1건" in text.out
    assert "review_memory_order" in answer.json["next_steps"]


def test_chain_loss_stops_at_the_gap_and_an_explicit_first_save_has_no_past(pg, memory):
    box, env = memory
    first = save(env, "older", False)
    box.sql("UPDATE documents SET created_at=now()-interval '2 days' WHERE id=%s", first)
    middle = save(env, "missing", False)
    last = save(env, BODY, False)
    assert current(pg, last) == LATE
    box.sql("DELETE FROM documents WHERE id=%s", middle)
    assert current(pg, last) == CHECK
    box.sql("UPDATE documents SET created_at=now()-interval '2 days' WHERE id=%s", last)
    assert current(pg, last) == LATE
    box.sql("DELETE FROM documents WHERE id=%s", last)
    new = save(env, "first again", False)
    assert current(pg, new) == CLEAR
    assert box.sql("SELECT memory_predecessor FROM documents WHERE id=%s", new) == [{"memory_predecessor": []}]


@pytest.mark.parametrize("via_patch", [True, False])
def test_restoring_a_memo_is_not_a_replacement(pg, memory, via_patch):
    box, env = memory
    first = save(env, "older", False)
    box.sql("UPDATE documents SET created_at=now()-interval '2 days' WHERE id=%s", first)
    saved = save(env, BODY, False)
    assert current(pg, saved) == LATE
    pg.repo.patch_document(saved, DocumentPatchRequest(status="archived"))
    if via_patch:
        pg.repo.patch_document(saved, DocumentPatchRequest(status="active"))
    else:
        assert pg.repo.restore_archived_documents(TENANT, "main", [saved]) == [saved]
    assert current(pg, saved) == CHECK
    assert current(pg, save(env, "a later failure", False)) == CHECK
    assert current(pg, save(env, "published", True)) == CLEAR


def test_a_reference_to_another_memo_cannot_set_the_publication_boundary(pg, memory):
    box, env = memory
    other = box.memo("elsewhere", age=3 * DAY, status="archived", waits=False)
    saved = save(env, BODY, False)
    box.sql("UPDATE documents SET memory_predecessor=ARRAY[%s::uuid] WHERE id=%s", other, saved)
    assert current(pg, saved) == CHECK


def test_order_and_save_roll_back_together(pg, memory, monkeypatch):
    box, env = memory
    first = save(env, "earlier", False)
    before = box.everything()
    insert = pg.repo.insert_document
    with monkeypatch.context() as m:
        def fail(*args, **kwargs):
            insert(*args, **kwargs)
            raise RuntimeError("save aborted")

        m.setattr(pg.repo, "insert_document", fail)
        with pytest.raises(RuntimeError, match="save aborted"):
            save(env, "discarded", False)
    assert box.everything() == before
    after = save(env, BODY, False)
    assert box.sql("SELECT memory_predecessor FROM documents WHERE id=%s", after) == [{"memory_predecessor": [first]}]


@pytest.mark.parametrize("published", [True, False])
@pytest.mark.parametrize("change", ["restore", "deprecate"])
def test_recorded_parent_survives_a_sibling_or_status_change(pg, github, memory, published, change):
    box, env = memory
    first = save(env, "initial", published)
    box.sql("UPDATE documents SET created_at=created_at-interval '2 days' WHERE id=%s", first)
    expected = CLEAR if published else LATE
    assert current(pg, first) == expected
    second = save(env, "second", False)
    assert current(pg, second) == expected

    if change == "restore":
        env.svc.patch_document(second, DocumentPatchRequest(status="archived"))
        assert pg.repo.restore_archived_documents(TENANT, "main", [first]) == [first]
        assert current(pg, first) == expected
        active = save(env, "third", False)
        assert env.body() == "third"
    else:
        env.svc.patch_document(first, DocumentPatchRequest(status="deprecated"))
        active = second

    for key in {second, active}:
        assert box.sql("SELECT memory_predecessor FROM documents WHERE id=%s", key) == [{"memory_predecessor": [first]}]
    preview(env, active)
    assert len(github.commits) == int(published)
    observed = current(pg, active)
    assert pg.repo.get_document(first).status == ("archived" if change == "restore" else "deprecated")

    # Removing only the sibling or undoing the status change cannot change the answer.
    if change == "restore":
        box.sql("DELETE FROM documents WHERE id=%s", second)
    else:
        env.svc.patch_document(first, DocumentPatchRequest(status="archived"))
    assert current(pg, active) == expected
    assert observed == expected


def test_a_recent_restored_parent_does_not_reveal_its_own_predecessor(pg, memory):
    box, env = memory
    first = save(env, "recent", False)
    second = save(env, "other branch", False)
    box.sql("UPDATE documents SET created_at=created_at-interval '2 days' WHERE id=%s", second)
    pg.repo.patch_document(second, DocumentPatchRequest(status="archived"))
    assert pg.repo.restore_archived_documents(TENANT, "main", [first]) == [first]
    assert current(pg, first) == CHECK
    active = save(env, "new branch", False)
    assert current(pg, active) == CHECK
    assert box.sql("SELECT memory_predecessor FROM documents WHERE id=%s", first) == [{"memory_predecessor": [None]}]


@pytest.mark.parametrize("has_older", [False, True])
@pytest.mark.parametrize("state", ["published", "old", "recent"])
def test_legacy_restore_keeps_the_replaced_version_but_not_its_earlier_link(pg, memory, monkeypatch, has_older, state):
    box, env = memory
    older = save(env, "older", False) if has_older else None
    if older:
        box.sql("UPDATE documents SET created_at=created_at-interval '3 days' WHERE id=%s", older)
    parent = save(env, "parent", state == "published")
    if state != "recent":
        box.sql("UPDATE documents SET created_at=created_at-interval '2 days' WHERE id=%s", parent)
    sibling = save(env, "sibling", False)
    env.svc.patch_document(sibling, DocumentPatchRequest(status="archived"))

    # The old restore updated status and time without marking an interruption.
    with monkeypatch.context() as patch:
        patch.setattr(pg.repo, "restoration_sql", lambda cur, status: "")
        assert pg.repo.restore_archived_documents(TENANT, "main", [parent]) == [parent]
    active = save(env, "active", False)
    links = box.sql("SELECT id, memory_predecessor FROM documents WHERE tenant_id=%s", TENANT)
    prior = {row["id"]: row["memory_predecessor"] for row in links}
    assert prior[parent] == ([older] if older else [])
    assert prior[active] == prior[sibling] == [parent]
    # Reuse alone does not imply a deleted wait. With no older row the entire history is recent.
    expected = {"published": CLEAR, "old": LATE, "recent": CHECK if has_older else CLEAR}
    assert current(pg, active) == expected[state]
    preview(env, active)


@pytest.mark.parametrize("middle", [(), (False,), (True,), (True, True, False, True)],
                         ids=["direct", "waiting", "published", "several-publications"])
@pytest.mark.parametrize("posted_b", [False, True])
@pytest.mark.parametrize("legacy_last", [True, False])
def test_last_save_after_a_legacy_restore_can_hide_two_different_waits(
    pg, github, memory, monkeypatch, posted_b, legacy_last, middle,
):
    """Only a recorded last replacement distinguishes the two histories after the edits."""
    box, env = memory
    now = box.sql("SELECT now() t")[0]["t"]
    between = {f"P{i}": posted for i, posted in enumerate(middle)}
    initial = {"X": False, **between, "A": False, "B": posted_b}
    minutes = (2880, *range(30 + len(middle), 30, -1), 30, 25, 22, 20, 15, 10, 5)
    times = [now - timedelta(minutes=m) for m in minutes]

    def run(restore_x):
        github.files.clear()
        github.commits.clear()
        ids = {k: save(env, "shared", posted) for k, posted in initial.items()}
        box.sql("UPDATE documents SET created_at=created_at-interval '2 days' WHERE id=%s", ids["X"])

        def restore(archived, active):
            env.svc.patch_document(ids[active], DocumentPatchRequest(status="archived"))
            with monkeypatch.context() as m:
                m.setattr(pg.repo, "restoration_sql", lambda cur, status: "")
                assert pg.repo.restore_archived_documents(TENANT, "main", [ids[archived]]) == [ids[archived]]

        restore("A", "B")
        ids["C"] = save(env, "shared", True)
        if restore_x:
            restore("X", "C")
        last = ids["X" if restore_x else "C"]
        assert current(pg, last) == (LATE if restore_x else CLEAR)
        with monkeypatch.context() as m:
            if legacy_last:
                m.setattr(pg.repo, "has_memory_order", lambda cur: False)
            ids["D"] = save(env, "current", False)
        assert box.sql("SELECT a.updated_at=d.created_at AS matched FROM documents a, documents d WHERE a.id=%s AND d.id=%s",
                       last, ids["D"]) == [{"matched": True}]
        before = current(pg, ids["D"])
        for k in "XC":
            edit(env, ids[k])
        preview(env, ids["D"])
        after = current(pg, ids["D"])

        # Compare all columns after giving both runs the same IDs and clock, preserving ties.
        names = {str(v): k for k, v in ids.items()}
        docs = {names[r["doc"]["id"]]: r["doc"] for r in box.sql(
            "SELECT to_jsonb(d) AS doc FROM documents d WHERE tenant_id=%s", TENANT)}
        stamps = [docs[k]["created_at"] for k in initial] + [docs["B"]["updated_at"]]
        stamps += [docs[k]["created_at"] for k in "CD"] + [docs[k]["updated_at"] for k in "XC"]
        assert stamps == sorted(set(stamps))
        for parent, child in pairwise([*between, "A"]):
            assert docs[parent]["updated_at"] == docs[child]["created_at"]
        assert docs["A"]["updated_at"] == docs["C"]["created_at"]
        assert docs["D"]["created_at"] == docs["D"]["updated_at"]
        clock = dict(zip(stamps, times, strict=True))
        chunks = {}
        for k, key in ids.items():
            doc = docs[k]
            doc["id"] = k
            if doc["memory_predecessor"]:
                doc["memory_predecessor"] = [names[p] for p in doc["memory_predecessor"]]
            for field in ("created_at", "updated_at"):
                doc[field] = clock[doc[field]]
            box.sql("UPDATE documents SET created_at=%s,updated_at=%s WHERE id=%s", doc["created_at"], doc["updated_at"], key)
            row, = box.sql("SELECT to_jsonb(c) AS chunk FROM document_chunks c WHERE document_id=%s", key)
            chunks[k] = row["chunk"]
            chunks[k]["id"], chunks[k]["document_id"] = k + "-chunk", k
            assert len(doc) == 27 and len(chunks[k]) == 18
        assert [docs[k]["memory_predecessor"] for k in ids] == [
            [], ["X"], *([k] for k in between), ["A"], ["A"], None if legacy_last else [names[str(last)]]]
        assert len(github.commits) == 1 + int(posted_b) + sum(middle)
        assert current(pg, ids["D"]) == after
        clean(box)
        return (docs, chunks, dict(github.files), list(github.commits)), before, after

    left, right = run(False), run(True)
    if legacy_last:
        assert left[0] == right[0]
        assert left[2] == right[2] == CHECK
        assert right[1] in (LATE, CHECK)
    else:
        assert left[1:] == (CLEAR, CLEAR)
        assert right[1:] == (LATE, LATE)


@pytest.mark.parametrize("published", [False, True])
def test_an_archive_edit_cannot_hide_an_uncertain_wait_after_a_branch(pg, memory, monkeypatch, published):
    box, env = memory
    x = save(env, "older", False)
    box.sql("UPDATE documents SET created_at=created_at-interval '2 days' WHERE id=%s", x)
    a = save(env, "restored", False)
    b = save(env, "restored", published)
    env.svc.patch_document(b, DocumentPatchRequest(status="archived"))
    with monkeypatch.context() as m:
        m.setattr(pg.repo, "restoration_sql", lambda cur, status: "")
        assert pg.repo.restore_archived_documents(TENANT, "main", [a]) == [a]
    c = save(env, "branch", False)
    with monkeypatch.context() as m:
        m.setattr(pg.repo, "has_memory_order", lambda cur: False)
        d = save(env, BODY, False)
    assert current(pg, d) == CHECK
    edit(env, c)
    assert current(pg, d) == CHECK


@pytest.mark.parametrize("old_x", [False, True])
def test_a_publication_can_still_rule_out_a_hidden_wait(pg, github, memory, monkeypatch, old_x):
    box, env = memory
    save(env, "known", True)
    x = save(env, "distinct pending text", False)
    if old_x:
        box.sql("UPDATE documents SET created_at=created_at-interval '2 days' WHERE id=%s", x)
    p = save(env, "known", True)
    a = save(env, "restored", False)
    b = save(env, "sibling", False)
    env.svc.patch_document(b, DocumentPatchRequest(status="archived"))
    with monkeypatch.context() as m:
        m.setattr(pg.repo, "restoration_sql", lambda cur, status: "")
        assert pg.repo.restore_archived_documents(TENANT, "main", [a]) == [a]
    c = save(env, "known", True)
    with monkeypatch.context() as m:
        m.setattr(pg.repo, "has_memory_order", lambda cur: False)
        d = save(env, BODY, False)
    assert current(pg, d) == CLEAR
    edit(env, c)
    # X's last update still matches P replacing it. Editing X removes that evidence.
    assert box.sql("SELECT x.updated_at=p.created_at AS matched FROM documents x, documents p WHERE x.id=%s AND p.id=%s",
                   x, p) == [{"matched": True}]
    assert current(pg, d) == CLEAR
    edit(env, x)
    assert current(pg, d) == (CHECK if old_x else CLEAR)
    preview(env, d)
    assert len(github.commits) == 3
    box.sql("UPDATE documents SET created_at=created_at-interval '2 days' WHERE id=%s", d)
    assert current(pg, d) == LATE


@pytest.mark.parametrize("middle", [0, 1, 3])
@pytest.mark.parametrize("restore", ["before-or-after", "unmarked"])
@pytest.mark.parametrize("legacy_last", [False, True])
def test_reusing_a_wait_before_or_after_a_publication(pg, github, memory, monkeypatch, middle, restore, legacy_last):
    """A later restore of X is possible even if only one replacement still points at X."""
    box, env = memory

    def history(use_x):
        github.files.clear()
        github.commits.clear()
        ids = {"X": save(env, "shared", False)}
        box.sql("UPDATE documents SET created_at=created_at-interval '2 days' WHERE id=%s", ids["X"])

        def restore_x(active):
            env.svc.patch_document(ids[active], DocumentPatchRequest(status="archived"))
            with monkeypatch.context() as m:
                if restore == "unmarked":
                    m.setattr(pg.repo, "restoration_sql", lambda cur, status: "")
                assert pg.repo.restore_archived_documents(TENANT, "main", [ids["X"]]) == [ids["X"]]

        if restore == "before-or-after" and not use_x:
            restore_x("X")
        for i in range(middle):
            ids[f"P{i}"] = save(env, "shared", True)
        ids["C"] = save(env, "shared", True)
        if use_x:
            restore_x("C")
        parent = "X" if use_x else "C"
        assert current(pg, ids[parent]) == (LATE if use_x else CLEAR)
        with monkeypatch.context() as m:
            if legacy_last:
                m.setattr(pg.repo, "has_memory_order", lambda cur: False)
            ids["D"] = save(env, BODY, False)
        assert box.sql("SELECT id FROM documents WHERE tenant_id=%s AND id<>%s AND updated_at="
                       "(SELECT created_at FROM documents WHERE id=%s)", TENANT, ids["D"], ids["D"]) == [
            {"id": ids[parent]}]
        before = current(pg, ids["D"])
        for name in "CX":
            edit(env, ids[name])
        preview(env, ids["D"])
        after = current(pg, ids["D"])

        # Match every field, preserving timestamp order, ties and which side of 24 hours each falls on.
        names = {str(v): k for k, v in ids.items()}
        docs = {names[r["d"]["id"]]: r["d"] for r in box.sql(
            "SELECT to_jsonb(d) d FROM documents d WHERE tenant_id=%s", TENANT)}
        stamps = sorted({row[field] for row in docs.values() for field in ("created_at", "updated_at")})
        assert stamps[0] == docs["X"]["created_at"] < stamps[1]
        chunks = {}
        for name, doc in docs.items():
            doc["id"] = name
            for field in ("created_at", "updated_at"):
                doc[field] = stamps.index(doc[field])
            if doc["memory_predecessor"]:
                doc["memory_predecessor"] = [names.get(key, key) for key in doc["memory_predecessor"]]
            row, = box.sql("SELECT to_jsonb(c) c FROM document_chunks c WHERE document_id=%s", ids[name])
            chunks[name] = row["c"]
            chunks[name]["id"], chunks[name]["document_id"] = name + "-chunk", name
        assert docs["X"]["memory_predecessor"] == ([None] if restore == "before-or-after" else [])
        assert docs["D"]["memory_predecessor"] == (None if legacy_last else [parent])
        if not legacy_last:
            del docs["D"]["memory_predecessor"]  # The only distinguishing field, checked above.
        assert len(github.commits) == middle + 1
        clean(box)
        return (docs, chunks, dict(github.files), list(github.commits)), before, after

    left, right = history(False), history(True)
    assert left[0] == right[0]
    assert (left[2], right[2]) == ((CHECK, CHECK) if legacy_last else (CLEAR, LATE))
    assert (left[1], right[1]) == (CLEAR, LATE)


@pytest.mark.parametrize("missing", [False, True])
def test_recent_reuse_and_a_missing_reference_have_different_evidence(pg, memory, monkeypatch, missing):
    box, env = memory
    first = save(env, "recent", False)
    sibling = save(env, "another save", False)
    env.svc.patch_document(sibling, DocumentPatchRequest(status="archived"))
    with monkeypatch.context() as m:
        m.setattr(pg.repo, "restoration_sql", lambda cur, status: "")
        assert pg.repo.restore_archived_documents(TENANT, "main", [first]) == [first]
    active = save(env, BODY, False)
    if missing:
        box.sql("DELETE FROM documents WHERE tenant_id=%s AND id=%s AND status='archived'", TENANT, first)
    assert box.sql("SELECT memory_predecessor FROM documents WHERE id=%s", active) == [{"memory_predecessor": [first]}]
    assert current(pg, active) == (CHECK if missing else CLEAR)


@pytest.mark.parametrize("reactivated", [True, False])
def test_one_remaining_archive_timestamp_can_rule_out_the_other_order(pg, memory, monkeypatch, reactivated):
    box, env = memory
    x = save(env, "shared", False)
    box.sql("UPDATE documents SET created_at=created_at-interval '2 days' WHERE id=%s", x)
    p = save(env, "shared", True)
    c = save(env, "shared", True)
    if reactivated:
        env.svc.patch_document(c, DocumentPatchRequest(status="archived"))
        assert pg.repo.restore_archived_documents(TENANT, "main", [x]) == [x]
    with monkeypatch.context() as m:
        m.setattr(pg.repo, "has_memory_order", lambda cur: False)
        d = save(env, BODY, False)
    edit(env, c)
    assert box.sql("SELECT id FROM documents WHERE created_at=(SELECT updated_at FROM documents WHERE id=%s)"
                   " AND tenant_id=%s", x, TENANT) == [{"id": d if reactivated else p}]
    assert current(pg, d) == (LATE if reactivated else CLEAR)
