"""The project log in PostgreSQL: migration 053, tenant isolation, recording and reading."""
# ruff: noqa: F811 - the parameter pg is the imported fixture

from __future__ import annotations

import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import hub_pg
import psycopg
import pytest
from cycle_pg import apply_migrations
from healing_pg import pg  # noqa: F401 - fixture
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.status.project_log import ProjectLog

MIGRATION = "053_project_log.sql"
PULL = "https://github.com/example/demo/pull/"


def _log(pg: SimpleNamespace, tenant: str | None = None) -> ProjectLog:
    return ProjectLog(repo=pg.repo, tenant=tenant or f"t-{uuid4().hex[:8]}", owner="owner@example.com",
                      projects={"demo": "Demo", "other": "Other"})


def _at(hour: int, minute: int = 0) -> str:
    return f"2026-01-02T{hour:02}:{minute:02}:00+09:00"


def _request(number: int, **changes: Any) -> dict[str, Any]:
    return {"kind": "owner_request", "source": f"orca:item@{number}", "said_at": _at(9), "text": f"요구 {number}",
            "origin": "said"} | changes


def _decision(number: int, **changes: Any) -> dict[str, Any]:
    return {"kind": "ai_decision", "source": f"{PULL}{number}", "said_at": _at(9), "text": f"결정 {number}"} | changes


def _update(number: int, about: int, sets: str, **changes: Any) -> dict[str, Any]:
    return {"kind": "update", "source": f"{PULL}{number}", "said_at": _at(10), "about": about, "sets": sets} | changes


def _send(log: ProjectLog, *entries: dict[str, Any], **top: Any) -> dict[str, Any]:
    return log.record({"project": "demo", "agent": "maker", "device": "laptop", "entries": list(entries)} | top)


def _ids(log: ProjectLog, *entries: dict[str, Any], **top: Any) -> list[int]:
    answer = _send(log, *entries, **top)
    assert {entry["result"] for entry in answer["entries"]} == {"saved"} and answer["grants_authority"] is False
    return [entry["id"] for entry in answer["entries"]]


def _page(log: ProjectLog, kind: str = "owner_request", project: str = "demo", **filters: Any) -> dict[str, Any]:
    return log.page(project, kind, **({"state": None, "before": None, "q": None} | filters))


def _states(log: ProjectLog, kind: str = "owner_request") -> dict[int, str]:
    return {entry["id"]: entry["state"] for entry in _page(log, kind)["entries"]}


def _count(pg: SimpleNamespace, log: ProjectLog) -> int:
    return pg.admin.execute("SELECT count(*) AS n FROM public.project_log WHERE tenant_id = %s", (log.tenant,)).fetchone()["n"]


# --- The table ---


def test_applying_it_again_changes_nothing(pg: SimpleNamespace) -> None:
    def table() -> list[Any]:
        return pg.admin.execute(
            """SELECT c.oid, relname, relacl::text, relrowsecurity, relforcerowsecurity,
                   ARRAY(SELECT conname || pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = c.oid ORDER BY 1) AS checks,
                   ARRAY(SELECT polname || polcmd::text || polroles::text || pg_get_expr(coalesce(polqual, polwithcheck), polrelid)
                         FROM pg_policy WHERE polrelid = c.oid ORDER BY 1) AS policies
               FROM pg_class c WHERE relname LIKE 'project_log%' ORDER BY relname""").fetchall()

    log = _log(pg)
    _ids(log, _request(1))
    before, page = table(), _page(log)
    apply_migrations(pg.admin_dsn, pg.dsn, MIGRATION, MIGRATION)
    assert table() == before and _page(log) == page
    main = next(row for row in before if row["relname"] == "project_log")
    assert main["relrowsecurity"] and main["relforcerowsecurity"] and len(main["policies"]) == 2
    privileges = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
    assert [name for name in privileges if pg.admin.execute(
        "SELECT has_table_privilege('knowgate_app', 'public.project_log', %s) AS held", (name,)).fetchone()["held"]] == ["SELECT", "INSERT"]


def test_053_takes_back_the_default_privileges_of_api_roles_and_public(pg: SimpleNamespace) -> None:
    """Supabase grants every new table and sequence to its API roles. Only 001 is applied before."""
    admin_url, roles = os.environ[hub_pg.ADMIN_ENV], ("anon", "authenticated", "service_role")
    made = [role for role in roles if not pg.admin.execute("SELECT FROM pg_roles WHERE rolname = %s", (role,)).fetchall()]
    try:
        for role in made:
            pg.admin.execute(sql.SQL("CREATE ROLE {}").format(sql.Identifier(role)))
        with hub_pg.provisioned_dsn(admin_url) as dsn, psycopg.connect(
                make_conninfo(admin_url, dbname=conninfo_to_dict(dsn)["dbname"]), autocommit=True) as admin:
            admin.execute(f"""ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO PUBLIC, knowgate_app, {", ".join(roles)};
                              ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO {", ".join(roles)}""")
            apply_migrations(admin_url, dsn, MIGRATION)
            assert admin.execute(
                """SELECT relname, grantee::regrole::text, string_agg(privilege_type, ', ' ORDER BY privilege_type)
                   FROM pg_class, aclexplode(relacl) WHERE relname IN ('project_log', 'project_log_id_seq') AND grantee <> relowner
                   GROUP BY 1, 2""").fetchall() == [("project_log", "knowgate_app", "INSERT, SELECT")]
    finally:
        for role in made:
            pg.admin.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))


def test_the_app_role_reads_and_adds_only_rows_of_its_tenant(pg: SimpleNamespace) -> None:
    mine, theirs = _log(pg), _log(pg)
    for log in (mine, theirs):
        _ids(log, _request(1))
    insert = """INSERT INTO public.project_log (tenant_id, project, kind, source, item, said_at, text, origin, agent, device)
                VALUES (%s, 'demo', 'owner_request', %s, 1, now(), 'x', 'said', 'a', 'd')"""
    with psycopg.connect(pg.dsn, autocommit=True) as app:
        assert app.execute("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user").fetchone() == (False,)
        for tenant in (None, ""):  # never set, and set to an empty string
            if tenant is not None:
                app.execute("SELECT set_config('app.tenant_id', %s, false)", (tenant,))
            assert app.execute("SELECT * FROM public.project_log").fetchall() == []
            for target in (mine.tenant, ""):
                with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
                    app.execute(insert, (target, "orca:x@1"))
        app.execute("SELECT set_config('app.tenant_id', %s, false)", (mine.tenant,))
        assert app.execute("SELECT DISTINCT tenant_id FROM public.project_log").fetchall() == [(mine.tenant,)]
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
            app.execute(insert, (theirs.tenant, "orca:x@1"))
        app.execute(insert, (mine.tenant, "orca:x@1"))
        for statement in ("UPDATE public.project_log SET text = 'y'", "DELETE FROM public.project_log", "TRUNCATE public.project_log"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege, match="permission denied"):
                app.execute(statement)
    assert _count(pg, mine) == 2 and _count(pg, theirs) == 1


def test_the_table_itself_refuses_a_link_out_of_the_project_and_states_without_the_owner(pg: SimpleNamespace) -> None:
    log, foreign = _log(pg), _log(pg)
    (own,), (other,), (theirs,) = _ids(log, _request(1)), _ids(log, _request(2), project="other"), _ids(foreign, _request(3))
    insert = """INSERT INTO public.project_log (tenant_id, project, kind, source, item, said_at, text, origin, about, sets, agent, device)
                VALUES (%s, 'demo', %s, 'orca:x@9', 1, now(), 'x', %s, %s, %s, 'a', 'd')"""
    for error, values in [
        (psycopg.errors.ForeignKeyViolation, ("update", None, other, "done")),
        (psycopg.errors.ForeignKeyViolation, ("update", None, theirs, "done")),
        (psycopg.errors.CheckViolation, ("update", None, 2**62, "done")),
        (psycopg.errors.CheckViolation, ("update", None, own, "deferred")),
        (psycopg.errors.CheckViolation, ("update", None, None, None)),
        (psycopg.errors.CheckViolation, ("owner_request", "said", own, "done")),
        (psycopg.errors.CheckViolation, ("owner_request", None, None, None)),
        (psycopg.errors.CheckViolation, ("ai_decision", "said", None, None)),
    ]:
        with pytest.raises(error):
            pg.admin.execute(insert, (log.tenant, *values))


# --- Recording ---


def test_the_same_batch_again_saves_nothing_and_returns_the_ids(pg: SimpleNamespace) -> None:
    log = _log(pg)
    (request,) = _ids(log, _request(1))
    batch = [_decision(1, title="제목", reason=" ", revert="되돌리는 법"), _decision(1, item=2), _update(1, request, "done")]
    ids = _ids(log, *batch)
    again = _send(log, *batch, agent="another bot", device="desktop")
    assert again == {"entries": [{"id": number, "result": "already"} for number in ids], "grants_authority": False}
    assert _count(pg, log) == 4


def test_the_same_place_with_another_text_keeps_the_first_and_saves_the_rest(pg: SimpleNamespace) -> None:
    log = _log(pg)
    _ids(log, _decision(1))
    answer = _send(log, _decision(1, text="다른 글"), _decision(2))
    assert [entry["result"] for entry in answer["entries"]] == ["different", "saved"] and "item" in answer["next_step"]
    assert {entry["text"] for entry in _page(log, "ai_decision")["entries"]} == {"결정 1", "결정 2"}


def test_one_field_is_enough_to_be_different(pg: SimpleNamespace) -> None:
    log = _log(pg)
    first, second = _ids(log, _request(1), _request(2))
    decision, request, update = _decision(1), _request(3), _update(1, first, "done")
    ids = _ids(log, decision, request, update)
    for place, sent, change in [
        *((0, decision, change) for change in (
            {"text": "다른 글"}, {"said_at": _at(8)}, {"title": "제목"}, {"reason": "이유"}, {"rejected": "버린 안"}, {"revert": "되돌리기"})),
        (1, request, {"origin": "summary"}), (2, update, {"about": second}), (2, update, {"sets": "active"}),
    ]:
        assert _send(log, sent | change)["entries"] == [{"id": ids[place], "result": "different"}], change


def test_the_answer_to_different_tells_how_to_correct_it(pg: SimpleNamespace) -> None:
    log = _log(pg)
    (request,) = _ids(log, _request(1))
    decision, _ = _ids(log, _decision(1), _update(1, request, "done"))
    advice = _send(log, _decision(1, said_at=_at(8)))["next_step"]
    for part in ("the text, the time or another field", "keep the returned id", "another item, about=the returned id and sets=replaced",
                 "another update with another item, the same about and a said_at that is not earlier"):
        assert part in advice
    _ids(log, _decision(1, item=2, text="고친 결정", about=decision, sets="replaced"), _update(1, request, "active", item=2))
    assert _states(log, "ai_decision")[decision] == "replaced" and _states(log) == {request: "active"}


def test_a_batch_that_waited_for_the_same_one_is_answered_with_already(pg: SimpleNamespace) -> None:
    log = _log(pg)
    with psycopg.connect(pg.admin_dsn) as other, ThreadPoolExecutor(1) as pool:
        number = other.execute(
            """INSERT INTO public.project_log (tenant_id, project, kind, source, item, said_at, text, origin, agent, device)
               VALUES (%s, 'demo', 'owner_request', 'orca:item@1', 1, %s, '요구 1', 'said', 'a', 'd') RETURNING id""",
            (log.tenant, _at(9))).fetchone()[0]
        answer, until = pool.submit(_send, log, _request(1)), time.monotonic() + 4  # less than the time limit of the statement
        while not pg.admin.execute("SELECT FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'").fetchall():
            assert not answer.done() and time.monotonic() < until, "the second one never waited"
            time.sleep(0.02)
        other.commit()
        assert answer.result(timeout=10)["entries"] == [{"id": number, "result": "already"}]


def test_sent_at_the_same_time_it_is_saved_once(pg: SimpleNamespace) -> None:
    log, start = _log(pg), threading.Barrier(4)

    def send(_: int) -> list[dict[str, Any]]:
        start.wait(timeout=20)
        return _send(log, _request(1), _decision(1))["entries"]

    with ThreadPoolExecutor(4) as pool:
        answers = list(pool.map(send, range(4)))
    assert _count(pg, log) == 2
    for place in zip(*answers, strict=True):
        assert len({entry["id"] for entry in place}) == 1
        assert sorted(entry["result"] for entry in place) == ["already"] * 3 + ["saved"]


def test_one_refused_entry_saves_nothing(pg: SimpleNamespace) -> None:
    log, foreign = _log(pg), _log(pg)
    request, decision = _ids(log, _request(1), _decision(1))
    (done,), (other,) = _ids(log, _update(1, request, "done")), _ids(log, _request(2), project="other")
    (theirs,) = _ids(foreign, _request(3))
    before, said = _count(pg, log), set()
    for entry in [
        _update(9, 2**62, "done"), _update(9, other, "done"), _update(9, theirs, "done"), _update(9, done, "active"),
        _update(9, decision, "done"), _update(9, request, "reverted"), _update(9, request, "replaced", text="x"),
        _update(9, request, "deferred"), _decision(9, about=request, sets="replaced"),
    ]:
        for place, batch in enumerate([[entry], [_decision(8), entry]]):
            with pytest.raises(ValueError, match=rf"^Nothing was saved\. entries\.{place}\.about") as refused:
                _send(log, *batch)
            said.add(str(refused.value).replace(f"entries.{place}.", ""))
    assert len(said) == 1, "a missing id and a change that is not allowed read the same"
    with pytest.raises(ValueError, match=r"^Nothing was saved\. .*demo, other") as refused:
        _send(log, _decision(8), project="unlisted")
    assert "unlisted" not in str(refused.value)
    assert _count(pg, log) == before


def test_a_failure_of_the_database_in_the_middle_saves_nothing(pg: SimpleNamespace) -> None:
    log = _log(pg)
    pg.admin.execute("ALTER TABLE public.project_log ADD CONSTRAINT boom CHECK (source <> 'orca:item@666')")
    try:
        with pytest.raises(psycopg.errors.CheckViolation):
            _send(log, _request(1), _request(666))
    finally:
        pg.admin.execute("ALTER TABLE public.project_log DROP CONSTRAINT boom")
    assert _count(pg, log) == 0


def test_the_time_limit_and_the_tenant_do_not_stay_on_the_connection(pg: SimpleNamespace) -> None:
    now = "SELECT current_setting('app.tenant_id', true) AS tenant, current_setting('statement_timeout') AS time_limit"
    with PostgresKnowledgeRepository(pg.dsn, pool_max_size=1) as repo:  # so that the next user gets the same connection
        log = ProjectLog(repo=repo, tenant="t-1", owner="owner@example.com", projects={"demo": "Demo"})
        with log._cursor() as cur:
            assert cur.execute(now).fetchone() == {"tenant": "t-1", "time_limit": "5s"}
        with repo._connect() as conn:
            left = conn.execute(now).fetchone()
    assert not left["tenant"] and left["time_limit"] == "0"


# --- The state of an entry ---


def test_the_latest_change_decides_and_not_the_last_one_sent(pg: SimpleNamespace) -> None:
    log = _log(pg)
    (request,) = _ids(log, _request(1))
    assert _states(log) == {request: "active"}
    withdrawn = _update(1, request, "reverted", said_at=_at(11), origin="said", text="되돌려 줘")
    late = _update(2, request, "done", said_at=_at(10))
    (change,) = _ids(log, withdrawn)
    _ids(log, late)
    (entry,) = _page(log)["entries"]
    assert entry["state"] == "reverted" and entry["change"]["id"] == change
    assert [_send(log, old)["entries"][0]["result"] for old in (withdrawn, late)] == ["already"] * 2
    _ids(log, _update(3, request, "active", said_at=_at(11)))
    assert _states(log) == {request: "active"}, "at the same time the one sent later decides"
    _ids(log, _update(4, request, "done", said_at="2026-01-02T02:00:01Z"))
    assert _states(log) == {request: "done"}, "times are compared across offsets"


def test_one_new_request_replaces_two_decisions(pg: SimpleNamespace) -> None:
    log = _log(pg)
    first, second = _ids(log, _decision(1), _decision(2))
    new, _ = _ids(log, _request(5, origin="chose", about=first, sets="replaced"),
                  _update(5, second, "replaced", source="orca:item@5", origin="chose", text="새 요구로 바뀜"))
    assert _states(log, "ai_decision") == {first: "replaced", second: "replaced"} and _states(log) == {new: "active"}


# --- Reading ---


def test_an_entry_is_answered_with_its_last_change(pg: SimpleNamespace) -> None:
    log = _log(pg)
    (request,) = _ids(log, _request(1, text="첫 줄\n둘째 줄 "))
    (change,) = _ids(log, _update(1, request, "done"), agent="other bot")
    page = _page(log)
    (entry,) = page.pop("entries")
    assert page == {"version": 1, "next_before": None,
                    "counts": {"active": 0, "done": 1, "deferred": 0, "reverted": 0, "replaced": 0}}
    for shown in (entry, entry["change"]):
        assert len(shown["recorded_at"]) == 20 and shown.pop("recorded_at").endswith("Z")
    assert entry == {
        "id": request, "state": "done", "said_at": "2026-01-02T00:00:00Z", "text": "첫 줄\n둘째 줄 ", "origin": "said",
        "title": None, "reason": None, "rejected": None, "revert": None, "source": "orca:item@1", "agent": "maker", "device": "laptop",
        "change": {"id": change, "kind": "update", "sets": "done", "origin": None, "text": None, "source": PULL + "1",
                   "said_at": "2026-01-02T01:00:00Z", "agent": "other bot", "device": "laptop"}}
    assert _page(log, project="other")["entries"] == _page(log, "ai_decision")["entries"] == _page(_log(pg))["entries"] == []


def test_the_cursor_reaches_every_entry_once(pg: SimpleNamespace) -> None:
    log = _log(pg)
    for start in range(0, 120, 20):  # every time is shared by 30 entries, and the order of sending is not the order of time
        _ids(log, *(_request(n, said_at=_at(9, n % 4)) for n in range(start, start + 20)))
    seen, before, sizes = [], None, []
    while True:
        page = _page(log, before=before)
        seen += [(entry["said_at"], entry["id"]) for entry in page["entries"]]
        sizes.append(len(page["entries"]))
        assert page["counts"]["active"] == 120
        before = page["next_before"]
        if before is None:
            break
        assert before == seen[-1][1]
    assert sizes == [50, 50, 20] and len(set(seen)) == 120 and seen == sorted(seen, reverse=True)
    _ids(log, *(_update(n, seen[n][1], "done") for n in range(20)))
    _ids(log, *(_update(n, seen[n][1], "done") for n in range(20, 40)))
    _ids(log, *(_update(n, seen[n][1], "done") for n in range(40, 50)))
    page = _page(log, state="done")
    assert len(page["entries"]) == 50 and page["next_before"] is None, "exactly one full page has no next one"
    assert page["counts"]["done"] == 50 and page["counts"]["active"] == 70


def test_search_is_plain_text_without_case_and_leaves_the_counts(pg: SimpleNamespace) -> None:
    log = _log(pg)
    texts = ["Start 화면", "할인 50% 적용", "a_b 값", "역슬래시 \\ 값", "끝"]
    ids = _ids(log, *(_decision(n, text=text) for n, text in enumerate(texts)))
    (last,) = _ids(log, _decision(77, text="다른 것", title="제목 찾기", reason="이유 찾기", rejected="버린 안", revert="되돌리기"))

    def found(q: str) -> list[int]:
        page = _page(log, "ai_decision", q=q)
        assert page["counts"]["active"] == 6
        return sorted(entry["id"] for entry in page["entries"])

    assert found("sTART") == found("  start  ") == [ids[0]] and found("%") == [ids[1]] and found("_") == [ids[2]]
    assert found("\\") == [ids[3]] and found("없는 말") == [] and found("  ") == sorted([*ids, last])
    for q in ("제목 찾기", "이유 찾기", "버린 안", "되돌리기", "PULL/77"):
        assert found(q) == [last], q


def test_wrong_filters_are_refused_before_the_database(pg: SimpleNamespace) -> None:
    log = _log(pg)
    for filters in ({"state": "open"}, {"before": 0}, {"before": 2**63}, {"q": "x" * 101}, {"q": "a\x00b"}):
        with pytest.raises(ValueError):
            _page(log, **filters)
    for project, kind in (("unlisted", "owner_request"), ("demo", "update")):
        with pytest.raises(LookupError):
            _page(log, kind, project)


def test_an_absurd_time_does_not_break_the_page(pg: SimpleNamespace) -> None:
    """Year 1 in this offset is before year 1 in UTC, which Python cannot hold. One such entry must not hide the others."""
    log, old = _log(pg), "0001-01-01T00:00:00+09:00"
    batch = [_request(1, said_at=old), _request(2)]
    request, _ = _ids(log, *batch)
    assert [entry["result"] for entry in _send(log, *batch)["entries"]] == ["already"] * 2
    _ids(log, _update(1, request, "done", said_at=old))
    assert len(_page(log)["entries"]) == 2
