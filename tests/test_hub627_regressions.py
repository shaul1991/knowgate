"""HUB-627 regression contracts on a disposable PG16 cluster (KNOWGATE_LIVE_PG_ADMIN_URL)."""

from concurrent.futures import ThreadPoolExecutor
from time import monotonic, sleep

import psycopg
import pytest
from test_hub627_improve_live_wiring import MODE, PLANS, box, live  # noqa: F401 - fixtures
from test_wave54c_improve_loop import pg, tenant  # noqa: F401 - fixtures
from test_wave55b_improvement_inbox import inbox

from knowgate.improve.types import Actor, CandidateStatus, ImprovementMode


def _state(client, world):
    response = client.send("GET", MODE)
    if response.status_code in (404, 405):
        # R0 only has POST. Exercise its real writes before checking the version contract.
        return world.store.get_control_state(world.tenant)
    assert response.status_code == 200
    return response.json()


def _race(world, clients, requests):
    """Release the tenant write lock only once both HTTP requests are waiting for it in PostgreSQL."""
    with ThreadPoolExecutor(max_workers=2) as pool:
        with world.store._tx(world.tenant) as blocker:
            jobs = [pool.submit(client.send, "POST", MODE, request) for client, request in zip(clients, requests, strict=True)]
            deadline = monotonic() + 15
            while True:
                waiting = blocker.execute(
                    """SELECT count(*) AS n FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
                       AND pg_backend_pid() = ANY(pg_blocking_pids(pid))"""
                ).fetchone()["n"]
                if waiting == 2:
                    break
                for job in jobs:
                    if job.done():
                        pytest.fail(f"HTTP {job.result().status_code} returned before the lock was released")
                assert monotonic() < deadline, f"only {waiting} requests waited for the tenant lock"
                sleep(0.01)
        return [job.result(timeout=15) for job in jobs]


@pytest.mark.parametrize(("target", "has_row"), [
    pytest.param("observe", False, id="normal_transition"),
    pytest.param("off", False, id="initial_off"),
    pytest.param("off", True, id="existing_off"),
])
def test_one_switch_per_observed_version(live, box, target, has_row):  # noqa: F811
    if has_row:
        live.store.set_mode(live.tenant, ImprovementMode.OFF, actor=Actor.OWNER, reason="maintenance")
    before = _state(box, live)
    assert before["mode"] == "off"
    history = live.history()
    change = {"target_mode": target, "expected_current_mode": before["mode"]}
    if "state_version" in before:
        change["expected_state_version"] = before["state_version"]
    requests = [dict(change, reason=reason) for reason in ("first owner request", "second owner request")]
    other = inbox(live.dsn, live.tenant, improvement_mode="propose", applier=None)
    try:
        responses = _race(live, [box, other], requests)
    finally:
        other.app.state.repo.close()

    codes = [response.status_code for response in responses]
    events = live.history()[len(history):]
    assert (sorted(codes), len(events)) == ([200, 409], 1)
    winner = codes.index(200)
    assert events[0][:3] == ("mode:off", f"mode:{target}", "owner")
    assert events[0][3][0] == requests[winner]["reason"]
    after = _state(box, live)
    assert after["mode"] == target
    if target == "off":
        assert after["halted_reason"] == responses[winner].json()["halted_reason"]
        assert after["halted_reason"] and after["halted_reason"] != before["halted_reason"]
    if target == "off" or "state_version" in before:
        assert before.get("state_version") is not None and after.get("state_version") is not None
        assert before["state_version"] != after["state_version"]


@pytest.mark.parametrize("repeat_off", [False, True], ids=["normal_rollback", "same_reason"])
def test_rollback_only_releases_its_own_halt(tenant, monkeypatch, repeat_off):  # noqa: F811
    candidate, version = tenant.applied()
    store = tenant.store
    halt = store._halt_for_rollback
    states = []

    def after_halt(*args):
        before = halt(*args)  # The first transaction has committed. The second has not begun.
        stopped = store.get_control_state(tenant.id)
        assert stopped["mode"] == "off" and stopped["halted_reason"]
        if repeat_off:
            store.set_mode(tenant.id, ImprovementMode.OFF, actor=Actor.OWNER, reason=stopped["halted_reason"])
            states.extend((stopped, store.get_control_state(tenant.id)))
        return before

    monkeypatch.setattr(store, "_halt_for_rollback", after_halt)
    assert tenant.roll_back(candidate, version).to_status is CandidateStatus.ROLLED_BACK
    assert not tenant.rule().enabled
    current = store.get_control_state(tenant.id)
    if not repeat_off:
        assert (current["mode"], current["halted_reason"]) == ("propose", None)
        return
    original, replacement = states
    assert current["mode"] == "off"
    assert current == replacement
    key = "halt_id" if "halt_id" in replacement else "halted_reason"
    assert replacement[key] and replacement[key] != original[key]


@pytest.mark.parametrize(("previous", "following"), [
    (None, "mode:observe"), ("mode:undefined", "mode:observe"),
    ("mode:off", None), ("mode:off", "mode:undefined"),
])
def test_mode_events_need_two_known_modes(pg, previous, following):  # noqa: F811
    insert = """INSERT INTO public.improvement_events
                    (tenant_id, from_status, to_status, actor, occurred_at, policy_version, reasons)
                VALUES ('mode-test', %s, %s, 'owner', now(), 'v', '{canary}')"""
    with psycopg.connect(pg.dsn) as app, app.transaction(force_rollback=True):
        app.execute("SELECT set_config('app.tenant_id', 'mode-test', true)")
        app.execute(insert, ("mode:off", "mode:observe"))
        with pytest.raises((psycopg.errors.CheckViolation, psycopg.errors.NotNullViolation)):
            app.execute(insert, (previous, following))


@pytest.mark.parametrize("where", ["clean", "goal", "late_goal", "ticket_label"])
def test_plan_storage_checks_the_whole_record(live, where):  # noqa: F811
    live.store.set_mode(live.tenant, ImprovementMode.OBSERVE, actor=Actor.OWNER)
    marker = "password=" + "synthetic-only"
    goal = "review the parser " * 160  # Longer than one 2048-character scan.
    labels = ["area:personal", "review"]
    if where == "goal":
        goal = marker
    elif where == "late_goal":
        goal += marker
    elif where == "ticket_label":
        labels.append(marker)
    live.ran(goal, labels=labels, kind="verified")
    count = live.value(f"SELECT count(*) FROM {PLANS} WHERE tenant_id = %s")
    assert count == (1 if where == "clean" else 0)
