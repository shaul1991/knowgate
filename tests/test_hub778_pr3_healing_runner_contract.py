"""HUB-778 PR 3 failing contract tests, part 2: one run of the healing loop, `knowgate.healing.runner`.

Written before the implementation. What they freeze:

    HealingRunner(ledger, probes, executors, *, withheld={action: reason_code}).run_once(tenant_id, *, mode, apply)

1. Order: lock, probes and breakers, plan, then for each target `started` (committed), execute, verify, end event.
2. The ledger needs three methods beyond the core port, which stays as it is: `database_time()`, `holds_run_lock(tenant_id)`
   and `chronic_actions(tenant_id)`. The plan uses the time of the database.
3. A plan is checked before anything is done. If one decision is not allowed or contradicts what was found, none is.
4. A run that loses its lock stops, and does not record a success.
5. Exit code: 0 nothing to see, 1 a person has to look, 2 the run could not do or see everything. 2 wins.
6. The report holds fixed codes and ids, never the message of an exception.

Everything here is in memory. The PostgreSQL side is in the two other files of this PR.
"""

from __future__ import annotations

import ast
import importlib
import json
import sys
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import psycopg
import pytest

from knowgate.domain import healing as h
from knowgate.domain import healing_policy as policy

RUNNER_PATH = Path(__file__).resolve().parents[1] / "src" / "knowgate" / "healing" / "runner.py"
CLOCK = datetime(2001, 2, 3, 12, tzinfo=UTC)  # of the database; far from the clock of this machine
MINUTE, HOUR, DAY = timedelta(minutes=1), timedelta(hours=1), timedelta(days=1)
QUARANTINE = h.HealingActionKind.QUARANTINE_STALE_RESERVATION
BACKFILL = h.HealingActionKind.BACKFILL_LEDGER_DOCUMENTS
K = h.AnomalyKind
STALE, UNSETTLED, UNRECORDED = K.BUDGET_PENDING_STALE, K.BUDGET_UNSETTLED, K.LEDGER_DOCUMENT_UNRECORDED
OBSERVE, HEAL, OFF = h.HealingMode.OBSERVE, h.HealingMode.HEAL, h.HealingMode.OFF
CANARY = "canary-of-an-exception"
RUN_KEYS = {"run_id", "tenant_id", "mode", "apply", "evaluated_at", "status", "exit_code", "errors", "probes", "items",
            "chronic_actions"}
ITEM_KEYS = {"kind", "target_key", "detail_code", "count", "verdict", "action", "status", "reason_code", "verified"}


def _boom(*_: Any) -> Any:
    raise psycopg.OperationalError(f"connection to {CANARY} failed")


def _anomaly(target: str = "res-1", kind: K = STALE) -> h.Anomaly:
    return h.Anomaly(kind=kind, target_key=target, detail_code="some_detail", observed_at=CLOCK)


class World:
    """The ledger, the probes and the executors of one tenant, and the order in which they were used."""

    def __init__(self, *anomalies: h.Anomaly) -> None:
        self.log: list[str] = []
        self.clock = CLOCK
        self.events: list[h.HealingEvent] = []
        self.found, self.truncated = list(anomalies), False
        self.locked, self.lost = True, False
        self.broken: set[str] = set()  # names of ledger methods, or "append:<event kind>"
        self.on: dict[str, Callable[[str], Any]] = {}  # "probe", "execute", "verify": what happens there
        self.extra_probes: list[Any] = []

    def _use(self, name: str) -> None:
        self.log.append(name)
        if name in self.broken:
            _boom()

    # the ledger

    @contextmanager
    def run_lock(self, tenant_id: str) -> Iterator[bool]:
        self._use("lock")
        try:
            yield self.locked
        finally:
            self.log.append("unlock")
        if self.lost or "unlock" in self.broken:  # psycopg commits the transaction of the lock on a dead connection
            _boom()

    def breakers(self, tenant_id: str) -> Mapping[tuple[h.HealingActionKind, str], h.CircuitBreakerState]:
        self._use("breakers")
        return policy.compute_circuit_breaker_states(self.events, now=self.clock)

    def append(self, event: h.HealingEvent) -> None:
        self._use(f"append:{event.event_kind}")
        self.events.append(event.model_copy(update={"occurred_at": self.clock}))

    def database_time(self) -> datetime:
        self._use("time")
        return self.clock

    def holds_run_lock(self, tenant_id: str) -> bool:
        return self.locked and not self.lost

    def chronic_actions(self, tenant_id: str) -> frozenset[h.HealingActionKind]:
        self._use("chronic")
        return policy.detect_chronic_recurrence(self.events, now=self.clock)

    # what the run is given

    def probe(self, name: str = "budget") -> Any:
        world = self

        class Probe:
            def probe(self, tenant_id: str) -> h.HealthProbeResult:
                world._use("probe")
                world.on.get("probe", lambda _: None)(tenant_id)
                status = h.ProbeStatus.ANOMALOUS if world.found else h.ProbeStatus.OK
                return h.HealthProbeResult(
                    probe=name, status=status, anomalies=tuple(world.found), truncated=world.truncated)

        Probe.name = name
        return Probe()

    def executor(self, action: h.HealingActionKind) -> Any:
        world = self

        class Executor:
            def execute(self, tenant_id: str, target_key: str) -> None:
                world._use(f"execute:{target_key}")
                world.on.get("execute", lambda _: None)(target_key)

            def verify(self, tenant_id: str, target_key: str) -> bool:
                world._use(f"verify:{target_key}")
                return world.on.get("verify", lambda _: True)(target_key)

        Executor.action = action
        return Executor()

    def run(self, mode: h.HealingMode = HEAL, *, apply: bool = True, **options: Any) -> dict[str, Any]:
        """The report as JSON. Its shape and its hygiene are checked every time."""
        runner = importlib.import_module("knowgate.healing.runner").HealingRunner(
            self, [self.probe(), *self.extra_probes], [self.executor(QUARANTINE), self.executor(BACKFILL)], **options)
        self.log.clear()
        found = runner.run_once("tenant", mode=mode, apply=apply)
        report = json.loads(json.dumps(found.model_dump(mode="json")))
        assert set(report) == RUN_KEYS and all(set(item) == ITEM_KEYS for item in report["items"])
        assert (report["exit_code"], report["tenant_id"], report["mode"], report["apply"]) == (
            found.exit_code, "tenant", mode.value, apply)
        assert report["status"] == ("disabled" if mode is OFF else ("ok", "attention", "error")[report["exit_code"]])
        assert bool(report["errors"]) == (report["exit_code"] == 2)
        assert CANARY not in json.dumps(report) + repr(found)
        return report

    def used(self, prefix: str) -> list[str]:
        return [name for name in self.log if name.startswith(prefix)]

    def kinds(self) -> list[str]:
        return [event.event_kind.value for event in self.events]


def _items(report: dict[str, Any], *names: str) -> list[Any]:
    found = [tuple(item[name] for name in names) for item in report["items"]]
    return [value[0] for value in found] if len(names) == 1 else found


@pytest.fixture(autouse=True)
def _nothing_leaks(caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]) -> Iterator[None]:
    yield
    out = capsys.readouterr()
    assert CANARY not in caplog.text + out.out + out.err


# --- 1. Modes and order ----------------------------------------------------------------------------------------------


def test_the_order_of_a_run_and_what_it_records() -> None:
    world = World(_anomaly("res-1"), _anomaly("res-2"))
    report = world.run()
    assert world.log[0] == "lock" and set(world.log[1:4]) == {"probe", "breakers", "time"}
    assert world.log[4:12] == ["append:started", "execute:res-1", "verify:res-1", "append:contained",
                               "append:started", "execute:res-2", "verify:res-2", "append:contained"]
    assert world.log[12:] == ["chronic", "unlock"], "after the work, so that the success of today counts"
    assert (report["exit_code"], report["errors"], report["evaluated_at"]) == (1, [], "2001-02-03T12:00:00Z")
    assert _items(report, "target_key", "verdict", "action", "status", "verified") == [
        (target, "heal", QUARANTINE.value, "contained", True) for target in ("res-1", "res-2")]
    assert report["probes"] == [{"probe": "budget", "status": "anomalous", "anomaly_count": 2, "truncated": False, "examined": None}]

    first, first_end, second, second_end = world.events
    assert first.attempt_id == first_end.attempt_id != second.attempt_id == second_end.attempt_id
    assert len({event.event_id for event in world.events}) == 4
    assert {event.run_id for event in world.events} == {UUID(report["run_id"])}
    assert {(event.actor, event.note, event.tenant_id) for event in world.events} == {(h.HealingActor.LOOP, None, "tenant")}
    assert world.run()["run_id"] != report["run_id"]


def test_a_repair_is_healed_and_a_quarantine_only_contained() -> None:
    world = World(_anomaly("doc-1", UNRECORDED))
    report = world.run()
    assert _items(report, "status", "verified") == [("healed", True)] and world.kinds() == ["started", "healed"]
    assert report["exit_code"] == 0, "repaired and verified: nobody has to look"
    assert World().run()["exit_code"] == 0 and World().run()["items"] == []


@pytest.mark.parametrize("mode, apply", [(OBSERVE, False), (HEAL, False)])
def test_a_preview_writes_nothing_and_shows_what_would_be_done(mode: h.HealingMode, apply: bool) -> None:
    world = World(_anomaly())
    report = world.run(mode, apply=apply)
    assert _items(report, "verdict", "status", "verified") == [("heal", "planned", False)] and report["exit_code"] == 1
    assert world.log[0] == "lock" and not world.used("append") and not world.used("execute") and not world.used("verify")


def test_off_and_a_write_without_the_heal_mode_touch_nothing() -> None:
    world = World(_anomaly())
    for apply in (False, True):
        report = world.run(OFF, apply=apply)
        assert (report["exit_code"], report["run_id"], report["evaluated_at"]) == (0, None, None)
        assert world.log == []
    report = world.run(OBSERVE, apply=True)
    assert (report["exit_code"], report["errors"], report["run_id"]) == (2, ["apply_needs_heal_mode"], None)
    assert world.log == []


def test_a_run_without_probes_is_refused() -> None:
    """It would find nothing and look healthy."""
    with pytest.raises(ValueError):
        importlib.import_module("knowgate.healing.runner").HealingRunner(World(), [], [])


def test_what_the_host_withholds_is_shown_and_neither_tried_nor_recorded() -> None:
    for mode, apply in ((HEAL, True), (HEAL, False), (OBSERVE, False)):
        world = World(_anomaly())
        report = world.run(mode, apply=apply, withheld={QUARANTINE: "metabolism_mode_not_propose"})
        assert _items(report, "verdict", "status", "reason_code") == [("heal", "skipped", "metabolism_mode_not_propose")]
        assert report["exit_code"] == 1 and world.events == [] and not world.used("execute")


def test_a_kind_without_an_automatic_action_is_only_reported() -> None:
    world = World(*(_anomaly(f"res-{n}", UNSETTLED) for n in range(6)), _anomaly("res-9"))
    report = world.run()
    assert _items(report, "verdict", "action", "status")[:6] == [("escalate", None, "skipped")] * 6
    assert report["items"][6]["status"] == "contained", "they do not count towards the limit of the quarantine"
    assert world.used("execute") == ["execute:res-9"] and report["exit_code"] == 1
    for mode, apply in ((HEAL, True), (OBSERVE, False)):
        world = World(_anomaly(kind=UNSETTLED))
        assert world.run(mode, apply=apply, withheld={QUARANTINE: "why"})["exit_code"] == 1 and world.events == []


# --- 2. Limits, waiting, breakers, time ------------------------------------------------------------------------------


def test_five_are_healed_and_six_are_not_touched_at_all() -> None:
    five = World(*(_anomaly(f"res-{n}") for n in range(5)))
    assert _items(five.run(), "status") == ["contained"] * 5
    six = World(*(_anomaly(f"res-{n}") for n in range(6)))
    report = six.run()
    assert _items(report, "verdict", "status", "reason_code") == [("escalate", "skipped", "blast_radius_exceeded")] * 6
    assert report["exit_code"] == 1 and six.events == [] and not six.used("execute")
    cut = World(_anomaly())
    cut.truncated = True
    report = cut.run()
    assert (report["exit_code"], report["probes"][0]["truncated"], cut.events) == (1, True, [])


def test_failures_wait_and_then_open_the_breaker_by_the_time_of_the_database() -> None:
    world = World(_anomaly())
    world.on["execute"] = _boom
    seen = []
    for step in (0 * HOUR, 59 * MINUTE, MINUTE, 239 * MINUTE, MINUTE, 90 * DAY):
        world.clock += step
        report = world.run()
        seen.append(_items(report, "verdict", "status")[0])
        assert report["exit_code"] == 1
    assert seen == [("heal", "failed"), ("cooldown", "skipped"), ("heal", "failed"), ("cooldown", "skipped"),
                    ("heal", "failed"), ("blocked", "skipped")]
    assert world.kinds() == ["started", "failed"] * 3
    assert len({event.attempt_id for event in world.events}) == 3, "a new id for every attempt"


def test_an_action_that_succeeds_on_three_days_of_a_week_is_named() -> None:
    world = World(_anomaly("doc-1", UNRECORDED))
    codes = []
    for _ in range(3):
        report = world.run()
        codes.append((report["exit_code"], report["chronic_actions"]))
        world.clock += DAY
    assert codes == [(0, []), (0, []), (1, [BACKFILL.value])], "it is healed all the same"
    assert world.kinds() == ["started", "healed"] * 3
    world.found = []
    assert world.run(OBSERVE, apply=False)["chronic_actions"] == [BACKFILL.value]


def test_a_target_is_tried_once_in_a_run() -> None:
    for outcome, end in ((lambda _: None, "contained"), (_boom, "failed")):
        world = World(_anomaly(), _anomaly())
        world.on["execute"] = outcome
        report = world.run()
        assert world.used("execute") == ["execute:res-1"] and world.kinds() == ["started", end]
        assert _items(report, "status", "reason_code")[1] == ("skipped", "duplicate_target") and report["exit_code"] == 1


# --- 3. Failures of a target -----------------------------------------------------------------------------------------


@pytest.mark.parametrize("on, reason, verified_calls", [
    ({"execute": _boom}, "execute_failed", 0), ({"verify": lambda _: False}, "verify_failed", 1),
    ({"verify": _boom}, "verify_failed", 1), ({"verify": lambda _: None}, "verify_failed", 1),
    ({"verify": lambda _: "yes"}, "verify_failed", 1),
])
def test_only_what_was_verified_is_a_success(on: dict[str, Any], reason: str, verified_calls: int) -> None:
    world = World(_anomaly("res-1"), _anomaly("doc-1", UNRECORDED))
    world.on |= {step: lambda target, act=act, step=step: act(target) if target == "res-1" else step == "verify" or None
                 for step, act in on.items()}
    report = world.run()
    assert _items(report, "status", "verified", "reason_code")[0] == ("failed", False, reason)
    assert report["items"][1]["status"] == "healed", "one failed target does not stop the others"
    assert world.kinds() == ["started", "failed", "started", "healed"] and world.events[1].reason_code == reason
    assert len(world.used("verify:res-1")) == verified_calls and report["exit_code"] == 1


def test_a_target_that_changed_meanwhile_is_no_failure() -> None:
    def changed(_: str) -> None:
        raise h.TargetChangedError(CANARY)

    world = World(_anomaly())
    world.on["execute"] = changed
    report = world.run()
    assert _items(report, "status", "verified", "reason_code") == [("skipped", False, "target_changed")]
    assert world.kinds() == ["started", "skipped"] and not world.used("verify")
    assert report["exit_code"] == 1, "nobody looked at what it changed to; the next run does"
    assert world.run()["items"][0]["verdict"] == "heal", "it does not count as a failure"


def test_an_interrupt_ends_the_run_and_leaves_the_attempt_open() -> None:
    def interrupt(_: str) -> None:
        raise KeyboardInterrupt

    world = World(_anomaly())
    world.on["execute"] = interrupt
    with pytest.raises(KeyboardInterrupt):
        world.run()
    assert world.kinds() == ["started"] and world.log[-1] == "unlock"
    world.on.clear()
    assert world.run()["items"][0]["verdict"] == "cooldown", "an attempt that never ended counts as a failure"


# --- 4. The run cannot do or see everything --------------------------------------------------------------------------


def test_a_run_without_the_lock_does_nothing() -> None:
    world = World(_anomaly())
    world.locked = False
    report = world.run()
    assert (report["exit_code"], report["errors"], report["items"]) == (2, ["run_lock_busy"], [])
    assert world.log == ["lock", "unlock"]


@pytest.mark.parametrize("broken, error", [
    ("lock", "database_unavailable"), ("time", "database_unavailable"), ("breakers", "ledger_unreadable")])
def test_without_the_lock_the_time_or_the_breakers_nothing_is_done(broken: str, error: str) -> None:
    world = World(_anomaly())
    world.broken.add(broken)
    report = world.run()
    assert (report["exit_code"], report["errors"]) == (2, [error])
    assert world.events == [] and not world.used("execute")


def test_without_a_started_event_nothing_is_done() -> None:
    world = World(_anomaly("res-1"), _anomaly("res-2"))
    world.broken.add("append:started")
    report = world.run()
    assert (report["exit_code"], report["errors"]) == (2, ["ledger_write_failed"])
    assert not world.used("execute") and len(world.used("append")) == 1, "the run stops at the first one"
    assert _items(report, "status", "verified") == [("skipped", False)] * 2


@pytest.mark.parametrize("end, on, status", [("contained", {}, "contained"), ("failed", {"execute": _boom}, "failed")])
def test_a_result_that_cannot_be_recorded_stops_the_run(end: str, on: dict[str, Any], status: str) -> None:
    world = World(_anomaly("res-1"), _anomaly("res-2"))
    world.on |= on
    world.broken.add(f"append:{end}")
    report = world.run()
    assert (report["exit_code"], report["errors"]) == (2, ["ledger_write_failed"])
    assert _items(report, "status", "reason_code")[0][0] == status, "what was verified is still told"
    assert _items(report, "status", "reason_code")[1] == ("skipped", "run_stopped")
    assert world.used("execute") == ["execute:res-1"] and world.kinds() == ["started"]


def test_a_recurrence_that_cannot_be_read_is_an_error_and_keeps_the_results() -> None:
    world = World(_anomaly())
    world.broken.add("chronic")
    report = world.run()
    assert (report["exit_code"], report["errors"], _items(report, "status")) == (2, ["ledger_unreadable"], ["contained"])


@pytest.mark.parametrize("step, executed", [("probe", 0), ("execute", 1), ("verify", 1)])
def test_a_run_that_loses_its_lock_stops_and_records_no_success(step: str, executed: int) -> None:
    """Another run may hold the lock by now, and this one's late success would hide what that one records."""
    world = World(_anomaly("res-1"), _anomaly("res-2"))

    def lose(_: str) -> bool:
        world.lost = True
        return True

    world.on[step] = lose
    report = world.run()
    assert (report["exit_code"], report["errors"]) == (2, ["run_lock_lost"])
    assert len(world.used("execute")) == executed and "execute:res-2" not in world.log
    assert not {"contained", "healed"} & set(world.kinds()) and world.kinds().count("started") == executed
    if executed:
        assert _items(report, "status", "verified", "reason_code")[0] == ("failed", False, "run_lock_lost")
    assert _items(report, "status", "reason_code")[1] == ("skipped", "run_stopped")


def test_a_lock_that_breaks_at_the_very_end_is_reported_with_the_results() -> None:
    world = World(_anomaly())
    world.broken.add("unlock")
    report = world.run()
    assert (report["exit_code"], report["errors"], _items(report, "status")) == (2, ["run_lock_lost"], ["contained"])


class _Probe:
    def __init__(self, answer: Callable[[], Any], name: str = "other") -> None:
        self.name, self._answer = name, answer

    def probe(self, tenant_id: str) -> Any:
        return self._answer()


@pytest.mark.parametrize("answer", [
    _boom, lambda: None, lambda: {"status": "ok"},
    lambda: h.HealthProbeResult(probe="other", status=h.ProbeStatus.UNAVAILABLE, anomalies=()),
    lambda: h.HealthProbeResult(probe="other", status=h.ProbeStatus.OK, anomalies=(), truncated=True),  # more than none
    lambda: h.HealthProbeResult(probe="other", status=h.ProbeStatus.OK, anomalies=()).model_copy(
        update={"anomalies": (_anomaly("res-7"),)}),
], ids=["raises", "nothing", "dict", "unavailable", "ok but truncated", "ok with an anomaly"])
def test_a_probe_that_could_not_look_is_never_healthy_and_does_not_stop_the_others(answer: Callable[[], Any]) -> None:
    world = World(_anomaly("doc-1", UNRECORDED))
    world.extra_probes = [_Probe(answer)]
    report = world.run()
    assert (report["exit_code"], report["errors"], _items(report, "target_key", "status")) == (
        2, ["probe_unavailable"], [("doc-1", "healed")])
    assert report["probes"][1] == {"probe": "other", "status": "unavailable", "anomaly_count": 0, "truncated": False,
                                   "examined": None}
    world.found = []
    assert world.run()["exit_code"] == 2, "nothing found by the others is not nothing wrong"


def test_every_error_is_listed_and_wins_over_what_a_person_has_to_see() -> None:
    world = World(_anomaly())
    world.extra_probes = [_Probe(_boom)]
    world.broken.add("append:started")
    report = world.run()
    assert set(report["errors"]) == {"probe_unavailable", "ledger_write_failed"} and report["exit_code"] == 2
    assert len(report["items"]) == 1


# --- 5. The plan is not trusted --------------------------------------------------------------------------------------


def _heal(anomaly: h.Anomaly, action: h.HealingActionKind = QUARANTINE) -> h.HealingDecision:
    return h.HealingDecision(anomaly=anomaly, verdict=h.HealingVerdict.HEAL, action=action, reason_code="action_allowed")


FORGED: dict[str, tuple[list[h.Anomaly], Callable[[h.HealingPlan], h.HealingPlan]]] = {
    "no automatic action": ([_anomaly(kind=K.EMBEDDING_GAP)], lambda p: _with(p, _heal(p.decisions[0].anomaly, BACKFILL))),
    "unknown cost": ([_anomaly(kind=UNSETTLED)], lambda p: _with(p, _heal(p.decisions[0].anomaly))),
    "action of another kind": ([_anomaly()], lambda p: _with(p, _heal(p.decisions[0].anomaly, BACKFILL))),
    "no action": ([_anomaly()], lambda p: _with(p, p.decisions[0].model_copy(update={"action": None}))),
    "target nobody reported": ([_anomaly()], lambda p: _with(p, _heal(_anomaly("res-8")))),
    "one more target": ([_anomaly()], lambda p: _with(p, *p.decisions, _heal(_anomaly("res-8")))),
    "a finding left out": ([_anomaly(), _anomaly("res-2")], lambda p: _with(p, p.decisions[0])),
    "over the limit": ([_anomaly(f"res-{n}") for n in range(6)], lambda p: _with(p, *(_heal(d.anomaly) for d in p.decisions))),
    "breaker open": ([_anomaly("open")], lambda p: _with(p, _heal(p.decisions[0].anomaly))),
    "cooling down": ([_anomaly("waits")], lambda p: _with(p, _heal(p.decisions[0].anomaly))),
    "another tenant": ([_anomaly()], lambda p: p.model_copy(update={"tenant_id": "other"})),
    "another run": ([_anomaly()], lambda p: p.model_copy(update={"run_id": uuid4()})),
}


def _with(plan: h.HealingPlan, *decisions: h.HealingDecision) -> h.HealingPlan:
    return plan.model_copy(update={"decisions": decisions})


@pytest.mark.parametrize("forged", FORGED)
def test_a_plan_that_is_not_allowed_or_contradicts_the_findings_is_refused_as_a_whole(
        forged: str, monkeypatch: pytest.MonkeyPatch) -> None:
    runner = importlib.import_module("knowgate.healing.runner")
    anomalies, change = FORGED[forged]
    good, real = _anomaly("doc-1", UNRECORDED), policy.plan_healing

    def plan(**arguments: Any) -> h.HealingPlan:
        made = real(**arguments)
        keep = [d for d in made.decisions if d.anomaly.target_key == good.target_key]
        changed = change(_with(made, *(d for d in made.decisions if d not in keep)))
        return _with(changed, *keep, *changed.decisions)

    monkeypatch.setattr(policy, "plan_healing", plan)
    monkeypatch.setattr(runner, "plan_healing", plan, raising=False)
    world = World(good, *anomalies)
    for target, failures in (("open", 3), ("waits", 1)):
        world.events += [h.HealingEvent(
            tenant_id="tenant", event_id=uuid4(), run_id=uuid4(), attempt_id=uuid4(), event_kind=h.HealingEventKind.FAILED,
            action_kind=QUARANTINE, target_key=target, reason_code="execute_failed", actor=h.HealingActor.LOOP,
            occurred_at=CLOCK - MINUTE) for _ in range(failures)]
    before = list(world.events)
    report = world.run()
    assert (report["exit_code"], report["errors"], report["items"]) == (2, ["plan_refused"], [])
    assert world.events == before and not world.used("execute"), "the good decision of a bad plan is not done either"


# --- 6. What the runner may know -------------------------------------------------------------------------------------


def test_the_runner_knows_only_core_and_no_reset_and_no_clock_of_its_own() -> None:
    source = RUNNER_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    imported |= {"." * node.level + (node.module or "") for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    for name in imported:
        assert name.startswith("knowgate.domain") or name.partition(".")[0] in {*sys.stdlib_module_names, "pydantic"}, name
    assert "reset" not in source.lower(), "only the owner's command resets a breaker"
    calls = {node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
             for node in ast.walk(tree) if isinstance(node, ast.Call)}
    assert not calls & {"now", "utcnow", "today", "time", "time_ns", "__import__", "import_module"}
    assert "import_module" not in source
