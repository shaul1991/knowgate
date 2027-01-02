"""HUB-778 PR 1 failing contract tests: healing contracts, pure healing policy, and one shared ACL comparison.

Written before the implementation. What they freeze:

1. `knowgate.domain.healing`: enums, frozen strict models and three ports. Codes only, never document text.
2. `knowgate.domain.healing_policy`: which anomaly may be healed by which action, the circuit breaker computed from
   events, the blast radius (all or nothing for each action), and repeated success as a hint at a root cause.
3. `knowgate.domain.metabolism.access_widens`: the comparison of `metabolism/rebuild.py`, moved without a change.
4. Both modules are core: standard library, pydantic and knowgate.domain only. No migration is added.

Nothing here opens a database or the network. The target modules are imported inside the tests, so that a missing
module fails the tests that need it and not the collection.
"""

from __future__ import annotations

import ast
import hashlib
import importlib
import importlib.util
import inspect
import itertools
import json
import re
import subprocess
import sys
import tomllib
from contextlib import nullcontext
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from knowgate.domain import metabolism as dom
from knowgate.domain.models import DocumentRecord, DocumentStatus, KnowledgeTier
from knowgate.domain.secret_text import contains_secret
from knowgate.metabolism import rebuild as rebuild_mod

ROOT = Path(__file__).resolve().parents[1]
DOMAIN_DIR = ROOT / "src" / "knowgate" / "domain"
HEALING_PATH = DOMAIN_DIR / "healing.py"
POLICY_PATH = DOMAIN_DIR / "healing_policy.py"
REBUILD_PATH = ROOT / "src" / "knowgate" / "metabolism" / "rebuild.py"
MIGRATIONS_DIR = ROOT / "db" / "migrations"
BLOCKS_TOML_PATH = ROOT / "tools" / "boundaries" / "blocks.toml"
HEALING_MODULE = "knowgate.domain.healing"
POLICY_MODULE = "knowgate.domain.healing_policy"
# SHA-256 over sorted "<name> <file-sha256>\n" lines for db/migrations/001..049*.sql, the value HUB-744 PR 7B pins.
MIGRATIONS_001_049_SHA256 = "0f207b90043c9833b032e9badc32a17c00e2690526f5b4b24f1896904df32e1f"

NOW = datetime(2026, 12, 31, 12, 0, tzinfo=UTC)
MINUTE, HOUR, DAY = timedelta(minutes=1), timedelta(hours=1), timedelta(days=1)
KST = timezone(timedelta(hours=9))
TENANT = "tenant-hub778"
RUN_ID = UUID("00000000-0000-4000-8000-000000000778")
QUARANTINE, BACKFILL = "quarantine_stale_reservation", "backfill_ledger_documents"
AUTOMATIC = {
    "budget_pending_stale": QUARANTINE,
    "ledger_document_unrecorded": BACKFILL,
    "ledger_state_behind": BACKFILL,
}
ALERT_ONLY = (
    "budget_unsettled", "ledger_drift_unsafe", "room2_guard_misaligned", "embedding_gap",
    "memory_publish_deferred", "execution_stuck", "improve_stalled",
)
ENUMS = {
    "HealingMode": ("off", "observe", "heal"),
    "AnomalyKind": (*AUTOMATIC, *ALERT_ONLY),
    "HealingActionKind": (QUARANTINE, BACKFILL),
    "HealingEventKind": ("started", "healed", "contained", "failed", "skipped", "breaker_reset"),
    "HealingActor": ("loop", "owner"),
    "ProbeStatus": ("ok", "anomalous", "unavailable"),
    "HealingVerdict": ("heal", "escalate", "cooldown", "blocked"),
    "HealingOutcomeStatus": ("planned", "healed", "contained", "failed", "skipped"),
}
BAD_CODES = ("", "Upper", "1st", "_lead", "two words", "a-b", "문서_제목", "a" * 65, "code\n")
# Assembled at run time, so that this file holds nothing that looks like a key.
CANARY_SECRET = "sk" + "-proj-" + "hub778canary0123456789abcdef"


def _healing() -> Any:
    return importlib.import_module(HEALING_MODULE)


def _policy() -> Any:
    return importlib.import_module(POLICY_MODULE)


def _load_script(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(f"hub778_{name}", ROOT / "tools" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _anomaly(kind: str = "budget_pending_stale", target: str = "res-1", **changes: Any) -> Any:
    h = _healing()
    return h.Anomaly(**{
        "kind": h.AnomalyKind(kind), "target_key": target, "detail_code": "pending_over_1h", "observed_at": NOW,
    } | changes)


def _probe(*anomalies: Any, status: str | None = None, name: str = "probe", truncated: bool = False) -> Any:
    h = _healing()
    return h.HealthProbeResult(
        probe=name, status=h.ProbeStatus(status or ("anomalous" if anomalies else "ok")), anomalies=anomalies,
        truncated=truncated)


def _many(kind: str, count: int, prefix: str = "t") -> list[Any]:
    return [_anomaly(kind, f"{prefix}-{number}") for number in range(count)]


def _decision(verdict: str = "heal", action: str | None = QUARANTINE, **changes: Any) -> Any:
    h = _healing()
    return h.HealingDecision(**{
        "anomaly": _anomaly(), "verdict": h.HealingVerdict(verdict),
        "action": None if action is None else h.HealingActionKind(action), "reason_code": "some_reason",
    } | changes)


def _event(kind: str, at: datetime = NOW, *, action: str = QUARANTINE, target: str = "res-1",
           attempt: UUID | None = None, **changes: Any) -> Any:
    h = _healing()
    return h.HealingEvent(**{
        "tenant_id": TENANT, "event_id": uuid4(), "run_id": RUN_ID, "attempt_id": attempt or uuid4(),
        "event_kind": h.HealingEventKind(kind), "action_kind": h.HealingActionKind(action), "target_key": target,
        "reason_code": "some_reason", "actor": h.HealingActor("owner" if kind == "breaker_reset" else "loop"),
        "occurred_at": at,
    } | changes)


def _attempt(end: str | None, at: datetime, **where: Any) -> list[Any]:
    """An attempt that starts at `at` and ends a minute later; without an end the process died in it."""
    attempt = uuid4()
    events = [_event("started", at, attempt=attempt, **where)]
    return events if end is None else [*events, _event(end, at + MINUTE, attempt=attempt, **where)]


def _states(events: list[Any], now: datetime = NOW) -> Any:
    return _policy().compute_circuit_breaker_states(events, now=now)


def _state(events: list[Any], now: datetime = NOW, *, action: str = QUARANTINE, target: str = "res-1") -> Any:
    return _states(events, now)[_healing().HealingActionKind(action), target]


def _breaker(failures: int, *, is_open: bool = False, retry_after: datetime | None = None,
             action: str = QUARANTINE, target: str = "res-1") -> dict[Any, Any]:
    h = _healing()
    kind = h.HealingActionKind(action)
    return {(kind, target): h.CircuitBreakerState(
        action=kind, target_key=target, consecutive_failures=failures, open=is_open, retry_after=retry_after)}


def _plan(*probes: Any, breakers: dict[Any, Any] | None = None, mode: str = "heal", now: datetime = NOW) -> Any:
    return _policy().plan_healing(
        run_id=RUN_ID, tenant_id=TENANT, mode=_healing().HealingMode(mode), probes=probes, breakers=breakers or {},
        now=now)


def _verdicts(plan: Any) -> dict[tuple[str, str], tuple[str, str]]:
    """{(anomaly kind, target): (verdict, reason)}; fails if an anomaly was decided twice."""
    found = {(d.anomaly.kind.value, d.anomaly.target_key): (d.verdict.value, d.reason_code) for d in plan.decisions}
    assert len(found) == len(plan.decisions)
    return found


# --- 1. Structure: migrations, core block, imports, hygiene ----------------------------------------------------------


def test_no_new_migration_and_001_to_049_are_unchanged() -> None:
    """The digest needs no git ref, so this also works in a shallow checkout and after the merge.

    050 belongs to PR 2, whose own contract tests check it.
    """
    listing = "".join(
        f"{path.name} {hashlib.sha256(path.read_bytes()).hexdigest()}\n"
        for path in sorted(MIGRATIONS_DIR.glob("*.sql")) if path.name not in (
            "050_healing_ledger.sql", "051_paid_call_owner_quarantine.sql", "052_memory_predecessor.sql", "053_project_log.sql"))
    assert hashlib.sha256(listing.encode()).hexdigest() == MIGRATIONS_001_049_SHA256, (
        "PR 1 adds no migration and leaves 001..049 byte for byte unchanged")

    has_main = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", "origin/main^{commit}"], cwd=ROOT, capture_output=True,
        check=False).returncode == 0
    changed, _ = _load_script("check_invariants").check_migrations("origin/main" if has_main else "HEAD", None)
    assert changed == []  # what is new is judged by the digest: a local origin/main may be behind


def test_both_modules_are_core_and_load_without_the_forbidden_packages() -> None:
    core = tomllib.loads(BLOCKS_TOML_PATH.read_text(encoding="utf-8"))["blocks"]["core"]["modules"]
    assert {HEALING_MODULE, POLICY_MODULE} <= set(core), "register both in [blocks.core].modules, not in planned"

    done = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "check_boundaries.py"), "--runtime-check", "--json"], cwd=ROOT,
        capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stdout + done.stderr
    report = json.loads(done.stdout)
    assert report["problems"] == [] and sum(report["known"].values()) == 0
    assert {HEALING_MODULE, POLICY_MODULE} <= set(report["runtime"]["clean"])


@pytest.mark.parametrize("path", [HEALING_PATH, POLICY_PATH], ids=lambda path: path.stem)
def test_source_imports_only_stdlib_pydantic_and_domain_and_reads_no_clock(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level <= 1, "a relative import must not leave knowgate.domain"
            imported.add(".".join(filter(None, ["knowgate.domain" if node.level else None, node.module])))
    foreign = {
        name for name in imported
        if name.partition(".")[0] not in {*sys.stdlib_module_names, "pydantic"}
        and name != "knowgate.domain" and not name.startswith("knowgate.domain.")}
    assert foreign == set()
    used = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    used |= {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not used & {"import_module", "__import__"}, "no import at run time"
    assert not used & {"utcnow", "today"} and "now" not in {
        node.func.attr for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }, "the caller passes the time"


@pytest.mark.parametrize("module", [HEALING_MODULE, POLICY_MODULE])
def test_import_loads_nothing_of_the_project_outside_domain(module: str) -> None:
    probe = f"import sys, {module}; print(*[name for name in sys.modules if name.startswith('knowgate.')])"
    done = subprocess.run(
        [sys.executable, "-c", f"import sys; sys.path.insert(0, {str(ROOT / 'src')!r}); {probe}"], capture_output=True,
        text=True, timeout=60, check=False)
    assert done.returncode == 0, done.stderr
    assert [name for name in done.stdout.split() if not f"{name}.".startswith("knowgate.domain.")] == []


@pytest.mark.parametrize("path", [HEALING_PATH, POLICY_PATH, Path(__file__).resolve()], ids=lambda path: path.stem)
def test_public_hygiene(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert not contains_secret(text)
    assert not re.search(r"/(?:Us" + r"ers|ho" + r"me)/\w", text), "a local path"
    assert not re.search(r"[\w.+-]+@[\w-]+\.[A-Za-z]{2,}", text), "an email address"


# --- 2. Contracts: knowgate.domain.healing ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", ENUMS)
def test_enum_members_are_exactly_these(name: str) -> None:
    """Values are the lower-case names, as the CHECK constraints of the later table spell them."""
    enum = getattr(_healing(), name)
    assert {member.name: member.value for member in enum} == {value.upper(): value for value in ENUMS[name]}
    assert all(isinstance(member, str) and str(member) == member.value for member in enum)


@pytest.mark.parametrize(("name", "fields"), [
    ("Anomaly", {"kind", "target_key", "detail_code", "observed_at", "count"}),
    ("HealthProbeResult", {"probe", "status", "anomalies", "truncated", "examined"}),
    ("HealingDecision", {"anomaly", "verdict", "action", "reason_code"}),
    ("HealingPlan", {"run_id", "tenant_id", "decisions"}),
    ("HealingOutcome", {"decision", "status", "verified"}),
    ("CircuitBreakerState", {"action", "target_key", "consecutive_failures", "open", "retry_after"}),
    ("HealingEvent", {"tenant_id", "event_id", "run_id", "attempt_id", "event_kind", "action_kind", "target_key",
                      "reason_code", "actor", "note", "occurred_at"}),
])
def test_models_are_frozen_strict_closed_and_have_exactly_these_fields(name: str, fields: set[str]) -> None:
    model = getattr(_healing(), name)
    assert set(model.model_fields) == fields
    config = model.model_config
    assert (config.get("frozen"), config.get("extra"), config.get("strict")) == (True, "forbid", True)
    assert config.get("revalidate_instances") == "always", "model_copy(update=...) skips validation"


def test_models_refuse_changes_extra_fields_and_coercion() -> None:
    anomaly = _anomaly()
    with pytest.raises(ValidationError):
        anomaly.target_key = "other"
    with pytest.raises(ValidationError):
        _anomaly(title="Quarterly plan")
    with pytest.raises(ValidationError):
        _healing().Anomaly(**anomaly.model_dump() | {"kind": "budget_pending_stale"})  # not an AnomalyKind
    with pytest.raises(ValidationError):
        _decision(anomaly=anomaly.model_copy(update={"detail_code": "Free text of a document"}))


@pytest.mark.parametrize("code", BAD_CODES)
def test_codes_cannot_carry_free_text(code: str) -> None:
    assert _anomaly(detail_code="a" * 64).detail_code == "a" * 64 and _decision(reason_code="r2_d2").reason_code == "r2_d2"
    with pytest.raises(ValidationError):
        _anomaly(detail_code=code)
    with pytest.raises(ValidationError):
        _decision(reason_code=code)
    with pytest.raises(ValidationError):
        _event("failed", reason_code=code)


@pytest.mark.parametrize("target", ["", "  ", "t" * 201])
def test_target_key_is_not_blank_and_fits_the_event_table(target: str) -> None:
    assert _anomaly(target="t" * 200).target_key == _event("failed", target="t" * 200).target_key
    with pytest.raises(ValidationError):
        _anomaly(target=target)
    with pytest.raises(ValidationError):
        _event("failed", target=target)


def test_times_need_a_zone_and_are_kept_in_utc() -> None:
    kst = NOW.astimezone(KST)
    state = next(iter(_breaker(1, retry_after=kst).values()))
    for moment in (_anomaly(observed_at=kst).observed_at, _event("failed", kst).occurred_at, state.retry_after):
        assert moment == NOW and moment.utcoffset() == timedelta(0)
    naive = NOW.replace(tzinfo=None)
    for build in (lambda: _anomaly(observed_at=naive), lambda: _event("failed", naive),
                  lambda: _breaker(1, retry_after=naive)):
        with pytest.raises(ValidationError):
            build()


def test_probe_result_status_agrees_with_its_anomalies() -> None:
    """`ok` never hides an anomaly, and a probe that could not run never looks like one that found nothing."""
    assert _probe().truncated is False
    assert _probe(status="unavailable").status is not _healing().ProbeStatus.OK
    for status, anomalies in (("ok", (_anomaly(),)), ("anomalous", ()), ("unavailable", (_anomaly(),))):
        with pytest.raises(ValidationError):
            _healing().HealthProbeResult(probe="p", status=_healing().ProbeStatus(status), anomalies=anomalies)


def test_heal_decision_names_its_action() -> None:
    assert _decision("escalate", None).action is None
    with pytest.raises(ValidationError):
        _decision("heal", None)


@pytest.mark.parametrize("status", ENUMS["HealingOutcomeStatus"])
def test_success_is_reported_only_when_verified(status: str) -> None:
    h = _healing()
    values = {"decision": _decision(), "status": h.HealingOutcomeStatus(status)}
    if status in ("healed", "contained"):
        assert h.HealingOutcome(**values, verified=True).verified is True
        with pytest.raises(ValidationError):
            h.HealingOutcome(**values, verified=False)
    else:
        assert h.HealingOutcome(**values, verified=False).verified is False


def test_breaker_state_refuses_a_negative_count() -> None:
    with pytest.raises(ValidationError):
        _breaker(-1)


@pytest.mark.parametrize("kind", ENUMS["HealingEventKind"])
@pytest.mark.parametrize("actor", ENUMS["HealingActor"])
def test_only_the_owner_resets_a_breaker_and_does_nothing_else(kind: str, actor: str) -> None:
    actor_value = _healing().HealingActor(actor)
    if (kind == "breaker_reset") == (actor == "owner"):
        assert _event(kind, actor=actor_value).note is None
    else:
        with pytest.raises(ValidationError):
            _event(kind, actor=actor_value)


def test_note_belongs_to_a_reset_is_bounded_and_holds_no_secret() -> None:
    assert _event("breaker_reset", note="원인 확인 후 해제").note == "원인 확인 후 해제"
    assert len(_event("breaker_reset", note="n" * 500).note) == 500
    for kind in ("started", "healed", "contained", "failed", "skipped"):
        with pytest.raises(ValidationError):
            _event(kind, note="a note")
    with pytest.raises(ValidationError):
        _event("breaker_reset", note="n" * 501)
    with pytest.raises(ValidationError) as refused:
        _event("breaker_reset", note=f"rotated {CANARY_SECRET}")
    assert CANARY_SECRET not in str(refused.value)
    # pydantic shortens the input it prints, so the line above alone would pass by luck
    assert _healing().HealingEvent.model_config.get("hide_input_in_errors") is True


def test_plan_and_event_survive_json() -> None:
    plan = _plan(_probe(_anomaly()))
    assert type(plan).model_validate_json(plan.model_dump_json()) == plan
    event = _event("breaker_reset", note="checked")
    assert type(event).model_validate_json(event.model_dump_json()) == event


def test_ports_are_runtime_checkable_and_have_these_methods() -> None:
    h = _healing()

    class Probe:
        name = "budget"

        def probe(self, tenant_id: str) -> Any: ...

    class Executor:
        action = h.HealingActionKind.QUARANTINE_STALE_RESERVATION

        def execute(self, tenant_id: str, target_key: str) -> None: ...
        def verify(self, tenant_id: str, target_key: str) -> bool: ...

    class Ledger:
        def run_lock(self, tenant_id: str) -> Any:
            return nullcontext(True)

        def breakers(self, tenant_id: str) -> Any: ...
        def append(self, event: Any) -> None: ...

    adapters = {h.HealthProbePort: Probe, h.HealingExecutorPort: Executor, h.HealingLedgerPort: Ledger}
    for port, adapter in adapters.items():
        assert getattr(port, "_is_protocol", False)
        assert isinstance(adapter(), port) and not isinstance(object(), port)
        for name, method in inspect.getmembers(adapter, inspect.isfunction):
            assert list(inspect.signature(getattr(port, name)).parameters) == list(inspect.signature(method).parameters)
    for port, member in ((h.HealthProbePort, "name"), (h.HealingExecutorPort, "action")):
        assert member in port.__annotations__ or hasattr(port, member)


# --- 3. Circuit breaker ----------------------------------------------------------------------------------------------


def test_no_events_no_states() -> None:
    assert dict(_states([])) == {}


@pytest.mark.parametrize("end", ["failed", None], ids=["failed", "orphan_started"])
def test_failures_and_attempts_that_never_ended_count_the_same(end: str | None) -> None:
    """1 failure waits 1 hour, 2 wait 4 hours, 3 open the breaker. The wait starts at the last failure."""
    events: list[Any] = []
    for failures, wait in ((1, HOUR), (2, 4 * HOUR), (3, None)):
        started = NOW - 30 * HOUR + failures * 5 * HOUR
        events += _attempt(end, started)
        state = _state(events)
        assert (state.action.value, state.target_key) == (QUARANTINE, "res-1")
        assert state.consecutive_failures == failures, "started and failed of one attempt are one failure"
        assert state.open is (failures == 3)
        assert state.retry_after == (wait and events[-1].occurred_at + wait)


def test_orphans_and_failures_add_up() -> None:
    events = [*_attempt("failed", NOW - 9 * HOUR), *_attempt(None, NOW - 6 * HOUR), *_attempt("failed", NOW - HOUR)]
    assert _state(events).consecutive_failures == 3 and _state(events).open is True


def test_open_breaker_never_closes_by_itself() -> None:
    events = [event for hours in (3, 2, 1) for event in _attempt("failed", NOW - hours * HOUR)]
    later = _state(events, NOW + 365 * DAY)
    assert later.open is True and later.retry_after is None
    assert _state([*events, *_attempt("failed", NOW)]).open is True


def test_owner_reset_closes_the_breaker_and_counting_starts_again() -> None:
    failures = [event for hours in (5, 4, 3) for event in _attempt("failed", NOW - hours * HOUR)]
    reset = _event("breaker_reset", NOW - 2 * HOUR, note="checked")
    state = _state([*failures, reset])
    assert (state.consecutive_failures, state.open, state.retry_after) == (0, False, None)
    again = _attempt("failed", NOW - HOUR)
    state = _state([*failures, reset, *again])
    assert (state.consecutive_failures, state.open) == (1, False)
    assert state.retry_after == again[-1].occurred_at + HOUR


def test_reset_also_clears_an_attempt_that_never_ended() -> None:
    assert _state([*_attempt(None, NOW - HOUR), _event("breaker_reset", NOW)]).consecutive_failures == 0


@pytest.mark.parametrize("success", ["healed", "contained"])
def test_success_ends_the_series_of_failures(success: str) -> None:
    before = [*_attempt("failed", NOW - 9 * HOUR), *_attempt(None, NOW - 8 * HOUR)]
    events = [*before, *_attempt(success, NOW - 7 * HOUR)]
    state = _state(events)
    assert (state.consecutive_failures, state.open, state.retry_after) == (0, False, None)
    assert _state([*events, *_attempt("failed", NOW - HOUR)]).consecutive_failures == 1


def test_skipped_ends_its_attempt_without_being_a_failure_or_a_success() -> None:
    assert _state(_attempt("skipped", NOW - 9 * HOUR)).consecutive_failures == 0
    failures = [*_attempt("failed", NOW - 8 * HOUR), *_attempt("failed", NOW - 7 * HOUR)]
    events = [*failures, *_attempt("skipped", NOW - 6 * HOUR)]
    assert _state(events) == _state(failures)
    assert _state([*events, *_attempt("failed", NOW - HOUR)]).open is True


def test_breakers_are_separate_for_each_action_and_target() -> None:
    events = [event for hours in (3, 2, 1) for event in _attempt("failed", NOW - hours * HOUR)]
    events += _attempt("failed", NOW - HOUR, target="res-2") + _attempt("failed", NOW - HOUR, action=BACKFILL)
    events += [_event("breaker_reset", NOW, target="res-2"), _event("breaker_reset", NOW, action=BACKFILL)]
    assert len(_states(events)) == 3
    assert _state(events).open is True
    assert _state(events, target="res-2").consecutive_failures == 0
    assert _state(events, action=BACKFILL).consecutive_failures == 0


def test_event_order_in_the_input_does_not_matter() -> None:
    """The store reads the newest first. The times decide, and the input is left as it was."""
    events = [
        *_attempt("failed", NOW - 9 * HOUR), *_attempt("healed", NOW - 8 * HOUR), *_attempt("failed", NOW - 7 * HOUR),
        *_attempt(None, NOW - 6 * HOUR)]
    newest_first = events[::-1]
    given = list(newest_first)
    assert dict(_states(newest_first)) == dict(_states(events)) and newest_first == given
    assert _state(newest_first).consecutive_failures == 2


# --- 4. Repeated success ---------------------------------------------------------------------------------------------


def _chronic(events: list[Any], now: datetime = NOW) -> set[str]:
    return {action.value for action in _policy().detect_chronic_recurrence(events, now=now)}


def test_success_on_three_days_of_seven_points_to_a_root_cause() -> None:
    """Different targets count together, because the action is what recurs."""
    events = [
        *_attempt("contained", NOW - 6 * DAY, target="res-1"), *_attempt("healed", NOW - 3 * DAY, target="res-2"),
        *_attempt("contained", NOW - DAY, target="res-3")]
    assert _chronic(events) == {QUARANTINE} == _chronic(events[::-1])
    assert _chronic(events[2:]) == set(), "two days"


@pytest.mark.parametrize("case", ["one_day", "failures", "too_old", "two_actions"])
def test_what_is_not_chronic(case: str) -> None:
    three_days = (3, 2, 1)
    events = {
        "one_day": lambda: [e for hours in three_days for e in _attempt("healed", NOW - hours * HOUR)],
        "failures": lambda: [e for days in three_days for end in ("failed", "skipped", None)
                             for e in _attempt(end, NOW - days * DAY)],
        "too_old": lambda: [e for days in (9, 8, 2, 1) for e in _attempt("healed", NOW - days * DAY)],
        "two_actions": lambda: [e for days, action in ((3, QUARANTINE), (2, BACKFILL), (1, QUARANTINE))
                                for e in _attempt("healed", NOW - days * DAY, action=action)],
    }[case]()
    assert _chronic(events) == set()


def test_days_are_utc_days() -> None:
    """14:00 and 16:00 UTC are one day in UTC and two in Korea."""
    day = datetime(2026, 12, 28, tzinfo=UTC)
    events = [_event("healed", at) for at in (day + 14 * HOUR, day + 16 * HOUR, NOW - DAY)]
    assert _chronic(events) == set()
    assert _chronic([*events, _event("healed", NOW - HOUR)]) == {QUARANTINE}


# --- 5. Plan ---------------------------------------------------------------------------------------------------------


def test_default_blast_radius() -> None:
    limits = _policy().DEFAULT_BLAST_RADIUS_LIMITS
    assert {action.value: limit for action, limit in limits.items()} == {QUARANTINE: 5, BACKFILL: 50}


@pytest.mark.parametrize("kind", ENUMS["AnomalyKind"])
def test_only_three_kinds_are_healed_and_the_rest_go_to_a_person(kind: str) -> None:
    plan = _plan(_probe(_anomaly(kind)))
    assert (plan.run_id, plan.tenant_id) == (RUN_ID, TENANT)
    (decision,) = plan.decisions
    assert decision.anomaly == _anomaly(kind)
    if kind in AUTOMATIC:
        assert (decision.verdict.value, decision.action.value) == ("heal", AUTOMATIC[kind])
    else:
        assert (decision.verdict.value, decision.action) == ("escalate", None)


@pytest.mark.parametrize(("kind", "limit"), [("budget_pending_stale", 5), ("ledger_state_behind", 50)])
def test_over_the_limit_nothing_of_the_action_is_healed(kind: str, limit: int) -> None:
    at_limit = _verdicts(_plan(_probe(*_many(kind, limit))))
    assert len(at_limit) == limit and {verdict for verdict, _ in at_limit.values()} == {"heal"}
    over = _verdicts(_plan(_probe(*_many(kind, limit + 1))))
    assert len(over) == limit + 1 and set(over.values()) == {("escalate", "blast_radius_exceeded")}


def test_limit_counts_the_action_across_kinds_and_probes_and_leaves_the_other_action_alone() -> None:
    plan = _verdicts(_plan(
        _probe(*_many("ledger_document_unrecorded", 26, "new"), name="a"),
        _probe(*_many("ledger_state_behind", 25, "old"), *_many("embedding_gap", 60), name="b"),
        _probe(*_many("budget_pending_stale", 5), name="c")))
    assert {value for (kind, _), value in plan.items() if AUTOMATIC.get(kind) == BACKFILL} == {
        ("escalate", "blast_radius_exceeded")}
    assert {verdict for (kind, _), (verdict, _) in plan.items() if kind == "budget_pending_stale"} == {"heal"}


def test_limit_counts_targets_that_are_blocked_or_cooling_down() -> None:
    """One blocked target must not make room for five others when six are broken."""
    breakers = _breaker(3, is_open=True, target="t-0") | _breaker(1, retry_after=NOW + HOUR, target="t-1")
    six = _verdicts(_plan(_probe(*_many("budget_pending_stale", 6)), breakers=breakers))
    assert set(six.values()) == {("escalate", "blast_radius_exceeded")}
    five = _verdicts(_plan(_probe(*_many("budget_pending_stale", 5)), breakers=breakers))
    assert [five["budget_pending_stale", f"t-{number}"][0] for number in range(5)] == [
        "blocked", "cooldown", "heal", "heal", "heal"]


def test_a_cut_off_list_counts_as_over_the_limit() -> None:
    """A truncated probe saw more than it lists, so the real number is not known."""
    plan = _verdicts(_plan(
        _probe(_anomaly("ledger_state_behind", "doc-1"), truncated=True, name="ledger"),
        _probe(_anomaly(), name="budget")))
    assert plan["ledger_state_behind", "doc-1"] == ("escalate", "blast_radius_exceeded")
    assert plan["budget_pending_stale", "res-1"][0] == "heal"


def test_open_breaker_blocks_and_a_wait_ends_at_retry_after() -> None:
    probe = _probe(_anomaly())
    key = ("budget_pending_stale", "res-1")
    assert _verdicts(_plan(probe, breakers=_breaker(3, is_open=True)))[key] == ("blocked", "circuit_breaker_open")
    waiting = _breaker(1, retry_after=NOW + HOUR)
    just_before = NOW + HOUR - timedelta(microseconds=1)
    assert _verdicts(_plan(probe, breakers=waiting, now=just_before))[key] == ("cooldown", "cooldown_active")
    assert _verdicts(_plan(probe, breakers=waiting, now=NOW + HOUR))[key][0] == "heal"
    other = _breaker(3, is_open=True, action=BACKFILL) | _breaker(3, is_open=True, target="res-2")
    assert _verdicts(_plan(probe, breakers=other))[key][0] == "heal"


def test_plan_uses_the_states_computed_from_events() -> None:
    events = [event for hours in (9, 5) for event in _attempt(None, NOW - hours * HOUR)]
    verdicts = [
        _verdicts(_plan(_probe(_anomaly()), breakers=_states(events[:count], at), now=at))["budget_pending_stale", "res-1"][0]
        for count, at in ((0, NOW), (1, NOW - 8.5 * HOUR), (1, NOW), (2, NOW - 2 * HOUR), (2, NOW))]
    assert verdicts == ["heal", "cooldown", "heal", "cooldown", "heal"]
    events += _attempt(None, NOW - MINUTE)
    assert _verdicts(_plan(_probe(_anomaly()), breakers=_states(events)))["budget_pending_stale", "res-1"][0] == "blocked"


def test_off_heals_nothing_and_observe_shows_what_heal_would_do() -> None:
    probes = (_probe(_anomaly(), _anomaly("ledger_state_behind", "doc-1"), _anomaly("improve_stalled", "loop")),)
    assert [d for d in _plan(*probes, mode="off").decisions if d.verdict.value == "heal"] == []
    observed = _plan(*probes, mode="observe")
    assert observed == _plan(*probes, mode="observe") == _plan(*probes, mode="heal")
    assert len(observed.decisions) == 3


def test_unavailable_probe_yields_no_healing_and_does_not_stop_the_others() -> None:
    down = _probe(status="unavailable", name="ledger")
    assert _plan(down).decisions == ()
    assert _plan(down, _probe(_anomaly())) == _plan(_probe(_anomaly()), down) == _plan(_probe(_anomaly()))


@pytest.mark.parametrize("call", ["breakers", "chronic", "plan"])
def test_policy_refuses_a_time_without_a_zone(call: str) -> None:
    naive = NOW.replace(tzinfo=None)
    run = {"breakers": lambda: _states(_attempt("failed", NOW), naive),
           "chronic": lambda: _chronic(_attempt("healed", NOW), naive),
           "plan": lambda: _plan(_probe(_anomaly()), now=naive)}[call]
    _policy()
    with pytest.raises(ValueError):
        run()


# --- 6. One ACL comparison: knowgate.domain.metabolism.access_widens -------------------------------------------------


def _access(tier: KnowledgeTier = KnowledgeTier.COMPANY, **changes: Any) -> dom.AccessEnvelope:
    return dom.AccessEnvelope(**{
        "tenant_id": TENANT, "workspace_id": "ws-1", "tier": tier, "owner_id": "owner-1", "allowed_roles": ("eng",),
    } | changes)


def _rebuild_rule_at_61ba146(current: dom.AccessEnvelope, target: dom.AccessEnvelope) -> bool:
    """A copy of `_widens` in metabolism/rebuild.py before the move."""
    if current.workspace_id != target.workspace_id or not set(current.scope_labels) <= set(target.scope_labels):
        return True
    if current.tier is KnowledgeTier.COMPANY:
        return False
    if current.tier is not target.tier:
        return True
    if current.tier is KnowledgeTier.PERSONAL:
        return current.owner_id != target.owner_id
    return not set(target.allowed_roles) <= set(current.allowed_roles)


TIER_PAIRS = list(itertools.product(KnowledgeTier, repeat=2))


@pytest.mark.parametrize(("current", "candidate"), TIER_PAIRS)
def test_access_widens_for_every_pair_of_tiers(current: KnowledgeTier, candidate: KnowledgeTier) -> None:
    """KnowledgeTier has three members, so there are nine pairs. Only company to a smaller tier narrows."""
    narrows = current is candidate or current is KnowledgeTier.COMPANY
    assert dom.access_widens(_access(current), _access(candidate)) is not narrows


@pytest.mark.parametrize(("current", "candidate", "widens"), [
    ({"allowed_roles": ("eng",)}, {"allowed_roles": ("eng", "ops")}, True),
    ({"allowed_roles": ("eng", "ops")}, {"allowed_roles": ("eng",)}, False),
    ({"allowed_roles": ("eng",)}, {"allowed_roles": ()}, False),
    ({"scope_labels": (("team", "a"),)}, {}, True),
    ({"scope_labels": (("team", "a"),)}, {"scope_labels": (("team", "b"),)}, True),
    ({}, {"scope_labels": (("team", "a"),)}, False),
    ({}, {"workspace_id": "ws-2"}, True),
    ({}, {"owner_id": "owner-2"}, False),
    ({"tier": KnowledgeTier.PERSONAL}, {"tier": KnowledgeTier.PERSONAL, "owner_id": "owner-2"}, True),
])
def test_access_widens_for_roles_scopes_workspace_and_owner(
        current: dict[str, Any], candidate: dict[str, Any], widens: bool) -> None:
    group = {"tier": KnowledgeTier.GROUP}
    assert dom.access_widens(_access(**group | current), _access(**group | candidate)) is widens


def test_access_widens_equals_the_old_rule_everywhere() -> None:
    assert list(inspect.signature(dom.access_widens).parameters) == ["current", "candidate"]
    envelopes = [
        _access(tier, workspace_id=workspace, owner_id=owner, allowed_roles=roles, scope_labels=labels)
        for tier, workspace, owner, roles, labels in itertools.product(
            KnowledgeTier, ("ws-1", "ws-2"), ("owner-1", "owner-2"), ((), ("eng",), ("eng", "ops")),
            ((), (("team", "a"),), (("team", "a"), ("zone", "b"))))]
    different = [
        (current, candidate) for current, candidate in itertools.product(envelopes, repeat=2)
        if dom.access_widens(current, candidate) is not _rebuild_rule_at_61ba146(current, candidate)]
    assert different == []


def test_rebuild_has_no_second_copy_of_the_rule() -> None:
    """`_widens` may stay as a name for access_widens or go away; its comparisons may not stay."""
    tree = ast.parse(REBUILD_PATH.read_text(encoding="utf-8"))
    assert any(
        isinstance(node, ast.ImportFrom) and node.module == "knowgate.domain.metabolism"
        and "access_widens" in {alias.name for alias in node.names} for node in ast.walk(tree)
    ), "rebuild.py must import access_widens from knowgate.domain.metabolism"
    kept = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name == "_widens"]
    assert not any(isinstance(node, (ast.Compare, ast.If)) for function in kept for node in ast.walk(function))


@pytest.mark.parametrize(("in_room2", "in_ledger"), TIER_PAIRS)
def test_rebuild_still_never_widens_a_document(in_room2: KnowledgeTier, in_ledger: KnowledgeTier) -> None:
    """Passes before the move too: a guard against a change of behaviour."""
    current, recorded = _access(in_room2), _access(in_ledger)
    doc = DocumentRecord(
        id=uuid4(), tenant_id=TENANT, workspace_id="ws-1", title="note", tier=in_room2, owner_id="owner-1",
        allowed_roles=["eng"], source_type="mcp_memory", source_filename="mcp/note.md", raw_content="body",
        status=DocumentStatus.ACTIVE)
    record = dom.Room2Record(
        document_id=str(doc.id), content_fingerprint=dom.fingerprint_content("body"),
        knowledge_kind=dom.KnowledgeKind.EVERGREEN, status=dom.Room2Status.ACTIVE, access=recorded, last_verified_at=NOW)
    item = rebuild_mod._repair(record, doc, False).item
    if _rebuild_rule_at_61ba146(current, recorded):
        assert (item.target_access, item.reason) == (current, "ledger_access_is_wider")
    else:
        assert (item.target_access, item.reason) == (recorded, None)
