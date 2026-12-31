"""HUB-778 PR 1: cases that the contract tests leave open, most of them found by the audit."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from knowgate.domain import healing
from knowgate.domain.healing import (
    Anomaly,
    AnomalyKind,
    CircuitBreakerState,
    HealingActionKind,
    HealingActor,
    HealingDecision,
    HealingEvent,
    HealingEventKind,
    HealingMode,
    HealingVerdict,
    HealthProbeResult,
    ProbeStatus,
)
from knowgate.domain.healing_policy import (
    compute_circuit_breaker_states,
    detect_chronic_recurrence,
    plan_healing,
)

NOW = datetime(2026, 12, 31, 12, 0, tzinfo=UTC)
MINUTE, HOUR, DAY = timedelta(minutes=1), timedelta(hours=1), timedelta(days=1)
ACTION = HealingActionKind.QUARANTINE_STALE_RESERVATION
STARTED, HEALED, CONTAINED, FAILED, RESET = (
    HealingEventKind.STARTED, HealingEventKind.HEALED, HealingEventKind.CONTAINED, HealingEventKind.FAILED,
    HealingEventKind.BREAKER_RESET)
# Assembled at run time, so that this file holds nothing that looks like a key.
CANARY = "sk" + "-proj-" + "canary0123456789"


def _event(kind: HealingEventKind, at: datetime = NOW, *, note: str | None = None, attempt: UUID | None = None,
           tenant: str = "t") -> HealingEvent:
    return HealingEvent(
        tenant_id=tenant, event_id=uuid4(), run_id=uuid4(), attempt_id=attempt or uuid4(), event_kind=kind,
        action_kind=ACTION, target_key="res-1", reason_code="some_reason",
        actor=HealingActor.OWNER if kind is RESET else HealingActor.LOOP, note=note, occurred_at=at)


def _anomaly(**changes: Any) -> Anomaly:
    return Anomaly(**{
        "kind": AnomalyKind.BUDGET_PENDING_STALE, "target_key": "res-1", "detail_code": "pending_over_1h",
        "observed_at": NOW} | changes)


def _state(events: list[HealingEvent]) -> CircuitBreakerState:
    state = compute_circuit_breaker_states(events, now=NOW)[ACTION, "res-1"]
    assert compute_circuit_breaker_states(events[::-1], now=NOW)[ACTION, "res-1"] == state
    return state


def _verdict(events: list[HealingEvent]) -> str:
    probe = HealthProbeResult(probe="budget", status=ProbeStatus.ANOMALOUS, anomalies=(_anomaly(),))
    (decision,) = plan_healing(
        run_id=uuid4(), tenant_id="t", mode=HealingMode.HEAL, probes=[probe],
        breakers=compute_circuit_breaker_states(events, now=NOW), now=NOW).decisions
    return decision.verdict.value


def _three_failures() -> list[HealingEvent]:
    return [_event(FAILED, NOW - hours * HOUR) for hours in (4, 3, 2)]


@pytest.mark.parametrize("failure", [FAILED, STARTED])
def test_a_failure_at_the_time_of_a_success_counts_in_any_order(failure: HealingEventKind) -> None:
    assert _state([_event(failure), _event(HEALED)]).consecutive_failures == 1


@pytest.mark.parametrize("success", [HEALED, CONTAINED])
def test_a_success_does_not_close_an_open_breaker(success: HealingEventKind) -> None:
    events = [*_three_failures(), _event(success, NOW - HOUR)]
    assert (_state(events).consecutive_failures, _state(events).open, _verdict(events)) == (3, True, "blocked")
    events.append(_event(RESET, NOW - MINUTE))
    assert (_state(events).consecutive_failures, _state(events).open, _verdict(events)) == (0, False, "heal")


def test_the_late_success_of_an_older_attempt_does_not_close_an_open_breaker() -> None:
    late = uuid4()
    events = [
        _event(STARTED, NOW - 5 * HOUR, attempt=late), *_three_failures(), _event(HEALED, NOW - HOUR, attempt=late)]
    assert (_state(events).consecutive_failures, _state(events).open, _verdict(events)) == (3, True, "blocked")


@pytest.mark.parametrize("success", [HEALED, CONTAINED])
def test_a_success_in_the_future_does_not_end_a_cooldown(success: HealingEventKind) -> None:
    events = [_event(FAILED, NOW - 5 * MINUTE), _event(success, NOW + MINUTE)]
    assert (_state(events).consecutive_failures, _verdict(events)) == (1, "cooldown")
    assert _verdict([_event(FAILED, NOW - 5 * MINUTE), _event(success, NOW)]) == "heal"


@pytest.mark.parametrize(("clearing", "ahead"), [(RESET, DAY), (HEALED, 3650 * DAY)])
def test_nothing_in_the_future_closes_an_open_breaker(clearing: HealingEventKind, ahead: timedelta) -> None:
    events = [*_three_failures(), _event(clearing, NOW + ahead)]
    assert (_state(events).open, _verdict(events)) == (True, "blocked")


def test_a_failure_in_the_future_still_counts() -> None:
    events = [*_three_failures()[1:], _event(FAILED, NOW + MINUTE)]
    assert (_state(events).consecutive_failures, _verdict(events)) == (3, "blocked")


def test_events_of_two_tenants_are_refused() -> None:
    with pytest.raises(ValueError, match="one tenant"):
        compute_circuit_breaker_states([*_three_failures(), _event(RESET, tenant="other")], now=NOW)


def test_repeated_success_does_not_count_days_in_the_future() -> None:
    past = [_event(HEALED, NOW - 2 * DAY), _event(HEALED, NOW - DAY)]
    assert detect_chronic_recurrence([*past, _event(HEALED, NOW + DAY)], now=NOW) == frozenset()
    assert detect_chronic_recurrence([*past, _event(HEALED, NOW)], now=NOW) == {ACTION}


def test_no_model_repeats_a_refused_value() -> None:
    models = [value for value in vars(healing).values()
              if isinstance(value, type) and issubclass(value, healing.BaseModel) and value is not healing.BaseModel]
    assert len(models) == 8  # seven models and their base
    assert all(model.model_config.get("hide_input_in_errors") is True for model in models)
    for build in (
        lambda: _anomaly(detail_code=CANARY),
        lambda: _anomaly(title=CANARY),
        lambda: HealingDecision(anomaly=_anomaly(), verdict=HealingVerdict.ESCALATE, action=None, reason_code=CANARY),
    ):
        with pytest.raises(ValidationError) as refused:
            build()
        assert CANARY not in str(refused.value)


@pytest.mark.parametrize("secret", ["hunter2" + "hunter2", "swordfish"])
@pytest.mark.parametrize("form", ["pass" + "word: {}", "postgres" + "://app:{}" + "@db/x"])
def test_note_refuses_secrets_without_a_known_key_format(form: str, secret: str) -> None:
    with pytest.raises(ValidationError) as refused:
        _event(RESET, note=form.format(secret))
    assert secret not in str(refused.value)
