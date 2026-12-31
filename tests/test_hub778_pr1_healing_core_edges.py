"""HUB-778 PR 1: two cases that the contract tests leave open."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError

from knowgate.domain.healing import (
    HealingActionKind,
    HealingActor,
    HealingEvent,
    HealingEventKind,
)
from knowgate.domain.healing_policy import compute_circuit_breaker_states

NOW = datetime(2026, 12, 31, 12, 0, tzinfo=UTC)
ACTION = HealingActionKind.QUARANTINE_STALE_RESERVATION


def _event(kind: HealingEventKind, note: str | None = None) -> HealingEvent:
    actor = HealingActor.OWNER if kind is HealingEventKind.BREAKER_RESET else HealingActor.LOOP
    return HealingEvent(
        tenant_id="t", event_id=uuid4(), run_id=uuid4(), attempt_id=uuid4(), event_kind=kind, action_kind=ACTION,
        target_key="res-1", reason_code="some_reason", actor=actor, note=note, occurred_at=NOW)


@pytest.mark.parametrize("failure", [HealingEventKind.FAILED, HealingEventKind.STARTED])
def test_a_failure_at_the_time_of_a_success_counts_in_any_order(failure: HealingEventKind) -> None:
    events = [_event(failure), _event(HealingEventKind.HEALED)]
    for given in (events, events[::-1]):
        assert compute_circuit_breaker_states(given, now=NOW)[ACTION, "res-1"].consecutive_failures == 1


@pytest.mark.parametrize("secret", ["hunter2" + "hunter2", "swordfish"])
@pytest.mark.parametrize("form", ["pass" + "word: {}", "postgres" + "://app:{}" + "@db/x"])
def test_note_refuses_secrets_without_a_known_key_format(form: str, secret: str) -> None:
    with pytest.raises(ValidationError) as refused:
        _event(HealingEventKind.BREAKER_RESET, form.format(secret))
    assert secret not in str(refused.value)
