"""The owner's view of self-healing: GET /api/v1/healing/summary and GET /api/v1/healing/events. Nothing here writes.

Only the login session of the configured owner works; an API token, which an agent may hold, does not. The host registers
the routes only when everything they need is configured. An answer never says that all is well: a run that did not happen
and a finding that was not repaired leave no trace in the database, and `limits` says so.
"""

from __future__ import annotations

import logging
import re
import threading
from collections import Counter
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from fastapi import FastAPI, Request, Response
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse

from knowgate.auth.service import EmailAuthService
from knowgate.auth.web_guard import json_error, resolve_web_session, secure
from knowgate.domain.healing import (
    CircuitBreakerState,
    HealthProbePort,
    HealthProbeResult,
    ProbeStatus,
)
from knowgate.healing.history import HealingOverview, PostgresHealingHistory
from knowgate.healing.runner import _look

logger = logging.getLogger(__name__)
PREFIX = "/api/v1/healing"
_LIMITS = ["runs_not_recorded", "findings_not_recorded"]
_MAX_TARGETS = 100
_MAX_READERS = 2  # the features of the server share a pool of five connections by default
_STATES = ("open", "waiting", "retry_allowed")  # in the order of the list
_LEDGER_KEYS = ("last_event_at", *_STATES, "targets", "truncated", "chronic_actions")
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_Query = dict[str, str]


def register_healing_routes(
    app: FastAPI, *, auth: EmailAuthService, history: PostgresHealingHistory, probes: Sequence[HealthProbePort],
    owner: tuple[str, str], mode: str,
) -> None:
    """owner is (tenant, normalized email). The probes run on each request, so pass only cheap ones."""
    if not probes:  # it would look at nothing and find nothing
        raise ValueError("the summary needs a probe")
    tenant = owner[0]
    head = {"schema_version": 1, "tenant_id": tenant, "mode": mode}
    readers = threading.BoundedSemaphore(_MAX_READERS)

    def summary(_query: _Query) -> tuple[int, dict[str, Any]]:
        found = [_look(probe, tenant) for probe in probes]
        errors = ["probe_unavailable"] if any(one.status is ProbeStatus.UNAVAILABLE for one in found) else []
        try:
            seen = history.overview(tenant)
        except Exception as exc:  # noqa: BLE001 - what the probes found is shown all the same
            _log(exc)
            seen = None
            errors.append("ledger_unreadable")
        trouble = any(one.anomalies for one in found) or (seen and (seen.failed_targets or seen.chronic_actions))
        return 503 if errors else 200, {
            **head, "status": "incomplete" if errors else "attention" if trouble else "no_known_problem",
            "evaluated_at": seen and seen.evaluated_at, "errors": errors, "limits": [*_LIMITS, "other_probes_not_run"],
            "probes": [_probe(one) for one in found],
            "anomalies": [{"kind": anomaly.kind, "target_key": anomaly.target_key, "detail_code": anomaly.detail_code,
                           "count": anomaly.count} for one in found for anomaly in one.anomalies],
            "ledger": _ledger(seen) if seen else {"status": "unavailable", **dict.fromkeys(_LEDGER_KEYS)}}

    def events(query: _Query) -> tuple[int, dict[str, Any]]:
        limit = int(query.get("limit", "50"))
        before = _position(query["cursor"]) if "cursor" in query else None
        rows = history.events(tenant, limit=limit + 1, before=before)  # one more shows whether there is a next page
        page = rows[:limit]
        return 200, {
            **head, "limits": _LIMITS, "events": [row.model_dump(exclude={"tenant_id", "note"}) for row in page],
            "next_cursor": _cursor(page[-1].occurred_at, page[-1].event_id) if len(rows) > limit else None}

    def guarded(work: Callable[[_Query], tuple[int, dict[str, Any]]], *names: str) -> Callable[[Request], Response]:
        def route(request: Request) -> Response:  # not async: FastAPI runs it in its thread pool
            try:
                session = resolve_web_session(auth, request)
                if session is None:
                    return json_error(401, "the owner's login session is required")
                if (session.tenant_id, session.email) != owner:
                    return json_error(403, "only the owner may do this")
                given = request.query_params.multi_items()
                query = dict(given)
                if len(query) != len(given) or not all(name in names and _VALID[name](query[name]) for name in query):
                    return json_error(422, f"the request takes only valid {' and '.join(names)}" if names
                                      else "the request takes no parameters")
                # Taken and given back in this thread: a client that goes away does not free the place of a query that runs.
                if not readers.acquire(blocking=False):
                    return json_error(429, "too many requests are reading; try again soon", {"Retry-After": "5"})
                try:
                    status, content = work(query)
                finally:
                    readers.release()
                return secure(JSONResponse(jsonable_encoder(content), status_code=status))
            except Exception as exc:  # noqa: BLE001
                _log(exc)
                return json_error(503, "the request could not be completed")
        return route

    app.add_api_route(f"{PREFIX}/summary", guarded(summary), methods=["GET"], include_in_schema=False, response_model=None)
    app.add_api_route(
        f"{PREFIX}/events", guarded(events, "limit", "cursor"), methods=["GET"], include_in_schema=False, response_model=None)


def _log(exc: Exception) -> None:
    """Only the type: the message can hold a row, an address or a password."""
    logger.warning("healing request failed: %s", type(exc).__name__)


def _probe(found: HealthProbeResult) -> dict[str, Any]:
    return {"probe": found.probe, "status": found.status, "anomaly_count": len(found.anomalies),
            "examined": found.examined, "truncated": found.truncated}


def _ledger(seen: HealingOverview) -> dict[str, Any]:
    def state(breaker: CircuitBreakerState) -> str:
        if breaker.open:
            return "open"
        return "waiting" if breaker.retry_after and seen.evaluated_at < breaker.retry_after else "retry_allowed"

    targets = [{"action_kind": one.breaker.action, "target_key": one.breaker.target_key, "state": state(one.breaker),
                "consecutive_failures": one.breaker.consecutive_failures, "unfinished_attempts": one.unfinished_attempts,
                "retry_after": one.breaker.retry_after} for one in seen.failed_targets]
    targets.sort(key=lambda target: (_STATES.index(target["state"]), target["action_kind"], target["target_key"]))
    counts = Counter(target["state"] for target in targets)
    return {"status": "read", "last_event_at": seen.last_event_at, **{name: counts[name] for name in _STATES},
            "targets": targets[:_MAX_TARGETS], "truncated": len(targets) > _MAX_TARGETS,
            "chronic_actions": sorted(seen.chronic_actions)}


def _cursor(at: datetime, event_id: UUID) -> str:
    """Not signed: the tenant is a condition of every query, so another cursor only moves the page."""
    return f"{(at - _EPOCH) // timedelta(microseconds=1)}.{event_id.hex}"


def _position(cursor: str) -> tuple[datetime, UUID] | None:
    if not re.fullmatch(r"-?[0-9]{1,18}\.[0-9a-f]{32}", cursor):
        return None
    microseconds, event_id = cursor.split(".")
    try:
        return _EPOCH + timedelta(microseconds=int(microseconds)), UUID(event_id)
    except OverflowError:
        return None


_VALID: dict[str, Callable[[str], object]] = {
    "limit": re.compile(r"[1-9][0-9]?|100").fullmatch,
    "cursor": _position,
}
