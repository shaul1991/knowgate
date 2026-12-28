"""The tools an installation registers, and the guards around each read: access, time limit and freshness."""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterable, Mapping
from contextlib import suppress
from datetime import UTC, datetime

from knowgate.adapters.tools.empty_registry import (
    asks_about_now,
    is_live_query,
    live_clauses,
    names_live_value,
    normalized,
)
from knowgate.domain.knowledge_engine import (
    RESERVED_WORKSPACES,
    LiveReading,
    LiveToolError,
    LiveToolPort,
    LiveToolSpec,
    checked_reading,
)
from knowgate.domain.models import Principal

MAX_READS_PER_TOOL = 4  # a read that hangs keeps its thread, so this also bounds the threads of a broken tool


def _matches(spec: LiveToolSpec, text: str) -> bool:
    return all(normalized(term) in text for term in spec.match_terms)


def _allows(spec: LiveToolSpec, principal: Principal) -> bool:
    return principal.workspace_id not in RESERVED_WORKSPACES and spec.access.allows(principal)


class InMemoryLiveToolRegistry:
    def __init__(self, tools: Iterable[LiveToolPort] = (), *, now: Callable[[], datetime] | None = None) -> None:
        self._now = now or (lambda: datetime.now(UTC))
        self._tools: dict[str, tuple[LiveToolSpec, LiveToolPort, threading.BoundedSemaphore]] = {}
        for tool in tools:
            spec = LiveToolSpec.model_validate(tool.spec)  # kept, so a tool cannot loosen its limits later
            if spec.name in self._tools:
                raise ValueError(f"live tool registered twice: {spec.name}")
            self._tools[spec.name] = (spec, tool, threading.BoundedSemaphore(MAX_READS_PER_TOOL))

    def available_tools(self) -> list[str]:
        return sorted(self._tools)

    def is_live_query(self, query: str) -> bool:
        """Also true for "<what a tool measures> now", in any order and whoever asks."""
        text = " ".join(live_clauses(query))
        return is_live_query(query) or (
            asks_about_now(text) and any(_matches(spec, text) for spec, _, _ in self._tools.values()))

    def find_live_tool(self, principal: Principal, query: str) -> LiveToolSpec | None:
        """The one tool that fits every live clause. What another clause names does not choose a tool."""
        clauses = live_clauses(query)
        asked = [clause for clause in clauses if names_live_value(clause)] or [" ".join(clauses)]
        found = [spec for spec, _, _ in self._tools.values()
                 if _allows(spec, principal) and all(_matches(spec, clause) for clause in asked)]
        return found[0] if len(found) == 1 else None

    def read_live(self, principal: Principal, name: str, args: Mapping[str, str]) -> LiveReading:
        if name not in self._tools:
            raise LiveToolError("no_tool")
        spec, tool, slots = self._tools[name]
        if not _allows(spec, principal):
            raise LiveToolError("denied")
        if not slots.acquire(blocking=False):
            raise LiveToolError("busy")
        result: list[object] = []
        asked_by, arguments = principal.model_copy(deep=True), dict(args)  # the tool gets copies

        def run() -> None:
            try:
                with suppress(BaseException):  # no result is the failure; its text may hold internal details
                    result.append(tool.read(asked_by, arguments))
            finally:
                slots.release()

        # A daemon thread, because an executor would wait for a hanging read when the process ends.
        thread = threading.Thread(target=run, name=f"live-tool-{name}", daemon=True)
        try:
            thread.start()
        except RuntimeError:
            slots.release()
            raise LiveToolError("failed") from None
        thread.join(spec.timeout_seconds)
        if thread.is_alive():
            raise LiveToolError("timeout")
        if not result:
            raise LiveToolError("failed")
        return checked_reading(spec, result[0], self._now())


class FixedMetricTool:
    """A tool with a set reading, for tests and demos."""

    def __init__(self, spec: LiveToolSpec, reading: LiveReading) -> None:
        self.spec = spec
        self.reading = reading
        self.calls = 0

    def read(self, principal: Principal, args: Mapping[str, str]) -> LiveReading:
        self.calls += 1
        return self.reading
