"""Compiled pages in memory, and the only way to read them: every read checks the sources again."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Iterable
from datetime import UTC, date, datetime
from typing import TypedDict

from knowgate.domain.knowledge_engine import (
    UNKNOWN_DATE,
    LiveReading,
    SourceRef,
    SourceTrust,
    WikiClaim,
    WikiConflict,
    WikiPage,
    is_derived,
    to_utc,
)
from knowgate.domain.models import DocumentRecord, Principal
from knowgate.domain.ports import KnowledgeRepositoryPort, ToolRegistryPort

METRIC = re.compile(r"\{\{metric:([a-z0-9][a-z0-9_.-]{0,63})\}\}")
MAX_METRICS_PER_READ = 8  # each may take the full time limit of its tool


def subject_key(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


class Judged(TypedDict):
    claims: tuple[WikiClaim, ...]
    conflicts: tuple[WikiConflict, ...]
    scheduled_claims: tuple[WikiClaim, ...]
    superseded: tuple[WikiClaim, ...]


def _beats(winner: WikiClaim, loser: WikiClaim) -> bool:
    """A verified claim beats an unverified one, unless only the loser says when it applies."""
    return (winner.trust_level == SourceTrust.VERIFIED and loser.trust_level != SourceTrust.VERIFIED
            and (winner.effective_date != UNKNOWN_DATE or loser.effective_date == UNKNOWN_DATE))


def resolve(claims: Iterable[WikiClaim], as_of: date) -> Judged:
    """What the claims say on a day: first the latest date in effect, then verified sources.

    A claim without a date is neither newer nor older than another, so a different value next to it is a conflict.
    """
    subjects: dict[str, list[WikiClaim]] = {}
    scheduled: list[WikiClaim] = []
    for claim in claims:
        if claim.effective_date != UNKNOWN_DATE and claim.effective_date > as_of:
            scheduled.append(claim)
        else:
            subjects.setdefault(subject_key(claim.subject), []).append(claim)
    current: list[WikiClaim] = []
    conflicts: list[WikiConflict] = []
    superseded: list[WikiClaim] = []
    for group in subjects.values():
        latest = max((c.effective_date for c in group if c.effective_date != UNKNOWN_DATE), default=None)
        kept = [c for c in group if c.effective_date in (UNKNOWN_DATE, latest)]
        if len({subject_key(c.value) for c in kept}) > 1:
            kept = [c for c in kept if not any(_beats(other, c) for other in kept)]
        superseded += [c for c in group if c not in kept]
        if len({subject_key(c.value) for c in kept}) > 1:
            conflicts.append(WikiConflict(subject=kept[0].subject, claims=tuple(kept)))
        else:
            current += kept
    return Judged(claims=tuple(current), conflicts=tuple(conflicts), scheduled_claims=tuple(scheduled),
                  superseded=tuple(superseded))


class WikiStore:
    def __init__(
        self,
        repo: KnowledgeRepositoryPort,
        tools: ToolRegistryPort,
        source_text: Callable[[DocumentRecord], str | None] = lambda doc: doc.raw_content,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        self.repo = repo
        self.source_text = source_text
        self._tools = tools
        self._now = now or (lambda: datetime.now(UTC))
        self._pages: dict[str, WikiPage] = {}

    def now(self) -> datetime:
        return self._now()

    def stored(self, tenant_id: str, workspace_id: str) -> dict[str, WikiPage]:
        """Pages as compiled, without any access check and as of that day. For the compiler only."""
        return {page_id: page for page_id, page in list(self._pages.items())
                if (page.group.tenant_id, page.group.workspace_id) == (tenant_id, workspace_id)}

    def put(self, page: WikiPage) -> None:
        self._pages[page.page_id] = page

    def remove(self, page_id: str) -> None:
        self._pages.pop(page_id, None)

    def list_pages(self, principal: Principal) -> list[str]:
        return sorted(page_id for page_id, page in list(self._pages.items()) if self._visible(page, principal))

    def read(self, principal: Principal, page_id: str) -> WikiPage | None:
        """The page as of today with its live values for this reader. Do not keep it: the next read may have to hide it.

        None is the same answer for missing, denied and outdated, also when a live value expired during this read."""
        page = self._pages.get(page_id)
        if page is None or not self._visible(page, principal):
            return None
        page = page.model_copy(update=resolve(page.every_claim(), to_utc(self._now()).date()))
        bound, readings = self._bind(page, principal)
        if not self._visible(page, principal):  # a source may have changed while the tools ran
            return None
        final_now = to_utc(self._now())
        if any(reading.fresh_until is None or final_now > reading.fresh_until for reading in readings):
            return None
        return bound

    def _visible(self, page: WikiPage, principal: Principal) -> bool:
        return page.group.allows(principal) and all(self._unchanged(ref) for ref in page.sources)

    def _unchanged(self, ref: SourceRef) -> bool:
        doc = self.repo.get_document(ref.source_id)
        text = self.source_text(doc) if doc is not None else None
        return doc is not None and text is not None and not is_derived(doc) and SourceRef.of(doc, text) == ref

    def _bind(self, page: WikiPage, principal: Principal) -> tuple[WikiPage, list[LiveReading]]:
        shown: dict[str, str] = {}
        readings: list[LiveReading] = []

        def metric(match: re.Match[str]) -> str:
            name = match[1]
            if name not in shown:
                shown[name] = f"[실시간 값 확인 불가: {name}]"
                reading = self._live(principal, name) if len(shown) <= MAX_METRICS_PER_READ else None
                if reading is not None:
                    shown[name] = reading.describe()
                    readings.append(reading)
            return shown[name]

        def fill(claims: tuple[WikiClaim, ...]) -> tuple[WikiClaim, ...]:
            return tuple(claim.model_copy(update={"value": METRIC.sub(metric, claim.value)}) for claim in claims)

        filled = page.model_copy(update={
            "claims": fill(page.claims),
            "scheduled_claims": fill(page.scheduled_claims),
            "superseded": fill(page.superseded),
            "conflicts": tuple(item.model_copy(update={"claims": fill(item.claims)}) for item in page.conflicts),
        })
        return filled, readings

    def _live(self, principal: Principal, name: str) -> LiveReading | None:
        try:
            return self._tools.read_live(principal, name, {})
        except Exception:  # noqa: BLE001 - whatever went wrong, the page shows that there is no value
            return None
