"""Compiled pages in memory, and the only way to read them: every read checks the sources again."""

from __future__ import annotations

import re
from collections.abc import Callable

from knowgate.domain.knowledge_engine import (
    SourceRef,
    WikiClaim,
    WikiPage,
)
from knowgate.domain.models import DocumentRecord, Principal
from knowgate.domain.ports import KnowledgeRepositoryPort, ToolRegistryPort

METRIC = re.compile(r"\{\{metric:([a-z0-9][a-z0-9_.-]{0,63})\}\}")
MAX_METRICS_PER_READ = 8  # each may take the full time limit of its tool


class WikiStore:
    def __init__(
        self,
        repo: KnowledgeRepositoryPort,
        tools: ToolRegistryPort,
        source_text: Callable[[DocumentRecord], str | None] = lambda doc: doc.raw_content,
    ) -> None:
        self.repo = repo
        self.source_text = source_text
        self._tools = tools
        self._pages: dict[str, WikiPage] = {}

    def stored(self, tenant_id: str, workspace_id: str) -> dict[str, WikiPage]:
        """Pages as compiled, without any access check. For the compiler only."""
        return {page_id: page for page_id, page in list(self._pages.items())
                if (page.group.tenant_id, page.group.workspace_id) == (tenant_id, workspace_id)}

    def put(self, page: WikiPage) -> None:
        self._pages[page.page_id] = page

    def remove(self, page_id: str) -> None:
        self._pages.pop(page_id, None)

    def list_pages(self, principal: Principal) -> list[str]:
        return sorted(page_id for page_id, page in list(self._pages.items()) if self._visible(page, principal))

    def read(self, principal: Principal, page_id: str) -> WikiPage | None:
        """The page with its live values for this reader. None is the same answer for missing, denied and outdated.
        Do not keep the result: the next read may have to hide it."""
        page = self._pages.get(page_id)
        if page is None or not self._visible(page, principal):
            return None
        bound = self._bind(page, principal)
        return bound if self._visible(page, principal) else None  # a source may have changed while the tools ran

    def _visible(self, page: WikiPage, principal: Principal) -> bool:
        return page.group.allows(principal) and all(self._unchanged(ref) for ref in page.sources)

    def _unchanged(self, ref: SourceRef) -> bool:
        doc = self.repo.get_document(ref.source_id)
        text = self.source_text(doc) if doc is not None else None
        return doc is not None and text is not None and SourceRef.of(doc, text) == ref

    def _bind(self, page: WikiPage, principal: Principal) -> WikiPage:
        shown: dict[str, str] = {}

        def metric(match: re.Match[str]) -> str:
            name = match[1]
            if name not in shown:
                shown[name] = f"[실시간 값 확인 불가: {name}]"
                if len(shown) <= MAX_METRICS_PER_READ:
                    shown[name] = self._live(principal, name) or shown[name]
            return shown[name]

        def fill(claims: tuple[WikiClaim, ...]) -> tuple[WikiClaim, ...]:
            return tuple(claim.model_copy(update={"value": METRIC.sub(metric, claim.value)}) for claim in claims)

        return page.model_copy(update={
            "claims": fill(page.claims),
            "superseded": fill(page.superseded),
            "conflicts": tuple(item.model_copy(update={"claims": fill(item.claims)}) for item in page.conflicts),
        })

    def _live(self, principal: Principal, name: str) -> str | None:
        try:
            return self._tools.read_live(principal, name, {}).describe()
        except Exception:  # noqa: BLE001 - whatever went wrong, the page shows that there is no value
            return None
