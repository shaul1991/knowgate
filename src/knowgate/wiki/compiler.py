"""Compile pages from the active documents of one workspace.

The compiler port reads one source at a time and its claims are kept on the page, so a changed document costs one
call, and text in one document cannot influence the claims of another. Merging the claims is plain code.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable
from datetime import UTC, date, datetime

from pydantic import ValidationError

from knowgate.domain.knowledge_engine import (
    DERIVED_WIKI,
    UNKNOWN_DATE,
    ClaimDraft,
    CompilePlan,
    CompileReport,
    CompilerIdentity,
    KnowledgeCompilerPort,
    RejectedClaim,
    SourceChange,
    SourceRef,
    SourceTrust,
    WikiAclGroup,
    WikiClaim,
    WikiConflict,
    WikiPage,
    digest_of,
    input_digest,
)
from knowgate.domain.models import DocumentStatus
from knowgate.wiki.store import WikiStore

Sources = dict[SourceRef, str]


def _key(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def _beats(winner: WikiClaim, loser: WikiClaim) -> bool:
    """A verified claim beats an unverified one, unless only the loser says when it applies."""
    return (winner.trust_level == SourceTrust.VERIFIED and loser.trust_level != SourceTrust.VERIFIED
            and (winner.effective_date != UNKNOWN_DATE or loser.effective_date == UNKNOWN_DATE))


def resolve(
    claims: list[WikiClaim], today: date
) -> tuple[tuple[WikiClaim, ...], tuple[WikiConflict, ...], tuple[WikiClaim, ...]]:
    """Current claims, conflicts and superseded claims. First the latest date in effect, then verified sources.

    A claim without a date is neither newer nor older than another, and one with a date to come has not replaced
    anything yet. Both stay, so a different value next to them is a conflict.
    """
    subjects: dict[str, list[WikiClaim]] = {}
    for claim in claims:
        subjects.setdefault(_key(claim.subject), []).append(claim)
    current: list[WikiClaim] = []
    conflicts: list[WikiConflict] = []
    superseded: list[WikiClaim] = []
    for group in subjects.values():
        future = [c for c in group if c.effective_date != UNKNOWN_DATE and c.effective_date > today]
        latest = max((c.effective_date for c in group if c.effective_date != UNKNOWN_DATE and c not in future),
                     default=None)
        present = [c for c in group if c.effective_date in (UNKNOWN_DATE, latest)]
        if len({_key(c.value) for c in present}) > 1:
            present = [c for c in present if not any(_beats(other, c) for other in present)]
        kept = [c for c in group if c in present or c in future]
        superseded += [c for c in group if c not in kept]
        if len({_key(c.value) for c in kept}) > 1:
            conflicts.append(WikiConflict(subject=kept[0].subject, claims=tuple(kept)))
        else:
            current += kept
    return tuple(current), tuple(conflicts), tuple(superseded)


class WikiCompiler:
    def __init__(
        self, store: WikiStore, extractor: KnowledgeCompilerPort, now: Callable[[], datetime] | None = None
    ) -> None:
        self._store = store
        self._extractor = extractor
        self._now = now or (lambda: datetime.now(UTC))

    def plan(self, tenant_id: str, workspace_id: str) -> CompilePlan:
        """What compile() would do and how many calls it would cost. Changes nothing."""
        return self._survey(tenant_id, workspace_id)[0]

    def compile(self, tenant_id: str, workspace_id: str) -> CompileReport:
        identity = self._extractor.identity
        plan, groups = self._survey(tenant_id, workspace_id)
        stored = self._store.stored(tenant_id, workspace_id)
        for page_id in plan.remove:
            self._store.remove(page_id)
        compiled: list[str] = []
        failed: dict[str, str] = {}
        rejected: list[RejectedClaim] = []
        calls = 0
        for group, sources in groups.items():
            if group.page_id not in plan.compile:
                continue
            old = stored.get(group.page_id)
            claims: list[WikiClaim] = []
            try:
                for ref, text in sources.items():
                    if ref in _known(old, identity):
                        claims += [c for c in old.every_claim() if c.source_id == ref.source_id]
                        continue
                    calls += 1
                    for draft in self._extractor.extract(text):
                        claim = self._claim(ref, text, draft)
                        (rejected if isinstance(claim, RejectedClaim) else claims).append(claim)
            except Exception as error:  # noqa: BLE001 - one page that fails must not stop the others
                failed[group.page_id] = type(error).__name__
                continue
            current, conflicts, superseded = resolve(claims, self._now().astimezone(UTC).date())
            self._store.put(WikiPage(
                page_id=group.page_id, group=group, input_digest=input_digest(sources, identity), compiler=identity,
                sources=tuple(sources), claims=current, conflicts=conflicts, superseded=superseded))
            compiled.append(group.page_id)
        return CompileReport(plan=plan, compiled=tuple(compiled), failed=failed, compiler_calls=calls,
                             rejected=tuple(rejected))

    def _survey(self, tenant_id: str, workspace_id: str) -> tuple[CompilePlan, dict[WikiAclGroup, Sources]]:
        identity = self._extractor.identity
        groups: dict[WikiAclGroup, Sources] = {}
        skipped: dict = {}
        docs = self._store.repo.list_documents(tenant_id=tenant_id, workspace_id=workspace_id)
        for doc in sorted(docs, key=lambda doc: str(doc.id)):
            if doc.status != DocumentStatus.ACTIVE:
                continue
            text = self._store.source_text(doc)
            if doc.source_type.strip().casefold() == DERIVED_WIKI:
                skipped[doc.id] = "derived_wiki"
            elif not text:
                skipped[doc.id] = "no_text"
            else:
                groups.setdefault(WikiAclGroup.of(doc), {})[SourceRef.of(doc, text)] = text

        stored = self._store.stored(tenant_id, workspace_id)
        before = {(page_id, ref.source_id): ref for page_id, page in stored.items() for ref in page.sources}
        after = {(group.page_id, ref.source_id): ref for group, sources in groups.items() for ref in sources}
        changes = [
            SourceChange(source_id=key[1], page_id=key[0],
                         kind="added" if key not in before else "removed" if key not in after else "changed")
            for key in sorted(before.keys() | after.keys(), key=str) if before.get(key) != after.get(key)]
        stale = {group.page_id: sources for group, sources in groups.items()
                 if group.page_id not in stored
                 or stored[group.page_id].input_digest != input_digest(sources, identity)}
        pages = {group.page_id for group in groups}
        plan = CompilePlan(
            compile=tuple(sorted(stale)), reuse=tuple(sorted(pages - stale.keys())),
            remove=tuple(sorted(stored.keys() - pages)), changes=tuple(changes), skipped=skipped,
            extract=tuple(ref.source_id for page_id, sources in stale.items() for ref in sources
                          if ref not in _known(stored.get(page_id), identity)))
        return plan, groups

    def _claim(self, ref: SourceRef, text: str, draft: object) -> WikiClaim | RejectedClaim:
        """A claim with evidence that is really in the source. Everything but the words comes from the record."""
        try:
            draft = ClaimDraft.model_validate(draft)
        except ValidationError:
            return RejectedClaim(source_id=ref.source_id, reason="invalid_draft")
        start = text.find(draft.excerpt)
        if start < 0:
            return RejectedClaim(source_id=ref.source_id, reason="excerpt_not_in_source")
        if draft.value not in draft.excerpt:
            return RejectedClaim(source_id=ref.source_id, reason="value_not_in_excerpt")
        return WikiClaim(
            subject=draft.subject, value=draft.value, source_id=ref.source_id, source_sha=ref.source_sha,
            excerpt_start=start, excerpt_digest=digest_of(draft.excerpt),
            effective_date=ref.effective_date or UNKNOWN_DATE, observed_at=self._now(), trust_level=ref.trust_level)


def _known(page: WikiPage | None, identity: CompilerIdentity) -> tuple[SourceRef, ...]:
    """Sources whose claims this compiler has read already."""
    return page.sources if page is not None and page.compiler == identity else ()


class KeyValueExtractor:
    """Reads `subject: value` lines without a model. Enough to measure pages, access and cost."""

    identity = CompilerIdentity(compiler_version="key-value.v1", model_id="none", prompt_digest=digest_of(""))
    _LINE = re.compile(r"^[ \t]*(?:[-*][ \t]+)?([^:\n|#]{1,80}?)[ \t]*:[ \t]+(\S[^\n]{0,500})$", re.MULTILINE)

    def extract(self, text: str) -> list[ClaimDraft]:
        return [ClaimDraft(subject=match[1], value=match[2], excerpt=match[0]) for match in self._LINE.finditer(text)
                if match[1].strip()]
