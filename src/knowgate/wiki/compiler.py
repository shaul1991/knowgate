"""Compile pages from the active documents of one workspace.

The compiler port reads one source at a time and its claims are kept on the page, so a changed document costs one
call, and text in one document cannot influence the claims of another. Merging the claims is plain code.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from datetime import datetime
from itertools import islice
from typing import NamedTuple

from pydantic import ValidationError

from knowgate.domain.knowledge_engine import (
    UNKNOWN_DATE,
    ClaimDraft,
    CompilePlan,
    CompileReport,
    CompilerIdentity,
    KnowledgeCompilerPort,
    RejectedClaim,
    SourceChange,
    SourceRef,
    WikiAclGroup,
    WikiClaim,
    WikiPage,
    digest_of,
    input_digest,
    is_derived,
    to_utc,
)
from knowgate.domain.models import DocumentStatus
from knowgate.wiki.store import WikiStore, resolve, subject_key

Sources = dict[SourceRef, str]


MAX_CLAUSE = 2000  # characters, as in an excerpt; a longer clause cannot be evidence
MAX_SEPARATORS = 8  # in one clause; later ones belong to the value
_BREAK = re.compile(r"[\n\r;；]+|(?<![.!?。])[.!?。]+(?=\s|$)|$")  # not the point in 0.42 or v1.6.1
_SEPARATOR = re.compile(r"\s*[:=：＝]\s*|\s+(?:is|are)\s+|(?:은|는|이|가)\s+")
_BULLET = re.compile(r"\s*(?:(?:[-*+>]|\d+[.)])\s+)?")
_MARKUP = re.compile(r"(\*\*|__|`)(.+?)\1")
_ENDING = re.compile(r"(?:입니다)?[\s.!?。]*$")


class Statement(NamedTuple):
    start: int
    end: int
    value: str


def _clauses(text: str) -> Iterator[tuple[int, str]]:
    """The parts between line ends, semicolons and ends of sentences, with their places. Extraction and evidence share
    them, without bullets, the space around them and the punctuation at the end."""
    done = 0
    for match in _BREAK.finditer(text):
        start = _BULLET.match(text, done, match.start()).end()
        clause = text[start:match.start()].rstrip(" \t.!?。")
        if clause and len(clause) <= MAX_CLAUSE:
            yield start, clause
        done = match.end()


def _plain(text: str) -> str:
    return " ".join(_MARKUP.sub(r"\2", text).split())


def _value(text: str) -> str:
    return _ENDING.sub("", text)


def _statements(text: str) -> dict[str, list[Statement]]:
    """Every "<subject>: <value>" of the text by subject, where nothing is left over on either side.

    Anything left over, such as another subject, a negation, a unit or more digits, would change what the source says.
    """
    found: dict[str, list[Statement]] = {}
    for start, clause in _clauses(text):
        plain = _plain(clause)
        for separator in islice(_SEPARATOR.finditer(plain), MAX_SEPARATORS):
            if value := _value(plain[separator.end():]):
                found.setdefault(subject_key(plain[:separator.start()]), []).append(
                    Statement(start, start + len(clause), value))
    return found


def _evidence(text: str, statements: dict[str, list[Statement]], draft: ClaimDraft) -> Statement | None:
    """A statement of the claim that lies inside the excerpt as a whole, so a cut excerpt proves nothing."""
    size, value = len(draft.excerpt), _value(_plain(draft.value))
    candidates = statements.get(subject_key(_plain(draft.subject)), [])
    for item in candidates:
        if value == item.value and text.find(draft.excerpt, max(0, item.end - size), item.start + size) >= 0:
            candidates.remove(item)  # to the end of the line: the same words again are the next place that says so
            candidates.append(item)
            return item
    return None


class WikiCompiler:
    def __init__(
        self, store: WikiStore, extractor: KnowledgeCompilerPort, now: Callable[[], datetime] | None = None
    ) -> None:
        self._store = store
        self._extractor = extractor
        self._now = now or store.now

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
                    statements = _statements(text)
                    for draft in self._extractor.extract(text):
                        claim = self._claim(ref, text, statements, draft)
                        (rejected if isinstance(claim, RejectedClaim) else claims).append(claim)
            except Exception as error:  # noqa: BLE001 - one page that fails must not stop the others
                failed[group.page_id] = type(error).__name__
                continue
            self._store.put(WikiPage(
                page_id=group.page_id, group=group, input_digest=input_digest(sources, identity), compiler=identity,
                sources=tuple(sources), **resolve(claims, to_utc(self._now()).date())))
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
            if is_derived(doc):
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

    def _claim(
        self, ref: SourceRef, text: str, statements: dict[str, list[Statement]], draft: object
    ) -> WikiClaim | RejectedClaim:
        """A claim with evidence that is really in the source. Everything but the words comes from the record."""
        try:
            draft = ClaimDraft.model_validate(draft)
        except ValidationError:
            return RejectedClaim(source_id=ref.source_id, reason="invalid_draft")
        if draft.excerpt not in text:
            return RejectedClaim(source_id=ref.source_id, reason="excerpt_not_in_source")
        evidence = _evidence(text, statements, draft)
        if evidence is None:
            return RejectedClaim(source_id=ref.source_id, reason="pair_not_in_excerpt")
        return WikiClaim(
            subject=draft.subject, value=_value(draft.value), source_id=ref.source_id, source_sha=ref.source_sha,
            excerpt_start=evidence.start, excerpt_end=evidence.end,
            excerpt_digest=digest_of(text[evidence.start:evidence.end]),
            effective_date=ref.effective_date or UNKNOWN_DATE, observed_at=self._now(), trust_level=ref.trust_level)


def _known(page: WikiPage | None, identity: CompilerIdentity) -> tuple[SourceRef, ...]:
    """Sources whose claims this compiler has read already."""
    return page.sources if page is not None and page.compiler == identity else ()


class KeyValueExtractor:
    """Reads `subject: value` clauses without a model. Enough to measure pages, access and cost."""

    identity = CompilerIdentity(compiler_version="key-value.v3", model_id="none", prompt_digest=digest_of(""))
    _PAIR = re.compile(r"([^:|#]{1,80}?)[ \t]*:[ \t]+(\S.{0,500})")

    def extract(self, text: str) -> list[ClaimDraft]:
        return [ClaimDraft(subject=match[1], value=match[2], excerpt=match[0]) for _, clause in _clauses(text)
                if (match := self._PAIR.fullmatch(clause))]
