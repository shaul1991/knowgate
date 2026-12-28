"""Contracts of the compiled wiki and of the live tools. Nothing here reads a store, the clock or the network.

A wiki page is derived: it holds claims that point at a span of a source document, and it is only as visible as
those sources are right now. A live tool returns one reading with the time of its observation.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, date, datetime, timedelta
from enum import StrEnum
from typing import Annotated, Literal, Protocol, Self
from uuid import UUID

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictFloat,
    StrictInt,
    StringConstraints,
    ValidationError,
    model_validator,
)

from knowgate.domain.models import (
    DocumentRecord,
    DocumentStatus,
    DriftStatus,
    KnowledgeTier,
    Principal,
)

DERIVED_WIKI = "derived_wiki"  # source_type of anything written from a wiki page; never compiled again
UNKNOWN_DATE = "unknown_date"
RESERVED_WORKSPACES = frozenset({"auto", "all"})  # ways to search several workspaces; a live tool needs one
CLOCK_SKEW = timedelta(seconds=5)  # how far ahead the clock of a tool may run

Digest = Annotated[str, StringConstraints(pattern=r"^sha256:[0-9a-f]{64}$")]
Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]
Line = Annotated[str, StringConstraints(pattern=r"^[^\x00-\x1f\x7f\x85\u2028\u2029]{1,200}$")]
ToolName = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_.-]{0,63}$")]


# Not mcp-sha256:, sync-sha256:, ext-sha256: or github-pending:, which stand for text without a known commit.
_COMMIT = re.compile(r"(?!0+\Z)[0-9a-f]{7,64}")  # Git writes "no commit" as all zeros


def to_utc(moment: datetime) -> datetime:
    """Python compares and subtracts two times of one zone by the clock on the wall, which jumps twice a year."""
    if moment.utcoffset() is None:
        raise ValueError("a time needs a time zone")
    return moment.astimezone(UTC)


Moment = Annotated[AwareDatetime, AfterValidator(to_utc)]


def digest_of(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


class Value(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", revalidate_instances="always", allow_inf_nan=False)


def is_derived(doc: DocumentRecord) -> bool:
    return doc.source_type.strip().casefold() == DERIVED_WIKI


class SourceTrust(StrEnum):
    """Set from the record of the document. Its text and the compiler have no say."""

    VERIFIED = "verified"  # the latest commit is the verified one
    UNVERIFIED = "unverified"


class WikiAclGroup(Value):
    """Everything that decides who may read a document. Only sources with an equal group share a page."""

    tenant_id: str
    workspace_id: str
    tier: KnowledgeTier
    owner_id: str
    allowed_roles: tuple[str, ...] = ()
    scope_labels: tuple[tuple[str, str], ...] = ()

    @model_validator(mode="before")
    @classmethod
    def _canonical(cls, data: object) -> object:
        if isinstance(data, Mapping):
            labels = data.get("scope_labels", ())
            return {**data, "allowed_roles": tuple(sorted(set(data.get("allowed_roles", ())))),
                    "scope_labels": tuple(sorted(labels.items() if isinstance(labels, Mapping) else labels))}
        return data

    @classmethod
    def of(cls, doc: DocumentRecord) -> Self:
        return cls(tenant_id=doc.tenant_id, workspace_id=doc.workspace_id, tier=doc.tier, owner_id=doc.owner_id,
                   allowed_roles=doc.allowed_roles, scope_labels=doc.scope_labels)

    @property
    def signature(self) -> str:
        return digest_of(self.model_dump_json())

    @property
    def page_id(self) -> str:
        return "wiki-" + self.signature.removeprefix("sha256:")[:32]

    def allows(self, principal: Principal) -> bool:
        """The row policy of the repositories, for a whole document. A test compares it with memory_repo."""
        if (self.tenant_id, self.workspace_id) != (principal.tenant_id, principal.workspace_id):
            return False
        if any(principal.context.get(key) != value for key, value in self.scope_labels):
            return False
        if self.tier == KnowledgeTier.COMPANY:
            return True
        if self.tier == KnowledgeTier.PERSONAL:
            return self.owner_id == principal.user_id
        return bool(set(self.allowed_roles) & set(principal.roles))


class SourceRef(Value):
    """The state of a source that a page was compiled from. Any difference hides the page."""

    source_id: UUID
    source_sha: Digest
    tenant_id: str
    workspace_id: str
    acl_signature: Digest
    status: DocumentStatus
    effective_date: date | None
    trust_level: SourceTrust  # it decides between claims, so a change of it needs a new page

    @classmethod
    def of(cls, doc: DocumentRecord, text: str) -> Self:
        sha = doc.verified_commit_sha or ""
        verified = (_COMMIT.fullmatch(sha) and sha == doc.latest_code_sha and doc.drift_status == DriftStatus.SYNCED
                    and not is_derived(doc))
        return cls(
            source_id=doc.id, source_sha=digest_of(text), tenant_id=doc.tenant_id, workspace_id=doc.workspace_id,
            acl_signature=WikiAclGroup.of(doc).signature, status=doc.status, effective_date=doc.effective_date,
            trust_level=SourceTrust.VERIFIED if verified else SourceTrust.UNVERIFIED)


class ClaimDraft(Value):
    """All that a compiler may say. Access, trust, dates and promotion are not fields, so a draft with one fails."""

    subject: Text
    value: Text
    excerpt: Text  # word for word from the source, with the subject and its whole value in one clause


class WikiClaim(Value):
    subject: Text
    value: Text  # may hold {{metric:<tool>}}, which is filled in for each reader and never stored
    source_id: UUID
    source_sha: Digest
    excerpt_start: Annotated[int, Field(ge=0)]  # characters into the source, around the clause that states the claim
    excerpt_end: Annotated[int, Field(gt=0)]
    excerpt_digest: Digest
    effective_date: date | Literal["unknown_date"]
    observed_at: Moment
    trust_level: SourceTrust


class WikiConflict(Value):
    """Claims about one subject that the rules could not decide between. Nobody picked one."""

    subject: Text
    claims: Annotated[tuple[WikiClaim, ...], Field(min_length=2)]


class CompilerIdentity(Value):
    compiler_version: Line
    model_id: Line
    prompt_digest: Digest


class WikiPage(Value):
    page_id: str
    group: WikiAclGroup
    input_digest: Digest
    compiler: CompilerIdentity
    sources: Annotated[tuple[SourceRef, ...], Field(min_length=1)]
    claims: tuple[WikiClaim, ...]
    conflicts: tuple[WikiConflict, ...]
    scheduled_claims: tuple[WikiClaim, ...]  # they take effect on a later day
    superseded: tuple[WikiClaim, ...]  # an older or less certain claim lost to one in `claims` or `conflicts`

    def every_claim(self) -> Iterable[WikiClaim]:
        yield from self.claims
        yield from self.scheduled_claims
        yield from self.superseded
        for conflict in self.conflicts:
            yield from conflict.claims


def input_digest(sources: Iterable[SourceRef], compiler: CompilerIdentity) -> str:
    refs = [ref.model_dump(mode="json") for ref in sorted(sources, key=lambda ref: str(ref.source_id))]
    return digest_of(json.dumps([refs, compiler.model_dump(mode="json")], sort_keys=True))


class SourceChange(Value):
    source_id: UUID
    page_id: str
    kind: Literal["added", "changed", "removed"]


class CompilePlan(Value):
    """What a run would do. `extract` lists the compiler calls, one for each new or changed source."""

    compile: tuple[str, ...]
    reuse: tuple[str, ...]
    remove: tuple[str, ...]
    extract: tuple[UUID, ...]
    changes: tuple[SourceChange, ...]
    skipped: dict[UUID, Literal["derived_wiki", "no_text"]]


class RejectedClaim(Value):
    source_id: UUID
    reason: Literal["invalid_draft", "excerpt_not_in_source", "pair_not_in_excerpt"]


class CompileReport(Value):
    plan: CompilePlan
    compiled: tuple[str, ...]
    failed: dict[str, str]  # page to error type; the old page stays and is hidden if its sources changed
    compiler_calls: int
    rejected: tuple[RejectedClaim, ...]


class KnowledgeCompilerPort(Protocol):
    """Reads claims out of the text of one source. It never sees a second source or who may read this one."""

    @property
    def identity(self) -> CompilerIdentity: ...

    def extract(self, text: str) -> Sequence[ClaimDraft]: ...


class LiveToolSpec(Value):
    name: ToolName
    title: Line
    unit: Annotated[str, StringConstraints(pattern=r"^[^\x00-\x1f\x7f]{0,32}$")]
    access: WikiAclGroup
    match_terms: Annotated[tuple[Line, ...], Field(min_length=1)]  # a question must contain all of them
    read_only: Literal[True]
    timeout_seconds: Annotated[float, Field(gt=0, le=30)]
    max_age_seconds: Annotated[float, Field(gt=0)]


class LiveReading(Value):
    value: StrictInt | StrictFloat | Line
    unit: str
    observed_at: Moment
    source: Line  # the system that was read
    fresh_until: Moment | None = None  # set by checked_reading, whatever the tool says

    def describe(self) -> str:
        amount = f"{self.value} {self.unit}".strip()
        return f"{amount} (관측 시각: {self.observed_at.isoformat()}, 출처: {self.source})"


class LiveToolPort(Protocol):
    @property
    def spec(self) -> LiveToolSpec: ...

    def read(self, principal: Principal, args: Mapping[str, str]) -> LiveReading: ...


class LiveToolError(Exception):
    """No usable reading. `code` is for the trace; the person who asked gets one neutral message."""

    def __init__(self, code: Literal["no_tool", "denied", "busy", "timeout", "failed", "invalid", "stale"]) -> None:
        super().__init__(code)
        self.code = code


def checked_reading(spec: LiveToolSpec, reading: object, now: datetime) -> LiveReading:
    """The reading if it is well formed, in the unit of the tool and fresh. Raises LiveToolError otherwise."""
    if not isinstance(reading, LiveReading):
        raise LiveToolError("invalid")
    try:
        reading = LiveReading.model_validate(reading)
        fresh_until = reading.observed_at + timedelta(seconds=spec.max_age_seconds)
    except (ValidationError, OverflowError):
        raise LiveToolError("invalid") from None
    if reading.unit != spec.unit:
        raise LiveToolError("invalid")
    now = to_utc(now)
    if now > fresh_until or reading.observed_at - now > CLOCK_SKEW:
        raise LiveToolError("stale")
    return reading.model_copy(update={"fresh_until": fresh_until})
