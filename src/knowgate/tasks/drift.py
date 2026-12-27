"""Decide whether a code change makes one shared document's drift metadata out of date.

`assess_drift` reads no clock, database or network. The host gathers the facts: a git-sync signal, its own
observation of the repository, and a snapshot of the document stamped with the database clock. Anything
missing or contradictory blocks the refresh. Only `refreshable` lets a caller go on to
adapters/storage/drift_refresh.py, which judges the locked row again with `reassess` before it writes.

fresh        the document was verified at this very commit
no_match     the change does not concern the document, or the document is outside the cycle's reach
refreshable  the document should be marked stale_suspected at this commit
review       a person has to look: a protected row, rewritten history or unusable document metadata
stale_input  the facts cannot be used; collect new ones
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any
from uuid import UUID

from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.domain.models import (
    GITHUB_PENDING_PREFIX,
    DocumentRecord,
    DocumentStatus,
    DriftStatus,
    GitSyncSignal,
    KnowledgeTier,
)
from knowgate.tasks.cycle_types import _COMMIT_RE, DriftOutcome, RunRef
from knowgate.tasks.plan import PlanPathError, normalize_write_path

MAX_OBSERVATION_AGE = timedelta(seconds=300)
SHARED_TIERS = (KnowledgeTier.GROUP, KnowledgeTier.COMPANY)
_ROOT = "repo/"  # the matcher strips leading dots and slashes, so '.env' and 'env' would be one file without this


class RangeStatus(StrEnum):
    EXACT = "exact"
    UNKNOWN = "unknown"


class Ancestry(StrEnum):
    DESCENDANT = "descendant"
    DIVERGED = "diverged"
    UNKNOWN = "unknown"


def _check_types(value: Any, **expected: type | tuple[type, ...]) -> None:
    """Exact types: a subclass could compare equal to anything."""
    for name, types in expected.items():
        if type(getattr(value, name)) not in (types if isinstance(types, tuple) else (types,)):
            raise TypeError(f"{name} has the wrong type: {getattr(value, name)!r}")


def _check_items(value: Any, name: str, kind: type) -> None:
    items = getattr(value, name)
    if type(items) is not tuple or any(type(item) is not kind for item in items):
        raise TypeError(f"{name} must be a tuple of {kind.__name__}")


def _check_aware(name: str, value: datetime) -> None:
    if value.utcoffset() is None:
        raise ValueError(f"{name} needs a time zone")


@dataclass(frozen=True, slots=True)
class PathChange:
    """One changed path. A rename or copy also names the side it came from; a delete names the path that is gone."""

    path: str
    old_path: str | None = None

    def __post_init__(self) -> None:
        _check_types(self, path=str, old_path=(str, type(None)))


@dataclass(frozen=True, slots=True)
class DriftObservation:
    """What the host itself saw in the repository, and on whose authority. A git-sync payload proves none of it."""

    tenant_id: str
    workspace_id: str
    authorized: bool  # the caller administers this workspace
    rule_enabled: bool  # the tenant's drift rule is on
    repo: str
    branch: str
    base_sha: str
    head_sha: str
    remote_head_sha: str  # the branch's head at observed_at
    range_status: RangeStatus
    chunks: tuple[int, ...]  # the indexes of the signal's parts, in the order they were joined
    chunk_total: int
    changes: tuple[PathChange, ...]  # everything base_sha..head_sha touched
    previous_sha: str | None  # the document's last known commit, which `ancestry` was worked out for
    ancestry: Ancestry  # head_sha against base_sha and previous_sha; descendant only if it holds for both
    observed_at: datetime

    def __post_init__(self) -> None:
        _check_types(
            self, authorized=bool, rule_enabled=bool, range_status=RangeStatus, chunk_total=int, ancestry=Ancestry,
            previous_sha=(str, type(None)), observed_at=datetime,
            **dict.fromkeys(("tenant_id", "workspace_id", "repo", "branch", "base_sha", "head_sha", "remote_head_sha"), str),
        )
        _check_items(self, "chunks", int)
        _check_items(self, "changes", PathChange)
        _check_aware("observed_at", self.observed_at)


@dataclass(frozen=True, slots=True)
class DriftSnapshot:
    """The document columns a refresh depends on, as one read saw them. read_at is the database clock of that read."""

    tenant_id: str
    workspace_id: str
    document_id: UUID
    tier: KnowledgeTier
    status: DocumentStatus
    doc_version: str
    updated_at: datetime
    linked_repo: str | None
    linked_paths: tuple[str, ...]
    latest_code_sha: str | None
    verified_commit_sha: str | None
    drift_status: DriftStatus
    read_at: datetime

    def __post_init__(self) -> None:
        optional = dict.fromkeys(("linked_repo", "latest_code_sha", "verified_commit_sha"), (str, type(None)))
        _check_types(
            self, tenant_id=str, workspace_id=str, document_id=UUID, tier=KnowledgeTier, status=DocumentStatus,
            doc_version=str, updated_at=datetime, drift_status=DriftStatus, read_at=datetime, **optional,
        )
        _check_items(self, "linked_paths", str)
        _check_aware("updated_at", self.updated_at)
        _check_aware("read_at", self.read_at)

    def recorded_at(self, head_sha: str) -> bool:
        """The row already carries this commit's warning."""
        return self.latest_code_sha == head_sha and self.drift_status is DriftStatus.STALE_SUSPECTED


@dataclass(frozen=True, slots=True)
class DriftDecision:
    """The verdict with everything it was reached on. `expected` is what a refresh compares the row with."""

    outcome: DriftOutcome
    reason: str
    run: RunRef
    observation: DriftObservation
    expected: DriftSnapshot


def assess_drift(
    run: RunRef, signal: GitSyncSignal, observation: DriftObservation, snapshot: DriftSnapshot,
) -> DriftDecision:
    """Judge one document. `signal` is the whole range: a payload sent in parts is joined by the caller first."""
    for value, kind in ((run, RunRef), (signal, GitSyncSignal), (observation, DriftObservation), (snapshot, DriftSnapshot)):
        if type(value) is not kind:
            raise TypeError(f"assess_drift needs a {kind.__name__}, not {type(value).__name__}")
    outcome, reason = _judge(run, observation, snapshot)
    if outcome is not DriftOutcome.STALE_INPUT and (problem := _signal_problem(signal, observation)):
        outcome, reason = DriftOutcome.STALE_INPUT, problem
    return DriftDecision(outcome, reason, run, observation, snapshot)


def reassess(decision: DriftDecision, read_at: datetime) -> DriftDecision:
    """The same facts judged at a later database time. The stored outcome is not relied on."""
    expected = replace(decision.expected, read_at=read_at)
    outcome, reason = _judge(decision.run, decision.observation, expected)
    return replace(decision, outcome=outcome, reason=reason, expected=expected)


def _signal_problem(signal: GitSyncSignal, seen: DriftObservation) -> str | None:
    """The signal is only a hint, so it has to say exactly what the host observed."""
    if (signal.repo, signal.branch) != (seen.repo, seen.branch):
        return "signal_repository"
    if signal.commit_sha != seen.head_sha:
        return "signal_commit"
    try:
        same = _strict_paths(signal.changed_paths) == _changed_paths(seen)
    except PlanPathError:
        return "ambiguous_path"
    return None if same else "signal_paths"


def _strict_paths(raw_paths: list[str]) -> set[str]:
    """Git's own spelling of each path, in NFC. A path that could mean another file is refused, never repaired."""
    spelled: dict[str, str] = {}
    for raw in raw_paths:
        path = normalize_write_path(raw, allow_backslash=False)
        # Git never writes './' or '//', and U+FFFD means the real bytes were lost in decoding.
        if path.count("/") != raw.count("/") or "\ufffd" in raw or spelled.setdefault(path, raw) != raw:
            raise PlanPathError(f"ambiguous path: {raw!r}")
    return set(spelled)


def _changed_paths(seen: DriftObservation) -> set[str]:
    return _strict_paths([side for change in seen.changes for side in (change.old_path, change.path) if side is not None])


def _all_joined(seen: DriftObservation) -> bool:
    """Every part once and in order. A range that touched something came in at least one part."""
    count = len(seen.chunks)
    return count == seen.chunk_total and seen.chunks == tuple(range(count)) and bool(count or not seen.changes)


def _input_problem(run: RunRef, seen: DriftObservation, doc: DriftSnapshot) -> str | None:
    age = doc.read_at - seen.observed_at
    checks = (
        ("other_tenant", run.tenant_id == seen.tenant_id == doc.tenant_id),
        ("other_workspace", seen.workspace_id == doc.workspace_id),
        ("not_authorized", seen.authorized),
        ("rule_disabled", seen.rule_enabled),
        ("other_repository", seen.repo == run.repo and bool(seen.branch.strip())),
        ("other_range", (seen.base_sha, seen.head_sha) == (run.base_sha, run.head_sha)),
        ("head_moved", seen.remote_head_sha == run.head_sha),
        ("range_unknown", seen.range_status is RangeStatus.EXACT),
        ("range_incomplete", _all_joined(seen)),
        ("ancestry_unknown", seen.ancestry is not Ancestry.UNKNOWN),
        ("observed_in_future", age >= timedelta(0)),
        ("observation_expired", age <= MAX_OBSERVATION_AGE),
    )
    return next((reason for reason, passed in checks if not passed), None)


def _patterns(doc: DriftSnapshot) -> list[str] | None:
    """The linked globs from the repository root, or None if one of them is unusable. './' and '/' mean the root."""
    patterns = []
    for raw in doc.linked_paths:
        pattern = unicodedata.normalize("NFC", re.sub(r"\A(?:\.?/)+", "", raw))
        try:  # the same rules as for a path; '*' and '?' are what makes it a glob
            strict = normalize_write_path(re.sub(r"[*?]", "x", pattern), allow_backslash=False)
        except PlanPathError:
            return None
        if strict.count("/") != pattern.rstrip("/").count("/") or "\ufffd" in raw:
            return None
        patterns.append(_ROOT + pattern)
    return patterns


def _matches(repo: str, head_sha: str, paths: set[str], patterns: list[str]) -> bool:
    """Ask the matcher that the git-sync endpoint uses, so both read a linked path the same way."""
    signal = GitSyncSignal(repo=repo, commit_sha=head_sha, changed_paths=[_ROOT + path for path in sorted(paths)])
    document = DocumentRecord(
        title="", tier=KnowledgeTier.COMPANY, owner_id="", source_filename="", linked_repo=repo, linked_paths=patterns,
    )
    return bool(GitHashFreshnessAdapter().match_affected_documents(signal, [document]))


def _judge(run: RunRef, seen: DriftObservation, doc: DriftSnapshot) -> tuple[DriftOutcome, str]:
    if problem := _input_problem(run, seen, doc):
        return DriftOutcome.STALE_INPUT, problem
    try:
        paths = _changed_paths(seen)
    except PlanPathError:
        return DriftOutcome.STALE_INPUT, "ambiguous_path"

    if doc.tier not in SHARED_TIERS or doc.status is not DocumentStatus.ACTIVE:
        return DriftOutcome.NO_MATCH, "out_of_reach"  # personal, deprecated and archived documents are never touched
    if doc.linked_repo != run.repo or not doc.linked_paths:
        return DriftOutcome.NO_MATCH, "not_linked"
    if (patterns := _patterns(doc)) is None:
        return DriftOutcome.REVIEW, "linked_path_unusable"
    matched = _matches(run.repo, run.head_sha, paths, patterns)

    latest, verified = doc.latest_code_sha, doc.verified_commit_sha
    pending = (latest or "").startswith(GITHUB_PENDING_PREFIX)
    if pending or doc.drift_status is DriftStatus.NEEDS_REVIEW:
        if not matched:
            return DriftOutcome.NO_MATCH, "paths_untouched"
        return DriftOutcome.REVIEW, "github_pending" if pending else "manually_protected"
    if verified == run.head_sha:
        if doc.drift_status is DriftStatus.SYNCED and latest in (None, verified):
            return DriftOutcome.FRESH, "verified_at_head"
        return DriftOutcome.REVIEW, "newer_warning"  # a match here does not clear a warning raised by another commit
    if any(sha is not None and _COMMIT_RE.fullmatch(sha) is None for sha in (latest, verified)):
        return DriftOutcome.REVIEW, "document_commit_unusable"
    if seen.previous_sha != (latest or verified):  # both empty: there is no earlier commit to go back from
        return DriftOutcome.STALE_INPUT, "previous_commit_changed"
    if seen.ancestry is Ancestry.DIVERGED:
        return DriftOutcome.REVIEW, "history_diverged"
    if not matched:
        return DriftOutcome.NO_MATCH, "paths_untouched"
    return DriftOutcome.REFRESHABLE, "already_recorded" if doc.recorded_at(run.head_sha) else "linked_paths_changed"
