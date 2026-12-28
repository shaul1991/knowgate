"""One run of the improvement loop. There is no thread or schedule: each call of run_once does one pass and returns.

    off      opens no connection
    observe  reads the signals, drafts candidates and runs the offline gates on them; writes nothing
    propose  saves the drafts, verifies them and leaves them waiting for the owner

Nothing here applies a change or calls a paid model. A run that stops half way is taken up by the next one: every step
is a transaction of its own, the id of a candidate follows from its content, and open candidates are read back.

Only finished runs of tasks (learned_rule) become candidates. A wrong-answer report or a drifting document belongs to no
task of its own, so policy.py never counts it as an occurrence; it only appears in the count of signals.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from knowgate.improve.apply_rules import read_rule_facts, read_rule_version
from knowgate.improve.gates import (
    GateFacts,
    OfflineGateRunner,
    canonical_content,
    verify_report_completeness,
)
from knowgate.improve.store import LoopUnavailable, PostgresImprovementStore
from knowgate.improve.types import (
    AccessScope,
    Actor,
    CandidateKind,
    CandidateStatus,
    ContentOrigin,
    ForbiddenTransition,
    ImprovementCandidate,
    ImprovementMode,
    TaskRelation,
    _digest,
)

if TYPE_CHECKING:
    from knowgate.improve.signals import ImprovementSignal

_S = CandidateStatus
MAX_EVIDENCE = 100  # as in ImprovementCandidate
_OPEN = """SELECT candidate_id FROM public.improvement_candidates WHERE tenant_id = %s
           AND kind = 'learned_rule' AND status IN ('proposed', 'verification_failed', 'verified') ORDER BY created_at, candidate_id"""


class RuleTemplate(Protocol):
    """The fixed text for one reason, as in tasks/retrospective.py."""

    @property
    def title(self) -> str: ...
    @property
    def description(self) -> str: ...
    @property
    def tags(self) -> tuple[str, ...]: ...


@dataclass(frozen=True)
class SignalBatch:
    """What the host read for one user. `scope` is that user's access now, not what a signal says about itself."""

    scope: AccessScope
    signals: tuple[ImprovementSignal, ...]


@dataclass(frozen=True)
class CandidateResult:
    candidate_id: str
    target_key: str
    status: CandidateStatus | None  # None: not saved
    reasons: tuple[str, ...] = ()  # why it went no further


@dataclass(frozen=True)
class LoopResult:
    mode: ImprovementMode  # what the run did, which can be less than what was asked for
    db_touched: bool
    stopped: str | None = None  # why there was no run
    signals: int = 0
    candidates: tuple[CandidateResult, ...] = ()


class ImprovementLoopRunner:
    """`read_signals` and `templates` come from the host, because the task ledger is another block."""

    def __init__(self, store: PostgresImprovementStore, gates: OfflineGateRunner,
                 read_signals: Callable[[str], SignalBatch], templates: Mapping[str, RuleTemplate]) -> None:
        self._store, self._gates, self._read_signals, self._templates = store, gates, read_signals, templates

    def run_once(self, tenant_id: str, *, mode: ImprovementMode) -> LoopResult:
        """`mode` is the most this run may do. A tenant that the owner has not set to propose gets no candidate."""
        mode = ImprovementMode(mode)
        if mode is ImprovementMode.OFF:
            return LoopResult(mode, db_touched=False)
        if mode is ImprovementMode.OBSERVE:
            return self._observe(tenant_id)
        try:
            with self._store.loop_run(tenant_id) as allowed:
                return self._propose(tenant_id) if allowed is ImprovementMode.PROPOSE else self._observe(tenant_id)
        except LoopUnavailable as exc:
            return LoopResult(mode, db_touched=True, stopped=str(exc))

    def _observe(self, tenant_id: str) -> LoopResult:
        batch, results = self._batch(tenant_id), []
        for draft in self._drafts(batch):
            draft, facts = self._facts(draft, batch.scope)
            found = self._gates.explain(draft, facts)
            results.append(CandidateResult(draft.candidate_id, draft.target_key, None,
                                           tuple(dict.fromkeys(reason for reasons in found.values() for reason in reasons))))
        return LoopResult(ImprovementMode.OBSERVE, True, None, len(batch.signals), tuple(results))

    def _propose(self, tenant_id: str) -> LoopResult:
        batch, results = self._batch(tenant_id), {}
        for draft in self._drafts(batch):
            if stored := self._store.get_candidate(tenant_id, draft.candidate_id):
                results[draft.candidate_id] = CandidateResult(stored.candidate_id, stored.target_key, stored.status)
                continue
            draft, facts = self._facts(draft, batch.scope)
            status, reasons = None, () if facts.rule_args else ("learned_rules_off",)
            if not reasons:
                try:
                    status = self._store.propose(draft).to_status
                except ForbiddenTransition as refused:
                    reasons = refused.reasons
            results[draft.candidate_id] = CandidateResult(draft.candidate_id, draft.target_key, status, reasons)
        with self._store._tx(tenant_id, write=False) as cur:
            waiting = [row["candidate_id"] for row in cur.execute(_OPEN, (tenant_id,)).fetchall()]
        for candidate_id in waiting:
            results[candidate_id] = self._advance(tenant_id, candidate_id, batch.scope)
        return LoopResult(ImprovementMode.PROPOSE, True, None, len(batch.signals), tuple(results.values()))

    def _advance(self, tenant_id: str, candidate_id: str, scope: AccessScope) -> CandidateResult:
        """Take one open candidate as far as it gets: verified, then waiting for the owner. One attempt for each run."""
        candidate, reasons = self._store.get_candidate(tenant_id, candidate_id), ()
        status = candidate.status
        try:
            if status is not _S.VERIFIED:
                _, facts = self._facts(candidate, scope)
                if facts.rule_args is None:  # no attempt is used up while the owner has the rules switched off
                    return CandidateResult(candidate_id, candidate.target_key, status, ("learned_rules_off",))
                if status is _S.VERIFICATION_FAILED:
                    status = self._store.transition(tenant_id, candidate_id, _S.PROPOSED, actor=Actor.LOOP).to_status
                report = self._gates.run(candidate, facts)
                complete = verify_report_completeness(candidate.kind, report)
                reasons = (*complete.failed, *complete.missing)
                status = self._store.record_verification(tenant_id, report).to_status
                if not complete.passed:
                    return CandidateResult(candidate_id, candidate.target_key, status, reasons)
            status = self._store.transition(tenant_id, candidate_id, _S.AWAITING_OWNER, actor=Actor.LOOP).to_status
        except ForbiddenTransition as refused:
            reasons = refused.reasons
        return CandidateResult(candidate_id, candidate.target_key, status, reasons)

    def _batch(self, tenant_id: str) -> SignalBatch:
        batch = self._read_signals(tenant_id)
        if batch.scope.tenant_id != tenant_id:
            raise PermissionError("the signals are of another tenant")
        return batch

    def _drafts(self, batch: SignalBatch) -> Iterator[ImprovementCandidate]:
        """One candidate for each reason. Its text is the template, whatever the signals hold."""
        for reason, template in self._templates.items():
            found = {item.signal_id: item.evidence_ref() for item in batch.signals
                     if item.kind is CandidateKind.LEARNED_RULE and item.reason == reason}
            if not found:
                continue
            # Origins first, so that a cut leaves out reruns, which do not count anyway.
            evidence = sorted(found.values(), key=lambda ref: (ref.relation is not TaskRelation.ORIGIN, ref.observed_at, ref.evidence_id))
            rule_key = f"learned-{reason.replace('_', '-')}"
            content = canonical_content({"action": "create", "rule_key": rule_key, "title": template.title,
                                         "tags": list(template.tags), "description": template.description})
            identity = _digest("candidate", [batch.scope.model_dump(mode="json"), rule_key, content])
            yield ImprovementCandidate(
                candidate_id=f"improve:{identity.removeprefix('sha256:')[:32]}", kind=CandidateKind.LEARNED_RULE,
                status=_S.PROPOSED, target_key=f"rule:{rule_key}", target_version="unread", content=content,
                content_origin=ContentOrigin.TEMPLATE, scope=batch.scope, evidence=tuple(evidence[:MAX_EVIDENCE]))

    def _facts(self, candidate: ImprovementCandidate, scope: AccessScope) -> tuple[ImprovementCandidate, GateFacts]:
        """The candidate for the version of its target now, and what the gates need, from one read-only transaction."""
        tenant_id = candidate.scope.tenant_id
        with self._store._tx(tenant_id, write=False) as cur:
            cur.execute("SET TRANSACTION READ ONLY")
            version = read_rule_version(cur, tenant_id, candidate.target_key, lock=False)
            facts = read_rule_facts(cur, tenant_id, candidate, scope=scope)
            blocked = self._store._blocked(cur, tenant_id, candidate.proposal_digest)
        return candidate.model_copy(update={"target_version": version}), facts.model_copy(
            update={"blocked_proposal_digests": frozenset({candidate.proposal_digest} if blocked else ())})
