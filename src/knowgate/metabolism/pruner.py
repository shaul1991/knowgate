"""The free first pass of the knowledge metabolism: judges the collected documents and proposes, never applies.

It writes nothing and calls no model. `observe` reports the proposals. `propose` also puts them into a bundle that the
owner can approve; the bundle is returned and not stored.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict

from knowgate.domain.metabolism import (
    POLICY_VERSION,
    Count,
    Digest,
    HalfLifePolicy,
    MetabolismAction,
    MetabolismProposal,
    Moment,
    Name,
    evaluate_document,
    fingerprint_content,
)
from knowgate.metabolism.ledger import MetabolismMode, resolve_metabolism_mode
from knowgate.metabolism.signals import (
    CollectedSignals,
    MetabolismSignalSource,
    ScopeViolation,
    require_scope,
)


class _Value(BaseModel):
    model_config = ConfigDict(
        frozen=True, extra="forbid", strict=True, revalidate_instances="always", hide_input_in_errors=True)


class ProposalBundle(_Value):
    bundle_id: Digest  # the same for the same proposals, whenever they are made
    tenant_id: Name
    workspace_id: Name | None = None
    policy_version: Name = POLICY_VERSION
    created_at: Moment
    proposals: tuple[MetabolismProposal, ...]
    action_counts: dict[str, Count]
    reason_counts: dict[str, Count]
    requires_owner_approval: Literal[True] = True
    applied: Literal[False] = False
    paid_calls: Literal[0] = 0


class PruneReport(_Value):
    mode: MetabolismMode
    tenant_id: Name
    workspace_id: Name | None = None
    evaluated_at: Moment
    db_touched: bool
    scanned_documents: Count
    candidate_count: Count
    action_counts: dict[str, Count]  # of all scanned documents, also those to keep; the bundle counts its proposals
    reason_counts: dict[str, Count]
    proposals: tuple[MetabolismProposal, ...]
    bundle: ProposalBundle | None = None
    paid_calls: Literal[0] = 0
    writes_performed: Literal[0] = 0


def _counts(verdicts: Iterable[MetabolismProposal]) -> dict[str, dict[str, int]]:
    verdicts = tuple(verdicts)
    actions = Counter(verdict.recommended_action.value for verdict in verdicts)
    reasons = Counter(reason for verdict in verdicts for reason in verdict.reasons)
    return {"action_counts": dict(sorted(actions.items())), "reason_counts": dict(sorted(reasons.items()))}


def prune_collected(
    collected: CollectedSignals, *, mode: MetabolismMode | str | None = None, now: datetime | None = None,
    policy: HalfLifePolicy | None = None,
) -> PruneReport:
    """Judge every collected document. `now` defaults to the time of the collection."""
    mode, collected = resolve_metabolism_mode(mode), CollectedSignals.model_validate(collected)
    scope = {"tenant_id": collected.tenant_id, "workspace_id": collected.workspace_id}
    now = now or collected.collected_at
    if mode is MetabolismMode.OFF:
        return PruneReport(mode=mode, **scope, evaluated_at=now, db_touched=False, scanned_documents=0,
                           candidate_count=0, proposals=(), **_counts(()))
    require_scope(collected, (record.access for record in collected.records))
    records = {record.document_id: record for record in collected.records}
    if len(records) != len(collected.records):
        raise ValueError("the same document was collected twice")
    signals = defaultdict(list)
    for signal in collected.signals:
        signals[signal.document_id].append(signal)
    verdicts = [evaluate_document(records[document_id], signals[document_id], now=now, policy=policy)
                for document_id in sorted(records)]
    proposals = tuple(verdict for verdict in verdicts if verdict.recommended_action is not MetabolismAction.KEEP)
    bundle = None
    if mode is MetabolismMode.PROPOSE:
        content = [POLICY_VERSION, *scope.values(), [proposal.proposal_id for proposal in proposals]]
        bundle = ProposalBundle(
            bundle_id=fingerprint_content(json.dumps(content)), **scope, created_at=now, proposals=proposals,
            **_counts(proposals))
    return PruneReport(
        mode=mode, **scope, evaluated_at=now, db_touched=collected.db_touched, scanned_documents=len(verdicts),
        candidate_count=len(proposals), proposals=proposals, bundle=bundle, **_counts(verdicts))


class FirstPassPruner:
    """Runs in the lower of its own mode and that of its source. When that is off, the source is not asked."""

    def __init__(
        self, source: MetabolismSignalSource, *, mode: MetabolismMode | str | None = None,
        policy: HalfLifePolicy | None = None,
    ) -> None:
        self._source, self._mode, self._policy = source, resolve_metabolism_mode(mode), policy

    @property
    def mode(self) -> MetabolismMode:
        order = list(MetabolismMode)
        return order[min(order.index(self._mode), order.index(self._source.mode))]

    def run(self, tenant_id: str, *, workspace_id: str | None = None, now: datetime | None = None) -> PruneReport:
        now, mode = now or datetime.now(UTC), self.mode
        if mode is MetabolismMode.OFF:
            collected = CollectedSignals(tenant_id=tenant_id, workspace_id=workspace_id, collected_at=now,
                                         db_touched=False, records=(), signals=())
        else:
            collected = self._source.collect(tenant_id, workspace_id=workspace_id, now=now)
            if (collected.tenant_id, collected.workspace_id) != (tenant_id, workspace_id):
                raise ScopeViolation("the source answered for another tenant or workspace")
        return prune_collected(collected, mode=mode, now=now, policy=self._policy)
