"""One run of the paid second pass: takes the compost candidates of the free first pass, asks for one summary for each
group of documents with the same access, and puts the result before the owner. It never applies anything.

The monthly approval is read again right before every call, because the budget does not notice that it was revoked.
A document that was put before the owner before is left out: staging it again changes nothing, so its call would be
paid for nothing.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from datetime import UTC, datetime
from decimal import Decimal
from typing import Literal

from pydantic import BaseModel, ConfigDict

from knowgate.domain.budget import (
    ApprovalRequiredError,
    BudgetScope,
    Krw,
    MonthlyApprovalPort,
    MonthlyPreApproval,
    kst_month_key,
)
from knowgate.domain.metabolism import (
    AccessEnvelope,
    Count,
    KnowledgeKind,
    MetabolismAction,
    MetabolismProposal,
    Moment,
    Name,
    rebuild_room2_state,
)
from knowgate.metabolism.apply import CompostPromotionSpec, MetabolismApplierPort
from knowgate.metabolism.composter import (
    CompostProposal,
    CompostSourceDocument,
    SecondPassComposter,
)
from knowgate.metabolism.ledger import (
    MetabolismLedgerPort,
    MetabolismMode,
    resolve_metabolism_mode,
)
from knowgate.metabolism.pruner import FirstPassPruner

APPROVAL_REVOKED = "monthly_approval_revoked"
COST_UNKNOWN = "paid_call_cost_unknown"  # the budget refuses every further call until the owner settles this one


class CompostRunReport(BaseModel):
    model_config = ConfigDict(
        frozen=True, extra="forbid", strict=True, revalidate_instances="always", hide_input_in_errors=True)

    mode: MetabolismMode
    tenant_id: Name
    workspace_id: Name | None = None
    evaluated_at: Moment
    bundles_found: Count
    bundles_processed: Count
    paid_calls: Count
    staged_count: Count
    staged_proposal_ids: tuple[Name, ...]
    spent_krw: Krw  # without a call whose cost is unknown; stopped_reason names that case
    skipped_already_staged: Count = 0  # candidates that were put before the owner before, whatever became of them
    stopped_reason: str | None = None
    applied: Literal[False] = False


def build_compost_promotion_spec(
    compost_proposal: CompostProposal, source_proposals: Sequence[MetabolismProposal], *, title: str | None = None,
    knowledge_kind: KnowledgeKind = KnowledgeKind.EVERGREEN, source_filename: str = "metabolism/compost.md",
) -> CompostPromotionSpec:
    """Attach the summary to the proposal of its first source. Raises ValueError unless every source has one."""
    summary = compost_proposal.summary
    by_document = {proposal.document_id: proposal for proposal in source_proposals
                   if proposal.tenant_id == compost_proposal.tenant_id
                   and proposal.recommended_action is MetabolismAction.COMPOST}
    sources = sorted(summary.source_document_ids)
    if not by_document.keys() >= set(sources):
        raise ValueError("a source of the summary has no compost proposal of this tenant")
    return CompostPromotionSpec(
        proposal_id=by_document[sources[0]].proposal_id, title=summary.summary_lines[0] if title is None else title,
        summary=summary, knowledge_kind=knowledge_kind, source_filename=source_filename)


class CompostRunner:
    """Runs in the lowest mode of its parts, so that no call is paid whose result could not be staged."""

    def __init__(
        self, *, pruner: FirstPassPruner, ledger: MetabolismLedgerPort, composter: SecondPassComposter,
        applier: MetabolismApplierPort, monthly_approvals: MonthlyApprovalPort,
        mode: MetabolismMode | str | None = None,
    ) -> None:
        self._pruner, self._ledger, self._composter, self._applier = pruner, ledger, composter, applier
        self._approvals, self._mode = monthly_approvals, resolve_metabolism_mode(mode)

    @property
    def mode(self) -> MetabolismMode:
        parts = (self._pruner, self._ledger, self._composter, self._applier)
        return min(self._mode, *(part.mode for part in parts), key=list(MetabolismMode).index)

    def run_once(
        self, tenant_id: str, *, workspace_id: str | None = None, max_bundles: int | None = None,
        now: datetime | None = None,
    ) -> CompostRunReport:
        """An error of a call ends the run. What was staged before it stays before the owner."""
        if max_bundles is not None and (type(max_bundles) is not int or max_bundles < 1):
            raise ValueError("max_bundles must be a whole number of at least 1")
        now, mode = now or datetime.now(UTC), self.mode
        bundles: list[list[CompostSourceDocument]] = []
        candidates: dict[str, MetabolismProposal] = {}
        burned: frozenset[str] = frozenset()
        skipped = processed = paid_calls = 0
        staged: list[str] = []
        spent, stopped = Decimal(0), None
        if mode is MetabolismMode.PROPOSE:
            self._approval(tenant_id, now)
            candidates, skipped = self._candidates(tenant_id, workspace_id, now)
            bundles, burned = self._bundles(tenant_id, workspace_id, candidates)
        for sources in bundles[:max_bundles]:
            try:
                approval = self._approval(tenant_id, now)
            except ApprovalRequiredError:
                if not processed:
                    raise
                stopped = APPROVAL_REVOKED
                break
            report = self._composter.propose(
                sources, monthly_approval=approval, incinerated_fingerprints=burned, now=now)
            paid_calls += report.paid_calls
            found = report.proposal
            cited = [candidates[document_id] for document_id in found.summary.source_document_ids]
            spec = build_compost_promotion_spec(found, cited)
            staged += [proposal.proposal_id for proposal in self._applier.stage_proposals(
                tenant_id, cited, compost_promotions={spec.proposal_id: spec})]
            processed += 1
            if found.actual_cost_krw is None:
                stopped = COST_UNKNOWN
                break
            spent += found.actual_cost_krw
        return CompostRunReport(
            mode=mode, tenant_id=tenant_id, workspace_id=workspace_id, evaluated_at=now, bundles_found=len(bundles),
            bundles_processed=processed, paid_calls=paid_calls, staged_count=len(staged),
            staged_proposal_ids=tuple(staged), spent_krw=spent, skipped_already_staged=skipped, stopped_reason=stopped)

    def _approval(self, tenant_id: str, now: datetime) -> MonthlyPreApproval:
        month = kst_month_key(now)
        approval = self._approvals.get_active_approval(tenant_id, month, scope=BudgetScope.METABOLISM)
        if approval is None:
            raise ApprovalRequiredError(f"there is no active monthly approval for {month}")
        return approval

    def _candidates(
        self, tenant_id: str, workspace_id: str | None, now: datetime,
    ) -> tuple[dict[str, MetabolismProposal], int]:
        """The compost proposals by document, and how many more were left out because they were staged before."""
        found = [proposal for proposal in self._pruner.run(tenant_id, workspace_id=workspace_id, now=now).proposals
                 if proposal.recommended_action is MetabolismAction.COMPOST]
        known = {proposal.proposal_id for status in ("pending", "applied", "rolled_back")
                 for proposal in self._applier.list_proposals(tenant_id, status=status)}
        fresh = {proposal.document_id: proposal for proposal in found if proposal.proposal_id not in known}
        return fresh, len(found) - len(fresh)

    def _bundles(
        self, tenant_id: str, workspace_id: str | None, candidates: dict[str, MetabolismProposal],
    ) -> tuple[list[list[CompostSourceDocument]], frozenset[str]]:
        """The completed documents whose text is still there, grouped by access, in an order that never varies."""
        state = rebuild_room2_state(self._ledger.list_events(tenant_id))  # leaves out burned content
        groups: dict[AccessEnvelope, list[CompostSourceDocument]] = defaultdict(list)
        for record in state.records:  # in the order of their ids
            proposal = candidates.get(record.document_id)
            if proposal is None or record.completed_at is None or (
                    record.content_fingerprint != proposal.content_fingerprint
                    or workspace_id not in (None, record.access.workspace_id)):
                continue
            body = self._ledger.get_body(tenant_id, record.document_id, record.content_fingerprint)
            if body is not None and body.raw_content.strip():
                groups[record.access].append(CompostSourceDocument(
                    document_id=record.document_id, content_fingerprint=record.content_fingerprint,
                    knowledge_kind=record.knowledge_kind, status=record.status, access=record.access,
                    raw_content=body.raw_content, room3_status=record.room3_status))
        ordered = sorted(groups, key=lambda access: access.model_dump_json())
        return [groups[access] for access in ordered], state.incinerated_fingerprints
