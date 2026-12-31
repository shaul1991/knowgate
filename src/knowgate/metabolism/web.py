"""The owner's inbox for the knowledge metabolism: /api/v1/metabolism/*.

Only the email session of the configured owner works here; an API token, which an agent may hold, does not.
The host registers these routes only when the metabolism is switched on and everything they need is configured.
The server issues the approval, for exactly the proposals the owner names and says to have seen.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from uuid import uuid4

from fastapi import FastAPI, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from knowgate.auth.service import EmailAuthService
from knowgate.auth.web_guard import (
    INVALID_BODY,
    cross_site_rejection,
    json_error,
    origin_of,
    read_json_object,
    resolve_web_session,
    secure,
)
from knowgate.domain.budget import (
    METABOLISM_DEFAULT_MONTHLY_CAP_KRW,
    MONTHLY_CAP_KRW,
    Krw,
    MonthKst,
    MonthlyApprovalConflictError,
    MonthlyApprovalNotFoundError,
    MonthlyApprovalStorePort,
    Reason,
    kst_month_key,
)
from knowgate.domain.metabolism import (
    POLICY_VERSION,
    AclViolationError,
    BatchApproval,
    Digest,
    DistinctNames,
    IncinerationApproval,
    MetabolismForbiddenTransition,
    Name,
    Text,
)
from knowgate.metabolism.apply import (
    BatchConflictError,
    CompostPromotionSpec,
    MetabolismApplierPort,
)
from knowgate.metabolism.ledger import MetabolismMode
from knowgate.metabolism.purge import MetabolismPurgerPort
from knowgate.metabolism.rebuild import Room2RebuilderPort

logger = logging.getLogger(__name__)
PREFIX = "/api/v1/metabolism"
APPROVAL_TTL = timedelta(minutes=5)  # used by the same request, which may have to embed the summaries first
MAX_BODY_BYTES = 256 * 1024  # some hundred proposals with their fingerprints


class _Input(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class ApplyInput(_Input):
    """What the owner saw. All of it has to be true of the stored proposals."""

    proposal_ids: DistinctNames
    expected_policy_version: Name
    expected_fingerprints: dict[str, Digest]
    compost_promotions: dict[str, CompostPromotionSpec] = {}


class RollbackInput(_Input):
    expected_batch_version: int = Field(ge=1)
    reason: Annotated[Text, Field(max_length=500)] = "owner_rollback"


class RebuildInput(_Input):
    """A preview unless dry_run is false, which needs the plan_hash of the preview the owner saw."""

    dry_run: bool = True
    expected_plan_hash: Digest | None = None
    allow_create_document_ids: tuple[Name, ...] = ()


class IncinerationRequestInput(_Input):
    reason: Annotated[Text, Field(max_length=500)]


class IncinerationExecuteInput(_Input):
    """What the owner saw in the list of requests. All of it has to be true still."""

    expected_content_fingerprint: Digest
    expected_sibling_document_ids: DistinctNames
    reason: Annotated[Text, Field(max_length=500)]


class MonthlyApprovalQuery(_Input):
    month_kst: MonthKst | None = None


class MonthlyApprovalIssueInput(_Input):
    month_kst: MonthKst | None = None  # the current month in Korea
    cap_krw: Annotated[Krw, Field(gt=0, le=MONTHLY_CAP_KRW)] = METABOLISM_DEFAULT_MONTHLY_CAP_KRW
    reason: Reason


class MonthlyApprovalRevokeInput(_Input):
    reason: Reason


def _cross_site(request: Request, origin: str | None) -> Response | None:
    """cross_site_rejection, and without an Origin the Referer, if there is one, has to be of this site too.

    This site is `origin`, scheme included. The Host header, which the caller writes, only counts if that is not set.
    """
    if (rejected := cross_site_rejection(request, origin)) is not None:
        return rejected
    origins, referers = request.headers.getlist("origin"), request.headers.getlist("referer")
    if len(origins) <= 1 and len(referers) <= 1:  # of a repeated header only the first was looked at
        if origins or not referers:
            return None
        site = origin or f"{request.url.scheme}://{request.headers.get('host', '').strip()}".lower()
        if site.startswith(("http://", "https://")) and origin_of(referers[0]) == site:
            return None
    return json_error(403, "cross-site request rejected")


def _reply(status: int, content: object) -> Response:
    return secure(JSONResponse(jsonable_encoder(content), status_code=status))


def _conflict(*reasons: str) -> Response:
    return _reply(409, {"detail": "the current state does not allow this", "reasons": reasons})


def register_metabolism_routes(
    app: FastAPI, *, auth: EmailAuthService, applier: MetabolismApplierPort, owner: tuple[str, str], public_url: str,
    rebuilder: Room2RebuilderPort | None = None, purger: MetabolismPurgerPort | None = None,
    monthly_approvals: MonthlyApprovalStorePort | None = None,
) -> None:
    """owner is (tenant, normalized email). Below `propose` the owner can still look and roll back, but not apply.
    Without a rebuilder there is no /rebuild, without a purger nothing about incineration, and without
    monthly_approvals no /monthly-approvals."""
    tenant, email = owner
    origin = origin_of(public_url)

    def show(_id: str, _body: None) -> Response:
        return _reply(200, {
            "policy_version": POLICY_VERSION, "mode": applier.mode, "proposals": [
                {**item.proposal.model_dump(mode="json"), "compost_promotion": item.compost_promotion}
                for item in applier.list_staged(tenant)],
            "batches": applier.list_batches(tenant), "rollback_rate": applier.get_rollback_rate(tenant)})

    def apply(_id: str, seen: ApplyInput) -> Response:
        pending = {proposal.proposal_id: proposal for proposal in applier.list_proposals(tenant)}
        if not pending.keys() >= set(seen.proposal_ids):
            return json_error(404, "unknown proposal")
        proposals = [pending[proposal_id] for proposal_id in seen.proposal_ids]
        if seen.expected_policy_version != POLICY_VERSION:
            return _conflict("policy_version_mismatch")
        if seen.expected_fingerprints != {item.proposal_id: item.content_fingerprint for item in proposals}:
            return _conflict("content_fingerprint_mismatch")
        now = datetime.now(UTC)
        approval = BatchApproval(
            approval_id=uuid4().hex, owner_id=email, tenant_id=tenant, approved_at=now, expires_at=now + APPROVAL_TTL,
            purpose="metabolism_batch_approval", proposal_ids=seen.proposal_ids, policy_version=POLICY_VERSION)
        return _reply(200, applier.apply_batch(
            proposals, approval, tenant_id=tenant, owner_id=email, compost_promotions=seen.compost_promotions))

    def rollback(batch_id: str, seen: RollbackInput) -> Response:
        return _reply(200, applier.rollback_batch(
            batch_id, tenant_id=tenant, owner_id=email, expected_batch_version=seen.expected_batch_version,
            reason=seen.reason))

    def rebuild(_id: str, seen: RebuildInput) -> Response:
        if not seen.dry_run and seen.expected_plan_hash is None and rebuilder.mode is MetabolismMode.PROPOSE:
            return json_error(422, "expected_plan_hash is required when dry_run is false")
        return _reply(200, rebuilder.rebuild(
            tenant, dry_run=seen.dry_run, expected_plan_hash=seen.expected_plan_hash,
            allow_create_document_ids=seen.allow_create_document_ids))

    def incinerations(_id: str, _body: None) -> Response:
        return _reply(200, {"mode": purger.mode, "incinerations": purger.list_incinerations(tenant)})

    def tombstones(_id: str, _body: None) -> Response:
        return _reply(200, {"mode": purger.mode, "tombstones": purger.list_tombstones(tenant)})

    def request_incineration(document_id: str, seen: IncinerationRequestInput) -> Response:
        return _reply(200, purger.request_incineration(document_id, tenant_id=tenant, reason=seen.reason))

    def execute_incineration(document_id: str, seen: IncinerationExecuteInput) -> Response:
        if not document_id.strip():  # no approval can name it
            raise MetabolismForbiddenTransition("document_not_in_ledger")
        now = datetime.now(UTC)
        approval = IncinerationApproval(
            approval_id=uuid4().hex, owner_id=email, tenant_id=tenant, approved_at=now, expires_at=now + APPROVAL_TTL,
            purpose="metabolism_incineration_approval", document_id=document_id,
            content_fingerprint=seen.expected_content_fingerprint, reason=seen.reason)
        return _reply(200, purger.execute_incineration(
            document_id, approval, tenant_id=tenant, owner_id=email, now=now,
            expected_content_fingerprint=seen.expected_content_fingerprint,
            expected_sibling_document_ids=seen.expected_sibling_document_ids, expected_reason=seen.reason))

    def list_monthly(_id: str, seen: MonthlyApprovalQuery) -> Response:
        return _reply(200, {
            "mode": applier.mode, "approvals": monthly_approvals.list_approvals(tenant, month_kst=seen.month_kst)})

    def issue_monthly(_id: str, seen: MonthlyApprovalIssueInput) -> Response:
        now = datetime.now(UTC)
        return _reply(200, monthly_approvals.issue_approval(
            tenant, month_kst=seen.month_kst or kst_month_key(now), cap_krw=seen.cap_krw, actor=email,
            reason=seen.reason, now=now))

    def revoke_monthly(approval_id: str, seen: MonthlyApprovalRevokeInput) -> Response:
        return _reply(200, monthly_approvals.revoke_approval(
            tenant, approval_id, actor=email, reason=seen.reason, now=datetime.now(UTC)))

    def guarded(
        work: Callable[[str, Any], Response], model: type[_Input] | None = None, *, applies: bool = False,
    ) -> Callable[..., Any]:
        async def route(request: Request) -> Response:
            if request.method == "POST" and (rejected := _cross_site(request, origin)) is not None:
                return rejected
            try:
                session = await run_in_threadpool(resolve_web_session, auth, request)
                if session is None:
                    return json_error(401, "the owner's email session is required")
                if (session.tenant_id, session.email) != owner:
                    return json_error(403, "only the owner may do this")
                if applies and applier.mode is not MetabolismMode.PROPOSE:
                    return _conflict("observe_only")
                body = None
                if model is not None:
                    if request.method == "GET":
                        given = request.query_params.multi_items()
                        raw = dict(given) if len(dict(given)) == len(given) else INVALID_BODY  # nothing given twice
                    else:
                        raw = await read_json_object(request, max_bytes=MAX_BODY_BYTES)
                    try:  # as JSON, because strict Python input takes no list for a tuple and no text for an enum
                        body = None if raw is INVALID_BODY else model.model_validate_json(json.dumps(raw))
                    except ValidationError:
                        pass
                    if body is None:
                        return json_error(422, f"the request takes only valid {', '.join(model.model_fields)}")
                named = next(iter(request.path_params.values()), "")  # no path has more than one
                return await run_in_threadpool(work, named, body)
            except (BatchConflictError, MetabolismForbiddenTransition, AclViolationError) as refused:
                if "unknown_batch" in refused.reasons:
                    return json_error(404, "unknown batch")
                return _conflict(*refused.reasons)
            except MonthlyApprovalNotFoundError:
                return json_error(404, "unknown monthly approval")
            except MonthlyApprovalConflictError as refused:
                return _conflict(str(refused))
            except Exception as exc:  # noqa: BLE001 - a database error can quote its arguments
                logger.warning("metabolism inbox request failed: %s", type(exc).__name__)
                return json_error(503, "the request could not be completed; read the list again")
        return route

    routes = [
        ("GET", "/proposals", guarded(show)),
        ("POST", "/batches/apply", guarded(apply, ApplyInput, applies=True)),
        ("POST", "/batches/{batch_id}/rollback", guarded(rollback, RollbackInput)),
    ]
    if rebuilder is not None:
        routes.append(("POST", "/rebuild", guarded(rebuild, RebuildInput)))
    if purger is not None:
        routes += [
            ("GET", "/incinerations", guarded(incinerations)),
            ("GET", "/tombstones", guarded(tombstones)),
            ("POST", "/documents/{document_id}/incineration/request",
             guarded(request_incineration, IncinerationRequestInput, applies=True)),
            ("POST", "/documents/{document_id}/incineration/execute",
             guarded(execute_incineration, IncinerationExecuteInput, applies=True)),
        ]
    if monthly_approvals is not None:
        routes += [
            ("GET", "/monthly-approvals", guarded(list_monthly, MonthlyApprovalQuery)),
            ("POST", "/monthly-approvals", guarded(issue_monthly, MonthlyApprovalIssueInput, applies=True)),
            ("POST", "/monthly-approvals/{approval_id}/revoke",
             guarded(revoke_monthly, MonthlyApprovalRevokeInput, applies=True)),
        ]
    for method, path, route in routes:
        app.add_api_route(PREFIX + path, route, methods=[method], include_in_schema=False, response_model=None)
