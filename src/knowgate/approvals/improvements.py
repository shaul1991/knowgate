"""The owner's inbox for improvement candidates: /api/v1/improvements/*.

It shares nothing with the credential approvals next to it: no token, id, session or table of theirs works here.
Only the email session of the configured owner does; an API token, which an agent may hold, does not.
The host registers these routes only when the loop is switched on and everything they need is configured.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import timedelta
from typing import Annotated, Any, Protocol

from fastapi import FastAPI, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from knowgate.auth.service import EmailAuthService
from knowgate.auth.web_guard import (
    cross_site_rejection,
    json_error,
    origin_of,
    read_json_object,
    resolve_web_session,
    secure,
)
from knowgate.improve.types import (
    POLICY_VERSION,
    Actor,
    CandidateStatus,
    Digest,
    ForbiddenTransition,
    ImprovementCandidate,
    ImprovementEvent,
    ImprovementMode,
    Name,
    Reason,
    RollbackResult,
)

logger = logging.getLogger(__name__)
MODE_PATH = "/api/v1/improvements/mode"
PREFIX = "/api/v1/improvements/candidates"
APPROVAL_TTL = timedelta(minutes=1)  # used in the same transaction
# The open ones come first, so that history never pushes a waiting candidate off the list.
_LIST = """SELECT candidate_id, workspace_id, kind, status, target_key, target_version, content_digest, evidence_digest,
                  trust_level, payload_json->>'content' AS content, payload_json->>'content_origin' AS content_origin,
                  payload_json->'evidence' AS evidence, report_json->'checks' AS checks, applied_version, applied_at,
                  observed_until, created_at, updated_at
           FROM public.improvement_candidates WHERE tenant_id = %s
           ORDER BY status IN ('awaiting_owner','applied') DESC, updated_at DESC, candidate_id LIMIT 100"""


class ImprovementTargetApplier(Protocol):
    """Changes the targets of candidates. Every call gets the open cursor of the store's transaction, with the tenant
    set, and must not end it. read_version should lock the row it reads."""

    def read_version(self, cur: Any, tenant_id: str, target_key: str) -> str: ...

    def apply_in_tx(self, cur: Any, tenant_id: str, candidate: ImprovementCandidate) -> None: ...

    def rollback_in_tx(self, cur: Any, tenant_id: str, target_key: str, applied_version: str) -> RollbackResult: ...


class _Input(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class ApproveInput(_Input):
    """What the owner saw. All of it has to be true of the stored candidate."""

    expected_content_digest: Digest
    expected_evidence_digest: Digest
    expected_target_version: Name
    expected_policy_version: Name


class RollbackInput(_Input):
    expected_applied_version: Name


_Mode = Annotated[ImprovementMode, Field(strict=False)]  # JSON has no enums


class ModeInput(_Input):
    """The switch the owner wants, and the state they saw."""

    target_mode: _Mode
    expected_current_mode: _Mode
    expected_state_version: int = Field(ge=0)
    reason: Reason
    acknowledge_halt: bool = False
    expected_halted_reason: str | None = None


def _reply(status: int, content: object) -> Response:
    return secure(JSONResponse(jsonable_encoder(content), status_code=status))


def _conflict(*reasons: str) -> Response:
    return _reply(409, {"detail": "the current state does not allow this", "reasons": reasons})


def _saved(event: ImprovementEvent) -> Response:
    """Only from the event: a read after the commit could fail and make a saved change look like a failed one."""
    return _reply(200, event.model_dump(include={"candidate_id", "to_status", "occurred_at", "reasons", "force_mode"}))


def register_improvement_routes(
    app: FastAPI, *, auth: EmailAuthService, repo: Any, store: Any, applier: ImprovementTargetApplier,
    owner_rejection: Any, owner: tuple[str, str], public_url: str, ceiling: ImprovementMode,
) -> None:
    """store is a PostgresImprovementStore on repo, and owner_rejection its ObservedSignals for a rollback that the
    owner asks for. The host passes them in, because this block does not import the improve block.
    owner is (tenant, normalized email). ceiling is the setting of the server: no switch goes above it,
    and below propose the owner can still look and roll back, but not decide."""
    tenant, _ = owner
    origin, observe_only = origin_of(public_url), ceiling is not ImprovementMode.PROPOSE

    def rows(query: str, *params: str) -> list[dict[str, Any]]:
        with repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant,))
            return cur.execute(query, (tenant, *params)).fetchall()

    def list_candidates(_id: str, _body: None) -> Response:
        return _reply(200, {"policy_version": POLICY_VERSION, "control_state": store.get_versioned_state(tenant),
                            "candidates": rows(_LIST)})

    def approve(candidate_id: str, seen: ApproveInput) -> Response:
        candidate = store.get_candidate(tenant, candidate_id)
        if candidate is None:
            return json_error(404, "unknown candidate")
        # What is compared here cannot change afterwards: the app role may not update it.
        current = {"content_digest": candidate.content_digest, "evidence_digest": candidate.evidence_digest,
                   "target_version": candidate.target_version, "policy_version": POLICY_VERSION}
        if stale := [f"{name}_mismatch" for name, value in current.items() if getattr(seen, f"expected_{name}") != value]:
            return _conflict(*stale)
        _, email = owner
        return _saved(store.issue_and_apply_with_approval(
            tenant, candidate_id, owner_id=email, ttl=APPROVAL_TTL,
            read_version_fn=lambda cur: applier.read_version(cur, tenant, candidate.target_key),
            apply_target_fn=lambda cur: applier.apply_in_tx(cur, tenant, candidate)))

    def reject(candidate_id: str, _body: None) -> Response:
        if store.get_candidate(tenant, candidate_id) is None:
            return json_error(404, "unknown candidate")
        return _saved(store.transition(tenant, candidate_id, CandidateStatus.REJECTED, actor=Actor.OWNER))

    def rollback(candidate_id: str, seen: RollbackInput) -> Response:
        """200 also when the rollback failed: to_status is then rollback_failed_halt and force_mode is off."""
        found = rows("SELECT target_key, applied_version FROM public.improvement_candidates"
                     " WHERE tenant_id = %s AND candidate_id = %s", candidate_id)
        if not found:
            return json_error(404, "unknown candidate")
        target, applied = found[0]["target_key"], found[0]["applied_version"]
        if seen.expected_applied_version != applied:  # once set, it stays
            return _conflict("applied_version_mismatch")
        return _saved(store.record_rollback(
            tenant, candidate_id, owner_rejection, actor=Actor.OWNER,
            read_version_fn=lambda cur: applier.read_version(cur, tenant, target),
            rollback_target_fn=lambda cur: applier.rollback_in_tx(cur, tenant, target, applied)))

    def show_mode(_id: str, _body: None) -> Response:
        return _reply(200, store.get_versioned_state(tenant))

    def switch(_id: str, seen: ModeInput) -> Response:
        return _reply(200, store.switch_mode(
            tenant, seen.target_mode, expected=seen.expected_current_mode, expected_version=seen.expected_state_version,
            ceiling=ceiling, reason=seen.reason,
            acknowledge_halt=seen.acknowledge_halt, expected_halted_reason=seen.expected_halted_reason))

    def guarded(
        work: Callable[[str, Any], Response], model: type[_Input] | None = None, *, decides: bool = False,
    ) -> Callable[..., Any]:
        async def route(request: Request) -> Response:
            if request.method == "POST" and (rejected := cross_site_rejection(request, origin)) is not None:
                return rejected
            try:
                session = await run_in_threadpool(resolve_web_session, auth, request)
                if session is None:
                    return json_error(401, "the owner's email session is required")
                if (session.tenant_id, session.email) != owner:
                    return json_error(403, "only the owner may do this")
                if decides and observe_only:
                    return _conflict("observe_only")
                candidate_id = request.path_params.get("candidate_id", "")
                if not (candidate_id.isascii() and candidate_id.isprintable()):  # PostgreSQL refuses a NUL
                    return json_error(404, "unknown candidate")
                body = None
                if model is not None:
                    try:
                        body = model.model_validate(await read_json_object(request))
                    except ValidationError:
                        return json_error(422, f"the body takes only valid {', '.join(model.model_fields)}")
                return await run_in_threadpool(work, candidate_id, body)
            except ForbiddenTransition as refused:
                return _conflict(*refused.reasons)
            except Exception as exc:  # noqa: BLE001 - a database error can quote its arguments
                logger.warning("improvement inbox request failed: %s", type(exc).__name__)
                return json_error(503, "the request could not be completed; read the list again")
        return route

    for method, path, route in (
        ("GET", PREFIX, guarded(list_candidates)),
        ("GET", MODE_PATH, guarded(show_mode)),
        ("POST", MODE_PATH, guarded(switch, ModeInput)),
        ("POST", PREFIX + "/{candidate_id}/approve", guarded(approve, ApproveInput, decides=True)),
        ("POST", PREFIX + "/{candidate_id}/reject", guarded(reject, decides=True)),
        ("POST", PREFIX + "/{candidate_id}/rollback", guarded(rollback, RollbackInput)),
    ):
        app.add_api_route(path, route, methods=[method], include_in_schema=False, response_model=None)
