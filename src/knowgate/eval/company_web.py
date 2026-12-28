"""Email-authenticated review of company queries and MCP answer snapshots."""

from __future__ import annotations

from pathlib import Path
from typing import Literal
from uuid import UUID

from fastapi import FastAPI, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field, ValidationError

from knowgate.auth.service import EmailAuthService
from knowgate.auth.web_guard import cross_site_rejection, json_error, origin_of, secure, resolve_web_session
from knowgate.eval.company_members import CompanyMemberStore
from knowgate.eval.company_store import CompanyEvaluationStore
from knowgate.eval.company_projects import CompanyProjectStore
from knowgate.eval.company_types import Reviewer, SkillRoutes
from knowgate.eval.company_project_web import register_company_projects


class ReviewInput(BaseModel):
    verdict: Literal["pass", "fail", "needs_review"]
    issue: Literal["", "wrong_target", "missing_source", "incorrect_citation", "unsupported_answer", "other"] = ""
    note: str = Field(default="", max_length=2000)


def register_company_evaluation(
    app: FastAPI,
    auth: EmailAuthService,
    store: CompanyEvaluationStore,
    *,
    tenant: str,
    admins: frozenset[str],
    public_url: str,
    project_store: CompanyProjectStore | None = None,
    member_store: CompanyMemberStore | None = None,
    skill_store: SkillRoutes | None = None,
) -> None:
    root = Path(__file__).parent
    assets = {
        key: (root / f"company_review.{key}").read_bytes()
        for key in ("html", "css", "js")
    }
    origin = origin_of(public_url)

    def reviewer_for(request: Request) -> Reviewer | None:
        session = resolve_web_session(auth, request)
        if session is None or session.tenant_id != tenant:
            return None
        admin = member_store.is_admin(session.email) if member_store is not None else session.email in admins
        return Reviewer(session.tenant_id, session.email, admin, auth.policy.token_roles, session.membership)

    if project_store is not None:
        register_company_projects(app, project_store, reviewer_for, origin, auth, admins, member_store)

    if skill_store is not None:
        skill_store.register_routes(app, reviewer_for, origin, auth.policy.allowed_domains)

    @app.get("/company-projects.js", include_in_schema=False)
    def project_script() -> Response:
        return secure(Response((root / "company_projects.js").read_bytes(), media_type="text/javascript; charset=utf-8"))

    @app.get("/admin", include_in_schema=False)
    @app.get("/evaluation", include_in_schema=False)
    def page() -> Response:
        return secure(Response(assets["html"], media_type="text/html; charset=utf-8"))

    @app.get("/evaluation.css", include_in_schema=False)
    def style() -> Response:
        return secure(Response(assets["css"], media_type="text/css; charset=utf-8"))

    @app.get("/evaluation.js", include_in_schema=False)
    def script() -> Response:
        return secure(Response(assets["js"], media_type="text/javascript; charset=utf-8"))

    @app.get("/admin/overview", include_in_schema=False)
    def admin_overview(request: Request) -> Response:
        reviewer = reviewer_for(request)
        if reviewer is None:
            return json_error(401, "관리자 화면에는 이메일 인증이 필요합니다.")
        if not reviewer.admin:
            return json_error(403, "평가 관리자 권한이 필요합니다.")
        return secure(JSONResponse(jsonable_encoder(store.admin_overview(reviewer))))

    @app.get("/evaluation/traces", include_in_schema=False)
    def list_traces(
        request: Request,
        offset: int = Query(default=0, ge=0),
        review_filter: Literal["all", "reported", "pending"] = Query(default="all", alias="filter"),
    ) -> Response:
        reviewer = reviewer_for(request)
        if reviewer is None:
            return json_error(401, "평가를 보려면 이메일 인증이 필요합니다.")
        rows = store.list(reviewer, offset=offset, limit=26, review_filter=review_filter)
        return secure(JSONResponse(jsonable_encoder({
            "admin": reviewer.admin, "traces": rows[:25], "has_more": len(rows) > 25,
        })))

    @app.post("/evaluation/traces/{trace_id}", include_in_schema=False)
    async def save_review(trace_id: UUID, request: Request) -> Response:
        rejected = cross_site_rejection(request, origin)
        if rejected is not None:
            return rejected
        reviewer = await run_in_threadpool(reviewer_for, request)
        if reviewer is None:
            return json_error(401, "평가를 저장하려면 이메일 인증이 필요합니다.")
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > 32_768:
                return json_error(413, "평가 내용이 너무 깁니다.")
            body.extend(chunk)
        try:
            review = ReviewInput.model_validate_json(body)
        except ValidationError:
            return json_error(422, "판정, 사유 또는 메모를 확인하세요.")
        saved = await run_in_threadpool(
            store.review, reviewer, trace_id, verdict=review.verdict, issue=review.issue, note=review.note.strip(),
        )
        if not saved:
            return json_error(404, "평가할 질의를 찾을 수 없습니다.")
        return secure(JSONResponse({"saved": True}))
