"""Company project management routes under the existing administrator session."""

from collections.abc import Callable
from typing import TypeVar
from uuid import UUID

from fastapi import FastAPI, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse, Response
from psycopg.errors import UniqueViolation
from pydantic import BaseModel, ValidationError

from knowgate.auth.web import _cross_site_rejection, _json_error, _read_json_object, _secure
from knowgate.eval.company_projects import CompanyProjectStore, NewProject, ProjectName, ProjectRepository
from knowgate.eval.company_store import Reviewer

PAGE_SIZE = 25
Input = TypeVar("Input", bound=BaseModel)


def register_company_projects(
    app: FastAPI,
    store: CompanyProjectStore,
    reviewer_for: Callable[[Request], Reviewer | None],
    origin: str | None,
) -> None:
    def admin_for(request: Request) -> Reviewer | Response:
        reviewer = reviewer_for(request)
        if reviewer is None:
            return _json_error(401, "이메일 인증이 필요합니다.")
        if not reviewer.admin:
            return _json_error(403, "평가 관리자 권한이 필요합니다.")
        return reviewer

    async def write_input(request: Request, model: type[Input]) -> tuple[Reviewer, Input] | Response:
        rejected = _cross_site_rejection(request, origin)
        if rejected is not None:
            return rejected
        reviewer = await run_in_threadpool(admin_for, request)
        if isinstance(reviewer, Response):
            return reviewer
        try:
            return reviewer, model.model_validate(await _read_json_object(request))
        except ValidationError:
            return _json_error(422, "입력 형식을 확인하세요.")

    @app.get("/admin/projects", include_in_schema=False)
    def projects(request: Request, offset: int = Query(default=0, ge=0)) -> Response:
        reviewer = admin_for(request)
        if isinstance(reviewer, Response):
            return reviewer
        rows = store.list_projects(reviewer, limit=PAGE_SIZE + 1, offset=offset)
        return _secure(JSONResponse({"projects": rows[:PAGE_SIZE], "has_more": len(rows) > PAGE_SIZE}))

    @app.post("/admin/projects", include_in_schema=False)
    async def create_project(request: Request) -> Response:
        values = await write_input(request, NewProject)
        if isinstance(values, Response):
            return values
        reviewer, data = values
        if not await run_in_threadpool(store.create_project, reviewer, data):
            return _json_error(409, "이미 등록된 프로젝트 ID입니다.")
        return _secure(JSONResponse({"project_id": data.project_id}, status_code=201))

    @app.patch("/admin/projects/{project_id}", include_in_schema=False)
    async def rename_project(project_id: str, request: Request) -> Response:
        values = await write_input(request, ProjectName)
        if isinstance(values, Response):
            return values
        reviewer, data = values
        if not await run_in_threadpool(store.rename_project, reviewer, project_id, data):
            return _json_error(404, "프로젝트를 찾을 수 없습니다.")
        return _secure(JSONResponse({"saved": True}))

    @app.get("/admin/projects/{project_id}/repositories", include_in_schema=False)
    def repositories(project_id: str, request: Request, offset: int = Query(default=0, ge=0)) -> Response:
        reviewer = admin_for(request)
        if isinstance(reviewer, Response):
            return reviewer
        rows = store.list_repositories(reviewer, project_id, limit=PAGE_SIZE + 1, offset=offset)
        if rows is None:
            return _json_error(404, "프로젝트를 찾을 수 없습니다.")
        return _secure(JSONResponse(jsonable_encoder({
            "repositories": rows[:PAGE_SIZE], "has_more": len(rows) > PAGE_SIZE,
        })))

    @app.post("/admin/projects/{project_id}/repositories", include_in_schema=False)
    async def add_repository(project_id: str, request: Request) -> Response:
        values = await write_input(request, ProjectRepository)
        if isinstance(values, Response):
            return values
        reviewer, data = values
        try:
            repository_id = await run_in_threadpool(store.add_repository, reviewer, project_id, data)
        except UniqueViolation:
            return _json_error(409, "이미 이 프로젝트에 등록된 저장소입니다.")
        if repository_id is None:
            return _json_error(404, "프로젝트를 찾을 수 없습니다.")
        return _secure(JSONResponse({"repository_id": str(repository_id)}, status_code=201))

    @app.patch("/admin/projects/{project_id}/repositories/{repository_id}", include_in_schema=False)
    async def edit_repository(project_id: str, repository_id: UUID, request: Request) -> Response:
        values = await write_input(request, ProjectRepository)
        if isinstance(values, Response):
            return values
        reviewer, data = values
        try:
            saved = await run_in_threadpool(store.edit_repository, reviewer, project_id, repository_id, data)
        except UniqueViolation:
            return _json_error(409, "이미 이 프로젝트에 등록된 저장소입니다.")
        if not saved:
            return _json_error(404, "프로젝트 저장소를 찾을 수 없습니다.")
        return _secure(JSONResponse({"saved": True}))
