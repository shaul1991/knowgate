"""Web management and reading of scoped skills through the company session."""

from collections.abc import Callable
from pathlib import Path
from typing import TypeVar

from fastapi import FastAPI, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse, Response
from markdown_it import MarkdownIt
from pydantic import BaseModel, ValidationError

from knowgate.auth.policy import is_allowed_email
from knowgate.auth.web import _cross_site_rejection, _json_error, _read_json_object, _secure
from knowgate.eval.company_store import Reviewer
from knowgate.skills.models import (
    RepoSkillRoles, Scope, SkillChange, SkillContext, SkillDelete, SkillIdentity, SkillRole, SkillTarget, Slug,
)
from knowgate.skills.store import CompanySkillStore, SkillConflict

Input = TypeVar("Input", bound=BaseModel)
ASSETS = Path(__file__).parent
MARKDOWN = MarkdownIt("js-default", {"html": False, "linkify": False}).disable("image")


def register_skills(
    app: FastAPI,
    store: CompanySkillStore,
    reviewer_for: Callable[[Request], Reviewer | None],
    origin: str | None,
    domains: frozenset[str],
) -> None:
    def response(result) -> Response:
        return _secure(JSONResponse(jsonable_encoder(result)))

    def read(request: Request, action: Callable[[Reviewer], object]) -> Response:
        viewer = reviewer_for(request)
        if viewer is None:
            return _json_error(401, "회사 이메일 인증이 필요합니다.")
        try:
            return response(action(viewer))
        except ValidationError:
            return _json_error(422, "범위 또는 저장소 형식을 확인하세요.")
        except (ValueError, LookupError, PermissionError) as exc:
            return skill_error(exc)

    async def write(request: Request, model: type[Input], action: Callable[[Reviewer, Input], None]) -> Response:
        rejected = _cross_site_rejection(request, origin)
        if rejected is not None:
            return rejected
        viewer = await run_in_threadpool(reviewer_for, request)
        if viewer is None:
            return _json_error(401, "회사 이메일 인증이 필요합니다.")
        try:
            data = model.model_validate(await _read_json_object(request, max_bytes=128 * 1024))
            await run_in_threadpool(action, viewer, data)
        except ValidationError:
            return _json_error(422, "입력 형식을 확인하세요. 스킬 본문은 최대 8,000자입니다.")
        except (PermissionError, LookupError, ValueError) as exc:
            return skill_error(exc)
        return response({"saved": True})

    def page(view: str, prefix: str, title: str) -> Response:
        html = (ASSETS / "skills.html").read_text(encoding="utf-8")
        return _secure(Response(
            html.replace("{{view}}", view).replace("{{prefix}}", prefix).replace("{{title}}", title),
            media_type="text/html; charset=utf-8",
        ))

    @app.get("/skills", include_in_schema=False)
    def list_page() -> Response:
        return page("list", ".", "스킬")

    @app.get("/skills/detail", include_in_schema=False)
    def detail_page() -> Response:
        return page("detail", "..", "스킬 상세")

    @app.get("/skills/new", include_in_schema=False)
    def create_page() -> Response:
        return page("create", "..", "스킬 추가")

    @app.get("/skills/edit", include_in_schema=False)
    def edit_page() -> Response:
        return page("edit", "..", "스킬 수정")

    @app.get("/skills.js", include_in_schema=False)
    def script() -> Response:
        return _secure(Response((ASSETS / "skills.js").read_bytes(), media_type="text/javascript; charset=utf-8"))

    @app.get("/skills.css", include_in_schema=False)
    def stylesheet() -> Response:
        return _secure(Response((ASSETS / "skills.css").read_bytes(), media_type="text/css; charset=utf-8"))

    @app.get("/skills/api/catalog", include_in_schema=False)
    def catalog(request: Request) -> Response:
        return read(request, store.catalog)

    @app.get("/skills/api/repositories", include_in_schema=False)
    def repositories(request: Request, project_id: Slug) -> Response:
        return read(request, lambda viewer: {"repositories": store.repositories(viewer, project_id)})

    @app.get("/skills/api/items", include_in_schema=False)
    def skills(
        request: Request, scope: Scope, scope_id: str = "", offset: int = Query(default=0, ge=0, le=2_147_483_647),
        summary: bool = False,
    ) -> Response:
        return read(request, lambda viewer: store.list_scope(
            viewer, SkillTarget(scope=scope, scope_id=scope_id), offset=offset, summary=summary,
        ))

    @app.get("/skills/api/items/detail", include_in_schema=False)
    def skill_detail(request: Request, scope: Scope, skill_key: Slug, scope_id: str = "", published: bool = False) -> Response:
        def load(viewer: Reviewer) -> dict:
            target = SkillIdentity(scope=scope, scope_id=scope_id, skill_key=skill_key)
            result = store.get_skill(viewer, target, published=published)
            skill = result["skill"]
            skill["rendered"] = render_markdown(skill["markdown"], skill["title"])
            return result

        return read(request, load)

    @app.get("/skills/api/matching", include_in_schema=False)
    def matching(
        request: Request, project_id: Slug | None = None, github_repo: str | None = None,
        role_id: Slug | None = None, offset: int = Query(default=0, ge=0, le=2_147_483_647),
        summary: bool = False,
    ) -> Response:
        return read(request, lambda viewer: store.published(viewer, SkillContext(
            project_id=project_id, github_repo=github_repo, role_id=role_id, offset=offset,
        ), summary=summary))

    @app.post("/skills/api/items", include_in_schema=False)
    async def save(request: Request) -> Response:
        return await write(request, SkillChange, store.save_skill)

    @app.post("/skills/api/items/delete", include_in_schema=False)
    async def delete(request: Request) -> Response:
        return await write(request, SkillDelete, store.delete_skill)

    @app.post("/skills/api/roles", include_in_schema=False)
    async def save_role(request: Request) -> Response:
        def validate_role(viewer: Reviewer, data: SkillRole) -> None:
            if any(not is_allowed_email(email, domains) for email in data.editor_emails):
                raise ValueError("편집자는 허용된 회사 이메일을 사용해야 합니다.")
            store.save_role(viewer, data)

        return await write(request, SkillRole, validate_role)

    @app.post("/skills/api/repository-roles", include_in_schema=False)
    async def save_repo_roles(request: Request) -> Response:
        return await write(request, RepoSkillRoles, store.save_repo_roles)


def render_markdown(markdown: str, title: str) -> str:
    lines = markdown.splitlines()
    if lines and lines[0].strip() == "---":
        end = next((index for index, line in enumerate(lines[1:], 1) if line.strip() == "---"), None)
        if end is not None:
            lines = lines[end + 1:]
    body = "\n".join(lines).strip()
    heading, _, rest = body.partition("\n")
    if heading == f"# {title}":
        body = rest.lstrip()
    return MARKDOWN.render(body)


def skill_error(exc: ValueError | LookupError | PermissionError) -> Response:
    if isinstance(exc, PermissionError):
        return _json_error(403, str(exc))
    if isinstance(exc, LookupError):
        return _json_error(404, str(exc))
    if isinstance(exc, SkillConflict):
        return _json_error(409, str(exc))
    return _json_error(422, str(exc))
