"""Administrator project and GitHub repository catalog."""

from __future__ import annotations

from contextlib import contextmanager
import re
from typing import Any, Iterator
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import BaseModel, Field, field_validator

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.eval.company_store import Reviewer

_OWNER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")
_REPO = re.compile(r"[A-Za-z0-9_.-]{1,100}")
_GITHUB = "https://github.com/"


class ProjectName(BaseModel):
    name: str = Field(min_length=1, max_length=120)

    @field_validator("name", mode="before")
    @classmethod
    def trim_name(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value


class NewProject(ProjectName):
    project_id: str = Field(pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$", max_length=50)


class ProjectRepository(BaseModel):
    github_url: str = Field(max_length=250)
    role: str = Field(min_length=1, max_length=200)

    @field_validator("github_url")
    @classmethod
    def canonical_github_url(cls, value: str) -> str:
        try:
            url = urlsplit(value.strip())
            parts = url.path.removesuffix("/").lstrip("/").split("/")
            if url.scheme != "https" or url.netloc.lower() != "github.com" or url.query or url.fragment:
                raise ValueError()
            owner, repo = parts
            repo = repo.removesuffix(".git")
            if not _OWNER.fullmatch(owner) or not _REPO.fullmatch(repo) or repo in {".", ".."}:
                raise ValueError()
        except ValueError:
            raise ValueError("GitHub 저장소 주소(https://github.com/조직/저장소)를 입력하세요.") from None
        return f"{_GITHUB}{owner}/{repo}"

    @field_validator("role", mode="before")
    @classmethod
    def trim_role(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value

    @property
    def github_path(self) -> str:
        return self.github_url.removeprefix(_GITHUB)


class CompanyProjectStore:
    def __init__(self, repository: PostgresKnowledgeRepository) -> None:
        self.repo = repository

    @contextmanager
    def _cursor(self, reviewer: Reviewer) -> Iterator[Any]:
        if not reviewer.admin:
            raise PermissionError("Evaluation administrator required")
        with self.repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (reviewer.tenant,))
            yield cur
            conn.commit()

    def list_projects(self, reviewer: Reviewer, *, offset: int, limit: int) -> list[dict[str, Any]]:
        with self._cursor(reviewer) as cur:
            cur.execute("""
                WITH page AS (
                    SELECT project_id, name, tenant_id FROM public.company_projects
                    WHERE tenant_id = %s ORDER BY project_id LIMIT %s OFFSET %s
                )
                SELECT p.project_id, p.name, count(r.repository_id) AS repository_count
                FROM page p LEFT JOIN public.company_project_repositories r
                 ON r.tenant_id = p.tenant_id AND r.project_id = p.project_id
                GROUP BY p.project_id, p.name ORDER BY p.project_id
            """, (reviewer.tenant, limit, offset))
            return cur.fetchall()

    def create_project(self, reviewer: Reviewer, data: NewProject) -> bool:
        with self._cursor(reviewer) as cur:
            cur.execute("""
                INSERT INTO public.company_projects (tenant_id, project_id, name)
                VALUES (%s, %s, %s) ON CONFLICT (tenant_id, project_id) DO NOTHING
                RETURNING project_id
            """, (reviewer.tenant, data.project_id, data.name))
            return cur.fetchone() is not None

    def rename_project(self, reviewer: Reviewer, project_id: str, data: ProjectName) -> bool:
        with self._cursor(reviewer) as cur:
            cur.execute("""
                UPDATE public.company_projects SET name = %s, updated_at = now()
                WHERE tenant_id = %s AND project_id = %s RETURNING project_id
            """, (data.name, reviewer.tenant, project_id))
            return cur.fetchone() is not None

    def list_repositories(
        self, reviewer: Reviewer, project_id: str, *, offset: int, limit: int,
    ) -> list[dict[str, Any]] | None:
        with self._cursor(reviewer) as cur:
            cur.execute("""
                SELECT r.repository_id, %s || r.github_path AS github_url, r.role
                FROM public.company_projects p
                LEFT JOIN LATERAL (
                    SELECT repository_id, github_path, role
                    FROM public.company_project_repositories
                    WHERE tenant_id = p.tenant_id AND project_id = p.project_id
                    ORDER BY lower(github_path), repository_id LIMIT %s OFFSET %s
                ) r ON true
                WHERE p.tenant_id = %s AND p.project_id = %s
                ORDER BY lower(r.github_path), r.repository_id
            """, (_GITHUB, limit, offset, reviewer.tenant, project_id))
            rows = cur.fetchall()
            if not rows:
                return None
            return [row for row in rows if row["repository_id"] is not None]

    def add_repository(self, reviewer: Reviewer, project_id: str, data: ProjectRepository) -> UUID | None:
        with self._cursor(reviewer) as cur:
            cur.execute("""
                INSERT INTO public.company_project_repositories (tenant_id, project_id, github_path, role)
                SELECT tenant_id, project_id, %s, %s FROM public.company_projects
                WHERE tenant_id = %s AND project_id = %s RETURNING repository_id
            """, (data.github_path, data.role, reviewer.tenant, project_id))
            row = cur.fetchone()
            return row["repository_id"] if row else None

    def edit_repository(
        self, reviewer: Reviewer, project_id: str, repository_id: UUID, data: ProjectRepository,
    ) -> bool:
        with self._cursor(reviewer) as cur:
            cur.execute("""
                UPDATE public.company_project_repositories
                SET github_path = %s, role = %s, updated_at = now()
                WHERE tenant_id = %s AND project_id = %s AND repository_id = %s
                RETURNING repository_id
            """, (data.github_path, data.role, reviewer.tenant, project_id, repository_id))
            return cur.fetchone() is not None

    def list_managers(
        self, reviewer: Reviewer, project_id: str, *, offset: int, limit: int,
    ) -> list[dict[str, Any]] | None:
        with self._cursor(reviewer) as cur:
            cur.execute("""
                SELECT manager.email, coalesce(access.disabled, false) AS disabled
                FROM public.company_projects AS p
                LEFT JOIN LATERAL (
                    SELECT email FROM public.company_project_managers
                    WHERE tenant_id = p.tenant_id AND project_id = p.project_id
                    ORDER BY email LIMIT %s OFFSET %s
                ) AS manager ON true
                LEFT JOIN public.auth_employee_access AS access
                    ON access.tenant_id = p.tenant_id AND access.email = manager.email
                WHERE p.tenant_id = %s AND p.project_id = %s
                ORDER BY manager.email
            """, (limit, offset, reviewer.tenant, project_id))
            rows = cur.fetchall()
            if not rows:
                return None
            return [row for row in rows if row["email"] is not None]

    def set_manager(self, reviewer: Reviewer, project_id: str, email: str, *, assigned: bool) -> bool:
        with self._cursor(reviewer) as cur:
            cur.execute(
                "SELECT 1 FROM public.company_projects WHERE tenant_id = %s AND project_id = %s",
                (reviewer.tenant, project_id),
            )
            if cur.fetchone() is None:
                return False
            if assigned:
                cur.execute(
                    """INSERT INTO public.company_project_managers (tenant_id, project_id, email, assigned_by)
                    VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING""",
                    (reviewer.tenant, project_id, email, reviewer.email),
                )
            else:
                cur.execute(
                    "DELETE FROM public.company_project_managers WHERE tenant_id = %s AND project_id = %s AND email = %s",
                    (reviewer.tenant, project_id, email),
                )
            return True
