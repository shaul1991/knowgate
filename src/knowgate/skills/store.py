"""Persistence and write permissions for company skills."""

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.eval.company_store import Reviewer
from knowgate.skills.models import RepoSkillRoles, SkillChange, SkillContext, SkillRole, SkillTarget

PAGE_SIZE = 10


class SkillConflict(ValueError):
    pass


class CompanySkillStore:
    def __init__(self, repo: PostgresKnowledgeRepository) -> None:
        self.repo = repo

    @contextmanager
    def _cursor(self, tenant: str) -> Iterator[Any]:
        with self.repo._connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant,))
            yield cur

    def catalog(self, reviewer: Reviewer) -> dict[str, Any]:
        with self._cursor(reviewer.tenant) as cur:
            cur.execute("""
                SELECT role_id, name, CASE WHEN %s THEN editor_emails ELSE ARRAY[]::text[] END AS editor_emails
                FROM public.company_skill_roles WHERE tenant_id = %s ORDER BY name, role_id
            """, (reviewer.admin, reviewer.tenant))
            roles = cur.fetchall()
            cur.execute(
                "SELECT project_id, name FROM public.company_projects WHERE tenant_id = %s ORDER BY name, project_id",
                (reviewer.tenant,),
            )
            return {"admin": reviewer.admin, "roles": roles, "projects": cur.fetchall()}

    def repositories(self, reviewer: Reviewer, project_id: str) -> list[dict[str, Any]]:
        with self._cursor(reviewer.tenant) as cur:
            cur.execute("""
                SELECT repository_id::text AS repo_id, github_path, role AS purpose, skill_role_ids
                FROM public.company_project_repositories WHERE tenant_id = %s AND project_id = %s
                ORDER BY lower(github_path), repository_id
            """, (reviewer.tenant, project_id))
            return cur.fetchall()

    def save_role(self, reviewer: Reviewer, data: SkillRole) -> None:
        if not reviewer.admin:
            raise PermissionError("회사 관리자만 역할과 편집자를 지정할 수 있습니다.")
        with self._cursor(reviewer.tenant) as cur:
            cur.execute("""
                INSERT INTO public.company_skill_roles (tenant_id, role_id, name, editor_emails)
                VALUES (%s, %s, %s, %s) ON CONFLICT (tenant_id, role_id)
                DO UPDATE SET name = excluded.name, editor_emails = excluded.editor_emails
            """, (reviewer.tenant, data.role_id, data.name, data.editor_emails))

    def save_repo_roles(self, reviewer: Reviewer, data: RepoSkillRoles) -> None:
        if not reviewer.admin:
            raise PermissionError("회사 관리자만 저장소의 전문영역을 지정할 수 있습니다.")
        role_ids = sorted(set(data.role_ids))
        with self._cursor(reviewer.tenant) as cur:
            cur.execute("""
                SELECT count(*) AS matching FROM public.company_skill_roles
                WHERE tenant_id = %s AND role_id = ANY(%s::text[])
            """, (reviewer.tenant, role_ids))
            if cur.fetchone()["matching"] != len(role_ids):
                raise ValueError("등록된 전문영역만 지정할 수 있습니다.")
            cur.execute("""
                UPDATE public.company_project_repositories SET skill_role_ids = %s
                WHERE tenant_id = %s AND repository_id = %s
            """, (role_ids, reviewer.tenant, data.repo_id))
            if not cur.rowcount:
                raise LookupError("저장소를 찾을 수 없습니다.")

    def _can_edit(self, cur: Any, reviewer: Reviewer, target: SkillTarget) -> bool:
        if target.scope == "company":
            return reviewer.admin
        if target.scope == "role":
            cur.execute("""
                SELECT %s = ANY(editor_emails) AS editor FROM public.company_skill_roles
                WHERE tenant_id = %s AND role_id = %s
            """, (reviewer.email, reviewer.tenant, target.scope_id))
        elif target.scope == "project":
            cur.execute("""
                SELECT EXISTS (SELECT FROM public.company_project_managers m
                    WHERE m.tenant_id = p.tenant_id AND m.project_id = p.project_id AND m.email = %s) AS editor
                FROM public.company_projects p WHERE p.tenant_id = %s AND p.project_id = %s
            """, (reviewer.email, reviewer.tenant, target.scope_id))
        else:
            cur.execute("""
                SELECT EXISTS (SELECT FROM public.company_project_managers m
                    WHERE m.tenant_id = r.tenant_id AND m.project_id = r.project_id AND m.email = %s) AS editor
                FROM public.company_project_repositories r WHERE r.tenant_id = %s AND r.repository_id = %s
            """, (reviewer.email, reviewer.tenant, target.scope_id))
        row = cur.fetchone()
        if row is None:
            raise LookupError("스킬을 적용할 대상을 찾을 수 없습니다.")
        return reviewer.admin or row["editor"]

    def list_scope(self, reviewer: Reviewer, target: SkillTarget, *, offset: int) -> dict[str, Any]:
        with self._cursor(reviewer.tenant) as cur:
            editable = self._can_edit(cur, reviewer, target)
            cur.execute("""
                SELECT skill_key, CASE WHEN %s THEN revision ELSE published_revision END AS revision, published_revision,
                    CASE WHEN %s THEN title ELSE published_title END AS title,
                    CASE WHEN %s THEN markdown ELSE published_markdown END AS markdown,
                    published_at
                FROM public.company_skills
                WHERE tenant_id = %s AND scope = %s AND scope_id = %s AND (%s OR published_revision IS NOT NULL)
                ORDER BY skill_key LIMIT %s OFFSET %s
            """, (editable, editable, editable, reviewer.tenant, target.scope, target.scope_id,
                  editable, PAGE_SIZE + 1, offset))
            rows = cur.fetchall()
            return {"editable": editable, "skills": rows[:PAGE_SIZE], "has_more": len(rows) > PAGE_SIZE}

    def save_skill(self, reviewer: Reviewer, change: SkillChange) -> None:
        with self._cursor(reviewer.tenant) as cur:
            if not self._can_edit(cur, reviewer, change):
                raise PermissionError("이 범위의 스킬 편집 권한이 필요합니다.")
            key = (reviewer.tenant, change.scope, change.scope_id, change.skill_key)
            if change.revision == 0:
                if change.action == "unpublish":
                    raise ValueError("먼저 스킬을 저장하세요.")
                publish = change.action == "publish"
                cur.execute("""
                    INSERT INTO public.company_skills (
                        tenant_id, scope, scope_id, skill_key, title, markdown, revision, updated_by,
                        published_title, published_markdown, published_revision, published_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, 1, %s, %s, %s, %s, CASE WHEN %s THEN now() END)
                    ON CONFLICT DO NOTHING
                """, (*key, change.title, change.markdown, reviewer.email,
                      change.title if publish else None, change.markdown if publish else None,
                      1 if publish else None, publish))
            else:
                cur.execute("""
                    UPDATE public.company_skills
                    SET title = %s, markdown = %s, revision = revision + 1, updated_at = now(), updated_by = %s,
                        published_title = CASE %s WHEN 'publish' THEN %s WHEN 'unpublish' THEN NULL ELSE published_title END,
                        published_markdown = CASE %s WHEN 'publish' THEN %s WHEN 'unpublish' THEN NULL ELSE published_markdown END,
                        published_revision = CASE %s WHEN 'publish' THEN revision + 1 WHEN 'unpublish' THEN NULL ELSE published_revision END,
                        published_at = CASE %s WHEN 'publish' THEN now() WHEN 'unpublish' THEN NULL ELSE published_at END
                    WHERE tenant_id = %s AND scope = %s AND scope_id = %s AND skill_key = %s AND revision = %s
                """, (change.title, change.markdown, reviewer.email, change.action, change.title, change.action,
                      change.markdown, change.action, change.action, *key, change.revision))
            if not cur.rowcount:
                raise SkillConflict("다른 사용자가 스킬을 변경했습니다. 목록을 다시 불러온 뒤 편집하세요.")

    def published(self, reviewer: Reviewer, context: SkillContext) -> dict[str, Any]:
        with self._cursor(reviewer.tenant) as cur:
            cur.execute("""
                SELECT 1 FROM public.company_members m
                WHERE m.tenant_id = %s AND m.email = %s AND NOT EXISTS (
                    SELECT FROM public.auth_employee_access a
                    WHERE a.tenant_id = m.tenant_id AND a.email = m.email AND a.disabled
                )
            """, (reviewer.tenant, reviewer.email))
            if cur.fetchone() is None:
                raise PermissionError("인증된 회사 직원만 스킬을 조회할 수 있습니다.")
            project_id = context.project_id
            repo_id = None
            role_ids = set()
            if context.role_id is not None:
                self._can_edit(cur, reviewer, SkillTarget(scope="role", scope_id=context.role_id))
                role_ids.add(context.role_id)
            if context.github_repo is not None:
                # An exact owner/repo can be shared by multiple projects. Require a project in that case.
                cur.execute("""
                    SELECT project_id, repository_id::text AS repo_id, skill_role_ids
                    FROM public.company_project_repositories
                    WHERE tenant_id = %s AND lower(github_path) = lower(%s)
                        AND (%s::text IS NULL OR project_id = %s)
                    ORDER BY project_id LIMIT 2
                """, (reviewer.tenant, context.github_repo, project_id, project_id))
                matches = cur.fetchall()
                if not matches:
                    raise LookupError("일치하는 프로젝트 저장소를 찾을 수 없습니다.")
                if len(matches) > 1:
                    raise ValueError("여러 프로젝트에 등록된 저장소입니다. 프로젝트 ID를 함께 지정하세요.")
                repo = matches[0]
                project_id, repo_id = repo["project_id"], repo["repo_id"]
                role_ids.update(repo["skill_role_ids"])
            elif project_id is not None:
                self._can_edit(cur, reviewer, SkillTarget(scope="project", scope_id=project_id))
            cur.execute("""
                SELECT scope, scope_id, skill_key, published_title AS title,
                    published_markdown AS markdown, published_revision AS revision, published_at
                FROM public.company_skills
                WHERE tenant_id = %s AND published_revision IS NOT NULL
                   AND (scope = 'company' OR (scope = 'role' AND scope_id = ANY(%s::text[]))
                      OR (scope = 'project' AND scope_id = %s) OR (scope = 'repo' AND scope_id = %s))
                ORDER BY CASE scope WHEN 'company' THEN 0 WHEN 'role' THEN 1 WHEN 'project' THEN 2 ELSE 3 END,
                    scope_id, skill_key
                LIMIT %s OFFSET %s
            """, (reviewer.tenant, sorted(role_ids), project_id, repo_id, PAGE_SIZE + 1, context.offset))
            rows = cur.fetchall()
            return {
                "project_id": project_id, "github_repo": context.github_repo, "role_ids": sorted(role_ids),
                "skills": rows[:PAGE_SIZE], "has_more": len(rows) > PAGE_SIZE,
                "next_offset": context.offset + PAGE_SIZE if len(rows) > PAGE_SIZE else None,
            }
