import re
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator

from knowgate.auth.policy import normalize_email
from knowgate.eval.company_projects import ProjectRepository

SLUG_PATTERN = r"^[a-z0-9]+(-[a-z0-9]+)*$"
Slug = Annotated[str, StringConstraints(pattern=SLUG_PATTERN, min_length=1, max_length=50)]
Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]
Scope = Literal["company", "role", "project", "repo"]
Action = Literal["draft", "publish", "unpublish"]


class SkillTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope: Scope = "company"
    scope_id: str = Field(default="", max_length=50)

    @model_validator(mode="after")
    def validate_target(self):
        if self.scope == "company":
            if self.scope_id:
                raise ValueError("회사 공통에는 대상 ID가 없어야 합니다.")
        elif self.scope == "repo":
            self.scope_id = str(UUID(self.scope_id))
        else:
            if not re.fullmatch(SLUG_PATTERN, self.scope_id):
                raise ValueError("역할 또는 프로젝트 ID가 올바르지 않습니다.")
        return self


class SkillIdentity(SkillTarget):
    skill_key: Slug


class SkillChange(SkillIdentity):
    title: Name
    markdown: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=8000)]
    revision: int = Field(ge=0, le=2_147_483_646, strict=True)
    action: Action = "draft"


class SkillDelete(SkillIdentity):
    revision: int = Field(ge=1, le=2_147_483_647, strict=True)


class SkillRole(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role_id: Slug
    name: Name
    editor_emails: list[str] = Field(max_length=30)

    @field_validator("editor_emails")
    @classmethod
    def normalize_editors(cls, addresses: list[str]) -> list[str]:
        normalized = []
        for address in addresses:
            email = normalize_email(address)
            if email is None:
                raise ValueError("편집자 이메일을 확인하세요.")
            normalized.append(email)
        return sorted(set(normalized))


class RepoSkillRoles(BaseModel):
    model_config = ConfigDict(extra="forbid")
    repo_id: UUID
    role_ids: list[Slug] = Field(max_length=20)


class SkillContext(BaseModel):
    model_config = ConfigDict(extra="forbid")
    project_id: Slug | None = None
    github_repo: str | None = Field(default=None, max_length=250)
    role_id: Slug | None = None
    offset: int = Field(default=0, ge=0, le=2_147_483_647, strict=True)

    @field_validator("github_repo")
    @classmethod
    def normalize_repository(cls, repository: str | None) -> str | None:
        if repository is None:
            return None
        value = repository.strip()
        url = value if "://" in value else "https://github.com/" + value
        return ProjectRepository(github_url=url, role="Skill context").github_path
