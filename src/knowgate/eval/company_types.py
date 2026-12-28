"""Types that the evaluation and skills blocks share, so that neither imports the other."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import re
from typing import TYPE_CHECKING, Protocol
from urllib.parse import urlsplit

from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field, field_validator

from knowgate.auth.membership import MembershipSnapshot
from knowgate.auth.policy import ACCESS_ROLES

if TYPE_CHECKING:
    from fastapi import FastAPI, Request

_OWNER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?")
_REPO = re.compile(r"[A-Za-z0-9_.-]{1,100}")
GITHUB_PREFIX = "https://github.com/"


@dataclass(frozen=True)
class Reviewer:
    tenant: str
    email: str
    admin: bool
    document_roles: tuple[str, ...]
    membership: MembershipSnapshot | None = None

    def workspace_grants(self) -> Jsonb | None:
        if self.membership is None:
            return None
        grants: dict[str, list[str]] = {}
        if self.membership.status != "active":
            return Jsonb(grants)
        for grant in self.membership.grants:
            if grant.role in ACCESS_ROLES:
                grants.setdefault(grant.workspace_id, []).append(grant.role)
        return Jsonb(grants)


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
        return f"{GITHUB_PREFIX}{owner}/{repo}"

    @field_validator("role", mode="before")
    @classmethod
    def trim_role(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value

    @property
    def github_path(self) -> str:
        return self.github_url.removeprefix(GITHUB_PREFIX)


class SkillRoutes(Protocol):
    """A skill store that adds its own pages to the company application."""

    def register_routes(
        self,
        app: FastAPI,
        reviewer_for: Callable[[Request], Reviewer | None],
        origin: str | None,
        domains: frozenset[str],
    ) -> None: ...
