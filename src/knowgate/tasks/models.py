from __future__ import annotations

import re
from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

TASK_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,15}-[0-9]{1,8}$")
PROJECT_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,15}$")
TAG_RE = re.compile(r"^[a-z0-9][a-z0-9:._/-]{0,63}$")

AreaType = Literal["startup", "oss", "research", "infra", "personal", "work-meta"]
AlmTrackType = Literal["new", "enhance", "maint", "retire"]
OversightType = Literal["hitl", "hotl", "hootl"]
PriorityType = Literal["Highest", "High", "Medium", "Low", "Lowest"]
IssueTypeName = Literal["Task", "Epic", "Story", "Bug"]


def _normalize_oversight(value: object) -> object:
    return value.strip().lower() if isinstance(value, str) else value


def _validate_task_key(value: str) -> str:
    cleaned = value.strip().upper()
    if not TASK_KEY_RE.match(cleaned):
        raise ValueError("task_key must look like 'HUB-12'")
    return cleaned


def _validate_project_key(value: str) -> str:
    cleaned = value.strip().upper()
    if not PROJECT_KEY_RE.match(cleaned):
        raise ValueError("project_key must be uppercase letters/digits like 'HUB'")
    return cleaned


def _validate_tag_list(values: list[str], *, max_items: int = 12) -> list[str]:
    if len(values) > max_items:
        raise ValueError(f"At most {max_items} tags are allowed")
    cleaned: list[str] = []
    for raw in values:
        item = raw.strip().lower()
        if not item:
            continue
        if not TAG_RE.match(item):
            raise ValueError(f"Invalid tag format: {raw!r}")
        if item not in cleaned:
            cleaned.append(item)
    return cleaned


class CompletionVerification(BaseModel):
    model_config = ConfigDict(extra="forbid")

    result: Literal["passed", "failed", "not_run"]
    check: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000)]
    references: list[Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]] = Field(
        min_length=1, max_length=12, description="References to local test results, artifacts, or review receipts",
    )


class TrustedVerification(BaseModel):
    """What let a managed task complete. Built by tasks/completion.py from the execution ledger, never from caller input."""

    model_config = ConfigDict(extra="forbid")

    sources: list[str] = Field(description="Trusted evidence sources that were accepted")
    evidence_digests: list[str] = Field(description="evidence_digest of every accepted ledger row")
    nodes: dict[str, str] = Field(description="Verified head_sha by '<task_key>/<node_id>'")
    caller: CompletionVerification | None = Field(default=None, description="The caller's own report, kept as a note only")


class CompletionRecord(BaseModel):
    recorded_at: datetime
    asserted_by: Literal["caller", "trusted_evidence"] = "caller"
    verification: CompletionVerification | TrustedVerification | None = None
    request_fingerprint: str | None = None
    knowledge_document_id: str | None = None
    knowledge_workspace: str | None = None
    followups: list[dict[str, Any]] = Field(default_factory=list)

    @model_validator(mode="after")
    def _asserted_by_follows_verification(self) -> CompletionRecord:
        # Derived, so neither a stored value nor a caller can claim trusted evidence without the ledger's record.
        self.asserted_by = "trusted_evidence" if isinstance(self.verification, TrustedVerification) else "caller"
        return self


class TaskState(BaseModel):
    task_key: str
    claimed_by_device: str | None = None
    claimed_by_agent: str | None = None
    claimed_by_user: str | None = None
    lease_id: UUID | None = None
    has_lease_history: bool = False
    lease_until: datetime | None = None
    oversight: OversightType | None = None
    handoff_summary: str | None = None
    next_step: str | None = None
    git_ref: str | None = None
    artifacts: list[str] = Field(default_factory=list)
    blocked_reason: str | None = None
    completion: CompletionRecord | None = None
    updated_at: datetime | None = None


class TaskComment(BaseModel):
    author: str = ""
    body: str = ""
    created: str | None = None


class TaskItem(BaseModel):
    key: str
    url: str = ""
    summary: str
    description: str = ""
    status: str = ""
    status_category: str = ""
    priority: str | None = None
    issue_type: str = "Task"
    labels: list[str] = Field(default_factory=list)
    parent_key: str | None = None
    created: str | None = None
    updated: str | None = None
    comments: list[TaskComment] = Field(default_factory=list)


class ListTasksInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    project_key: str | None = Field(default=None, description="Jira project key (defaults to HUB)")
    area: AreaType | None = Field(default=None, description="Filter by area:* label")
    alm_track: AlmTrackType | None = Field(default=None, description="Filter by alm:* track label (new|enhance|maint|retire)")
    oversight: OversightType | None = Field(default=None, description="Filter by oversight:* label (hitl|hotl|hootl)")
    status: str | None = Field(default=None, max_length=64, description="Optional exact Jira status name")
    capabilities: list[str] = Field(
        default_factory=list,
        description="Filter tasks whose req:* tags are compatible with this device (e.g. ['any', 'macos', 'm5'])",
    )
    include_done: bool = Field(default=False, description="Include Done/completed tasks")
    limit: int = Field(default=20, ge=1, le=50)

    @field_validator("project_key")
    @classmethod
    def check_project_key(cls, v: str | None) -> str | None:
        return None if v is None else _validate_project_key(v)

    @field_validator("oversight", mode="before")
    @classmethod
    def check_oversight(cls, v: object) -> object:
        return _normalize_oversight(v)

    @field_validator("capabilities")
    @classmethod
    def check_capabilities(cls, v: list[str]) -> list[str]:
        return _validate_tag_list(v)


class GetTaskContextInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task_key: str = Field(..., description="Jira issue key, e.g. HUB-12")
    include_knowledge: bool = Field(
        default=True,
        description="Also query KnowGate RAG for related prior research/decisions",
    )
    workspace_id: str | None = Field(default=None, description="KnowGate workspace to search for related docs")

    @field_validator("task_key")
    @classmethod
    def check_task_key(cls, v: str) -> str:
        return _validate_task_key(v)


class CreateTaskInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(..., min_length=1, max_length=255)
    description: str = Field(default="", max_length=12000)
    project_key: str | None = Field(default=None, description="Jira project key (defaults to HUB)")
    area: AreaType = Field(default="personal", description="Work area label (area:<area>)")
    alm_track: AlmTrackType | None = Field(default=None, description="Optional AI-Native ALM track label (alm:new|enhance|maint|retire)")
    oversight: OversightType | None = Field(default=None, description="Optional oversight level label (oversight:hitl|hotl|hootl)")
    requires: list[str] = Field(
        default_factory=lambda: ["any"],
        description="Device capability tags (req:<tag>), e.g. ['any'] or ['macos', 'ego-browser']",
    )
    labels: list[str] = Field(default_factory=list, description="Additional Jira labels")
    priority: PriorityType | None = Field(default=None)
    issue_type: IssueTypeName = Field(default="Task")
    parent_key: str | None = Field(default=None, description="Optional parent Epic/Task key")
    request_id: UUID | None = Field(default=None, description="Stable UUID for one logical creation. Reuse it with the same inputs after an uncertain response.")

    @field_validator("project_key")
    @classmethod
    def check_project_key(cls, v: str | None) -> str | None:
        return None if v is None else _validate_project_key(v)

    @field_validator("parent_key")
    @classmethod
    def check_parent_key(cls, v: str | None) -> str | None:
        return None if v is None else _validate_task_key(v)

    @field_validator("oversight", mode="before")
    @classmethod
    def check_oversight(cls, v: object) -> object:
        return _normalize_oversight(v)

    @field_validator("requires", "labels")
    @classmethod
    def check_tags(cls, v: list[str]) -> list[str]:
        return _validate_tag_list(v)


class ClaimTaskInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task_key: str = Field(..., description="Jira issue key to claim")
    device: str = Field(..., min_length=1, max_length=64, description="Device identifier, e.g. laptop-a, workstation-b, cloud-server")
    agent: str = Field(..., min_length=1, max_length=64, description="Agent name, e.g. agy, claude, codex, hermes")
    lease_minutes: int = Field(default=30, ge=1, le=240)
    force: bool = Field(default=False, description="Force takeover. Taking over a session lease requires a new lease_id.")
    lease_id: UUID | None = Field(default=None, description="New UUID per acquisition. Reuse it for retries and renewal of this lease.")

    @field_validator("task_key")
    @classmethod
    def check_task_key(cls, v: str) -> str:
        return _validate_task_key(v)


class HandoffTaskInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task_key: str = Field(..., description="Jira issue key to hand off")
    summary: str = Field(..., min_length=1, max_length=4000, description="What has been done so far")
    next_step: str = Field(..., min_length=1, max_length=2000, description="Concrete first action for the next device/agent")
    device: str = Field(default="", max_length=64)
    agent: str = Field(default="", max_length=64)
    git_ref: str | None = Field(default=None, max_length=300, description="Optional repo@branch#sha for code continuation")
    artifacts: list[str] = Field(default_factory=list, description="Links or paths to outputs (PR URL, knowledge/*.md, etc.)")
    blocked_reason: str | None = Field(default=None, max_length=1000)
    target_status: str | None = Field(default=None, max_length=64, description="Optional Jira status to transition to")
    force: bool = Field(default=False, description="Override a legacy lease. Session leases still require an exact match.")
    lease_id: UUID | None = Field(default=None, description="UUID passed to claim_task for this lease")

    @field_validator("task_key")
    @classmethod
    def check_task_key(cls, v: str) -> str:
        return _validate_task_key(v)


class FollowupSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(..., min_length=1, max_length=255)
    description: str = Field(default="", max_length=4000)
    area: AreaType | None = None
    alm_track: AlmTrackType | None = None
    oversight: OversightType | None = None
    requires: list[str] = Field(default_factory=lambda: ["any"])
    priority: PriorityType | None = None

    @field_validator("oversight", mode="before")
    @classmethod
    def check_oversight(cls, v: object) -> object:
        return _normalize_oversight(v)

    @field_validator("requires")
    @classmethod
    def check_requires(cls, v: list[str]) -> list[str]:
        return _validate_tag_list(v)


class CompleteTaskInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task_key: str = Field(..., description="Jira issue key to complete")
    summary: str = Field(..., min_length=1, max_length=4000, description="Completion summary and verification result")
    device: str = Field(default="", max_length=64)
    agent: str = Field(default="", max_length=64)
    artifacts: list[str] = Field(default_factory=list, description="PR URLs, commit SHAs, knowledge/*.md paths, etc.")
    followups: list[FollowupSpec] = Field(
        default_factory=list,
        max_length=10,
        description="Optional follow-up tasks to create automatically in Jira",
    )
    force: bool = Field(default=False, description="Override a legacy lease. Session leases still require an exact match.")
    lease_id: UUID | None = Field(default=None, description="UUID passed to claim_task for this lease")
    verification: CompletionVerification | None = Field(
        default=None, description="Caller-attested verification. Failed or skipped checks cannot close the task.",
    )

    @field_validator("task_key")
    @classmethod
    def check_task_key(cls, v: str) -> str:
        return _validate_task_key(v)
