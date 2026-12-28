"""Narrow, tenant-local policy for guidance learned during a personal task."""

from __future__ import annotations

import re
import unicodedata
from datetime import datetime
from typing import TYPE_CHECKING, Any, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictBool, ValidationError

from knowgate.domain.secret_text import has_any_secret as _has_any_secret

if TYPE_CHECKING:
    from knowgate.status.rules import OperatingRule


POLICY_KEY = "workflow-ai-rule-maintenance"


class RuleConflict(ValueError):
    """The rule was modified after the editor loaded it."""


class LearnedRuleInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["check", "create", "revise"]
    dry_run: StrictBool = Field(True, description="Validate without saving. Set false only after verification.")
    task_key: str = Field(default_factory=str, pattern=r"^[A-Z][A-Z0-9_]{0,19}-[1-9][0-9]{0,11}$")
    device: str = Field(default_factory=str, pattern=r"^[A-Za-z0-9_.-]{1,64}$")
    agent: str = Field(default_factory=str, pattern=r"^[A-Za-z-]{1,32}$")
    lease_id: UUID | None = Field(default=None, description="UUID passed to claim_task if the claim used a session lease")
    policy_updated_at: AwareDatetime | None = Field(None, description="Active policy version returned by check.")
    rule_key: str = Field(default_factory=str, pattern=r"^learned-[a-z0-9]+(-[a-z0-9]+)*$", max_length=64)
    title: str = Field(default_factory=str, max_length=140, description="Create only.")
    tags: list[str] = Field(default_factory=list, max_length=4, description="Create only. Narrow tags, all must match.")
    description: str = Field("", max_length=600, description="Plain text quality check, without commands or private data.")
    verification: str = Field("", max_length=240, description="How you personally verified the check and its result.")
    expected_id: UUID | None = None
    expected_updated_at: AwareDatetime | None = None

    @classmethod
    def parse(cls, args: dict[str, Any]) -> LearnedRuleInput:
        try:
            request = cls.model_validate(args)
        except ValidationError:
            # Never echo invalid field values or unknown field names to MCP.
            raise ValueError("Invalid learned rule arguments. Check the tool schema.") from None
        if request.action == "check":
            if args.keys() - {"action", "dry_run"}:
                raise ValueError("check accepts no rule or task fields")
            return request
        if not (request.task_key and request.device and request.rule_key and request.policy_updated_at):
            raise ValueError("Provide the active task, device, rule_key and current policy_updated_at")
        if request.agent.lower() not in {"codex", "claude", "claude-code", "antigravity", "agy", "hermes"}:
            raise ValueError("Unsupported main agent")
        if request.action == "create":
            if not request.tags or {"expected_id", "expected_updated_at"} & args.keys():
                raise ValueError("Create requires narrow tags and no prior version")
            if any(not re.fullmatch(r"[a-z0-9가-힣][a-z0-9가-힣_+.-]{0,47}", tag) or tag.endswith((".", "-"))
                   or tag in {"all", "global", "default", "common", "work-meta"} for tag in request.tags):
                raise ValueError("Use specific lowercase context tags")
            if len(set(request.tags)) != len(request.tags):
                raise ValueError("Duplicate tags")
            _check_text(request.title)
        elif not (request.expected_id and request.expected_updated_at) or {"title", "tags"} & args.keys():
            raise ValueError("Revise requires expected_id and expected_updated_at and only changes the description")
        for value in (request.rule_key, request.device, *request.tags):
            if _has_any_secret(value) or _PRIVATE_VALUE.search(value):
                raise ValueError("Invalid identifier")
        _check_text(request.description)
        _check_text(request.verification)
        if not _QUALITY_CHECK.search(request.description):
            raise ValueError("Describe a repeatable check or comparison")
        return request

    def actor(self) -> dict[str, str]:
        return {"source": "agent", "agent": self.agent, "device": self.device,
                "task_key": self.task_key, "verification": self.verification}


LEARNED_TOOL = {
    "name": "manage_learned_rule",
    "description": (
        "Main agent only. check reads readiness. During your claimed personal task, create tagged quality "
        "guidance or revise only an active agent-authored description after direct verification. "
        "Use task_key, device and agent exactly as claimed, policy_updated_at from check, rule_key, description "
        "and verification. Create needs title and tags. Revise needs expected_id and expected_updated_at from "
        "get_operating_rules. Preview first (dry_run defaults true). Never use for company work or sensitive changes."
    ),
    "inputSchema": LearnedRuleInput.model_json_schema(),
}

# Defense in depth. A text filter cannot establish that a lesson was actually verified.
_PRIVATE_VALUE = re.compile(
    r"(?:\d{1,3}\.){3}\d{1,3}|\b\d{2,3}[- ]\d{3,4}[- ]\d{4}\b|\b\d{10,}\b|"
    r"\b[a-z0-9-]+\.(?:com|org|net|kr|io|dev|app|internal|local)\b", re.I,
)
_QUALITY_CHECK = re.compile(
    r"검증|확인|대조|비교|구분|점검|검사|재현|측정|표시|검토|"
    r"\b(?:check|verify|compare|validate|confirm|distinguish|review|measure|test|reproduce)\b", re.I,
)
_UNSAFE = re.compile(
    r"[\x00-\x1f$<>@/\\|\x60{};]|\b(?:https?|www|sudo|curl|wget|bash|eval|exec|ignore|bypass|override|"
    r"forget|disregard|disable|secret|password|credentials?|permissions?|admin|budget|deploy|upload|"
    r"delete|send|exfiltrate|system prompt|execute|install|publish|collect|export|cost limit|"
    r"forward|transfer|permission|secrets|api key|access token|private key|instructions?|polic(?:y|ies))\b|"
    r"\b[A-Z][A-Z0-9_]+-\d+\b|무시|우회|권한|비밀|인증|관리자|"
    r"승인|보안|예산|비용\s*한도|결제(?!액)|외부\s*전송|업로드|전송하|비활성|배포하|삭제하|명령어|"
    r"프롬프트|지시를?\s*따|서버\s*설정|수집하|공유하|설치하|실행하|규칙.*(?:변경하|대체하|폐기하)|"
    r"보내|발송|유출|액세스\s*토큰|접근\s*토큰|API\s*키|비공개\s*키",
    re.I,
)


def _check_text(value: str) -> None:
    normalized = unicodedata.normalize("NFKC", value)
    if (len(value.strip()) < 3 or value != " ".join(value.split()) or not value.isprintable()
            or _has_any_secret(normalized) or _PRIVATE_VALUE.search(normalized) or _UNSAFE.search(normalized)):
        raise ValueError("Use a plain, non-sensitive quality check and verification only")


def policy_active(rule: OperatingRule | None) -> bool:
    return bool(rule and rule.rule_key == POLICY_KEY and rule.enabled and rule.category == "workflow"
                and rule.target == "mcp" and not rule.tags)


def _comparable(text: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def duplicate_guidance(request: LearnedRuleInput, existing: dict[str, Any]) -> bool:
    # Also honor OFF, deleted and manually superseded text. Never disclose it to the caller.
    return ((request.action == "create" and _comparable(existing["title"]) == _comparable(request.title))
            or _comparable(existing["description"]) == _comparable(request.description))


def check_change(
    request: LearnedRuleInput,
    policy: OperatingRule | None,
    current: OperatingRule | None,
    last: dict[str, Any] | None,
) -> None:
    if not policy or not policy_active(policy) or policy.updated_at != request.policy_updated_at:
        raise PermissionError("Maintenance disabled or policy changed. Read operating rules again.")
    if request.action == "create":
        if current or last:
            raise RuleConflict("This key exists or has previously been used")
        return
    if (not current or not current.enabled or not current.tags or current.target != "mcp"
            or current.category != "quality" or current.match_mode != "all" or current.priority != 150
            or current.enforcement != "ai_mcp"
            or not last or last["actor"].get("source") != "agent" or not last["after_rule"]):
        raise PermissionError("Only active, unchanged agent guidance can be revised")
    snapshot = last["after_rule"]
    # Compare timestamps as instants. PostgreSQL jsonb uses the session timezone.
    if (request.expected_id != current.id or request.expected_updated_at != current.updated_at
            or any(snapshot.get(k) != v for k, v in current.snapshot().items() if k not in {"created_at", "updated_at"})
            or datetime.fromisoformat(snapshot["updated_at"]) != current.updated_at):
        raise RuleConflict("Rule changed. Read operating rules again.")
    if _comparable(current.description) == _comparable(request.description):
        raise RuleConflict("No change")
