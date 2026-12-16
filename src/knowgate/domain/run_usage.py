"""기기와 수집 API가 공유하는 실행 단위 계약. 자유 텍스트는 허용하지 않는다."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Literal, Self

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$", max_length=64)]
Count = Annotated[int, Field(strict=True, ge=0, le=100_000_000_000)]
TaskKey = Annotated[str, Field(pattern=r"^HUB-[1-9][0-9]{0,11}$")]
ModelName = Annotated[
    str,
    Field(
        pattern=r"^(unknown|opus|sonnet|haiku|(?:gpt-[0-9]|o[134]|claude-|gemini-)[a-zA-Z0-9._-]{0,60})$",
    ),
]
Role = Literal[
    "main",
    "cto",
    "qa",
    "qa-logic",
    "qa-visual",
    "qa-spec",
    "qa-e2e",
    "qa-full",
    "designer",
    "researcher",
    "researcher-tech",
    "researcher-biz",
    "product-lead",
    "copywriter",
    "license-check",
    "ops",
    "ops-log",
    "ops-diagnose",
    "dev",
    "fullstack-dev",
    "frontend-dev",
    "backend-dev",
    "review-claude",
    "review-codex",
]
Effort = Literal[
    "unknown", "none", "minimal", "low", "medium", "high", "xhigh", "max", "ultra", "persistent", "auto"
]


class RunUsage(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, allow_inf_nan=False)

    task_key: TaskKey
    event_id: Digest
    parent_id: Digest | None = None
    # 같은 논리 작업의 재시도만 같은 step_id를 쓴다. 독립 실행은 각각 event_id 사용.
    step_id: Digest
    attempt: int = Field(default=1, strict=True, ge=1, le=10000)
    source: Literal["claude", "codex", "antigravity", "hermes"]
    role: Role
    phase: Literal["implementation", "deployment", "analysis", "verification", "review", "other"] = "other"
    verdict: Literal["PASS", "FAIL", "UNKNOWN", "INVALID"] | None = None
    model: ModelName = "unknown"
    requested_model: ModelName = "unknown"
    effort: Effort = "unknown"
    result: Literal["success", "failed", "interrupted", "unknown"]
    started_at: AwareDatetime
    ended_at: AwareDatetime
    input_tokens: Count | None = None  # 캐시 읽기·쓰기를 포함
    cached_tokens: Count | None = None
    cache_write_tokens: Count | None = None
    output_tokens: Count | None = None  # 추론 포함
    reasoning_tokens: Count | None = None
    reported_cost_usd: float | None = Field(default=None, strict=True, ge=0, le=1_000_000)

    @field_validator("started_at", "ended_at")
    @classmethod
    def utc(cls, value: datetime) -> datetime:
        return value.astimezone(UTC)

    @model_validator(mode="after")
    def consistent(self) -> Self:
        if self.started_at > self.ended_at or self.parent_id == self.event_id:
            raise ValueError("invalid interval or parent")
        if (
            self.input_tokens is not None
            and (self.cached_tokens or 0) + (self.cache_write_tokens or 0) > self.input_tokens
        ):
            raise ValueError("cache exceeds input")
        if self.output_tokens is not None and (self.reasoning_tokens or 0) > self.output_tokens:
            raise ValueError("reasoning exceeds output")
        if self.verdict in {"FAIL", "INVALID"} and self.result == "success":
            raise ValueError("inconsistent verdict")
        return self


class RunBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: list[RunUsage] = Field(min_length=1, max_length=100)


class TokenCounts(BaseModel):
    """캐시와 추론은 각각 입력과 출력에 이미 포함된다."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    input: Count
    output: Count
    cached: Count | None = None
    cache_write: Count | None = None
    reasoning: Count | None = None

    @model_validator(mode="after")
    def consistent(self) -> Self:
        if (self.cached or 0) + (self.cache_write or 0) > self.input or (self.reasoning or 0) > self.output:
            raise ValueError("invalid token subset")
        return self


class MinimalUsage(BaseModel):
    """별도의 실행 메타데이터 없이 실제 측정된 사용량만 받는 계약."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    task_key: TaskKey
    model: ModelName
    effort: Effort
    tokens: TokenCounts

    @classmethod
    def from_run(cls, event: RunUsage) -> Self:
        return cls.model_validate(
            {
                "task_key": event.task_key,
                "model": event.model,
                "effort": event.effort,
                "tokens": {
                    "input": event.input_tokens,
                    "output": event.output_tokens,
                    "cached": event.cached_tokens,
                    "cache_write": event.cache_write_tokens,
                    "reasoning": event.reasoning_tokens,
                },
            }
        )
