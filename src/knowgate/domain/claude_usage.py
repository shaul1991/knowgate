"""기기에 남은 Claude 기록의 일별 합계 계약. 정해진 항목 외에는 받지 않는다."""

from __future__ import annotations

from datetime import date
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from knowgate.domain.run_usage import Count

UNIDENTIFIED = "구분 안 됨"  # 어느 계정이었는지 근거가 없는 응답
# 별칭에는 '@', '.', '/'를 쓸 수 없어 이메일, 도메인, 경로가 들어오지 못한다.
Account = Annotated[
    str, Field(pattern=r"^[가-힣A-Za-z0-9]([가-힣A-Za-z0-9 _-]{0,18}[가-힣A-Za-z0-9])?$", max_length=20)
]


class AccountUsage(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    account: Account
    model: Annotated[str, Field(pattern=r"^(unknown|claude-[a-z0-9.-]{1,60})$")]
    agent: Literal["main", "subagent"]
    responses: Annotated[int, Field(strict=True, ge=1, le=100_000_000)]
    input_tokens: Count  # 캐시 읽기·쓰기를 포함
    cached_tokens: Count
    cache_write_tokens: Count
    output_tokens: Count

    @model_validator(mode="after")
    def consistent(self) -> Self:
        if self.cached_tokens + self.cache_write_tokens > self.input_tokens:
            raise ValueError("cache exceeds input")
        return self


class DailyUsage(BaseModel):
    """한 기기의 하루 전체. 같은 날짜를 다시 보내면 이전 값을 대신한다."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    date: Annotated[date, Field(strict=True)]
    rows: list[AccountUsage] = Field(min_length=1, max_length=200)

    @model_validator(mode="after")
    def unique(self) -> Self:
        if len({(r.account, r.model, r.agent) for r in self.rows}) != len(self.rows):
            raise ValueError("duplicate row")
        return self

    @property
    def size(self) -> tuple[int, int, int]:
        """기록이 온전하면 줄지 않는 값: 응답 수, 출력 토큰, 계정을 확인한 응답 수."""
        return (
            sum(r.responses for r in self.rows),
            sum(r.output_tokens for r in self.rows),
            sum(r.responses for r in self.rows if r.account != UNIDENTIFIED),
        )
