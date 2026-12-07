"""사용자 분류 태그의 입력 규칙. 인증 역할·문서 ACL과 독립된 메타데이터다."""

from __future__ import annotations

import re
from collections.abc import Sequence

from knowgate.auth.policy import normalize_email

MAX_USER_TAGS = 32
_SLUG = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*", re.ASCII)


def normalize_tag(raw: str) -> str:
    tag = raw.strip().lower()
    if not 1 <= len(tag) <= 63 or not _SLUG.fullmatch(tag):
        raise ValueError("태그는 1~63자의 영문 소문자·숫자·단일 하이픈 slug여야 합니다")
    return tag


def normalize_tags(raw: Sequence[str]) -> tuple[str, ...]:
    tags = tuple(sorted({normalize_tag(tag) for tag in raw}))
    if len(tags) > MAX_USER_TAGS:
        raise ValueError(f"사용자 태그는 최대 {MAX_USER_TAGS}개입니다")
    return tags


def validate_tag_tenant(tenant_id: str) -> None:
    if not tenant_id or tenant_id != tenant_id.strip():
        raise ValueError("tenant_id는 비어 있지 않은 정규화된 프로필 값이어야 합니다")


def tag_target(tenant_id: str, raw_email: str) -> tuple[str, str]:
    validate_tag_tenant(tenant_id)
    email = normalize_email(raw_email)
    if email is None:
        raise ValueError("이메일 주소 형식이 아닙니다")
    return tenant_id, email
