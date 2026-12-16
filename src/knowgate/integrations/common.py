from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from knowgate.domain.models import AskResponse, KnowledgeTier, Principal

MAX_WEBHOOK_BODY_BYTES = 256 * 1024  # 256 KB
_PRIVILEGED_DEFAULT_ROLES = frozenset({"sec_admin", "admin", "superadmin"})


@dataclass(frozen=True)
class MappedChatUser:
    user_id: str | None
    roles: tuple[str, ...]


def parse_default_roles(raw: str) -> list[str]:
    """기본 역할 문자열을 파싱하되, 미매핑 발화자에게 관리자 권한이 자동 부여되지 않도록 방어한다."""
    roles: list[str] = []
    seen: set[str] = set()
    for part in (raw or "").split(","):
        cleaned = part.strip()
        if not cleaned:
            continue
        if cleaned.lower() in _PRIVILEGED_DEFAULT_ROLES:
            continue
        if cleaned not in seen:
            seen.add(cleaned)
            roles.append(cleaned)
    return roles


def parse_user_roles_map(raw_json: str) -> dict[str, MappedChatUser]:
    """JSON 매핑 문자열({"U123"|"user@co.com": ["ops_oncall"] | {"user_id": "...", "roles": [...]}})을 검증·파싱한다."""
    text = (raw_json or "").strip() or "{}"
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("Invalid chat user_roles_json (must be a JSON object)") from exc
    if not isinstance(parsed, dict):
        raise ValueError("Invalid chat user_roles_json (top-level must be a JSON object)")

    result: dict[str, MappedChatUser] = {}
    for raw_key, raw_val in parsed.items():
        if not isinstance(raw_key, str) or not raw_key.strip():
            raise ValueError("chat user_roles_json keys must be non-empty strings")
        key = raw_key.strip().lower()
        if isinstance(raw_val, list):
            if not all(isinstance(r, str) for r in raw_val):
                raise ValueError(f"roles for {raw_key!r} must be strings")
            roles = tuple(r.strip() for r in raw_val if r.strip())
            result[key] = MappedChatUser(user_id=None, roles=roles)
        elif isinstance(raw_val, dict):
            uid = raw_val.get("user_id")
            if uid is not None and (not isinstance(uid, str) or not uid.strip()):
                raise ValueError(f"user_id for {raw_key!r} must be a non-empty string")
            raw_roles = raw_val.get("roles", [])
            if not isinstance(raw_roles, list) or not all(isinstance(r, str) for r in raw_roles):
                raise ValueError(f"roles for {raw_key!r} must be a list of strings")
            roles = tuple(r.strip() for r in raw_roles if r.strip())
            result[key] = MappedChatUser(user_id=uid.strip() if isinstance(uid, str) else None, roles=roles)
        else:
            raise ValueError(f"Invalid mapping value for {raw_key!r}")
    return result


def resolve_chat_principal(
    *,
    platform: str,
    external_user_id: str,
    email: str | None,
    user_roles_map: dict[str, MappedChatUser],
    default_roles: list[str],
    tenant_id: str,
    workspace_id: str,
) -> Principal:
    """검증된 채팅 발화자 식별자(이메일·플랫폼 user_id)를 KnowGate Principal로 안전하게 매핑한다.

    클라이언트 요청이 임의로 보낸 역할 필드는 절대 신뢰하지 않는다.
    """
    ext_id = (external_user_id or "").strip()
    if not ext_id:
        raise ValueError("Missing authenticated chat user identifier")

    matched: MappedChatUser | None = None
    norm_email = (email or "").strip().lower()
    if ext_id.lower() in user_roles_map:
        matched = user_roles_map[ext_id.lower()]
    elif norm_email and norm_email in user_roles_map:
        matched = user_roles_map[norm_email]

    if matched is not None:
        user_id = matched.user_id or f"{platform}:{ext_id}"
        roles = list(matched.roles)
    else:
        user_id = f"{platform}:{ext_id}"
        roles = [r for r in default_roles if r.lower() not in _PRIVILEGED_DEFAULT_ROLES]

    return Principal(
        user_id=user_id,
        roles=roles,
        tenant_id=tenant_id,
        workspace_id=workspace_id,
    )


def should_respond_ephemeral(res: AskResponse) -> bool:
    """공용 채널 사이드채널 유출을 막기 위해 Ephemeral(본인 전용) 응답이 필요한지 판별한다.

    - 기권(abstained) 응답: 권한 거부·문서 존재 여부 추측 방지를 위해 본인에게만 표시
    - 인용(knowledge_layers_used / citations)뿐만 아니라 LLM 프롬프트 컨텍스트(context_layers_seen)에
      L1_PERSONAL 또는 L2_GROUP(역할 제한 문서)가 1건이라도 포함되었으면 본인 전용(미인용 혼입 유출 차단)
    - 모든 컨텍스트·근거가 L3_COMPANY(전사 공개)이고 기권이 아닐 때만 채널 공개 허용
    """
    if res.abstained:
        return True
    layers = set(res.knowledge_layers_used or []) | set(res.context_layers_seen or [])
    if "L1_PERSONAL" in layers or "L2_GROUP" in layers:
        return True
    if not res.citations:
        return True
    for cite in res.citations:
        if cite.tier in (KnowledgeTier.PERSONAL, KnowledgeTier.GROUP):
            return True
    return False
