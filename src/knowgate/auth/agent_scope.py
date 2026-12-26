"""rustsso 스코프 -> KnowGate 도구 매핑 (HUB-567 Node X1).

`tests/interop/test_rustsso_contract.py`(Node X0)가 고정한 교집합 규칙의 순수 함수 구현이다.
- 얻는 도구 = (토큰 스코프가 표에서 가리키는 도구) ∩ (신원 종류별 상한) ∩ (대상이 여는 도구)
  ∩ (주체와 모든 행위자에게 로컬로 허용한 도구). 어느 하나라도 비면 아무것도 얻지 못한다.
- 이번 단계에서 NHI의 상한은 `list_tasks` 하나이고, 어떤 종류도 쓰기 도구를 얻지 못한다.
- 표에 없는 스코프는 아무것도 주지 않는다. 읽기 전용 대리 접속(`imp_ro`) 토큰은 읽기 전용이 아니거나
  민감·와일드카드인 스코프가 하나라도 있으면 통째로 거부한다.
이 모듈은 입출력을 하지 않고, 기본값으로는 어디에도 연결되어 있지 않다.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from knowgate.auth.mcp_oauth import MCP_READ_TOOLS

KIND_NHI = "nhi"
KIND_DELEGATED = "delegated"
KIND_IMP_RO = "imp_ro"
# 실제 요청 경로에 설 수 있는 종류. 위임과 대리 접속은 정책 평가(모의)에만 쓴다.
LIVE_KINDS = frozenset({KIND_NHI})
NHI_TOOL_CEILING = frozenset({"list_tasks"})
KIND_CEILINGS: Mapping[str, frozenset[str]] = {
    KIND_NHI: NHI_TOOL_CEILING,
    KIND_DELEGATED: MCP_READ_TOOLS,
    KIND_IMP_RO: MCP_READ_TOOLS,
}

# rustsso scopes.rs SENSITIVE_SEGMENTS: 어느 자리에 있든 본인만 할 수 있는 일을 가리키는 조각.
SENSITIVE_SEGMENTS = frozenset(
    {"payout", "payouts", "payment", "payments", "admin", "role", "roles", "permission", "permissions"}
    | {"delete", "erase", "passkey", "passkeys", "recovery", "impersonation"}
)
_READ_ONLY_LAST_SEGMENTS = frozenset({"read", "list", "view"})
_SEGMENT_SPLIT = re.compile(r"[:./]")


def is_clean_text(value: object) -> bool:
    """정확히 `str`이고, 비어 있지 않으며, 공백·제어 문자·출력 불가 문자가 없다."""
    return type(value) is str and value != "" and all(ch.isprintable() and not ch.isspace() for ch in value)


def parse_scope(scope: object) -> tuple[str, ...] | None:
    """공백 하나로 나뉜 스코프 문자열을 조각으로 나눈다. 모양이 어긋나면 None."""
    if type(scope) is not str:
        return None
    scopes = tuple(scope.split(" "))
    return scopes if all(is_clean_text(item) for item in scopes) else None


def is_sensitive_scope(scope: str) -> bool:
    """와일드카드이거나 민감 조각을 가진 스코프. `auth`는 마지막 조각이거나 `policy`가 뒤따를 때 민감하다."""
    parts = _SEGMENT_SPLIT.split(scope.lower())
    auth = any(part == "auth" and nxt in (None, "policy") for part, nxt in zip(parts, [*parts[1:], None]))
    return "*" in scope or auth or not SENSITIVE_SEGMENTS.isdisjoint(parts)


def is_read_only_scope(scope: str) -> bool:
    """rustsso `is_read_only_scope`: 마지막 조각이 read·list·view이고 민감하지 않다."""
    return _SEGMENT_SPLIT.split(scope.lower())[-1] in _READ_ONLY_LAST_SEGMENTS and not is_sensitive_scope(scope)


def effective_tools(
    kind: str,
    scopes: Sequence[str],
    *,
    scope_tools: Mapping[str, str],
    grants: Sequence[frozenset[str]],
    audience_tools: frozenset[str],
) -> frozenset[str]:
    """신원 종류·스코프·로컬 허용의 교집합. 빈 집합은 거부다.

    `scopes`와 `grants`는 튜플이나 리스트다. `grants`는 주체와 체인의 모든 행위자에게 로컬로 허용한
    도구 집합이며 하나 이상이어야 한다.
    """
    ceiling = KIND_CEILINGS.get(kind) if type(kind) is str else None
    # 문자열 하나를 글자 단위로 읽거나 집합 하나를 허용 목록으로 읽지 않는다: 모양이 다르면 닫는다.
    if not isinstance(scopes, (tuple, list)) or not isinstance(grants, (tuple, list)):
        return frozenset()
    if not isinstance(scope_tools, Mapping) or not isinstance(audience_tools, frozenset):
        return frozenset()
    if ceiling is None or not scopes or not grants or not all(is_clean_text(scope) for scope in scopes):
        return frozenset()
    if kind == KIND_IMP_RO and not all(is_read_only_scope(scope) for scope in scopes):
        return frozenset()
    tools = {scope_tools[scope] for scope in scopes if scope in scope_tools}
    tools &= ceiling & audience_tools
    for grant in grants:
        if not isinstance(grant, frozenset):
            return frozenset()
        tools &= grant
    # 표가 잘못 이어져 있어도 쓰기 도구는 열리지 않는다.
    return frozenset(tools & MCP_READ_TOOLS)


@dataclass(frozen=True)
class ToolGrant:
    """검증된 신원 하나가 격리된 테넌트·워크스페이스 하나에서 부를 수 있는 도구."""

    kind: str
    tenant_id: str
    workspace_id: str
    principal_id: str
    tools: frozenset[str]

    def __post_init__(self) -> None:
        ceiling = KIND_CEILINGS.get(self.kind) if type(self.kind) is str else None
        if ceiling is None:
            raise ValueError("unknown principal kind")
        if not all(is_clean_text(value) for value in (self.tenant_id, self.workspace_id, self.principal_id)):
            raise ValueError("tenant, workspace and principal ids must be non-empty text")
        if not isinstance(self.tools, frozenset) or not self.tools <= ceiling:
            raise ValueError("tools exceed the ceiling of this principal kind")

    @property
    def live(self) -> bool:
        return self.kind in LIVE_KINDS

    def permits(self, tool: object, *, tenant_id: object, workspace_id: object, live: bool = True) -> bool:
        """이 테넌트·워크스페이스에서 이 도구를 불러도 되는가.

        `tenant_id`·`workspace_id`는 요청이 향하는 대상이다. 매핑된 값과 정확히 같지 않으면 거부한다.
        `live=False`는 위임·대리 접속을 모의로 평가할 때만 쓴다.
        """
        if type(tool) is not str or (live is not False and not (self.live and tool in NHI_TOOL_CEILING)):
            return False
        return (
            tool in self.tools
            and type(tenant_id) is str
            and tenant_id == self.tenant_id
            and type(workspace_id) is str
            and workspace_id == self.workspace_id
        )
