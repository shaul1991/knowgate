"""rustsso NHI의 읽기 전용 MCP 권한: 로컬 권한 표와 토큰 스코프의 교집합.

입출력이 없는 순수 함수다. 기본값으로는 쓰이지 않으며 `AGENT_NHI_MCP_READ_ENABLED`를 켰을 때만 `api/agent_mcp_read.py`가 부른다.

불변식
- 여는 스코프는 `kg:tasks:read` 하나이고, 그 스코프가 여는 도구는 `list_tasks`와 `get_task_context`뿐이다.
- 권한은 (토큰 스코프) ∩ (로컬 권한 표)다. 표에 모르는 스코프·겹치는 스코프·모르는 주체가 있으면 기동을 거부하고,
  토큰에 모르는 스코프가 하나라도 있으면(쓰기 스코프 포함) 그 토큰을 통째로 거부한다.
- 신원·수명·발급자·대상 판정은 `evaluate_introspection`이 그대로 한다. A0 경로의 `list_tasks` 스코프는 여기서 통하지
  않고, 이 모듈의 스코프는 A0 경로에서 통하지 않는다.
- 소유 증명(`cnf`·DPoP)에 묶인 토큰은 증명을 검증할 수 없으므로 거부한다.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Any

from knowgate.auth.agent_identity import (
    NHI_KINDS,
    AgentAuthConfig,
    AgentAuthError,
    AgentPrincipal,
    evaluate_introspection,
)
from knowgate.auth.agent_scope import is_clean_text, parse_scope

SCOPE_TASKS_READ = "kg:tasks:read"
SCOPE_TOOLS: Mapping[str, frozenset[str]] = MappingProxyType({SCOPE_TASKS_READ: frozenset({"list_tasks", "get_task_context"})})
_GRANT_KEYS = frozenset({"principal_id", "nhi_kind", "project", "scopes"})
_PROJECT = re.compile(r"[A-Z][A-Z0-9_]{1,15}")


@dataclass(frozen=True)
class AgentMcpGrant:
    """로컬 권한 표의 한 줄: 대응된 주체 하나가 프로젝트 하나에서 쓸 수 있는 스코프. 오류 문구에 값을 싣지 않는다."""

    principal_id: str
    nhi_kind: str
    project: str
    scopes: frozenset[str]

    def __post_init__(self) -> None:
        if not is_clean_text(self.principal_id):
            raise ValueError("principal_id must be non-empty text without whitespace")
        if type(self.nhi_kind) is not str or self.nhi_kind not in NHI_KINDS:
            raise ValueError("nhi_kind must be one of " + ", ".join(sorted(NHI_KINDS)))
        if type(self.project) is not str or not _PROJECT.fullmatch(self.project):
            raise ValueError("project must be one uppercase Jira project key")
        if type(self.scopes) is not frozenset or not self.scopes or not self.scopes <= SCOPE_TOOLS.keys():
            raise ValueError("scopes must be a non-empty subset of " + ", ".join(sorted(SCOPE_TOOLS)))


@dataclass(frozen=True)
class AgentMcpAccess:
    """요청 하나에 대한 최종 권한. 도구 목록과 도구 호출이 이 값 하나를 함께 쓴다."""

    tenant_id: str
    workspace_id: str
    principal_id: str
    project: str
    tools: frozenset[str]
    expires_at: int


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def parse_agent_mcp_grants(raw: object, principals: Iterable[AgentPrincipal]) -> Mapping[str, AgentMcpGrant]:
    """권한 표 JSON을 `principal_id -> AgentMcpGrant`로 읽는다. 어긋난 줄이 하나라도 있으면 전체를 `ValueError`로 거부한다."""
    try:
        entries = json.loads(raw, object_pairs_hook=_unique_object) if type(raw) is str else None
    except (ValueError, RecursionError):
        entries = None
    if type(entries) is not list or not entries:
        raise ValueError("it must be a non-empty JSON array of grants without duplicate fields")
    mapped = [principal.principal_id for principal in principals]
    grants: dict[str, AgentMcpGrant] = {}
    for entry in entries:
        if type(entry) is not dict or set(entry) != _GRANT_KEYS:
            raise ValueError("each grant must have exactly the fields " + ", ".join(sorted(_GRANT_KEYS)))
        scopes = entry["scopes"]
        if type(scopes) is not list or not all(type(scope) is str for scope in scopes) or len(set(scopes)) != len(scopes):
            raise ValueError("scopes must be a JSON array of distinct scope names")
        grant = AgentMcpGrant(entry["principal_id"], entry["nhi_kind"], entry["project"], frozenset(scopes))
        # 한 이름이 두 테넌트의 주체를 가리키면 어느 쪽 권한인지 알 수 없다.
        if mapped.count(grant.principal_id) != 1 or grant.principal_id in grants:
            raise ValueError("each grant must name exactly one mapped principal_id, once")
        grants[grant.principal_id] = grant
    return MappingProxyType(grants)


def mcp_auth_config(base: AgentAuthConfig) -> AgentAuthConfig:
    """공통 NHI 설정에서 스코프 표만 바꾼다.

    `evaluate_introspection`의 NHI 상한은 `list_tasks` 하나라서 그 도구를 "읽기 스코프가 있다"는 표시로만 쓴다.
    실제로 여는 도구는 `resolve_mcp_access`가 `SCOPE_TOOLS`에서 다시 정한다.
    """
    return replace(base, scope_tools={SCOPE_TASKS_READ: "list_tasks"})


def resolve_mcp_access(
    payload: Mapping[str, Any], config: AgentAuthConfig, grants: Mapping[str, AgentMcpGrant], *, now: int
) -> AgentMcpAccess:
    """introspection 응답 하나를 최종 권한으로 바꾼다. `config`는 `mcp_auth_config`의 결과다. 거부는 `AgentAuthError`다."""
    if "cnf" in payload:
        raise AgentAuthError("sender_constrained")
    agent = evaluate_introspection(payload, config, now=now)
    if not agent.grant.live:
        raise AgentAuthError("not_live")
    grant = grants.get(agent.grant.principal_id)
    if grant is None:
        raise AgentAuthError("no_local_grant")
    if payload.get("nhi_kind") != grant.nhi_kind:
        raise AgentAuthError("nhi_kind_mismatch")
    scopes = parse_scope(payload.get("scope")) or ()
    if len(set(scopes)) != len(scopes) or not set(scopes) <= SCOPE_TOOLS.keys():
        raise AgentAuthError("scope_not_allowed")
    tools = frozenset(tool for scope in grant.scopes.intersection(scopes) for tool in SCOPE_TOOLS[scope])
    if not tools:
        raise AgentAuthError("no_tools")
    return AgentMcpAccess(
        agent.grant.tenant_id, agent.grant.workspace_id, agent.grant.principal_id, grant.project, tools, agent.expires_at
    )
