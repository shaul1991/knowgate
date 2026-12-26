"""격리된 rustsso NHI 전용 읽기 경로 (HUB-567 Node X2).

`POST /api/v1/agent-read/list_tasks` 하나다. `agent_nhi_read_enabled`가 꺼져 있으면(기본값) 등록하지 않으므로 404다.

불변식
- 이 경로의 신원은 rustsso introspection(Node X1 `RustssoIntrospectionClient.verify`)에서만 나온다. KnowGate의
  세션·API 키·정적 Bearer 토큰·demo 헤더는 읽지 않으며, 검증이 실패해도 그쪽으로 넘어가지 않는다.
- 닫힌 실패: 헤더가 없거나 여럿이거나 모양이 다름, introspection 실패·기한 초과, 폐기·만료, 다른 `iss`·`aud`,
  NHI가 아닌 신원(`act`·`imp_ro`), 표에 없는 신원, 허용 목록 밖 테넌트는 과제를 한 건도 돌려주지 않는다.
- 테넌트·워크스페이스는 표가 정한다. 요청(쿼리·본문·헤더)이 다른 값을 대면 고르지 않고 403으로 거부한다.
- 부르는 것은 `TaskHubService.list_tasks` 하나이고, 프로젝트는 서비스의 기본 프로젝트로 고정이다.
  서비스 자신의 테넌트·사용자 검사는 그대로 적용되며 우회하지 않는다.
- 응답과 로그에는 토큰·비밀값·introspection 응답이 나오지 않는다. 로그에는 고정된 사유 코드만 남는다.
"""

from __future__ import annotations

import itertools
import json
import logging
from collections.abc import Iterable
from typing import Any, Protocol

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from knowgate.auth.agent_identity import (
    AgentAuthError,
    RustssoIntrospectionClient,
    VerifiedAgent,
    bearer_token,
)
from knowgate.auth.agent_scope import ToolGrant
from knowgate.config import Settings
from knowgate.domain.models import Principal
from knowgate.tasks.models import ListTasksInput
from knowgate.tasks.service import TaskHubService

logger = logging.getLogger(__name__)

TOOL = "list_tasks"
ROUTE = "/api/v1/agent-read/{tool}"
MAX_BODY_BYTES = 4096
_SCOPE_KEYS = ("tenant_id", "workspace_id", "tool")
# 본문으로 받는 읽기 필터. project_key는 받지 않는다: 다른 프로젝트는 범위 확장이다.
_FILTER_KEYS = frozenset({"area", "status", "include_done", "limit"})
# 토큰은 유효하지만 이 경로를 쓸 수 없는 신원(403). 그 밖의 검증 실패는 모두 401이다.
_FORBIDDEN_REASONS = frozenset({"unmapped_subject", "unmapped_actor", "invalid_principal_kind", "invalid_delegation", "no_tools", "not_live"})
_ERRORS = {400: "bad_request", 401: "unauthorized", 403: "forbidden", 502: "upstream_unavailable"}


class AgentVerifier(Protocol):
    def verify(self, token: object) -> VerifiedAgent: ...


class _Refused(Exception):
    """요청 거부. `reason`은 로그용 고정 사유 코드이고 응답에는 상태별 고정 문구만 나간다."""

    def __init__(self, status: int, reason: str) -> None:
        super().__init__(reason)
        self.status, self.reason = status, reason


def _authenticate(verifier: AgentVerifier, authorization: list[str]) -> VerifiedAgent:
    if len(authorization) != 1:
        raise _Refused(401, "missing_or_repeated_authorization")
    try:
        return verifier.verify(bearer_token(authorization[0]))
    except AgentAuthError as exc:
        reason = exc.reason
    raise _Refused(403 if reason in _FORBIDDEN_REASONS else 401, reason)


async def _read_body(request: Request) -> dict[str, Any]:
    raw = b""
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > MAX_BODY_BYTES:
            raise _Refused(400, "body_too_large")
    if not raw.strip():
        return {}
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError):
        body = None
    if type(body) is not dict:
        raise _Refused(400, "malformed_body")
    return body


def _authorize(grant: ToolGrant, tool: str, request: Request, body: dict[str, Any], tenants: frozenset[str]) -> ListTasksInput:
    """요청이 댄 도구·테넌트·워크스페이스를 모두 모아, 하나라도 표와 다르면 거부한다. 통과하면 읽기 필터를 돌려준다."""
    claims: dict[str, list[Any]] = {"tenant_id": [grant.tenant_id], "workspace_id": [grant.workspace_id], "tool": [tool]}
    for key, value in request.query_params.multi_items():
        if key not in claims:
            raise _Refused(400, "unknown_query_parameter")
        claims[key].append(value)
    for name, value in request.headers.items():
        if name.startswith("x-") and "tenant" in name:
            claims["tenant_id"].append(value)
        elif name.startswith("x-") and "workspace" in name:
            claims["workspace_id"].append(value)
    for key in _SCOPE_KEYS:
        if key in body:
            claims[key].append(body[key])
    targets = itertools.product(claims["tool"], claims["tenant_id"], claims["workspace_id"])
    if not all(grant.permits(name, tenant_id=tenant, workspace_id=workspace) for name, tenant, workspace in targets):
        raise _Refused(403, "scope_expansion")
    # permits가 이미 막지만, 이 경로가 여는 도구와 허용 목록은 표나 상한이 바뀌어도 여기서 다시 닫는다.
    if tool != TOOL or grant.tenant_id not in tenants:
        raise _Refused(403, "tenant_not_allowed" if tool == TOOL else "tool_not_allowed")
    filters = {key: value for key, value in body.items() if key not in claims}
    if "project_key" in filters:
        raise _Refused(403, "scope_expansion")
    if not filters.keys() <= _FILTER_KEYS:
        raise _Refused(400, "unknown_parameter")
    try:
        return ListTasksInput(**filters)
    except ValidationError:
        pass
    raise _Refused(400, "invalid_parameter")


def _list_tasks(task_hub: TaskHubService, grant: ToolGrant, params: ListTasksInput) -> dict[str, Any]:
    principal = Principal(user_id=grant.principal_id, roles=[], tenant_id=grant.tenant_id, workspace_id=grant.workspace_id)
    try:
        return task_hub.list_tasks(principal, params)
    except PermissionError:
        refusal = _Refused(403, "task_hub_denied")
    except Exception as exc:  # noqa: BLE001 - 추적기 오류의 문구는 응답·로그에 싣지 않는다
        refusal = _Refused(502, f"task_hub_failed:{type(exc).__name__}")
    raise refusal


def register_agent_read_routes(
    app: FastAPI, *, verifier: AgentVerifier, task_hub: TaskHubService, allowed_tenants: Iterable[str]
) -> None:
    """읽기 경로를 건다. `verifier`가 통과시킨 NHI만, `allowed_tenants` 안의 자기 테넌트에서 `list_tasks`를 부른다."""
    tenants = frozenset(allowed_tenants)

    @app.post(ROUTE, response_model=None)
    async def agent_read(tool: str, request: Request) -> JSONResponse:
        try:
            agent = await run_in_threadpool(_authenticate, verifier, request.headers.getlist("authorization"))
            params = _authorize(agent.grant, tool, request, await _read_body(request), tenants)
            result = await run_in_threadpool(_list_tasks, task_hub, agent.grant, params)
        except _Refused as refused:
            logger.warning("agent-read refused: %s", refused.reason)
            headers = {"Cache-Control": "no-store"} | ({"WWW-Authenticate": "Bearer"} if refused.status == 401 else {})
            return JSONResponse({"error": _ERRORS[refused.status]}, status_code=refused.status, headers=headers)
        grant = agent.grant
        return JSONResponse(
            {"tool": TOOL, "tenant_id": grant.tenant_id, "workspace_id": grant.workspace_id, **result},
            headers={"Cache-Control": "no-store"},
        )


def mount_agent_read(app: FastAPI, settings: Settings, task_hub: TaskHubService | None) -> None:
    """설정이 켜져 있을 때만 경로를 건다. 꺼져 있으면 아무것도 하지 않는다."""
    config = settings.agent_nhi_auth_config()
    if config is None:
        return
    if task_hub is None:
        raise RuntimeError("AGENT_NHI_READ_ENABLED requires the Task Hub (KNOWGATE_TASK_HUB_ENABLED)")
    register_agent_read_routes(
        app, verifier=RustssoIntrospectionClient(config), task_hub=task_hub, allowed_tenants=settings.agent_nhi_allowed_tenants
    )
