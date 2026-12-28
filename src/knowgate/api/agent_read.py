"""격리된 rustsso NHI 전용 읽기 경로 (HUB-567 Node X2).

`POST /api/v1/agent-read/list_tasks` 하나다. `agent_nhi_read_enabled`가 꺼져 있으면(기본값) 등록하지 않으므로 404다.

불변식
- 이 경로의 신원은 rustsso introspection(Node X1 `RustssoIntrospectionClient.verify`)에서만 나온다. KnowGate의
  세션·API 키·정적 Bearer 토큰·demo 헤더는 읽지 않으며, 검증이 실패해도 그쪽으로 넘어가지 않는다.
- 닫힌 실패: 헤더가 없거나 여럿이거나 모양이 다름, introspection 실패·기한 초과, 폐기·만료, 다른 `iss`·`aud`,
  NHI가 아닌 신원(`act`·`imp_ro`), 표에 없는 신원, 허용 목록 밖 테넌트는 과제를 한 건도 돌려주지 않는다.
- 테넌트·워크스페이스는 표가 정한다. 요청(쿼리·본문·헤더)이 테넌트·워크스페이스·프로젝트·도구·기기·에이전트를
  대면, 값이 같더라도 403으로 거부한다. 본문은 중복 이름이 없는 JSON 객체여야 하고 필터 타입을 바꿔 읽지 않는다.
- Task Hub는 워크스페이스를 나누지 않는다. 그래서 경로는 워크스페이스 하나에 묶이고, 다른 워크스페이스로
  대응된 신원은 거부한다. 토큰이 요청을 처리하는 사이 만료되면 과제를 읽기 직전에 다시 걸러 401이다.
- 부르는 것은 `TaskHubService.list_tasks` 하나이고, 프로젝트는 서비스의 기본 프로젝트로 고정이다.
  서비스 자신의 테넌트·사용자 검사는 그대로 적용되며 우회하지 않는다.
- 응답과 로그에는 토큰·비밀값·introspection 응답이 나오지 않는다. 로그에는 고정된 사유 코드만 남는다.
"""

from __future__ import annotations

import json
import logging
import re
import time
from collections.abc import Callable, Iterable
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
    build_agent_auth_config,
)
from knowgate.auth.agent_mcp_grants import parse_agent_mcp_grants
from knowgate.auth.agent_scope import ToolGrant, is_clean_text
from knowgate.config import Settings, register_agent_nhi_builders
from knowgate.domain.models import Principal
from knowgate.tasks.models import ListTasksInput
from knowgate.tasks.service import TaskHubService

logger = logging.getLogger(__name__)

# 설정 모듈은 auth를 읽지 않는다. 두 NHI 경로(agent_mcp_read도 이 모듈을 읽는다)의 조립 함수를 여기서 잇는다.
register_agent_nhi_builders(build_agent_auth_config, parse_agent_mcp_grants)

TOOL = "list_tasks"
ROUTE = "/api/v1/agent-read/{tool}"
MAX_BODY_BYTES = 4096
_B64TOKEN = re.compile(r"[A-Za-z0-9._~+/-]+=*")  # RFC 6750 b64token
# 요청이 댈 수 없는 범위 이름. 본문·쿼리에서는 이 이름 그대로, 헤더에서는 X- 헤더 이름에 이 낱말이 들어 있으면 403이다.
_SCOPE_KEYS = frozenset({"tenant_id", "workspace_id", "project_key", "tool", "device", "agent"})
_SCOPE_HEADER_WORDS = ("tenant", "workspace", "project", "tool", "device", "agent")
# 본문으로 받는 읽기 필터와 그 정확한 타입. bool은 int가 아니고, 문자열 숫자는 숫자가 아니다.
_FILTER_TYPES: dict[str, type] = {"area": str, "status": str, "include_done": bool, "limit": int}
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


def _bearer(authorization: list[str]) -> str:
    """헤더 하나에서 b64token을 꺼낸다. 따옴표·공백·제어 문자·비ASCII가 있으면 rustsso에 묻기 전에 거부한다."""
    token = ""
    if len(authorization) == 1:
        try:
            token = bearer_token(authorization[0])
        except AgentAuthError:
            token = ""
    if not _B64TOKEN.fullmatch(token):
        raise _Refused(401, "invalid_token")
    return token


def _authenticate(verifier: AgentVerifier, token: str) -> VerifiedAgent:
    try:
        return verifier.verify(token)
    except AgentAuthError as exc:
        reason = exc.reason
    raise _Refused(403 if reason in _FORBIDDEN_REASONS else 401, reason)


async def _read_body(request: Request) -> bytes | None:
    """본문을 상한까지만 읽는다. 넘으면 None이다. 해석은 신원 검증 뒤에 한다."""
    raw = b""
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > MAX_BODY_BYTES:
            return None
    return raw


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _reject_constant(name: str) -> Any:
    raise ValueError("NaN and Infinity are not JSON")


def _parse_body(raw: bytes | None) -> dict[str, Any]:
    if raw is None:
        raise _Refused(400, "body_too_large")
    body: Any = {}
    if raw:  # 정말 빈 본문만 필터 없음이다. 공백·제어 바이트뿐인 본문도 JSON으로 읽어 거부한다
        try:
            body = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_reject_constant)
        except (ValueError, RecursionError):
            body = None
    if type(body) is not dict:
        raise _Refused(400, "malformed_body")
    return body


def _authorize(
    grant: ToolGrant, tool: str, request: Request, raw: bytes | None, tenants: frozenset[str], workspace: str
) -> ListTasksInput:
    """도구·테넌트·워크스페이스를 표의 값으로만 정하고, 요청이 범위를 대면 거부한다. 통과하면 읽기 필터를 돌려준다."""
    if not grant.permits(tool, tenant_id=grant.tenant_id, workspace_id=grant.workspace_id):
        raise _Refused(403, "tool_not_allowed")
    # permits가 이미 막지만, 이 경로가 여는 도구·허용 목록·묶인 워크스페이스는 표나 상한이 바뀌어도 여기서 다시 닫는다.
    if tool != TOOL or grant.tenant_id not in tenants or grant.workspace_id != workspace:
        raise _Refused(403, "scope_not_allowed")
    if any(name.startswith("x-") and any(word in name for word in _SCOPE_HEADER_WORDS) for name in request.headers):
        raise _Refused(403, "scope_expansion")
    query = set(request.query_params.keys())
    if query & _SCOPE_KEYS:
        raise _Refused(403, "scope_expansion")
    body = _parse_body(raw)
    if body.keys() & _SCOPE_KEYS:
        raise _Refused(403, "scope_expansion")
    if query:  # 쿼리에는 아무 이름도 올 수 없다. 범위 이름(403)을 모두 본 뒤에 거부한다
        raise _Refused(400, "unknown_query_parameter")
    if not body.keys() <= _FILTER_TYPES.keys() or any(type(value) is not _FILTER_TYPES[key] for key, value in body.items()):
        raise _Refused(400, "invalid_parameter")
    status = body.get("status")
    if status is not None and (not status or status != status.strip() or not status.isprintable()):
        raise _Refused(400, "invalid_parameter")
    try:
        return ListTasksInput(**body)  # 타입은 위에서 정확히 맞췄다. 여기서는 범위와 영역 이름만 걸린다
    except ValidationError:
        pass
    raise _Refused(400, "invalid_parameter")


def _list_tasks(task_hub: TaskHubService, agent: VerifiedAgent, params: ListTasksInput, clock: Callable[[], float]) -> dict[str, Any]:
    grant = agent.grant
    # 검증한 뒤 본문을 읽고 해석하는 사이 만료됐을 수 있다. 과제를 읽기 직전에 다시 본다.
    if agent.expires_at <= clock():
        raise _Refused(401, "expired")
    principal = Principal(user_id=grant.principal_id, roles=[], tenant_id=grant.tenant_id, workspace_id=grant.workspace_id)
    try:
        return task_hub.list_tasks(principal, params)
    except PermissionError:
        refusal = _Refused(403, "task_hub_denied")
    except Exception as exc:  # noqa: BLE001 - 추적기 오류의 문구는 응답·로그에 싣지 않는다
        refusal = _Refused(502, f"task_hub_failed:{type(exc).__name__}")
    raise refusal


def register_agent_read_routes(
    app: FastAPI, *, verifier: AgentVerifier, task_hub: TaskHubService, allowed_tenants: Iterable[str],
    bound_workspace: str, clock: Callable[[], float] = time.time,
) -> None:
    """읽기 경로를 건다. `verifier`가 통과시킨 NHI만, `allowed_tenants` 안의 `bound_workspace`에서 `list_tasks`를 부른다."""
    if not is_clean_text(bound_workspace):
        raise ValueError("the agent read route needs one bound workspace")
    tenants = frozenset(allowed_tenants)

    @app.post(ROUTE, response_model=None)
    async def agent_read(tool: str, request: Request) -> JSONResponse:
        try:
            token = _bearer(request.headers.getlist("authorization"))
            raw = await _read_body(request)
            agent = await run_in_threadpool(_authenticate, verifier, token)
            params = _authorize(agent.grant, tool, request, raw, tenants, bound_workspace)
            result = await run_in_threadpool(_list_tasks, task_hub, agent, params, clock)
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
        app, verifier=RustssoIntrospectionClient(config), task_hub=task_hub,
        allowed_tenants=settings.agent_nhi_allowed_tenants, bound_workspace=str(settings.agent_nhi_bound_workspace),
    )
