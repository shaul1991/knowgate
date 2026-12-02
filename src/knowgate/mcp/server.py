from __future__ import annotations

import copy
import json
import sys
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from uuid import UUID

from knowgate.domain.models import KnowledgeTier, Principal
from knowgate.services.ask_service import AskService
from knowgate.services.knowledge_service import KnowledgeService

if TYPE_CHECKING:
    from knowgate.config import Settings

MCP_PROTOCOL_VERSION = "2024-11-05"


@dataclass(frozen=True)
class IdentityDefaults:
    """도구 인자를 생략했을 때 쓰는 인스턴스 신원 기본값.

    - 인자로 명시한 값이 이 기본값보다 우선한다.
    - token 모드/HTTP 경계에서 주입되는 caller_user·caller_roles·caller_tenant는 인자와 기본값보다 항상 우선한다.
    - 기본 생성값은 데모 시드(eng_ops) 시나리오와 같다.
    """

    tenant_id: str = "default"
    workspace_id: str = "eng-ops"
    user_id: str = "dev_minsu"
    roles: tuple[str, ...] = ("dev_general",)

    @classmethod
    def from_settings(cls, cfg: Settings) -> IdentityDefaults:
        return cls(
            tenant_id=cfg.knowgate_default_tenant,
            workspace_id=cfg.knowgate_default_workspace,
            user_id=cfg.knowgate_default_user,
            roles=tuple(cfg.default_roles_list()),
        )

_BASE_TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "ask_knowgate",
        "description": "Query KnowGate internal Work AI with ABAC role permissions and AND scope_labels context matching. Returns grounded answer, citations, drift warnings, or neutral abstention.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Question to ask internal knowledge base"},
                "user_id": {"type": "string", "default": "dev_minsu"},
                "roles": {
                    "type": "array",
                    "items": {"type": "string"},
                    "default": ["dev_general"],
                },
                "context": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                    "description": "AND scope matching context (e.g. {'env': 'prod', 'project': 'bigsmile-2026'})",
                    "default": {},
                },
                "workspace_id": {"type": "string", "default": "eng-ops"},
            },
            "required": ["query"],
        },
    },
    {
        "name": "list_knowgate_documents",
        "description": "List registered knowledge documents with tier, allowed_roles, scope_labels, and Code-Doc drift status.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace_id": {"type": "string", "default": "eng-ops"},
            },
        },
    },
    {
        "name": "verify_knowgate_document",
        "description": "Mark a document as verified against a Git commit SHA, clearing stale_suspected drift warnings.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "document_id": {"type": "string"},
                "commit_sha": {"type": "string"},
            },
            "required": ["document_id"],
        },
    },
]


def build_tools_spec(defaults: IdentityDefaults) -> list[dict[str, Any]]:
    """tools/list 스키마의 신원 기본값을 인스턴스 설정에 맞춘다(원본 스키마는 변경하지 않음)."""
    spec = copy.deepcopy(_BASE_TOOLS_SPEC)
    for tool in spec:
        props = tool["inputSchema"].get("properties", {})
        if "user_id" in props:
            props["user_id"]["default"] = defaults.user_id
        if "roles" in props:
            props["roles"]["default"] = list(defaults.roles)
        if "workspace_id" in props:
            props["workspace_id"]["default"] = defaults.workspace_id
    return spec


# 하위 호환: 데모 기본값 기준 스키마
TOOLS_SPEC = build_tools_spec(IdentityDefaults())


class KnowGateMCPAdapter:
    """얇은 MCP Delivery Adapter: 비즈니스 로직 없이 AskService/KnowledgeService에 위임."""

    def __init__(
        self,
        ask_service: AskService,
        knowledge_service: KnowledgeService,
        defaults: IdentityDefaults | None = None,
    ) -> None:
        self.ask_service = ask_service
        self.knowledge_service = knowledge_service
        self.defaults = defaults or IdentityDefaults()
        self._tools_spec = build_tools_spec(self.defaults)

    def handle_jsonrpc(
        self,
        payload: dict[str, Any],
        caller_user: str | None = None,
        caller_roles: list[str] | None = None,
        caller_tenant: str | None = None,
    ) -> dict[str, Any] | None:
        if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
            return {
                "jsonrpc": "2.0",
                "id": payload.get("id") if isinstance(payload, dict) else None,
                "error": {"code": -32600, "message": "Invalid Request: jsonrpc must be '2.0'"},
            }

        method = payload.get("method")
        if not isinstance(method, str) or not method:
            return {
                "jsonrpc": "2.0",
                "id": payload.get("id"),
                "error": {"code": -32600, "message": "Invalid Request: method must be a non-empty string"},
            }

        # JSON-RPC 2.0 Notification 규격: "id" 키가 없는 모든 메시지는 알림이며 응답을 반환하지 않음
        if "id" not in payload:
            return None

        req_id = payload.get("id")
        if req_id is not None and (isinstance(req_id, bool) or not isinstance(req_id, (str, int))):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: id must be string, integer, or null"},
            }

        params = payload.get("params") or {}

        if method == "notifications/initialized":
            return None

        if method == "initialize":
            return self._ok(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "knowgate-mcp", "version": "0.1.0"},
                },
            )

        if method == "tools/list":
            return self._ok(req_id, {"tools": self._tools_spec})

        if method == "tools/call":
            if not isinstance(params, dict):
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Invalid params"}}
            tool_name = params.get("name", "")
            raw_args = params.get("arguments")
            if raw_args is None:
                raw_args = {}
            if not isinstance(tool_name, str) or not isinstance(raw_args, dict):
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Invalid tool arguments"}}
            args = dict(raw_args)
            # HTTP 경계(caller_* 주입 시)에서는 요청 바디의 임의 권한/테넌트 상승을 차단하고 헤더 컨텍스트 강제
            if caller_user is not None:
                args["user_id"] = caller_user
            if caller_roles is not None:
                args["roles"] = list(caller_roles)
            if caller_tenant is not None:
                args["tenant_id"] = caller_tenant
            try:
                result = self._dispatch_tool(tool_name, args)
                return self._ok(
                    req_id,
                    {
                        "content": [
                            {"type": "text", "text": json.dumps(result, ensure_ascii=False, default=str)}
                        ],
                        "isError": False,
                    },
                )
            except (ValueError, PermissionError) as exc:
                return self._ok(
                    req_id,
                    {
                        "content": [{"type": "text", "text": f"Error: {exc}"}],
                        "isError": True,
                    },
                )
            except Exception:
                # 내부/외부 프로바이더 예외(URL·API 키·스택 등)는 클라이언트에 절대 노출하지 않음
                return self._ok(
                    req_id,
                    {
                        "content": [{"type": "text", "text": "Error: Internal server error"}],
                        "isError": True,
                    },
                )

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        d = self.defaults
        tenant_id = str(args.get("tenant_id", d.tenant_id))

        if name == "ask_knowgate":
            query = args.get("query")
            if not isinstance(query, str) or not query.strip():
                raise ValueError("query must be a non-empty string")
            context = args.get("context", {})
            if not isinstance(context, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in context.items()
            ):
                raise ValueError("context must be an object of string key-values")
            roles = args.get("roles", list(d.roles))
            if not isinstance(roles, list) or not all(isinstance(r, str) for r in roles):
                raise ValueError("roles must be a list of strings")
            principal = Principal(
                user_id=str(args.get("user_id", d.user_id)),
                roles=roles,
                tenant_id=tenant_id,
                workspace_id=str(args.get("workspace_id", d.workspace_id)),
                context=context,
            )
            res = self.ask_service.ask(principal, query)
            return res.model_dump(mode="json")

        if name == "list_knowgate_documents":
            user_id = str(args.get("user_id", d.user_id))
            roles = args.get("roles", list(d.roles))
            if not isinstance(roles, list) or not all(isinstance(r, str) for r in roles):
                raise ValueError("roles must be a list of strings")
            context = args.get("context", {})
            if not isinstance(context, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in context.items()
            ):
                raise ValueError("context must be an object of string key-values")
            docs = self.knowledge_service.list_documents(
                tenant_id=tenant_id,
                workspace_id=str(args.get("workspace_id", d.workspace_id)),
            )
            visible = []
            for d in docs:
                if d.tier == KnowledgeTier.PERSONAL:
                    if d.owner_id == user_id:
                        visible.append(d)
                elif "sec_admin" in roles:
                    visible.append(d)
                elif d.status.value == "active" and all(context.get(k) == v for k, v in d.scope_labels.items()):
                    if d.tier == KnowledgeTier.COMPANY or bool(set(d.allowed_roles) & set(roles)):
                        visible.append(d)
            return {"documents": [d.model_dump(mode="json") for d in visible]}

        if name == "verify_knowgate_document":
            user_id = str(args.get("user_id", d.user_id))
            roles = args.get("roles", list(d.roles))
            if not isinstance(roles, list) or "sec_admin" not in roles:
                raise PermissionError("Admin role (sec_admin) required to verify documents")
            doc_id_raw = args.get("document_id")
            if not isinstance(doc_id_raw, str):
                raise ValueError("document_id must be a UUID string")
            doc_uuid = UUID(doc_id_raw)
            existing = self.knowledge_service.repo.get_document(doc_uuid)
            if not existing or existing.tenant_id != tenant_id or (
                existing.tier == KnowledgeTier.PERSONAL and existing.owner_id != user_id
            ):
                raise ValueError("Document not found")
            updated = self.knowledge_service.verify_document(
                doc_uuid, commit_sha=args.get("commit_sha")
            )
            assert updated is not None
            return updated.model_dump(mode="json")

        raise ValueError(f"Unknown tool: {name}")

    @staticmethod
    def _ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}


def run_stdio() -> None:
    """IDE/Agent(Claude Code, Cursor, Codex 등)용 stdio MCP 서버 실행기."""
    import os
    from knowgate.api.app import create_app
    from knowgate.config import get_settings

    cfg = get_settings()
    app = create_app(cfg)
    adapter = KnowGateMCPAdapter(
        app.state.ask_service,
        app.state.knowledge_service,
        defaults=IdentityDefaults.from_settings(cfg),
    )

    caller_user: str | None = None
    caller_roles: list[str] | None = None
    caller_tenant: str | None = None
    if str(cfg.knowgate_auth_mode).strip().lower() != "demo":
        tokens = json.loads(cfg.knowgate_api_tokens or "{}")
        raw_tok = os.getenv("KNOWGATE_STDIO_TOKEN", "").strip()
        bound = tokens.get(raw_tok) if isinstance(tokens, dict) else None
        if not isinstance(bound, dict) or not bound.get("user_id"):
            raise PermissionError("KNOWGATE_STDIO_TOKEN must match a valid entry in KNOWGATE_API_TOKENS when auth_mode!=demo")
        caller_user = str(bound["user_id"])
        caller_roles = [str(r) for r in bound.get("roles", [])]
        caller_tenant = str(bound.get("tenant_id", "default"))

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            }
            sys.stdout.write(json.dumps(err_resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            continue
        resp = adapter.handle_jsonrpc(
            req,
            caller_user=caller_user,
            caller_roles=caller_roles,
            caller_tenant=caller_tenant,
        )
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    run_stdio()
