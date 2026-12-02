from __future__ import annotations

import json

from fastapi.testclient import TestClient

from knowgate.api.app import create_app
from knowgate.config import Settings


def test_mcp_initialize_list_and_call_tools() -> None:
    app = create_app(
        Settings(
            _env_file=None,
            knowgate_storage_backend="memory",
            knowgate_embed_provider="deterministic",
            knowgate_chat_provider="deterministic",
            knowgate_auth_mode="demo",
            knowgate_auto_seed=True,
        )
    )
    client = TestClient(app)

    # 1. initialize + notifications/initialized (JSON-RPC 2.0 알림은 202 빈 응답)
    r_init = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"}).json()
    assert r_init["result"]["serverInfo"]["name"] == "knowgate-mcp"

    r_notif = client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"})
    assert r_notif.status_code == 202
    assert r_notif.text == ""

    # id가 없는 tools/call 알림도 JSON-RPC 2.0 규격에 따라 응답 본문 없음 (202)
    r_call_notif = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "list_knowgate_documents", "arguments": {}}},
    )
    assert r_call_notif.status_code == 202
    assert r_call_notif.text == ""

    # 잘못된 jsonrpc 버전 -> -32600 Invalid Request
    r_bad_ver = client.post("/mcp", json={"jsonrpc": "1.0", "id": 7, "method": "tools/list"}).json()
    assert r_bad_ver["error"]["code"] == -32600
    assert "result" not in r_bad_ver

    # 2. tools/list
    r_list = client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).json()
    tool_names = [t["name"] for t in r_list["result"]["tools"]]
    assert "ask_knowgate" in tool_names
    assert "list_knowgate_documents" in tool_names
    assert "verify_knowgate_document" in tool_names

    # 3. tools/call -> dev_general header MUST prevent privilege escalation even if arguments pass ops_oncall
    r_dev = client.post(
        "/mcp",
        headers={"X-Demo-User": "dev_minsu", "X-Demo-Roles": "dev_general"},
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "ask_knowgate",
                "arguments": {
                    "query": "정산 배치 ERR_SETTLE_409 수동 보정 런북 절차 알려줘",
                    "user_id": "sre_jiyoung",
                    "roles": ["ops_oncall"],
                },
            },
        },
    ).json()
    payload_dev = json.loads(r_dev["result"]["content"][0]["text"])
    assert payload_dev["abstained"] is True
    assert payload_dev["citations"] == []

    # 4. tools/call -> ops_oncall header (allowed)
    r_ops = client.post(
        "/mcp",
        headers={"X-Demo-User": "sre_jiyoung", "X-Demo-Roles": "ops_oncall"},
        json={
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "ask_knowgate",
                "arguments": {
                    "query": "정산 배치 ERR_SETTLE_409 수동 보정 런북 절차 알려줘",
                },
            },
        },
    ).json()
    payload_ops = json.loads(r_ops["result"]["content"][0]["text"])
    assert payload_ops["abstained"] is False
    assert "ERR_SETTLE_409" in payload_ops["answer"]


def test_stdio_survives_malformed_json_with_parse_error() -> None:
    import io
    from unittest.mock import patch

    from knowgate.mcp.server import run_stdio

    cfg = Settings(
        _env_file=None,
        knowgate_storage_backend="memory",
        knowgate_embed_provider="deterministic",
        knowgate_chat_provider="deterministic",
        knowgate_auth_mode="demo",
        knowgate_auto_seed=False,
    )
    out = io.StringIO()
    stdin_data = "invalid-json\n" + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "initialize"}) + "\n"
    with patch("knowgate.config.get_settings", return_value=cfg), patch(
        "sys.stdin", io.StringIO(stdin_data)
    ), patch("sys.stdout", out):
        run_stdio()

    lines = [json.loads(line) for line in out.getvalue().strip().splitlines()]
    assert len(lines) == 2
    assert lines[0]["error"]["code"] == -32700
    assert lines[1]["id"] == 2
    assert lines[1]["result"]["serverInfo"]["name"] == "knowgate-mcp"
