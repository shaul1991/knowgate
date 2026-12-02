from __future__ import annotations

import subprocess
from unittest.mock import patch

from knowgate.adapters.ai.local_cli import AntigravityCLIChatAdapter, ClaudeCLIChatAdapter
from knowgate.adapters.ai.registry import build_ai_ports
from knowgate.config import Settings
from knowgate.domain.models import ChatRequest


def test_claude_cli_adapter_command_and_complete() -> None:
    adapter = ClaudeCLIChatAdapter(binary="claude", model="sonnet")
    req = ChatRequest(system_prompt="SYS_RULES", user_prompt="USER_Q")
    cmd = adapter.build_command(req)

    assert cmd[0] == "claude"
    assert "-p" in cmd
    assert "--no-session-persistence" in cmd
    assert "--tools" in cmd
    assert cmd[cmd.index("--tools") + 1] == ""
    assert "--strict-mcp-config" in cmd
    assert "--disable-slash-commands" in cmd
    assert "--permission-prompts" in cmd and cmd[cmd.index("--permission-prompts") + 1] == "none"
    assert "--model" in cmd and "sonnet" in cmd

    fake_proc = subprocess.CompletedProcess(cmd, 0, stdout="정률 쿠폰은 FLOOR 버림 처리합니다. [id]", stderr="")
    with patch("shutil.which", return_value="/opt/homebrew/bin/claude"), patch(
        "subprocess.run", return_value=fake_proc
    ) as mock_run, patch.dict("os.environ", {"GEMINI_API_KEY": "secret-key", "KNOWGATE_API_TOKENS": "secret-tok"}):
        res = adapter.complete(req)
        assert res.provider == "claude_cli"
        assert res.model_id == "sonnet"
        assert "FLOOR" in res.text
        assert mock_run.call_args.kwargs["input"] == "USER_Q"
        assert "knowgate_claude_" in mock_run.call_args.kwargs["cwd"]
        assert "GEMINI_API_KEY" not in mock_run.call_args.kwargs["env"]
        assert "KNOWGATE_API_TOKENS" not in mock_run.call_args.kwargs["env"]


def test_agy_cli_adapter_command_and_complete() -> None:
    adapter = AntigravityCLIChatAdapter(binary="agy", model="gemini-flash")
    req = ChatRequest(system_prompt="SYS_RULES", user_prompt="USER_Q")
    cmd = adapter.build_command(req)

    assert cmd[0] == "agy"
    assert "-p" in cmd
    assert "--sandbox" in cmd
    assert "--mode" in cmd and "plan" in cmd
    assert "--disable-slash-commands" in cmd
    assert "--output-format" in cmd and "text" in cmd
    assert "--model" in cmd and "gemini-flash" in cmd
    assert "SYS_RULES" in cmd[-1] and "USER_Q" in cmd[-1]

    fake_proc = subprocess.CompletedProcess(cmd, 0, stdout="답변 완료 [id]", stderr="")
    with patch("shutil.which", return_value="/Users/atms/.local/bin/agy"), patch(
        "subprocess.run", return_value=fake_proc
    ) as mock_run, patch.dict("os.environ", {"GEMINI_API_KEY": "secret-key", "KNOWGATE_DATABASE_URL": "pg://secret"}):
        res = adapter.complete(req)
        assert res.provider == "agy_cli"
        assert res.model_id == "gemini-flash"
        assert "답변 완료" in res.text
        assert "knowgate_agy_" in mock_run.call_args.kwargs["cwd"]
        assert "GEMINI_API_KEY" not in mock_run.call_args.kwargs["env"]
        assert "KNOWGATE_DATABASE_URL" not in mock_run.call_args.kwargs["env"]


def test_registry_selects_local_cli_providers() -> None:
    _, _, chat_claude = build_ai_ports(Settings(_env_file=None, knowgate_chat_provider="claude_cli"))
    assert chat_claude.provider == "claude_cli"

    _, _, chat_agy = build_ai_ports(Settings(_env_file=None, knowgate_chat_provider="agy_cli"))
    assert chat_agy.provider == "agy_cli"
