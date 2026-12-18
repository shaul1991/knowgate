from __future__ import annotations

import os
import shutil
import subprocess
import tempfile

from knowgate.adapters.ai.failure import require_text
from knowgate.adapters.ai.usage import Recorder, track
from knowgate.domain.models import ChatRequest, ChatResponse

_SAFE_ENV_KEYS = ("PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR", "TERM", "SHELL")


def _sanitized_cli_env() -> dict[str, str]:
    """시크릿 환경변수(API 키, DB URL, API 토큰 등)가 로컬 CLI 서브프로세스에 상속되지 않도록 화이트리스트 필터링."""
    return {k: v for k, v in os.environ.items() if k in _SAFE_ENV_KEYS}


class ClaudeCLIChatAdapter:
    """Port 5C 구현체: 로컬 Claude Code CLI (`claude -p`)를 통한 비대화형 LLM 호출 어댑터.

    - `--tools ""`로 내장 파일/셸 도구를 완전히 비활성화해 순수 Grounded Generation만 수행
    - `--no-session-persistence`로 로컬 세션 파일 오염 방지
    - 빈 임시 디렉터리(`cwd`) + 화이트리스트 환경변수(`env`) 격리 + `shell=False` stdin 전달
    """

    def __init__(
        self,
        binary: str = "claude",
        model: str = "",
        timeout: float = 90.0,
        recorder: Recorder | None = None,
    ) -> None:
        self.recorder = recorder
        self.binary = binary
        self._model_id = model or "claude-cli-default"
        self._model_arg = model
        self.timeout = timeout

    @property
    def provider(self) -> str:
        return "claude_cli"

    @property
    def model_id(self) -> str:
        return self._model_id

    def build_command(self, request: ChatRequest) -> list[str]:
        cmd = [
            self.binary,
            "-p",
            "--no-session-persistence",
            "--tools",
            "",
            "--strict-mcp-config",
            "--disable-slash-commands",
            "--permission-prompts",
            "none",
            "--output-format",
            "text",
            "--system-prompt",
            request.system_prompt,
        ]
        if self._model_arg:
            cmd.extend(["--model", self._model_arg])
        return cmd

    def complete(self, request: ChatRequest) -> ChatResponse:
        cmd = self.build_command(request)
        with track(self.recorder, self.provider, self._model_id, "chat"):
            if not shutil.which(self.binary):
                raise RuntimeError(f"Claude CLI binary not found in PATH: {self.binary}")
            with tempfile.TemporaryDirectory(prefix="knowgate_claude_") as isolated_cwd:
                proc = subprocess.run(
                    cmd,
                    input=request.user_prompt,
                    cwd=isolated_cwd,
                    env=_sanitized_cli_env(),
                    capture_output=True,
                    text=True,
                    timeout=self.timeout,
                    check=False,
                )
            if proc.returncode != 0:
                raise RuntimeError(f"Claude CLI failed (code={proc.returncode}): {proc.stderr.strip()}")
            text = require_text(proc.stdout)
        return ChatResponse(
            text=text,
            provider=self.provider,
            model_id=self._model_id,
            input_tokens=0.0,
            output_tokens=0.0,
            cost_usd=0.0,
        )


class AntigravityCLIChatAdapter:
    """Port 5C 구현체: 로컬 Antigravity CLI (`agy -p`) 비대화형 LLM 호출 어댑터 (로컬 개발 전용).

    - `--sandbox --mode plan --disable-slash-commands --output-format text`로 쓰기/터미널/슬래시 확장 차단
    - 빈 임시 디렉터리(`cwd`) + 화이트리스트 환경변수(`env`) 격리로 저장소 문서 및 시크릿 상속 차단
    - 주의: agy CLI는 `--tools ""` 플래그가 없으므로 프로덕션 다중 사용자 격리에는 `claude_cli` 또는 HTTP API 어댑터 사용 권장
    """

    def __init__(
        self,
        binary: str = "agy",
        model: str = "",
        timeout: float = 90.0,
        recorder: Recorder | None = None,
    ) -> None:
        self.recorder = recorder
        self.binary = binary
        self._model_id = model or "agy-cli-default"
        self._model_arg = model
        self.timeout = timeout

    @property
    def provider(self) -> str:
        return "agy_cli"

    @property
    def model_id(self) -> str:
        return self._model_id

    def build_command(self, request: ChatRequest) -> list[str]:
        combined_prompt = (
            f"[SYSTEM INSTRUCTIONS]\n{request.system_prompt}\n\n"
            f"[USER REQUEST]\n{request.user_prompt}"
        )
        cmd = [
            self.binary,
            "-p",
            "--sandbox",
            "--mode",
            "plan",
            "--disable-slash-commands",
            "--output-format",
            "text",
        ]
        if self._model_arg:
            cmd.extend(["--model", self._model_arg])
        cmd.append(combined_prompt)
        return cmd

    def complete(self, request: ChatRequest) -> ChatResponse:
        cmd = self.build_command(request)
        with track(self.recorder, self.provider, self._model_id, "chat"):
            if not shutil.which(self.binary):
                raise RuntimeError(f"Antigravity CLI binary not found in PATH: {self.binary}")
            with tempfile.TemporaryDirectory(prefix="knowgate_agy_") as isolated_cwd:
                proc = subprocess.run(
                    cmd,
                    cwd=isolated_cwd,
                    env=_sanitized_cli_env(),
                    capture_output=True,
                    text=True,
                    timeout=self.timeout,
                    check=False,
                )
            if proc.returncode != 0:
                raise RuntimeError(f"Antigravity CLI failed (code={proc.returncode}): {proc.stderr.strip()}")
            text = require_text(proc.stdout)
        return ChatResponse(
            text=text,
            provider=self.provider,
            model_id=self._model_id,
            input_tokens=0.0,
            output_tokens=0.0,
            cost_usd=0.0,
        )
