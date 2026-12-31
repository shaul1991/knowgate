"""Send one completed retrospective using only the current publisher account's configuration."""

import json
import os
import pwd
import sys
from datetime import datetime
from pathlib import Path
from typing import Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field

from knowgate.adapters.egress import build_pinned_transport as _build_pinned_transport
from knowgate.adapters.egress import validate_https_base_url as _validate_https_base_url
from knowgate.status.weekly import KST, parse_report, unique_fields
from knowgate.usage_collect import _private


class Publisher(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    source: Literal["personal", "family", "work"]
    origin: str = Field(pattern=r"^https://[a-zA-Z0-9.-]+$")
    token: str = Field(pattern=r"^kgw_[A-Za-z0-9_-]{43}$", repr=False)


def _configuration() -> Publisher:
    # Never select another writer using HOME, a profile flag or a caller-supplied path.
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    path = home / ".config/knowgate/weekly.json"
    for directory in (home, path.parent.parent, path.parent):
        info = directory.lstat()
        if info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError
    if path.resolve(strict=True) != path:
        raise ValueError
    cfg = Publisher.model_validate(
        json.loads(_private(path), object_pairs_hook=unique_fields)
    )
    _validate_https_base_url(cfg.origin)
    return cfg


def _report(source: str, args: list[str]) -> bytes:
    fields = (
        ("week", "evaluation", "improvement", "monthly")
        if source == "personal"
        else ("week", "execution")
    )
    body = json.dumps(
        dict(zip(fields, args, strict=True)), separators=(",", ":")
    ).encode()
    parse_report(source, body, datetime.now(KST))
    return body


def _send(cfg: Publisher, body: bytes) -> int:
    with (
        httpx.Client(
            transport=_build_pinned_transport(),
            timeout=10,
            trust_env=False,
            follow_redirects=False,
        ) as client,
        client.stream(
            "POST",
            cfg.origin + "/api/v1/weekly-reports",
            content=body,
            headers={
                "Authorization": "Bearer " + cfg.token,
                "Content-Type": "application/json",
            },
        ) as response,
    ):
        return response.status_code


def main(*, expected_source: str | None = None) -> int:
    args = sys.argv[1:]
    if args == ["--help"]:
        print(
            "knowgate-weekly YYYY-Www EVALUATION IMPROVEMENT MONTHLY\nknowgate-weekly YYYY-Www EXECUTION"
        )
        return 0
    try:
        cfg = _configuration()
        if expected_source is not None and cfg.source != expected_source:
            raise ValueError
    except (OSError, ValueError, KeyError, RuntimeError):
        print("발행 비활성 또는 보호 설정 오류", file=sys.stderr)
        return 2
    try:
        body = _report(cfg.source, args)
    except ValueError:
        print("대상 주차 또는 상태값 오류", file=sys.stderr)
        return 2
    # The one-shot CLI never writes TLS session secrets to an inherited debug log.
    os.environ.pop("SSLKEYLOGFILE", None)
    try:
        status = _send(cfg, body)
    except (httpx.HTTPError, OSError, ValueError, RuntimeError):
        status = None
    if status in (201, 204):
        print("접수 완료 (201)" if status == 201 else "이미 접수됨 (204)")
        return 0
    if status == 409:
        print("기존 제출과 충돌 (409) · 재전송 중지", file=sys.stderr)
        return 3
    if status is None or status in (408, 429) or 500 <= status < 600:
        print("접수 미확인 · 원래 주차와 동일한 값으로만 재시도", file=sys.stderr)
        return 1
    print("접수 거부 · 설정과 제출값 확인 필요", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
