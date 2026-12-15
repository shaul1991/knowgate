"""명시적으로 연결된 기기 실행 메타데이터만 수집한다. 기본은 로컬 미리보기."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlsplit
from uuid import UUID

import httpx
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter

from knowgate.domain.run_usage import (
    Effort,
    ModelName,
    Role,
    RunBatch,
    RunUsage,
    TaskKey,
)

Record = dict[str, Any]
DispatchID = Annotated[str, Field(pattern=r"^task-[0-9a-f]{32}$")]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Turn(Strict):
    session: UUID
    turn: UUID
    phase: str = "other"

    @property
    def event_id(self) -> str:
        return _hash("codex", str(self.session), str(self.turn))


class Binding(Strict):
    task_key: TaskKey
    codex: list[Turn] = Field(default_factory=list)
    dispatch: list[DispatchID] = Field(default_factory=list)
    # 재시도와 부모 관계를 유추하지 않는다.
    parent: Turn | None = None
    retry_roles: set[Role] = Field(default_factory=set)
    records: list[RunUsage] = Field(default_factory=list)


class Bindings(Strict):
    tasks: list[Binding] = Field(min_length=1)


class Destination(Strict):
    origin: str
    token: str = Field(pattern=r"^kgu_[A-Za-z0-9_-]{43,90}$", repr=False)


def _hash(*parts: str) -> str:
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()


def _private(path: Path) -> bytes:
    # 송신 대상과 인증정보를 작업 매핑과 분리하고 로컬 소유자만 읽도록 강제한다.
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise ValueError("private file required")
        if st.st_size > 4_194_304:
            raise ValueError("configuration too large")
        return f.read()


def _local(root: Path, path: Path) -> Path:
    if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(root.resolve()):
        raise ValueError("invalid evidence path")
    return path


def _checked(root: Path, file: Path) -> Record:
    wrapper = json.loads(_local(root, file).read_bytes())
    data = wrapper["data"]
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    if data["mode"] != "live" or _hash(encoded) != wrapper["sha256"]:
        raise ValueError("invalid evidence")
    return data


def _single(values: set[str], kind: Any) -> str:
    if len(values) == 1:
        try:
            return TypeAdapter(kind).validate_python(next(iter(values)))
        except ValueError:
            pass
    return "unknown"


def _codex(home: Path, session: str, turn: str | None) -> Record:
    root = home / ".codex/sessions"
    paths = list(root.glob(f"*/*/*/*{session}.jsonl"))
    if len(paths) != 1:
        raise ValueError("missing or ambiguous Codex session")
    turns: dict[str, Record] = defaultdict(dict)
    efforts: set[str] = set()
    models: set[str] = set()
    with _local(root, paths[0]).open("rb") as f:
        for line in f:
            try:
                item = json.loads(line)
            except ValueError:
                if not line.endswith(b"\n"):
                    # 진행 중인 다음 턴의 마지막 줄이 아직 기록 중일 수 있다.
                    break
                raise
            kind = item.get("type")
            if kind not in {"event_msg", "turn_context", "token_usage_record"}:
                continue
            p = item["payload"]
            tid = p.get("turn_id")
            if not tid or (turn and tid != turn):
                continue
            if kind == "turn_context":
                if p.get("effort"):
                    efforts.add(p["effort"])
            elif kind == "token_usage_record":
                if p.get("session_id") != session:
                    raise ValueError("invalid session")
                if p.get("model"):
                    models.add(p["model"])
                # 마지막 턴 누계 하나만 사용. 세션 누계와 개별 응답을 더하지 않는다.
                u = p["turn_token_usage"]
                turns[tid].update(
                    input_tokens=u.get("input_tokens"),
                    output_tokens=u.get("output_tokens"),
                    cached_tokens=u.get("cached_input_tokens"),
                    cache_write_tokens=u.get("cache_write_input_tokens"),
                    reasoning_tokens=u.get("reasoning_output_tokens"),
                )
            elif p.get("type") == "task_started":
                turns[tid]["started_at"] = item["timestamp"]
            elif p.get("type") in {"task_complete", "turn_aborted"}:
                turns[tid]["ended_at"] = item["timestamp"]
                turns[tid]["result"] = "success" if p["type"] == "task_complete" else "interrupted"
    if len(turns) != 1:
        raise ValueError("expected one turn")
    tid, fields = next(iter(turns.items()))
    fields.update(
        event_id=_hash("codex", session, tid),
        model=_single(models, ModelName),
        effort=_single(efforts, Effort),
    )
    return fields


def _claude(home: Path, session: str | None, raw: bytes, tokens: Record) -> Record:
    # Claude CLI의 input_tokens는 캐시를 제외한다.
    read, write = tokens.get("cache_read_input_tokens"), tokens.get("cache_creation_input_tokens")
    plain = tokens.get("input_tokens")
    total = None if None in (plain, read, write) else plain + read + write
    fields = {
        "input_tokens": total,
        "cached_tokens": read,
        "cache_write_tokens": write,
        "output_tokens": tokens.get("output_tokens"),
    }
    result: Any = {}
    if raw:
        try:
            result = json.loads(raw)
        except ValueError:
            result = {}
        if isinstance(result, dict):
            details = (result.get("usage") or {}).get("output_tokens_details") or {}
            fields.update(
                reported_cost_usd=result.get("total_cost_usd"),
                reasoning_tokens=details.get("thinking_tokens"),
            )
    if session:
        if isinstance(result, dict) and result.get("session_id") not in (None, session):
            raise ValueError("different Claude session")
        fields["event_id"] = _hash("claude", session)
        root = home / ".claude/projects"
        paths = list(root.glob(f"*/{session}.jsonl"))
        efforts: set[str] = set()
        if len(paths) == 1:
            with _local(root, paths[0]).open("rb") as f:
                for line in f:
                    item = json.loads(line)
                    if item.get("type") == "assistant" and item.get("sessionId") == session:
                        effort = item.get("perTurnEffort") or item.get("effort")
                        if effort:
                            efforts.add(effort)
        fields["effort"] = _single(efforts, Effort)
    return fields


def _run_fields(home: Path, root: Path, file: Path, r: Record, binding: Binding) -> Record:
    # 실행기 시작 전 실패·감독 프로세스 유실은 출력 해시가 없을 수 있다.
    if r["raw_sha256"] is None:
        if r["state"] not in {"failed", "interrupted"}:
            raise ValueError("missing output digest")
        raw = b""
        r = {**r, "session_id": None, "tokens": {}, "measured_model": "unknown"}
    else:
        raw = _local(root, file.with_suffix(".raw")).read_bytes()
        if hashlib.sha256(raw).hexdigest() != r["raw_sha256"]:
            raise ValueError("invalid output digest")
    source = r["provider"]
    session = str(UUID(r["session_id"])) if r.get("session_id") else None
    tokens = r.get("tokens") or {}
    fields: Record = {
        "event_id": _hash(source, r["run_id"]),
        "model": _single({r["measured_model"]}, ModelName),
    }
    if source == "codex":
        fields.update(
            input_tokens=tokens.get("input_tokens"),
            output_tokens=tokens.get("output_tokens"),
            cached_tokens=tokens.get("cached_input_tokens"),
        )
        if session:
            logged = _codex(home, session, None)
            for key in ("input_tokens", "output_tokens", "cached_tokens"):
                if fields[key] is not None and logged.get(key) is not None and fields[key] != logged[key]:
                    raise ValueError("different token counts")
            fields.update({k: v for k, v in logged.items() if k not in {"started_at", "ended_at", "result"}})
    elif source == "claude":
        fields.update(_claude(home, session, raw, tokens))
    verdict = (r.get("verdict") or {}).get("verdict")
    result = {"succeeded": "success", "failed": "failed", "interrupted": "interrupted"}.get(
        r["state"], "unknown"
    )
    role = r["role"]
    fields.update(
        task_key=binding.task_key,
        source=source,
        role=role,
        phase="review"
        if role.startswith("review-")
        else "verification"
        if role.startswith("qa")
        else "other",
        requested_model=_single({r["requested_model"]}, ModelName),
        result=result,
        verdict=verdict,
        started_at=r["started_at"],
        ended_at=r["ended_at"],
    )
    return fields


def _dispatch(home: Path, binding: Binding) -> list[RunUsage]:
    root = home / ".local/state/agent-team/evidence"
    found: list[tuple[Record, Path]] = []
    for task_id in binding.dispatch:
        base = root / task_id
        task = _checked(root, base / "task.json")
        prefix = re.match(r"^(HUB-[0-9]+)\b", task.get("title") or "")
        if task["task_id"] != task_id or (prefix and prefix[1] != binding.task_key):
            raise ValueError("mismatched task")
        for file in sorted((base / "runs").glob("run-*.json")):
            r = _checked(root, file)
            if (
                not re.fullmatch("run-[a-f0-9]{32}", file.stem)
                or r["task_id"] != task_id
                or r["run_id"] != file.stem
            ):
                raise ValueError("mismatched run")
            found.append((r, file))

    # 진행 중인 실행도 시도 번호를 예약한다. 늦게 종료돼도 기존 전송 값은 바뀌지 않는다.
    found.sort(key=lambda item: (datetime.fromisoformat(item[0]["started_at"]), item[0]["run_id"]))
    attempts: dict[str, int] = defaultdict(int)
    completed = []
    by_run = {}
    for r, file in found:
        role = r["role"]
        if role in binding.retry_roles:
            attempts[role] += 1
        if r["state"] == "running" or not r.get("ended_at"):
            continue
        fields = _run_fields(home, root, file, r, binding)
        fields["step_id"] = fields["event_id"]
        if role in binding.retry_roles:
            fields.update(attempt=attempts[role], step_id=_hash(binding.task_key, role, binding.dispatch[0]))
        by_run[r["run_id"]] = fields["event_id"]
        completed.append((r, fields))
    events = []
    for r, fields in completed:
        parent_run = r.get("parent_run_id")
        if parent_run:
            # 상위 실행의 최종 세션 식별자가 확정될 때까지 대체 부모를 지정하지 않는다.
            if parent_run not in by_run:
                continue
            parent = by_run[parent_run]
        else:
            parent = binding.parent.event_id if binding.parent else None
        events.append(RunUsage(**fields, parent_id=parent))
    return events


def collect(home: Path, bindings: Bindings) -> list[RunUsage]:
    output: dict[str, RunUsage] = {}
    for binding in bindings.tasks:
        events = list(binding.records)
        for ref in binding.codex:
            logged = _codex(home, str(ref.session), str(ref.turn))
            if "ended_at" not in logged:
                continue
            events.append(
                RunUsage(
                    **logged,
                    source="codex",
                    role="main",
                    phase=ref.phase,
                    step_id=ref.event_id,
                    task_key=binding.task_key,
                )
            )
        events.extend(_dispatch(home, binding))
        for event in events:
            if event.task_key != binding.task_key or event.event_id in output:
                raise ValueError("unexpected task or duplicate binding")
            output[event.event_id] = event
    return list(output.values())


def send(destination: Destination, events: list[RunUsage]) -> dict[str, int]:
    url = urlsplit(destination.origin)
    if (
        url.scheme != "https"
        or not url.hostname
        or url.username is not None
        or url.fragment
        or url.query
        or url.path not in ("", "/")
        or not re.fullmatch(r"[a-zA-Z0-9.-]+(?::[0-9]+)?", url.netloc)
    ):
        raise ValueError("HTTPS origin required")
    totals = {"inserted": 0, "duplicates": 0}
    with httpx.Client(timeout=20, trust_env=False, follow_redirects=False) as client:
        for start in range(0, len(events), 100):
            batch = RunBatch(events=events[start : start + 100])
            res = client.post(
                f"https://{url.netloc}/api/v1/orchestration",
                headers={"Authorization": "Bearer " + destination.token},
                json=batch.model_dump(mode="json"),
            )
            res.raise_for_status()
            result = res.json()
            for key in totals:
                if type(result[key]) is not int or not 0 <= result[key] <= len(batch.events):
                    raise ValueError("invalid response")
                totals[key] += result[key]
            if result["inserted"] + result["duplicates"] != len(batch.events):
                raise ValueError("count mismatch")
    return totals


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mapping", type=Path, help="소유자 전용 작업 매핑 JSON")
    parser.add_argument("--send", action="store_true", help="미리 본 실행을 전용 수집 API로 전송")
    args = parser.parse_args()
    try:
        home = Path.home()
        bindings = Bindings.model_validate_json(_private(args.mapping))
        collected = collect(home, bindings)
        cutoff = datetime.now(UTC) - timedelta(days=30)
        events = [e for e in collected if e.ended_at >= cutoff]
        if len(events) < len(collected):
            print(f"30일이 지난 실행 {len(collected) - len(events)}건 제외", file=sys.stderr)
        if not args.send:
            print(json.dumps([e.model_dump(mode="json") for e in events], indent=2))
        else:
            destination = Destination.model_validate_json(_private(home / ".config/knowgate/usage.json"))
            print(json.dumps(send(destination, events)))
        return 0
    except httpx.HTTPStatusError as exc:
        print(f"수집 실패 (HTTP {exc.response.status_code}). 매핑과 기기 설정을 확인하세요.", file=sys.stderr)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, httpx.HTTPError):
        print("수집 실패. 비공개 설정 파일 권한·연결 대상·실행 근거·통신 상태를 확인하세요.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
