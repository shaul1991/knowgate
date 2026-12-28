from __future__ import annotations

import json
from pathlib import Path

from pydantic import BaseModel, Field

from knowgate.resources import eval_suites_dir


class EvalCase(BaseModel):
    id: str
    category: str
    user_id: str
    roles: list[str] = Field(default_factory=list)
    context: dict[str, str] = Field(default_factory=dict)
    query: str
    expect_abstain: bool
    expected_keywords: list[str] = Field(default_factory=list)
    forbidden_keywords: list[str] = Field(default_factory=list)
    expected_doc_substrings: list[str] = Field(default_factory=list)
    forbidden_doc_substrings: list[str] = Field(default_factory=list)
    expected_abstain_reason: str | None = None


class GateConfig(BaseModel):
    suite: str
    min_cases: int = 1
    gates: dict[str, dict[str, float]] = Field(default_factory=dict)


def default_suites_root() -> Path:
    return eval_suites_dir()


def load_eval_suite(suite: str = "eng_ops", root: Path | None = None) -> tuple[list[EvalCase], GateConfig]:
    """eval_suites/<suite>/*.jsonl을 자동 스캔해 로드. 새 파일/줄 추가 시 코드 수정 0줄."""
    suite_dir = (root or default_suites_root()) / suite
    if not suite_dir.exists():
        raise FileNotFoundError(f"Eval suite directory not found: {suite_dir}")

    gate_path = suite_dir / "gate.json"
    if gate_path.exists():
        gate_cfg = GateConfig.model_validate_json(gate_path.read_text(encoding="utf-8"))
    else:
        gate_cfg = GateConfig(suite=suite)

    cases: list[EvalCase] = []
    seen_ids: set[str] = set()
    for jsonl_file in sorted(suite_dir.glob("*.jsonl")):
        for lineno, raw_line in enumerate(jsonl_file.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            case = EvalCase.model_validate_json(line)
            if case.id in seen_ids:
                raise ValueError(f"Duplicate eval case ID '{case.id}' in {jsonl_file.name}:{lineno}")
            seen_ids.add(case.id)
            cases.append(case)

    if len(cases) < gate_cfg.min_cases:
        raise ValueError(f"Suite '{suite}' has {len(cases)} cases, below min_cases={gate_cfg.min_cases}")
    return cases, gate_cfg
