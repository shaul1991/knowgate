"""병렬 실행 계획 검증기.

계획은 노드(작업 단위)의 DAG다. 서로 선후 관계가 없는 노드는 동시에 실행될 수 있으므로
같은 파일을 쓰면 안 되고, 노드 하나의 변경량은 2,500줄을 넘을 수 없다.
`validate_plan`은 실행 전에 선언을, `validate_actual_diff`는 통합 직전에 실제 diff를 검사한다.
둘 다 예외 대신 위반 목록을 돌려주며, 통과하지 못한 계획에는 웨이브·병렬 쌍·다이제스트를 주지 않는다.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, fields
from typing import Any

MAX_NODE_LINES = 2500
DIGEST_SCHEMA = "knowgate.execution-plan/v1"
NODE_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_LIST_FIELDS = ("non_goals", "verification_contract", "write_paths", "depends_on")
_TEXT_FIELDS = ("node_id", "goal", "action_kind", *_LIST_FIELDS)
_REQUIRED_FIELDS = ("node_id", "goal", "non_goals", "verification_contract", "action_kind")


class InvalidPlanError(ValueError):
    """검증을 통과하지 못한 계획이나 읽을 수 없는 직렬화 입력."""


class PlanPathError(ValueError):
    """저장소 안의 한 위치로 확정할 수 없는 쓰기 경로."""


def _frozen(value: object) -> object:
    """한 번만 순회되는 이터러블을 즉시 tuple로 굳혀, 검증과 실행이 같은 내용을 보게 한다."""
    if type(value) is tuple or isinstance(value, str | bytes | Mapping) or not isinstance(value, Iterable):
        return value
    return tuple(value)


@dataclass(frozen=True)
class PlanNode:
    node_id: str
    goal: str
    non_goals: tuple[str, ...]
    verification_contract: tuple[str, ...]
    action_kind: str
    write_paths: tuple[str, ...] = ()
    max_lines: int = 0
    depends_on: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for name in _LIST_FIELDS:
            object.__setattr__(self, name, _frozen(getattr(self, name)))

    @property
    def read_only(self) -> bool:
        """쓰기 경로도 줄 예산도 없는 검증 전용 노드."""
        return _line_budget(self.max_lines) == 0 and not self.write_paths

    def to_dict(self) -> dict[str, Any]:
        values = ((f.name, getattr(self, f.name)) for f in fields(self))
        return {name: list(value) if isinstance(value, tuple) else value for name, value in values}

    @classmethod
    def from_dict(cls, data: object) -> PlanNode:
        known = {f.name for f in fields(cls)}
        if not isinstance(data, Mapping):
            raise InvalidPlanError("노드는 객체여야 한다")
        # 오타 난 키를 조용히 버리면 depends_on이 사라져 순서가 풀린다.
        if unknown := sorted(set(data) - known):
            raise InvalidPlanError(f"알 수 없는 노드 필드: {unknown}")
        if missing := sorted(set(_REQUIRED_FIELDS) - set(data)):
            raise InvalidPlanError(f"빠진 노드 필드: {missing}")
        for name in _LIST_FIELDS:
            if name in data and not isinstance(data[name], list | tuple):
                raise InvalidPlanError(f"{name}은 목록이어야 한다")
        return cls(**data)


@dataclass(frozen=True)
class ExecutionPlan:
    plan_id: str
    nodes: tuple[PlanNode, ...]

    def __post_init__(self) -> None:
        object.__setattr__(self, "nodes", _frozen(self.nodes))

    def to_dict(self) -> dict[str, Any]:
        return {"plan_id": self.plan_id, "nodes": [node.to_dict() for node in self.nodes]}

    @classmethod
    def from_dict(cls, data: object) -> ExecutionPlan:
        if not isinstance(data, Mapping) or set(data) != {"plan_id", "nodes"}:
            raise InvalidPlanError("계획은 plan_id와 nodes만 가진 객체여야 한다")
        if not isinstance(data["nodes"], list | tuple):
            raise InvalidPlanError("nodes는 목록이어야 한다")
        return cls(data["plan_id"], tuple(PlanNode.from_dict(item) for item in data["nodes"]))


@dataclass(frozen=True)
class PlanViolation:
    code: str
    message: str
    node_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "node_ids": list(self.node_ids)}


@dataclass(frozen=True)
class PlanValidationResult:
    """위반이 하나라도 있으면 `waves`와 `parallel_pairs`는 항상 빈 튜플이다."""

    violations: tuple[PlanViolation, ...] = ()
    waves: tuple[tuple[str, ...], ...] = ()
    parallel_pairs: tuple[tuple[str, str], ...] = ()

    @property
    def ok(self) -> bool:
        return not self.violations

    @property
    def valid(self) -> bool:
        return self.ok

    @property
    def codes(self) -> tuple[str, ...]:
        return tuple(violation.code for violation in self.violations)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "violations": [violation.to_dict() for violation in self.violations],
            "waves": [list(wave) for wave in self.waves],
            "parallel_pairs": [list(pair) for pair in self.parallel_pairs],
        }


def _encodable(text: str) -> bool:
    """단독 서로게이트는 UTF-8로 쓸 수 없어 다이제스트도 파일 이름도 될 수 없다."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def normalize_write_path(raw: object, *, allow_backslash: bool = True) -> str:
    """쓰기 경로를 저장소 루트 기준 `a/b/c` 꼴로 정규화한다. 대소문자는 보존한다.

    `..`은 접지 않고 거부한다. 절대경로, 콜론, 한 위치로 확정할 수 없는 경로도 `PlanPathError`다.
    Git이 보고한 실제 경로는 `/`만 구분자이므로 `allow_backslash=False`로 역슬래시까지 거부한다.
    """
    if not isinstance(raw, str):
        raise PlanPathError(f"경로는 문자열이어야 한다: {raw!r}")
    if not _encodable(raw):
        raise PlanPathError(f"경로를 UTF-8로 쓸 수 없다: {raw!r}")
    if not raw or raw != raw.strip():
        raise PlanPathError(f"경로가 비었거나 앞뒤에 공백이 있다: {raw!r}")
    if any(ord(char) < 32 or ord(char) == 127 for char in raw):
        raise PlanPathError(f"경로에 제어 문자가 있다: {raw!r}")
    if "*" in raw or "?" in raw:
        raise PlanPathError(f"와일드카드는 겹침을 판정할 수 없다: {raw!r}")
    if ":" in raw:
        raise PlanPathError(f"콜론은 드라이브·스트림 지정자가 될 수 있다: {raw!r}")
    if "\\" in raw and not allow_backslash:
        raise PlanPathError(f"Git 경로에는 역슬래시를 쓸 수 없다: {raw!r}")
    path = unicodedata.normalize("NFC", raw).replace("\\", "/")
    if path.startswith(("/", "~")):
        raise PlanPathError(f"절대경로는 쓸 수 없다: {raw!r}")
    parts = [part for part in path.split("/") if part not in ("", ".")]
    if ".." in parts:
        raise PlanPathError(f"상위 디렉터리(..)를 거치는 경로는 쓸 수 없다: {raw!r}")
    if not parts:
        raise PlanPathError(f"저장소 루트 전체는 쓰기 경로가 될 수 없다: {raw!r}")
    if any(part.casefold() == ".git" for part in parts):
        raise PlanPathError(f".git 안은 쓰기 경로가 될 수 없다: {raw!r}")
    return "/".join(parts)


def _overlap_key(normalized: str) -> tuple[str, ...]:
    """대소문자를 구분하지 않는 파일시스템에서도 같은 파일이면 같은 키가 되게 한다."""
    return tuple(unicodedata.normalize("NFC", part.casefold()) for part in normalized.split("/"))


def _covers(parent: tuple[str, ...], child: tuple[str, ...]) -> bool:
    return child[: len(parent)] == parent


def _is_text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _line_budget(value: object) -> int | None:
    """0 이상의 순수 int면 그 값, 아니면 None. bool과 연산을 재정의할 수 있는 int 하위형은 받지 않는다."""
    return value if type(value) is int and value >= 0 else None


def _label(node: PlanNode) -> tuple[str, ...]:
    return (node.node_id if isinstance(node.node_id, str) else repr(node.node_id),)


def _contract_violations(node: PlanNode) -> list[PlanViolation]:
    label = _label(node)
    found: list[PlanViolation] = []
    for name in _TEXT_FIELDS:
        value = getattr(node, name)
        texts = [item for item in (value if isinstance(value, tuple) else (value,)) if isinstance(item, str)]
        if not all(_encodable(text) for text in texts) and name != "write_paths":  # 경로는 아래에서 보고한다.
            found.append(PlanViolation("invalid_text", f"{name}에 UTF-8로 쓸 수 없는 문자가 있다", label))
    for name in ("goal", "action_kind"):
        if not _is_text(getattr(node, name)):
            found.append(PlanViolation(f"missing_{name}", f"{name}이 비어 있다", label))
    for name in ("non_goals", "verification_contract"):
        items = getattr(node, name)
        if not (isinstance(items, tuple) and items and all(_is_text(item) for item in items)):
            found.append(PlanViolation(f"missing_{name}", f"{name}에 빈 항목이 있거나 항목이 없다", label))

    budget = _line_budget(node.max_lines)
    if budget is None:
        found.append(PlanViolation("invalid_max_lines", f"max_lines는 0 이상의 정수여야 한다: {node.max_lines!r}", label))
    elif budget > MAX_NODE_LINES:
        found.append(PlanViolation("max_lines_exceeded", f"max_lines {budget} > {MAX_NODE_LINES}", label))

    if not isinstance(node.write_paths, tuple):
        found.append(PlanViolation("invalid_write_path", "write_paths는 목록이어야 한다", label))
        return found
    for raw in node.write_paths:
        try:
            normalize_write_path(raw)
        except PlanPathError as error:
            found.append(PlanViolation("invalid_write_path", str(error), label))
    if budget and not node.write_paths:
        found.append(PlanViolation("missing_write_paths", "줄 예산이 있는 쓰기 노드인데 write_paths가 비어 있다", label))
    if budget == 0 and node.write_paths:
        found.append(PlanViolation("missing_line_budget", "write_paths가 있는데 max_lines가 0이다", label))
    return found


def _structure(plan: ExecutionPlan) -> tuple[list[PlanViolation], dict[str, set[str]]]:
    """그래프 위반과 `노드 → 직접 선행 노드` 표를 돌려준다."""
    found: list[PlanViolation] = []
    deps: dict[str, set[str]] = {}
    folded: set[str] = set()
    for node in plan.nodes:
        node_id = node.node_id
        if not isinstance(node_id, str) or not NODE_ID_RE.fullmatch(node_id):
            found.append(PlanViolation("invalid_node_id", f"노드 ID 형식이 아니다: {node_id!r}", _label(node)))
        elif node_id.casefold() in folded:
            found.append(PlanViolation("duplicate_node_id", f"노드 ID가 중복된다: {node_id}", (node_id,)))
        else:
            folded.add(node_id.casefold())
            deps[node_id] = set()
    for node in plan.nodes:
        label = _label(node)
        if not isinstance(node.depends_on, tuple) or not all(isinstance(dep, str) for dep in node.depends_on):
            found.append(PlanViolation("invalid_dependency", "depends_on은 노드 ID 문자열 목록이어야 한다", label))
            continue
        for dep in node.depends_on:
            if dep == node.node_id:
                found.append(PlanViolation("self_dependency", "자기 자신에 의존한다", label))
            elif dep not in deps:
                found.append(PlanViolation("unknown_dependency", f"존재하지 않는 선행 노드: {dep!r}", label))
            elif isinstance(node.node_id, str) and node.node_id in deps:
                deps[node.node_id].add(dep)
    # 순환 사이에 끼었거나 순환 뒤에서 대기만 하는 노드는 빼고, 자기 자신으로 돌아오는 노드만 보고한다.
    if cyclic := tuple(sorted(name for name in deps if _reaches_itself(name, deps))):
        found.append(PlanViolation("dependency_cycle", f"순환 의존: {list(cyclic)}", cyclic))
    return found, deps


def _reaches_itself(start: str, deps: Mapping[str, set[str]]) -> bool:
    stack, seen = list(deps[start]), set()
    while stack:
        current = stack.pop()
        if current == start:
            return True
        if current not in seen:
            seen.add(current)
            stack.extend(deps[current])
    return False


def _waves(deps: Mapping[str, set[str]]) -> tuple[tuple[tuple[str, ...], ...], dict[str, set[str]]]:
    """선행 노드가 모두 끝난 노드를 ID순으로 묶어 웨이브로 만든다. 풀리지 않은 노드도 함께 돌려준다."""
    remaining = {name: set(needs) for name, needs in deps.items()}
    waves: list[tuple[str, ...]] = []
    while ready := sorted(name for name, needs in remaining.items() if not needs):
        waves.append(tuple(ready))
        for name in ready:
            del remaining[name]
        for needs in remaining.values():
            needs.difference_update(ready)
    return tuple(waves), remaining


def _parallel_pairs(deps: Mapping[str, set[str]]) -> tuple[tuple[str, str], ...]:
    ancestors: dict[str, set[str]] = {}
    for wave in _waves(deps)[0]:
        for name in wave:
            ancestors[name] = set(deps[name]).union(*(ancestors[dep] for dep in deps[name]))
    names = sorted(deps)
    return tuple(
        (first, second)
        for index, first in enumerate(names)
        for second in names[index + 1:]
        if first not in ancestors[second] and second not in ancestors[first]
    )


def topological_waves(plan: ExecutionPlan) -> tuple[tuple[str, ...], ...]:
    """가장 이른 실행 순서대로 묶은 웨이브. 노드 선언 순서와 무관하게 같은 결과를 낸다.

    검증을 통과하지 못한 계획에는 빈 튜플을 준다. 같은 웨이브가 아니어도 병렬일 수 있으므로
    충돌 판정에는 `compute_parallel_pairs`를 쓴다.
    """
    return validate_plan(plan).waves


def compute_parallel_pairs(plan: ExecutionPlan) -> tuple[tuple[str, str], ...]:
    """전이적으로도 선후 관계가 없어 동시에 실행될 수 있는 노드 쌍. 거부된 계획에는 빈 튜플을 준다."""
    return validate_plan(plan).parallel_pairs


def validate_plan(plan: ExecutionPlan) -> PlanValidationResult:
    found: list[PlanViolation] = []
    if type(plan.nodes) is not tuple or not all(isinstance(node, PlanNode) for node in plan.nodes):
        return PlanValidationResult((PlanViolation("invalid_plan", "nodes는 PlanNode 목록이어야 한다"),))
    if not _is_text(plan.plan_id):
        found.append(PlanViolation("missing_plan_id", "plan_id가 비어 있다"))
    elif not _encodable(plan.plan_id):
        found.append(PlanViolation("invalid_text", "plan_id에 UTF-8로 쓸 수 없는 문자가 있다"))
    if not plan.nodes:
        found.append(PlanViolation("empty_plan", "노드가 없는 계획이다"))
    for node in plan.nodes:
        found.extend(_contract_violations(node))
    structure, deps = _structure(plan)
    found.extend(structure)
    if structure:  # 선후 관계가 확정되지 않으면 병렬 쌍을 정할 수 없다.
        return PlanValidationResult(tuple(found))

    keys: dict[str, list[tuple[str, tuple[str, ...]]]] = {}
    for node in plan.nodes:
        keys[node.node_id] = []
        for raw in node.write_paths if isinstance(node.write_paths, tuple) else ():
            try:
                normalized = normalize_write_path(raw)
            except PlanPathError:
                continue  # 위에서 invalid_write_path로 이미 보고했다.
            keys[node.node_id].append((normalized, _overlap_key(normalized)))
    pairs = _parallel_pairs(deps)
    for first, second in pairs:
        clash = next(
            ((a, b) for a, a_key in keys[first] for b, b_key in keys[second] if _covers(a_key, b_key) or _covers(b_key, a_key)),
            None,
        )
        if clash:
            message = f"병렬 노드 {first}, {second}의 쓰기 경로가 겹친다: {clash[0]} ↔ {clash[1]}"
            found.append(PlanViolation("write_path_overlap", message, (first, second)))
    if found:
        return PlanValidationResult(tuple(found))
    return PlanValidationResult((), _waves(deps)[0], pairs)


def plan_digest(plan: ExecutionPlan) -> str:
    """검증된 계획의 SHA-256. 노드 선언 순서와 경로 표기 차이에는 변하지 않는다."""
    result = validate_plan(plan)
    if not result.ok:
        raise InvalidPlanError("; ".join(violation.message for violation in result.violations))
    nodes = [
        node.to_dict() | {
            "write_paths": sorted({normalize_write_path(raw) for raw in node.write_paths}),
            "depends_on": sorted(set(node.depends_on)),
        }
        for node in sorted(plan.nodes, key=lambda item: item.node_id)
    ]
    payload = {"schema": DIGEST_SCHEMA, "plan_id": plan.plan_id, "nodes": nodes}
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def validate_actual_diff(
    node: PlanNode, changed_paths: Iterable[object], added_lines: int, deleted_lines: int
) -> PlanValidationResult:
    """통합 직전의 실제 diff가 노드 선언 안에 있는지 검사한다.

    `changed_paths`의 항목은 Git이 보고한 경로 문자열이거나, 이름 변경이면 정확히 `(이전 경로, 새 경로)`다.
    양쪽 모두 선언된 `write_paths` 안에 있어야 한다. 대소문자가 다른 경로는 다른 파일로 본다.
    """
    label = _label(node)
    found: list[PlanViolation] = []
    declared: list[tuple[str, ...]] = []
    for raw in node.write_paths if isinstance(node.write_paths, tuple) else ():
        try:
            declared.append(tuple(normalize_write_path(raw).split("/")))
        except PlanPathError as error:
            found.append(PlanViolation("invalid_write_path", str(error), label))

    if isinstance(changed_paths, str | bytes):  # 문자열 하나를 넘기면 글자 단위로 순회하게 된다.
        found.append(PlanViolation("invalid_changed_path", "changed_paths는 경로 목록이어야 한다", label))
        changed_paths = ()
    seen: set[str] = set()
    for entry in changed_paths:
        if isinstance(entry, tuple | list) and len(entry) != 2:
            found.append(PlanViolation("invalid_changed_path", f"이름 변경은 (이전, 새) 두 경로여야 한다: {entry!r}", label))
            continue
        for raw in entry if isinstance(entry, tuple | list) else (entry,):
            try:
                path = normalize_write_path(raw, allow_backslash=False)
            except PlanPathError as error:
                found.append(PlanViolation("invalid_changed_path", str(error), label))
                continue
            if path not in seen and not any(_covers(root, tuple(path.split("/"))) for root in declared):
                found.append(PlanViolation("undeclared_write", f"선언하지 않은 경로를 변경했다: {path}", label))
            seen.add(path)

    added, deleted = _line_budget(added_lines), _line_budget(deleted_lines)
    if added is None or deleted is None:
        found.append(PlanViolation("invalid_diff", "추가·삭제 줄 수는 0 이상의 정수여야 한다", label))
        return PlanValidationResult(tuple(found))
    total = added + deleted
    limit = min(_line_budget(node.max_lines) or 0, MAX_NODE_LINES)
    if total > limit:
        found.append(PlanViolation("line_limit_exceeded", f"실제 diff {total}줄 > 상한 {limit}줄", label))
    if total and not seen and not found:
        found.append(PlanViolation("invalid_diff", "변경된 줄은 있는데 변경 파일 목록이 비어 있다", label))
    return PlanValidationResult(tuple(found))
