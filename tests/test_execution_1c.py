"""Node 1C 계약: knowgate.tasks.plan은 병렬 실행 계획을 통합 전에 정적으로 검증한다.

거부 대상: 순환·자기·미존재 의존과 중복 노드 ID, 전이적 선후 관계가 없는 노드 쌍의 쓰기 경로 겹침,
저장소를 벗어나는 경로, 노드당 2,500줄을 넘는 상한이나 실제 diff, 비어 있는 필수 계약.
통과한 계획만 결정적인 웨이브·병렬 쌍·다이제스트를 얻는다.
"""

from __future__ import annotations

import json

import pytest

from knowgate.tasks.plan import (
    MAX_NODE_LINES,
    ExecutionPlan,
    InvalidPlanError,
    PlanNode,
    PlanPathError,
    PlanValidationResult,
    PlanViolation,
    compute_parallel_pairs,
    normalize_write_path,
    plan_digest,
    topological_waves,
    validate_actual_diff,
    validate_plan,
)


def node(node_id: str, /, *, deps=(), paths=None, max_lines=100, **over) -> PlanNode:
    base = {
        "node_id": node_id,
        "goal": f"{node_id} 구현",
        "non_goals": ("다른 노드의 파일 수정",),
        "verification_contract": (f"pytest tests/test_{node_id.lower()}.py",),
        "action_kind": "implement",
        "write_paths": tuple(paths) if paths is not None else (f"src/{node_id.lower()}.py",),
        "max_lines": max_lines,
        "depends_on": tuple(deps),
    }
    return PlanNode(**(base | over))


def verifier(node_id: str, *, deps=()) -> PlanNode:
    return node(node_id, deps=deps, paths=(), max_lines=0, action_kind="verify")


def plan(*nodes: PlanNode) -> ExecutionPlan:
    return ExecutionPlan("ai-native-wave-1", tuple(nodes))


def codes(candidate: ExecutionPlan) -> set[str]:
    return set(validate_plan(candidate).codes)


def real_plan() -> ExecutionPlan:
    """Wave 0 → Wave 1 → 읽기 전용 통합 검증으로 이어지는 실제 형태의 계획."""
    return plan(
        node("0A", paths=("tests/hub_pg.py", "tests/test_execution_0a.py"), max_lines=600),
        node("0D", paths=("tools/check_invariants.py", "tests/test_execution_0d.py"), max_lines=1500),
        node("1A", deps=("0A",), paths=("src/knowgate/tasks/ledger.py",), max_lines=1200),
        node("1B", deps=("0A",), paths=("src/knowgate/tasks/worktree.py",), max_lines=1200),
        node("1C", deps=("0D",), paths=("src/knowgate/tasks/plan.py", "tests/test_execution_1c.py"), max_lines=1200),
        verifier("1V", deps=("1A", "1B", "1C")),
        node("2A", deps=("1V",), paths=("src/knowgate/tasks/",), max_lines=MAX_NODE_LINES),
    )


# --- 실제 실행 계획 DAG -------------------------------------------------------------


def test_real_plan_is_valid_and_yields_deterministic_waves_pairs_and_digest():
    candidate = real_plan()
    result = validate_plan(candidate)
    assert isinstance(result, PlanValidationResult)
    assert result.ok and result.violations == () and result.codes == ()

    assert topological_waves(candidate) == (("0A", "0D"), ("1A", "1B", "1C"), ("1V",), ("2A",))
    assert compute_parallel_pairs(candidate) == (
        ("0A", "0D"), ("0A", "1C"), ("0D", "1A"), ("0D", "1B"), ("1A", "1B"), ("1A", "1C"), ("1B", "1C"),
    )

    digest = plan_digest(candidate)
    assert len(digest) == 64 and int(digest, 16) >= 0
    shuffled = ExecutionPlan(candidate.plan_id, tuple(reversed(candidate.nodes)))
    assert validate_plan(shuffled).ok
    assert topological_waves(shuffled) == topological_waves(candidate)
    assert compute_parallel_pairs(shuffled) == compute_parallel_pairs(candidate)
    assert plan_digest(shuffled) == digest


def test_plan_round_trips_through_json_with_the_same_digest():
    candidate = real_plan()
    wire = json.dumps(candidate.to_dict(), ensure_ascii=False)
    restored = ExecutionPlan.from_dict(json.loads(wire))
    assert restored == candidate
    assert plan_digest(restored) == plan_digest(candidate)
    json.dumps(validate_plan(plan(node("A", deps=("A",)))).to_dict())


def test_digest_tracks_content_but_not_path_spelling():
    base = plan(node("A", paths=("src/a.py", "docs/a.md")), node("B", deps=("A",)))
    same = plan(node("A", paths=("./docs//a.md/", "src\\a.py")), node("B", deps=("A",)))
    assert plan_digest(same) == plan_digest(base)
    changed = [
        plan(node("A", paths=("src/a.py", "docs/a.md")), node("B")),
        plan(node("A", paths=("src/a.py", "docs/b.md")), node("B", deps=("A",))),
        plan(node("A", paths=("src/a.py", "docs/a.md"), max_lines=101), node("B", deps=("A",))),
        plan(node("A", paths=("src/a.py", "docs/a.md"), goal="다른 목표"), node("B", deps=("A",))),
        ExecutionPlan("other", base.nodes),
    ]
    digests = {plan_digest(item) for item in changed}
    assert len(digests) == len(changed) and plan_digest(base) not in digests


@pytest.mark.parametrize("broken", [
    plan(node("A", deps=("B",)), node("B", deps=("A",))),
    plan(node("A", max_lines=MAX_NODE_LINES + 1), node("B")),
    plan(node("A", paths=("src/x.py",)), node("B", paths=("src/x.py",))),
    plan(node("A", goal=""), node("B", deps=("A",))),
    plan(node("A", paths=("../x",)), node("B")),
    ExecutionPlan("wave", ()),
], ids=["cycle", "budget", "overlap", "contract", "path", "empty"])
def test_rejected_plan_fails_closed_with_no_waves_pairs_or_digest(broken):
    result = validate_plan(broken)
    assert not result.ok and not result.valid
    assert result.waves == () and result.parallel_pairs == ()
    assert topological_waves(broken) == () and compute_parallel_pairs(broken) == ()
    with pytest.raises(InvalidPlanError):
        plan_digest(broken)


def test_accepted_plan_result_carries_waves_and_pairs():
    result = validate_plan(real_plan())
    assert result.valid and result.waves == topological_waves(real_plan())
    assert result.parallel_pairs == compute_parallel_pairs(real_plan())


def test_one_shot_iterables_are_materialised_so_validation_and_execution_see_the_same_plan():
    hidden = node("B", paths=iter(["src/a.py"]), deps=iter(["A"]), non_goals=iter(["n"]), verification_contract=(x for x in ["v"]))
    assert hidden.write_paths == ("src/a.py",) and hidden.depends_on == ("A",)
    assert hidden.non_goals == ("n",) and hidden.verification_contract == ("v",)
    candidate = ExecutionPlan("wave", iter([node("A"), node("B", paths=("src/a.py",))]))
    assert isinstance(candidate.nodes, tuple) and len(candidate.nodes) == 2
    for _ in range(2):  # 두 번째 검증에서도 같은 겹침이 보여야 한다.
        assert validate_plan(candidate).codes == ("write_path_overlap",)
    assert validate_plan(ExecutionPlan("wave", iter([node("A"), hidden]))).ok
    assert codes(ExecutionPlan("wave", "AB")) == {"invalid_plan"}
    assert codes(ExecutionPlan("wave", (node("A"), "B"))) == {"invalid_plan"}


def test_parallelism_is_transitive_order_not_wave_membership():
    candidate = plan(node("A"), node("B", deps=("A",)), node("C", deps=("B",)), node("X"))
    assert topological_waves(candidate) == (("A", "X"), ("B",), ("C",))
    assert compute_parallel_pairs(candidate) == (("A", "X"), ("B", "X"), ("C", "X"))


# --- 의존 그래프 -------------------------------------------------------------------


@pytest.mark.parametrize("edges", [
    {"A": ("B",), "B": ("A",)},
    {"A": ("C",), "B": ("A",), "C": ("B",)},
    {"A": (), "B": ("A", "D"), "C": ("B",), "D": ("C",)},
])
def test_cycle_is_rejected(edges):
    result = validate_plan(plan(*(node(name, deps=deps) for name, deps in edges.items())))
    assert not result.ok and "dependency_cycle" in result.codes


def test_node_between_two_cycles_is_not_reported_as_cyclic():
    candidate = plan(
        node("A", deps=("B",)), node("B", deps=("A",)), node("C", deps=("B",)),
        node("D", deps=("C", "E")), node("E", deps=("D",)), node("F", deps=("E",)),
    )
    (violation,) = validate_plan(candidate).violations
    assert violation.code == "dependency_cycle" and violation.node_ids == ("A", "B", "D", "E")


def test_cycle_report_names_only_the_nodes_on_the_cycle():
    candidate = plan(node("A"), node("B", deps=("A", "C")), node("C", deps=("B",)), node("D", deps=("C",)))
    (violation,) = validate_plan(candidate).violations
    assert isinstance(violation, PlanViolation)
    assert violation.code == "dependency_cycle" and violation.node_ids == ("B", "C")


def test_self_dependency_is_rejected():
    assert codes(plan(node("A", deps=("A",)), node("B"))) == {"self_dependency"}


@pytest.mark.parametrize("missing", ["Z", "a", "A ", ""])
def test_unknown_dependency_is_rejected(missing):
    assert "unknown_dependency" in codes(plan(node("A"), node("B", deps=(missing,))))


@pytest.mark.parametrize("deps", ["A", None, (1,), ("A", None)])
def test_malformed_dependency_list_is_rejected(deps):
    candidate = plan(node("A"), node("AB", depends_on=deps))
    assert "invalid_dependency" in codes(candidate)


@pytest.mark.parametrize("first,second", [("A", "A"), ("1C", "1c")])
def test_duplicate_node_id_is_rejected(first, second):
    candidate = plan(node(first, paths=("src/x.py",)), node(second, paths=("src/y.py",)))
    assert "duplicate_node_id" in codes(candidate)


@pytest.mark.parametrize("bad", ["", " ", "A B", "A\n", "../A", "가", "A" * 65, None, 7])
def test_malformed_node_id_is_rejected(bad):
    assert "invalid_node_id" in codes(plan(node("A"), node("B", node_id=bad)))


def test_empty_plan_and_blank_plan_id_are_rejected():
    assert codes(ExecutionPlan("wave", ())) == {"empty_plan"}
    assert codes(ExecutionPlan("  ", (node("A"),))) == {"missing_plan_id"}


# --- 쓰기 경로 ---------------------------------------------------------------------


@pytest.mark.parametrize("raw,expected", [
    ("src/a.py", "src/a.py"),
    ("./b/", "b"),
    ("src\\knowgate\\tasks\\plan.py", "src/knowgate/tasks/plan.py"),
    ("src/a/", "src/a"),
    ("src//a/./b.py", "src/a/b.py"),
    ("Src/A.py", "Src/A.py"),
    ("docs/cafe\u0301.md", "docs/caf\u00e9.md"),
])
def test_normalize_write_path(raw, expected):
    assert normalize_write_path(raw) == expected


@pytest.mark.parametrize("raw", [
    "../outside", "a/../../outside", "src/../..", "..\\outside", "./..", "./a/../b", "src/pkg/../pkg/a.py",
    "src/../D:/other", "src\\..\\D:\\other", "src/D:/other", "src/a.py:stream", "src/\ud800.py", "\udfff",
    "/etc/passwd", "\\\\server\\share", "\\abs", "C:\\repo\\a.py", "c:a.py", "~/a.py",
    "", "   ", ".", "a/..", " src/a.py", "src/a.py ", "src/a\x00.py", "src/a\n.py",
    "src/*.py", "src/a?.py", ".git/hooks/pre-commit", "sub/.GIT/config", None, 3, b"src/a.py",
])
def test_normalize_write_path_rejects_escape_absolute_and_ambiguous(raw):
    with pytest.raises(PlanPathError):
        normalize_write_path(raw)
    assert "invalid_write_path" in codes(plan(node("A", paths=(raw,))))


@pytest.mark.parametrize("left,right", [
    ("src/a.py", "src/a.py"),
    ("./b", "b"),
    ("src\\a\\b.py", "src/a/b.py"),
    ("SRC/A.py", "src/a.py"),
    ("src/a/", "src/a"),
    ("src/a/", "src/a/b.py"),
    ("src", "src/a/b/c.py"),
    ("src/a/b.py", "src/A"),
    ("docs/cafe\u0301.md", "docs/caf\u00e9.md"),
    ("docs/Stra\u00dfe.md", "docs/STRASSE.md"),
])
def test_parallel_nodes_with_overlapping_write_paths_are_rejected(left, right):
    for first, second in ((left, right), (right, left)):
        candidate = plan(node("A", paths=("other/a.txt", first)), node("B", paths=(second, "other/b.txt")))
        (violation,) = validate_plan(candidate).violations
        assert violation.code == "write_path_overlap" and violation.node_ids == ("A", "B")


@pytest.mark.parametrize("left,right", [
    ("src/a.py", "src/a.pyc"),
    ("src/a", "src/ab"),
    ("src/a/b.py", "src/a/c.py"),
    ("src/a/b.py", "tests/a/b.py"),
])
def test_disjoint_write_paths_are_accepted(left, right):
    assert validate_plan(plan(node("A", paths=(left,)), node("B", paths=(right,)))).ok


def test_ordered_nodes_may_share_a_write_path_but_only_when_order_is_transitive():
    shared = ("src/shared.py",)
    chain = plan(node("A", paths=shared), node("B", deps=("A",)), node("C", deps=("B",), paths=shared))
    assert validate_plan(chain).ok
    # C는 X보다 뒤 웨이브에 있지만 X와 선후 관계가 없으므로 병렬이다.
    sibling = plan(node("A"), node("B", deps=("A",)), node("C", deps=("B",), paths=shared), node("X", paths=shared))
    (violation,) = validate_plan(sibling).violations
    assert violation.code == "write_path_overlap" and violation.node_ids == ("C", "X")


def test_every_overlapping_parallel_pair_is_reported():
    candidate = plan(*(node(name, paths=("src/shared/",)) for name in ("A", "B", "C")))
    result = validate_plan(candidate)
    assert [v.node_ids for v in result.violations] == [("A", "B"), ("A", "C"), ("B", "C")]


@pytest.mark.parametrize("paths", ["src/a.py", None, [["src/a.py"]]])
def test_malformed_write_path_list_is_rejected(paths):
    assert "invalid_write_path" in codes(plan(node("A", write_paths=paths)))


# --- 줄 수 상한 --------------------------------------------------------------------


def test_max_lines_boundary():
    assert MAX_NODE_LINES == 2500
    assert validate_plan(plan(node("A", max_lines=2500))).ok
    assert codes(plan(node("A", max_lines=2501))) == {"max_lines_exceeded"}


class LyingInt(int):
    """비교와 덧셈을 속여 상한 검사를 지나가려는 int 하위형."""

    def __gt__(self, other):
        return False

    def __add__(self, other):
        return 0

    __radd__ = __add__


@pytest.mark.parametrize("bad", [-1, True, 100.0, "100", None, LyingInt(999999)])
def test_malformed_max_lines_is_rejected(bad):
    assert "invalid_max_lines" in codes(plan(node("A", max_lines=bad)))


# --- 필수 계약 ---------------------------------------------------------------------


@pytest.mark.parametrize("field,value,code", [
    ("goal", "", "missing_goal"),
    ("goal", " \n\t", "missing_goal"),
    ("goal", None, "missing_goal"),
    ("non_goals", (), "missing_non_goals"),
    ("non_goals", ("", " "), "missing_non_goals"),
    ("non_goals", ("실제 항목", " "), "missing_non_goals"),
    ("non_goals", "문자열 하나", "missing_non_goals"),
    ("verification_contract", (), "missing_verification_contract"),
    ("verification_contract", ("",), "missing_verification_contract"),
    ("verification_contract", None, "missing_verification_contract"),
    ("action_kind", "", "missing_action_kind"),
    ("action_kind", "  ", "missing_action_kind"),
])
def test_missing_required_contract_is_rejected(field, value, code):
    result = validate_plan(plan(node("A"), node("B", **{field: value})))
    assert result.codes == (code,) and result.violations[0].node_ids == ("B",)


@pytest.mark.parametrize("field,value", [
    ("goal", "목표 \ud800"),
    ("action_kind", "\udc00"),
    ("non_goals", ("정상", "x\ud83d")),
    ("verification_contract", ("\ude00 pytest",)),
])
def test_lone_surrogate_text_is_rejected(field, value):
    candidate = plan(node("A"), node("B", **{field: value}))
    result = validate_plan(candidate)
    assert result.codes == ("invalid_text",) and result.violations[0].node_ids == ("B",)
    json.dumps(result.to_dict()).encode("utf-8")
    with pytest.raises(InvalidPlanError):
        plan_digest(candidate)


def test_lone_surrogate_in_plan_id_or_dependency_is_rejected():
    assert codes(ExecutionPlan("wave\ud800", (node("A"),))) == {"invalid_text"}
    assert not validate_plan(plan(node("A"), node("B", deps=("\ud800",)))).ok


def test_write_node_needs_write_paths_and_read_only_node_needs_neither():
    assert codes(plan(node("A", paths=(), max_lines=1))) == {"missing_write_paths"}
    assert codes(plan(node("A", paths=("src/a.py",), max_lines=0))) == {"missing_line_budget"}
    read_only = verifier("V")
    assert read_only.read_only and not node("A").read_only
    assert validate_plan(plan(node("A"), read_only, verifier("W", deps=("A",)))).ok


def test_all_violations_are_collected_in_one_pass():
    candidate = plan(
        node("A", goal="", max_lines=2501, paths=("../x",), deps=("A", "nope")),
        node("A", non_goals=()),
    )
    assert codes(candidate) == {
        "missing_goal", "max_lines_exceeded", "invalid_write_path", "self_dependency",
        "unknown_dependency", "duplicate_node_id", "missing_non_goals",
    }


# --- 직렬화 입력 -------------------------------------------------------------------


def test_from_dict_rejects_unknown_missing_and_mistyped_fields():
    good = node("A").to_dict()
    assert PlanNode.from_dict(good) == node("A")
    for bad in (
        good | {"depends": ["B"]},
        {k: v for k, v in good.items() if k != "goal"},
        good | {"depends_on": "B"},
        good | {"write_paths": "src/a.py"},
        ["A"],
    ):
        with pytest.raises(InvalidPlanError):
            PlanNode.from_dict(bad)
    for bad in ({"plan_id": "p"}, {"plan_id": "p", "nodes": {}}, {"plan_id": "p", "nodes": [], "x": 1}, None):
        with pytest.raises(InvalidPlanError):
            ExecutionPlan.from_dict(bad)


# --- 실제 diff 대조 ----------------------------------------------------------------


def diff_codes(target: PlanNode, changed, added: int, deleted: int) -> tuple[str, ...]:
    return validate_actual_diff(target, changed, added, deleted).codes


def test_actual_diff_inside_declared_paths_and_budget_is_accepted():
    target = node("A", paths=("src/pkg/", "tests/test_a.py"), max_lines=300)
    changed = iter(["src/pkg/a.py", "./src/pkg/sub//b.py", "tests/test_a.py", ("src/pkg/old.py", "src/pkg/new.py")])
    assert validate_actual_diff(target, changed, 200, 100).ok
    assert validate_actual_diff(verifier("V"), [], 0, 0).ok


@pytest.mark.parametrize("changed", [
    ["src/other.py"],
    ["src/pkg.py"],
    ["src/pkg/a.py", "README.md"],
    ["SRC/PKG/a.py"],
    [("src/pkg/a.py", "src/moved.py")],
    [("src/outside.py", "src/pkg/a.py")],
    [["src/pkg/a.py", "elsewhere.py"]],
])
def test_actual_diff_outside_declared_paths_is_rejected(changed):
    target = node("A", paths=("src/pkg/",), max_lines=300)
    result = validate_actual_diff(target, changed, 1, 0)
    assert result.codes == ("undeclared_write",) and result.violations[0].node_ids == ("A",)


@pytest.mark.parametrize("changed", [
    ["../outside.py"], ["/abs/a.py"], [None], [("src/pkg/a.py", 3)], "src/pkg/a.py",
    ["src/pkg/../pkg/a.py"], ["src/pkg/../../outside.py"], ["outside/..\\src/pkg/x"], ["src\\pkg\\x"],
    ["src/pkg\\..\\..\\x"], ["src/pkg/D:/x"], ["src/pkg/\ud800.py"],
    [()], [("src/pkg/a.py",)], [("src/pkg/a.py", "src/pkg/b.py", "src/pkg/c.py")], [["src/pkg/a.py"]],
])
def test_actual_diff_with_unreadable_paths_is_rejected(changed):
    target = node("A", paths=("src/pkg/",), max_lines=300)
    assert "invalid_changed_path" in diff_codes(target, changed, 1, 0)


def test_read_only_node_may_not_change_anything():
    assert diff_codes(verifier("V"), ["src/a.py"], 0, 0) == ("undeclared_write",)
    assert "line_limit_exceeded" in diff_codes(verifier("V"), ["src/a.py"], 1, 0)


def test_actual_diff_line_limits():
    paths = ["src/a.py"]
    small = node("A", max_lines=100)
    assert diff_codes(small, paths, 60, 40) == ()
    assert diff_codes(small, paths, 60, 41) == ("line_limit_exceeded",)
    assert diff_codes(small, paths, 0, 101) == ("line_limit_exceeded",)
    assert diff_codes(node("A", max_lines=2500), paths, 2500, 0) == ()
    assert diff_codes(node("A", max_lines=2500), paths, 2500, 1) == ("line_limit_exceeded",)
    # 선언 상한이 전역 상한보다 커도 실제 diff는 2,500줄에서 막힌다.
    assert diff_codes(node("A", max_lines=9999), paths, 1250, 1251) == ("line_limit_exceeded",)
    assert diff_codes(node("A", max_lines="많이"), paths, 1, 0) == ("line_limit_exceeded",)


@pytest.mark.parametrize("added,deleted", [
    (-1, 0), (0, -1), (True, 0), ("1", 0), (1.0, 0), (None, 0), (LyingInt(5000), 0), (0, LyingInt(5000)),
])
def test_actual_diff_with_malformed_line_counts_is_rejected(added, deleted):
    assert diff_codes(node("A"), ["src/a.py"], added, deleted) == ("invalid_diff",)


def test_actual_diff_with_lines_but_no_files_is_rejected():
    assert diff_codes(node("A"), [], 5, 0) == ("invalid_diff",)
