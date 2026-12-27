"""실행 사이클의 기준 테스트 20건이 실제로 돌고 통과했는지 확인하는 검증기(tools/check_execution_cycle.py)와 CI 연결의 계약."""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import hub_pg
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "check_execution_cycle.py"
_spec = importlib.util.spec_from_file_location("check_execution_cycle", TOOL)
checker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checker)

GOLDEN = ("tests.test_execution_4b", "test_golden_cycle")
NODE = "tests/test_execution_4b.py::test_golden_cycle"


def case(module: str, name: str, inner: str = "") -> str:
    return f'<testcase classname="{module}" name="{name}" time="0.1">{inner}</testcase>'


def report(tmp_path: Path, cases: list[str]) -> Path:
    path = tmp_path / "report.xml"
    path.write_text(f"<testsuites><testsuite name='pytest'>{''.join(cases)}</testsuite></testsuites>", encoding="utf-8")
    return path


def rest() -> list[str]:
    return [case(*anchor) for anchor in checker.REQUIRED if anchor != GOLDEN]


def test_the_twenty_anchors_are_frozen() -> None:
    assert [f"{module.removeprefix('tests.test_execution_')}:{name}" for module, name in checker.REQUIRED] == [
        "30:test_cycle_pg_30", "3a:test_cycle_pg_3a", "3b:test_cycle_pg_3b", "3c:test_cycle_pg_3c", "3d:test_cycle_pg_3d",
        "3e:test_cycle_pg_3e",
        "4b:test_golden_cycle", "4b:test_evidence_gate", "4b:test_default_compat",
        "4c:test_lost_transition", "4c:test_lost_comment", "4c:test_alias_race",
        "4d:test_p0_stop", "4d:test_p1_ceiling", "4d:test_one_followup",
        "4e:test_stale_refresh", "4e:test_terminal_candidates", "4e:test_tenant_boundary",
        "4f:test_status_projection", "4f:test_inbox_boundary",
    ]
    assert len(set(checker.REQUIRED)) == 20


def test_a_complete_report_passes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    captured = "<properties/><system-out>x</system-out><system-err>y</system-err>"  # 결과가 아닌 자식
    others = [case("tests.test_other", "test_golden_cycle", "<failure/>"), case(GOLDEN[0], "test_more[1]", "<skipped/>")]
    path = report(tmp_path, [*rest(), case(*GOLDEN, captured), *others])
    assert checker.problems(path) == [] and checker.main([str(path)]) == 0
    assert capsys.readouterr().out == "Execution cycle anchors passed: 20/20\n"


@pytest.mark.parametrize(("given", "outcome"), [
    ([], "missing"),
    ([case(*GOLDEN, "<skipped/>")], "skipped"),
    ([case(*GOLDEN, "<failure/>")], "failure"),
    ([case(*GOLDEN, "<error/>")], "error"),
    ([case(*GOLDEN), case(*GOLDEN, "<error/>")], "error"),  # 통과한 뒤 정리에 실패
    ([case(*GOLDEN, "<rerunFailure/>")], "rerunFailure"),  # 다시 돌려 통과한 것은 통과가 아니다
    ([case(*GOLDEN), case(*GOLDEN)], "duplicate (2 entries)"),
    ([case("tests.test_execution_4c", GOLDEN[1])], "missing"),  # 다른 모듈
    ([case("test_execution_4b", GOLDEN[1])], "missing"),  # 저장소 루트에서 돌리지 않았다
    ([case(GOLDEN[0] + ".TestGolden", GOLDEN[1])], "missing"),
    ([case(GOLDEN[0], GOLDEN[1] + "[a]")], "missing"),
    ([case("", GOLDEN[0], "<error/>")], "missing"),  # 모듈을 불러오지 못했다
])
def test_one_anchor_that_did_not_pass_fails_the_check(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], given: list[str], outcome: str,
) -> None:
    path = report(tmp_path, [*given, *rest()])
    assert checker.problems(path) == [f"{NODE}: {outcome}"] and checker.main([str(path)]) == 1
    printed = capsys.readouterr()
    assert printed.out == "Execution cycle anchors passed: 19/20\n" and printed.err == f"{NODE}: {outcome}\n"


def test_nothing_collected_or_no_readable_report_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    empty = report(tmp_path, [])
    assert len(checker.problems(empty)) == 20 and checker.main([str(empty)]) == 1
    capsys.readouterr()
    for name, text in {"cut.xml": "<testsuites><testsuite>", "blank.xml": "", "other.xml": "<html><testcase/></html>"}.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    for argv in ([], [str(empty), str(empty)], *([str(tmp_path / name)] for name in ("cut.xml", "blank.xml", "other.xml", "absent.xml"))):
        assert checker.main(argv) == 1, argv
        printed = capsys.readouterr()
        assert "anchors passed: 0/20 (cannot read the JUnit report" in printed.err and not printed.out


def test_the_report_of_a_real_pytest_run_is_understood(tmp_path: Path) -> None:
    """보고서 모양을 짐작하지 않고, 같은 이름의 모듈을 실제 pytest로 돌려 본다."""
    tests = tmp_path / "tests"
    tests.mkdir()
    for module, names in checker.ANCHORS.items():
        body = "\n".join(f"def {name}(): pass" for name in names)
        (tests / f"test_execution_{module}.py").write_text(body + "\n", encoding="utf-8")

    def run() -> tuple[int, str, list[str]]:
        env = {name: value for name, value in os.environ.items() if not name.startswith("PYTEST_")}
        subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--rootdir=.", "--junitxml=report.xml"],
            cwd=tmp_path, env=env, capture_output=True, timeout=120, check=False,
        )
        done = subprocess.run([sys.executable, str(TOOL), "report.xml"], cwd=tmp_path, capture_output=True, text=True, check=False)
        return done.returncode, done.stdout.strip(), done.stderr.splitlines()

    assert run() == (0, "Execution cycle anchors passed: 20/20", [])

    (tests / "test_execution_4b.py").write_text('''
import pytest
@pytest.fixture
def before(): raise RuntimeError
@pytest.fixture
def after():
    yield
    raise RuntimeError
def test_golden_cycle(before): pass
def test_evidence_gate(after): pass
@pytest.mark.skip
def test_default_compat(): pass
''', encoding="utf-8")
    (tests / "test_execution_4c.py").write_text('''
import pytest
class TestCycle:
    def test_lost_transition(self): pass
@pytest.mark.parametrize("n", [1])
def test_lost_comment(n): pass
@pytest.mark.xfail
def test_alias_race(): assert False
''', encoding="utf-8")
    assert run() == (1, "Execution cycle anchors passed: 14/20", [f"tests/test_execution_{line}" for line in (
        "4b.py::test_golden_cycle: error", "4b.py::test_evidence_gate: error", "4b.py::test_default_compat: skipped",
        "4c.py::test_lost_transition: missing", "4c.py::test_lost_comment: missing", "4c.py::test_alias_race: skipped",
    )])

    (tests / "test_execution_4f.py").write_text("import nothing_like_this\n", encoding="utf-8")  # pytest는 하나도 돌리지 않고 멈춘다
    code, passed, found = run()
    assert (code, passed, len(found)) == (1, "Execution cycle anchors passed: 0/20", 20)


# CI


def test_ci_checks_the_same_run_and_feeds_its_answers_to_the_web_test() -> None:
    found = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"]["test"]["steps"]
    [at] = [i for i, step in enumerate(found) if "uv run pytest" in step.get("run", "")]
    run, hub, anchors, web, bench = found[at:at + 5]
    assert [step["run"] for step in (run, hub, anchors, web)] == [
        "uv run pytest -q --junitxml=task-hub-pg-junit.xml",
        "uv run python tests/hub_pg.py task-hub-pg-junit.xml",
        "uv run python tools/check_execution_cycle.py task-hub-pg-junit.xml",
        "(cd web && KG_REQUIRE_CYCLE_DTO=1 npm test -- src/__tests__/ExecutionCycle.test.tsx)",
    ]
    assert "--suite eng_ops" in bench["run"]
    for step in (run, hub, anchors, web):
        assert set(step) <= {"name", "env", "run"}  # 조건도, 실패를 넘기는 설정도 없다
    where = run["env"]["KG_CYCLE_DTO_DIR"]
    assert web["env"] == {"KG_CYCLE_DTO_DIR": where} and "runner.temp" in where and "github.run_attempt" in where
    assert [step for step in found if "KG_CYCLE_DTO_DIR" in str(step)] == [run, web]
    assert len(hub_pg.TASK_HUB_PG_TESTS) == 14
