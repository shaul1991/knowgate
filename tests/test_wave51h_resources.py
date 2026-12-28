"""데이터 폴더(`seed/`, `eval_suites/`) 경로를 `knowgate.resources` 한 곳에서 찾는다(Wave 5.1h)."""

import logging
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from knowgate import resources
from knowgate.api.app import create_app
from knowgate.config import Settings
from knowgate.eval.dataset import load_eval_suite
from knowgate.eval.runner import run_benchmark
from knowgate.resources import EVAL_SUITES_DIR_VAR, SEED_DIR_VAR, ResourceNotInstalledError, eval_suites_dir, seed_dir

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def no_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(SEED_DIR_VAR, raising=False)
    monkeypatch.delenv(EVAL_SUITES_DIR_VAR, raising=False)


def make_package(parent: Path) -> Path:
    package = parent / "knowgate"
    package.mkdir(parents=True)
    return package


def documents(app) -> int:
    return len(app.state.repo.list_documents(tenant_id="default", workspace_id="eng-ops"))


def demo_app():
    return create_app(Settings(_env_file=None, knowgate_storage_backend="memory", knowgate_auto_seed=True))


# 1. 저장소 체크아웃
def test_a_checkout_resolves_both_folders(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)  # 작업 디렉터리와 무관하다
    assert seed_dir("eng_ops") == ROOT / "seed" / "eng_ops"
    assert eval_suites_dir() == ROOT / "eval_suites"


def test_eng_ops_loads_and_passes_through_the_resolver(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert len(load_eval_suite("eng_ops")[0]) == 80
    _, result, _ = run_benchmark("eng_ops")
    assert (result.passed, result.total, result.acl_leak_rate) == (80, 80, 0.0)
    monkeypatch.setenv(EVAL_SUITES_DIR_VAR, str(tmp_path))
    with pytest.raises(FileNotFoundError):
        load_eval_suite("eng_ops")


# 2. 직접 지정한 경로: 인자, 환경변수 순
def test_the_argument_wins_over_the_variable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("argument", "variable"):
        (tmp_path / name / "eng_ops").mkdir(parents=True)
    monkeypatch.setenv(SEED_DIR_VAR, str(tmp_path / "variable"))
    monkeypatch.setenv(EVAL_SUITES_DIR_VAR, str(tmp_path / "variable"))
    assert seed_dir("eng_ops") == tmp_path / "variable" / "eng_ops"
    assert eval_suites_dir() == tmp_path / "variable"
    assert seed_dir("eng_ops", tmp_path / "argument") == tmp_path / "argument" / "eng_ops"
    assert eval_suites_dir(tmp_path / "argument") == tmp_path / "argument"


def test_a_blank_variable_counts_as_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(SEED_DIR_VAR, " ")
    assert seed_dir("eng_ops") == ROOT / "seed" / "eng_ops"


def test_a_wrong_override_fails_instead_of_falling_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    missing = tmp_path / "missing"
    monkeypatch.setenv(SEED_DIR_VAR, str(missing))
    monkeypatch.setenv(EVAL_SUITES_DIR_VAR, str(missing))
    for call, source in (
        (lambda: seed_dir("eng_ops"), SEED_DIR_VAR), (eval_suites_dir, EVAL_SUITES_DIR_VAR),
        (lambda: seed_dir("eng_ops", missing), "root argument"), (lambda: eval_suites_dir(missing), "root argument"),
    ):
        with pytest.raises(FileNotFoundError) as caught:
            call()
        assert not isinstance(caught.value, ResourceNotInstalledError)
        assert str(missing) in str(caught.value) and source in str(caught.value)


# 3. 설치본
def test_bundled_data_wins_over_the_checkout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    package = make_package(tmp_path / "src")
    (tmp_path / "seed" / "eng_ops").mkdir(parents=True)
    monkeypatch.setattr(resources, "files", lambda _: package)
    assert seed_dir("eng_ops") == tmp_path / "seed" / "eng_ops"
    (package / "seed" / "eng_ops").mkdir(parents=True)
    assert seed_dir("eng_ops") == package / "seed" / "eng_ops"


def test_the_seed_folder_of_a_surrounding_project_is_not_used(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    package = make_package(tmp_path / ".venv" / "lib" / "python3.12" / "site-packages")
    (tmp_path / "seed" / "eng_ops").mkdir(parents=True)
    (tmp_path / "eval_suites").mkdir()
    monkeypatch.setattr(resources, "files", lambda _: package)
    with pytest.raises(ResourceNotInstalledError, match=f"seed/eng_ops .* set {SEED_DIR_VAR}"):
        seed_dir("eng_ops")
    with pytest.raises(ResourceNotInstalledError, match=EVAL_SUITES_DIR_VAR):
        eval_suites_dir()


def test_an_unknown_suite_is_an_error() -> None:
    with pytest.raises(ResourceNotInstalledError, match="seed/no_such_suite"):
        seed_dir("no_such_suite")


@pytest.mark.parametrize("bundled", [True, False])
def test_a_copied_package_finds_only_its_own_data(tmp_path: Path, bundled: bool) -> None:
    """설치본처럼 소스 트리 밖에 복사한 패키지를 새 프로세스에서 실제로 불러온다."""
    package = tmp_path / "site-packages" / "knowgate"
    package.mkdir(parents=True)
    for name in ("__init__.py", "resources.py"):
        shutil.copy(ROOT / "src" / "knowgate" / name, package / name)
    if bundled:
        shutil.copytree(ROOT / "seed", package / "seed")
    env = {key: value for key, value in os.environ.items() if key != "PYTHONPATH"} | {"PYTHONPATH": str(package.parent)}
    code = "from knowgate.resources import seed_dir; print(seed_dir('eng_ops'))"
    result = subprocess.run([sys.executable, "-c", code], env=env, cwd=tmp_path, capture_output=True, text=True, timeout=60)
    if bundled:
        assert result.stdout.strip() == str((package / "seed" / "eng_ops").resolve()), result.stderr
    else:
        assert result.returncode != 0 and "ResourceNotInstalledError" in result.stderr


# 4. API 기동
def test_the_api_seeds_from_the_resolver(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    assert documents(demo_app()) > 0
    monkeypatch.setenv(SEED_DIR_VAR, str(tmp_path / "missing"))
    with pytest.raises(FileNotFoundError, match=SEED_DIR_VAR):
        demo_app()


def test_the_api_starts_empty_when_the_data_is_not_installed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture,
) -> None:
    package = make_package(tmp_path)
    monkeypatch.setattr(resources, "files", lambda _: package)
    with caplog.at_level(logging.WARNING, logger="knowgate.api.app"):
        assert documents(demo_app()) == 0
    assert "Demo documents were not loaded" in caplog.text
