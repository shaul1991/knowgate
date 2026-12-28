"""저장소의 데이터 폴더(`seed/`, `eval_suites/`) 위치를 찾는 유일한 모듈.

순서: 명시한 루트 인자, 환경변수, 패키지에 함께 설치된 `knowgate/<폴더>`, 이 패키지가 들어 있는 저장소 체크아웃.
직접 지정한 경로가 없으면 다음 후보로 넘어가지 않고 오류를 낸다.
"""

from __future__ import annotations

import os
from importlib.resources import files
from pathlib import Path

SEED_DIR_VAR = "KNOWGATE_SEED_DIR"
EVAL_SUITES_DIR_VAR = "KNOWGATE_EVAL_SUITES_DIR"


class ResourceNotInstalledError(FileNotFoundError):
    """경로를 지정하지 않았고 이 설치본에도 데이터가 없다. 잘못 지정한 경로는 일반 `FileNotFoundError`다."""


def _package_dir() -> Path | None:
    package = files("knowgate")
    return package.resolve() if isinstance(package, Path) else None  # zip으로 불러오면 폴더가 없다


def _installed_root(name: str) -> Path | None:
    package = _package_dir()
    if package is None:
        return None
    if (package / name).is_dir():
        return package / name
    for parent in package.parents:
        # 가상환경을 품은 다른 프로젝트의 seed/를 집지 않도록, 이 패키지의 체크아웃인지 확인한다.
        if parent / "src" / "knowgate" == package and (parent / name).is_dir():
            return parent / name
    return None


def _find(name: str, variable: str, root: Path | None, suite: str = "") -> Path:
    override = root or os.environ.get(variable, "").strip()
    if override:
        path = Path(override) / suite
        if not path.is_dir():
            source = "root argument" if root else variable
            raise FileNotFoundError(f"{name} directory not found: {path} (from {source})")
        return path
    installed = _installed_root(name)
    if installed is None or not (installed / suite).is_dir():
        missing = f"{name}/{suite}" if suite else name
        raise ResourceNotInstalledError(f"{missing} is not part of this installation; set {variable}")
    return installed / suite


def seed_dir(suite: str, root: Path | None = None) -> Path:
    """`seed/<suite>` 폴더. `root`와 `KNOWGATE_SEED_DIR`은 스위트 폴더들을 담은 상위 폴더다."""
    return _find("seed", SEED_DIR_VAR, root, suite)


def eval_suites_dir(root: Path | None = None) -> Path:
    """스위트 폴더들을 담은 `eval_suites` 폴더."""
    return _find("eval_suites", EVAL_SUITES_DIR_VAR, root)
