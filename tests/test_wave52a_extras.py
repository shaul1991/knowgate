"""Wave 5.2a: the extras of pyproject.toml, the data folders in the wheel, and a core that needs only pydantic."""

import json
import re
import shutil
import subprocess
import sys
import tomllib
import zipfile
from importlib.metadata import distribution
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
EXTRAS = PROJECT["optional-dependencies"]
BLOCKS = tomllib.loads((ROOT / "tools/boundaries/blocks.toml").read_text(encoding="utf-8"))


def name_of(requirement):
    return re.match(r"[\w.-]+", requirement)[0].lower()


def expand(extra):
    """Every requirement of an extra, following knowgate[...]."""
    found = set()
    for requirement in EXTRAS[extra]:
        if name_of(requirement) == "knowgate":
            for inner in requirement.partition("[")[2].rstrip("]").split(","):
                found |= expand(inner.strip())
        else:
            found.add(requirement)
    return found


MODELS, PG, WIKI = {"httpx"}, {"psycopg", "psycopg-pool"}, {"pyyaml"}
SERVER = MODELS | PG | {
    "fastapi", "uvicorn", "pydantic-settings", "python-multipart", "pyjwt", "anyio", "pyyaml", "pdfplumber",
}
OPS = SERVER | {"webauthn", "pywebpush", "markdown-it-py"}


@pytest.mark.parametrize(("extra", "names"), [
    ("models", MODELS), ("pg", PG), ("wiki", WIKI), ("server", SERVER), ("ops", OPS), ("all", OPS | WIKI),
])
def test_an_extra_holds_its_packages_with_the_default_versions(extra, names):
    requirements = expand(extra)
    assert {name_of(item) for item in requirements} == names
    assert requirements <= set(PROJECT["dependencies"])


def test_the_default_installation_is_unchanged_and_equals_all():
    """The default gets smaller only in 5.2b. Until then the image installs the same packages with [all]."""
    assert set(PROJECT["dependencies"]) == expand("all") | {"pydantic>=2.9.0"}
    assert len(PROJECT["dependencies"]) == 15
    assert EXTRAS["docling"] == ["docling>=2.0.0"]
    assert 'pip install --no-cache-dir -e ".[all]"' in (ROOT / "Dockerfile").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def installed(tmp_path_factory):
    """The unpacked wheel, away from the checkout."""
    if shutil.which("uv") is None:
        pytest.skip("uv builds the wheel")
    folder = tmp_path_factory.mktemp("wheel")
    try:
        subprocess.run(["uv", "build", "--wheel", "--out-dir", folder / "dist", ROOT],
                       check=True, capture_output=True, text=True, timeout=300)
        [wheel] = (folder / "dist").glob("*.whl")
        with zipfile.ZipFile(wheel) as archive:
            archive.extractall(folder / "site")
        yield folder / "site"
    finally:
        shutil.rmtree(folder)


def test_the_wheel_holds_exactly_the_tracked_data_files(installed):
    if not (ROOT / ".git").exists():
        pytest.skip("needs a Git checkout")
    tracked = subprocess.run(["git", "ls-files", "-z", "seed", "eval_suites"], cwd=ROOT, check=True,
                             capture_output=True, text=True).stdout.split("\0")[:-1]
    package = installed / "knowgate"
    packed = {path.relative_to(package).as_posix() for name in ("seed", "eval_suites")
              for path in (package / name).rglob("*") if path.is_file()}
    assert packed == set(tracked)
    assert {"seed/eng_ops/manifest.json", "eval_suites/eng_ops/gate.json"} <= packed
    assert all((package / name).read_bytes() == (ROOT / name).read_bytes() for name in packed)
    assert {path.name for path in installed.iterdir()} == {"knowgate", f"knowgate-{PROJECT['version']}.dist-info"}


def requirement_files(name, found):
    """Top-level files and folders of a distribution and of everything it requires."""
    if name in found:
        return
    dist = distribution(name)
    found[name] = {(file.parts[0], Path(dist.locate_file(file.parts[0]))) for file in dist.files if ".." not in file.parts}
    for requirement in dist.requires or []:
        if "extra ==" not in requirement:
            requirement_files(name_of(requirement), found)


@pytest.fixture
def run_core(installed, tmp_path):
    """Run code with the standard library, the unpacked wheel and pydantic with its own requirements only."""
    found = {}
    requirement_files("pydantic", found)
    for top, path in set().union(*found.values()):
        (tmp_path / top).symlink_to(path)

    def run(code):
        setup = f"import sys; sys.path += {[str(installed), str(tmp_path)]!r}\n"
        done = subprocess.run([sys.executable, "-I", "-S", "-c", setup + code], cwd=tmp_path,
                              capture_output=True, text=True, timeout=120)
        assert done.returncode == 0, done.stderr
        return json.loads(done.stdout.splitlines()[-1])

    return run


def test_every_core_module_of_the_wheel_loads_with_pydantic_only(run_core, installed):
    core = BLOCKS["blocks"]["core"]
    planned = [name for name in core["planned"] if (ROOT / "src" / name.replace(".", "/")).with_suffix(".py").exists()]
    modules = [*core["modules"], *planned]
    result = run_core(f"""
import importlib, importlib.util, json
for name in {modules!r}:
    importlib.import_module(name)
blocked = {BLOCKS["core"]["forbidden_packages"]!r}
print(json.dumps([sys.modules["knowgate"].__file__, [name for name in blocked if importlib.util.find_spec(name)]]))
""")
    assert result == [str(installed / "knowgate" / "__init__.py"), []]


def test_eng_ops_passes_from_the_wheel_with_pydantic_only(run_core, installed):
    result = run_core("""
import json
from knowgate.eval.runner import run_benchmark
from knowgate.resources import eval_suites_dir, seed_dir
_, result, _ = run_benchmark("eng_ops")
print(json.dumps([result.passed, result.total, result.acl_leak_rate, str(eval_suites_dir()), str(seed_dir("eng_ops"))]))
""")
    package = installed.resolve() / "knowgate"
    assert result == [80, 80, 0.0, str(package / "eval_suites"), str(package / "seed" / "eng_ops")]
