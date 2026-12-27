"""운영 상태 숫자와 소유자 승인함을 실제 앱과 PostgreSQL 16으로 이어 보고, 그 응답을 콘솔 테스트에 넘긴다.

KG_CYCLE_DTO_DIR이 있으면 상태 API의 실제 응답 세 가지를 success.json, held.json, degraded.json으로 쓴다. 숫자와 정해진
단어, 검사한 커밋과 실행 번호만 담는다. 승인함 응답, 헤더, 자격 증명은 쓰지 않는다. 읽는 쪽은
web/src/__tests__/ExecutionCycle.test.tsx이고, 두 쪽의 기대값은 같아야 한다. PostgreSQL 준비 규칙은 tests/cycle_pg.py에 있다.
"""

from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cycle_harness import HEAD, External, Process, World, cycle_dsn, world  # noqa: F401 - fixture를 포함한다
from fastapi import FastAPI
from fastapi.testclient import TestClient
from test_approval_inbox import ORIGIN
from test_execution_2e import answer, step
from test_execution_3c import PATH, SECRET, access, inbox, listing, repo, status_app  # noqa: F401 - fixture를 포함한다
from test_execution_4a import COMPLETED, HELD, ON, STOPPED, WAITING
from test_status_page import _base_settings
from test_task_hub import OWNER

import knowgate.api.app as app_module
from knowgate.api.app import create_app

DTO_DIR = "KG_CYCLE_DTO_DIR"
FORMAT = "knowgate.cycle-dto.v1"
NODES = ("pending", "running", "expired", "blocked", "done", "failed")
DEPLOY = {"target": "org/app@prod", "approval_head": HEAD, "payload": {"token": SECRET}}


def counts(open_stops: int = 0, unconfirmed_effects: int = 0, **nodes: int) -> dict[str, Any]:
    return {
        "version": 1, "mode": "enforce", "nodes": dict.fromkeys(NODES, 0) | nodes,
        "open_stops": open_stops, "unconfirmed_effects": unconfirmed_effects,
    }


SUCCESS = counts(done=1)
HOLDING = counts(open_stops=1, unconfirmed_effects=1, pending=1, expired=1, blocked=1, done=1, failed=1)


# 콘솔 테스트에 넘기는 파일


def candidate() -> dict[str, str]:
    """검사하는 커밋과 이번 실행. 콘솔 테스트가 같은 방법으로 구해 비교한다."""
    sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=Path(__file__).parent, capture_output=True, text=True, check=True,
    ).stdout.strip()
    run = os.getenv("GITHUB_RUN_ID")
    return {"candidate_sha": sha, "run_id": f"{run}-{os.getenv('GITHUB_RUN_ATTEMPT', '1')}" if run else "local"}


def allowed(status: int, body: Any) -> dict[str, Any]:
    """파일에 써도 되는 것만 새로 만들어 돌려준다. 모르는 필드나 숫자가 아닌 값이 있으면 아무것도 쓰지 않는다."""
    if status == 503:
        return {"http_status": 503, "code": "unavailable", "dto": None}
    plain = counts(body["open_stops"], body["unconfirmed_effects"], **body["nodes"])
    numbers = [*plain["nodes"].values(), plain["open_stops"], plain["unconfirmed_effects"]]
    if status != 200 or body != plain or set(body["nodes"]) != set(NODES) or any(type(n) is not int or n < 0 for n in numbers):
        raise ValueError("the execution status is not the version 1 counts")
    return {"http_status": 200, "code": "counts", "dto": plain}


def export(directory: Path, answers: dict[str, tuple[int, Any]]) -> None:
    """모두 확인한 뒤에 쓰고, 파일마다 한 번에 바꾼다. 읽는 쪽은 쓰다 만 파일을 보지 않는다."""
    identity = {"format": FORMAT, **candidate()}
    files = {case: json.dumps({**identity, "case": case, **allowed(*given)}, indent=2) for case, given in answers.items()}
    directory.mkdir(parents=True, exist_ok=True)
    for case, text in files.items():
        partial = directory / f".{case}.partial"
        partial.write_text(text + "\n", encoding="utf-8")
        os.replace(partial, directory / f"{case}.json")


@pytest.mark.parametrize("body", [
    SUCCESS | {"viewer": SECRET}, SUCCESS | {"version": 2}, SUCCESS | {"mode": SECRET}, SUCCESS | {"open_stops": SECRET},
    SUCCESS | {"open_stops": True}, SUCCESS | {"unconfirmed_effects": -1}, SUCCESS | {"nodes": SUCCESS["nodes"] | {"task_key": 1}},
])
def test_export_writes_nothing_when_a_field_is_not_allowed(tmp_path: Path, body: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="version 1"):
        export(tmp_path / "out", {"success": (200, SUCCESS), "held": (200, body)})
    with pytest.raises(ValueError, match="version 1"):
        export(tmp_path / "out", {"success": (403, SUCCESS)})
    assert not (tmp_path / "out").exists()


# 기준 테스트


def test_status_projection(
    world: World, access: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,  # noqa: F811
) -> None:
    world.owner = OWNER
    monkeypatch.setattr(app_module, "JiraClient", lambda **_: world.jira.client)
    app = create_app(_base_settings(
        **ON, knowgate_storage_backend="postgres", knowgate_database_url=world.dsn, knowgate_status_page_enabled=True,
        knowgate_task_hub_enabled=True, knowgate_jira_default_project=world.project, knowgate_jira_base_url="https://jira.invalid",
        knowgate_jira_email="fixture", knowgate_jira_api_token="fixture",
    ), status_verifier=access.verifier())
    cycle, client = app.state.execution_cycle_runner, TestClient(app)
    world.repos.append(cycle.repo)
    process, answers = Process(cycle.repo, cycle.hub, cycle.runner, cycle), {}

    def read(case: str) -> Any:
        reply = client.get(PATH, headers=access.headers())
        assert "no-store" in reply.headers["cache-control"]
        for text in (SECRET, world.project, world.tenant, OWNER.user_id, HEAD, "org/app", "agent:"):
            assert text not in reply.text
        answers[case] = reply.status_code, reply.json()
        return answers[case]

    # 끝난 작업 하나
    assert process.run(world.task(process)).status is COMPLETED
    assert read("success") == (200, SUCCESS)

    # 응답을 잃은 외부 작업, 결정 대기와 그 뒤 단계, 범위를 벗어나 멈춘 작업
    lost = world.task(process, (step("n1", "private_push"), {
        "target": "org/app@wip", "payload": {"token": SECRET}, "call": External(TimeoutError(SECRET)),
    }), effects={"n1": ("private_remote",)})
    assert process.run(lost).status is HELD
    assert client.get(PATH, headers=access.headers()).json()["nodes"] == SUCCESS["nodes"] | {"running": 1}
    world.expire(lost.key)
    asked = world.task(process, (step("n1", "deploy"), DEPLOY | {"call": External()}), step("n2", "file_edit", depends_on=("n1",)))
    asked.approve = None
    assert process.run(asked).status is WAITING
    strayed = world.task(process)
    strayed.steps["n1"].result = replace(strayed.steps["n1"].result, changed_paths=("deploy/prod.yml",))
    assert process.run(strayed).status is STOPPED
    assert read("held") == (200, HOLDING)

    # 다른 테넌트는 보이지 않고, 로그인 없이는 숫자도 없다
    other = World(world.dsn)
    world.repos.append((elsewhere := other.process()).repo)
    assert elsewhere.run(other.task(elsewhere)).status is COMPLETED
    before = world.ledger()
    for headers in ({}, {"Authorization": "Bearer tok"}, access.headers("other@example.com")):
        assert client.get(PATH, headers=headers).status_code in (401, 403)
    assert client.get(PATH + "?tenant=" + other.tenant, headers=access.headers()).status_code == 400
    assert client.get(PATH, headers=access.headers()).json() == HOLDING and world.ledger() == before

    # 원장을 읽을 수 없으면 숫자를 0으로 꾸미지 않는다
    cycle.repo.close()
    assert read("degraded") == (503, {"detail": "Execution status temporarily unavailable"})

    export(tmp_path, answers)
    assert sorted(path.name for path in tmp_path.iterdir()) == ["degraded.json", "held.json", "success.json"]
    written = {path.stem: json.loads(path.read_text(encoding="utf-8")) for path in tmp_path.iterdir()}
    for case, dto in {"success": SUCCESS, "held": HOLDING, "degraded": None}.items():
        code = {"http_status": 200, "code": "counts"} if dto else {"http_status": 503, "code": "unavailable"}
        assert written[case] == {"format": FORMAT, **candidate(), "case": case, **code, "dto": dto}
    if directory := os.getenv(DTO_DIR):
        export(Path(directory), answers)


def test_inbox_boundary(
    world: World, inbox: SimpleNamespace, access: SimpleNamespace, status_app: Callable[..., FastAPI],  # noqa: F811
) -> None:
    """상태 화면과 승인함을 한 앱에 두고, 한쪽의 신원이나 결정이 다른 쪽을 열지 못하는지 본다."""
    world.owner = world.owner.model_copy(update={"tenant_id": inbox.ledger.tenant})
    process, deploy = world.process(), External()
    task = world.task(process, (step("n1", "deploy"), DEPLOY | {"call": deploy}), effects={"n1": ("production_change",)})
    task.approve, record = None, inbox.request()
    assert process.run(task).status is WAITING
    card = [{"task_key": task.key, "node_id": "n1", "kind": "awaiting_decision"}]

    port = process.cycle.port
    owner = inbox.client(port)
    status = status_app(port, knowgate_default_tenant=world.tenant)
    owner.app.router.routes.append(next(route for route in status.routes if getattr(route, "path", "") == PATH))
    viewer = TestClient(owner.app, base_url=ORIGIN, headers={"Origin": ORIGIN, "X-KnowGate-Browser": "1"})
    view, viewer_login = inbox.view(owner), access.headers()

    # 본인 확인으로 연 화면만 카드를 본다
    for refused in (
        listing(owner, None), listing(owner, "wrong"), listing(owner, view, Origin="https://other.example.org"),
        listing(viewer, view), listing(viewer, view, **viewer_login), listing(viewer, view, Authorization="Bearer tok"),
    ):
        assert (refused.status_code, refused.json()) == (403, {"ok": False})
    shown = listing(owner, view)
    assert shown.json()["execution_waits"] == card and [item["id"] for item in shown.json()["items"]] == [str(record.id)]
    assert SECRET not in shown.text and "no-store" in shown.headers["cache-control"]

    # 승인함 로그인으로 상태를 볼 수 없고, 상태 로그인으로는 숫자만 본다
    assert owner.get(PATH).status_code == 401
    seen = viewer.get(PATH, headers=viewer_login)
    assert seen.json() == counts(blocked=1) and task.key not in seen.text

    # 자격 증명 승인은 작업을 허락하지 않는다
    before = world.ledger()
    for name in (task.key, "n1", f"{task.key}/n1"):
        assert owner.post("/inbox/action", json={"action": {"kind": "approved_once", "id": name}}).status_code == 403
    assert inbox.signed(owner, {"kind": "approved_once", "id": str(record.id)}).status_code == 200
    after = listing(owner, view).json()
    assert (after["items"], after["execution_waits"]) == ([], card) and world.ledger() == before
    assert process.run(task).status is WAITING
    task.approve = answer(source="credential_approval")  # 허용된 출처가 아니다
    assert process.run(task).status is HELD
    assert deploy.sent == task.steps["n1"].grants == world.rows("decisions") == [] and listing(owner, view).json()["execution_waits"] == card

    # 작업에 대한 사용자의 답만 실행을 연다. 그러면 카드도 사라진다
    task.approve = answer()
    assert process.run(task).status is COMPLETED and len(deploy.sent) == len(world.rows("decisions")) == 1
    assert listing(owner, view).json()["execution_waits"] == []
    assert owner.post("/inbox/action", json={"action": {"kind": "logout"}}).status_code == 200
    assert listing(owner, view).status_code == 403
