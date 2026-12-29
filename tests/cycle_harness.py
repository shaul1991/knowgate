"""실행 사이클(tasks/cycle.py)을 실제 PostgreSQL 16 위에서 끝까지 돌리는 공용 하니스.

실제인 것은 비특권 앱 롤로 쓰는 원장과 문서, Task Hub, 러너, 가드다. 대역은 둘뿐이다. Jira는 HTTP 경계의 대역이고
(test_execution_3a.Jira), 독립 검증기는 JUnit 바이트를 실제로 만들어 그 해시를 매니페스트에 적는다(`Verifier`).
`World`는 데이터베이스와 Jira 하나, `World.process()`는 그 위의 한 프로세스다. 여러 번 부르면 재시작이나 다른
인스턴스가 된다. 연결 풀은 모두 1개라 연결을 겹쳐 빌리면 멈춘다. PostgreSQL 준비 규칙은 tests/cycle_pg.py에 있다.
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from datetime import timedelta
from typing import Any
from uuid import UUID, uuid4

import hub_pg
import pytest
from cycle_pg import apply_migrations, cycle_dsn  # noqa: F401 - cycle_dsn은 fixture다
from test_execution_1d import OTHER_SHA, SHA, session
from test_execution_2e import KEY, answer, step
from test_execution_3a import Jira
from test_execution_3b import OBSERVED, signal
from test_execution_3b import World as Documents
from test_execution_3e import RULE_MIGRATIONS

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain.models import Principal
from knowgate.tasks import PostgresTaskStateStore, TaskHubService
from knowgate.tasks.cycle import (
    CycleInputs,
    CycleResult,
    ExecutionCycle,
    LocalEvidence,
    NodeInput,
    WorkResult,
)
from knowgate.tasks.cycle_types import ClaimRef
from knowgate.tasks.drift import DriftSnapshot
from knowgate.tasks.evidence import EvidenceBinding
from knowgate.tasks.execution_store import PostgresExecutionStore
from knowgate.tasks.models import ClaimTaskInput, CompleteTaskInput
from knowgate.tasks.plan import ExecutionPlan, PlanNode
from knowgate.tasks.runner import ExecutionRunner, PlanBinding

BASE, HEAD, REPO = OTHER_SHA, SHA, "org/app"


class Verifier:
    """구현자와 분리된 로컬 검증기. `failures`는 앞으로 나올 보고서들의 실패 수이고 다 쓰면 통과한다."""

    name = "local:sandbox-1"

    def __init__(self, *failures: int) -> None:
        self.failures, self.seen = list(failures), []
        self.change: Callable[[LocalEvidence], LocalEvidence] = lambda found: found

    def __call__(self, bound: EvidenceBinding) -> LocalEvidence:
        self.seen.append(bound)
        failed = self.failures.pop(0) if self.failures else 0
        case = "<testcase name='contract'><failure/></testcase>" if failed else "<testcase name='contract'/>"
        report = f'<testsuite tests="1" failures="{failed}" errors="0" skipped="0">{case}</testsuite>'.encode()
        manifest = {
            "format": "knowgate.local-verification.v1", "isolated": True, "repo": bound.repo, "base_sha": bound.base_sha,
            "head_sha": bound.head_sha, "check_name": "independent_verification", "run_id": f"local-run-{uuid4().hex}",
            "verifier": self.name, "artifact_digest": "sha256:" + hashlib.sha256(report).hexdigest(),
        }
        return self.change(LocalEvidence(manifest, report, self.name))


class Step:
    """노드 하나를 맡은 실행기. `acts`는 시도마다 하나씩 쓰는 일이다. 예외면 던지고, 함수면 부르고, None이면 그냥 끝낸다."""

    def __init__(self, node_id: str, *acts: Any, **result: Any) -> None:
        self.acts, self.grants = list(acts), []
        self.result = WorkResult(**{"head_sha": HEAD, "changed_paths": (f"src/{node_id}.py",), "added_lines": 3, "deleted_lines": 1} | result)

    def __call__(self, grant: Any) -> WorkResult:
        self.grants.append(grant)
        act = self.acts.pop(0) if self.acts else None
        if isinstance(act, BaseException):
            raise act
        return (act(grant) if act is not None else None) or self.result


class External:
    """외부 시스템. 요청을 적은 뒤에 `acts`를 쓰므로, 예외는 반영되고 나서 응답이 사라진 경우다."""

    def __init__(self, *acts: Any) -> None:
        self.acts, self.sent = list(acts), []

    def __call__(self, intent: Mapping[str, Any]) -> dict[str, Any]:
        self.sent.append(dict(intent))
        if self.acts and (act := self.acts.pop(0)) is not None:
            raise act
        return {"id": f"external-{len(self.sent)}"}


@dataclass
class Task:
    """선점한 티켓과 그 계획, 그리고 run_once에 줄 입력."""

    owner: Principal
    claim: ClaimRef
    plan: PlanBinding
    steps: dict[str, Step]
    nodes: dict[str, NodeInput]
    verifier: Verifier = field(default_factory=Verifier)
    asked: list[Any] = field(default_factory=list)
    approve: Any = field(default_factory=answer)  # 사용자의 답. None이면 아직 답하지 않았다
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def key(self) -> str:
        return self.claim.task_key

    @property
    def completion(self) -> CompleteTaskInput:
        return CompleteTaskInput(
            task_key=self.key, device=self.claim.device, agent=self.claim.agent, lease_id=self.claim.hub_lease_id, summary="Done",
        )

    def inputs(self, **changes: Any) -> CycleInputs:
        def ask(request: Any) -> Any:
            self.asked.append(request)
            return self.approve

        return CycleInputs(**{
            "completion": self.completion, "base_sha": BASE, "holder": "agent:implementer", "nodes": self.nodes,
            "verify": self.verifier, "answer": ask, "decision_ttl": timedelta(minutes=5),
        } | self.extra | changes)


@dataclass
class Process:
    """한 프로세스가 가진 것. 데이터베이스와 Jira 말고는 다른 프로세스와 아무것도 나누지 않는다."""

    repo: PostgresKnowledgeRepository
    hub: TaskHubService
    runner: ExecutionRunner
    cycle: ExecutionCycle | None

    def run(self, task: Task, **changes: Any) -> CycleResult:
        return self.cycle.run_once(task.owner, task.claim, task.plan, task.inputs(**changes))


class World:
    def __init__(self, dsn: str) -> None:
        self.dsn, self.jira, self.repos = dsn, Jira(), []
        self.owner = Principal(user_id="user", roles=[], tenant_id=f"t-{uuid4().hex[:12]}", workspace_id="main")
        self.project = "EXE" + uuid4().hex[:7].upper()

    @property
    def tenant(self) -> str:
        return self.owner.tenant_id

    def open(self) -> PostgresKnowledgeRepository:
        self.repos.append(PostgresKnowledgeRepository(self.dsn, pool_max_size=1, pool_timeout=5))
        return self.repos[-1]

    def process(self, *, cycle: bool = True, **options: Any) -> Process:
        repo = self.open()
        hub = TaskHubService(self.jira.client, PostgresTaskStateStore(repo), default_project=self.project)
        runner = ExecutionRunner(PostgresExecutionStore(repo), mode="enforce", signing_key=KEY)
        runner.attach(hub)
        made = ExecutionCycle(runner, hub, repo, tenant_id=self.tenant, projects=[self.project], profile="personal", **options) if cycle else None
        return Process(repo, hub, runner, made)

    def task(self, process: Process, *nodes: PlanNode | tuple[PlanNode, dict[str, Any]], effects: Any = None, **extra: Any) -> Task:
        """새 티켓을 선점하고 계획을 세운다. 노드는 계획 노드이거나 (계획 노드, NodeInput에 더할 값)이다."""
        key = self.jira.client.create_issue(project_key=self.project, summary="Work").key
        self.jira.issues[key]["fields"]["labels"] = ["area:personal", "req:any"]
        held = {"device": "fixture", "agent": "codex", "lease_id": uuid4()}
        process.hub.claim_task(self.owner, ClaimTaskInput(task_key=key, **held))
        given = [node if isinstance(node, tuple) else (node, {}) for node in nodes or (step("n1", "file_edit"),)]
        steps = {node.node_id: Step(node.node_id) for node, _ in given}
        return Task(
            self.owner, ClaimRef(self.tenant, key, self.owner.user_id, held["device"], held["agent"], held["lease_id"]),
            PlanBinding(self.tenant, key, REPO, ExecutionPlan("plan-4", tuple(node for node, _ in given)), effects=effects or {}), steps,
            {node.node_id: NodeInput(**{"execute": steps[node.node_id]} | more) for node, more in given}, extra=extra,
        )

    def query(self, statement: str, *args: Any) -> list[dict[str, Any]]:
        with session(self.dsn, self.tenant) as conn:
            cur = conn.execute(statement, args)
            return cur.fetchall() if cur.description else []

    def rows(self, table: str, key: str = "") -> list[dict[str, Any]]:
        """원장의 한 표. `nodes`에서는 계획 자체의 행을 뺀다."""
        found = self.query(f"SELECT * FROM public.task_execution_{table} ORDER BY task_key, node_id")
        return [row for row in found if (table, row["node_id"]) != ("nodes", "@plan") and key in ("", row["task_key"])]

    def nodes(self, key: str = "") -> dict[str, tuple[str, int]]:
        return {row["node_id"]: (row["status"], row["attempt"]) for row in self.rows("nodes", key)}

    def ledger(self) -> tuple[Any, ...]:
        """아무것도 다시 쓰지 않는 호출의 앞뒤로 같아야 하는 것: 원장, 영수증, 선점, Jira."""
        tables = ("nodes", "evidence", "decisions", "effects", "faults", "jira_intents")
        order = {"task_hub_state": "tenant_id, task_key", "task_hub_create_requests": "tenant_id, user_id, request_id"}  # 기본 키 전체
        hub = [self.query(f"SELECT * FROM public.{name} ORDER BY {keys}") for name, keys in order.items()]
        return *(sorted(self.rows(table), key=repr) for table in tables), *hub, dict(self.jira.writes), {k: dict(v) for k, v in self.jira.issues.items()}

    def expire(self, key: str) -> None:
        """죽은 실행기의 lease가 시간이 지나 풀린 것."""
        self.query("UPDATE public.task_execution_nodes SET lease_expires_at = clock_timestamp() - interval '1 second'"
                   " WHERE task_key = %s AND status = 'running'", key)

    def document(self, **changes: Any) -> UUID:
        where = Documents(self.dsn, None, None, None, self.tenant, None, None)  # type: ignore[arg-type]
        return where.document(**{"linked_repo": REPO, "linked_paths": ["src/n1.py"]} | changes)

    def observe(self, run: Any, known: DriftSnapshot, *paths: str, **changes: Any) -> tuple[Any, Any]:
        """저장소를 실제로 본 관측과, 같은 말을 하는 신호. 아직 커밋이 없는 범위면 base와 head가 같다."""
        seen = replace(OBSERVED, **{
            "tenant_id": self.tenant, "workspace_id": known.workspace_id, "repo": run.repo, "base_sha": run.base_sha,
            "head_sha": run.head_sha, "remote_head_sha": run.head_sha, "previous_sha": known.latest_code_sha,
            "changes": tuple(replace(OBSERVED.changes[0], path=path) for path in paths or ("src/n1.py",)),
            "observed_at": known.read_at,
        } | changes)
        return signal(seen), seen


@pytest.fixture
def world(cycle_dsn: str) -> Iterator[World]:  # noqa: F811
    """회고 후보가 읽는 규칙 표까지 더한다. DSN을 직접 줄 때는 그 표들도 이미 있어야 한다."""
    if not os.getenv(hub_pg.DSN_ENV):
        apply_migrations(os.environ[hub_pg.ADMIN_ENV], cycle_dsn, *RULE_MIGRATIONS)
    made = World(cycle_dsn)
    yield made
    for repo in made.repos:
        repo.close()
