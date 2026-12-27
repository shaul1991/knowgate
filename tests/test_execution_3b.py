"""드리프트 판정(tasks/drift.py)과 문서 메타데이터 갱신(adapters/storage/drift_refresh.py)의 계약.

판정은 시계도 DB도 읽지 않는 순수 함수다. 갱신은 비특권 앱 롤로 접속한 PostgreSQL에서 확인하며, 거부된 호출은
문서 행과 청크를 한 바이트도 바꾸지 않아야 한다. PostgreSQL 준비 규칙은 tests/cycle_pg.py에 있다.
"""

from __future__ import annotations

import os
import unicodedata
from collections.abc import Callable, Iterator
from dataclasses import FrozenInstanceError, dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import hub_pg
import pytest
from cycle_pg import apply_migrations, cycle_dsn  # noqa: F401 - cycle_dsn은 fixture다
from psycopg.types.json import Jsonb
from test_execution_1d import behind_lock, expire, race, session

from knowgate.adapters.storage import drift_refresh
from knowgate.adapters.storage.drift_refresh import (
    RefreshOutcome,
    RefreshResult,
    read_snapshot,
    refresh_drift,
)
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain.models import (
    DocumentStatus,
    DriftStatus,
    GitSyncSignal,
    KnowledgeTier,
)
from knowgate.tasks.cycle_types import ClaimRef, DriftOutcome, RunRef
from knowgate.tasks.drift import (
    Ancestry,
    DriftDecision,
    DriftObservation,
    DriftSnapshot,
    PathChange,
    RangeStatus,
    assess_drift,
    reassess,
)
from knowgate.tasks.execution_store import PostgresExecutionStore, StaleLease

BASE, HEAD, OLD, NEWER = "a" * 40, "b" * 40, "c" * 40, "e" * 40
D1, D2, D3 = "1" * 64, "2" * 64, "3" * 64
NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
LEASE, DOC = UUID(int=1), UUID(int=2)
REPO, PATH = "org/app", "src/pay/refund.py"
RUN = RunRef("tenant", "EXE-1", "n1", REPO, 1, LEASE, BASE, HEAD, D1, D2)
SNAPSHOT = DriftSnapshot(
    "tenant", "eng", DOC, KnowledgeTier.COMPANY, DocumentStatus.ACTIVE, "v1", NOW - timedelta(days=1), REPO,
    ("src/pay/**",), OLD, OLD, DriftStatus.SYNCED, NOW,
)
OBSERVED = DriftObservation(
    "tenant", "eng", True, True, REPO, "main", BASE, HEAD, HEAD, RangeStatus.EXACT, (0,), 1, (PathChange(PATH),), OLD,
    Ancestry.DESCENDANT, NOW - timedelta(seconds=5),
)
REFRESHABLE, REVIEW, STALE = DriftOutcome.REFRESHABLE, DriftOutcome.REVIEW, DriftOutcome.STALE_INPUT
FRESH, NO_MATCH = DriftOutcome.FRESH, DriftOutcome.NO_MATCH


def signal(seen: DriftObservation = OBSERVED, **changes: Any) -> GitSyncSignal:
    """관측과 똑같은 말을 하는 git-sync 신호. 이름 변경은 양쪽 경로를 모두 싣는다."""
    paths = [side for change in seen.changes for side in (change.old_path, change.path) if side]
    return GitSyncSignal(**{"repo": seen.repo, "commit_sha": seen.head_sha, "branch": seen.branch, "changed_paths": paths} | changes)


def judged(seen: dict[str, Any] | None = None, doc: dict[str, Any] | None = None, **said: Any) -> tuple[DriftOutcome, str]:
    observation = replace(OBSERVED, **seen or {})
    decision = assess_drift(RUN, signal(observation, **said), observation, replace(SNAPSHOT, **doc or {}))
    return decision.outcome, decision.reason


def touching(*paths: str, linked: tuple[str, ...]) -> DriftOutcome:
    return judged({"changes": tuple(map(PathChange, paths))}, {"linked_paths": linked})[0]


# 판정


def test_a_linked_change_is_refreshable_and_keeps_its_terms() -> None:
    decision = assess_drift(RUN, signal(), OBSERVED, SNAPSHOT)
    assert decision == DriftDecision(REFRESHABLE, "linked_paths_changed", RUN, OBSERVED, SNAPSHOT)
    with pytest.raises(FrozenInstanceError):
        decision.outcome = FRESH  # type: ignore[misc]
    assert judged(is_hotfix=True, pr_title="hotfix")[0] is REFRESHABLE  # 핫픽스라고 검사를 건너뛰지 않는다
    assert judged(doc={"tier": KnowledgeTier.GROUP})[0] is REFRESHABLE
    assert judged(doc={"drift_status": DriftStatus.STALE_SUSPECTED})[0] is REFRESHABLE  # 더 오래된 경고는 앞으로 옮긴다
    recorded = {"latest_code_sha": HEAD, "drift_status": DriftStatus.STALE_SUSPECTED}
    assert judged({"previous_sha": HEAD}, recorded) == (REFRESHABLE, "already_recorded")


def test_verified_documents_and_outstanding_warnings() -> None:
    at_head = {"verified_commit_sha": HEAD}
    assert judged(doc=at_head | {"latest_code_sha": HEAD}) == (FRESH, "verified_at_head")
    assert judged(doc=at_head | {"latest_code_sha": None}) == (FRESH, "verified_at_head")
    for other in ({"latest_code_sha": NEWER}, {"latest_code_sha": NEWER, "drift_status": DriftStatus.STALE_SUSPECTED},
                  {"latest_code_sha": HEAD, "drift_status": DriftStatus.STALE_SUSPECTED}):
        assert judged(doc=at_head | other) == (REVIEW, "newer_warning")


@pytest.mark.parametrize("doc", [
    {"tier": KnowledgeTier.PERSONAL}, {"status": DocumentStatus.ARCHIVED}, {"status": DocumentStatus.DEPRECATED},
    {"linked_repo": None}, {"linked_repo": "org/other"}, {"linked_repo": "Org/App"}, {"linked_paths": ()},
    {"linked_paths": ("src/other/**",)},
])
def test_documents_the_change_does_not_concern(doc: dict[str, Any]) -> None:
    assert judged(doc=doc)[0] is NO_MATCH


def test_protected_rows_go_to_a_person_only_when_touched() -> None:
    for doc, reason in (({"latest_code_sha": "github-pending:abc"}, "github_pending"),
                        ({"drift_status": DriftStatus.NEEDS_REVIEW}, "manually_protected"),
                        ({"drift_status": DriftStatus.NEEDS_REVIEW, "verified_commit_sha": HEAD}, "manually_protected")):
        assert judged(doc=doc) == (REVIEW, reason)
        assert judged(doc=doc | {"linked_paths": ("docs/**",)})[0] is NO_MATCH
    for bad in (OLD[:12], OLD.upper(), "0" * 40, "", "main"):
        assert judged({"previous_sha": bad}, {"latest_code_sha": bad})[0] is REVIEW, bad
        assert judged(doc={"verified_commit_sha": bad}) == (REVIEW, "document_commit_unusable")


def test_the_commit_order_comes_from_ancestry_not_from_the_sha_text() -> None:
    assert judged({"ancestry": Ancestry.UNKNOWN}) == (STALE, "ancestry_unknown")
    assert judged({"ancestry": Ancestry.DIVERGED}) == (REVIEW, "history_diverged")
    assert judged({"ancestry": Ancestry.DIVERGED}, {"linked_paths": ("docs/**",)})[0] is REVIEW
    for earlier in ("0" * 39 + "1", "f" * 40, "f" * 64):  # 사전 순서로 앞이든 뒤든 같다
        assert judged({"previous_sha": earlier}, {"latest_code_sha": earlier})[0] is REFRESHABLE
    assert judged(doc={"latest_code_sha": NEWER}) == (STALE, "previous_commit_changed")
    assert judged({"previous_sha": None}) == (STALE, "previous_commit_changed")
    assert judged(doc={"latest_code_sha": None})[0] is REFRESHABLE  # 검증 SHA가 직전 커밋이다
    nothing = {"latest_code_sha": None, "verified_commit_sha": None}
    assert judged({"previous_sha": None}, nothing)[0] is REFRESHABLE
    assert judged(doc=nothing) == (STALE, "previous_commit_changed")


@pytest.mark.parametrize(("seen", "reason"), [
    ({"tenant_id": "other"}, "other_tenant"), ({"workspace_id": "other"}, "other_workspace"),
    ({"authorized": False}, "not_authorized"), ({"rule_enabled": False}, "rule_disabled"),
    ({"repo": "org/other"}, "other_repository"), ({"branch": " "}, "other_repository"),
    ({"base_sha": OLD}, "other_range"), ({"head_sha": OLD}, "other_range"), ({"head_sha": HEAD[:12]}, "other_range"),
    ({"remote_head_sha": NEWER}, "head_moved"), ({"remote_head_sha": ""}, "head_moved"),
    ({"range_status": RangeStatus.UNKNOWN}, "range_unknown"),
    ({"chunks": ()}, "range_incomplete"), ({"chunks": (0,), "chunk_total": 2}, "range_incomplete"),
    ({"chunks": (1, 0), "chunk_total": 2}, "range_incomplete"), ({"chunks": (0, 0), "chunk_total": 2}, "range_incomplete"),
    ({"chunks": (), "chunk_total": 0}, "range_incomplete"), ({"chunks": (0,), "chunk_total": -1}, "range_incomplete"),
])
def test_observations_that_prove_nothing(seen: dict[str, Any], reason: str) -> None:
    assert judged(seen) == (STALE, reason)
    assert judged(seen, {"verified_commit_sha": HEAD, "latest_code_sha": HEAD}) == (STALE, reason)  # fresh로도 보지 않는다


def test_the_signal_must_agree_with_the_observation() -> None:
    for said, reason in (({"repo": "org/other"}, "signal_repository"), ({"branch": "dev"}, "signal_repository"),
                         ({"commit_sha": HEAD[:12]}, "signal_commit"), ({"commit_sha": BASE}, "signal_commit"),
                         ({"changed_paths": []}, "signal_paths"), ({"changed_paths": [PATH, "more.py"]}, "signal_paths"),
                         ({"changed_paths": ["src/pay//refund.py"]}, "ambiguous_path")):
        assert judged(**said) == (STALE, reason)
    two = {"chunks": (0, 1), "chunk_total": 2, "changes": (PathChange("README.md"), PathChange(PATH))}
    assert judged(two)[0] is REFRESHABLE
    assert judged(two, changed_paths=["README.md"]) == (STALE, "signal_paths")  # 앞 조각만 왔다
    assert judged({"chunks": (), "chunk_total": 0, "changes": ()})[0] is NO_MATCH  # 바뀐 파일이 없는 범위


def test_the_observation_is_good_for_300_seconds() -> None:
    tick = timedelta(microseconds=1)
    for age, expected in ((timedelta(0), REFRESHABLE), (timedelta(seconds=300), REFRESHABLE),
                          (timedelta(seconds=300) + tick, STALE), (-tick, STALE)):
        assert judged({"observed_at": NOW - age})[0] is expected, age
    assert judged({"observed_at": NOW + tick})[1] == "observed_in_future"
    decision = assess_drift(RUN, signal(), OBSERVED, SNAPSHOT)
    late = reassess(decision, NOW + timedelta(seconds=296))
    assert (late.outcome, late.reason) == (STALE, "observation_expired")
    assert reassess(late, NOW).outcome is REFRESHABLE  # 저장된 결론이 아니라 근거로 다시 판정한다


def test_both_sides_of_renames_and_deletes_count() -> None:
    assert judged({"changes": (PathChange("lib/refund.py", old_path=PATH),)})[0] is REFRESHABLE
    assert judged({"changes": (PathChange(PATH, old_path="lib/refund.py"),)})[0] is REFRESHABLE
    renamed = {"changes": (PathChange("lib/refund.py", old_path=PATH),)}
    assert judged(renamed, changed_paths=["lib/refund.py"]) == (STALE, "signal_paths")  # 옛 이름이 빠진 신호


def test_paths_keep_their_dots_and_glob_meaning() -> None:
    for path, pattern, expected in (
        (".github/ci.yml", ".github/**", REFRESHABLE), (".github/ci.yml", "github/**", NO_MATCH),
        ("github/ci.yml", ".github/**", NO_MATCH), (".env", "env", NO_MATCH), (".env", ".env", REFRESHABLE),
        (PATH, "./src/pay/**", REFRESHABLE), (PATH, "/src/pay/**", REFRESHABLE), (PATH, "*.py", REFRESHABLE),
        ("a.py", "**", REFRESHABLE), ("src/payment.py", "src/pay/**", NO_MATCH), ("SRC/pay/a.py", "src/pay/**", NO_MATCH),
        (unicodedata.normalize("NFD", "문서.md"), unicodedata.normalize("NFC", "문서.md"), REFRESHABLE),
        (unicodedata.normalize("NFC", "문서.md"), unicodedata.normalize("NFD", "문서.md"), REFRESHABLE),
    ):
        assert touching(path, linked=(pattern,)) is expected, (path, pattern)


@pytest.mark.parametrize("bad", [
    "", "/etc/passwd", "../up.py", "src/../a.py", "./a.py", "a//b.py", "a/", "back\\slash.md", "tab\there.md",
    "new\nline.md", "lost\ufffd.md", "\ud800.md", "a*.py", "C:/a.py", " a.py", ".git/config",
])
def test_ambiguous_paths_stop_the_refresh(bad: str) -> None:
    assert touching(PATH, bad, linked=("src/pay/**",)) is STALE
    if "*" not in bad and bad not in ("/etc/passwd", "./a.py", "a/"):  # 연결 경로에서는 와일드카드와 루트 표시를 쓸 수 있다
        assert judged(doc={"linked_paths": ("src/pay/**", bad)}) == (REVIEW, "linked_path_unusable")


def test_two_spellings_of_one_name_are_ambiguous() -> None:
    names = [unicodedata.normalize(form, "src/pay/한글.md") for form in ("NFC", "NFD")]
    assert touching(*names, linked=("src/pay/**",)) is STALE
    assert touching(names[0], names[0], linked=("src/pay/**",)) is REFRESHABLE


def test_inputs_have_exact_types() -> None:
    text = type("Text", (str,), {"__eq__": lambda *_: True, "__hash__": str.__hash__})("x")
    for ref, name, bad in (
        (OBSERVED, "authorized", 1), (OBSERVED, "rule_enabled", "true"), (OBSERVED, "repo", text), (OBSERVED, "range_status", "exact"),
        (OBSERVED, "chunks", [0]), (OBSERVED, "chunks", (False,)), (OBSERVED, "changes", (PATH,)), (OBSERVED, "ancestry", None),
        (OBSERVED, "observed_at", "now"), (OBSERVED, "previous_sha", text), (SNAPSHOT, "tier", "company"),
        (SNAPSHOT, "linked_paths", [PATH]), (SNAPSHOT, "document_id", str(DOC)), (SNAPSHOT, "latest_code_sha", text),
        (PathChange(PATH), "old_path", 1),
    ):
        with pytest.raises(TypeError, match=name):
            replace(ref, **{name: bad})
    for ref, name in ((OBSERVED, "observed_at"), (SNAPSHOT, "read_at"), (SNAPSHOT, "updated_at")):
        with pytest.raises(ValueError, match="time zone"):
            replace(ref, **{name: datetime(2026, 1, 2)})  # noqa: DTZ001
    for args in ((None, signal(), OBSERVED, SNAPSHOT), (RUN, {}, OBSERVED, SNAPSHOT), (RUN, signal(), None, SNAPSHOT),
                 (RUN, signal(), OBSERVED, None)):
        with pytest.raises(TypeError, match="assess_drift"):
            assess_drift(*args)  # type: ignore[arg-type]


# 갱신


@dataclass
class LedgerGuard:
    """실행 원장으로 답하는 테스트용 가드. 노드를 잠그고 lease·시도·체크포인트·정책을, dispatch에는 새 증거까지 본다."""

    store: PostgresExecutionStore
    policy: str = D2
    seen: list[str] = field(default_factory=list)
    hook: Callable[[Any, int], None] | None = None

    def check(self, cur: Any, claim: ClaimRef, run: RunRef | None, *, operation: str) -> None:
        self.seen.append(operation)
        assert run is not None and claim.tenant_id == run.tenant_id
        node = self.store._held(cur, run.tenant_id, run.task_key, run.node_id, run.lease_id)
        if (node["repo"], node["attempt"], node["head_sha"], self.policy) != (run.repo, run.attempt, run.head_sha, run.policy_digest):
            raise StaleLease("The run is not at the node's current checkpoint or policy.")
        if operation == "dispatch" and cur.execute(
            """SELECT 1 FROM public.task_execution_evidence WHERE tenant_id = %s AND task_key = %s AND node_id = %s
               AND lease_id = %s AND base_sha = %s AND head_sha = %s AND policy_digest = %s AND result = 'pass'""",
            (run.tenant_id, run.task_key, run.node_id, run.lease_id, run.base_sha, run.head_sha, run.policy_digest),
        ).fetchone() is None:
            raise StaleLease("No passing evidence covers this commit and policy.")
        if self.hook:
            self.hook(cur, len(self.seen))


@dataclass
class World:
    dsn: str
    repo: PostgresKnowledgeRepository
    ledger: PostgresExecutionStore
    guard: LedgerGuard
    tenant: str
    claim: ClaimRef
    run: RunRef

    def sql(self, statement: str, *args: Any) -> list[dict[str, Any]]:
        with session(self.dsn, self.tenant) as conn:
            conn.execute("SELECT set_config('app.admin_sync', 'on', false)")  # 청크를 모두 읽는다
            cur = conn.execute(statement, args)
            return cur.fetchall() if cur.description else []

    def document(self, **changes: Any) -> UUID:
        row = {
            "id": uuid4(), "tenant_id": self.tenant, "workspace_id": "eng", "title": "Refunds", "tier": "company",
            "owner_id": "owner", "allowed_roles": ["dev"], "scope_labels": Jsonb({"env": "prod"}), "source_filename": "refund.md",
            "linked_repo": REPO, "linked_paths": ["src/pay/**"], "verified_commit_sha": OLD, "latest_code_sha": OLD,
            "drift_pr_url": "https://example.test/pull/1", "drift_summary": "사람이 쓴 메모",
        } | changes
        self.sql(f"INSERT INTO documents ({', '.join(row)}) VALUES ({', '.join(['%s'] * len(row))})", *row.values())
        for index in range(2):
            self.sql(
                """INSERT INTO document_chunks (document_id, tenant_id, workspace_id, chunk_index, section_path, raw_text,
                       contextual_text, embedding, tier, owner_id, doc_status)
                   VALUES (%s, %s, %s, %s, 's', 'text', 'text', array_fill(0.5, ARRAY[768])::vector, %s, 'owner', 'active')""",
                row["id"], row["tenant_id"], row["workspace_id"], index, row["tier"],
            )
        return row["id"]

    def rows(self) -> tuple[list[Any], list[Any]]:
        """이 데이터베이스의 모든 문서와 이 테넌트의 청크. 거부된 호출 앞뒤로 같아야 한다."""
        return (self.sql("SELECT to_jsonb(d) AS d, xmin::text FROM documents d ORDER BY id"),
                self.sql("SELECT to_jsonb(c) AS c, xmin::text FROM document_chunks c WHERE tenant_id = %s ORDER BY id", self.tenant))

    def observe(self, doc: DriftSnapshot, *, age: float = 1, **changes: Any) -> DriftObservation:
        return replace(OBSERVED, **{
            "tenant_id": self.tenant, "workspace_id": doc.workspace_id, "previous_sha": doc.latest_code_sha or doc.verified_commit_sha,
            "head_sha": self.run.head_sha, "remote_head_sha": self.run.head_sha,
            "observed_at": doc.read_at - timedelta(seconds=age)} | changes)

    def decide(self, document_id: UUID, *, age: float = 1, **changes: Any) -> DriftDecision:
        doc = read_snapshot(self.repo, self.tenant, "eng", document_id)
        assert doc is not None
        observation = self.observe(doc, age=age, **changes)
        return assess_drift(self.run, signal(observation), observation, doc)

    def refresh(self, decision: DriftDecision, *, apply: bool = True) -> RefreshResult:
        return refresh_drift(self.repo, self.guard, self.claim, self.run, decision, apply=apply)

    def unchanged(self, decision: DriftDecision, outcome: RefreshOutcome, reason: str) -> None:
        before = self.rows()
        got = self.refresh(decision)
        assert (got.outcome, got.reason, got.updated_at) == (outcome, reason, None)
        assert self.rows() == before


@pytest.fixture(scope="module")
def repo(cycle_dsn: str) -> Iterator[PostgresKnowledgeRepository]:  # noqa: F811
    with PostgresKnowledgeRepository(cycle_dsn, pool_max_size=4) as opened:
        yield opened


@pytest.fixture
def world(cycle_dsn: str, repo: PostgresKnowledgeRepository) -> World:  # noqa: F811
    tenant, ledger = f"tenant-{uuid4().hex[:10]}", PostgresExecutionStore(repo)
    ledger.add_node(tenant, "EXE-1", "n1", repo=REPO, write_paths=["src/n1.py"])
    node = ledger.claim_node(tenant, "EXE-1", "n1", holder="implementer")
    ledger.checkpoint(tenant, "EXE-1", "n1", node["lease_id"], last_step="built", next_action="verify", head_sha=HEAD)
    return World(
        cycle_dsn, repo, ledger, LedgerGuard(ledger), tenant, ClaimRef(tenant, "EXE-1", "user", "device", "agent", uuid4()),
        replace(RUN, tenant_id=tenant, attempt=node["attempt"], lease_id=node["lease_id"]),
    )


def test_cycle_pg_3b(world: World) -> None:
    """미리보기는 아무것도 쓰지 않고, 적용은 정해진 세 열만 바꾸며, 같은 결정이 다시 와도 행은 그대로다."""
    target, other = world.document(), world.document(linked_paths=["docs/**"])
    before, decision = world.rows(), world.decide(target)
    assert decision.outcome is REFRESHABLE and world.decide(other).outcome is NO_MATCH

    preview = refresh_drift(world.repo, world.guard, world.claim, world.run, decision)
    assert preview == RefreshResult(RefreshOutcome.PREVIEW, "linked_paths_changed", target)
    assert world.rows() == before and world.guard.seen == []

    done = world.refresh(decision)
    assert done.outcome is RefreshOutcome.REFRESHED and world.guard.seen == ["refresh"] * 3  # 앞, 잠근 뒤, 쓴 뒤
    after = world.rows()
    was, now = ({row["d"]["id"]: row["d"] for row in rows[0]} for rows in (before, after))
    changed = {name: value for name, value in now[str(target)].items() if was[str(target)][name] != value}
    assert set(changed) == {"latest_code_sha", "drift_status", "updated_at"}
    assert (changed["latest_code_sha"], changed["drift_status"]) == (HEAD, "stale_suspected")
    assert datetime.fromisoformat(changed["updated_at"]) == done.updated_at > decision.expected.updated_at
    assert now[str(other)] == was[str(other)] and after[1] == before[1] and len(after[1]) == 4

    world.unchanged(decision, RefreshOutcome.DUPLICATE, "already_recorded")
    again = world.decide(target)  # 재시작한 세션이 새로 읽고 판정해도 같다
    assert again.reason == "already_recorded"
    world.unchanged(again, RefreshOutcome.DUPLICATE, "already_recorded")


def test_null_commits_compare_as_equal(world: World) -> None:
    for shas in ({"latest_code_sha": None}, {"verified_commit_sha": None}, {"latest_code_sha": None, "verified_commit_sha": None}):
        assert world.refresh(world.decide(world.document(**shas))).outcome is RefreshOutcome.REFRESHED
    decision = world.decide(target := world.document(verified_commit_sha=None))
    world.sql("UPDATE documents SET verified_commit_sha = %s WHERE id = %s", OLD, target)
    world.unchanged(decision, RefreshOutcome.CONFLICT, "document_changed")


def test_simultaneous_refreshers_write_once(world: World) -> None:
    for _ in range(5):
        decision = world.decide(world.document())
        got = race(*[lambda decision=decision: world.refresh(decision)] * 3)
        assert sorted(result.outcome for result in got) == ["duplicate", "duplicate", "refreshed"]
        (row,) = world.sql("SELECT updated_at FROM documents WHERE id = %s", decision.expected.document_id)
        assert [result.updated_at for result in got if result.updated_at] == [row["updated_at"]]


@pytest.mark.parametrize("change", [
    "doc_version = 'v2', updated_at = clock_timestamp()", "updated_at = clock_timestamp()", "doc_version = 'v2'",
    f"latest_code_sha = '{NEWER}', updated_at = clock_timestamp()", f"latest_code_sha = '{NEWER}'",
    f"verified_commit_sha = '{HEAD}', latest_code_sha = '{HEAD}', drift_status = 'synced', updated_at = now()",
    f"verified_commit_sha = '{HEAD}'", "latest_code_sha = 'github-pending:1'", "latest_code_sha = NULL",
    "status = 'archived'", "status = 'deprecated'", "tier = 'personal'", "tier = 'group'",
    "allowed_roles = '{admin}', scope_labels = '{}', updated_at = clock_timestamp()",
    "drift_status = 'needs_review'", "drift_status = 'stale_suspected'", "linked_repo = NULL", "linked_paths = '{docs/**}'",
    f"latest_code_sha = '{HEAD}', drift_status = 'stale_suspected', doc_version = 'v2'",
    "tenant_id = 'elsewhere'", "workspace_id = 'elsewhere'",
])
def test_a_newer_write_wins_during_the_lock_wait(world: World, change: str) -> None:
    decision = world.decide(target := world.document())
    (got,) = behind_lock(
        world.dsn, world.tenant, f"UPDATE documents SET {change} WHERE id = '{target}'", lambda: world.refresh(decision),
        hold=0.1, commit=True,
    )
    assert got.outcome is RefreshOutcome.CONFLICT and got.updated_at is None
    row, after = decision.expected, world.sql("SELECT * FROM documents WHERE id = %s", target)[0]
    kept = {"updated_at", "latest_code_sha", "drift_status"} - {part.split(" = ")[0].strip() for part in change.split(",")}
    assert all(after[name] == getattr(row, name) for name in kept)
    before = world.rows()
    assert world.refresh(decision, apply=False).outcome is RefreshOutcome.CONFLICT  # 미리보기도 같은 답을 한다
    world.unchanged(decision, RefreshOutcome.CONFLICT, got.reason)
    assert world.rows() == before


def test_manual_verification_and_deletion_win(world: World) -> None:
    decision = world.decide(target := world.document())
    world.repo.verify_document(target, HEAD)
    world.unchanged(decision, RefreshOutcome.CONFLICT, "document_changed")
    assert world.decide(target).outcome is FRESH
    decision = world.decide(target := world.document())
    world.sql("DELETE FROM documents WHERE id = %s", target)
    world.unchanged(decision, RefreshOutcome.CONFLICT, "document_missing")


def test_a_rolled_back_writer_does_not_block_the_refresh(world: World) -> None:
    decision = world.decide(target := world.document())
    (got,) = behind_lock(world.dsn, world.tenant, f"UPDATE documents SET status = 'archived' WHERE id = '{target}'",
                         lambda: world.refresh(decision), hold=0.1)
    assert got.outcome is RefreshOutcome.REFRESHED


def test_the_observation_can_expire_during_the_lock_wait(world: World) -> None:
    decision = world.decide(target := world.document(), age=299)
    assert decision.outcome is REFRESHABLE
    before = world.rows()
    lock = f"SELECT 1 FROM documents WHERE id = '{target}' FOR UPDATE"
    (got,) = behind_lock(world.dsn, world.tenant, lock, lambda: world.refresh(decision), hold=1.5)
    assert (got.outcome, got.reason) == (RefreshOutcome.REFUSED, "observation_expired") and world.rows() == before
    assert world.decide(target, age=301).reason == "observation_expired"
    assert world.decide(target, age=-60).reason == "observed_in_future"


def test_the_lease_can_expire_during_the_lock_wait(world: World) -> None:
    decision, before = world.decide(target := world.document()), world.rows()
    world.ledger.renew_lease(world.tenant, "EXE-1", "n1", world.run.lease_id, lease_seconds=1)
    lock = f"SELECT 1 FROM documents WHERE id = '{target}' FOR UPDATE"
    (got,) = behind_lock(world.dsn, world.tenant, lock, lambda: world.refresh(decision), hold=1.5)
    assert isinstance(got, StaleLease) and world.guard.seen == ["refresh"] * 2 and world.rows() == before
    with pytest.raises(StaleLease):
        world.refresh(decision)
    assert world.guard.seen == ["refresh"] * 3  # 문서를 잠그기도 전에 멈췄다


def test_the_update_itself_compares_and_checks_the_age(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    decision = world.decide(world.document())
    with monkeypatch.context() as patch:
        patch.setattr(drift_refresh, "MAX_OBSERVATION_AGE", timedelta(0))
        world.unchanged(decision, RefreshOutcome.CONFLICT, "nothing_updated")
    for name, value in (("doc_version", "v9"), ("updated_at", NOW), ("tier", KnowledgeTier.GROUP), ("linked_repo", None),
                        ("linked_paths", ("src/**",)), ("latest_code_sha", None), ("verified_commit_sha", None),
                        ("drift_status", DriftStatus.STALE_SUSPECTED)):
        wrong = replace(decision.expected, **{name: value})
        with monkeypatch.context() as patch:  # 앞의 비교가 놓쳤더라도 UPDATE의 조건이 막는다
            patch.setattr(drift_refresh, "_read", lambda cur, wrong=wrong, **_: replace(wrong, read_at=decision.expected.read_at))
            patch.setattr(drift_refresh, "reassess", lambda _, __, wrong=wrong: replace(decision, expected=wrong))
            world.unchanged(replace(decision, expected=wrong), RefreshOutcome.CONFLICT, "nothing_updated")
    assert world.refresh(decision).outcome is RefreshOutcome.REFRESHED


def test_a_refusal_rolls_back_the_whole_transaction(world: World) -> None:
    decision, untouched = world.decide(target := world.document()), world.document()

    def meddle(cur: Any, _: int) -> None:
        cur.execute("UPDATE documents SET title = 'changed' WHERE id = %s", (untouched,))

    def stop(cur: Any, calls: int) -> None:
        meddle(cur, calls)
        if calls % 2 == 0:
            raise StaleLease("stopped after the row lock")

    before, world.guard.hook = world.rows(), stop
    with pytest.raises(StaleLease, match="after the row lock"):
        world.refresh(decision)
    assert world.rows() == before
    world.sql("UPDATE documents SET doc_version = 'v2' WHERE id = %s", target)
    world.guard.hook = meddle
    world.unchanged(decision, RefreshOutcome.CONFLICT, "document_changed")


def test_tenants_and_workspaces_are_isolated(world: World) -> None:
    foreign, elsewhere = world.document(tenant_id="other-" + world.tenant), world.document(workspace_id="ops")
    mine = world.decide(world.document())
    for document_id in (foreign, elsewhere):
        assert read_snapshot(world.repo, world.tenant, "eng", document_id) is None
        forged = replace(mine, expected=replace(mine.expected, document_id=document_id))
        world.unchanged(forged, RefreshOutcome.CONFLICT, "document_missing")
    other = replace(mine, expected=replace(mine.expected, workspace_id="ops", document_id=elsewhere))
    world.unchanged(other, RefreshOutcome.REFUSED, "other_workspace")  # 관측한 워크스페이스만 바꿀 수 있다
    for tenant, workspace in (("", "eng"), ("  ", "eng"), (world.tenant, " ")):
        with pytest.raises(ValueError, match="is required"):
            read_snapshot(world.repo, tenant, workspace, foreign)


def test_decisions_that_do_not_allow_a_refresh(world: World) -> None:
    doc = world.document()
    before = world.rows()
    for doc_changes, reason in (({"tier": "personal"}, "out_of_reach"), ({"status": "archived"}, "out_of_reach"),
                                ({"latest_code_sha": "github-pending:1"}, "github_pending"),
                                ({"drift_status": "needs_review"}, "manually_protected"),
                                ({"verified_commit_sha": HEAD, "latest_code_sha": HEAD}, "verified_at_head")):
        decision = world.decide(world.document(**doc_changes))
        world.unchanged(decision, RefreshOutcome.REFUSED, reason)
        world.unchanged(replace(decision, outcome=REFRESHABLE), RefreshOutcome.REFUSED, reason)  # 결론만 고쳐도 통하지 않는다
    decision = world.decide(doc)
    for bad in ((None, world.claim, world.run, decision), (world.guard, None, world.run, decision),
                (world.guard, world.claim, None, decision), (world.guard, world.claim, world.run, None)):
        with pytest.raises(TypeError, match="refresh_drift"):
            refresh_drift(world.repo, *bad, apply=True)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="bool"):
        world.refresh(decision, apply=1)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="different tasks"):
        refresh_drift(world.repo, world.guard, replace(world.claim, task_key="EXE-2"), world.run, decision, apply=True)
    kept = {row["d"]["id"]: row for row in world.rows()[0]}
    assert all(kept[row["d"]["id"]] == row for row in before[0])


def test_stale_code_or_policy_needs_a_new_observation_and_new_evidence(world: World) -> None:
    def ready(observation: DriftObservation) -> bool:
        """사이클이 다음 노드를 내보내기 전에 하는 두 가지 확인."""
        doc = read_snapshot(world.repo, world.tenant, "eng", target)
        if assess_drift(world.run, signal(observation), observation, doc).outcome is STALE:
            return False
        try:
            with world.ledger._tx(world.tenant) as cur:
                world.guard.check(cur, world.claim, world.run, operation="dispatch")
        except StaleLease:
            return False
        return True

    def verify() -> None:
        run = world.run
        world.ledger.record_evidence(
            world.tenant, run.task_key, run.node_id, attempt=run.attempt, lease_id=run.lease_id, base_sha=run.base_sha,
            head_sha=run.head_sha, contract_digest=D3, policy_digest=run.policy_digest, verifier="verifier", run_id="run-1",
            source="trusted_ci", result="pass", artifact_digest=D3,
        )

    target = world.document()
    first = world.decide(target)
    assert not ready(first.observation)  # 관측은 맞지만 증거가 없다
    verify()
    assert ready(first.observation)
    assert not ready(replace(first.observation, remote_head_sha=NEWER))  # 원격이 앞서 나갔다

    old_run, before = world.run, world.rows()
    world.ledger.checkpoint(world.tenant, "EXE-1", "n1", old_run.lease_id, last_step="rebuilt", next_action="verify", head_sha=NEWER)
    with pytest.raises(StaleLease, match="checkpoint or policy"):
        world.refresh(first)
    world.run = replace(old_run, head_sha=NEWER)
    world.unchanged(first, RefreshOutcome.REFUSED, "decided_for_another_run")
    assert not ready(first.observation)
    second = world.decide(target)
    assert second.outcome is REFRESHABLE and not ready(second.observation)  # 새 관측만으로는 모자라다
    verify()
    assert ready(second.observation)

    world.guard.policy = D3
    with pytest.raises(StaleLease, match="checkpoint or policy"):
        world.refresh(second)
    world.run = replace(world.run, policy_digest=D3)
    world.unchanged(second, RefreshOutcome.REFUSED, "decided_for_another_run")
    assert not ready(second.observation)
    verify()
    assert world.rows() == before and ready(world.decide(target).observation)
    assert world.refresh(world.decide(target)).outcome is RefreshOutcome.REFRESHED

    expire(world.dsn, world.tenant, "n1")
    assert not ready(world.decide(target).observation)


def test_the_drift_rule_is_read_again_before_the_write(world: World) -> None:
    if admin_url := os.getenv(hub_pg.ADMIN_ENV):
        if not os.getenv(hub_pg.DSN_ENV):
            apply_migrations(admin_url, world.dsn, "017_operating_rules.sql")
    if world.sql("SELECT to_regclass('public.operating_rules') AS t")[0]["t"] is None:
        pytest.skip("this database has no operating_rules table")
    decision = world.decide(world.document())
    add = "INSERT INTO operating_rules (id, tenant_id, rule_key, title, enabled) VALUES (%s, %s, %s, 'drift', %s)"
    with session(world.dsn, "other-" + world.tenant) as conn:  # 다른 테넌트의 스위치는 상관없다
        conn.execute(add, (uuid4(), "other-" + world.tenant, drift_refresh.DRIFT_RULE, False))
    assert world.refresh(decision, apply=False).outcome is RefreshOutcome.PREVIEW
    world.sql(add, uuid4(), world.tenant, drift_refresh.DRIFT_RULE, False)
    world.unchanged(decision, RefreshOutcome.REFUSED, "rule_disabled")
    world.sql("UPDATE operating_rules SET enabled = true WHERE tenant_id = %s", world.tenant)
    assert world.refresh(decision).outcome is RefreshOutcome.REFRESHED
