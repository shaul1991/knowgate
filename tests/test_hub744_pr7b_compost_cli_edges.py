"""HUB-744 PR 7B edge cases beyond the contract: what a second run pays for, how a run stops, which documents are never
sent, and what an owner may settle. PG16 tests need the live PG env. No test reaches the network."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from decimal import Decimal as D
from types import SimpleNamespace

import httpx
import pytest
from test_hub744_pr7b_compost_cli_contract import (
    CANARY_SECRET,
    DAY,
    NOW,
    OWNER,
    PREV_MONTH_NOW,
    _compost_settings,
    _ContextInMemoryRepo,
    _FakePaidJsonModel,
    _fresh_tenant,
    _gemini_ok_response,
    _invoke_cli,
    _make_memory_doc,
    _patch_gemini_transport,
    _seed_pg_completed_working_doc,
    _seed_unsettled_reservation,
    _SpyApplier,
    _SpyApprovalStore,
    pg_admin_url,  # noqa: F401
    pg_base,  # noqa: F401
)

from knowgate import cli as cli_mod
from knowgate.domain import budget as core
from knowgate.domain import metabolism as dom
from knowgate.improve import budget as improve_budget
from knowgate.improve import monthly_approval as monthly_approval_mod
from knowgate.metabolism import apply as apply_mod
from knowgate.metabolism import ledger as ledger_mod
from knowgate.metabolism import signals as signals_mod
from knowgate.metabolism.compost_runner import (
    APPROVAL_REVOKED,
    COST_UNKNOWN,
    CompostRunner,
)
from knowgate.metabolism.composter import SecondPassComposter
from knowgate.metabolism.ledger import (
    InMemoryMetabolismLedger,
    MetabolismMode,
    PostgresMetabolismLedger,
)
from knowgate.metabolism.model_bridge import ComposterModelBridge
from knowgate.metabolism.pruner import FirstPassPruner
from knowgate.metabolism.signals import InMemoryMetabolismSignalReader

PROPOSE = MetabolismMode.PROPOSE


class World:
    """One tenant with an active approval, in memory. Documents of different workspaces make different bundles."""

    def __init__(self, now: datetime = NOW, **modes: MetabolismMode) -> None:
        self.tenant, self.now, self.modes = _fresh_tenant("edge7b"), now, modes
        self.repo, self.ledger = _ContextInMemoryRepo(), InMemoryMetabolismLedger(mode=PROPOSE)
        self.applier = _SpyApplier(self.repo, self.ledger, mode=modes.get("applier", PROPOSE))
        self.approvals, self.candidates = _SpyApprovalStore(), []
        self.clock = [now]
        self.budget_store = improve_budget.MemoryBudgetStore(clock=lambda: self.clock[0])
        self.guard = improve_budget.MonthlyBudgetGuard(self.budget_store, self.tenant)
        self.approval = self.approvals.issue_approval(
            self.tenant, month_kst=core.kst_month_key(now), cap_krw=D(2000), actor=OWNER, reason="edge", now=now)

    def add(self, workspace: str = "ws-a", text: str | None = None, **changes) -> str:
        doc, candidate = _make_memory_doc(
            self.repo, self.ledger, tenant_id=self.tenant, workspace_id=workspace,
            raw_content=text or f"Completed note {len(self.candidates)}.",
            occurred_at=self.now - 25 * DAY, completed_at=self.now - 20 * DAY)
        self.candidates.append(candidate.model_copy(update=changes))
        return str(doc.id)

    def reader(self) -> InMemoryMetabolismSignalReader:
        return InMemoryMetabolismSignalReader(documents=self.candidates, mode=self.modes.get("pruner", PROPOSE))

    def run(self, model: _FakePaidJsonModel, **options):
        return CompostRunner(
            pruner=FirstPassPruner(self.reader(), mode=PROPOSE), ledger=self.ledger,
            composter=SecondPassComposter(budget=self.guard, model=ComposterModelBridge(model),
                                          mode=self.modes.get("composter", PROPOSE)),
            applier=self.applier, monthly_approvals=self.approvals, mode=PROPOSE,
        ).run_once(self.tenant, now=self.now, **options)

    def revoke(self) -> None:
        self.approvals.revoke_approval(self.tenant, self.approval.approval_id, actor=OWNER, reason="stop", now=self.now)

    def connect_cli(self, monkeypatch) -> None:
        for module, name, value in (
            (cli_mod, "PostgresKnowledgeRepository", self.repo), (ledger_mod, "PostgresMetabolismLedger", self.ledger),
            (signals_mod, "PostgresMetabolismSignalReader", self.reader()),
            (apply_mod, "PostgresMetabolismApplier", self.applier),
            (improve_budget, "PostgresBudgetStore", self.budget_store),
            (monthly_approval_mod, "PostgresMonthlyApprovalStore", self.approvals),
        ):
            monkeypatch.setattr(module, name, lambda *_, _value=value, **__: _value)

    def cli(self, *argv: str) -> int:
        return _invoke_cli(["metabolism", *argv, "--tenant-id", self.tenant], _compost_settings(self.tenant))


def answer(doc_ids: list[str]) -> dict:
    return {"verdict": "no_contradiction", "summary_lines": ["One lesson."], "citations": doc_ids,
            "contradicting_document_ids": [], "rationale": "ok"}


def sent_ids(request: httpx.Request) -> list[str]:
    prompt = json.loads(request.content)["contents"][0]["parts"][0]["text"]
    return [part.split('"')[0] for part in prompt.split('<doc id="')[1:]]


def test_each_run_pays_for_the_next_bundle_and_never_twice_for_the_same(monkeypatch, capsys):
    world = World(datetime.now(UTC))
    first, second = world.add("ws-a"), world.add("ws-b")
    world.connect_cli(monkeypatch)
    calls = _patch_gemini_transport(monkeypatch, lambda request: _gemini_ok_response(sent_ids(request)))

    reports = []
    for _ in range(3):
        assert world.cli("compost", "--once", "--max-bundles", "1", "--json") == 0
        reports.append(json.loads(capsys.readouterr().out))

    assert [sent_ids(call) for call in calls] == [[first], [second]]
    assert [(r["bundles_found"], r["paid_calls"], r["skipped_already_staged"]) for r in reports] == [
        (2, 1, 0), (1, 1, 1), (0, 0, 2)]
    assert world.applier.apply_calls == 0


@pytest.mark.parametrize("status", ["pending", "applied", "rolled_back"])
def test_a_proposal_that_was_staged_before_is_not_paid_for_whatever_became_of_it(status):
    world, model = World(), _FakePaidJsonModel()
    world.add()
    proposals = FirstPassPruner(world.reader(), mode=PROPOSE).run(world.tenant, now=NOW).proposals
    world.applier.stage_proposals(world.tenant, proposals)
    with world.applier._transaction(world.tenant, write=True) as rows:
        rows.mark_proposals([proposals[0].proposal_id], status)

    report = world.run(model)

    assert (report.bundles_found, report.paid_calls, report.skipped_already_staged) == (0, 0, 1)
    assert model.generate_calls == []


def test_revocation_between_bundles_keeps_the_first_and_is_reported_by_the_cli(monkeypatch, capsys):
    world = World(datetime.now(UTC))
    for workspace in ("ws-a", "ws-b", "ws-c"):
        world.add(workspace)
    world.connect_cli(monkeypatch)

    def answer_and_revoke(request):
        world.revoke()
        return _gemini_ok_response(sent_ids(request))

    calls = _patch_gemini_transport(monkeypatch, answer_and_revoke)
    assert world.cli("compost", "--once", "--json") == 0
    report = json.loads(capsys.readouterr().out)
    assert (report["stopped_reason"], report["bundles_processed"], len(calls)) == (APPROVAL_REVOKED, 1, 1)
    assert [p.proposal_id for p in world.applier.list_proposals(world.tenant)] == report["staged_proposal_ids"]
    assert world.cli("compost", "--once") == 2 and len(calls) == 1


def test_a_failure_after_the_first_bundle_keeps_what_was_staged():
    world = World()
    world.add("ws-a"), world.add("ws-b")

    def second_fails(_request, doc_ids):
        if world.applier.stage_calls:
            raise TimeoutError
        return answer(doc_ids)

    with pytest.raises(TimeoutError):
        world.run(_FakePaidJsonModel(on_call=second_fails))
    assert len(world.applier.list_proposals(world.tenant)) == 1
    assert world.guard.snapshot().has_unsettled


def test_an_answer_of_unknown_cost_is_staged_but_stops_the_run_and_names_the_way_out(monkeypatch, capsys):
    world = World(datetime.now(UTC))
    world.add("ws-a"), world.add("ws-b")
    world.connect_cli(monkeypatch)

    def without_usage(request):
        body = _gemini_ok_response(sent_ids(request)).json()
        del body["usageMetadata"]
        return httpx.Response(200, json=body)

    calls = _patch_gemini_transport(monkeypatch, without_usage)
    assert world.cli("compost", "--once", "--json") == 0
    out = capsys.readouterr()
    report = json.loads(out.out)
    assert (report["stopped_reason"], report["paid_calls"], report["staged_count"]) == (COST_UNKNOWN, 1, 1)
    assert D(report["spent_krw"]) == 0 and "budget resolve" in out.err
    assert len(calls) == 1


def test_a_document_the_summary_does_not_cite_is_not_staged_and_comes_up_again():
    world = World()
    ids = sorted(world.add() for _ in range(3))
    model = _FakePaidJsonModel(on_call=lambda _request, doc_ids: answer(doc_ids[:2]))
    world.run(model)
    assert {p.document_id for p in world.applier.list_proposals(world.tenant)} == set(ids[:2])
    world.run(model)
    assert f'<doc id="{ids[2]}">' in model.generate_calls[1].user_prompt
    assert f'<doc id="{ids[0]}">' not in model.generate_calls[1].user_prompt


def test_only_compost_proposals_are_sent_and_staged():
    world, model = World(), _FakePaidJsonModel()
    kept = world.add()
    demoted = world.add(explicit_signals=(dom.SignalKind.EXPLICIT_DEPRECATION,))
    actions = {p.recommended_action for p in FirstPassPruner(world.reader(), mode=PROPOSE).run(
        world.tenant, now=NOW).proposals}
    assert actions == {dom.MetabolismAction.COMPOST, dom.MetabolismAction.DEMOTE_QUARANTINE}

    report = world.run(model)

    assert report.staged_count == 1 and demoted not in model.generate_calls[0].user_prompt
    assert [p.document_id for p in world.applier.list_proposals(world.tenant)] == [kept]


def test_a_document_whose_ledger_content_differs_from_the_judged_one_is_not_sent():
    world, model = World(), _FakePaidJsonModel()
    world.add(content_fingerprint=dom.fingerprint_content("another version"))
    assert world.run(model).bundles_found == 0 and model.generate_calls == []


@pytest.mark.parametrize("part", ["pruner", "composter", "applier"])
@pytest.mark.parametrize("lower", [MetabolismMode.OFF, MetabolismMode.OBSERVE])
def test_a_part_in_a_lower_mode_keeps_the_whole_run_idle(part, lower):
    world, model = World(**{part: lower}), _FakePaidJsonModel()
    world.add()
    report = world.run(model)
    assert (report.mode, report.paid_calls, report.bundles_found) == (lower, 0, 0)
    assert model.generate_calls == [] and world.approvals.lookups == []


def test_unsettled_call_of_last_month_blocks_until_it_is_resolved_and_counts_in_its_own_month(monkeypatch, capsys):
    world = World(datetime.now(UTC))
    world.add()
    this_month = world.clock[0]
    world.clock[0] = this_month.replace(day=1) - 5 * DAY
    old = _seed_unsettled_reservation(
        world.guard, tenant_id=world.tenant, month_kst=core.kst_month_key(world.clock[0]))
    world.clock[0] = this_month
    world.connect_cli(monkeypatch)
    calls = _patch_gemini_transport(monkeypatch, lambda request: _gemini_ok_response(sent_ids(request)))

    assert world.cli("compost", "--once") == 2 and calls == []
    assert "budget resolve" in capsys.readouterr().err
    assert world.cli("budget", "resolve", old.reservation_id, "--actual-krw", "7.5", "--json") == 0
    assert json.loads(capsys.readouterr().out)["reason"] is None
    assert world.guard.snapshot().actual_spent_krw == 0
    assert world.cli("compost", "--once") == 0 and len(calls) == 1


def test_resolved_amount_uses_up_the_month_and_the_metabolism_share():
    clock = [PREV_MONTH_NOW]
    guard = improve_budget.MonthlyBudgetGuard(
        improve_budget.MemoryBudgetStore(clock=lambda: clock[0]), "t", metabolism_cap_krw=D(100))
    held = _seed_unsettled_reservation(guard, tenant_id="t", month_kst="2026-11")
    resolved = guard.resolve_unsettled(held.reservation_id, D("80.0000001"))  # more than the estimate of 25
    assert resolved.actual_krw == D("80.000001") == guard.snapshot().actual_spent_krw  # rounded up, never down
    with pytest.raises(core.MonthlyCapExceededError):
        _seed_unsettled_reservation(guard, tenant_id="t", month_kst="2026-11")  # 20 left, 25 wanted
    clock[0] = NOW
    assert guard.snapshot().actual_spent_krw == 0


@pytest.mark.parametrize("reason", [CANARY_SECRET, f"invoice {CANARY_SECRET}", "two\nlines", "\u200b", "x" * 501])
@pytest.mark.parametrize("amount", ["0", "5"])
def test_a_reason_that_is_refused_is_never_repeated_and_changes_nothing(monkeypatch, capsys, reason, amount):
    world = World(datetime.now(UTC))
    held = _seed_unsettled_reservation(world.guard, tenant_id=world.tenant, month_kst=core.kst_month_key(world.now))
    with pytest.raises(ValueError) as caught:
        world.guard.resolve_unsettled(held.reservation_id, D(amount), reason=reason)
    assert reason not in str(caught.value) and caught.value.__suppress_context__
    world.connect_cli(monkeypatch)
    assert world.cli("budget", "resolve", held.reservation_id, "--actual-krw", amount, "--reason", reason) == 2
    out = capsys.readouterr()
    assert reason not in out.err + out.out
    assert world.guard.snapshot().has_unsettled


def test_an_amount_that_rounds_up_past_the_column_is_refused_before_the_store():
    guard = improve_budget.MonthlyBudgetGuard(None, "t")  # any use of the store would fail otherwise
    for amount in (D(10**12), D("999999999999.9999999")):
        with pytest.raises(ValueError):
            guard.resolve_unsettled("res", amount)


def test_the_estimate_covers_the_larger_output_limit():
    model = _FakePaidJsonModel()
    world = World()
    world.add()
    world.run(model)
    assert model.estimate_calls[0] == model.generate_calls[0]
    assert model.estimate_calls[0].max_output_tokens >= 2048


def test_pg16_compost_and_resolve_stay_in_their_tenant_and_leave_no_tenant_behind(pg_base, monkeypatch, capsys):  # noqa: F811
    now = datetime.now(UTC)
    a, b = (SimpleNamespace(id=_fresh_tenant("edge7b-pg")) for _ in range(2))
    ledger = PostgresMetabolismLedger(pg_base.repo, mode=PROPOSE)
    store = improve_budget.PostgresBudgetStore(pg_base.repo)
    approvals = monthly_approval_mod.PostgresMonthlyApprovalStore(pg_base.repo)
    for tenant in (a, b):
        tenant.doc = str(_seed_pg_completed_working_doc(pg_base.repo, ledger, tenant_id=tenant.id).id)
        tenant.cfg = _compost_settings(tenant.id, knowgate_database_url=pg_base.dsn)
        tenant.guard = improve_budget.MonthlyBudgetGuard(store, tenant.id)

    def compost(tenant):
        return _invoke_cli(["metabolism", "compost", "--once", "--tenant-id", tenant.id, "--json"], tenant.cfg)

    calls = _patch_gemini_transport(monkeypatch, lambda request: _gemini_ok_response(sent_ids(request)))
    approvals.issue_approval(
        a.id, month_kst=core.kst_month_key(now), cap_krw=D(2000), actor=OWNER, reason="edge", now=now)
    assert compost(b) == 2 and calls == []  # the approval of a is not one of b
    held = _seed_unsettled_reservation(b.guard, tenant_id=b.id, month_kst=core.kst_month_key(now))
    capsys.readouterr()

    assert compost(a) == 0  # what b owes does not stop a
    report = json.loads(capsys.readouterr().out)
    assert [sent_ids(call) for call in calls] == [[a.doc]]
    assert D(report["spent_krw"]) == a.guard.snapshot().actual_spent_krw > 0
    assert compost(a) == 0 and len(calls) == 1  # staged before: nothing left to pay for
    capsys.readouterr()

    resolve = ["metabolism", "budget", "resolve", held.reservation_id, "--actual-krw", "3", "--tenant-id"]
    assert _invoke_cli([*resolve, a.id], a.cfg) == 2 and b.guard.snapshot().has_unsettled
    assert _invoke_cli([*resolve, b.id], b.cfg) == 0 and b.guard.snapshot().actual_spent_krw == 3
    assert pg_base.admin.execute("SELECT count(*) FROM public.metabolism_proposals WHERE tenant_id = %s",
                                 (b.id,)).fetchone() == (0,)
    with pg_base.repo._connect() as conn:
        assert conn.execute("SELECT NULLIF(current_setting('app.tenant_id', true), '') AS t").fetchone()["t"] is None
        assert conn.execute("SELECT count(*) AS n FROM public.paid_call_reservations").fetchone()["n"] == 0
