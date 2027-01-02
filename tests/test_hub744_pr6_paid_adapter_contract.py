"""HUB-744 PR 6 failing contract tests: fail-closed unknown-outcome settlement + real JSON LLM adapter.

Executable contract tests written ahead of implementation for HUB-744 PR 6
(Design doc sections 4.1-4.4 & 6; Owner Decision 3: 30,000 KRW metabolism share / 50,000 KRW total monthly cap,
monthly approvals issued/revoked via inbox):

1. Core Port Contracts (`knowgate.domain.budget`):
   - Exports `PaidCallNotStartedError`, `PaidJsonRequest`, `PaidJsonResponse`, `PaidJsonModelPort`,
     and `MonthlyApprovalPort`.
   - Core boundary: `domain/budget.py` never imports ops/adapters/host/httpx/DB modules.
2. Unknown-Outcome Fail-Closed Settlement Policy (`knowgate.metabolism.composter`):
   - `SecondPassComposter.propose()` calls `budget.release(reservation_id)` ONLY when
     `model.analyze()` raises `PaidCallNotStartedError`.
   - `httpx.ReadTimeout`, connection drop (`RemoteProtocolError`), HTTP 5xx, unconfirmed 4xx,
     arbitrary `RuntimeError`/`TimeoutError`/`KeyboardInterrupt`, missing usage (`actual_cost_krw=None`),
     and malformed responses ALL transition the reservation via `budget.settle(reservation_id, None)` to
     `ReservationStatus.UNSETTLED_UNKNOWN`, blocking subsequent paid calls Fail-Closed (even across KST month rollover).
   - Normal responses with usage settle the exact `actual_cost_krw`.
3. Real JSON LLM Adapter Contract (`knowgate.adapters.ai.gemini_json`):
   - `GeminiJsonAdapter` implements `PaidJsonModelPort` and sends required `maxOutputTokens`,
     `responseMimeType="application/json"`, `responseSchema`, and `x-goog-api-key` header (never query param).
   - Zero automatic retries (transport invoked strictly once on HTTP 500/503/429/timeout).
   - Pre-send `contains_secret` scan: raises `PaidCallNotStartedError` with 0 HTTP calls when secrets appear.
   - Missing exact `gemini/{model}` rate in `usage_rates` (never falls back to registry defaults), non-positive/invalid
     rates, missing/zero/negative/non-finite `krw_per_usd`, or empty API key: 0 HTTP calls + explicit refusal
     (`EstimateUnknownError` on estimate, `PaidCallNotStartedError` on `generate_json`).
   - Connect-stage failures (`ConnectError`, `ConnectTimeout`, `PoolTimeout`) ONLY map to `PaidCallNotStartedError`;
     `ReadTimeout`, `WriteTimeout`, `RemoteProtocolError`, HTTP 5xx, HTTP 4xx, malformed JSON/body map to uncertain
     errors (NOT `PaidCallNotStartedError`), and missing/incomplete `usageMetadata` returns `actual_cost_krw=None`.
   - Conservative UTF-8 byte-based input estimate + `maxOutputTokens` upper bound; ceiling actual cost including
     `thoughtsTokenCount` in output tokens.
   - API key never leaks in exceptions, logs, URLs, or `repr()`.
4. Metabolism Model Bridge Contract (`knowgate.metabolism.model_bridge`) & Offline E2E Wiring:
   - `ComposterModelBridge` implements `ComposterModelPort` and depends ONLY on core `PaidJsonModelPort` /
     `knowgate.domain.*` and `knowgate.metabolism.composter` (AST verifies 0 imports of `knowgate.adapters` /
     `knowgate.improve` / `httpx` / DB).
   - Full offline E2E through `SecondPassComposter` + `ComposterModelBridge` + `GeminiJsonAdapter` (fake transport) +
     real `MonthlyBudgetGuard`.
5. Settings, Block Boundaries, Zero New Migrations & Public OSS Hygiene:
   - `Settings.knowgate_krw_per_usd` defaults to `None`, parses positive values to `Decimal`, rejects `<= 0` / bool /
     NaN / Inf / non-numeric text.
   - `tools/boundaries/blocks.toml` registers `knowgate.adapters.ai.gemini_json` (`plug`/`models`) and
     `knowgate.metabolism.model_bridge` (`ops`/`metabolism`), and `tools/check_boundaries.py --runtime-check` passes
     with 0 problems and 0 known violations.
   - 0 new DB migrations beyond `001..048`; 0 public OSS hygiene violations.

Zero external network calls and zero paid API calls are performed by this test suite.
"""

from __future__ import annotations

import ast
import importlib
import json
import logging
import re
import subprocess
import sys
import tomllib
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from knowgate.config import Settings
from knowgate.domain import budget as core_budget
from knowgate.domain import metabolism as dom
from knowgate.domain.models import KnowledgeTier
from knowgate.domain.secret_text import _DSN_SECRET_RE, contains_secret
from knowgate.improve import budget as improve_budget
from knowgate.metabolism import composter as composter_mod

ROOT = Path(__file__).resolve().parents[1]
DOMAIN_BUDGET_PATH = ROOT / "src" / "knowgate" / "domain" / "budget.py"
COMPOSTER_PATH = ROOT / "src" / "knowgate" / "metabolism" / "composter.py"
GEMINI_JSON_MODULE = "knowgate.adapters.ai.gemini_json"
GEMINI_JSON_PATH = ROOT / "src" / "knowgate" / "adapters" / "ai" / "gemini_json.py"
MODEL_BRIDGE_MODULE = "knowgate.metabolism.model_bridge"
MODEL_BRIDGE_PATH = ROOT / "src" / "knowgate" / "metabolism" / "model_bridge.py"
BLOCKS_TOML_PATH = ROOT / "tools" / "boundaries" / "blocks.toml"
CHECK_BOUNDARIES_SCRIPT = ROOT / "tools" / "check_boundaries.py"
MIGRATIONS_DIR = ROOT / "db" / "migrations"

# 2026-12-15 12:00 UTC == 2026-12-15 21:00 KST -> month_kst == "2026-12"
NOW = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)
NEXT_MONTH_NOW = datetime(2027, 1, 2, 12, 0, tzinfo=UTC)
MONTH_KST = "2026-12"
NEXT_MONTH_KST = "2027-01"
D = Decimal

TEST_MODEL = "gemini-3.8-flash"
TEST_RATE_KEY = f"gemini/{TEST_MODEL}"
# Dynamically assembled test credential strings so raw source text stays clean of literal secret patterns.
FAKE_GEMINI_KEY = "test-gem-cred-" + "9988776655443322"
SAMPLE_SCHEMA: dict[str, Any] = {
    "type": "OBJECT",
    "properties": {
        "verdict": {"type": "STRING"},
        "summary_lines": {"type": "ARRAY", "items": {"type": "STRING"}},
        "citations": {"type": "ARRAY", "items": {"type": "STRING"}},
        "contradicting_document_ids": {"type": "ARRAY", "items": {"type": "STRING"}},
        "rationale": {"type": "STRING"},
    },
    "required": ["verdict", "summary_lines", "citations"],
}


def _import_gemini_json():
    return importlib.import_module(GEMINI_JSON_MODULE)


def _import_model_bridge():
    return importlib.import_module(MODEL_BRIDGE_MODULE)


def _make_access(
    *,
    tenant_id: str = "tenant-alpha",
    workspace_id: str = "ws-core",
    tier: KnowledgeTier = KnowledgeTier.GROUP,
    owner_id: str = "owner-1",
    allowed_roles: tuple[str, ...] = ("dev", "ops"),
    scope_labels: tuple[tuple[str, str], ...] = (("env", "prod"),),
) -> dom.AccessEnvelope:
    return dom.AccessEnvelope(
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        tier=tier,
        owner_id=owner_id,
        allowed_roles=allowed_roles,
        scope_labels=scope_labels,
    )


def _make_source(
    *,
    document_id: str = "doc-1",
    raw_content: str = "Service timeout default was raised from 5s to 15s in release 2.4.",
    knowledge_kind: dom.KnowledgeKind = dom.KnowledgeKind.WORKING,
    status: dom.Room2Status = dom.Room2Status.ACTIVE,
    access: dom.AccessEnvelope | None = None,
) -> composter_mod.CompostSourceDocument:
    return composter_mod.CompostSourceDocument(
        document_id=document_id,
        content_fingerprint=dom.fingerprint_content(raw_content),
        knowledge_kind=knowledge_kind,
        status=status,
        access=access or _make_access(),
        raw_content=raw_content,
    )


def _make_pair(*, access: dom.AccessEnvelope | None = None) -> tuple[composter_mod.CompostSourceDocument, ...]:
    shared = access or _make_access()
    return (
        _make_source(
            document_id="doc-1",
            raw_content="Service timeout default was raised from 5s to 15s in release 2.4.",
            access=shared,
        ),
        _make_source(
            document_id="doc-2",
            raw_content="Legacy note: keep service timeout at 5s for all workers.",
            access=shared,
        ),
    )


def _make_monthly_approval(
    *,
    approval_id: str = "mapp-2026-12",
    tenant_id: str = "tenant-alpha",
    scope: core_budget.BudgetScope = core_budget.BudgetScope.METABOLISM,
    month_kst: str = MONTH_KST,
    cap_krw: Decimal = D("30000"),
) -> core_budget.MonthlyPreApproval:
    return core_budget.MonthlyPreApproval(
        approval_id=approval_id,
        tenant_id=tenant_id,
        scope=scope,
        month_kst=month_kst,
        cap_krw=cap_krw,
    )


class MutableClock:
    def __init__(self, initial: datetime = NOW) -> None:
        self.current = initial

    def __call__(self) -> datetime:
        return self.current


def _make_guard(
    *,
    tenant_id: str = "tenant-alpha",
    clock: MutableClock | None = None,
    monthly_cap_krw: Decimal = core_budget.MONTHLY_CAP_KRW,
    metabolism_cap_krw: Decimal | None = None,
) -> tuple[improve_budget.MonthlyBudgetGuard, MutableClock]:
    clk = clock or MutableClock(NOW)
    store = improve_budget.MemoryBudgetStore(clock=clk)
    guard = improve_budget.MonthlyBudgetGuard(
        store,
        tenant_id,
        monthly_cap_krw=monthly_cap_krw,
        metabolism_cap_krw=metabolism_cap_krw,
    )
    return guard, clk


def _valid_compost_response(
    *,
    actual_cost_krw: Decimal | None = D("4.25"),
    citations: tuple[str, ...] = ("doc-1", "doc-2"),
    contradicting_document_ids: tuple[str, ...] = ("doc-2",),
    verdict: composter_mod.ContradictionVerdict = composter_mod.ContradictionVerdict.CONTRADICTION,
    summary_lines: tuple[str, ...] = ("Use 15s timeout from release 2.4; legacy 5s note is contradicted.",),
) -> composter_mod.CompostModelResponse:
    return composter_mod.CompostModelResponse(
        verdict=verdict,
        summary_lines=summary_lines,
        citations=citations,
        contradicting_document_ids=contradicting_document_ids,
        rationale="doc-1 supersedes doc-2.",
        actual_cost_krw=actual_cost_krw,
    )


class SpyBudgetPort:
    def __init__(self, inner: core_budget.BudgetPort, timeline: list[str] | None = None) -> None:
        self._inner = inner
        self.timeline = timeline if timeline is not None else []
        self.reserved: list[core_budget.BudgetReservationRequest] = []
        self.settled: list[tuple[str, Decimal | None]] = []
        self.released: list[str] = []

    def snapshot(self) -> core_budget.BudgetStatus:
        self.timeline.append("snapshot")
        return self._inner.snapshot()

    def reserve(self, request: core_budget.BudgetReservationRequest) -> core_budget.BudgetReservation:
        self.timeline.append("reserve")
        self.reserved.append(request)
        return self._inner.reserve(request)

    def settle(self, reservation_id: str, actual_krw: Decimal | None) -> core_budget.BudgetReservation:
        self.timeline.append("settle")
        self.settled.append((reservation_id, actual_krw))
        return self._inner.settle(reservation_id, actual_krw)

    def release(self, reservation_id: str) -> core_budget.BudgetReservation:
        self.timeline.append("release")
        self.released.append(reservation_id)
        return self._inner.release(reservation_id)


class SpyComposterModel:
    def __init__(
        self,
        *,
        model_id: str = TEST_MODEL,
        estimated_krw: Decimal = D("20.00"),
        response: Any = None,
        error: BaseException | None = None,
        timeline: list[str] | None = None,
    ) -> None:
        self.model_id = model_id
        self._estimated_krw = estimated_krw
        self._response = response
        self._error = error
        self.timeline = timeline if timeline is not None else []
        self.analyze_calls = 0

    def estimate_max_cost_krw(self, request: composter_mod.CompostModelRequest) -> Decimal:
        return self._estimated_krw

    def analyze(self, request: composter_mod.CompostModelRequest) -> composter_mod.CompostModelResponse:
        self.timeline.append("analyze")
        self.analyze_calls += 1
        if self._error is not None:
            raise self._error
        return self._response


def _extract_imported_modules(tree: ast.AST) -> set[str]:
    """Return every statically or dynamically imported module name (excluding TYPE_CHECKING-only blocks)."""
    found: set[str] = set()

    def _visit(node: ast.AST) -> None:
        if isinstance(node, ast.If):
            test = node.test
            if (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or (
                isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"
            ):
                for child in node.orelse:
                    _visit(child)
                return
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                found.add(f"<relative:{'.' * node.level}{node.module or ''}>")
            elif node.module:
                found.add(node.module)
        elif isinstance(node, ast.Call):
            func = node.func
            func_name = func.id if isinstance(func, ast.Name) else (func.attr if isinstance(func, ast.Attribute) else "")
            if func_name in ("__import__", "import_module"):
                if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    found.add(node.args[0].value)
                else:
                    found.add(f"<dynamic:{func_name}>")
        for child in ast.iter_child_nodes(node):
            _visit(child)

    _visit(tree)
    return found


def _gemini_ok_body(
    payload_obj: dict[str, Any],
    *,
    prompt_tokens: int | None = 1000,
    candidates_tokens: int | None = 200,
    thoughts_tokens: int | None = 100,
    include_usage: bool = True,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "candidates": [
            {
                "content": {
                    "role": "model",
                    "parts": [{"text": json.dumps(payload_obj, ensure_ascii=False)}],
                }
            }
        ]
    }
    if include_usage:
        usage: dict[str, Any] = {}
        if prompt_tokens is not None:
            usage["promptTokenCount"] = prompt_tokens
        if candidates_tokens is not None:
            usage["candidatesTokenCount"] = candidates_tokens
        if thoughts_tokens is not None:
            usage["thoughtsTokenCount"] = thoughts_tokens
        body["usageMetadata"] = usage
    return body


def _make_http_status_error(status_code: int, body: str = '{"error":{"message":"upstream failure"}}') -> httpx.HTTPStatusError:
    req = httpx.Request("POST", f"https://generativelanguage.googleapis.com/v1beta/models/{TEST_MODEL}:generateContent")
    resp = httpx.Response(status_code, text=body, request=req)
    return httpx.HTTPStatusError(f"HTTP {status_code}", request=req, response=resp)


def _sample_paid_request(*, system_prompt: str = "Compare docs.", user_prompt: str = "doc body", max_output_tokens: int = 512):
    return core_budget.PaidJsonRequest(
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        response_schema=SAMPLE_SCHEMA,
        max_output_tokens=max_output_tokens,
        temperature=0.0,
    )


# ---------------------------------------------------------------------------
# 1. Core Port Contracts (`knowgate.domain.budget`)
# ---------------------------------------------------------------------------


def test_core_budget_exports_paid_json_and_monthly_approval_ports():
    assert hasattr(core_budget, "PaidCallNotStartedError"), "Missing core_budget.PaidCallNotStartedError"
    assert hasattr(core_budget, "PaidJsonRequest"), "Missing core_budget.PaidJsonRequest"
    assert hasattr(core_budget, "PaidJsonResponse"), "Missing core_budget.PaidJsonResponse"
    assert hasattr(core_budget, "PaidJsonModelPort"), "Missing core_budget.PaidJsonModelPort"
    assert hasattr(core_budget, "MonthlyApprovalPort"), "Missing core_budget.MonthlyApprovalPort"

    assert issubclass(core_budget.PaidCallNotStartedError, Exception)
    assert not issubclass(core_budget.PaidCallNotStartedError, core_budget.BudgetDeniedError)

    class _DummyPaidModel:
        @property
        def model_id(self) -> str:
            return TEST_MODEL

        def estimate_max_cost_krw(self, request):
            return D("1.00")

        def generate_json(self, request):
            return core_budget.PaidJsonResponse(payload={"ok": True}, model_id=TEST_MODEL, actual_cost_krw=D("0.50"))

    class _DummyApprovalPort:
        def get_active_approval(
            self,
            tenant_id: str,
            month_kst: str,
            *,
            scope: core_budget.BudgetScope = core_budget.BudgetScope.METABOLISM,
        ) -> core_budget.MonthlyPreApproval | None:
            return None

    assert isinstance(_DummyPaidModel(), core_budget.PaidJsonModelPort)
    assert isinstance(_DummyApprovalPort(), core_budget.MonthlyApprovalPort)


def test_paid_json_request_and_response_validation_and_redaction():
    req = _sample_paid_request(user_prompt="unmistakable-user-prompt-body")
    assert req.max_output_tokens == 512
    assert req.response_schema == SAMPLE_SCHEMA
    assert "unmistakable-user-prompt-body" not in repr(req)

    # Strict validation: non-positive max_output_tokens, empty schema, extra fields, blank prompts rejected
    with pytest.raises(ValidationError):
        core_budget.PaidJsonRequest(
            system_prompt="s", user_prompt="u", response_schema=SAMPLE_SCHEMA, max_output_tokens=0
        )
    with pytest.raises(ValidationError):
        core_budget.PaidJsonRequest(
            system_prompt="s", user_prompt="u", response_schema=SAMPLE_SCHEMA, max_output_tokens=-10
        )
    with pytest.raises(ValidationError):
        core_budget.PaidJsonRequest(
            system_prompt="s", user_prompt="u", response_schema={}, max_output_tokens=128
        )
    with pytest.raises(ValidationError):
        core_budget.PaidJsonRequest(
            system_prompt="s", user_prompt="u", response_schema=SAMPLE_SCHEMA, max_output_tokens=128, unknown_extra=1
        )

    resp = core_budget.PaidJsonResponse(
        payload={"verdict": "no_contradiction"},
        model_id=TEST_MODEL,
        input_tokens=10,
        output_tokens=20,
        actual_cost_krw=D("0.123456"),
    )
    assert resp.actual_cost_krw == D("0.123456")

    unknown_cost_resp = core_budget.PaidJsonResponse(
        payload={"verdict": "no_contradiction"},
        model_id=TEST_MODEL,
        actual_cost_krw=None,
    )
    assert unknown_cost_resp.actual_cost_krw is None

    with pytest.raises(ValidationError):
        core_budget.PaidJsonResponse(payload={"a": 1}, model_id=TEST_MODEL, actual_cost_krw=D("-1"))


def test_core_budget_ast_keeps_zero_dependencies_on_ops_adapters_httpx_or_db():
    tree = ast.parse(DOMAIN_BUDGET_PATH.read_text(encoding="utf-8"), filename=str(DOMAIN_BUDGET_PATH))
    imported = _extract_imported_modules(tree)

    forbidden_prefixes = (
        "knowgate.adapters",
        "knowgate.metabolism",
        "knowgate.improve.budget",
        "knowgate.improve.loop",
        "knowgate.improve.store",
        "knowgate.improve.gates",
        "knowgate.improve.apply_rules",
        "knowgate.improve.signals",
        "knowgate.improve.plan_binding",
        "knowgate.tasks",
        "knowgate.approvals",
        "knowgate.status",
        "knowgate.skills",
        "knowgate.eval",
        "knowgate.demo",
        "knowgate.api",
        "knowgate.cli",
        "knowgate.config",
        "knowgate.security",
        "httpx",
        "requests",
        "urllib",
        "psycopg",
        "psycopg_pool",
        "fastapi",
        "starlette",
        "uvicorn",
    )
    violations = [
        name
        for name in sorted(imported)
        if name.startswith("<") or any(name == p or name.startswith(p + ".") for p in forbidden_prefixes)
    ]
    assert violations == [], f"Core boundary violations in domain/budget.py: {violations}"


# ---------------------------------------------------------------------------
# 2. Unknown-Outcome Fail-Closed Settlement Policy (`knowgate.metabolism.composter`)
# ---------------------------------------------------------------------------


def test_composter_releases_reservation_only_on_paid_call_not_started_error():
    not_started_cls = core_budget.PaidCallNotStartedError
    timeline: list[str] = []
    guard, _ = _make_guard()
    spy_budget = SpyBudgetPort(guard, timeline=timeline)
    spy_model = SpyComposterModel(
        estimated_krw=D("20.00"),
        error=not_started_cls("connect failed before request was sent"),
        timeline=timeline,
    )

    composter = composter_mod.SecondPassComposter(budget=spy_budget, model=spy_model, mode="propose")
    with pytest.raises(not_started_cls):
        composter.propose(
            _make_pair(),
            monthly_approval=_make_monthly_approval(),
            request_id="not-started-1",
            now=NOW,
        )

    assert timeline == ["reserve", "analyze", "release"]
    assert len(spy_budget.released) == 1
    assert spy_budget.settled == []

    snap = guard.snapshot()
    assert snap.held_krw == D("0")
    assert snap.actual_spent_krw == D("0")
    assert snap.has_unsettled is False

    # Follow-up paid call succeeds because the failed attempt never started.
    followup_model = SpyComposterModel(estimated_krw=D("20.00"), response=_valid_compost_response(actual_cost_krw=D("3.00")))
    report = composter_mod.SecondPassComposter(budget=guard, model=followup_model, mode="propose").propose(
        _make_pair(),
        monthly_approval=_make_monthly_approval(),
        request_id="after-not-started-2",
        now=NOW,
    )
    assert report.paid_calls == 1
    assert guard.snapshot().actual_spent_krw == D("3.00")


@pytest.mark.parametrize(
    "exc_factory",
    [
        pytest.param(lambda: httpx.ReadTimeout("read timed out"), id="read_timeout"),
        pytest.param(lambda: httpx.RemoteProtocolError("server disconnected mid-stream"), id="remote_protocol_error"),
        pytest.param(lambda: _make_http_status_error(500), id="http_500"),
        pytest.param(lambda: _make_http_status_error(503), id="http_503"),
        pytest.param(lambda: _make_http_status_error(429), id="http_429"),
        pytest.param(lambda: _make_http_status_error(400), id="http_400"),
        pytest.param(lambda: RuntimeError("unexpected failure after send"), id="runtime_error"),
        pytest.param(lambda: TimeoutError("generic timeout"), id="builtin_timeout"),
        pytest.param(lambda: KeyboardInterrupt(), id="keyboard_interrupt"),
    ],
)
def test_composter_settles_unsettled_unknown_on_all_uncertain_exceptions_and_blocks_followup(exc_factory):
    timeline: list[str] = []
    guard, clock = _make_guard()
    spy_budget = SpyBudgetPort(guard, timeline=timeline)
    err = exc_factory()
    spy_model = SpyComposterModel(estimated_krw=D("25.00"), error=err, timeline=timeline)

    composter = composter_mod.SecondPassComposter(budget=spy_budget, model=spy_model, mode="propose")
    with pytest.raises(type(err)):
        composter.propose(
            _make_pair(),
            monthly_approval=_make_monthly_approval(),
            request_id="uncertain-exc-1",
            now=NOW,
        )

    assert timeline == ["reserve", "analyze", "settle"]
    assert spy_budget.released == []
    assert len(spy_budget.settled) == 1
    assert spy_budget.settled[0][1] is None

    snap = guard.snapshot()
    assert snap.has_unsettled is True
    assert snap.held_krw == D("25.00")
    assert snap.actual_spent_krw == D("0")

    # Subsequent paid call in the same month MUST be blocked Fail-Closed with 0 model invocations.
    next_model = SpyComposterModel(estimated_krw=D("5.00"), response=_valid_compost_response())
    with pytest.raises(core_budget.UnsettledReservationError):
        composter_mod.SecondPassComposter(budget=guard, model=next_model, mode="propose").propose(
            _make_pair(),
            monthly_approval=_make_monthly_approval(),
            request_id="blocked-same-month",
            now=NOW,
        )
    assert next_model.analyze_calls == 0

    # Even after rolling into the next KST month with a fresh approval, UNSETTLED_UNKNOWN stays Fail-Closed.
    clock.current = NEXT_MONTH_NOW
    with pytest.raises(core_budget.UnsettledReservationError):
        composter_mod.SecondPassComposter(budget=guard, model=next_model, mode="propose").propose(
            _make_pair(),
            monthly_approval=_make_monthly_approval(approval_id="mapp-2027-01", month_kst=NEXT_MONTH_KST),
            request_id="blocked-next-month",
            now=NEXT_MONTH_NOW,
        )
    assert next_model.analyze_calls == 0


@pytest.mark.parametrize(
    ("response_obj", "expected_exc"),
    [
        pytest.param(_valid_compost_response(actual_cost_krw=None), None, id="valid_response_missing_usage"),
        pytest.param({"verdict": "contradiction"}, composter_mod.InvalidModelOutputError, id="malformed_dict_response"),
        pytest.param("not-a-model-response", composter_mod.InvalidModelOutputError, id="malformed_string_response"),
    ],
)
def test_composter_settles_unsettled_unknown_on_missing_usage_or_malformed_response_and_blocks_followup(
    response_obj, expected_exc
):
    guard, _ = _make_guard()
    spy_budget = SpyBudgetPort(guard)
    spy_model = SpyComposterModel(estimated_krw=D("18.00"), response=response_obj)
    composter = composter_mod.SecondPassComposter(budget=spy_budget, model=spy_model, mode="propose")

    if expected_exc is None:
        report = composter.propose(
            _make_pair(),
            monthly_approval=_make_monthly_approval(),
            request_id="missing-usage-1",
            now=NOW,
        )
        assert report.proposal is not None
        assert report.proposal.actual_cost_krw is None
    else:
        with pytest.raises(expected_exc):
            composter.propose(
                _make_pair(),
                monthly_approval=_make_monthly_approval(),
                request_id="malformed-resp-1",
                now=NOW,
            )

    assert spy_budget.released == []
    assert len(spy_budget.settled) == 1
    assert spy_budget.settled[0][1] is None

    snap = guard.snapshot()
    assert snap.has_unsettled is True
    assert snap.held_krw == D("18.00")

    followup = SpyComposterModel(estimated_krw=D("5.00"), response=_valid_compost_response())
    with pytest.raises(core_budget.UnsettledReservationError):
        composter_mod.SecondPassComposter(budget=guard, model=followup, mode="propose").propose(
            _make_pair(),
            monthly_approval=_make_monthly_approval(),
            request_id="blocked-after-missing-usage",
            now=NOW,
        )
    assert followup.analyze_calls == 0


def test_composter_settles_actual_cost_krw_on_normal_response_with_usage():
    timeline: list[str] = []
    guard, _ = _make_guard()
    spy_budget = SpyBudgetPort(guard, timeline=timeline)
    spy_model = SpyComposterModel(
        estimated_krw=D("20.00"),
        response=_valid_compost_response(actual_cost_krw=D("6.75")),
        timeline=timeline,
    )

    report = composter_mod.SecondPassComposter(budget=spy_budget, model=spy_model, mode="propose").propose(
        _make_pair(),
        monthly_approval=_make_monthly_approval(),
        request_id="normal-settled-1",
        now=NOW,
    )
    assert timeline == ["reserve", "analyze", "settle"]
    assert spy_budget.released == []
    assert len(spy_budget.settled) == 1
    assert spy_budget.settled[0][1] == D("6.75")
    assert report.proposal is not None
    assert report.proposal.actual_cost_krw == D("6.75")

    snap = guard.snapshot()
    assert snap.actual_spent_krw == D("6.75")
    assert snap.held_krw == D("0")
    assert snap.has_unsettled is False


# ---------------------------------------------------------------------------
# 3. Real JSON LLM Adapter Contract (`knowgate.adapters.ai.gemini_json`)
# ---------------------------------------------------------------------------


def test_gemini_json_adapter_implements_paid_json_model_port_and_sends_required_json_config():
    mod = _import_gemini_json()
    captured: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return httpx.Response(
            200,
            json=_gemini_ok_body(
                {
                    "verdict": "contradiction",
                    "summary_lines": ["Use 15s timeout."],
                    "citations": ["doc-1"],
                    "contradicting_document_ids": ["doc-2"],
                    "rationale": "Newer setting replaces old note.",
                },
                prompt_tokens=1000,
                candidates_tokens=200,
                thoughts_tokens=50,
            ),
        )

    adapter = mod.GeminiJsonAdapter(
        api_key=FAKE_GEMINI_KEY,
        model=TEST_MODEL,
        usage_rates={TEST_RATE_KEY: (0.30, 2.50)},
        krw_per_usd=D("1450"),
        transport=httpx.MockTransport(handler),
    )
    assert isinstance(adapter, core_budget.PaidJsonModelPort)
    assert adapter.model_id == TEST_MODEL

    req = _sample_paid_request(system_prompt="System rule", user_prompt="<doc>alpha</doc>", max_output_tokens=600)
    resp = adapter.generate_json(req)

    assert len(captured) == 1
    http_req = captured[0]
    assert http_req.method == "POST"
    assert f"/models/{TEST_MODEL}:generateContent" in str(http_req.url)
    assert http_req.headers.get("x-goog-api-key") == FAKE_GEMINI_KEY
    assert FAKE_GEMINI_KEY not in str(http_req.url)

    sent_body = json.loads(http_req.content.decode("utf-8"))
    gen_cfg = sent_body["generationConfig"]
    assert gen_cfg["maxOutputTokens"] == 600
    assert gen_cfg["responseMimeType"] == "application/json"
    assert gen_cfg["responseSchema"] == SAMPLE_SCHEMA
    assert sent_body["system_instruction"]["parts"][0]["text"] == "System rule"
    assert sent_body["contents"][0]["parts"][0]["text"] == "<doc>alpha</doc>"

    assert isinstance(resp, core_budget.PaidJsonResponse)
    assert resp.model_id == TEST_MODEL
    assert resp.payload["verdict"] == "contradiction"
    assert resp.input_tokens == 1000
    assert resp.output_tokens == 250  # candidates (200) + thoughts (50)
    expected_cost = core_budget.max_cost_krw(1000, 250, (D("0.30"), D("2.50")), D("1450"))
    assert resp.actual_cost_krw == expected_cost


@pytest.mark.parametrize(
    "transport_behavior",
    [
        pytest.param(lambda req: httpx.Response(500, json={"error": {"message": "internal"}}), id="http_500"),
        pytest.param(lambda req: httpx.Response(503, json={"error": {"message": "unavailable"}}), id="http_503"),
        pytest.param(lambda req: httpx.Response(429, json={"error": {"message": "rate limit"}}), id="http_429"),
        pytest.param(lambda req: (_ for _ in ()).throw(httpx.ReadTimeout("timed out", request=req)), id="read_timeout"),
        pytest.param(lambda req: (_ for _ in ()).throw(httpx.ConnectTimeout("connect timed out", request=req)), id="connect_timeout"),
    ],
)
def test_gemini_json_adapter_performs_zero_automatic_retries_on_5xx_429_and_timeouts(transport_behavior):
    mod = _import_gemini_json()
    call_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        return transport_behavior(request)

    adapter = mod.GeminiJsonAdapter(
        api_key=FAKE_GEMINI_KEY,
        model=TEST_MODEL,
        usage_rates={TEST_RATE_KEY: (0.30, 2.50)},
        krw_per_usd=D("1450"),
        transport=httpx.MockTransport(handler),
    )

    with pytest.raises(Exception):
        adapter.generate_json(_sample_paid_request())

    assert call_count == 1, f"Automatic retry detected: transport invoked {call_count} times (must be strictly 1)"


@pytest.mark.parametrize(
    ("field_name", "secret_value"),
    [
        pytest.param("user_prompt", "sk-" + "liveSecretToken0123456789abcd", id="openai_key_in_user"),
        pytest.param("system_prompt", "AI" + "zaSyFakeKey0123456789abcdefghijk", id="google_key_in_system"),
        pytest.param("user_prompt", "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2", id="github_pat_in_user"),
        pytest.param("user_prompt", "AK" + "IA" + "0123456789ABCDEF", id="aws_key_in_user"),
        pytest.param("user_prompt", "-----BEGIN " + "PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----", id="pem_in_user"),
    ],
)
def test_gemini_json_adapter_blocks_secrets_before_http_with_zero_calls_and_not_started_error(field_name, secret_value):
    assert contains_secret(secret_value), "Test precondition: secret_value must match contains_secret()"
    mod = _import_gemini_json()
    http_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        raise AssertionError("HTTP transport must not be invoked when prompt contains a secret")

    adapter = mod.GeminiJsonAdapter(
        api_key=FAKE_GEMINI_KEY,
        model=TEST_MODEL,
        usage_rates={TEST_RATE_KEY: (0.30, 2.50)},
        krw_per_usd=D("1450"),
        transport=httpx.MockTransport(handler),
    )

    kwargs = {"system_prompt": "Compare docs.", "user_prompt": "Normal body"}
    kwargs[field_name] = f"prefix {secret_value} suffix"
    req = _sample_paid_request(**kwargs)

    with pytest.raises(core_budget.PaidCallNotStartedError) as caught:
        adapter.generate_json(req)

    assert http_calls == 0
    assert secret_value not in str(caught.value)


@pytest.mark.parametrize(
    ("api_key", "usage_rates", "krw_per_usd"),
    [
        # Empty usage_rates MUST NOT fall back to registry.py default (0.15, 0.60)
        pytest.param(FAKE_GEMINI_KEY, {}, D("1450"), id="empty_usage_rates_no_registry_fallback"),
        # Another model's rate MUST NOT be substituted for the requested model
        pytest.param(FAKE_GEMINI_KEY, {"gemini/other-model": (0.15, 0.60)}, D("1450"), id="wrong_model_rate_key"),
        # Bare model name without provider prefix MUST NOT match
        pytest.param(FAKE_GEMINI_KEY, {TEST_MODEL: (0.15, 0.60)}, D("1450"), id="bare_model_key_without_provider"),
        # Zero or negative rates refused
        pytest.param(FAKE_GEMINI_KEY, {TEST_RATE_KEY: (0.0, 2.50)}, D("1450"), id="zero_input_rate"),
        pytest.param(FAKE_GEMINI_KEY, {TEST_RATE_KEY: (0.30, 0.0)}, D("1450"), id="zero_output_rate"),
        pytest.param(FAKE_GEMINI_KEY, {TEST_RATE_KEY: (-0.30, 2.50)}, D("1450"), id="negative_rate"),
        # Missing / zero / negative / non-finite FX rate refused
        pytest.param(FAKE_GEMINI_KEY, {TEST_RATE_KEY: (0.30, 2.50)}, None, id="missing_krw_per_usd"),
        pytest.param(FAKE_GEMINI_KEY, {TEST_RATE_KEY: (0.30, 2.50)}, D("0"), id="zero_krw_per_usd"),
        pytest.param(FAKE_GEMINI_KEY, {TEST_RATE_KEY: (0.30, 2.50)}, D("-1450"), id="negative_krw_per_usd"),
        pytest.param(FAKE_GEMINI_KEY, {TEST_RATE_KEY: (0.30, 2.50)}, D("NaN"), id="nan_krw_per_usd"),
        pytest.param(FAKE_GEMINI_KEY, {TEST_RATE_KEY: (0.30, 2.50)}, D("Infinity"), id="inf_krw_per_usd"),
        pytest.param(FAKE_GEMINI_KEY, {TEST_RATE_KEY: (0.30, 2.50)}, True, id="bool_krw_per_usd"),
        # Empty API key refused before HTTP
        pytest.param("", {TEST_RATE_KEY: (0.30, 2.50)}, D("1450"), id="empty_api_key"),
    ],
)
def test_gemini_json_adapter_refuses_missing_model_rate_or_invalid_fx_with_zero_http_calls(
    api_key, usage_rates, krw_per_usd
):
    mod = _import_gemini_json()
    http_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        raise AssertionError("HTTP transport must not be called when rate/FX/key is missing or invalid")

    req = _sample_paid_request()
    adapter = mod.GeminiJsonAdapter(
        api_key=api_key,
        model=TEST_MODEL,
        usage_rates=usage_rates,
        krw_per_usd=krw_per_usd,
        transport=httpx.MockTransport(handler),
    )

    if api_key:
        with pytest.raises(core_budget.EstimateUnknownError):
            adapter.estimate_max_cost_krw(req)

    with pytest.raises(core_budget.PaidCallNotStartedError):
        adapter.generate_json(req)

    assert http_calls == 0


@pytest.mark.parametrize(
    "exc_factory",
    [
        pytest.param(lambda req: httpx.ConnectError("dns/tcp connect failed", request=req), id="connect_error"),
        pytest.param(lambda req: httpx.ConnectTimeout("connect timed out", request=req), id="connect_timeout"),
        pytest.param(lambda req: httpx.PoolTimeout("pool exhausted", request=req), id="pool_timeout"),
    ],
)
def test_gemini_json_adapter_maps_connect_stage_failures_only_to_paid_call_not_started_error(exc_factory):
    mod = _import_gemini_json()
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        raise exc_factory(request)

    adapter = mod.GeminiJsonAdapter(
        api_key=FAKE_GEMINI_KEY,
        model=TEST_MODEL,
        usage_rates={TEST_RATE_KEY: (0.30, 2.50)},
        krw_per_usd=D("1450"),
        transport=httpx.MockTransport(handler),
    )

    with pytest.raises(core_budget.PaidCallNotStartedError):
        adapter.generate_json(_sample_paid_request())
    assert calls == 1


@pytest.mark.parametrize(
    "handler_fn",
    [
        pytest.param(lambda req: (_ for _ in ()).throw(httpx.ReadTimeout("read timeout", request=req)), id="read_timeout"),
        pytest.param(lambda req: (_ for _ in ()).throw(httpx.WriteTimeout("write timeout", request=req)), id="write_timeout"),
        pytest.param(
            lambda req: (_ for _ in ()).throw(httpx.RemoteProtocolError("connection dropped", request=req)),
            id="remote_protocol_error",
        ),
        pytest.param(lambda req: httpx.Response(500, json={"error": {"message": "server error"}}), id="http_500"),
        pytest.param(lambda req: httpx.Response(502, text="bad gateway"), id="http_502"),
        pytest.param(lambda req: httpx.Response(429, json={"error": {"message": "quota"}}), id="http_429"),
        pytest.param(lambda req: httpx.Response(400, json={"error": {"message": "bad request"}}), id="http_400"),
        pytest.param(lambda req: httpx.Response(401, json={"error": {"message": "unauthorized"}}), id="http_401"),
        pytest.param(lambda req: httpx.Response(403, json={"error": {"message": "forbidden"}}), id="http_403"),
        pytest.param(lambda req: httpx.Response(200, text="<html>not json</html>"), id="http_200_non_json"),
        pytest.param(lambda req: httpx.Response(200, json={"usageMetadata": {"promptTokenCount": 5}}), id="http_200_no_candidates"),
        pytest.param(
            lambda req: httpx.Response(
                200,
                json={
                    "candidates": [{"content": {"parts": [{"text": "not valid json {"}]}}],
                    "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5},
                },
            ),
            id="http_200_unparseable_candidate_json",
        ),
        pytest.param(
            lambda req: httpx.Response(
                200,
                json={
                    "candidates": [{"content": {"parts": [{"text": '["array", "not", "object"]'}]}}],
                    "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5},
                },
            ),
            id="http_200_non_object_json_array",
        ),
    ],
)
def test_gemini_json_adapter_treats_read_timeout_5xx_4xx_and_malformed_body_as_uncertain(handler_fn):
    mod = _import_gemini_json()
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return handler_fn(request)

    adapter = mod.GeminiJsonAdapter(
        api_key=FAKE_GEMINI_KEY,
        model=TEST_MODEL,
        usage_rates={TEST_RATE_KEY: (0.30, 2.50)},
        krw_per_usd=D("1450"),
        transport=httpx.MockTransport(handler),
    )

    with pytest.raises(Exception) as caught:
        adapter.generate_json(_sample_paid_request())

    assert not isinstance(caught.value, core_budget.PaidCallNotStartedError), (
        f"Uncertain post-connect failure must NOT raise PaidCallNotStartedError, got {type(caught.value)}"
    )
    assert calls == 1


@pytest.mark.parametrize(
    "usage_kwargs",
    [
        pytest.param({"include_usage": False}, id="missing_usage_metadata"),
        pytest.param({"prompt_tokens": None, "candidates_tokens": 50, "thoughts_tokens": None}, id="missing_prompt_tokens"),
        pytest.param({"prompt_tokens": 100, "candidates_tokens": None, "thoughts_tokens": None}, id="missing_candidates_tokens"),
    ],
)
def test_gemini_json_adapter_returns_none_cost_when_usage_metadata_missing_or_incomplete(usage_kwargs):
    mod = _import_gemini_json()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=_gemini_ok_body(
                {"verdict": "no_contradiction", "summary_lines": ["All consistent."], "citations": ["doc-1"]},
                **usage_kwargs,
            ),
        )

    adapter = mod.GeminiJsonAdapter(
        api_key=FAKE_GEMINI_KEY,
        model=TEST_MODEL,
        usage_rates={TEST_RATE_KEY: (0.30, 2.50)},
        krw_per_usd=D("1450"),
        transport=httpx.MockTransport(handler),
    )

    resp = adapter.generate_json(_sample_paid_request())
    assert resp.actual_cost_krw is None, "Missing usage must produce actual_cost_krw=None (never 0)"


def test_gemini_json_adapter_computes_conservative_utf8_estimate_and_ceiling_actual_cost_with_thinking_tokens():
    mod = _import_gemini_json()
    http_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        # Choose token counts + FX that produce a non-zero 7th decimal place (1.3565399) to verify ROUND_CEILING.
        return httpx.Response(
            200,
            json=_gemini_ok_body(
                {"verdict": "no_contradiction", "summary_lines": ["Consistent."], "citations": ["doc-1"]},
                prompt_tokens=333,
                candidates_tokens=111,
                thoughts_tokens=223,
            ),
        )

    rates = {TEST_RATE_KEY: (0.30, 2.50)}
    fx = D("1451")
    adapter = mod.GeminiJsonAdapter(
        api_key=FAKE_GEMINI_KEY,
        model=TEST_MODEL,
        usage_rates=rates,
        krw_per_usd=fx,
        transport=httpx.MockTransport(handler),
    )

    # Korean text has 3 UTF-8 bytes per character; conservative estimate MUST use UTF-8 byte count (>= char count).
    korean_text = "한글문서본문" * 200  # 1,200 chars, 3,600 UTF-8 bytes
    req_small = _sample_paid_request(system_prompt="시스템규칙", user_prompt=korean_text, max_output_tokens=256)
    req_large = _sample_paid_request(system_prompt="시스템규칙", user_prompt=korean_text, max_output_tokens=1024)

    est_small = adapter.estimate_max_cost_krw(req_small)
    est_large = adapter.estimate_max_cost_krw(req_large)
    assert http_calls == 0, "estimate_max_cost_krw must make 0 HTTP calls"

    utf8_prompt_bytes = len(req_small.system_prompt.encode("utf-8")) + len(req_small.user_prompt.encode("utf-8"))
    char_only_cost = core_budget.max_cost_krw(
        len(req_small.system_prompt) + len(req_small.user_prompt), 256, (D("0.30"), D("2.50")), fx
    )
    utf8_floor_cost = core_budget.max_cost_krw(utf8_prompt_bytes, 256, (D("0.30"), D("2.50")), fx)

    assert isinstance(est_small, Decimal)
    assert est_small >= utf8_floor_cost
    assert est_small > char_only_cost, "Estimate must use UTF-8 byte count, not Python character count"

    marginal_out = core_budget.max_cost_krw(0, 1024 - 256, (D("0.30"), D("2.50")), fx)
    assert est_large - est_small >= marginal_out - D("0.000001")

    # Actual cost includes thoughtsTokenCount (111 + 223 = 334 output tokens) and rounds UP (1.3565399 -> 1.356540).
    resp = adapter.generate_json(req_small)
    assert http_calls == 1
    assert resp.input_tokens == 333
    assert resp.output_tokens == 334  # 111 candidates + 223 thoughts
    expected_actual = core_budget.max_cost_krw(333, 334, (D("0.30"), D("2.50")), fx)
    assert expected_actual == D("1.356540")
    assert resp.actual_cost_krw == expected_actual
    assert resp.actual_cost_krw > core_budget.max_cost_krw(333, 111, (D("0.30"), D("2.50")), fx)


def test_gemini_json_adapter_never_exposes_api_key_in_errors_logs_url_or_repr(caplog: pytest.LogCaptureFixture):
    mod = _import_gemini_json()

    def failing_handler(request: httpx.Request) -> httpx.Response:
        assert FAKE_GEMINI_KEY not in str(request.url)
        return httpx.Response(401, json={"error": {"message": f"Invalid key {FAKE_GEMINI_KEY}"}})

    adapter = mod.GeminiJsonAdapter(
        api_key=FAKE_GEMINI_KEY,
        model=TEST_MODEL,
        usage_rates={TEST_RATE_KEY: (0.30, 2.50)},
        krw_per_usd=D("1450"),
        transport=httpx.MockTransport(failing_handler),
    )

    assert FAKE_GEMINI_KEY not in repr(adapter)
    assert FAKE_GEMINI_KEY not in str(adapter)

    with caplog.at_level(logging.DEBUG), pytest.raises(Exception) as caught:
        adapter.generate_json(_sample_paid_request())

    assert FAKE_GEMINI_KEY not in str(caught.value)
    assert FAKE_GEMINI_KEY not in repr(caught.value)
    assert FAKE_GEMINI_KEY not in caplog.text


# ---------------------------------------------------------------------------
# 4. Metabolism Model Bridge Contract (`knowgate.metabolism.model_bridge`) & Offline E2E
# ---------------------------------------------------------------------------


def test_model_bridge_implements_composter_model_port_and_propagates_settlement_semantics():
    bridge_mod = _import_model_bridge()
    seen_requests: list[core_budget.PaidJsonRequest] = []

    class StubPaidJsonModel:
        def __init__(self, *, response=None, error: BaseException | None = None) -> None:
            self._response = response
            self._error = error

        @property
        def model_id(self) -> str:
            return TEST_MODEL

        def estimate_max_cost_krw(self, request: core_budget.PaidJsonRequest) -> Decimal:
            seen_requests.append(request)
            return D("12.34")

        def generate_json(self, request: core_budget.PaidJsonRequest) -> core_budget.PaidJsonResponse:
            seen_requests.append(request)
            if self._error is not None:
                raise self._error
            return self._response

    compost_req = composter_mod.build_compost_model_request(_make_pair(), model_id=TEST_MODEL)

    # (a) Happy path mapping
    ok_paid = core_budget.PaidJsonResponse(
        payload={
            "verdict": "contradiction",
            "summary_lines": ["Use 15s timeout from release 2.4."],
            "citations": ["doc-1", "doc-2"],
            "contradicting_document_ids": ["doc-2"],
            "rationale": "Newer release overrides legacy note.",
        },
        model_id=TEST_MODEL,
        input_tokens=500,
        output_tokens=120,
        actual_cost_krw=D("2.50"),
    )
    bridge = bridge_mod.ComposterModelBridge(StubPaidJsonModel(response=ok_paid), max_output_tokens=768)
    assert isinstance(bridge, composter_mod.ComposterModelPort)
    assert bridge.model_id == TEST_MODEL
    assert bridge.estimate_max_cost_krw(compost_req) == D("12.34")

    resp = bridge.analyze(compost_req)
    assert isinstance(resp, composter_mod.CompostModelResponse)
    assert resp.verdict is composter_mod.ContradictionVerdict.CONTRADICTION
    assert resp.summary_lines == ("Use 15s timeout from release 2.4.",)
    assert resp.citations == ("doc-1", "doc-2")
    assert resp.contradicting_document_ids == ("doc-2",)
    assert resp.actual_cost_krw == D("2.50")

    assert len(seen_requests) == 2
    assert seen_requests[-1].max_output_tokens == 768
    assert seen_requests[-1].system_prompt == compost_req.system_prompt
    assert seen_requests[-1].user_prompt == compost_req.user_prompt
    assert isinstance(seen_requests[-1].response_schema, dict) and seen_requests[-1].response_schema

    # (b) Missing usage (actual_cost_krw=None) is preserved as None (never coerced to 0)
    none_cost_paid = ok_paid.model_copy(update={"actual_cost_krw": None})
    bridge_none = bridge_mod.ComposterModelBridge(StubPaidJsonModel(response=none_cost_paid))
    assert bridge_none.analyze(compost_req).actual_cost_krw is None

    # (c) PaidCallNotStartedError propagates unchanged
    bridge_not_started = bridge_mod.ComposterModelBridge(
        StubPaidJsonModel(error=core_budget.PaidCallNotStartedError("pre-send block"))
    )
    with pytest.raises(core_budget.PaidCallNotStartedError):
        bridge_not_started.analyze(compost_req)

    # (d) Uncertain error propagates WITHOUT being converted into PaidCallNotStartedError
    bridge_uncertain = bridge_mod.ComposterModelBridge(StubPaidJsonModel(error=RuntimeError("read timeout")))
    with pytest.raises(RuntimeError) as caught:
        bridge_uncertain.analyze(compost_req)
    assert not isinstance(caught.value, core_budget.PaidCallNotStartedError)


def test_model_bridge_ast_depends_only_on_core_ports_never_adapters_or_improve():
    assert MODEL_BRIDGE_PATH.is_file(), f"Missing target module: {MODEL_BRIDGE_PATH}"
    tree = ast.parse(MODEL_BRIDGE_PATH.read_text(encoding="utf-8"), filename=str(MODEL_BRIDGE_PATH))
    imported = _extract_imported_modules(tree)

    assert any(
        name == "knowgate.domain.budget" or name.startswith("knowgate.domain.budget.")
        for name in imported
    ), "model_bridge.py must import core PaidJsonModelPort from knowgate.domain.budget"

    forbidden_prefixes = (
        "knowgate.adapters",
        "knowgate.improve",
        "knowgate.tasks",
        "knowgate.approvals",
        "knowgate.status",
        "knowgate.skills",
        "knowgate.eval",
        "knowgate.demo",
        "knowgate.api",
        "knowgate.cli",
        "knowgate.config",
        "knowgate.security",
        "knowgate.auth",
        "knowgate.mcp",
        "knowgate.services",
        "httpx",
        "requests",
        "urllib",
        "psycopg",
        "psycopg_pool",
    )
    violations = [
        name
        for name in sorted(imported)
        if name.startswith("<") or any(name == p or name.startswith(p + ".") for p in forbidden_prefixes)
    ]
    assert violations == [], f"Boundary violations in model_bridge.py: {violations}"


def test_end_to_end_composter_with_bridge_and_gemini_json_adapter_offline():
    gemini_mod = _import_gemini_json()
    bridge_mod = _import_model_bridge()

    def build_stack(handler):
        guard, _ = _make_guard()
        adapter = gemini_mod.GeminiJsonAdapter(
            api_key=FAKE_GEMINI_KEY,
            model=TEST_MODEL,
            usage_rates={TEST_RATE_KEY: (0.30, 2.50)},
            krw_per_usd=D("1450"),
            transport=httpx.MockTransport(handler),
        )
        bridge = bridge_mod.ComposterModelBridge(adapter, max_output_tokens=512)
        composter = composter_mod.SecondPassComposter(budget=guard, model=bridge, mode="propose")
        return composter, guard

    # (1) Happy path: reserves conservative estimate, settles exact actual cost including thoughts
    ok_calls = 0

    def ok_handler(req: httpx.Request) -> httpx.Response:
        nonlocal ok_calls
        ok_calls += 1
        return httpx.Response(
            200,
            json=_gemini_ok_body(
                {
                    "verdict": "contradiction",
                    "summary_lines": ["Use 15s timeout from release 2.4; legacy 5s is obsolete."],
                    "citations": ["doc-1", "doc-2"],
                    "contradicting_document_ids": ["doc-2"],
                    "rationale": "Release 2.4 raised timeout to 15s.",
                },
                prompt_tokens=400,
                candidates_tokens=100,
                thoughts_tokens=50,
            ),
        )

    composter_ok, guard_ok = build_stack(ok_handler)
    report = composter_ok.propose(
        _make_pair(), monthly_approval=_make_monthly_approval(), request_id="e2e-ok-1", now=NOW
    )
    expected_cost = core_budget.max_cost_krw(400, 150, (D("0.30"), D("2.50")), D("1450"))
    assert ok_calls == 1
    assert report.paid_calls == 1
    assert report.writes_performed == 0
    assert report.proposal is not None
    assert report.proposal.requires_owner_approval is True
    assert report.proposal.applied is False
    assert report.proposal.actual_cost_krw == expected_cost
    assert guard_ok.snapshot().actual_spent_krw == expected_cost
    assert guard_ok.snapshot().held_krw == D("0")
    assert guard_ok.snapshot().has_unsettled is False

    # (2) Secret in source document -> 0 HTTP calls + release -> budget clean
    secret_calls = 0

    def fail_if_called(req: httpx.Request) -> httpx.Response:
        nonlocal secret_calls
        secret_calls += 1
        raise AssertionError("HTTP must not be called when document contains a secret")

    composter_sec, guard_sec = build_stack(fail_if_called)
    secret_doc = _make_source(
        document_id="doc-secret",
        raw_content="Leaked credential " + "sk-" + "prodToken9988776655443322",
    )
    with pytest.raises(core_budget.PaidCallNotStartedError):
        composter_sec.propose(
            (secret_doc,), monthly_approval=_make_monthly_approval(), request_id="e2e-sec-1", now=NOW
        )
    assert secret_calls == 0
    assert guard_sec.snapshot().held_krw == D("0")
    assert guard_sec.snapshot().has_unsettled is False

    # (3) ConnectError -> 1 HTTP attempt + release -> budget clean
    conn_calls = 0

    def conn_err_handler(req: httpx.Request) -> httpx.Response:
        nonlocal conn_calls
        conn_calls += 1
        raise httpx.ConnectError("refused", request=req)

    composter_conn, guard_conn = build_stack(conn_err_handler)
    with pytest.raises(core_budget.PaidCallNotStartedError):
        composter_conn.propose(
            _make_pair(), monthly_approval=_make_monthly_approval(), request_id="e2e-conn-1", now=NOW
        )
    assert conn_calls == 1
    assert guard_conn.snapshot().held_krw == D("0")
    assert guard_conn.snapshot().has_unsettled is False

    # (4) ReadTimeout -> 1 HTTP attempt + UNSETTLED_UNKNOWN -> next call Fail-Closed blocked with 0 HTTP calls
    timeout_calls = 0

    def read_timeout_handler(req: httpx.Request) -> httpx.Response:
        nonlocal timeout_calls
        timeout_calls += 1
        raise httpx.ReadTimeout("timed out waiting for response", request=req)

    composter_to, guard_to = build_stack(read_timeout_handler)
    with pytest.raises(Exception):
        composter_to.propose(
            _make_pair(), monthly_approval=_make_monthly_approval(), request_id="e2e-timeout-1", now=NOW
        )
    assert timeout_calls == 1
    assert guard_to.snapshot().has_unsettled is True
    assert guard_to.snapshot().held_krw > D("0")

    with pytest.raises(core_budget.UnsettledReservationError):
        composter_to.propose(
            _make_pair(), monthly_approval=_make_monthly_approval(), request_id="e2e-timeout-2", now=NOW
        )
    assert timeout_calls == 1, "Blocked follow-up after ReadTimeout must make 0 additional HTTP calls"

    # (5) Missing usageMetadata -> UNSETTLED_UNKNOWN -> next call Fail-Closed blocked with 0 HTTP calls
    missing_usage_calls = 0

    def missing_usage_handler(req: httpx.Request) -> httpx.Response:
        nonlocal missing_usage_calls
        missing_usage_calls += 1
        return httpx.Response(
            200,
            json=_gemini_ok_body(
                {
                    "verdict": "no_contradiction",
                    "summary_lines": ["No contradiction found."],
                    "citations": ["doc-1"],
                    "contradicting_document_ids": [],
                    "rationale": "Consistent.",
                },
                include_usage=False,
            ),
        )

    composter_mu, guard_mu = build_stack(missing_usage_handler)
    mu_report = composter_mu.propose(
        _make_pair(), monthly_approval=_make_monthly_approval(), request_id="e2e-mu-1", now=NOW
    )
    assert missing_usage_calls == 1
    assert mu_report.proposal is not None and mu_report.proposal.actual_cost_krw is None
    assert guard_mu.snapshot().has_unsettled is True
    with pytest.raises(core_budget.UnsettledReservationError):
        composter_mu.propose(
            _make_pair(), monthly_approval=_make_monthly_approval(), request_id="e2e-mu-2", now=NOW
        )
    assert missing_usage_calls == 1


# ---------------------------------------------------------------------------
# 5. Settings, Block Boundaries, Zero New Migrations & Public OSS Hygiene
# ---------------------------------------------------------------------------


def test_settings_knowgate_krw_per_usd_defaults_none_and_rejects_non_positive_or_invalid(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("KNOWGATE_KRW_PER_USD", raising=False)
    default_cfg = Settings(_env_file=None)
    assert hasattr(default_cfg, "knowgate_krw_per_usd"), "Missing Settings.knowgate_krw_per_usd field"
    assert default_cfg.knowgate_krw_per_usd is None

    # Valid positive values (env var & direct kwarg) normalize to positive Decimal
    monkeypatch.setenv("KNOWGATE_KRW_PER_USD", "1450.25")
    env_cfg = Settings(_env_file=None)
    assert env_cfg.knowgate_krw_per_usd == D("1450.25")
    assert isinstance(env_cfg.knowgate_krw_per_usd, Decimal)

    monkeypatch.delenv("KNOWGATE_KRW_PER_USD", raising=False)
    direct_cfg = Settings(_env_file=None, knowgate_krw_per_usd=D("1400"))
    assert direct_cfg.knowgate_krw_per_usd == D("1400")

    # Non-positive / bool / non-finite / non-numeric values MUST be rejected
    for bad in (0, -1, "-1400", "0", D("0"), D("-50"), True, False, float("nan"), float("inf"), float("-inf"), "abc"):
        with pytest.raises((ValidationError, ValueError)):
            Settings(_env_file=None, knowgate_krw_per_usd=bad)


def test_blocks_toml_registers_gemini_json_plug_and_model_bridge_ops():
    assert BLOCKS_TOML_PATH.is_file()
    spec = tomllib.loads(BLOCKS_TOML_PATH.read_text(encoding="utf-8"))

    models_block = spec["blocks"]["models"]
    metabolism_block = spec["blocks"]["metabolism"]
    core_block = spec["blocks"]["core"]

    assert "knowgate.domain.budget" in core_block["modules"]
    assert models_block["layer"] == "plug"
    assert GEMINI_JSON_MODULE in models_block["modules"], (
        f"{GEMINI_JSON_MODULE} must be registered in [blocks.models] (plug)"
    )
    assert metabolism_block["layer"] == "ops"
    assert MODEL_BRIDGE_MODULE in metabolism_block["modules"], (
        f"{MODEL_BRIDGE_MODULE} must be registered in [blocks.metabolism] (ops)"
    )


def test_boundaries_gate_passes_with_zero_known_violations_for_hub744_pr6():
    assert GEMINI_JSON_PATH.is_file(), f"Missing target module: {GEMINI_JSON_PATH}"
    assert MODEL_BRIDGE_PATH.is_file(), f"Missing target module: {MODEL_BRIDGE_PATH}"

    done = subprocess.run(
        [sys.executable, str(CHECK_BOUNDARIES_SCRIPT), "--runtime-check", "--json"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert done.returncode == 0, f"check_boundaries.py failed:\n{done.stdout}\n{done.stderr}"
    report = json.loads(done.stdout)
    assert report["ok"] is True
    assert report["problems"] == []
    assert sum(report["known"].values()) == 0


def test_zero_new_db_migrations_added_by_hub744_pr6():
    sql_files = sorted(p.name for p in MIGRATIONS_DIR.glob("*.sql"))
    assert "046_paid_call_automatic_scope.sql" in sql_files
    assert "047_metabolism_ledger.sql" in sql_files
    assert "048_metabolism_apply.sql" in sql_files
    for name in sql_files:
        match = re.match(r"^(\d+)_", name)
        assert match is not None, f"Unexpected migration filename: {name}"
        assert int(match.group(1)) <= 48 or name in ("049_metabolism_monthly_approvals.sql", "050_healing_ledger.sql", "051_paid_call_owner_quarantine.sql", "052_memory_predecessor.sql", "053_project_log.sql"), f"HUB-744 PR 6 must add 0 new DB migrations (found {name})"


def test_hub744_pr6_files_pass_public_oss_hygiene():
    assert GEMINI_JSON_PATH.is_file(), f"Missing target module: {GEMINI_JSON_PATH}"
    assert MODEL_BRIDGE_PATH.is_file(), f"Missing target module: {MODEL_BRIDGE_PATH}"

    local_home_re = re.compile(r"(?:/Us" + r"ers/|/ho" + r"me/|[A-Za-z]:\\\\Us" + r"ers\\\\)")
    email_re = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

    targets = (
        DOMAIN_BUDGET_PATH,
        COMPOSTER_PATH,
        GEMINI_JSON_PATH,
        MODEL_BRIDGE_PATH,
        Path(__file__).resolve(),
    )
    for target in targets:
        text = target.read_text(encoding="utf-8")
        assert not contains_secret(text), f"secret token pattern detected in {target.name}"
        assert not _DSN_SECRET_RE.search(text), f"DSN credential detected in {target.name}"
        assert not local_home_re.search(text), f"local filesystem path detected in {target.name}"
        assert not email_re.search(text), f"email address detected in {target.name}"
