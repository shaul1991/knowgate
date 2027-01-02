"""HUB-744 PR 7B failing contract tests: paid composting execution (`compost --once`),
unsettled budget resolution (`budget resolve`), and host assembly.

Executable failing contract tests written ahead of implementation for HUB-744 PR 7B
(Design doc sections 4.1-4.5 & 6):

1. Structural & Boundary Invariants:
   - Zero new DB migrations beyond `001..049` (exact SHA-256 lock + shallow checkout & post-merge compatibility).
   - New module `knowgate.metabolism.compost_runner` registered in `[blocks.metabolism]` in
     `tools/boundaries/blocks.toml`.
   - Strict LEGO block isolation: `knowgate.metabolism.{compost_runner,composter,model_bridge}` NEVER import
     `knowgate.improve` or `knowgate.adapters`; `knowgate.improve.{budget,monthly_approval}` NEVER import
     `knowgate.metabolism`; full `tools/check_boundaries.py --runtime-check` passes with 0 problems / 0 known.
   - `ComposterModelBridge` default `max_output_tokens >= 2048` (PR 6 Gemini thinking-token safety).
   - MCP tool registry unchanged (`tools/check_invariants.py`) and Public OSS hygiene passes (`contains_secret`).
2. Compost Orchestrator & Proposal Conversion (`knowgate.metabolism.compost_runner`):
   - `build_compost_promotion_spec(compost_proposal, source_proposals, ...)` converts `CompostProposal`
     into a valid `CompostPromotionSpec` anchored on the first cited `COMPOST` `MetabolismProposal`.
   - `CompostRunner.run_once(...)` runs `FirstPassPruner` -> ledger body & eligibility check ->
     per-bundle real-time `MonthlyApprovalPort.get_active_approval(tenant_id, kst_month_key(now))` ->
     `SecondPassComposter.propose(...)` -> `applier.stage_proposals(..., compost_promotions=...)`.
   - Stages into the approval inbox ONLY (NEVER calls `apply_batch`; 0 calls); staged proposals are visible
     via `applier.list_staged`, `applier.list_proposals`, and HTTP `GET /api/v1/metabolism/proposals`.
   - Mid-run revocation: re-queries `get_active_approval` immediately before every bundle; revoking after
     bundle 1 halts bundle 2 with 0 paid calls, preserves bundle 1 staged proposals, and reports
     `stopped_reason == "monthly_approval_revoked"`.
   - Missing, revoked, or wrong-month approval -> `ApprovalRequiredError`, 0 paid calls, 0 writes.
   - Any `UNSETTLED_UNKNOWN` reservation (even from a prior KST month) -> `UnsettledReservationError`, 0 paid calls.
   - Excludes uncompleted (`completed_at=None`), bodyless (`get_body is None`), and incinerated documents;
     `off` / `observe` modes perform 0 paid calls and 0 writes; `max_bundles` bounds bundles and rejects `< 1`.
3. Budget Unsettled Resolution (`MonthlyBudgetGuard.resolve_unsettled` in `knowgate.improve.budget`):
   - Validates `reservation_id`, `actual_krw` (`Decimal >= 0`, finite, non-bool), and `reason` (required,
     non-blank, secret-free when `actual_krw == 0`) BEFORE touching the store.
   - Transitions strictly `UNSETTLED_UNKNOWN -> SETTLED` inside the tenant transaction (rejects unknown,
     cross-tenant, `PENDING`, `RELEASED`, and already-`SETTLED` reservations with `ReservationStateError`, 0 writes).
   - Immediately unblocks `MonthlyBudgetGuard.reserve(...)` for the tenant.
4. CLI `knowgate metabolism compost --once` (`knowgate.cli`):
   - Options: `--once` (required), `--tenant-id`/`--tenant`, `--workspace-id`/`--workspace`,
     `--max-bundles` (>= 1), `--json`.
   - Negative contract: forbids `--approval-id`, `--approval-cap`, `--monthly-approval`, `--cap-krw`, `--apply`, etc.
   - Fail-closed exit `2` with 0 DB connects & 0 paid calls for `off`, `observe`, non-Postgres, missing
     `KNOWGATE_KRW_PER_USD`, missing model rate in `KNOWGATE_USAGE_RATES`, missing `GEMINI_API_KEY`, missing `--once`.
   - Fail-closed exit `2` with 0 paid calls for missing/revoked approval or `UNSETTLED_UNKNOWN` (stderr mentions
     `budget resolve`), with sanitized errors (`_without_row_values`, no `DETAIL`/API key/raw content leak).
   - Host assembly wires `MonthlyBudgetGuard`, `PostgresMonthlyApprovalStore`, `GeminiJsonAdapter`,
     `ComposterModelBridge` (`maxOutputTokens >= 2048`), `SecondPassComposter`, `PostgresMetabolismApplier`,
     and `CompostRunner`; `--json` reports `staged_count`, `staged_proposal_ids`, `bundles_processed`,
     `paid_calls`, `spent_krw`, `applied: false`.
5. CLI `knowgate metabolism budget resolve <reservation_id> --actual-krw <amount>` (`knowgate.cli`):
   - Options: positional `reservation_id`, `--actual-krw` (required), `--reason` (required when 0),
     `--tenant-id`/`--tenant`, `--json`.
   - Fail-closed exit `2` with 0 DB connects for `off`, `observe`, non-Postgres, invalid `--actual-krw`,
     or missing/blank/secret `--reason` on 0 KRW.
   - Rejects unknown, cross-tenant, `PENDING`, `RELEASED`, and already-`SETTLED` with exit `2` and 0 writes.
   - Resolves `UNSETTLED_UNKNOWN -> SETTLED` (exit `0`, `--json` report) and immediately unblocks `compost --once`.
6. Live Docker PG16 Forced RLS integration (`knowgate_app`, 001..049, skips cleanly when PG env is unset).

Zero external network calls and zero paid API calls are performed by this test suite.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import importlib
import importlib.util
import inspect
import json
import os
import re
import subprocess
import sys
import tomllib
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Self
from uuid import uuid4

import httpx
import hub_pg
import psycopg
import pytest
from auth_helpers import PEPPER, make_service
from cycle_pg import apply_migrations
from fastapi import FastAPI
from fastapi.testclient import TestClient
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from knowgate import cli as cli_mod
from knowgate.adapters.ai import gemini_json as gemini_json_mod
from knowgate.adapters.ai.deterministic import DeterministicEmbeddingAdapter
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.api.app import create_app
from knowgate.config import Settings
from knowgate.domain import budget as core_budget
from knowgate.domain import metabolism as dom
from knowgate.domain.models import DocumentRecord, DocumentStatus, KnowledgeTier
from knowgate.domain.secret_text import contains_secret
from knowgate.improve import budget as improve_budget
from knowgate.improve import monthly_approval as monthly_approval_mod
from knowgate.mcp import server as mcp_server_mod
from knowgate.metabolism import apply as apply_mod
from knowgate.metabolism import composter as composter_mod
from knowgate.metabolism import ledger as ledger_mod
from knowgate.metabolism import signals as signals_mod
from knowgate.metabolism import web as web_mod
from knowgate.metabolism.apply import (
    CompostPromotionSpec,
    InMemoryMetabolismApplier,
    PostgresMetabolismApplier,
)
from knowgate.metabolism.composter import (
    COMPOSTER_CALLER_PATH,
    CompostProposal,
    CompostSourceDocument,
    ContradictionVerdict,
    SecondPassComposter,
)
from knowgate.metabolism.ledger import (
    InMemoryMetabolismLedger,
    MetabolismMode,
    PostgresMetabolismLedger,
)
from knowgate.metabolism.model_bridge import ComposterModelBridge
from knowgate.metabolism.pruner import FirstPassPruner
from knowgate.metabolism.signals import (
    DocumentCandidateInput,
    InMemoryMetabolismSignalReader,
)

ROOT = Path(__file__).resolve().parents[1]
MIGRATIONS_DIR = ROOT / "db" / "migrations"
MIGRATION_049_NAME = "049_metabolism_monthly_approvals.sql"
MIGRATION_050_NAME = "050_healing_ledger.sql"  # added by HUB-778 PR 2
MIGRATION_051_NAME = "051_paid_call_owner_quarantine.sql"
MIGRATION_052_NAME = "052_memory_predecessor.sql"
MIGRATION_053_NAME = "053_project_log.sql"
# SHA-256 over sorted "<name> <file-sha256>\n" lines for db/migrations/001..049*.sql.
MIGRATIONS_001_049_SHA256 = "0f207b90043c9833b032e9badc32a17c00e2690526f5b4b24f1896904df32e1f"

COMPOST_RUNNER_MODULE = "knowgate.metabolism.compost_runner"
COMPOST_RUNNER_PATH = ROOT / "src" / "knowgate" / "metabolism" / "compost_runner.py"
COMPOSTER_PATH = ROOT / "src" / "knowgate" / "metabolism" / "composter.py"
MODEL_BRIDGE_PATH = ROOT / "src" / "knowgate" / "metabolism" / "model_bridge.py"
IMPROVE_BUDGET_PATH = ROOT / "src" / "knowgate" / "improve" / "budget.py"
MONTHLY_APPROVAL_PATH = ROOT / "src" / "knowgate" / "improve" / "monthly_approval.py"
CLI_PATH = ROOT / "src" / "knowgate" / "cli.py"
BLOCKS_TOML_PATH = ROOT / "tools" / "boundaries" / "blocks.toml"
CHECK_BOUNDARIES_SCRIPT = ROOT / "tools" / "check_boundaries.py"
CHECK_INVARIANTS_SCRIPT = ROOT / "tools" / "check_invariants.py"

URL = "https://kg.example.com"
OWNER = "owner@example.com"
PROPOSALS_PATH = "/api/v1/metabolism/proposals"
AGENT_GRANT = "agent-grant-synthetic-pr7b-0123456789abcdef"

TEST_MODEL = "gemini-3.8-flash"
TEST_RATE_KEY = f"gemini/{TEST_MODEL}"
TEST_RATES: dict[str, tuple[float, float]] = {TEST_RATE_KEY: (0.15, 0.60)}
TEST_KRW_PER_USD = Decimal(1450)
DEFAULT_ESTIMATE_KRW = Decimal("5.00")
DEFAULT_ACTUAL_KRW = Decimal("1.25")
DEFAULT_CAP_KRW = Decimal(2000)
DEFAULT_UNSETTLED_ESTIMATE_KRW = Decimal(25)
# Dynamically assembled synthetic credential values so raw test source stays hygiene-clean.
FAKE_GEMINI_KEY = "test-gem-cred-" + "pr7b-998877665544"
CANARY_SECRET = "sk" + "-proj-" + "pr7bsecretcanary0123456789abcdef"

# 2026-12-15 12:00 UTC == 2026-12-15 21:00 KST -> month_kst == "2026-12"
NOW = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)
PREV_MONTH_NOW = datetime(2026, 11, 20, 12, 0, tzinfo=UTC)
MONTH_KST = "2026-12"
OTHER_MONTH_KST = "2027-01"
DAY = timedelta(days=1)
D = Decimal
_REAL_HTTPX_CLIENT = httpx.Client


def _fresh_tenant(prefix: str = "hub744-pr7b") -> str:
    return f"{prefix}-{uuid4().hex[:12]}"


def _settings(**overrides: Any) -> Settings:
    return Settings(_env_file=None, **overrides)


def _compost_settings(tenant_id: str, **overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "knowgate_storage_backend": "postgres",
        "metabolism_mode": "propose",
        "knowgate_default_tenant": tenant_id,
        "knowgate_default_workspace": "ws-compost",
        "gemini_chat_model": TEST_MODEL,
        "gemini_api_key": FAKE_GEMINI_KEY,
        "knowgate_usage_rates": TEST_RATES,
        "knowgate_krw_per_usd": TEST_KRW_PER_USD,
    }
    base.update(overrides)
    return _settings(**base)


def _import_compost_runner():
    return importlib.import_module(COMPOST_RUNNER_MODULE)


def _load_script(module_name: str, path: Path):
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _invoke_cli(argv: list[str], cfg: Settings) -> int:
    try:
        return cli_mod.main(argv, cfg)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2


def _require_metabolism_subcommand(cfg: Settings, *path: str) -> argparse.ArgumentParser:
    parser = cli_mod._build_parser(cfg)
    top_sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    current = top_sub.choices["metabolism"]
    for part in path:
        sub = next((a for a in current._actions if isinstance(a, argparse._SubParsersAction)), None)
        assert sub is not None and part in sub.choices, (
            f"CLI must register `knowgate metabolism {' '.join(path)}` (missing {part!r})"
        )
        current = sub.choices[part]
    return current


def _extract_imported_modules(tree: ast.AST, *, package: str) -> set[str]:
    """Return runtime-imported module names (excluding TYPE_CHECKING-only blocks)."""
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
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level > 1:
                found.add(f"<relative-parent-level-{node.level}>")
            elif node.level == 1 and node.module:
                found.add(f"{package}.{node.module}")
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


class _ContextInMemoryRepo(InMemoryKnowledgeRepository):
    """InMemoryKnowledgeRepository with no-op context manager for offline CLI tests."""

    def open(self) -> None:
        return None

    def close(self) -> None:
        return None

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info: object) -> None:
        return None


class _FakePgError(psycopg.DatabaseError):
    """Simulates a PostgreSQL error carrying sensitive row values inside DETAIL."""

    def __init__(self, primary: str, detail: str) -> None:
        super().__init__(f"{primary}\nDETAIL: {detail}")
        self._diag = SimpleNamespace(message_primary=primary, message_detail=detail)

    @property
    def diag(self) -> Any:
        return self._diag


class _SpyApplier(InMemoryMetabolismApplier):
    """InMemoryMetabolismApplier that records stage calls and fails if apply_batch is ever called."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.stage_calls: list[tuple[str, tuple[str, ...], dict[str, CompostPromotionSpec]]] = []
        self.apply_calls: int = 0

    def stage_proposals(
        self,
        tenant_id: str,
        proposals,
        *,
        compost_promotions=None,
    ):
        self.stage_calls.append(
            (tenant_id, tuple(p.proposal_id for p in proposals), dict(compost_promotions or {}))
        )
        return super().stage_proposals(tenant_id, proposals, compost_promotions=compost_promotions)

    def apply_batch(self, *args: Any, **kwargs: Any):
        self.apply_calls += 1
        raise AssertionError("Compost runner / CLI MUST NEVER call apply_batch (staging inbox only)")


class _SpyApprovalStore(monthly_approval_mod.InMemoryMonthlyApprovalStore):
    """InMemoryMonthlyApprovalStore that counts every get_active_approval lookup."""

    def __init__(self) -> None:
        super().__init__()
        self.lookups: list[tuple[str, str, core_budget.BudgetScope]] = []

    def get_active_approval(
        self,
        tenant_id: str,
        month_kst: str,
        *,
        scope: core_budget.BudgetScope = core_budget.BudgetScope.METABOLISM,
    ) -> core_budget.MonthlyPreApproval | None:
        self.lookups.append((tenant_id, month_kst, scope))
        return super().get_active_approval(tenant_id, month_kst, scope=scope)


class _FakePaidJsonModel:
    """Offline PaidJsonModelPort stub. Never touches the network."""

    def __init__(
        self,
        *,
        model_id: str = TEST_MODEL,
        estimate_krw: Decimal = DEFAULT_ESTIMATE_KRW,
        actual_krw: Decimal = DEFAULT_ACTUAL_KRW,
        on_call: Callable[[core_budget.PaidJsonRequest, list[str]], dict[str, Any]] | None = None,
    ) -> None:
        self._model_id = model_id
        self._estimate_krw = estimate_krw
        self._actual_krw = actual_krw
        self._on_call = on_call
        self.estimate_calls: list[core_budget.PaidJsonRequest] = []
        self.generate_calls: list[core_budget.PaidJsonRequest] = []

    @property
    def model_id(self) -> str:
        return self._model_id

    def estimate_max_cost_krw(self, request: core_budget.PaidJsonRequest) -> Decimal:
        self.estimate_calls.append(request)
        return self._estimate_krw

    def generate_json(self, request: core_budget.PaidJsonRequest) -> core_budget.PaidJsonResponse:
        self.generate_calls.append(request)
        doc_ids = re.findall(r'<doc id="([^"]+)">', request.user_prompt)
        if self._on_call is not None:
            payload = self._on_call(request, doc_ids)
        else:
            payload = {
                "verdict": ContradictionVerdict.NO_CONTRADICTION.value,
                "summary_lines": [f"Consolidated working note lesson for {', '.join(doc_ids)}."],
                "citations": doc_ids,
                "contradicting_document_ids": [],
                "rationale": "Synthesized completed working documents.",
            }
        return core_budget.PaidJsonResponse(
            payload=payload,
            model_id=self._model_id,
            input_tokens=120,
            output_tokens=60,
            actual_cost_krw=self._actual_krw,
        )


def _gemini_ok_response(doc_ids: list[str], *, summary_line: str | None = None) -> httpx.Response:
    line = summary_line or "Consolidated evergreen lesson from completed working notes."
    inner = {
        "verdict": ContradictionVerdict.NO_CONTRADICTION.value,
        "summary_lines": [line],
        "citations": doc_ids,
        "contradicting_document_ids": [],
        "rationale": "Completed working documents summarized into one lesson.",
    }
    body = {
        "candidates": [{"content": {"parts": [{"text": json.dumps(inner)}]}}],
        "usageMetadata": {
            "promptTokenCount": 140,
            "candidatesTokenCount": 50,
            "thoughtsTokenCount": 30,
        },
    }
    return httpx.Response(200, json=body)


def _patch_gemini_transport(
    monkeypatch: pytest.MonkeyPatch,
    handler: Callable[[httpx.Request], httpx.Response],
) -> list[httpx.Request]:
    """Intercept GeminiJsonAdapter's httpx.Client so 0 real network requests can ever leave the process."""
    captured: list[httpx.Request] = []
    real_client_cls = _REAL_HTTPX_CLIENT

    def _wrapped_handler(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        return handler(request)

    transport = httpx.MockTransport(_wrapped_handler)

    def _fake_client(*args: Any, **kwargs: Any) -> httpx.Client:
        kwargs["transport"] = transport
        return real_client_cls(*args, **kwargs)

    monkeypatch.setattr(gemini_json_mod.httpx, "Client", _fake_client)
    return captured


def _make_memory_doc(
    repo: InMemoryKnowledgeRepository,
    ledger: InMemoryMetabolismLedger,
    *,
    tenant_id: str,
    workspace_id: str = "ws-compost",
    title: str = "Completed Task Note",
    raw_content: str = "Completed rollout checklist: keep worker timeout at 15s.",
    source_type: str = "mcp_memory",
    knowledge_kind: dom.KnowledgeKind = dom.KnowledgeKind.WORKING,
    occurred_at: datetime = NOW - 25 * DAY,
    completed_at: datetime | None = NOW - 20 * DAY,
    scope_labels: dict[str, str] | None = None,
    tier: KnowledgeTier = KnowledgeTier.PERSONAL,
    owner_id: str = OWNER,
    allowed_roles: list[str] | None = None,
) -> tuple[DocumentRecord, DocumentCandidateInput]:
    doc = DocumentRecord(
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        title=title,
        tier=tier,
        owner_id=owner_id,
        allowed_roles=allowed_roles or [],
        scope_labels=scope_labels or {},
        source_type=source_type,
        source_filename=f"notes/{uuid4().hex[:8]}.md",
        raw_content=raw_content if source_type in dom.SOURCES_WITH_BODY else None,
        created_at=occurred_at,
        updated_at=occurred_at,
    )
    chunks = MarkdownFileConnector().parse_and_chunk(doc, raw_content, DeterministicEmbeddingAdapter())
    repo.save_document(doc, chunks)
    event = ledger.record_document_saved(
        doc,
        raw_content=raw_content,
        knowledge_kind=knowledge_kind,
        occurred_at=occurred_at,
        completed_at=completed_at,
    )
    assert event is not None
    candidate = DocumentCandidateInput(
        document_id=str(doc.id),
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        content_fingerprint=event.content_fingerprint,
        knowledge_kind=knowledge_kind,
        status=dom.Room2Status.ACTIVE,
        access=dom.access_of(doc),
        last_verified_at=occurred_at,
        updated_at=occurred_at,
        completed_at=completed_at,
    )
    return doc, candidate


def _seed_unsettled_reservation(
    guard: improve_budget.MonthlyBudgetGuard,
    *,
    tenant_id: str,
    month_kst: str = MONTH_KST,
    cap_krw: Decimal = DEFAULT_CAP_KRW,
    estimate_krw: Decimal = DEFAULT_UNSETTLED_ESTIMATE_KRW,
) -> core_budget.BudgetReservation:
    approval = core_budget.MonthlyPreApproval(
        approval_id=f"mapp-{uuid4().hex[:8]}",
        tenant_id=tenant_id,
        scope=core_budget.BudgetScope.METABOLISM,
        month_kst=month_kst,
        cap_krw=cap_krw,
    )
    held = guard.reserve(
        core_budget.BudgetReservationRequest(
            tenant_id=tenant_id,
            caller_path=COMPOSTER_CALLER_PATH,
            model_id=TEST_MODEL,
            max_estimated_krw=estimate_krw,
            is_automatic=True,
            approval_id=approval.approval_id,
            request_id=f"req-unsettled-{uuid4().hex[:10]}",
            budget_scope=core_budget.BudgetScope.METABOLISM,
            monthly_approval=approval,
        )
    )
    unsettled = guard.settle(held.reservation_id, None)
    assert unsettled.status is core_budget.ReservationStatus.UNSETTLED_UNKNOWN
    return unsettled


def _build_memory_web_app(tenant_id: str, *, applier: InMemoryMetabolismApplier):
    auth, *_ = make_service(tenant_id=tenant_id)
    app = FastAPI()
    web_mod.register_metabolism_routes(
        app,
        auth=auth,
        applier=applier,
        owner=(tenant_id, OWNER),
        public_url=URL,
    )
    client = TestClient(app, base_url=URL)

    def send(method: str, path: str, body=None, *, email: str | None = OWNER):
        headers = {"Authorization": f"Bearer {auth.open_manage_session(email).session}"} if email else {}
        given = {"json": {} if body is None else body} if method == "POST" else {}
        return client.request(method, path, headers=headers, **given)

    return SimpleNamespace(app=app, auth=auth, client=client, send=send)


def _build_pg_inbox_app(dsn: str, tenant_id: str):
    auth, *_ = make_service(tenant_id=tenant_id)
    grant_map = {
        AGENT_GRANT: {
            "user_id": OWNER,
            "tenant_id": tenant_id,
            "roles": ["sec_admin"],
            "allow_approvals": True,
        }
    }
    values: dict[str, Any] = {
        "knowgate_storage_backend": "postgres",
        "knowgate_database_url": dsn,
        "knowgate_auth_mode": "token",
        "knowgate_default_tenant": tenant_id,
        "knowgate_auth_email_enabled": True,
        "knowgate_auth_email_domains": "example.com",
        "knowgate_auth_pepper": PEPPER,
        "knowgate_smtp_host": "smtp.example.com",
        "knowgate_smtp_from": "kg@example.com",
        "knowgate_public_base_url": URL,
        "approval_owner_tenant": tenant_id,
        "approval_owner_email": OWNER,
        "metabolism_mode": "propose",
        "knowgate_embed_provider": "deterministic",
        "knowgate_chat_provider": "deterministic",
    }
    values["knowgate_api_" + "tokens"] = json.dumps(grant_map)
    app = create_app(Settings(_env_file=None, **values), email_auth=auth)
    client = TestClient(app, base_url=URL)

    def send(method: str, path: str, body=None, *, email: str | None = OWNER):
        headers = {"Authorization": f"Bearer {auth.open_manage_session(email).session}"} if email else {}
        given = {"json": {} if body is None else body} if method == "POST" else {}
        return client.request(method, path, headers=headers, **given)

    return SimpleNamespace(app=app, auth=auth, client=client, send=send)


@pytest.fixture(scope="module")
def pg_admin_url() -> str:
    return (
        os.getenv(hub_pg.ADMIN_ENV)
        or os.getenv("KNOWGATE_TASK_HUB_PG_ADMIN_URL")
        or os.getenv("KNOWGATE_LIVE_PG_URL")
        or os.getenv("KNOWGATE_TEST_PG_URL")
        or hub_pg.missing_postgres()
    )


@pytest.fixture(scope="module")
def pg_base(pg_admin_url: str):
    """Disposable PG16 database with all 001..049 migrations applied (non-superuser knowgate_app Forced RLS)."""
    migrations = [p.name for p in sorted(hub_pg.MIGRATIONS.glob("*.sql")) if p.name <= "049_zzzz"]
    assert "046_paid_call_automatic_scope.sql" in migrations
    assert "047_metabolism_ledger.sql" in migrations
    assert "048_metabolism_apply.sql" in migrations
    assert MIGRATION_049_NAME in migrations
    with hub_pg.provisioned_dsn(pg_admin_url) as dsn:
        admin_dsn = make_conninfo(pg_admin_url, dbname=conninfo_to_dict(dsn)["dbname"])
        apply_migrations(pg_admin_url, dsn, *migrations)
        with psycopg.connect(admin_dsn, autocommit=True) as admin, PostgresKnowledgeRepository(dsn) as repo:
            yield SimpleNamespace(dsn=dsn, admin=admin, repo=repo, admin_url=pg_admin_url)


# ---------------------------------------------------------------------------
# 1. Structural, Boundary, Migration, MCP & Hygiene Invariants
# ---------------------------------------------------------------------------


def test_pr7b_zero_new_migrations_001_049_untouched_and_shallow_checkout_compatible():
    # Needs no git ref: works on shallow PR checkouts (no origin/main) and after merge to main.
    listing = "".join(
        f"{path.name} {hashlib.sha256(path.read_bytes()).hexdigest()}\n"
        for path in sorted(MIGRATIONS_DIR.glob("*.sql")) if path.name not in (MIGRATION_050_NAME, MIGRATION_051_NAME, MIGRATION_052_NAME, MIGRATION_053_NAME)
    )
    assert hashlib.sha256(listing.encode()).hexdigest() == MIGRATIONS_001_049_SHA256, (
        "PR 7B must add 0 new migrations and leave db/migrations/001..049*.sql byte-for-byte untouched"
    )

    invariants = _load_script("knowgate_check_invariants_pr7b", CHECK_INVARIANTS_SCRIPT)
    has_main = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", "origin/main^{commit}"],
        cwd=ROOT,
        capture_output=True,
        check=False,
    ).returncode == 0
    base = "origin/main" if has_main else "HEAD"
    path_049 = f"db/migrations/{MIGRATION_049_NAME}"
    immutable_problems, added_migrations = invariants.check_migrations(base, None)
    assert immutable_problems == [], f"Existing migrations must not be modified: {immutable_problems}"
    added_migrations = [path for path in added_migrations if path not in (
        f"db/migrations/{MIGRATION_050_NAME}", f"db/migrations/{MIGRATION_051_NAME}", f"db/migrations/{MIGRATION_052_NAME}", f"db/migrations/{MIGRATION_053_NAME}")]
    assert added_migrations == ([] if path_049 in invariants.migrations(base) else [path_049]), (
        f"PR 7B must add 0 migrations beyond 049, found: {added_migrations}"
    )


def test_pr7b_lego_block_boundaries_no_cross_ops_or_adapter_imports():
    assert COMPOST_RUNNER_PATH.is_file(), f"Missing target module: {COMPOST_RUNNER_PATH}"
    spec = tomllib.loads(BLOCKS_TOML_PATH.read_text(encoding="utf-8"))

    metabolism_block = spec["blocks"]["metabolism"]
    assert metabolism_block["layer"] == "ops"
    assert COMPOST_RUNNER_MODULE in metabolism_block["modules"], (
        f"{COMPOST_RUNNER_MODULE} must be registered under [blocks.metabolism].modules in tools/boundaries/blocks.toml"
    )

    # 1) metabolism/{compost_runner,composter,model_bridge} MUST NEVER import improve, adapters, or sibling ops/host.
    forbidden_for_metabolism = (
        "knowgate.improve",
        "knowgate.adapters",
        "knowgate.approvals",
        "knowgate.tasks",
        "knowgate.status",
        "knowgate.skills",
        "knowgate.eval",
        "knowgate.demo",
        "knowgate.api",
        "knowgate.cli",
        "knowgate.config",
        "knowgate.security",
        "httpx",
        "psycopg",
        "fastapi",
    )
    for path in (COMPOST_RUNNER_PATH, COMPOSTER_PATH, MODEL_BRIDGE_PATH):
        imports = _extract_imported_modules(
            ast.parse(path.read_text(encoding="utf-8")),
            package="knowgate.metabolism",
        )
        violations = [
            m for m in sorted(imports)
            if m.startswith("<") or any(m == p or m.startswith(p + ".") for p in forbidden_for_metabolism)
        ]
        assert violations == [], f"Forbidden imports in {path.name}: {violations}"

    # 2) improve/{budget,monthly_approval} MUST NEVER import knowgate.metabolism.
    for path in (IMPROVE_BUDGET_PATH, MONTHLY_APPROVAL_PATH):
        imports = _extract_imported_modules(
            ast.parse(path.read_text(encoding="utf-8")),
            package="knowgate.improve",
        )
        violations = [
            m for m in sorted(imports)
            if m.startswith(("<", "knowgate.metabolism.")) or m == "knowgate.metabolism"
        ]
        assert violations == [], f"improve block must never import metabolism ({path.name}): {violations}"

    # 3) Full boundary gate with --runtime-check passes with 0 problems and 0 known violations.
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
    assert report["ok"] is True and report["problems"] == [] and sum(report["known"].values()) == 0


def test_pr7b_mcp_tools_unchanged_and_public_oss_hygiene():
    assert COMPOST_RUNNER_PATH.is_file(), f"Missing target module: {COMPOST_RUNNER_PATH}"
    invariants = _load_script("knowgate_check_invariants_mcp_pr7b", CHECK_INVARIANTS_SCRIPT)
    assert invariants.check_mcp(None) == [], f"MCP invariants violated: {invariants.check_mcp(None)}"
    all_tool_names = set(invariants.REGISTERED_TOOLS) | {t["name"] for t in mcp_server_mod.TOOLS_SPEC}
    leaked = [
        name for name in sorted(all_tool_names)
        if any(tok in name.lower() for tok in ("compost", "budget", "metabolism", "monthly"))
    ]
    assert leaked == [], f"Compost / budget tools must NEVER be exposed via MCP: {leaked}"

    local_home_re = re.compile(r"(?:/Us" + r"ers/|/ho" + r"me/|[A-Za-z]:\\\\Us" + r"ers\\\\)")
    email_re = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
    rfc2606_domains = frozenset({"example.com", "example.org", "example.net", "example.invalid"})

    for target in (
        COMPOST_RUNNER_PATH,
        COMPOSTER_PATH,
        MODEL_BRIDGE_PATH,
        IMPROVE_BUDGET_PATH,
        CLI_PATH,
        Path(__file__).resolve(),
    ):
        text = target.read_text(encoding="utf-8")
        assert not contains_secret(text), f"secret pattern detected in {target.name}"
        assert not local_home_re.search(text), f"local filesystem path detected in {target.name}"
        bad_emails = [m.group(0) for m in email_re.finditer(text) if m.group(1).lower() not in rfc2606_domains]
        assert bad_emails == [], f"non-RFC2606 email detected in {target.name}: {bad_emails}"


def test_composter_model_bridge_default_max_output_tokens_safe_for_thinking_models():
    """PR 6 official-docs finding: Gemini thinking tokens count against maxOutputTokens,
    so the default must be >= 2048 to avoid truncating structured JSON output."""
    param = inspect.signature(ComposterModelBridge.__init__).parameters["max_output_tokens"]
    assert isinstance(param.default, int) and param.default >= 2048, (
        f"ComposterModelBridge default max_output_tokens must be >= 2048 for thinking models, got {param.default!r}"
    )

    fake_paid = _FakePaidJsonModel()
    bridge = ComposterModelBridge(fake_paid)
    access = dom.AccessEnvelope(
        tenant_id="tenant-tok",
        workspace_id="ws-tok",
        tier=KnowledgeTier.PERSONAL,
        owner_id=OWNER,
    )
    content = "Completed task note for token cap check."
    src = CompostSourceDocument(
        document_id="doc-tok-1",
        content_fingerprint=dom.fingerprint_content(content),
        knowledge_kind=dom.KnowledgeKind.WORKING,
        access=access,
        raw_content=content,
    )
    req = composter_mod.build_compost_model_request([src], model_id=TEST_MODEL)
    bridge.estimate_max_cost_krw(req)
    bridge.analyze(req)
    assert fake_paid.estimate_calls[-1].max_output_tokens >= 2048
    assert fake_paid.generate_calls[-1].max_output_tokens >= 2048


# ---------------------------------------------------------------------------
# 2. Compost Proposal Conversion & Orchestrator (`knowgate.metabolism.compost_runner`)
# ---------------------------------------------------------------------------


def test_build_compost_promotion_spec_converts_and_stages_without_apply_batch():
    mod = _import_compost_runner()
    assert hasattr(mod, "build_compost_promotion_spec"), "Missing build_compost_promotion_spec"

    tenant_id = _fresh_tenant("spec")
    repo = InMemoryKnowledgeRepository()
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    applier = _SpyApplier(
        repo,
        ledger,
        mode=MetabolismMode.PROPOSE,
        connector=MarkdownFileConnector(),
        embedder=DeterministicEmbeddingAdapter(),
    )

    doc1, cand1 = _make_memory_doc(
        repo, ledger, tenant_id=tenant_id, title="Note A", raw_content="First completed working note alpha."
    )
    doc2, cand2 = _make_memory_doc(
        repo, ledger, tenant_id=tenant_id, title="Note B", raw_content="Second completed working note beta."
    )
    pruner = FirstPassPruner(
        InMemoryMetabolismSignalReader(documents=[cand1, cand2], mode=MetabolismMode.PROPOSE),
        mode=MetabolismMode.PROPOSE,
    )
    prune_report = pruner.run(tenant_id, now=NOW)
    source_proposals = tuple(p for p in prune_report.proposals if p.recommended_action is dom.MetabolismAction.COMPOST)
    assert len(source_proposals) == 2

    cited_ids = tuple(sorted((str(doc1.id), str(doc2.id))))
    summary = dom.CompostSummary(
        summary_lines=("Always keep worker timeout at 15s across alpha and beta.",),
        source_document_ids=cited_ids,
        access=dom.access_of(doc1),
    )
    compost_proposal = CompostProposal(
        proposal_id=dom.fingerprint_content("synthetic-compost-proposal"),
        tenant_id=tenant_id,
        workspace_id=doc1.workspace_id,
        verdict=ContradictionVerdict.DUPLICATE_CONSOLIDATE,
        summary=summary,
        citations=cited_ids,
        contradicting_document_ids=(),
        rationale="Two working notes share the same lesson.",
        budget_reservation_id="res-spec-1",
        actual_cost_krw=D("1.25"),
    )

    spec = mod.build_compost_promotion_spec(compost_proposal, source_proposals)
    assert isinstance(spec, CompostPromotionSpec)
    by_doc = {p.document_id: p for p in source_proposals}
    assert spec.proposal_id == by_doc[cited_ids[0]].proposal_id
    assert spec.summary == summary
    assert spec.knowledge_kind is dom.KnowledgeKind.EVERGREEN
    assert spec.title.strip() != ""

    # Invalid inputs fail closed with ValueError.
    with pytest.raises(ValueError):
        mod.build_compost_promotion_spec(compost_proposal, ())
    with pytest.raises(ValueError):
        mod.build_compost_promotion_spec(compost_proposal, [source_proposals[0]])  # missing 2nd cited doc

    # Staging with the generated CompostPromotionSpec succeeds without calling apply_batch.
    staged = applier.stage_proposals(tenant_id, source_proposals, compost_promotions={spec.proposal_id: spec})
    assert len(staged) == 2
    assert applier.apply_calls == 0

    staged_items = applier.list_staged(tenant_id)
    attached = [item.compost_promotion for item in staged_items if item.compost_promotion is not None]
    assert attached == [spec]

    box = _build_memory_web_app(tenant_id, applier=applier)
    resp = box.send("GET", PROPOSALS_PATH)
    assert resp.status_code == 200
    body = resp.json()
    assert {p["proposal_id"] for p in body["proposals"]} == {p.proposal_id for p in source_proposals}
    with_promo = [p for p in body["proposals"] if p["compost_promotion"] is not None]
    assert len(with_promo) == 1
    assert with_promo[0]["compost_promotion"]["proposal_id"] == spec.proposal_id


def test_compost_runner_propose_stages_only_never_calls_apply_batch_and_exposes_in_inbox():
    mod = _import_compost_runner()
    tenant_id = _fresh_tenant("run-ok")
    repo = InMemoryKnowledgeRepository()
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    applier = _SpyApplier(
        repo,
        ledger,
        mode=MetabolismMode.PROPOSE,
        connector=MarkdownFileConnector(),
        embedder=DeterministicEmbeddingAdapter(),
    )
    approvals = _SpyApprovalStore()
    approvals.issue_approval(
        tenant_id, month_kst=MONTH_KST, cap_krw=D("2000"), actor=OWNER, reason="dec compost", now=NOW
    )

    doc1, cand1 = _make_memory_doc(
        repo, ledger, tenant_id=tenant_id, title="Note 1", raw_content="Completed runbook note 1: verify cache TTL."
    )
    doc2, cand2 = _make_memory_doc(
        repo, ledger, tenant_id=tenant_id, title="Note 2", raw_content="Completed runbook note 2: TTL is 300s."
    )
    pruner = FirstPassPruner(
        InMemoryMetabolismSignalReader(documents=[cand1, cand2], mode=MetabolismMode.PROPOSE),
        mode=MetabolismMode.PROPOSE,
    )
    budget_store = improve_budget.MemoryBudgetStore(clock=lambda: NOW)
    guard = improve_budget.MonthlyBudgetGuard(budget_store, tenant_id)
    fake_paid = _FakePaidJsonModel(actual_krw=D("2.50"))
    bridge = ComposterModelBridge(fake_paid)
    composter = SecondPassComposter(budget=guard, model=bridge, mode=MetabolismMode.PROPOSE)

    runner = mod.CompostRunner(
        pruner=pruner,
        ledger=ledger,
        composter=composter,
        applier=applier,
        monthly_approvals=approvals,
        mode=MetabolismMode.PROPOSE,
    )
    report = runner.run_once(tenant_id, now=NOW)

    assert report.mode is MetabolismMode.PROPOSE
    assert report.tenant_id == tenant_id
    assert report.bundles_processed == 1
    assert report.paid_calls == 1
    assert report.staged_count == 2
    assert len(report.staged_proposal_ids) == 2
    assert report.spent_krw == D("2.50")
    assert report.applied is False
    assert report.stopped_reason is None
    assert len(fake_paid.generate_calls) == 1
    assert applier.apply_calls == 0

    # Room 2 documents remain untouched (active, metabolism_status is None).
    for doc in (doc1, doc2):
        stored = repo.get_document(doc.id)
        assert stored is not None and stored.status is DocumentStatus.ACTIVE and stored.metabolism_status is None

    # Staged proposals have CompostPromotionSpec attached and are visible via applier & HTTP GET /proposals.
    staged = applier.list_staged(tenant_id)
    assert len(staged) == 2
    assert sum(1 for item in staged if item.compost_promotion is not None) == 1
    assert {p.proposal_id for p in applier.list_proposals(tenant_id)} == set(report.staged_proposal_ids)

    box = _build_memory_web_app(tenant_id, applier=applier)
    resp = box.send("GET", PROPOSALS_PATH)
    assert resp.status_code == 200
    assert {p["proposal_id"] for p in resp.json()["proposals"]} == set(report.staged_proposal_ids)


@pytest.mark.parametrize("case", ["missing", "revoked", "other_month"])
def test_compost_runner_refuses_missing_revoked_or_other_month_approval_zero_paid_calls(case: str):
    mod = _import_compost_runner()
    tenant_id = _fresh_tenant(f"run-noapp-{case}")
    repo = InMemoryKnowledgeRepository()
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    applier = _SpyApplier(repo, ledger, mode=MetabolismMode.PROPOSE)
    approvals = _SpyApprovalStore()

    if case == "revoked":
        rec = approvals.issue_approval(
            tenant_id, month_kst=MONTH_KST, cap_krw=D("2000"), actor=OWNER, reason="dec", now=NOW - DAY
        )
        approvals.revoke_approval(tenant_id, rec.approval_id, actor=OWNER, reason="paused", now=NOW - timedelta(hours=1))
    elif case == "other_month":
        approvals.issue_approval(
            tenant_id, month_kst=OTHER_MONTH_KST, cap_krw=D("2000"), actor=OWNER, reason="jan only", now=NOW
        )

    _, cand = _make_memory_doc(repo, ledger, tenant_id=tenant_id, raw_content="Completed working note awaiting approval.")
    pruner = FirstPassPruner(
        InMemoryMetabolismSignalReader(documents=[cand], mode=MetabolismMode.PROPOSE),
        mode=MetabolismMode.PROPOSE,
    )
    guard = improve_budget.MonthlyBudgetGuard(improve_budget.MemoryBudgetStore(clock=lambda: NOW), tenant_id)
    fake_paid = _FakePaidJsonModel()
    composter = SecondPassComposter(budget=guard, model=ComposterModelBridge(fake_paid), mode=MetabolismMode.PROPOSE)

    runner = mod.CompostRunner(
        pruner=pruner,
        ledger=ledger,
        composter=composter,
        applier=applier,
        monthly_approvals=approvals,
        mode=MetabolismMode.PROPOSE,
    )
    with pytest.raises(core_budget.ApprovalRequiredError):
        runner.run_once(tenant_id, now=NOW)

    assert len(fake_paid.generate_calls) == 0
    assert len(fake_paid.estimate_calls) == 0
    assert applier.stage_calls == []
    assert applier.list_proposals(tenant_id) == ()


def test_compost_runner_requeries_approval_per_bundle_and_halts_on_midrun_revocation():
    mod = _import_compost_runner()
    tenant_id = _fresh_tenant("run-midrev")
    repo = InMemoryKnowledgeRepository()
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    applier = _SpyApplier(repo, ledger, mode=MetabolismMode.PROPOSE)
    approvals = _SpyApprovalStore()
    issued = approvals.issue_approval(
        tenant_id, month_kst=MONTH_KST, cap_krw=D("2000"), actor=OWNER, reason="dec multi-bundle", now=NOW - DAY
    )

    # Two distinct AccessEnvelopes -> 2 separate bundles.
    _, cand_a = _make_memory_doc(
        repo, ledger, tenant_id=tenant_id, workspace_id="ws-a", raw_content="Completed working note in workspace A."
    )
    _, cand_b = _make_memory_doc(
        repo, ledger, tenant_id=tenant_id, workspace_id="ws-b", raw_content="Completed working note in workspace B."
    )
    pruner = FirstPassPruner(
        InMemoryMetabolismSignalReader(documents=[cand_a, cand_b], mode=MetabolismMode.PROPOSE),
        mode=MetabolismMode.PROPOSE,
    )
    guard = improve_budget.MonthlyBudgetGuard(improve_budget.MemoryBudgetStore(clock=lambda: NOW), tenant_id)

    def _revoke_during_first_bundle(_req: core_budget.PaidJsonRequest, doc_ids: list[str]) -> dict[str, Any]:
        # Simulate owner revoking monthly approval right after bundle 1 starts/completes.
        approvals.revoke_approval(tenant_id, issued.approval_id, actor=OWNER, reason="mid-run stop", now=NOW)
        return {
            "verdict": ContradictionVerdict.NO_CONTRADICTION.value,
            "summary_lines": ["Summary for bundle 1 before revocation."],
            "citations": doc_ids,
            "contradicting_document_ids": [],
            "rationale": "Bundle 1 summarized.",
        }

    fake_paid = _FakePaidJsonModel(actual_krw=D("1.50"), on_call=_revoke_during_first_bundle)
    composter = SecondPassComposter(budget=guard, model=ComposterModelBridge(fake_paid), mode=MetabolismMode.PROPOSE)
    runner = mod.CompostRunner(
        pruner=pruner,
        ledger=ledger,
        composter=composter,
        applier=applier,
        monthly_approvals=approvals,
        mode=MetabolismMode.PROPOSE,
    )

    report = runner.run_once(tenant_id, now=NOW)

    # Bundle 1 succeeded and was staged; bundle 2 was halted with 0 paid calls after real-time re-query!
    assert len(fake_paid.generate_calls) == 1
    assert report.paid_calls == 1
    assert report.bundles_found == 2
    assert report.bundles_processed == 1
    assert report.staged_count == 1
    assert len(report.staged_proposal_ids) == 1
    assert report.stopped_reason == "monthly_approval_revoked"
    assert report.applied is False
    # Approval was queried before bundle 1 AND re-queried before bundle 2!
    assert len(approvals.lookups) >= 2
    assert all(m == MONTH_KST for _, m, _ in approvals.lookups)
    assert len(applier.list_proposals(tenant_id)) == 1
    assert applier.apply_calls == 0


def test_compost_runner_blocks_on_unsettled_reservation_even_from_previous_month():
    mod = _import_compost_runner()
    tenant_id = _fresh_tenant("run-unsettled")
    repo = InMemoryKnowledgeRepository()
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    applier = _SpyApplier(repo, ledger, mode=MetabolismMode.PROPOSE)
    approvals = _SpyApprovalStore()
    approvals.issue_approval(
        tenant_id, month_kst=MONTH_KST, cap_krw=D("2000"), actor=OWNER, reason="dec ok", now=NOW
    )

    # Seed UNSETTLED_UNKNOWN reservation in the PREVIOUS KST month (2026-11).
    clock_box = [PREV_MONTH_NOW]
    budget_store = improve_budget.MemoryBudgetStore(clock=lambda: clock_box[0])
    guard = improve_budget.MonthlyBudgetGuard(budget_store, tenant_id)
    _seed_unsettled_reservation(guard, tenant_id=tenant_id, month_kst="2026-11")
    clock_box[0] = NOW  # Advance into 2026-12!

    _, cand = _make_memory_doc(repo, ledger, tenant_id=tenant_id, raw_content="Completed note blocked by prior unsettled.")
    pruner = FirstPassPruner(
        InMemoryMetabolismSignalReader(documents=[cand], mode=MetabolismMode.PROPOSE),
        mode=MetabolismMode.PROPOSE,
    )
    fake_paid = _FakePaidJsonModel()
    composter = SecondPassComposter(budget=guard, model=ComposterModelBridge(fake_paid), mode=MetabolismMode.PROPOSE)
    runner = mod.CompostRunner(
        pruner=pruner,
        ledger=ledger,
        composter=composter,
        applier=applier,
        monthly_approvals=approvals,
        mode=MetabolismMode.PROPOSE,
    )

    with pytest.raises(core_budget.UnsettledReservationError):
        runner.run_once(tenant_id, now=NOW)

    assert len(fake_paid.generate_calls) == 0
    assert applier.stage_calls == []


def test_compost_runner_isolates_incinerated_missing_body_uncompleted_and_off_observe_modes():
    mod = _import_compost_runner()
    tenant_id = _fresh_tenant("run-iso")

    # 1) off and observe modes: 0 paid calls, 0 writes, 0 approval queries.
    for blocked_mode in (MetabolismMode.OFF, MetabolismMode.OBSERVE):
        repo = InMemoryKnowledgeRepository()
        ledger = InMemoryMetabolismLedger(mode=blocked_mode)
        applier = _SpyApplier(repo, ledger, mode=blocked_mode)
        approvals = _SpyApprovalStore()
        fake_paid = _FakePaidJsonModel()
        guard = improve_budget.MonthlyBudgetGuard(improve_budget.MemoryBudgetStore(clock=lambda: NOW), tenant_id)
        pruner = FirstPassPruner(InMemoryMetabolismSignalReader(mode=blocked_mode), mode=blocked_mode)
        composter = SecondPassComposter(budget=guard, model=ComposterModelBridge(fake_paid), mode=blocked_mode)
        runner = mod.CompostRunner(
            pruner=pruner,
            ledger=ledger,
            composter=composter,
            applier=applier,
            monthly_approvals=approvals,
            mode=blocked_mode,
        )
        rep = runner.run_once(tenant_id, now=NOW)
        assert rep.mode is blocked_mode
        assert rep.paid_calls == 0
        assert rep.bundles_processed == 0
        assert rep.staged_count == 0
        assert rep.applied is False
        assert len(fake_paid.generate_calls) == 0
        assert approvals.lookups == []
        assert applier.stage_calls == []

    # 2) Propose mode: isolate uncompleted, bodyless (local_sync), and incinerated documents!
    repo = InMemoryKnowledgeRepository()
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    applier = _SpyApplier(repo, ledger, mode=MetabolismMode.PROPOSE)
    approvals = _SpyApprovalStore()
    approvals.issue_approval(
        tenant_id, month_kst=MONTH_KST, cap_krw=D("2000"), actor=OWNER, reason="isolation test", now=NOW
    )

    # (a) Uncompleted working doc (completed_at=None)
    doc_open, cand_open = _make_memory_doc(
        repo, ledger, tenant_id=tenant_id, raw_content="Still open working note.", completed_at=None
    )
    # (b) Completed doc WITHOUT stored body (local_sync does not persist body in knowledge_bodies)
    doc_nobody, cand_nobody = _make_memory_doc(
        repo,
        ledger,
        tenant_id=tenant_id,
        source_type="local_sync",
        raw_content="Synced file whose body is not stored in ledger.",
        completed_at=NOW - 20 * DAY,
    )
    # (c) Completed doc whose fingerprint was incinerated in Room 1 ledger
    burned_text = "Burned secret-free note that must never be composted."
    doc_burned, cand_burned = _make_memory_doc(
        repo, ledger, tenant_id=tenant_id, raw_content=burned_text, completed_at=NOW - 20 * DAY
    )
    burned_fp = dom.fingerprint_content(burned_text)
    last_seq = ledger.list_events(tenant_id)[-1].sequence
    ledger.append_event(
        dom.LedgerEvent(
            event_id=uuid4().hex,
            sequence=last_seq + 1,
            kind=dom.LedgerEventKind.INCINERATED,
            document_id=str(doc_burned.id),
            content_fingerprint=burned_fp,
            knowledge_kind=dom.KnowledgeKind.WORKING,
            access=dom.access_of(doc_burned),
            occurred_at=NOW - DAY,
            approval_id="incin-appr-1",
            reason="owner burned",
        )
    )

    # (d) Two eligible completed docs in different workspaces (for max_bundles check too)
    doc_ok_a, cand_ok_a = _make_memory_doc(
        repo, ledger, tenant_id=tenant_id, workspace_id="ws-1", raw_content="Eligible completed note 1."
    )
    doc_ok_b, cand_ok_b = _make_memory_doc(
        repo, ledger, tenant_id=tenant_id, workspace_id="ws-2", raw_content="Eligible completed note 2."
    )

    pruner = FirstPassPruner(
        InMemoryMetabolismSignalReader(
            documents=[cand_open, cand_nobody, cand_burned, cand_ok_a, cand_ok_b],
            mode=MetabolismMode.PROPOSE,
        ),
        mode=MetabolismMode.PROPOSE,
    )
    guard = improve_budget.MonthlyBudgetGuard(improve_budget.MemoryBudgetStore(clock=lambda: NOW), tenant_id)
    fake_paid = _FakePaidJsonModel(actual_krw=D("1.00"))
    composter = SecondPassComposter(budget=guard, model=ComposterModelBridge(fake_paid), mode=MetabolismMode.PROPOSE)
    runner = mod.CompostRunner(
        pruner=pruner,
        ledger=ledger,
        composter=composter,
        applier=applier,
        monthly_approvals=approvals,
        mode=MetabolismMode.PROPOSE,
    )

    # max_bundles < 1 or bool rejected before any call.
    for bad_max in (0, -1, True):
        with pytest.raises(ValueError):
            runner.run_once(tenant_id, max_bundles=bad_max, now=NOW)
    assert len(fake_paid.generate_calls) == 0

    # Run with max_bundles=1 -> only 1 eligible bundle processed; ineligible docs NEVER sent to model.
    rep = runner.run_once(tenant_id, max_bundles=1, now=NOW)
    assert rep.paid_calls == 1
    assert rep.bundles_processed == 1
    assert rep.bundles_found == 2
    assert len(fake_paid.generate_calls) == 1
    prompt = fake_paid.generate_calls[0].user_prompt
    for forbidden_doc in (doc_open, doc_nobody, doc_burned):
        assert str(forbidden_doc.id) not in prompt
    assert str(doc_ok_a.id) in prompt and str(doc_ok_b.id) not in prompt


# ---------------------------------------------------------------------------
# 3. `MonthlyBudgetGuard.resolve_unsettled` (`knowgate.improve.budget`)
# ---------------------------------------------------------------------------


def test_budget_guard_resolve_unsettled_validation_transitions_and_resumption():
    tenant_a, tenant_b = _fresh_tenant("res-a"), _fresh_tenant("res-b")
    store = improve_budget.MemoryBudgetStore(clock=lambda: NOW)
    guard_a = improve_budget.MonthlyBudgetGuard(store, tenant_a)
    guard_b = improve_budget.MonthlyBudgetGuard(store, tenant_b)

    assert hasattr(guard_a, "resolve_unsettled"), "MonthlyBudgetGuard must define resolve_unsettled"

    # 1) Argument validation BEFORE store access (0 mutations).
    for bad_args in (
        {"reservation_id": "", "actual_krw": D("10")},
        {"reservation_id": "   ", "actual_krw": D("10")},
        {"reservation_id": "res-1", "actual_krw": D("-1")},
        {"reservation_id": "res-1", "actual_krw": D("-0.000001")},
        {"reservation_id": "res-1", "actual_krw": D("NaN")},
        {"reservation_id": "res-1", "actual_krw": D("Infinity")},
        {"reservation_id": "res-1", "actual_krw": True},
        {"reservation_id": "res-1", "actual_krw": False},
        {"reservation_id": "res-1", "actual_krw": "10"},
        {"reservation_id": "res-1", "actual_krw": D("0")},  # missing reason on 0 KRW
        {"reservation_id": "res-1", "actual_krw": D("0"), "reason": "   "},
        {"reservation_id": "res-1", "actual_krw": D("0"), "reason": CANARY_SECRET},
        {"reservation_id": "res-1", "actual_krw": D("5"), "reason": CANARY_SECRET},
    ):
        with pytest.raises((ValueError, TypeError)):
            guard_a.resolve_unsettled(**bad_args)

    # 2) Unknown reservation -> ReservationStateError.
    with pytest.raises(core_budget.ReservationStateError):
        guard_a.resolve_unsettled("does-not-exist", D("10"))

    # Seed reservations in PENDING, RELEASED, SETTLED, and UNSETTLED_UNKNOWN.
    appr_a = core_budget.MonthlyPreApproval(
        approval_id="mapp-a", tenant_id=tenant_a, scope=core_budget.BudgetScope.METABOLISM,
        month_kst=MONTH_KST, cap_krw=D("2000"),
    )

    def _reserve(g: improve_budget.MonthlyBudgetGuard, tid: str, appr: core_budget.MonthlyPreApproval):
        return g.reserve(
            core_budget.BudgetReservationRequest(
                tenant_id=tid, caller_path=COMPOSTER_CALLER_PATH, model_id=TEST_MODEL,
                max_estimated_krw=D("10"), is_automatic=True, approval_id=appr.approval_id,
                request_id=f"req-{uuid4().hex[:10]}", budget_scope=core_budget.BudgetScope.METABOLISM,
                monthly_approval=appr,
            )
        )

    pending_res = _reserve(guard_a, tenant_a, appr_a)
    released_res = guard_a.release(_reserve(guard_a, tenant_a, appr_a).reservation_id)
    settled_res = guard_a.settle(_reserve(guard_a, tenant_a, appr_a).reservation_id, D("3"))
    unsettled_1 = guard_a.settle(_reserve(guard_a, tenant_a, appr_a).reservation_id, None)

    # Clean up pending_res to settled so only unsettled_1 blocks after testing PENDING refusal.
    with pytest.raises(core_budget.ReservationStateError):
        guard_a.resolve_unsettled(pending_res.reservation_id, D("2"))
    with pytest.raises(core_budget.ReservationStateError):
        guard_a.resolve_unsettled(released_res.reservation_id, D("2"))
    with pytest.raises(core_budget.ReservationStateError):
        guard_a.resolve_unsettled(settled_res.reservation_id, D("3"))  # even same amount refused!
    with pytest.raises(core_budget.ReservationStateError):
        guard_b.resolve_unsettled(unsettled_1.reservation_id, D("2"))  # cross-tenant refused!

    # Confirm pending_res is still PENDING and unsettled_1 still blocks new reservations.
    guard_a.release(pending_res.reservation_id)
    assert guard_a.snapshot().has_unsettled is True
    with pytest.raises(core_budget.UnsettledReservationError):
        _reserve(guard_a, tenant_a, appr_a)

    # 3) Valid 0-KRW resolution with billing reason -> SETTLED, immediately unblocks reserve()!
    resolved_zero = guard_a.resolve_unsettled(
        unsettled_1.reservation_id, D("0"), reason="verified zero billing on provider invoice"
    )
    assert resolved_zero.status is core_budget.ReservationStatus.SETTLED
    assert resolved_zero.actual_krw == D("0")
    assert guard_a.snapshot().has_unsettled is False

    # Re-resolving already-settled reservation fails closed.
    with pytest.raises(core_budget.ReservationStateError):
        guard_a.resolve_unsettled(unsettled_1.reservation_id, D("0"), reason="repeat")

    # Immediately resumes new reservations!
    resumed = _reserve(guard_a, tenant_a, appr_a)
    assert resumed.may_call is True

    # 4) Non-zero resolution works without reason too and records exact spent KRW.
    unsettled_2 = guard_a.settle(resumed.reservation_id, None)
    resolved_paid = guard_a.resolve_unsettled(unsettled_2.reservation_id, D("12.34"))
    assert resolved_paid.status is core_budget.ReservationStatus.SETTLED
    assert resolved_paid.actual_krw == D("12.34")
    snap = guard_a.snapshot()
    assert snap.has_unsettled is False
    assert snap.actual_spent_krw == D("15.34")  # 3 + 0 + 12.34


# ---------------------------------------------------------------------------
# 4. CLI `knowgate metabolism compost --once` (`knowgate.cli`)
# ---------------------------------------------------------------------------


def test_cli_compost_negative_contract_forbids_approval_injection_flags(monkeypatch, capsys):
    def _forbid_db(*args: Any, **kwargs: Any):
        raise AssertionError("DB must not be touched on invalid CLI options")

    monkeypatch.setattr(cli_mod, "PostgresKnowledgeRepository", _forbid_db)
    monkeypatch.setattr(PostgresKnowledgeRepository, "_connect", _forbid_db)

    cfg = _compost_settings("tenant-neg")
    parser = cli_mod._build_parser(cfg)
    top_sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    meta_sub = next(a for a in top_sub.choices["metabolism"]._actions if isinstance(a, argparse._SubParsersAction))
    assert "compost" in meta_sub.choices, "CLI must register `knowgate metabolism compost`"
    compost_parser = meta_sub.choices["compost"]
    defined_flags = {opt for action in compost_parser._actions for opt in action.option_strings}

    forbidden_flags = {
        "--approval-id",
        "--approval-cap",
        "--monthly-approval",
        "--monthly-approval-id",
        "--cap-krw",
        "--bypass-approval",
        "--apply",
    }
    assert defined_flags.isdisjoint(forbidden_flags), (
        f"CLI `compost` MUST NOT expose approval-injection or apply flags: {defined_flags & forbidden_flags}"
    )
    for flag in sorted(forbidden_flags):
        argv = ["metabolism", "compost", "--once", flag] + ([] if flag in ("--apply", "--bypass-approval") else ["fake"])
        assert _invoke_cli(argv, cfg) == 2

    # Missing --once -> refused with exit 2 and 0 DB calls.
    assert _invoke_cli(["metabolism", "compost", "--tenant-id", "tenant-neg"], cfg) == 2

    # Invalid --max-bundles (< 1 or non-integer) -> exit 2 and 0 DB calls.
    for bad in ("0", "-1", "abc"):
        assert _invoke_cli(["metabolism", "compost", "--once", "--max-bundles", bad], cfg) == 2
    capsys.readouterr()


def test_cli_compost_fail_closed_off_observe_non_postgres_missing_rates_fx_or_key(monkeypatch, capsys):
    def _forbid_db(*args: Any, **kwargs: Any):
        raise AssertionError("DB must never be touched when fail-closed pre-check rejects compost")

    def _forbid_http(*args: Any, **kwargs: Any):
        raise AssertionError("HTTP must never be touched when fail-closed pre-check rejects compost")

    monkeypatch.setattr(cli_mod, "PostgresKnowledgeRepository", _forbid_db)
    monkeypatch.setattr(PostgresKnowledgeRepository, "_connect", _forbid_db)
    monkeypatch.setattr(gemini_json_mod.httpx, "Client", _forbid_http)

    tenant_id = _fresh_tenant("cli-comp-fc")
    _require_metabolism_subcommand(_compost_settings(tenant_id), "compost")
    for overrides in (
        {"metabolism_mode": "off"},
        {"metabolism_mode": "observe"},
        {"knowgate_storage_backend": "memory"},
        {"knowgate_krw_per_usd": None},
        {"knowgate_usage_rates": {}},
        {"knowgate_usage_rates": {"gemini/other-model": (0.15, 0.60)}},
        {"gemini_api_key": ""},
        {"gemini_api_key": "   "},
    ):
        cfg = _compost_settings(tenant_id, **overrides)
        code = _invoke_cli(["metabolism", "compost", "--once", "--tenant-id", tenant_id, "--json"], cfg)
        out = capsys.readouterr()
        assert code == 2, (overrides, code, out.err)
        assert FAKE_GEMINI_KEY not in out.out and FAKE_GEMINI_KEY not in out.err


def test_cli_compost_fail_closed_no_approval_unsettled_and_sanitized_errors(monkeypatch, capsys):
    tenant_id = _fresh_tenant("cli-comp-err")
    repo = _ContextInMemoryRepo()
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    applier = _SpyApplier(repo, ledger, mode=MetabolismMode.PROPOSE)
    approvals = _SpyApprovalStore()
    now = datetime.now(UTC)
    month_kst = core_budget.kst_month_key(now)
    budget_store = improve_budget.MemoryBudgetStore(clock=lambda: now)

    _, cand = _make_memory_doc(
        repo,
        ledger,
        tenant_id=tenant_id,
        raw_content="Completed working note for CLI error checks.",
        occurred_at=now - 25 * DAY,
        completed_at=now - 20 * DAY,
    )
    mem_reader = InMemoryMetabolismSignalReader(documents=[cand], mode=MetabolismMode.PROPOSE)

    monkeypatch.setattr(cli_mod, "PostgresKnowledgeRepository", lambda *_, **__: repo)
    monkeypatch.setattr(ledger_mod, "PostgresMetabolismLedger", lambda *_, **__: ledger)
    monkeypatch.setattr(signals_mod, "PostgresMetabolismSignalReader", lambda *_, **__: mem_reader)
    monkeypatch.setattr(apply_mod, "PostgresMetabolismApplier", lambda *_, **__: applier)
    monkeypatch.setattr(improve_budget, "PostgresBudgetStore", lambda *_, **__: budget_store)
    monkeypatch.setattr(monthly_approval_mod, "PostgresMonthlyApprovalStore", lambda *_, **__: approvals)

    captured = _patch_gemini_transport(
        monkeypatch, lambda _req: (_ for _ in ()).throw(AssertionError("HTTP must not be called"))
    )
    cfg = _compost_settings(tenant_id)

    # 1) No active monthly approval -> exit 2, 0 HTTP calls, 0 staged.
    assert _invoke_cli(["metabolism", "compost", "--once", "--tenant-id", tenant_id], cfg) == 2
    out = capsys.readouterr()
    assert captured == []
    assert applier.list_proposals(tenant_id) == ()
    assert FAKE_GEMINI_KEY not in out.err

    # 2) Valid approval + UNSETTLED_UNKNOWN reservation -> exit 2, 0 HTTP calls, stderr mentions `budget resolve`.
    approvals.issue_approval(
        tenant_id, month_kst=month_kst, cap_krw=D("2000"), actor=OWNER, reason="active", now=now
    )
    guard = improve_budget.MonthlyBudgetGuard(budget_store, tenant_id)
    _seed_unsettled_reservation(guard, tenant_id=tenant_id, month_kst=month_kst)

    assert _invoke_cli(["metabolism", "compost", "--once", "--tenant-id", tenant_id], cfg) == 2
    out = capsys.readouterr()
    assert captured == []
    assert "budget resolve" in out.err.lower(), f"Expected 'budget resolve' guidance in stderr, got: {out.err!r}"
    assert FAKE_GEMINI_KEY not in out.err and FAKE_GEMINI_KEY not in out.out

    # 3) PostgreSQL DETAIL sanitization: sensitive row detail must NEVER leak to stderr/stdout.
    sensitive_detail = "Key (raw_content)=(TOP_SECRET_ROW_CANARY_PR7B) violates constraint"

    def _boom_pg(*args: Any, **kwargs: Any):
        raise _FakePgError("database rejected query", sensitive_detail)

    monkeypatch.setattr(monthly_approval_mod, "PostgresMonthlyApprovalStore", _boom_pg)
    assert _invoke_cli(["metabolism", "compost", "--once", "--tenant-id", tenant_id], cfg) == 2
    out = capsys.readouterr()
    assert "TOP_SECRET_ROW_CANARY_PR7B" not in out.err and "TOP_SECRET_ROW_CANARY_PR7B" not in out.out
    assert FAKE_GEMINI_KEY not in out.err and FAKE_GEMINI_KEY not in out.out


def test_cli_compost_once_success_host_assembly_safe_max_tokens_and_json_output(monkeypatch, capsys):
    tenant_id = _fresh_tenant("cli-comp-ok")
    repo = _ContextInMemoryRepo()
    ledger = InMemoryMetabolismLedger(mode=MetabolismMode.PROPOSE)
    applier = _SpyApplier(repo, ledger, mode=MetabolismMode.PROPOSE)
    approvals = _SpyApprovalStore()
    now = datetime.now(UTC)
    month_kst = core_budget.kst_month_key(now)
    approvals.issue_approval(
        tenant_id, month_kst=month_kst, cap_krw=D("2000"), actor=OWNER, reason="cli e2e", now=now
    )
    budget_store = improve_budget.MemoryBudgetStore(clock=lambda: now)

    raw_canary = "RAW_DOCUMENT_BODY_CANARY_PR7B_DO_NOT_ECHO"
    doc, cand = _make_memory_doc(
        repo,
        ledger,
        tenant_id=tenant_id,
        workspace_id="ws-compost",
        raw_content=f"Completed task checklist: {raw_canary}",
        occurred_at=now - 25 * DAY,
        completed_at=now - 20 * DAY,
    )
    mem_reader = InMemoryMetabolismSignalReader(documents=[cand], mode=MetabolismMode.PROPOSE)

    monkeypatch.setattr(cli_mod, "PostgresKnowledgeRepository", lambda *_, **__: repo)
    monkeypatch.setattr(ledger_mod, "PostgresMetabolismLedger", lambda *_, **__: ledger)
    monkeypatch.setattr(signals_mod, "PostgresMetabolismSignalReader", lambda *_, **__: mem_reader)
    monkeypatch.setattr(apply_mod, "PostgresMetabolismApplier", lambda *_, **__: applier)
    monkeypatch.setattr(improve_budget, "PostgresBudgetStore", lambda *_, **__: budget_store)
    monkeypatch.setattr(monthly_approval_mod, "PostgresMonthlyApprovalStore", lambda *_, **__: approvals)

    captured = _patch_gemini_transport(monkeypatch, lambda _req: _gemini_ok_response([str(doc.id)]))
    cfg = _compost_settings(tenant_id)

    code = _invoke_cli(
        ["metabolism", "compost", "--once", "--tenant-id", tenant_id, "--workspace-id", "ws-compost", "--json"],
        cfg,
    )
    out = capsys.readouterr()
    assert code == 0, out.err

    # 1) Verify exact outgoing HTTP request from host-assembled GeminiJsonAdapter + ComposterModelBridge.
    assert len(captured) == 1
    req = captured[0]
    assert req.headers.get("x-goog-api-key") == FAKE_GEMINI_KEY
    assert FAKE_GEMINI_KEY not in str(req.url)
    sent_json = json.loads(req.content.decode("utf-8"))
    gen_cfg = sent_json["generationConfig"]
    assert gen_cfg["responseMimeType"] == "application/json"
    assert gen_cfg["maxOutputTokens"] >= 2048, (
        f"Host-assembled ComposterModelBridge must use maxOutputTokens >= 2048, got {gen_cfg['maxOutputTokens']}"
    )

    # 2) Verify CLI JSON output & zero secret / raw body leakage.
    assert raw_canary not in out.out and raw_canary not in out.err
    assert FAKE_GEMINI_KEY not in out.out and FAKE_GEMINI_KEY not in out.err
    data = json.loads(out.out)
    assert data["mode"] == "propose"
    assert data["tenant_id"] == tenant_id
    assert data["bundles_processed"] == 1
    assert data["paid_calls"] == 1
    assert data["staged_count"] == 1
    assert len(data["staged_proposal_ids"]) == 1
    assert D(str(data["spent_krw"])) > D("0")
    assert data["applied"] is False

    # 3) Verify staged in inbox (apply_batch NEVER called).
    assert applier.apply_calls == 0
    staged = applier.list_staged(tenant_id)
    assert len(staged) == 1 and staged[0].compost_promotion is not None


# ---------------------------------------------------------------------------
# 5. CLI `knowgate metabolism budget resolve` (`knowgate.cli`)
# ---------------------------------------------------------------------------


def test_cli_budget_resolve_fail_closed_modes_and_argument_validation(monkeypatch, capsys):
    def _forbid_db(*args: Any, **kwargs: Any):
        raise AssertionError("DB must never be touched when budget resolve fails pre-validation")

    monkeypatch.setattr(cli_mod, "PostgresKnowledgeRepository", _forbid_db)
    monkeypatch.setattr(PostgresKnowledgeRepository, "_connect", _forbid_db)

    tenant_id = _fresh_tenant("cli-res-fc")
    _require_metabolism_subcommand(_compost_settings(tenant_id), "budget", "resolve")

    # 1) off, observe, non-Postgres -> exit 2, 0 DB calls.
    for overrides in (
        {"metabolism_mode": "off"},
        {"metabolism_mode": "observe"},
        {"knowgate_storage_backend": "memory"},
    ):
        cfg = _compost_settings(tenant_id, **overrides)
        assert _invoke_cli(
            ["metabolism", "budget", "resolve", "res-1", "--actual-krw", "10", "--tenant-id", tenant_id], cfg
        ) == 2
        capsys.readouterr()

    cfg = _compost_settings(tenant_id)

    # 2) Invalid --actual-krw -> exit 2, 0 DB calls.
    for bad_amt in ("-1", "-0.01", "NaN", "nan", "Infinity", "-Infinity", "true", "false", "abc", ""):
        assert _invoke_cli(
            ["metabolism", "budget", "resolve", "res-1", "--actual-krw", bad_amt, "--tenant-id", tenant_id], cfg
        ) == 2
        capsys.readouterr()

    # 3) --actual-krw 0 requires a non-blank, secret-free --reason -> exit 2, 0 DB calls, no secret echo.
    for bad_argv in (
        ["metabolism", "budget", "resolve", "res-1", "--actual-krw", "0", "--tenant-id", tenant_id],
        ["metabolism", "budget", "resolve", "res-1", "--actual-krw", "0", "--reason", "   ", "--tenant-id", tenant_id],
        ["metabolism", "budget", "resolve", "res-1", "--actual-krw", "0", "--reason", CANARY_SECRET, "--tenant-id", tenant_id],
    ):
        code = _invoke_cli(bad_argv, cfg)
        out = capsys.readouterr()
        assert code == 2, (bad_argv, code)
        assert CANARY_SECRET not in out.err and CANARY_SECRET not in out.out


def test_cli_budget_resolve_state_transitions_sanitized_errors_and_resumes_compost(monkeypatch, capsys):
    tenant_a, tenant_b = _fresh_tenant("cli-res-a"), _fresh_tenant("cli-res-b")
    repo = _ContextInMemoryRepo()
    now = datetime.now(UTC)
    month_kst = core_budget.kst_month_key(now)
    budget_store = improve_budget.MemoryBudgetStore(clock=lambda: now)
    guard_a = improve_budget.MonthlyBudgetGuard(budget_store, tenant_a)

    appr_a = core_budget.MonthlyPreApproval(
        approval_id="mapp-cli-a", tenant_id=tenant_a, scope=core_budget.BudgetScope.METABOLISM,
        month_kst=month_kst, cap_krw=D("2000"),
    )

    def _reserve():
        return guard_a.reserve(
            core_budget.BudgetReservationRequest(
                tenant_id=tenant_a, caller_path=COMPOSTER_CALLER_PATH, model_id=TEST_MODEL,
                max_estimated_krw=D("10"), is_automatic=True, approval_id=appr_a.approval_id,
                request_id=f"req-{uuid4().hex[:10]}", budget_scope=core_budget.BudgetScope.METABOLISM,
                monthly_approval=appr_a,
            )
        )

    pending_res = _reserve()
    released_res = guard_a.release(_reserve().reservation_id)
    settled_res = guard_a.settle(_reserve().reservation_id, D("2"))
    unsettled_res = guard_a.settle(_reserve().reservation_id, None)

    monkeypatch.setattr(cli_mod, "PostgresKnowledgeRepository", lambda *_, **__: repo)
    monkeypatch.setattr(improve_budget, "PostgresBudgetStore", lambda *_, **__: budget_store)

    cfg_a = _compost_settings(tenant_a)
    cfg_b = _compost_settings(tenant_b)

    # 1) Refuses unknown, cross-tenant, PENDING, RELEASED, SETTLED -> exit 2, 0 writes.
    for argv, cfg in (
        (["metabolism", "budget", "resolve", "unknown-id", "--actual-krw", "5", "--tenant-id", tenant_a], cfg_a),
        (["metabolism", "budget", "resolve", unsettled_res.reservation_id, "--actual-krw", "5", "--tenant-id", tenant_b], cfg_b),
        (["metabolism", "budget", "resolve", pending_res.reservation_id, "--actual-krw", "5", "--tenant-id", tenant_a], cfg_a),
        (["metabolism", "budget", "resolve", released_res.reservation_id, "--actual-krw", "5", "--tenant-id", tenant_a], cfg_a),
        (["metabolism", "budget", "resolve", settled_res.reservation_id, "--actual-krw", "2", "--tenant-id", tenant_a], cfg_a),
    ):
        assert _invoke_cli(argv, cfg) == 2, argv
        capsys.readouterr()

    guard_a.release(pending_res.reservation_id)
    assert guard_a.snapshot().has_unsettled is True

    # 2) Valid resolution of UNSETTLED_UNKNOWN with 0 KRW + reason -> exit 0 & JSON output.
    code = _invoke_cli(
        [
            "metabolism", "budget", "resolve", unsettled_res.reservation_id,
            "--actual-krw", "0", "--reason", "provider invoice shows zero charge",
            "--tenant-id", tenant_a, "--json",
        ],
        cfg_a,
    )
    out = capsys.readouterr()
    assert code == 0, out.err
    payload = json.loads(out.out)
    assert payload["reservation_id"] == unsettled_res.reservation_id
    assert payload["tenant_id"] == tenant_a
    assert payload["status"] == "settled"
    assert D(str(payload["actual_krw"])) == D("0")

    # 3) Immediately resumes reserve() for tenant_a!
    assert guard_a.snapshot().has_unsettled is False
    resumed = _reserve()
    assert resumed.may_call is True

    # 4) PostgreSQL DETAIL sanitization on budget resolve errors.
    sensitive_detail = "Key (reservation_id)=(SECRET_BUDGET_DETAIL_PR7B) error"
    monkeypatch.setattr(
        improve_budget,
        "PostgresBudgetStore",
        lambda *_, **__: (_ for _ in ()).throw(_FakePgError("budget store failure", sensitive_detail)),
    )
    assert _invoke_cli(
        ["metabolism", "budget", "resolve", "res-x", "--actual-krw", "5", "--tenant-id", tenant_a], cfg_a
    ) == 2
    out = capsys.readouterr()
    assert "SECRET_BUDGET_DETAIL_PR7B" not in out.err and "SECRET_BUDGET_DETAIL_PR7B" not in out.out


# ---------------------------------------------------------------------------
# 6. Live Docker PG16 Forced RLS Integration Tests (`knowgate_app`, 001..049)
# ---------------------------------------------------------------------------


def _seed_pg_completed_working_doc(
    repo: PostgresKnowledgeRepository,
    ledger: PostgresMetabolismLedger,
    *,
    tenant_id: str,
    workspace_id: str = "ws-pg-compost",
    title: str = "PG16 Completed Working Note",
    raw_content: str = "PG16 completed task note: always verify rollback plan.",
) -> DocumentRecord:
    now = datetime.now(UTC)
    old_at = now - 25 * DAY
    completed_at = now - 20 * DAY
    doc = DocumentRecord(
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        title=title,
        tier=KnowledgeTier.PERSONAL,
        owner_id=OWNER,
        source_type="mcp_memory",
        source_filename=f"pg-notes/{uuid4().hex[:8]}.md",
        raw_content=raw_content,
        created_at=old_at,
        updated_at=old_at,
    )
    chunks = MarkdownFileConnector().parse_and_chunk(doc, raw_content, DeterministicEmbeddingAdapter())
    repo.save_document(doc, chunks)
    event = ledger.record_document_saved(
        doc,
        raw_content=raw_content,
        knowledge_kind=dom.KnowledgeKind.WORKING,
        occurred_at=old_at,
        completed_at=completed_at,
    )
    assert event is not None
    return doc


def test_pg16_compost_once_stages_visible_in_http_inbox_and_revoke_blocks_next_run(pg_base, monkeypatch, capsys):
    tenant_a = _fresh_tenant("pg-comp-a")
    approvals = monthly_approval_mod.PostgresMonthlyApprovalStore(pg_base.repo)
    ledger = PostgresMetabolismLedger(pg_base.repo, mode=MetabolismMode.PROPOSE)
    applier = PostgresMetabolismApplier(pg_base.repo, ledger, mode=MetabolismMode.PROPOSE)

    now = datetime.now(UTC)
    month_kst = core_budget.kst_month_key(now)
    issued = approvals.issue_approval(
        tenant_a, month_kst=month_kst, cap_krw=D("2000"), actor=OWNER, reason="pg16 compost test", now=now
    )
    doc = _seed_pg_completed_working_doc(pg_base.repo, ledger, tenant_id=tenant_a)

    captured = _patch_gemini_transport(monkeypatch, lambda _req: _gemini_ok_response([str(doc.id)]))
    cfg = _compost_settings(tenant_a, knowgate_database_url=pg_base.dsn, knowgate_default_workspace="ws-pg-compost")

    # 1) `compost --once` stages proposal in PG16 (never auto-applies).
    code = _invoke_cli(["metabolism", "compost", "--once", "--tenant-id", tenant_a, "--json"], cfg)
    out = capsys.readouterr()
    assert code == 0, out.err
    assert len(captured) == 1
    assert json.loads(captured[0].content.decode("utf-8"))["generationConfig"]["maxOutputTokens"] >= 2048

    data = json.loads(out.out)
    assert data["staged_count"] == 1
    assert data["bundles_processed"] == 1
    assert data["paid_calls"] == 1
    assert data["applied"] is False
    staged_pid = data["staged_proposal_ids"][0]

    # Room 2 doc remains active (0 batches applied).
    assert applier.list_batches(tenant_a) == ()
    doc_row = pg_base.admin.execute(
        "SELECT status, metabolism_status FROM public.documents WHERE tenant_id = %s AND id = %s",
        (tenant_a, doc.id),
    ).fetchone()
    assert doc_row == ("active", None)

    # Visible via HTTP GET /api/v1/metabolism/proposals with compost_promotion populated.
    box = _build_pg_inbox_app(pg_base.dsn, tenant_a)
    try:
        resp = box.send("GET", PROPOSALS_PATH)
        assert resp.status_code == 200
        proposals = resp.json()["proposals"]
        matching = [p for p in proposals if p["proposal_id"] == staged_pid]
        assert len(matching) == 1 and matching[0]["compost_promotion"] is not None
    finally:
        box.app.state.repo.close()

    # 2) Revoke monthly approval -> next `compost --once` fails with exit 2 and 0 HTTP calls!
    approvals.revoke_approval(tenant_a, issued.approval_id, actor=OWNER, reason="revoke pg16", now=datetime.now(UTC))
    captured.clear()
    code_revoked = _invoke_cli(["metabolism", "compost", "--once", "--tenant-id", tenant_a], cfg)
    capsys.readouterr()
    assert code_revoked == 2
    assert captured == []


def test_pg16_timeout_unsettled_blocks_compost_and_budget_resolve_resumes(pg_base, monkeypatch, capsys):
    tenant_a = _fresh_tenant("pg-timeout-a")
    approvals = monthly_approval_mod.PostgresMonthlyApprovalStore(pg_base.repo)
    ledger = PostgresMetabolismLedger(pg_base.repo, mode=MetabolismMode.PROPOSE)

    now = datetime.now(UTC)
    month_kst = core_budget.kst_month_key(now)
    approvals.issue_approval(
        tenant_a, month_kst=month_kst, cap_krw=D("2000"), actor=OWNER, reason="pg16 timeout test", now=now
    )
    doc = _seed_pg_completed_working_doc(pg_base.repo, ledger, tenant_id=tenant_a)
    cfg = _compost_settings(tenant_a, knowgate_database_url=pg_base.dsn, knowgate_default_workspace="ws-pg-compost")

    # 1) ReadTimeout -> leaves UNSETTLED_UNKNOWN in paid_call_reservations, exit 2.
    def _timeout(_req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("simulated provider read timeout")

    captured = _patch_gemini_transport(monkeypatch, _timeout)
    assert _invoke_cli(["metabolism", "compost", "--once", "--tenant-id", tenant_a], cfg) == 2
    capsys.readouterr()
    assert len(captured) == 1

    res_row = pg_base.admin.execute(
        "SELECT reservation_id, status FROM public.paid_call_reservations WHERE tenant_id = %s",
        (tenant_a,),
    ).fetchone()
    assert res_row is not None and res_row[1] == "unsettled_unknown"
    res_id = res_row[0]

    # 2) Subsequent `compost --once` blocked with 0 HTTP calls + stderr `budget resolve` guidance.
    captured.clear()
    assert _invoke_cli(["metabolism", "compost", "--once", "--tenant-id", tenant_a], cfg) == 2
    out = capsys.readouterr()
    assert captured == []
    assert "budget resolve" in out.err.lower()

    # 3) `budget resolve --actual-krw 0` WITHOUT --reason -> refused (exit 2), still unsettled_unknown.
    assert _invoke_cli(
        ["metabolism", "budget", "resolve", res_id, "--actual-krw", "0", "--tenant-id", tenant_a], cfg
    ) == 2
    capsys.readouterr()
    assert pg_base.admin.execute(
        "SELECT status FROM public.paid_call_reservations WHERE tenant_id = %s AND reservation_id = %s",
        (tenant_a, res_id),
    ).fetchone() == ("unsettled_unknown",)

    # 4) `budget resolve --actual-krw 0 --reason "invoice verified"` -> exit 0, transitions to settled!
    assert _invoke_cli(
        [
            "metabolism", "budget", "resolve", res_id,
            "--actual-krw", "0", "--reason", "invoice verified",
            "--tenant-id", tenant_a, "--json",
        ],
        cfg,
    ) == 0
    resolved_out = json.loads(capsys.readouterr().out)
    assert resolved_out["reservation_id"] == res_id and resolved_out["status"] == "settled"
    assert pg_base.admin.execute(
        "SELECT status, actual_krw FROM public.paid_call_reservations WHERE tenant_id = %s AND reservation_id = %s",
        (tenant_a, res_id),
    ).fetchone() == ("settled", D("0.000000"))

    # 5) Next `compost --once` with healthy fake transport succeeds immediately!
    captured_ok = _patch_gemini_transport(monkeypatch, lambda _req: _gemini_ok_response([str(doc.id)]))
    code_ok = _invoke_cli(["metabolism", "compost", "--once", "--tenant-id", tenant_a, "--json"], cfg)
    out_ok = capsys.readouterr()
    assert code_ok == 0, out_ok.err
    assert len(captured_ok) == 1
    assert json.loads(out_ok.out)["staged_count"] == 1


def test_pg16_budget_resolve_cross_tenant_isolation_and_guc_non_leak(pg_base, capsys):
    tenant_a, tenant_b = _fresh_tenant("pg-xten-a"), _fresh_tenant("pg-xten-b")
    store = improve_budget.PostgresBudgetStore(pg_base.repo)
    guard_a = improve_budget.MonthlyBudgetGuard(store, tenant_a)
    month_kst = core_budget.kst_month_key(datetime.now(UTC))
    unsettled = _seed_unsettled_reservation(guard_a, tenant_id=tenant_a, month_kst=month_kst)

    cfg_b = _compost_settings(tenant_b, knowgate_database_url=pg_base.dsn)
    cfg_a = _compost_settings(tenant_a, knowgate_database_url=pg_base.dsn)

    # 1) Cross-tenant resolve attempt under Forced RLS -> exit 2, tenant_a row untouched!
    assert _invoke_cli(
        ["metabolism", "budget", "resolve", unsettled.reservation_id, "--actual-krw", "5", "--tenant-id", tenant_b],
        cfg_b,
    ) == 2
    capsys.readouterr()
    assert pg_base.admin.execute(
        "SELECT status FROM public.paid_call_reservations WHERE tenant_id = %s AND reservation_id = %s",
        (tenant_a, unsettled.reservation_id),
    ).fetchone() == ("unsettled_unknown",)

    # 2) Same-tenant resolve succeeds -> settled.
    assert _invoke_cli(
        [
            "metabolism", "budget", "resolve", unsettled.reservation_id,
            "--actual-krw", "5", "--tenant-id", tenant_a, "--json",
        ],
        cfg_a,
    ) == 0
    capsys.readouterr()
    assert pg_base.admin.execute(
        "SELECT status, actual_krw FROM public.paid_call_reservations WHERE tenant_id = %s AND reservation_id = %s",
        (tenant_a, unsettled.reservation_id),
    ).fetchone() == ("settled", D("5.000000"))

    # 3) Pooled connection has zero app.tenant_id GUC leak.
    with pg_base.repo._connect() as conn:
        assert conn.execute("SELECT NULLIF(current_setting('app.tenant_id', true), '') AS t").fetchone()["t"] is None
