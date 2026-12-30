"""HUB-713 PR 1 contract tests: 50,000 KRW cap, core budget port, automatic metabolism pre-approval, and 046 migration.

Written contract-first before PR 1 implementation. Every test verifies an owner-confirmed invariant:
1. Monthly total cap is 50,000 KRW and metabolism/cleanup default monthly share is 30,000 KRW (downward-only).
2. Pure budget contracts and BudgetPort live in core (`knowgate.domain.budget` / `knowgate.domain.ports`) so ops
   blocks such as `metabolism` depend only on core, never on `knowgate.improve.budget`.
3. Decision 2 automatic call separation: `improve` (D3-A) and `general` remain Fail-Closed on `is_automatic=True`;
   `metabolism` allows `is_automatic=True` only with a valid KST monthly pre-approval, Fail-Closed before DB write.
4. `db/migrations/046_paid_call_automatic_scope.sql` is additive-only, 2x idempotent, keeps Forced RLS intact,
   preserves `is_automatic` and `budget_scope` across reload/retry, and behaves safely on a 043-only DB.
5. Public OSS hygiene: zero secrets, local home paths, or personal email addresses in PR 1 files.
"""

from __future__ import annotations

import ast
import importlib
import importlib.util
import inspect
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from decimal import Decimal as D
from pathlib import Path
from typing import Any, Protocol
from uuid import uuid4

import hub_pg
import psycopg
import pytest
from cycle_pg import PRIVILEGES, apply_migrations
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from pydantic import ValidationError

from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.domain.secret_text import _DSN_SECRET_RE, contains_secret
from knowgate.improve import budget as improve_budget

ROOT = Path(__file__).resolve().parents[1]
MIGRATIONS_DIR = ROOT / "db" / "migrations"
MIGRATION_043 = MIGRATIONS_DIR / "043_paid_call_reservations.sql"
MIGRATION_046 = MIGRATIONS_DIR / "046_paid_call_automatic_scope.sql"
BLOCKS_TOML = ROOT / "tools" / "boundaries" / "blocks.toml"
BOUNDARIES_SCRIPT = ROOT / "tools" / "check_boundaries.py"
MIGRATION_CHECK_SCRIPT = ROOT / "tools" / "check_new_migrations.py"

NOW = datetime(2026, 12, 15, 3, 0, 0, tzinfo=timezone.utc)  # 2026-12-15 12:00:00 KST -> "2026-12"
BEFORE_KST_ROLLOVER = datetime(2026, 12, 31, 14, 59, 59, tzinfo=timezone.utc)  # 2026-12-31 23:59:59 KST -> "2026-12"
AT_KST_ROLLOVER = datetime(2026, 12, 31, 15, 0, 0, tzinfo=timezone.utc)  # 2027-01-01 00:00:00 KST -> "2027-01"

GENERAL_PATHS = ("gemini_generate", "gemini_embed", "gemini_rerank", "eval_live", "reindex")

COLUMNS_043 = frozenset({
    "tenant_id",
    "reservation_id",
    "request_id",
    "month_key",
    "caller_path",
    "model_id",
    "approval_id",
    "max_estimated_krw",
    "actual_krw",
    "status",
    "reserved_at",
})
COLUMNS_046 = COLUMNS_043 | frozenset({
    "is_automatic",
    "budget_scope",
    "pre_approval_month_kst",
    "pre_approval_cap_krw",
})
DEFAULTS_046: dict[str, Any] = {
    "is_automatic": False,
    "budget_scope": "general",
    "pre_approval_month_kst": None,
    "pre_approval_cap_krw": None,
}

# Patterns built without literal user-path substrings so this contract file stays hygienic.
_LOCAL_HOME_PATH_RE = re.compile(r"(?:/" + r"Users/|/" + r"home/|[A-Za-z]:\\" + r"Users\\)")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_ALLOWED_EMAIL_DOMAINS = frozenset({"example.com", "example.org", "users.noreply.github.com"})


def _load_core_budget():
    """Import core budget module at test runtime so collection stays clean before implementation."""
    return importlib.import_module("knowgate.domain.budget")


def _load_migration_checker():
    spec = importlib.util.spec_from_file_location("check_new_migrations_pr1", MIGRATION_CHECK_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run_boundaries(root: Path, *options: str) -> tuple[int, str]:
    done = subprocess.run(
        [sys.executable, str(BOUNDARIES_SCRIPT), "--root", str(root), *options],
        capture_output=True,
        text=True,
    )
    return done.returncode, done.stdout + done.stderr


def _pre_approval(core, *, tenant_id: str = "t1", month_kst: str = "2026-12", cap_krw: D = D(30000),
                  scope=None, approval_id: str = "pre-2026-12"):
    return core.MonthlyPreApproval(
        approval_id=approval_id,
        tenant_id=tenant_id,
        scope=core.BudgetScope.METABOLISM if scope is None else scope,
        month_kst=month_kst,
        cap_krw=cap_krw,
    )


def _request(core, *, tenant_id: str = "t1", krw: str | D = "1000", is_automatic: bool = False,
             caller_path: str = "gemini_generate", model_id: str = "gemini-2.5-flash",
             approval_id: str | None = "a1", request_id: str | None = None,
             budget_scope=None, monthly_approval=None):
    payload: dict[str, Any] = {
        "tenant_id": tenant_id,
        "caller_path": caller_path,
        "model_id": model_id,
        "max_estimated_krw": D(krw) if isinstance(krw, str) else krw,
        "is_automatic": is_automatic,
        "approval_id": approval_id,
        "request_id": request_id or uuid4().hex,
    }
    if budget_scope is not None:
        payload["budget_scope"] = budget_scope
    if monthly_approval is not None:
        payload["monthly_approval"] = monthly_approval
    return core.BudgetReservationRequest(**payload)


def _auto_metabolism_request(core, *, tenant_id: str = "t1", krw: str | D = "1000",
                             month_kst: str = "2026-12", cap_krw: D = D(30000),
                             approval_id: str | None = "pre-2026-12", caller_path: str = "metabolism_compost",
                             request_id: str | None = None, monthly_approval: Any = "DEFAULT"):
    pre = (
        _pre_approval(
            core,
            tenant_id=tenant_id,
            month_kst=month_kst,
            cap_krw=cap_krw,
            approval_id=approval_id or "pre-2026-12",
        )
        if monthly_approval == "DEFAULT"
        else monthly_approval
    )
    return _request(
        core,
        tenant_id=tenant_id,
        krw=krw,
        is_automatic=True,
        caller_path=caller_path,
        approval_id=approval_id,
        request_id=request_id,
        budget_scope=core.BudgetScope.METABOLISM,
        monthly_approval=pre,
    )


def _memory_guard(moment: datetime = NOW, tenant_id: str = "t1", **kwargs):
    clock = [moment]
    store = improve_budget.MemoryBudgetStore(lambda: clock[0])
    return improve_budget.MonthlyBudgetGuard(store, tenant_id, **kwargs), clock


class _NoStore:
    """Fails immediately if the budget store is even opened."""

    @contextmanager
    def transaction(self, tenant_id: str):
        raise AssertionError(f"store must not be touched for pre-check denial (tenant={tenant_id})")
        yield  # pragma: no cover


class _ReadOnlySpyStore:
    """Allows reading clock/totals/by_request, but fails if save() is ever called."""

    def __init__(self, now: datetime = NOW, *, actual_spent_krw: D = D(0), held_krw: D = D(0),
                 scope_spent_krw: D | None = None, scope_held_krw: D | None = None) -> None:
        self._now = now
        self._actual = actual_spent_krw
        self._held = held_krw
        self._scope_actual = actual_spent_krw if scope_spent_krw is None else scope_spent_krw
        self._scope_held = held_krw if scope_held_krw is None else scope_held_krw
        self.save_calls = 0

    @contextmanager
    def transaction(self, tenant_id: str):
        yield self

    def now(self) -> datetime:
        return self._now

    def by_request(self, request_id: str):
        return None

    def get(self, reservation_id: str):
        return None

    def totals(self, month_key: str, *, budget_scope=None):
        if budget_scope is not None:
            return improve_budget.BudgetTotals(
                actual_spent_krw=self._scope_actual,
                held_krw=self._scope_held,
                unknown_count=0,
                oldest_pending_at=None,
            )
        return improve_budget.BudgetTotals(
            actual_spent_krw=self._actual,
            held_krw=self._held,
            unknown_count=0,
            oldest_pending_at=None,
        )

    def save(self, reservation) -> None:
        self.save_calls += 1
        raise AssertionError("DB write (ledger.save) must not happen for a rejected automatic call")


class _FakePgCursor:
    """Minimal PostgreSQL cursor simulator supporting 043-only and 046 schemas with strict column checks."""

    _SELECT_RE = re.compile(r"^\s*SELECT\s+(.*?)\s+FROM\s+public\.paid_call_reservations\b(.*)$", re.I | re.S)
    _INSERT_RE = re.compile(r"^\s*INSERT\s+INTO\s+public\.paid_call_reservations\s*\(([^)]+)\)\s*VALUES\s*\(([^)]+)\)", re.I | re.S)

    def __init__(self, repo: _FakePgRepo, draft: dict[tuple[str, str], dict[str, Any]]) -> None:
        self._repo = repo
        self._draft = draft
        self._savepoints: dict[str, dict[tuple[str, str], dict[str, Any]]] = {}
        self._tenant_id: str | None = None
        self._rows: list[dict[str, Any]] = []

    def __enter__(self) -> _FakePgCursor:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None

    def _require_columns(self, names: list[str]) -> None:
        for col in names:
            clean = col.strip().split()[-1].split(".")[-1].strip('"')
            if clean and clean not in self._repo.columns:
                raise psycopg.errors.UndefinedColumn(
                    f'column "{clean}" of relation "paid_call_reservations" does not exist'
                )

    def execute(self, sql: str, params: Any = None) -> _FakePgCursor:
        norm = " ".join(sql.split())
        upper = norm.upper()
        self._rows = []

        if "SET_CONFIG('APP.TENANT_ID'" in upper:
            self._tenant_id = params[0] if isinstance(params, (tuple, list)) else params
            self._rows = [{"set_config": self._tenant_id}]
            return self
        if upper.startswith("SHOW TRANSACTION_ISOLATION"):
            self._rows = [{"transaction_isolation": "read committed"}]
            return self
        if "PG_ADVISORY_XACT_LOCK" in upper:
            self._rows = [{"pg_advisory_xact_lock": ""}]
            return self
        if "CLOCK_TIMESTAMP()" in upper:
            self._rows = [{"now": self._repo.clock()}]
            return self
        if upper.startswith("SAVEPOINT "):
            name = norm.split()[1]
            self._savepoints[name] = {k: dict(v) for k, v in self._draft.items()}
            return self
        if upper.startswith("RELEASE SAVEPOINT "):
            self._savepoints.pop(norm.split()[2], None)
            return self
        if upper.startswith("ROLLBACK TO SAVEPOINT "):
            name = norm.split()[3]
            if name in self._savepoints:
                self._draft.clear()
                self._draft.update({k: dict(v) for k, v in self._savepoints[name].items()})
            return self
        if "INFORMATION_SCHEMA.COLUMNS" in upper or "PG_ATTRIBUTE" in upper:
            if upper.startswith("SELECT EXISTS"):
                target_col = None
                if isinstance(params, (tuple, list)):
                    for value in params:
                        if isinstance(value, str) and value in COLUMNS_046:
                            target_col = value
                for col in ("is_automatic", "budget_scope", "pre_approval_month_kst", "pre_approval_cap_krw"):
                    if f"'{col}'" in norm:
                        target_col = col
                present = (target_col in self._repo.columns) if target_col else (COLUMNS_046 <= self._repo.columns)
                self._rows = [{"exists": present}]
            elif "COUNT(" in upper:
                expected = [
                    col for col in ("is_automatic", "budget_scope", "pre_approval_month_kst", "pre_approval_cap_krw")
                    if f"'{col}'" in norm
                ]
                matched = [col for col in (expected or sorted(self._repo.columns)) if col in self._repo.columns]
                self._rows = [{"count": len(matched), "cnt": len(matched)}]
            else:
                self._rows = [
                    {"column_name": col, "attname": col}
                    for col in sorted(self._repo.columns)
                ]
            return self

        if m := self._INSERT_RE.match(norm):
            cols = [c.strip().strip('"') for c in m.group(1).split(",")]
            val_exprs = [v.strip() for v in m.group(2).split(",")]
            self._require_columns(cols)
            row: dict[str, Any] = {}
            for col in self._repo.columns:
                if col in DEFAULTS_046:
                    row[col] = DEFAULTS_046[col]
            if isinstance(params, dict):
                for col, expr in zip(cols, val_exprs):
                    key = re.sub(r"^%\(([^)]+)\)s$", r"\1", expr)
                    val = params[key]
                    row[col] = val.value if hasattr(val, "value") else val
            else:
                for col, val in zip(cols, params):
                    row[col] = val.value if hasattr(val, "value") else val
            pk = (row["tenant_id"], row["reservation_id"])
            if pk in self._draft and "ON CONFLICT" in upper:
                existing = dict(self._draft[pk])
                existing["status"] = row["status"]
                existing["actual_krw"] = row.get("actual_krw")
                self._draft[pk] = existing
            else:
                self._draft[pk] = row
            return self

        if m := self._SELECT_RE.match(norm):
            select_part, rest = m.group(1), m.group(2)
            # Check for any 046-only column mentioned in WHERE or SELECT on a 043-only table.
            for col in ("is_automatic", "budget_scope", "pre_approval_month_kst", "pre_approval_cap_krw"):
                if re.search(rf"\b{col}\b", norm) and col not in self._repo.columns:
                    raise psycopg.errors.UndefinedColumn(
                        f'column "{col}" of relation "paid_call_reservations" does not exist'
                    )
            if "ACTUAL_SPENT_KRW" in upper and "HELD_KRW" in upper:
                param_list = list(params.values()) if isinstance(params, dict) else list(params or ())
                month_key = next((p for p in param_list if isinstance(p, str) and re.fullmatch(r"\d{4}-\d{2}", p)), "")
                scope_filter = None
                if re.search(r"\bbudget_scope\b", norm, re.I):
                    scope_filter = next(
                        (
                            p.value if hasattr(p, "value") else p
                            for p in param_list
                            if (p.value if hasattr(p, "value") else p) in {"general", "improve", "metabolism"}
                        ),
                        None,
                    )
                own = [
                    r for (tid, _), r in self._draft.items()
                    if tid == self._tenant_id and (scope_filter is None or r.get("budget_scope") == scope_filter)
                ]
                settled = [r["actual_krw"] for r in own if r["status"] == "settled" and r["month_key"] == month_key]
                pending = [r for r in own if r["status"] == "pending"]
                unknown = [r for r in own if r["status"] == "unsettled_unknown"]
                self._rows = [{
                    "actual_spent_krw": sum(settled, D(0)),
                    "held_krw": sum((r["max_estimated_krw"] for r in pending + unknown), D(0)),
                    "unknown_count": len(unknown),
                    "oldest_pending_at": min((r["reserved_at"] for r in pending), default=None),
                }]
                return self

            cols = [c.strip().strip('"') for c in select_part.split(",")]
            self._require_columns(cols)
            filter_col = "request_id" if re.search(r"\brequest_id\s*=", rest, re.I) else "reservation_id"
            if isinstance(params, dict):
                tenant_val = params["tenant_id"]
                lookup_val = params[filter_col]
            else:
                tenant_val = params[0]
                lookup_val = params[1]
            matches = [
                {col: r.get(col) for col in cols}
                for (tid, _), r in self._draft.items()
                if tid == tenant_val and tid == self._tenant_id and r.get(filter_col) == lookup_val
            ]
            self._rows = matches
            return self

        raise AssertionError(f"Unexpected SQL in _FakePgCursor: {norm}")

    def fetchone(self) -> dict[str, Any] | None:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[dict[str, Any]]:
        return list(self._rows)


class _FakePgConn:
    def __init__(self, repo: _FakePgRepo) -> None:
        self._repo = repo
        self._draft: dict[tuple[str, str], dict[str, Any]] = {}

    def __enter__(self) -> _FakePgConn:
        self._draft = {k: dict(v) for k, v in self._repo.rows.items()}
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if exc_type is None:
            self._repo.rows = self._draft
        return None

    def cursor(self) -> _FakePgCursor:
        return _FakePgCursor(self._repo, self._draft)


class _FakePgRepo:
    def __init__(self, *, schema: str = "046", now: datetime = NOW) -> None:
        assert schema in ("043", "046")
        self.columns = COLUMNS_046 if schema == "046" else COLUMNS_043
        self.clock = lambda: now
        self.rows: dict[tuple[str, str], dict[str, Any]] = {}

    def _connect(self) -> _FakePgConn:
        return _FakePgConn(self)


# =============================================================================
# 1. Monthly cap 50,000 KRW & metabolism/cleanup default share 30,000 KRW
# =============================================================================


def test_monthly_cap_constants_and_downward_bounds():
    assert improve_budget.MONTHLY_CAP_KRW == D(50000)
    core = _load_core_budget()
    assert core.MONTHLY_CAP_KRW == D(50000)
    assert core.METABOLISM_DEFAULT_MONTHLY_CAP_KRW == D(30000)
    assert improve_budget.METABOLISM_DEFAULT_MONTHLY_CAP_KRW == D(30000)
    assert D(0) < core.METABOLISM_DEFAULT_MONTHLY_CAP_KRW <= core.MONTHLY_CAP_KRW


def test_guard_allows_exact_50000_krw_and_rejects_excess():
    guard, _ = _memory_guard()
    assert guard.snapshot().monthly_cap_krw == D(50000)
    core = _load_core_budget()
    with pytest.raises(core.MonthlyCapExceededError):
        guard.reserve(_request(core, krw="50000.01"))
    held = guard.reserve(_request(core, krw="50000"))
    assert held.may_call is True
    status = guard.snapshot()
    assert (status.held_krw, status.remaining_krw) == (D(50000), D(0))
    with pytest.raises(core.MonthlyCapExceededError):
        guard.reserve(_request(core, krw="0.000001"))


@pytest.mark.parametrize("bad_cap", [D("50000.01"), D(-1), D("NaN"), D("Infinity"), 50000, None])
def test_guard_constructor_accepts_50000_and_rejects_excess_or_invalid(bad_cap):
    accepted = improve_budget.MonthlyBudgetGuard(_NoStore(), "t1", monthly_cap_krw=D(50000))
    assert accepted is not None
    with pytest.raises(ValueError):
        improve_budget.MonthlyBudgetGuard(_NoStore(), "t1", monthly_cap_krw=bad_cap)


def test_guard_constructor_enforces_metabolism_cap_as_downward_bound():
    core = _load_core_budget()
    # Explicit metabolism_cap_krw cannot exceed 50,000 or the guard's monthly_cap_krw.
    for kwargs in (
        {"metabolism_cap_krw": D("50000.01")},
        {"monthly_cap_krw": D(20000), "metabolism_cap_krw": D(30000)},
        {"metabolism_cap_krw": D(-1)},
        {"metabolism_cap_krw": D("NaN")},
        {"metabolism_cap_krw": D("Infinity")},
        {"metabolism_cap_krw": 30000},
    ):
        with pytest.raises(ValueError):
            improve_budget.MonthlyBudgetGuard(_NoStore(), "t1", **kwargs)

    # Lowering monthly_cap_krw without explicit metabolism_cap_krw auto-clamps metabolism share safely.
    lowered, _ = _memory_guard(monthly_cap_krw=D(20000))
    assert lowered.snapshot().monthly_cap_krw == D(20000)
    with pytest.raises(core.MonthlyCapExceededError):
        lowered.reserve(_auto_metabolism_request(core, krw="20000.01", cap_krw=D(30000)))
    assert lowered.reserve(_auto_metabolism_request(core, krw="20000", cap_krw=D(30000))).may_call is True

    # Explicitly raising metabolism_cap_krw up to 50,000 ceiling is allowed.
    full_share, _ = _memory_guard(monthly_cap_krw=D(50000), metabolism_cap_krw=D(50000))
    assert full_share.reserve(_auto_metabolism_request(core, krw="50000", cap_krw=D(50000))).may_call is True


def test_metabolism_default_30000_share_caps_cleanup_without_blocking_general_share():
    core = _load_core_budget()
    guard, _ = _memory_guard()

    # Even with a 50,000 pre-approval, default guard metabolism share stops at 30,000.
    with pytest.raises(core.MonthlyCapExceededError):
        guard.reserve(_auto_metabolism_request(core, krw="30000.01", cap_krw=D(50000)))

    held_meta = guard.reserve(_auto_metabolism_request(core, krw="30000", cap_krw=D(30000)))
    assert held_meta.may_call is True
    with pytest.raises(core.MonthlyCapExceededError):
        guard.reserve(_auto_metabolism_request(core, krw="0.000001", cap_krw=D(50000)))

    # Remaining 20,000 of the 50,000 total cap stays available for non-metabolism calls.
    held_general = guard.reserve(_request(core, krw="20000", budget_scope=core.BudgetScope.GENERAL))
    assert held_general.may_call is True
    assert guard.snapshot().remaining_krw == D(0)
    with pytest.raises(core.MonthlyCapExceededError):
        guard.reserve(_request(core, krw="0.000001", budget_scope=core.BudgetScope.GENERAL))


def test_metabolism_share_respects_lower_total_remaining_and_lower_pre_approval_cap():
    core = _load_core_budget()

    # Case A: Total ceiling 50,000 limits metabolism when general already used 25,000.
    guard_a, _ = _memory_guard()
    guard_a.reserve(_request(core, krw="25000", budget_scope=core.BudgetScope.GENERAL))
    with pytest.raises(core.MonthlyCapExceededError):
        guard_a.reserve(_auto_metabolism_request(core, krw="25000.01", cap_krw=D(30000)))
    assert guard_a.reserve(_auto_metabolism_request(core, krw="25000", cap_krw=D(30000))).may_call is True

    # Case B: A lower monthly pre-approval cap (10,000) tightens the default 30,000 share cumulatively.
    guard_b, _ = _memory_guard()
    first = guard_b.reserve(_auto_metabolism_request(core, krw="6000", cap_krw=D(10000)))
    guard_b.settle(first.reservation_id, D(6000))
    assert guard_b.reserve(_auto_metabolism_request(core, krw="4000", cap_krw=D(10000))).may_call is True
    with pytest.raises(core.MonthlyCapExceededError):
        guard_b.reserve(_auto_metabolism_request(core, krw="0.01", cap_krw=D(10000)))


# =============================================================================
# 2. Core budget port (`knowgate.domain.budget` / `knowgate.domain.ports`) & boundaries
# =============================================================================


def test_core_budget_port_exports_types_protocol_and_matches_guard_signature():
    core = _load_core_budget()
    ports = importlib.import_module("knowgate.domain.ports")

    required_symbols = (
        "MONTHLY_CAP_KRW",
        "METABOLISM_DEFAULT_MONTHLY_CAP_KRW",
        "BudgetScope",
        "ReservationStatus",
        "MonthlyPreApproval",
        "BudgetReservationRequest",
        "BudgetReservation",
        "BudgetTotals",
        "BudgetStatus",
        "BudgetPort",
        "BudgetError",
        "BudgetDeniedError",
        "AutomatedPaidCallDeniedError",
        "ApprovalRequiredError",
        "EstimateUnknownError",
        "BudgetUnavailableError",
        "UnsettledReservationError",
        "MonthlyCapExceededError",
        "RequestConflictError",
        "ReservationStateError",
        "kst_month_key",
        "max_cost_krw",
    )
    for name in required_symbols:
        assert hasattr(core, name), f"knowgate.domain.budget must export {name}"

    assert hasattr(ports, "BudgetPort"), "knowgate.domain.ports must re-export BudgetPort"
    assert ports.BudgetPort is core.BudgetPort
    assert issubclass(core.BudgetPort, Protocol)

    # improve.budget must re-export the exact same core types/errors (not duplicate incompatible classes).
    for shared in (
        "BudgetScope",
        "ReservationStatus",
        "MonthlyPreApproval",
        "BudgetReservationRequest",
        "BudgetReservation",
        "BudgetTotals",
        "BudgetStatus",
        "BudgetError",
        "BudgetDeniedError",
        "AutomatedPaidCallDeniedError",
        "ApprovalRequiredError",
        "MonthlyCapExceededError",
        "BudgetUnavailableError",
        "RequestConflictError",
    ):
        assert getattr(improve_budget, shared) is getattr(core, shared), (
            f"knowgate.improve.budget.{shared} must be the exact same object as knowgate.domain.budget.{shared}"
        )

    # MonthlyBudgetGuard must satisfy the core BudgetPort protocol and method signatures.
    guard, _ = _memory_guard()
    assert isinstance(guard, core.BudgetPort)
    for method_name, expected_params in (
        ("snapshot", ["self"]),
        ("reserve", ["self", "request"]),
        ("settle", ["self", "reservation_id", "actual_krw"]),
        ("release", ["self", "reservation_id"]),
    ):
        proto_sig = inspect.signature(getattr(core.BudgetPort, method_name))
        impl_sig = inspect.signature(getattr(improve_budget.MonthlyBudgetGuard, method_name))
        assert list(proto_sig.parameters) == expected_params
        assert list(impl_sig.parameters) == expected_params


def test_core_budget_module_registered_in_core_block_and_passes_runtime_boundary_check():
    core_file = ROOT / "src" / "knowgate" / "domain" / "budget.py"
    assert core_file.is_file(), "src/knowgate/domain/budget.py must exist"

    spec = tomllib.loads(BLOCKS_TOML.read_text(encoding="utf-8"))
    assert "knowgate.domain.budget" in spec["blocks"]["core"]["modules"]

    # Static AST check: core budget module must never import ops, adapters, web, or DB packages.
    tree = ast.parse(core_file.read_text(encoding="utf-8"), str(core_file))
    forbidden_prefixes = (
        "psycopg",
        "fastapi",
        "starlette",
        "httpx",
        "uvicorn",
        "knowgate.improve.budget",
        "knowgate.adapters",
        "knowgate.api",
        "knowgate.approvals",
        "knowgate.status",
        "knowgate.tasks",
        "knowgate.skills",
        "knowgate.metabolism",
    )
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    for mod in imported:
        assert not any(mod == bad or mod.startswith(f"{bad}.") for bad in forbidden_prefixes), (
            f"core budget module must not import {mod}"
        )

    code, output = _run_boundaries(ROOT, "--runtime-check", "--json")
    result = json.loads(output)
    assert (code, result["problems"]) == (0, []), output
    assert "knowgate.domain.budget" in result["runtime"]["clean"]


def test_ops_metabolism_block_can_depend_on_core_budget_port_only_not_improve(tmp_path):
    core_file = ROOT / "src" / "knowgate" / "domain" / "budget.py"
    assert core_file.is_file(), "src/knowgate/domain/budget.py must exist"

    shutil.copytree(ROOT / "src" / "knowgate", tmp_path / "src" / "knowgate",
                    ignore=shutil.ignore_patterns("__pycache__", "dist"))
    shutil.copytree(ROOT / "tools" / "boundaries", tmp_path / "tools" / "boundaries")

    blocks_path = tmp_path / "tools" / "boundaries" / "blocks.toml"
    blocks_text = blocks_path.read_text(encoding="utf-8")
    block = tomllib.loads(blocks_text)["blocks"].get("metabolism")
    if block is None:
        blocks_text += (
            '\n[blocks.metabolism]\nlayer = "ops"\nmodules = ["knowgate.metabolism", "knowgate.metabolism.composter"]\n')
    elif "knowgate.metabolism.composter" not in block["modules"]:
        blocks_text = blocks_text.replace(
            '"knowgate.metabolism",', '"knowgate.metabolism",\n    "knowgate.metabolism.composter",', 1)
    blocks_path.write_text(blocks_text, encoding="utf-8")
    block = tomllib.loads(blocks_text)["blocks"]["metabolism"]
    assert block["layer"] == "ops" and "knowgate.metabolism.composter" in block["modules"]
    meta_dir = tmp_path / "src" / "knowgate" / "metabolism"
    meta_dir.mkdir(parents=True, exist_ok=True)
    (meta_dir / "__init__.py").touch()
    (meta_dir / "composter.py").write_text(
        "from knowgate.domain.budget import BudgetDeniedError, BudgetReservationRequest, BudgetScope, MonthlyPreApproval\n"
        "from knowgate.domain.ports import BudgetPort\n",
        encoding="utf-8",
    )

    code, output = _run_boundaries(tmp_path, "--json")
    result = json.loads(output)
    assert (code, result["problems"]) == (0, []), output

    # Importing knowgate.improve.budget directly from metabolism (ops -> ops) MUST be blocked.
    (meta_dir / "composter.py").write_text(
        "from knowgate.improve.budget import MonthlyBudgetGuard\n",
        encoding="utf-8",
    )
    code_bad, output_bad = _run_boundaries(tmp_path)
    assert code_bad == 1 and "ops block metabolism must not import ops block improve" in output_bad, output_bad


@pytest.mark.parametrize(
    "bad_import, expected_fragment",
    [
        ("import psycopg\n", "core must not import psycopg"),
        ("import fastapi\n", "core must not import fastapi"),
        ("from knowgate.improve.budget import MonthlyBudgetGuard\n", "core block core must not import ops block improve"),
        ("from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository\n",
         "core block core must not import plug block rag-pg"),
    ],
)
def test_core_boundary_gate_rejects_core_budget_importing_ops_db_or_web(tmp_path, bad_import, expected_fragment):
    core_file = ROOT / "src" / "knowgate" / "domain" / "budget.py"
    assert core_file.is_file(), "src/knowgate/domain/budget.py must exist"

    shutil.copytree(ROOT / "src" / "knowgate", tmp_path / "src" / "knowgate",
                    ignore=shutil.ignore_patterns("__pycache__", "dist"))
    shutil.copytree(ROOT / "tools" / "boundaries", tmp_path / "tools" / "boundaries")
    target = tmp_path / "src" / "knowgate" / "domain" / "budget.py"
    target.write_text(target.read_text(encoding="utf-8") + "\n" + bad_import, encoding="utf-8")

    code, output = _run_boundaries(tmp_path)
    assert code == 1 and expected_fragment in output, output


# =============================================================================
# 3. Automatic call policy separation (Decision 2: D3-A preserved for improve,
#    KST monthly pre-approval required for metabolism/cleanup)
# =============================================================================


def test_improve_and_general_automatic_calls_remain_fail_closed_d3a():
    core = _load_core_budget()
    guard = improve_budget.MonthlyBudgetGuard(_NoStore(), "t1")
    pre_meta = _pre_approval(core, scope=core.BudgetScope.METABOLISM)
    pre_imp = _pre_approval(core, scope=core.BudgetScope.IMPROVE)

    # Self-improvement loop (D3-A): automatic calls are ALWAYS denied, even with a pre-approval or spoofed scope.
    improve_requests = (
        _request(core, is_automatic=True, caller_path="improve_llm", budget_scope=core.BudgetScope.IMPROVE),
        _request(core, is_automatic=True, caller_path="improve_llm", budget_scope=core.BudgetScope.IMPROVE,
                 approval_id=pre_imp.approval_id, monthly_approval=pre_imp),
        _request(core, is_automatic=True, caller_path="improve_llm", budget_scope=core.BudgetScope.IMPROVE,
                 approval_id=pre_meta.approval_id, monthly_approval=pre_meta),
        _request(core, is_automatic=True, caller_path="improve_llm", budget_scope=core.BudgetScope.METABOLISM,
                 approval_id=pre_meta.approval_id, monthly_approval=pre_meta),
    )
    for req in improve_requests:
        with pytest.raises(core.AutomatedPaidCallDeniedError):
            guard.reserve(req)

    # General paths: automatic calls are ALWAYS denied even if a monthly pre-approval is attached.
    for path in GENERAL_PATHS:
        for pre in (None, pre_meta):
            req = _request(
                core,
                is_automatic=True,
                caller_path=path,
                budget_scope=core.BudgetScope.GENERAL,
                approval_id=pre.approval_id if pre else "a1",
                monthly_approval=pre,
            )
            with pytest.raises(core.AutomatedPaidCallDeniedError):
                guard.reserve(req)

    # Non-boolean is_automatic values forged via model_copy remain denied before touching store.
    valid_manual = _request(core, is_automatic=False)
    for forged_flag in (None, 0, 1, "false"):
        with pytest.raises(core.AutomatedPaidCallDeniedError):
            guard.reserve(valid_manual.model_copy(update={"is_automatic": forged_flag}))


def test_metabolism_automatic_call_requires_valid_pre_approval_before_db_access():
    core = _load_core_budget()
    guard = improve_budget.MonthlyBudgetGuard(_NoStore(), "t1")

    # Model-level validation rejects cap > 50,000, non-positive cap, bad month format, non-Decimal, or extra fields.
    for bad_fields in (
        {"cap_krw": D("50000.01")},
        {"cap_krw": D(0)},
        {"cap_krw": D(-100)},
        {"cap_krw": D("NaN")},
        {"cap_krw": D("Infinity")},
        {"cap_krw": 30000},
        {"month_kst": "2026-00"},
        {"month_kst": "2026-13"},
        {"month_kst": "202612"},
        {"month_kst": ""},
        {"approval_id": ""},
        {"extra_field": "nope"},
    ):
        with pytest.raises(ValidationError):
            core.MonthlyPreApproval(**{
                "approval_id": "pre-2026-12",
                "tenant_id": "t1",
                "scope": core.BudgetScope.METABOLISM,
                "month_kst": "2026-12",
                "cap_krw": D(30000),
                **bad_fields,
            })

    # Guard-level pre-checks reject before touching DB (_NoStore fails test if opened).
    # 1. Missing monthly_approval
    with pytest.raises(core.ApprovalRequiredError):
        guard.reserve(_auto_metabolism_request(core, monthly_approval=None))
    # 2. Missing approval_id
    with pytest.raises(core.ApprovalRequiredError):
        guard.reserve(_auto_metabolism_request(core, approval_id=None,
                                               monthly_approval=_pre_approval(core)))
    # 3. Mismatched approval_id
    with pytest.raises(core.ApprovalRequiredError):
        guard.reserve(_auto_metabolism_request(core, approval_id="other-id",
                                               monthly_approval=_pre_approval(core, approval_id="pre-2026-12")))
    # 4. Wrong pre-approval scope (improve / general)
    for wrong_scope in (core.BudgetScope.IMPROVE, core.BudgetScope.GENERAL):
        with pytest.raises(core.BudgetDeniedError):
            guard.reserve(_auto_metabolism_request(
                core, monthly_approval=_pre_approval(core, scope=wrong_scope)))
    # 5. Wrong tenant on pre-approval
    with pytest.raises(core.BudgetDeniedError):
        guard.reserve(_auto_metabolism_request(
            core, tenant_id="t1", monthly_approval=_pre_approval(core, tenant_id="t2")))
    # 6. Forged pre-approval bypassing Pydantic validation (cap > 50,000 or invalid month)
    valid_auto = _auto_metabolism_request(core)
    forged_over_cap = _pre_approval(core).model_copy(update={"cap_krw": D("50000.01")})
    with pytest.raises(core.BudgetDeniedError):
        guard.reserve(valid_auto.model_copy(update={"monthly_approval": forged_over_cap}))
    forged_bad_month = _pre_approval(core).model_copy(update={"month_kst": "2026-99"})
    with pytest.raises(core.BudgetDeniedError):
        guard.reserve(valid_auto.model_copy(update={"monthly_approval": forged_bad_month}))


@pytest.mark.parametrize(
    "now, wrong_month_kst",
    [
        (NOW, "2026-11"),
        (NOW, "2027-01"),
        (BEFORE_KST_ROLLOVER, "2027-01"),
        (AT_KST_ROLLOVER, "2026-12"),
    ],
)
def test_metabolism_automatic_call_rejects_wrong_kst_month_before_db_write(now, wrong_month_kst):
    core = _load_core_budget()
    spy = _ReadOnlySpyStore(now=now)
    guard = improve_budget.MonthlyBudgetGuard(spy, "t1")
    with pytest.raises(core.ApprovalRequiredError):
        guard.reserve(_auto_metabolism_request(core, krw="100", month_kst=wrong_month_kst))
    assert spy.save_calls == 0


def test_metabolism_automatic_call_rejects_over_cap_before_db_write():
    core = _load_core_budget()

    # Single call exceeds pre-approval cap.
    spy_single = _ReadOnlySpyStore(now=NOW)
    guard_single = improve_budget.MonthlyBudgetGuard(spy_single, "t1")
    with pytest.raises(core.MonthlyCapExceededError):
        guard_single.reserve(_auto_metabolism_request(core, krw="5000.01", cap_krw=D(5000)))
    assert spy_single.save_calls == 0

    # Cumulative scope spend exceeds pre-approval cap.
    spy_cum = _ReadOnlySpyStore(now=NOW, actual_spent_krw=D(4500), scope_spent_krw=D(4500))
    guard_cum = improve_budget.MonthlyBudgetGuard(spy_cum, "t1")
    with pytest.raises(core.MonthlyCapExceededError):
        guard_cum.reserve(_auto_metabolism_request(core, krw="500.01", cap_krw=D(5000)))
    assert spy_cum.save_calls == 0


def test_metabolism_automatic_call_succeeds_with_valid_pre_approval_and_supports_replay_and_settle():
    core = _load_core_budget()
    guard, clock = _memory_guard(moment=BEFORE_KST_ROLLOVER)
    req = _auto_metabolism_request(core, krw="1200", month_kst="2026-12", cap_krw=D(30000))

    first = guard.reserve(req)
    assert first.may_call is True
    assert first.replayed is False
    assert first.is_automatic is True
    assert first.budget_scope is core.BudgetScope.METABOLISM
    assert first.monthly_approval == req.monthly_approval
    assert first.month_key == "2026-12"

    # Retrying the same request_id replays cleanly without RequestConflictError.
    replay = guard.reserve(req)
    assert (replay.reservation_id, replay.may_call, replay.replayed) == (first.reservation_id, False, True)
    assert replay.is_automatic is True
    assert replay.budget_scope is core.BudgetScope.METABOLISM
    assert replay.monthly_approval == req.monthly_approval

    # Tampering with is_automatic, budget_scope, or monthly_approval on the same request_id raises conflict.
    for tampered in (
        req.model_copy(update={"is_automatic": False, "monthly_approval": None}),
        req.model_copy(update={"monthly_approval": _pre_approval(core, cap_krw=D(20000))}),
    ):
        with pytest.raises(core.RequestConflictError):
            guard.reserve(tampered)

    # Settling works normally and records cost in the reservation's KST month.
    settled = guard.settle(first.reservation_id, D("850.5"))
    assert settled.status is core.ReservationStatus.SETTLED
    assert settled.actual_krw == D("850.5")

    # Advancing 1 second past KST midnight makes the 2026-12 pre-approval invalid for new calls.
    clock[0] += timedelta(seconds=1)
    with pytest.raises(core.ApprovalRequiredError):
        guard.reserve(_auto_metabolism_request(core, krw="100", month_kst="2026-12", cap_krw=D(30000)))


# =============================================================================
# 4. Migration 046 contract & PostgresBudgetStore 046/043-only compatibility
# =============================================================================


def test_migration_046_exists_and_prior_migrations_untouched():
    assert MIGRATION_046.is_file(), "db/migrations/046_paid_call_automatic_scope.sql must exist"
    files_046 = sorted(p.name for p in MIGRATIONS_DIR.glob("046_*.sql"))
    assert files_046 == ["046_paid_call_automatic_scope.sql"]

    # 043 must remain untouched (no in-place addition of 046 columns, Forced RLS intact).
    sql_043 = MIGRATION_043.read_text(encoding="utf-8")
    assert "FORCE ROW LEVEL SECURITY" in sql_043
    assert "paid_call_reservations_tenant" in sql_043
    for col_046 in ("is_automatic", "budget_scope", "pre_approval_month_kst", "pre_approval_cap_krw"):
        assert col_046 not in sql_043, f"043 must not be edited in place to add {col_046}"

    # When inside git with origin/main available, verify no 001..045 migration file was modified or deleted.
    base = subprocess.run(
        ["git", "merge-base", "HEAD", "origin/main"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if base.returncode == 0 and base.stdout.strip():
        changed = subprocess.run(
            ["git", "diff", "--name-only", base.stdout.strip(), "--", "db/migrations"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()
        prior_pattern = re.compile(r"^db/migrations/(0(?:[0-3][0-9]|4[0-5]))_.*\.sql$")
        modified_prior = [path for path in changed if prior_pattern.match(path)]
        assert modified_prior == [], f"Existing 001..045 migrations must not be modified: {modified_prior}"


def test_migration_046_sql_is_additive_idempotent_and_preserves_forced_rls():
    assert MIGRATION_046.is_file(), "db/migrations/046_paid_call_automatic_scope.sql must exist"
    sql_043 = MIGRATION_043.read_text(encoding="utf-8")
    sql_046 = MIGRATION_046.read_text(encoding="utf-8")

    # Must pass tools/check_new_migrations.py with 0 risky statements and no breaks-previous-version exemptions.
    checker = _load_migration_checker()
    old_tables = checker.created_tables(sql_043)
    new_tables = checker.created_tables(sql_046) - old_tables
    found_problems: list[tuple[int, str, str]] = []
    for line, stmt, comments in checker.statements(sql_046):
        assert not any(checker.REASON.search(c) for c in comments), (
            f"046 must be strictly additive without breaks-previous-version exemption (line {line})"
        )
        for problem in checker.problems(stmt, new_tables):
            found_problems.append((line, problem, stmt))
    assert found_problems == [], f"046 failed migration safety checks: {found_problems}"

    # Strip SQL comments before checking structural clauses.
    code_only = re.sub(r"--[^\n]*", " ", sql_046)
    code_only = re.sub(r"/\*.*?\*/", " ", code_only, flags=re.S)
    normalized = " ".join(code_only.split())

    assert re.search(r"\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:public\.)?paid_call_reservations\b", normalized, re.I)

    # All four additive columns must use ADD COLUMN IF NOT EXISTS for 2x idempotency.
    assert re.search(
        r"\bADD\s+COLUMN\s+IF\s+NOT\s+EXISTS\s+is_automatic\s+boolean\b[^;]*\bNOT\s+NULL\b[^;]*\bDEFAULT\s+false\b",
        normalized,
        re.I,
    ), "046 must add is_automatic boolean NOT NULL DEFAULT false with IF NOT EXISTS"
    assert re.search(
        r"\bADD\s+COLUMN\s+IF\s+NOT\s+EXISTS\s+budget_scope\s+text\b[^;]*\bNOT\s+NULL\b[^;]*\bDEFAULT\s+'general'",
        normalized,
        re.I,
    ), "046 must add budget_scope text NOT NULL DEFAULT 'general' with IF NOT EXISTS"
    assert re.search(
        r"\bADD\s+COLUMN\s+IF\s+NOT\s+EXISTS\s+pre_approval_month_kst\s+text\b",
        normalized,
        re.I,
    ), "046 must add nullable pre_approval_month_kst text with IF NOT EXISTS"
    assert re.search(
        r"\bADD\s+COLUMN\s+IF\s+NOT\s+EXISTS\s+pre_approval_cap_krw\s+numeric\s*\(\s*18\s*,\s*6\s*\)",
        normalized,
        re.I,
    ), "046 must add nullable pre_approval_cap_krw numeric(18, 6) with IF NOT EXISTS"

    # Must not weaken Forced RLS, policies, or role grants from 043.
    forbidden_sql = (
        r"\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b",
        r"\bNO\s+FORCE\s+ROW\s+LEVEL\s+SECURITY\b",
        r"\bDROP\s+POLICY\b",
        r"\bDROP\s+TABLE\b",
        r"\bDROP\s+COLUMN\b",
        r"\bTRUNCATE\b",
        r"\bDELETE\s+FROM\b",
        r"\bGRANT\b[^;]*\bTO\s+(?:PUBLIC|anon|authenticated|service_role)\b",
    )
    for pattern in forbidden_sql:
        assert not re.search(pattern, normalized, re.I), f"046 must not contain forbidden SQL matching {pattern}"


def test_postgres_store_preserves_automatic_and_scope_across_reread_and_retry():
    core = _load_core_budget()
    repo = _FakePgRepo(schema="046", now=NOW)
    store = improve_budget.PostgresBudgetStore(repo)
    guard = improve_budget.MonthlyBudgetGuard(store, "t1")

    req = _auto_metabolism_request(core, tenant_id="t1", krw="1500", month_kst="2026-12", cap_krw=D(30000))
    first = guard.reserve(req)
    assert first.may_call is True
    assert first.is_automatic is True
    assert first.budget_scope is core.BudgetScope.METABOLISM
    assert first.monthly_approval == req.monthly_approval

    # Stored row must persist the 046 columns accurately.
    stored_row = repo.rows[("t1", first.reservation_id)]
    assert stored_row["is_automatic"] is True
    assert stored_row["budget_scope"] == "metabolism"
    assert stored_row["pre_approval_month_kst"] == "2026-12"
    assert stored_row["pre_approval_cap_krw"] == D(30000)

    # Re-reading via PostgresBudgetStore must NOT overwrite is_automatic to False or lose budget_scope.
    with store.transaction("t1") as ledger:
        by_req = ledger.by_request(req.request_id)
        by_id = ledger.get(first.reservation_id)
    for loaded in (by_req, by_id):
        assert loaded is not None
        assert loaded.is_automatic is True
        assert loaded.budget_scope is core.BudgetScope.METABOLISM
        assert loaded.monthly_approval == req.monthly_approval

    # Retry with identical request_id must replay cleanly instead of raising RequestConflictError.
    replay = guard.reserve(req)
    assert (replay.reservation_id, replay.may_call, replay.replayed) == (first.reservation_id, False, True)
    assert replay.is_automatic is True
    assert replay.budget_scope is core.BudgetScope.METABOLISM

    # Retry with altered is_automatic or monthly_approval must raise RequestConflictError.
    with pytest.raises(core.RequestConflictError):
        guard.reserve(req.model_copy(update={"is_automatic": False, "monthly_approval": None}))
    with pytest.raises(core.RequestConflictError):
        guard.reserve(req.model_copy(update={"monthly_approval": _pre_approval(core, cap_krw=D(25000))}))

    # Scoped totals through PostgresBudgetStore must enforce the 30,000 metabolism share and 50,000 total cap.
    with pytest.raises(core.MonthlyCapExceededError):
        guard.reserve(_auto_metabolism_request(core, tenant_id="t1", krw="28500.01", cap_krw=D(30000)))
    second = guard.reserve(_auto_metabolism_request(core, tenant_id="t1", krw="28500", cap_krw=D(30000)))
    assert second.may_call is True
    assert guard.reserve(_request(core, tenant_id="t1", krw="20000", budget_scope=core.BudgetScope.GENERAL)).may_call


def test_postgres_store_is_safe_on_043_only_database():
    core = _load_core_budget()
    repo = _FakePgRepo(schema="043", now=NOW)
    store = improve_budget.PostgresBudgetStore(repo)
    guard = improve_budget.MonthlyBudgetGuard(store, "t1")

    # 1. Automatic metabolism call on a 043-only DB MUST fail closed with BudgetUnavailableError and write 0 rows.
    auto_req = _auto_metabolism_request(core, tenant_id="t1", krw="500")
    with pytest.raises(core.BudgetUnavailableError):
        guard.reserve(auto_req)
    assert repo.rows == {}

    # 2. Manual non-general scope on a 043-only DB MUST fail closed (never silently drop budget_scope).
    manual_meta = _request(core, tenant_id="t1", krw="500", is_automatic=False,
                           caller_path="metabolism_compost", budget_scope=core.BudgetScope.METABOLISM)
    with pytest.raises(core.BudgetUnavailableError):
        guard.reserve(manual_meta)
    assert repo.rows == {}

    # 3. Manual general call on a 043-only DB must either succeed cleanly with preserved defaults OR fail closed
    #    with BudgetUnavailableError — never crash with raw UndefinedColumn / KeyError / ValidationError.
    manual_general = _request(core, tenant_id="t1", krw="500", is_automatic=False,
                              caller_path="gemini_generate", budget_scope=core.BudgetScope.GENERAL)
    try:
        res = guard.reserve(manual_general)
    except core.BudgetUnavailableError:
        assert repo.rows == {}
    else:
        assert res.may_call is True
        assert res.is_automatic is False
        assert res.budget_scope is core.BudgetScope.GENERAL
        assert res.monthly_approval is None
        replay = guard.reserve(manual_general)
        assert (replay.reservation_id, replay.may_call, replay.replayed) == (res.reservation_id, False, True)


def test_live_postgres_046_idempotency_forced_rls_and_043_only_safety():
    admin_url = os.getenv(hub_pg.ADMIN_ENV)
    if not admin_url:
        pytest.skip(f"needs {hub_pg.ADMIN_ENV}")

    core = _load_core_budget()
    all_names = sorted(p.name for p in hub_pg.MIGRATIONS.glob("*.sql"))
    assert "046_paid_call_automatic_scope.sql" in all_names

    schema_queries = (
        "SELECT relrowsecurity, relforcerowsecurity, relacl::text FROM pg_class WHERE oid = %s::regclass",
        "SELECT attname, atttypid, atttypmod, attnotnull FROM pg_attribute WHERE attrelid = %s::regclass AND attnum > 0 ORDER BY attnum",
        "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = %s::regclass ORDER BY 1",
        "SELECT pg_get_indexdef(indexrelid) FROM pg_index WHERE indrelid = %s::regclass ORDER BY 1",
        ("SELECT polname, polcmd, polroles, pg_get_expr(polqual, polrelid), pg_get_expr(polwithcheck, polrelid)"
         " FROM pg_policy WHERE polrelid = %s::regclass ORDER BY 1"),
    )

    def read_schema(conn):
        return [conn.execute(q, ("public.paid_call_reservations",)).fetchall() for q in schema_queries]

    # Part A: Full 001..046 + 2x idempotent reapply of 046 + Forced RLS + automatic round-trip.
    with hub_pg.provisioned_dsn(admin_url) as dsn:
        apply_migrations(admin_url, dsn, *all_names)
        admin_dsn = make_conninfo(admin_url, dbname=conninfo_to_dict(dsn)["dbname"])
        with psycopg.connect(admin_dsn, autocommit=True) as admin:
            before = read_schema(admin)
            apply_migrations(admin_url, dsn, "046_paid_call_automatic_scope.sql")
            assert read_schema(admin) == before
            assert before[0][0][:2] == (True, True)

        with psycopg.connect(dsn, autocommit=True) as app:
            privs = app.execute(
                "SELECT ARRAY(SELECT p FROM unnest(%s::text[]) p WHERE has_table_privilege(%s, p))",
                (PRIVILEGES, "public.paid_call_reservations"),
            ).fetchone()[0]
            assert privs == ["SELECT", "INSERT", "UPDATE"]

        with PostgresKnowledgeRepository(dsn) as repo:
            tenant = f"t-{uuid4().hex[:12]}"
            store = improve_budget.PostgresBudgetStore(repo)
            guard = improve_budget.MonthlyBudgetGuard(store, tenant)
            now_month = guard.snapshot().month_key
            req = _auto_metabolism_request(core, tenant_id=tenant, krw="100", month_kst=now_month, cap_krw=D(30000))
            held = guard.reserve(req)
            assert held.may_call is True and held.is_automatic is True and held.budget_scope is core.BudgetScope.METABOLISM
            replay = guard.reserve(req)
            assert (replay.reservation_id, replay.may_call, replay.replayed, replay.is_automatic) == (
                held.reservation_id, False, True, True
            )
            other = improve_budget.MonthlyBudgetGuard(store, tenant + "-other")
            assert other.snapshot().held_krw == D(0)

    # Part B: Real 043-only DB (without 046) refuses automatic metabolism calls cleanly.
    names_through_043 = [name for name in all_names if name <= "043_paid_call_reservations.sql"]
    with hub_pg.provisioned_dsn(admin_url) as dsn_043:
        apply_migrations(admin_url, dsn_043, *names_through_043)
        with PostgresKnowledgeRepository(dsn_043) as repo_043:
            tenant = f"t-{uuid4().hex[:12]}"
            guard_043 = improve_budget.MonthlyBudgetGuard(improve_budget.PostgresBudgetStore(repo_043), tenant)
            with pytest.raises(core.BudgetUnavailableError):
                guard_043.reserve(_auto_metabolism_request(core, tenant_id=tenant, krw="100", month_kst="2026-12"))


# =============================================================================
# 5. Public OSS hygiene & safety
# =============================================================================


def test_pr1_files_pass_public_oss_hygiene():
    targets = (
        Path(__file__).resolve(),
        ROOT / "src" / "knowgate" / "improve" / "budget.py",
        ROOT / "src" / "knowgate" / "domain" / "budget.py",
        MIGRATION_046,
    )
    for path in targets:
        assert path.is_file(), f"expected PR 1 file to exist: {path.relative_to(ROOT)}"
        text = path.read_text(encoding="utf-8")
        assert not contains_secret(text), f"secret token pattern found in {path.relative_to(ROOT)}"
        assert not _DSN_SECRET_RE.search(text), f"credentialed DSN found in {path.relative_to(ROOT)}"
        assert not _LOCAL_HOME_PATH_RE.search(text), f"local home path found in {path.relative_to(ROOT)}"
        bad_emails = [
            match.group(0)
            for match in _EMAIL_RE.finditer(text)
            if match.group(1).lower() not in _ALLOWED_EMAIL_DOMAINS
        ]
        assert bad_emails == [], f"personal email found in {path.relative_to(ROOT)}: {bad_emails}"
