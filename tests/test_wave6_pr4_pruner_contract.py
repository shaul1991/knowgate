"""Wave 6 PR 4 contract tests: 1st-pass free pruning signals, pruner & CLI (`knowgate.metabolism.{signals,pruner}`).

Executable failing contract tests written ahead of implementation for HUB-713 PR 4
(0 knowledge mutations, 0 paid model calls, 0 new DB migrations):

1. Mode & Fail-Closed Contract (`KNOWGATE_METABOLISM_MODE` in `off|observe|propose`):
   - `off`: 0 DB access, 0 writes, 0 paid calls across signal reader, pruner, and CLI.
   - `observe`: strictly read-only (`REPEATABLE READ, READ ONLY`), 0 writes, 0 paid calls;
     returns `PruneReport` (scanned_documents, candidate_count, action_counts, reason_counts, proposals, bundle=None).
   - `propose`: strictly read-only (0 writes to `documents`, `operating_rules`, or ledger; 0 paid calls);
     returns `PruneReport` with structured `ProposalBundle` (proposals + action/reason summaries, applied=False,
     requires_owner_approval=True).
2. Zero Paid Model Calls Invariant:
   - Neither `signals.py` nor `pruner.py` imports any LLM/embedding/HTTP adapter (AST + runtime spy).
3. Non-RLS Tables (`documents`, `query_traces`) Tenant & Workspace Isolation (Phase 1 Trap #5):
   - Every SQL query explicitly scopes `tenant_id` (and `workspace_id` when given) inside a read-only transaction.
   - Python layer re-verifies every returned row and raises `ScopeViolation(PermissionError)` Fail-Closed on any leak.
4. Signal Collection & Domain Connection (`signals.py` + `pruner.py` -> `domain.metabolism.evaluate_document`):
   - Converts wrong-answer reports, `valid_until`/half-life, explicit contradiction/supersession/deprecation,
     same-ACL duplicate fingerprints, and `working` `completed_at` into `Room2Record` + `MetabolismSignal`.
   - 1 wrong-answer report never demotes; requires >=2 distinct `query_id`s + >=1 corroborating signal.
   - `evergreen` is immune to age/wrong-answer demotion without an explicit signal.
   - Signals before `last_verified_at` or after `now` never create false-positive proposals.
   - 100% deterministic across repeated runs and input permutations.
5. CLI Contract (`src/knowgate/cli.py` + `Settings.metabolism_mode`):
   - `knowgate metabolism prune` and `knowgate metabolism observe` with `--tenant`, `--workspace`, `--mode`, `--json`.
   - Ceiling enforcement (CLI cannot raise `--mode` above `KNOWGATE_METABOLISM_MODE`), 0 DB/AI calls on `off`,
     0 writes and 0 paid calls on `observe`/`propose`.
6. Block Boundaries & Zero-Migration Contract:
   - `[blocks.metabolism]` (`layer = "ops"`) registers `knowgate.metabolism.signals` and `knowgate.metabolism.pruner`,
     never imports other `ops` blocks (such as `knowgate.improve`), `host` blocks, or AI adapters;
     `tools/check_boundaries.py --runtime-check` passes with 0 known violations.
   - 0 new DB migration files beyond `047_metabolism_ledger.sql`.
7. Public OSS Hygiene & Optional Live PG16 E2E Verification.
"""

from __future__ import annotations

import ast
import importlib
import json
import os
import re
import subprocess
import sys
import tomllib
from collections.abc import Sequence
from contextlib import contextmanager
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID, uuid4

import httpx
import hub_pg
import psycopg
import pytest
from cycle_pg import apply_migrations
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from pydantic import ValidationError

from knowgate import cli
from knowgate.adapters.ai import gemini as gemini_adapter
from knowgate.adapters.ai import registry as ai_registry
from knowgate.adapters.ai import reranker as reranker_adapter
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.config import Settings
from knowgate.domain import metabolism as dom
from knowgate.domain.models import (
    ChunkRecord,
    DocumentRecord,
    DocumentStatus,
    DriftStatus,
    KnowledgeTier,
)
from knowgate.domain.secret_text import has_any_secret_in_full
from knowgate.metabolism import ledger as ledger_mod

ROOT = Path(__file__).resolve().parents[1]
SIGNALS_MODULE_NAME = "knowgate.metabolism.signals"
PRUNER_MODULE_NAME = "knowgate.metabolism.pruner"
SIGNALS_MODULE_PATH = ROOT / "src" / "knowgate" / "metabolism" / "signals.py"
PRUNER_MODULE_PATH = ROOT / "src" / "knowgate" / "metabolism" / "pruner.py"
BLOCKS_TOML_PATH = ROOT / "tools" / "boundaries" / "blocks.toml"
CHECK_BOUNDARIES_SCRIPT = ROOT / "tools" / "check_boundaries.py"
MIGRATIONS_DIR = ROOT / "db" / "migrations"
MIGRATION_047_NAME = "047_metabolism_ledger.sql"

NOW = datetime(2027, 6, 15, 12, 0, tzinfo=UTC)
DAY = timedelta(days=1)

FP_KEEP = dom.fingerprint_content("evergreen core invariant document")
FP_EPHEM_OLD = dom.fingerprint_content("short-lived release checklist past half-life")
FP_EPHEM_FRESH = dom.fingerprint_content("fresh ephemeral rollout note")
FP_WORK_DONE = dom.fingerprint_content("completed task scratchpad note")
FP_DUP = dom.fingerprint_content("duplicated onboarding snippet")
FP_WRONG = dom.fingerprint_content("drifting doc with wrong answer reports")


def _signals_mod():
    """Import target signals module inside tests so missing-module failures report FAILED, not fixture ERROR."""
    return importlib.import_module(SIGNALS_MODULE_NAME)


def _pruner_mod():
    """Import target pruner module inside tests so missing-module failures report FAILED, not fixture ERROR."""
    return importlib.import_module(PRUNER_MODULE_NAME)


def _settings(**overrides) -> Settings:
    return Settings(_env_file=None, **overrides)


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


def _make_doc_input(
    sig_mod,
    *,
    document_id: str = "doc-1",
    tenant_id: str = "tenant-alpha",
    workspace_id: str = "ws-core",
    content_fingerprint: str = FP_EPHEM_FRESH,
    knowledge_kind: dom.KnowledgeKind = dom.KnowledgeKind.EPHEMERAL,
    status: dom.Room2Status = dom.Room2Status.ACTIVE,
    access: dom.AccessEnvelope | None = None,
    last_verified_at: datetime = NOW - 5 * DAY,
    updated_at: datetime | None = None,
    valid_until: date | None = None,
    drift_status: DriftStatus = DriftStatus.SYNCED,
    completed_at: datetime | None = None,
    explicit_signals: tuple[dom.SignalKind, ...] = (),
):
    resolved_access = access or _make_access(tenant_id=tenant_id, workspace_id=workspace_id)
    return sig_mod.DocumentCandidateInput(
        document_id=document_id,
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        content_fingerprint=content_fingerprint,
        knowledge_kind=knowledge_kind,
        status=status,
        access=resolved_access,
        last_verified_at=last_verified_at,
        updated_at=updated_at if updated_at is not None else last_verified_at,
        valid_until=valid_until,
        drift_status=drift_status,
        completed_at=completed_at,
        explicit_signals=explicit_signals,
    )


def _make_wrong_answer(
    sig_mod,
    *,
    trace_id: str = "trace-1",
    tenant_id: str = "tenant-alpha",
    workspace_id: str = "ws-core",
    document_id: str = "doc-1",
    observed_at: datetime = NOW - DAY,
    reason: str = "WRONG_CITATION",
):
    return sig_mod.WrongAnswerRow(
        trace_id=trace_id,
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        document_id=document_id,
        observed_at=observed_at,
        reason=reason,
    )


def _make_explicit_signal(
    sig_mod,
    *,
    signal_id: str = "exp-1",
    tenant_id: str = "tenant-alpha",
    workspace_id: str = "ws-core",
    document_id: str = "doc-1",
    kind: dom.SignalKind = dom.SignalKind.EXPLICIT_CONTRADICTION,
    observed_at: datetime = NOW - DAY,
    detail: str = "superseded by newer policy",
):
    return sig_mod.ExplicitSignalRow(
        signal_id=signal_id,
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        document_id=document_id,
        kind=kind,
        observed_at=observed_at,
        detail=detail,
    )


def _make_mixed_snapshot(sig_mod, *, tenant_id: str = "tenant-alpha", workspace_id: str = "ws-core"):
    """Build a 4-document snapshot covering keep, quarantine, cold_archive, and compost."""
    docs = (
        # 1. KEEP (evergreen, even if old)
        _make_doc_input(
            sig_mod,
            document_id="doc-1-keep",
            tenant_id=tenant_id,
            workspace_id=workspace_id,
            content_fingerprint=FP_KEEP,
            knowledge_kind=dom.KnowledgeKind.EVERGREEN,
            last_verified_at=NOW - 120 * DAY,
        ),
        # 2. DEMOTE_QUARANTINE (2 distinct wrong-answer reports + code drift)
        _make_doc_input(
            sig_mod,
            document_id="doc-2-quarantine",
            tenant_id=tenant_id,
            workspace_id=workspace_id,
            content_fingerprint=FP_WRONG,
            knowledge_kind=dom.KnowledgeKind.EPHEMERAL,
            last_verified_at=NOW - 5 * DAY,
            updated_at=NOW - 2 * DAY,
            drift_status=DriftStatus.STALE_SUSPECTED,
        ),
        # 3. DEMOTE_COLD_ARCHIVE (ephemeral past 21d half-life)
        _make_doc_input(
            sig_mod,
            document_id="doc-3-cold",
            tenant_id=tenant_id,
            workspace_id=workspace_id,
            content_fingerprint=FP_EPHEM_OLD,
            knowledge_kind=dom.KnowledgeKind.EPHEMERAL,
            last_verified_at=NOW - 25 * DAY,
        ),
        # 4. COMPOST (working doc completed > 14d ago)
        _make_doc_input(
            sig_mod,
            document_id="doc-4-compost",
            tenant_id=tenant_id,
            workspace_id=workspace_id,
            content_fingerprint=FP_WORK_DONE,
            knowledge_kind=dom.KnowledgeKind.WORKING,
            last_verified_at=NOW - 20 * DAY,
            completed_at=NOW - 16 * DAY,
        ),
    )
    wrong_answers = (
        _make_wrong_answer(
            sig_mod,
            trace_id="q-1",
            tenant_id=tenant_id,
            workspace_id=workspace_id,
            document_id="doc-2-quarantine",
            observed_at=NOW - 2 * DAY,
        ),
        _make_wrong_answer(
            sig_mod,
            trace_id="q-2",
            tenant_id=tenant_id,
            workspace_id=workspace_id,
            document_id="doc-2-quarantine",
            observed_at=NOW - DAY,
        ),
    )
    return docs, wrong_answers


class FailOnTouchRepo:
    """Repository double that fails immediately if any DB connection or attribute is touched."""

    def open(self) -> None:
        raise AssertionError("DB repo.open() must not be called when metabolism mode is off")

    def close(self) -> None:
        raise AssertionError("DB repo.close() must not be called when metabolism mode is off")

    def _connect(self):
        raise AssertionError("DB repo._connect() must not be called when metabolism mode is off")

    def __getattr__(self, name: str):
        raise AssertionError(f"DB repo.{name} must not be accessed when metabolism mode is off")


class FailOnTouchLedger:
    """Ledger double that fails immediately if touched in off mode."""

    @property
    def mode(self) -> ledger_mod.MetabolismMode:
        return ledger_mod.MetabolismMode.OFF

    def list_events(self, tenant_id: str, *, document_id: str | None = None):
        raise AssertionError("ledger.list_events() must not be called when metabolism mode is off")

    def __getattr__(self, name: str):
        raise AssertionError(f"ledger.{name} must not be accessed when metabolism mode is off")


class FailOnTouchSource:
    """Signal source double that fails immediately if collect() is called in off mode."""

    def __init__(self, mode: ledger_mod.MetabolismMode = ledger_mod.MetabolismMode.OFF) -> None:
        self._mode = mode

    @property
    def mode(self) -> ledger_mod.MetabolismMode:
        return self._mode

    def collect(self, tenant_id: str, *, workspace_id: str | None = None, now: datetime | None = None):
        raise AssertionError("signal source.collect() must not be called when effective mode is off")


class _FakeCursor:
    def __init__(self, conn: FakeConnection) -> None:
        self._conn = conn
        self._rows: list[dict] = []

    def __enter__(self) -> _FakeCursor:
        return self

    def __exit__(self, *exc_info: object) -> None:
        return None

    def execute(self, query: object, params: object = None) -> _FakeCursor:
        self._rows = self._conn._handle(str(query), params)
        return self

    def fetchall(self) -> list[dict]:
        return list(self._rows)

    def fetchone(self) -> dict | None:
        return self._rows[0] if self._rows else None

    def __iter__(self):
        return iter(self._rows)


class FakeConnection:
    """psycopg-compatible read-only connection double for SQL and Python-layer scope verification."""

    def __init__(
        self,
        *,
        read_only: str = "on",
        document_rows: Sequence[dict] = (),
        trace_rows: Sequence[dict] = (),
        chunk_rows: Sequence[dict] = (),
        event_rows: Sequence[dict] = (),
    ) -> None:
        self.read_only = read_only
        self.document_rows = list(document_rows)
        self.trace_rows = list(trace_rows)
        self.chunk_rows = list(chunk_rows)
        self.event_rows = list(event_rows)
        self.queries: list[tuple[str, object]] = []

    def _handle(self, query: str, params: object) -> list[dict]:
        self.queries.append((query, params))
        low = " ".join(query.lower().split())
        if "transaction_read_only" in low:
            return [{"read_only": self.read_only, "transaction_read_only": self.read_only}]
        if low.startswith("set transaction") or "set_config(" in low:
            return []
        if "knowledge_events" in low:
            return list(self.event_rows)
        if "query_traces" in low:
            return list(self.trace_rows)
        if "document_chunks" in low:
            return list(self.chunk_rows)
        if "documents" in low:
            return list(self.document_rows)
        return []

    def execute(self, query: object, params: object = None) -> _FakeCursor:
        return _FakeCursor(self).execute(query, params)

    def cursor(self) -> _FakeCursor:
        return _FakeCursor(self)

    def commit(self) -> None:
        return None

    def rollback(self) -> None:
        return None


class FakeRepo:
    """Repository double supporting `_connect()` and context manager usage like `PostgresKnowledgeRepository`."""

    def __init__(self, conn: FakeConnection) -> None:
        self.conn = conn
        self.connect_calls = 0

    def open(self) -> None:
        return None

    def close(self) -> None:
        return None

    def __enter__(self) -> FakeRepo:
        self.open()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    @contextmanager
    def _connect(self):
        self.connect_calls += 1
        yield self.conn


def _pg_doc_row(
    *,
    doc_id: UUID | None = None,
    tenant_id: str = "tenant-alpha",
    workspace_id: str = "ws-core",
    tier: str = "group",
    owner_id: str = "owner-1",
    allowed_roles: list[str] | None = None,
    scope_labels: dict[str, str] | None = None,
    status: str = "active",
    valid_until: date | None = None,
    drift_status: str = "synced",
    created_at: datetime = NOW - 30 * DAY,
    updated_at: datetime = NOW - 25 * DAY,
) -> dict:
    return {
        "id": doc_id or uuid4(),
        "tenant_id": tenant_id,
        "workspace_id": workspace_id,
        "tier": tier,
        "owner_id": owner_id,
        "allowed_roles": list(allowed_roles) if allowed_roles is not None else ["dev", "ops"],
        "scope_labels": dict(scope_labels) if scope_labels is not None else {"env": "prod"},
        "status": status,
        "doc_version": "v1",
        "effective_date": None,
        "valid_until": valid_until,
        "source_type": "mcp_memory",
        "source_filename": "notes/sample.md",
        "linked_repo": None,
        "drift_status": drift_status,
        "tags": [],
        "created_at": created_at,
        "updated_at": updated_at,
    }


def _pg_trace_row(
    *,
    trace_id: UUID | None = None,
    tenant_id: str = "tenant-alpha",
    workspace_id: str = "ws-core",
    document_id: UUID | str,
    created_at: datetime = NOW - DAY,
    reason: str = "WRONG_CITATION",
    chunk_id: UUID | None = None,
) -> dict:
    doc_uuid = UUID(str(document_id))
    return {
        "trace_id": trace_id or uuid4(),
        "tenant_id": tenant_id,
        "workspace_id": workspace_id,
        "document_id": doc_uuid,
        "created_at": created_at,
        "feedback_reason": reason,
        "reason": reason,
        "mcp_evidence_document_ids": [doc_uuid],
        "cited_chunk_ids": [chunk_id] if chunk_id else [],
    }


def _extract_imported_modules(tree: ast.AST, *, package_prefix: str = "knowgate.metabolism") -> set[str]:
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                if node.level > 1:
                    imported.add(f"<relative-parent-level-{node.level}>")
                elif node.module:
                    imported.add(f"{package_prefix}.{node.module}")
            elif node.module:
                imported.add(node.module)
        elif isinstance(node, ast.Call):
            func_name = node.func.id if isinstance(node.func, ast.Name) else getattr(node.func, "attr", "")
            if func_name in {"import_module", "__import__"}:
                if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    imported.add(node.args[0].value)
                else:
                    imported.add("<dynamic-import>")
    return imported


# ---------------------------------------------------------------------------
# 1. Mode & Fail-Closed Contract (`KNOWGATE_METABOLISM_MODE`: off / observe / propose)
# ---------------------------------------------------------------------------


def test_off_mode_signal_reader_and_pruner_perform_zero_db_access_and_zero_writes(monkeypatch):
    sig_mod = _signals_mod()
    pruner_mod = _pruner_mod()
    monkeypatch.delenv(ledger_mod.METABOLISM_MODE_ENV, raising=False)

    # Default (unset) and explicit "off" both touch 0 DB connections and 0 ledger methods.
    for reader in (
        sig_mod.PostgresMetabolismSignalReader(FailOnTouchRepo(), ledger=FailOnTouchLedger()),
        sig_mod.PostgresMetabolismSignalReader(FailOnTouchRepo(), ledger=FailOnTouchLedger(), mode="off"),
        sig_mod.InMemoryMetabolismSignalReader(
            documents=_make_mixed_snapshot(sig_mod)[0],
            wrong_answers=_make_mixed_snapshot(sig_mod)[1],
            mode="off",
        ),
    ):
        assert reader.mode is ledger_mod.MetabolismMode.OFF
        collected = reader.collect("tenant-alpha", workspace_id="ws-core", now=NOW)
        assert collected.db_touched is False
        assert collected.records == ()
        assert collected.signals == ()

    # FirstPassPruner in off mode never invokes source.collect().
    for pruner in (
        pruner_mod.FirstPassPruner(FailOnTouchSource(mode=ledger_mod.MetabolismMode.OBSERVE)),
        pruner_mod.FirstPassPruner(FailOnTouchSource(mode=ledger_mod.MetabolismMode.PROPOSE), mode="off"),
        # Source ceiling is OFF -> even if caller asks for propose, effective mode stays OFF (Fail-Closed).
        pruner_mod.FirstPassPruner(FailOnTouchSource(mode=ledger_mod.MetabolismMode.OFF), mode="propose"),
    ):
        report = pruner.run("tenant-alpha", workspace_id="ws-core", now=NOW)
        assert report.mode is ledger_mod.MetabolismMode.OFF
        assert report.db_touched is False
        assert report.scanned_documents == 0
        assert report.candidate_count == 0
        assert report.proposals == ()
        assert report.bundle is None
        assert report.paid_calls == 0
        assert report.writes_performed == 0

    # Pure snapshot and pure prune_collected also short-circuit cleanly in off mode.
    docs, wrong_answers = _make_mixed_snapshot(sig_mod)
    snap_off = sig_mod.collect_signals_from_snapshot(
        tenant_id="tenant-alpha", documents=docs, wrong_answers=wrong_answers, now=NOW, mode="off"
    )
    assert snap_off.records == () and snap_off.signals == () and snap_off.db_touched is False

    snap_obs = sig_mod.collect_signals_from_snapshot(
        tenant_id="tenant-alpha", documents=docs, wrong_answers=wrong_answers, now=NOW, mode="observe"
    )
    pruned_off = pruner_mod.prune_collected(snap_obs, mode="off", now=NOW)
    assert pruned_off.mode is ledger_mod.MetabolismMode.OFF
    assert pruned_off.db_touched is False
    assert pruned_off.scanned_documents == 0
    assert pruned_off.proposals == ()
    assert pruned_off.bundle is None


def test_observe_mode_is_strictly_read_only_and_returns_observation_report():
    sig_mod = _signals_mod()
    pruner_mod = _pruner_mod()
    docs, wrong_answers = _make_mixed_snapshot(sig_mod)

    source = sig_mod.InMemoryMetabolismSignalReader(
        documents=docs,
        wrong_answers=wrong_answers,
        mode=ledger_mod.MetabolismMode.OBSERVE,
    )
    assert isinstance(source, sig_mod.MetabolismSignalSource)
    pruner = pruner_mod.FirstPassPruner(source, mode=ledger_mod.MetabolismMode.OBSERVE)
    report = pruner.run("tenant-alpha", workspace_id="ws-core", now=NOW)

    assert report.mode is ledger_mod.MetabolismMode.OBSERVE
    assert report.tenant_id == "tenant-alpha"
    assert report.workspace_id == "ws-core"
    assert report.evaluated_at == NOW
    assert report.scanned_documents == 4
    assert report.candidate_count == 3
    assert len(report.proposals) == 3
    assert sum(report.action_counts.values()) == report.scanned_documents
    assert report.action_counts[dom.MetabolismAction.KEEP.value] == 1
    assert report.action_counts[dom.MetabolismAction.DEMOTE_QUARANTINE.value] == 1
    assert report.action_counts[dom.MetabolismAction.DEMOTE_COLD_ARCHIVE.value] == 1
    assert report.action_counts[dom.MetabolismAction.COMPOST.value] == 1
    assert report.bundle is None
    assert report.paid_calls == 0
    assert report.writes_performed == 0

    by_doc = {p.document_id: p for p in report.proposals}
    assert set(by_doc) == {"doc-2-quarantine", "doc-3-cold", "doc-4-compost"}
    assert by_doc["doc-2-quarantine"].recommended_action is dom.MetabolismAction.DEMOTE_QUARANTINE
    assert by_doc["doc-3-cold"].recommended_action is dom.MetabolismAction.DEMOTE_COLD_ARCHIVE
    assert by_doc["doc-4-compost"].recommended_action is dom.MetabolismAction.COMPOST
    for proposal in report.proposals:
        assert proposal.requires_owner_approval is True
        assert proposal.applied is False
        assert proposal.tenant_id == "tenant-alpha"


def test_propose_mode_builds_structured_bundle_with_zero_writes_and_zero_room2_mutation():
    sig_mod = _signals_mod()
    pruner_mod = _pruner_mod()
    docs, wrong_answers = _make_mixed_snapshot(sig_mod)

    # Seed an in-memory Room 1 ledger to prove PR 4 propose mode writes 0 events and 0 bodies.
    mem_ledger = ledger_mod.InMemoryMetabolismLedger(mode=ledger_mod.MetabolismMode.PROPOSE)
    seed_doc = DocumentRecord(
        tenant_id="tenant-alpha",
        workspace_id="ws-core",
        title="Existing Room 2 Doc",
        tier=KnowledgeTier.GROUP,
        owner_id="owner-1",
        allowed_roles=["dev", "ops"],
        scope_labels={"env": "prod"},
        source_type="mcp_memory",
        source_filename="notes/seed.md",
        raw_content="unchanged memory body",
    )
    mem_ledger.record_document_saved(seed_doc, occurred_at=NOW - 30 * DAY)
    events_before = mem_ledger.list_events("tenant-alpha")

    source = sig_mod.InMemoryMetabolismSignalReader(
        documents=docs,
        wrong_answers=wrong_answers,
        mode=ledger_mod.MetabolismMode.PROPOSE,
    )
    pruner = pruner_mod.FirstPassPruner(source, mode=ledger_mod.MetabolismMode.PROPOSE)
    report = pruner.run("tenant-alpha", workspace_id="ws-core", now=NOW)

    assert report.mode is ledger_mod.MetabolismMode.PROPOSE
    assert report.scanned_documents == 4
    assert report.candidate_count == 3
    assert report.paid_calls == 0
    assert report.writes_performed == 0
    assert report.bundle is not None
    assert isinstance(report.bundle, pruner_mod.ProposalBundle)

    bundle = report.bundle
    assert re.fullmatch(r"^sha256:[0-9a-f]{64}$", bundle.bundle_id)
    assert bundle.tenant_id == "tenant-alpha"
    assert bundle.workspace_id == "ws-core"
    assert bundle.policy_version == dom.POLICY_VERSION
    assert bundle.created_at == NOW
    assert bundle.proposals == report.proposals
    assert bundle.requires_owner_approval is True
    assert bundle.applied is False
    assert bundle.paid_calls == 0
    assert bundle.action_counts == {
        dom.MetabolismAction.COMPOST.value: 1,
        dom.MetabolismAction.DEMOTE_COLD_ARCHIVE.value: 1,
        dom.MetabolismAction.DEMOTE_QUARANTINE.value: 1,
    }
    assert bundle.reason_counts["wrong_answer_reports"] == 1
    assert bundle.reason_counts["code_drift"] == 1
    assert bundle.reason_counts["ephemeral_half_life_exceeded"] == 1
    assert bundle.reason_counts["working_grace_period_exceeded"] == 1
    assert mem_ledger.list_events("tenant-alpha") == events_before

    # Frozen models refuse tampering with applied / requires_owner_approval / paid_calls.
    with pytest.raises(ValidationError):
        report.writes_performed = 1  # type: ignore[misc]
    with pytest.raises(ValidationError):
        pruner_mod.ProposalBundle.model_validate({**bundle.model_dump(), "applied": True})
    with pytest.raises(ValidationError):
        pruner_mod.ProposalBundle.model_validate({**bundle.model_dump(), "requires_owner_approval": False})
    with pytest.raises(ValidationError):
        pruner_mod.PruneReport.model_validate({**report.model_dump(), "paid_calls": 1})


# ---------------------------------------------------------------------------
# 2. Zero Paid Model Calls Invariant (AST + Runtime Spy)
# ---------------------------------------------------------------------------


def test_signals_and_pruner_ast_never_import_llm_embedding_or_http_adapters():
    for path in (SIGNALS_MODULE_PATH, PRUNER_MODULE_PATH):
        assert path.is_file(), f"Missing target module: {path}"
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        imported = _extract_imported_modules(tree)

        forbidden_prefixes = (
            "knowgate.adapters.ai",
            "knowgate.adapters.egress",
            "httpx",
            "requests",
            "urllib",
            "aiohttp",
            "openai",
            "anthropic",
            "google",
        )
        hits = [
            mod
            for mod in sorted(imported)
            if mod.startswith("<")
            or any(mod == prefix or mod.startswith(prefix + ".") for prefix in forbidden_prefixes)
        ]
        assert hits == [], f"Forbidden model/HTTP imports in {path.name}: {hits}"


def test_runtime_spy_proves_zero_paid_model_or_http_calls_across_all_modes(monkeypatch):
    sig_mod = _signals_mod()
    pruner_mod = _pruner_mod()

    def _forbid(*args, **kwargs):
        raise AssertionError("Paid model, embedding, or outbound HTTP call is strictly forbidden in PR 4")

    monkeypatch.setattr(httpx.Client, "send", _forbid)
    monkeypatch.setattr(httpx.AsyncClient, "send", _forbid)
    monkeypatch.setattr(ai_registry, "build_ai_ports", _forbid)
    monkeypatch.setattr(ai_registry, "build_jev_client", _forbid)
    monkeypatch.setattr(gemini_adapter.GeminiEmbeddingAdapter, "__init__", _forbid)
    monkeypatch.setattr(gemini_adapter.GeminiChatAdapter, "__init__", _forbid)
    monkeypatch.setattr(reranker_adapter.GeminiRerankerAdapter, "__init__", _forbid)

    docs, wrong_answers = _make_mixed_snapshot(sig_mod)
    doc_uuid = uuid4()
    fake_conn = FakeConnection(
        document_rows=[_pg_doc_row(doc_id=doc_uuid, drift_status="stale_suspected", updated_at=NOW - 2 * DAY)],
        trace_rows=[
            _pg_trace_row(document_id=doc_uuid, created_at=NOW - 2 * DAY),
            _pg_trace_row(document_id=doc_uuid, created_at=NOW - DAY),
        ],
    )
    fake_repo = FakeRepo(fake_conn)

    for mode in (ledger_mod.MetabolismMode.OFF, ledger_mod.MetabolismMode.OBSERVE, ledger_mod.MetabolismMode.PROPOSE):
        mem_source = sig_mod.InMemoryMetabolismSignalReader(documents=docs, wrong_answers=wrong_answers, mode=mode)
        mem_report = pruner_mod.FirstPassPruner(mem_source, mode=mode).run("tenant-alpha", workspace_id="ws-core", now=NOW)
        assert mem_report.paid_calls == 0

        pg_source = sig_mod.PostgresMetabolismSignalReader(fake_repo, mode=mode)
        pg_report = pruner_mod.FirstPassPruner(pg_source, mode=mode).run("tenant-alpha", workspace_id="ws-core", now=NOW)
        assert pg_report.paid_calls == 0


# ---------------------------------------------------------------------------
# 3. Non-RLS Tables (`documents`, `query_traces`) Tenant & Workspace Isolation (Trap #5)
# ---------------------------------------------------------------------------


def test_postgres_signal_reader_sql_enforces_readonly_tx_explicit_scope_and_no_free_text():
    sig_mod = _signals_mod()
    doc_uuid = uuid4()
    conn = FakeConnection(
        document_rows=[_pg_doc_row(doc_id=doc_uuid, tenant_id="tenant-alpha", workspace_id="ws-core")],
        trace_rows=[_pg_trace_row(document_id=doc_uuid, tenant_id="tenant-alpha", workspace_id="ws-core")],
    )
    repo = FakeRepo(conn)
    reader = sig_mod.PostgresMetabolismSignalReader(repo, mode=ledger_mod.MetabolismMode.OBSERVE)

    # Blank tenant_id or blank workspace_id fails closed BEFORE touching DB.
    for bad_tenant, bad_ws in (("", None), ("   ", None), ("tenant-alpha", ""), ("tenant-alpha", "  ")):
        with pytest.raises(ValueError):
            reader.collect(bad_tenant, workspace_id=bad_ws, now=NOW)
    assert repo.connect_calls == 0
    assert conn.queries == []

    # Valid read runs strictly in a READ ONLY transaction with explicit tenant_id & workspace_id filters.
    collected = reader.collect("tenant-alpha", workspace_id="ws-core", now=NOW)
    assert collected.db_touched is True
    assert len(collected.records) == 1

    normalized_queries = [" ".join(sql.lower().split()) for sql, _ in conn.queries]
    assert any("set transaction" in q and "read only" in q for q in normalized_queries), normalized_queries
    assert any("transaction_read_only" in q for q in normalized_queries), normalized_queries

    scoped_queries = [
        (q, params)
        for (raw_sql, params), q in zip(conn.queries, normalized_queries, strict=True)
        if "documents" in q or "query_traces" in q
    ]
    assert len(scoped_queries) >= 2, "must query both non-RLS tables (documents and query_traces)"

    forbidden_sql_terms = (
        "insert ",
        "update ",
        "delete ",
        "truncate ",
        "drop ",
        "alter ",
        "select *",
        "*,",
        "raw_content",
        "query_text",
        "feedback_note",
        "mcp_answer",
    )
    for q, params in scoped_queries:
        assert "where " in q, f"non-RLS query missing WHERE clause: {q}"
        where_part = q.split("where ", 1)[1]
        assert "tenant_id" in where_part, f"non-RLS query missing tenant_id filter: {q}"
        assert "workspace_id" in where_part, f"non-RLS query missing workspace_id filter: {q}"
        if isinstance(params, dict):
            assert "tenant-alpha" in params.values()
            assert "ws-core" in params.values()
        elif isinstance(params, (tuple, list)):
            assert "tenant-alpha" in params
            assert "ws-core" in params
        for bad in forbidden_sql_terms:
            assert bad not in q, f"forbidden SQL term {bad!r} in read-only signal query: {q}"

    # If the connection reports transaction_read_only != 'on', fail closed BEFORE reading data tables.
    writable_conn = FakeConnection(read_only="off")
    writable_reader = sig_mod.PostgresMetabolismSignalReader(FakeRepo(writable_conn), mode="observe")
    with pytest.raises(PermissionError):
        writable_reader.collect("tenant-alpha", workspace_id="ws-core", now=NOW)
    assert not any("documents" in q.lower() or "query_traces" in q.lower() for q, _ in writable_conn.queries)


@pytest.mark.parametrize(
    "leak_case",
    [
        "doc_other_tenant",
        "doc_other_workspace",
        "trace_other_tenant",
        "trace_other_workspace",
    ],
)
def test_non_rls_cross_tenant_or_cross_workspace_leak_fails_closed_with_scope_violation(leak_case: str):
    sig_mod = _signals_mod()
    pruner_mod = _pruner_mod()
    assert issubclass(sig_mod.ScopeViolation, PermissionError)

    doc_uuid = uuid4()
    good_doc = _pg_doc_row(doc_id=doc_uuid, tenant_id="tenant-alpha", workspace_id="ws-core")
    good_trace = _pg_trace_row(document_id=doc_uuid, tenant_id="tenant-alpha", workspace_id="ws-core")

    if leak_case == "doc_other_tenant":
        doc_rows = [good_doc, _pg_doc_row(tenant_id="tenant-beta", workspace_id="ws-core")]
        trace_rows = [good_trace]
    elif leak_case == "doc_other_workspace":
        doc_rows = [good_doc, _pg_doc_row(tenant_id="tenant-alpha", workspace_id="ws-other")]
        trace_rows = [good_trace]
    elif leak_case == "trace_other_tenant":
        doc_rows = [good_doc]
        trace_rows = [good_trace, _pg_trace_row(document_id=doc_uuid, tenant_id="tenant-beta", workspace_id="ws-core")]
    else:
        doc_rows = [good_doc]
        trace_rows = [good_trace, _pg_trace_row(document_id=doc_uuid, tenant_id="tenant-alpha", workspace_id="ws-other")]

    # 1) PostgresMetabolismSignalReader must re-verify rows in Python and fail closed.
    pg_reader = sig_mod.PostgresMetabolismSignalReader(
        FakeRepo(FakeConnection(document_rows=doc_rows, trace_rows=trace_rows)),
        mode=ledger_mod.MetabolismMode.OBSERVE,
    )
    with pytest.raises(sig_mod.ScopeViolation):
        pg_reader.collect("tenant-alpha", workspace_id="ws-core", now=NOW)

    # 2) Pure snapshot normalization must also reject cross-tenant / cross-workspace rows Fail-Closed.
    if leak_case.startswith("doc_"):
        bad_doc = _make_doc_input(
            sig_mod,
            document_id="doc-leaked",
            tenant_id="tenant-beta" if "tenant" in leak_case else "tenant-alpha",
            workspace_id="ws-other" if "workspace" in leak_case else "ws-core",
        )
        with pytest.raises(sig_mod.ScopeViolation):
            sig_mod.collect_signals_from_snapshot(
                tenant_id="tenant-alpha",
                workspace_id="ws-core",
                documents=(bad_doc,),
                now=NOW,
                mode="observe",
            )
    else:
        good_input = _make_doc_input(sig_mod, document_id="doc-1", tenant_id="tenant-alpha", workspace_id="ws-core")
        bad_wa = _make_wrong_answer(
            sig_mod,
            trace_id="q-leak",
            document_id="doc-1",
            tenant_id="tenant-beta" if "tenant" in leak_case else "tenant-alpha",
            workspace_id="ws-other" if "workspace" in leak_case else "ws-core",
        )
        with pytest.raises(sig_mod.ScopeViolation):
            sig_mod.collect_signals_from_snapshot(
                tenant_id="tenant-alpha",
                workspace_id="ws-core",
                documents=(good_input,),
                wrong_answers=(bad_wa,),
                now=NOW,
                mode="observe",
            )

    # 3) prune_collected itself must reject a CollectedSignals carrying another tenant's Room2Record.
    foreign_record = dom.Room2Record(
        document_id="doc-foreign",
        content_fingerprint=FP_EPHEM_FRESH,
        knowledge_kind=dom.KnowledgeKind.EPHEMERAL,
        status=dom.Room2Status.ACTIVE,
        access=_make_access(tenant_id="tenant-beta", workspace_id="ws-core"),
        last_verified_at=NOW - 30 * DAY,
    )
    tampered = sig_mod.CollectedSignals(
        tenant_id="tenant-alpha",
        workspace_id="ws-core",
        collected_at=NOW,
        db_touched=False,
        records=(foreign_record,),
        signals=(),
    )
    with pytest.raises(sig_mod.ScopeViolation):
        pruner_mod.prune_collected(tampered, mode="observe", now=NOW)


# ---------------------------------------------------------------------------
# 4. Signal Collection & Domain Connection (`signals.py` + `pruner.py`)
# ---------------------------------------------------------------------------


def test_wrong_answer_report_alone_never_demotes_and_requires_two_distinct_queries_plus_corroboration():
    sig_mod = _signals_mod()
    pruner_mod = _pruner_mod()

    def _run(doc, wrong_answers):
        collected = sig_mod.collect_signals_from_snapshot(
            tenant_id="tenant-alpha",
            workspace_id="ws-core",
            documents=(doc,),
            wrong_answers=wrong_answers,
            now=NOW,
            mode="propose",
        )
        return pruner_mod.prune_collected(collected, mode="propose", now=NOW)

    synced_doc = _make_doc_input(sig_mod, document_id="doc-wa", drift_status=DriftStatus.SYNCED, last_verified_at=NOW - 5 * DAY)
    drifting_doc = _make_doc_input(
        sig_mod,
        document_id="doc-wa",
        drift_status=DriftStatus.STALE_SUSPECTED,
        last_verified_at=NOW - 5 * DAY,
        updated_at=NOW - 2 * DAY,
    )
    expired_doc = _make_doc_input(
        sig_mod,
        document_id="doc-wa",
        drift_status=DriftStatus.SYNCED,
        last_verified_at=NOW - 5 * DAY,
        valid_until=(NOW - 2 * DAY).date(),
    )

    wa1 = _make_wrong_answer(sig_mod, trace_id="q-1", document_id="doc-wa", observed_at=NOW - 2 * DAY)
    wa1_dup = _make_wrong_answer(sig_mod, trace_id="q-1", document_id="doc-wa", observed_at=NOW - DAY)
    wa2 = _make_wrong_answer(sig_mod, trace_id="q-2", document_id="doc-wa", observed_at=NOW - DAY)

    # A) 1 wrong-answer report alone -> KEEP (0 proposals)
    assert _run(synced_doc, (wa1,)).proposals == ()
    # B) 2 reports from the SAME query_id + code drift -> still only 1 distinct query -> KEEP
    assert _run(drifting_doc, (wa1, wa1_dup)).proposals == ()
    # C) 2 distinct wrong-answer reports WITHOUT corroborating signal -> KEEP
    assert _run(synced_doc, (wa1, wa2)).proposals == ()
    # D) 1 wrong-answer report WITH corroborating signal -> KEEP
    assert _run(drifting_doc, (wa1,)).proposals == ()
    assert _run(expired_doc, (wa1,)).proposals == ()

    # E) 2 distinct wrong-answer reports + CODE_DRIFT -> DEMOTE_QUARANTINE
    rep_drift = _run(drifting_doc, (wa1, wa2))
    assert len(rep_drift.proposals) == 1
    assert rep_drift.proposals[0].recommended_action is dom.MetabolismAction.DEMOTE_QUARANTINE
    assert rep_drift.proposals[0].target_status is dom.Room2Status.QUARANTINE
    assert set(rep_drift.proposals[0].reasons) == {"wrong_answer_reports", "code_drift"}

    # F) 2 distinct wrong-answer reports + expired valid_until (STALE_UNVERIFIED) -> DEMOTE_QUARANTINE
    rep_expired = _run(expired_doc, (wa1, wa2))
    assert len(rep_expired.proposals) == 1
    assert rep_expired.proposals[0].recommended_action is dom.MetabolismAction.DEMOTE_QUARANTINE
    assert set(rep_expired.proposals[0].reasons) == {"wrong_answer_reports", "stale_unverified"}


def test_signal_mapping_covers_expiry_half_life_contradiction_supersession_duplicates_and_working_completed_at():
    sig_mod = _signals_mod()
    pruner_mod = _pruner_mod()

    access_shared = _make_access(tenant_id="tenant-alpha", workspace_id="ws-core", tier=KnowledgeTier.GROUP, allowed_roles=("dev",))
    access_personal_a = _make_access(
        tenant_id="tenant-alpha", workspace_id="ws-core", tier=KnowledgeTier.PERSONAL, owner_id="alice", allowed_roles=()
    )
    access_personal_b = _make_access(
        tenant_id="tenant-alpha", workspace_id="ws-core", tier=KnowledgeTier.PERSONAL, owner_id="bob", allowed_roles=()
    )

    docs = (
        # Half-life exceeded (>21d) -> DEMOTE_COLD_ARCHIVE
        _make_doc_input(
            sig_mod,
            document_id="doc-ephem-expired",
            content_fingerprint=FP_EPHEM_OLD,
            knowledge_kind=dom.KnowledgeKind.EPHEMERAL,
            last_verified_at=NOW - 22 * DAY,
        ),
        # Half-life NOT exceeded (<=21d) -> KEEP
        _make_doc_input(
            sig_mod,
            document_id="doc-ephem-fresh",
            content_fingerprint=FP_EPHEM_FRESH,
            knowledge_kind=dom.KnowledgeKind.EPHEMERAL,
            last_verified_at=NOW - 10 * DAY,
            valid_until=(NOW + 10 * DAY).date(),
        ),
        # Explicit contradiction on EVERGREEN -> DEMOTE_QUARANTINE
        _make_doc_input(
            sig_mod,
            document_id="doc-contradicted",
            content_fingerprint=dom.fingerprint_content("contradicted evergreen"),
            knowledge_kind=dom.KnowledgeKind.EVERGREEN,
            last_verified_at=NOW - 3 * DAY,
        ),
        # Duplicate fingerprint in SAME AccessEnvelope: older doc superseded, newer canonical kept
        _make_doc_input(
            sig_mod,
            document_id="doc-dup-older",
            content_fingerprint=FP_DUP,
            knowledge_kind=dom.KnowledgeKind.EVERGREEN,
            access=access_shared,
            last_verified_at=NOW - 10 * DAY,
        ),
        _make_doc_input(
            sig_mod,
            document_id="doc-dup-newer",
            content_fingerprint=FP_DUP,
            knowledge_kind=dom.KnowledgeKind.EVERGREEN,
            access=access_shared,
            last_verified_at=NOW - 2 * DAY,
        ),
        # Duplicate fingerprint in DIFFERENT AccessEnvelopes (Alice vs Bob personal): MUST NOT supersede each other!
        _make_doc_input(
            sig_mod,
            document_id="doc-acl-alice",
            content_fingerprint=FP_DUP,
            knowledge_kind=dom.KnowledgeKind.EVERGREEN,
            access=access_personal_a,
            last_verified_at=NOW - 10 * DAY,
        ),
        _make_doc_input(
            sig_mod,
            document_id="doc-acl-bob",
            content_fingerprint=FP_DUP,
            knowledge_kind=dom.KnowledgeKind.EVERGREEN,
            access=access_personal_b,
            last_verified_at=NOW - 1 * DAY,
        ),
        # Working doc completed > 14d ago -> COMPOST
        _make_doc_input(
            sig_mod,
            document_id="doc-work-done",
            content_fingerprint=FP_WORK_DONE,
            knowledge_kind=dom.KnowledgeKind.WORKING,
            last_verified_at=NOW - 20 * DAY,
            completed_at=NOW - 15 * DAY,
        ),
        # Working doc still active (completed_at=None) -> KEEP
        _make_doc_input(
            sig_mod,
            document_id="doc-work-open",
            content_fingerprint=dom.fingerprint_content("still open task notes"),
            knowledge_kind=dom.KnowledgeKind.WORKING,
            last_verified_at=NOW - 20 * DAY,
            completed_at=None,
        ),
    )
    explicit = (
        _make_explicit_signal(
            sig_mod,
            signal_id="exp-contra-1",
            document_id="doc-contradicted",
            kind=dom.SignalKind.EXPLICIT_CONTRADICTION,
            observed_at=NOW - DAY,
        ),
    )

    collected = sig_mod.collect_signals_from_snapshot(
        tenant_id="tenant-alpha",
        workspace_id="ws-core",
        documents=docs,
        explicit_signals=explicit,
        now=NOW,
        mode="propose",
    )
    report = pruner_mod.prune_collected(collected, mode="propose", now=NOW)
    by_doc = {p.document_id: p for p in report.proposals}

    assert set(by_doc) == {"doc-ephem-expired", "doc-contradicted", "doc-dup-older", "doc-work-done"}
    assert by_doc["doc-ephem-expired"].recommended_action is dom.MetabolismAction.DEMOTE_COLD_ARCHIVE
    assert by_doc["doc-contradicted"].recommended_action is dom.MetabolismAction.DEMOTE_QUARANTINE
    assert "explicit_contradiction" in by_doc["doc-contradicted"].reasons
    assert by_doc["doc-dup-older"].recommended_action is dom.MetabolismAction.DEMOTE_QUARANTINE
    assert "explicit_supersession" in by_doc["doc-dup-older"].reasons
    assert by_doc["doc-work-done"].recommended_action is dom.MetabolismAction.COMPOST
    assert "working_grace_period_exceeded" in by_doc["doc-work-done"].reasons
    # Canonical duplicate and distinct-ACL personal docs are preserved.
    for kept in ("doc-ephem-fresh", "doc-dup-newer", "doc-acl-alice", "doc-acl-bob", "doc-work-open"):
        assert kept not in by_doc


def test_evergreen_protection_blocks_age_and_wrong_answer_demotion_unless_explicit():
    sig_mod = _signals_mod()
    pruner_mod = _pruner_mod()

    evergreen_doc = _make_doc_input(
        sig_mod,
        document_id="doc-evergreen",
        content_fingerprint=FP_KEEP,
        knowledge_kind=dom.KnowledgeKind.EVERGREEN,
        last_verified_at=NOW - 400 * DAY,
        updated_at=NOW - 2 * DAY,
        valid_until=(NOW - 30 * DAY).date(),
        drift_status=DriftStatus.STALE_SUSPECTED,
    )
    wrong_answers = tuple(
        _make_wrong_answer(sig_mod, trace_id=f"q-{i}", document_id="doc-evergreen", observed_at=NOW - DAY)
        for i in range(1, 4)
    )

    # Without an explicit contradiction/supersession/deprecation signal, evergreen is NEVER demoted.
    collected = sig_mod.collect_signals_from_snapshot(
        tenant_id="tenant-alpha",
        workspace_id="ws-core",
        documents=(evergreen_doc,),
        wrong_answers=wrong_answers,
        now=NOW,
        mode="observe",
    )
    report = pruner_mod.prune_collected(collected, mode="observe", now=NOW)
    assert report.scanned_documents == 1
    assert report.candidate_count == 0
    assert report.proposals == ()
    assert report.action_counts == {dom.MetabolismAction.KEEP.value: 1}

    # With an explicit deprecation signal, evergreen IS proposed for quarantine.
    collected_exp = sig_mod.collect_signals_from_snapshot(
        tenant_id="tenant-alpha",
        workspace_id="ws-core",
        documents=(evergreen_doc,),
        wrong_answers=wrong_answers,
        explicit_signals=(
            _make_explicit_signal(
                sig_mod,
                signal_id="exp-dep-1",
                document_id="doc-evergreen",
                kind=dom.SignalKind.EXPLICIT_DEPRECATION,
                observed_at=NOW - DAY,
            ),
        ),
        now=NOW,
        mode="propose",
    )
    report_exp = pruner_mod.prune_collected(collected_exp, mode="propose", now=NOW)
    assert len(report_exp.proposals) == 1
    assert report_exp.proposals[0].recommended_action is dom.MetabolismAction.DEMOTE_QUARANTINE
    assert report_exp.proposals[0].reasons == ("explicit_deprecation",)


def test_pre_reverification_and_future_signals_are_excluded_from_proposals():
    sig_mod = _signals_mod()
    pruner_mod = _pruner_mod()

    reverified_at = NOW - 2 * DAY
    doc = _make_doc_input(
        sig_mod,
        document_id="doc-reverified",
        content_fingerprint=FP_WRONG,
        knowledge_kind=dom.KnowledgeKind.EPHEMERAL,
        last_verified_at=reverified_at,
        # Drift and expiry happened BEFORE reverification -> must be ignored.
        updated_at=NOW - 10 * DAY,
        valid_until=(NOW - 10 * DAY).date(),
        drift_status=DriftStatus.STALE_SUSPECTED,
    )
    # Signals strictly before last_verified_at and signals in the future (> NOW) must both be ignored.
    wrong_answers = (
        _make_wrong_answer(sig_mod, trace_id="q-old-1", document_id="doc-reverified", observed_at=NOW - 5 * DAY),
        _make_wrong_answer(sig_mod, trace_id="q-old-2", document_id="doc-reverified", observed_at=NOW - 4 * DAY),
        _make_wrong_answer(sig_mod, trace_id="q-future-1", document_id="doc-reverified", observed_at=NOW + DAY),
        _make_wrong_answer(sig_mod, trace_id="q-future-2", document_id="doc-reverified", observed_at=NOW + 2 * DAY),
    )
    explicit = (
        _make_explicit_signal(
            sig_mod,
            signal_id="exp-before-verify",
            document_id="doc-reverified",
            kind=dom.SignalKind.EXPLICIT_CONTRADICTION,
            observed_at=NOW - 3 * DAY,
        ),
        _make_explicit_signal(
            sig_mod,
            signal_id="exp-in-future",
            document_id="doc-reverified",
            kind=dom.SignalKind.EXPLICIT_SUPERSESSION,
            observed_at=NOW + timedelta(minutes=1),
        ),
    )

    collected = sig_mod.collect_signals_from_snapshot(
        tenant_id="tenant-alpha",
        workspace_id="ws-core",
        documents=(doc,),
        wrong_answers=wrong_answers,
        explicit_signals=explicit,
        now=NOW,
        mode="propose",
    )
    report = pruner_mod.prune_collected(collected, mode="propose", now=NOW)
    assert report.scanned_documents == 1
    assert report.candidate_count == 0
    assert report.proposals == ()


def test_pruner_is_100_percent_deterministic_across_repeated_runs_and_input_permutations():
    sig_mod = _signals_mod()
    pruner_mod = _pruner_mod()
    docs, wrong_answers = _make_mixed_snapshot(sig_mod)

    source_a = sig_mod.InMemoryMetabolismSignalReader(documents=docs, wrong_answers=wrong_answers, mode="propose")
    pruner_a = pruner_mod.FirstPassPruner(source_a, mode="propose")

    report_1 = pruner_a.run("tenant-alpha", workspace_id="ws-core", now=NOW)
    report_2 = pruner_a.run("tenant-alpha", workspace_id="ws-core", now=NOW)

    # Shuffled / reversed input order must still produce byte-identical JSON output and identical IDs.
    source_b = sig_mod.InMemoryMetabolismSignalReader(
        documents=tuple(reversed(docs)),
        wrong_answers=tuple(reversed(wrong_answers)),
        mode="propose",
    )
    report_3 = pruner_mod.FirstPassPruner(source_b, mode="propose").run("tenant-alpha", workspace_id="ws-core", now=NOW)

    assert report_1 == report_2 == report_3
    assert report_1.model_dump_json() == report_2.model_dump_json() == report_3.model_dump_json()
    assert [p.document_id for p in report_1.proposals] == sorted(p.document_id for p in report_1.proposals)


# ---------------------------------------------------------------------------
# 5. CLI Contract (`knowgate metabolism prune|observe` & `Settings.metabolism_mode`)
# ---------------------------------------------------------------------------


def test_settings_metabolism_mode_defaults_off_and_rejects_invalid_values(monkeypatch):
    monkeypatch.delenv("KNOWGATE_METABOLISM_MODE", raising=False)
    monkeypatch.delenv("METABOLISM_MODE", raising=False)
    assert _settings().metabolism_mode == "off"

    monkeypatch.setenv("KNOWGATE_METABOLISM_MODE", " Observe ")
    assert _settings().metabolism_mode == "observe"

    monkeypatch.setenv("KNOWGATE_METABOLISM_MODE", "PROPOSE")
    assert _settings().metabolism_mode == "propose"

    for invalid in ("apply", "auto", "on", "true", "enforce"):
        monkeypatch.setenv("KNOWGATE_METABOLISM_MODE", invalid)
        with pytest.raises((ValidationError, ValueError)):
            _settings()


def test_cli_metabolism_off_mode_ceiling_and_zero_db_zero_ai_calls(monkeypatch, capsys):
    def _forbid_db(*args, **kwargs):
        raise AssertionError("DB must never be opened when metabolism CLI is off or refused")

    def _forbid_ai(*args, **kwargs):
        raise AssertionError("AI services/ports must never be built by knowgate metabolism CLI")

    monkeypatch.setattr(cli, "PostgresKnowledgeRepository", _forbid_db)
    monkeypatch.setattr(cli, "_build_services", _forbid_ai)
    monkeypatch.setattr(httpx.Client, "send", _forbid_ai)

    cfg_off = _settings(knowgate_storage_backend="postgres", metabolism_mode="off")
    # 1) Default off: exits 0 cleanly with JSON summary, 0 DB access, 0 paid calls, 0 writes.
    assert cli.main(["metabolism", "prune", "--json"], cfg_off) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["mode"] == "off"
    assert payload["db_touched"] is False
    assert payload["paid_calls"] == 0
    assert payload["writes_performed"] == 0

    # 2) Ceiling enforcement: CLI cannot elevate --mode above configured metabolism_mode.
    assert cli.main(["metabolism", "prune", "--mode", "observe"], cfg_off) == 2
    capsys.readouterr()
    assert cli.main(["metabolism", "prune", "--mode", "propose"], cfg_off) == 2
    capsys.readouterr()
    assert cli.main(["metabolism", "observe"], cfg_off) == 2
    capsys.readouterr()

    cfg_obs = _settings(knowgate_storage_backend="postgres", metabolism_mode="observe")
    assert cli.main(["metabolism", "prune", "--mode", "propose"], cfg_obs) == 2
    capsys.readouterr()
    assert cli.main(["metabolism", "prune", "--mode", "off", "--json"], cfg_obs) == 0
    lowered = json.loads(capsys.readouterr().out)
    assert lowered["mode"] == "off" and lowered["db_touched"] is False

    # 3) Active mode requires postgres backend (memory backend fails closed with exit 2).
    cfg_mem = _settings(knowgate_storage_backend="memory", metabolism_mode="observe")
    assert cli.main(["metabolism", "observe"], cfg_mem) == 2
    capsys.readouterr()

    # 4) Bare `knowgate metabolism` without subcommand is rejected by argparse.
    with pytest.raises(SystemExit) as exited:
        cli.main(["metabolism"], cfg_off)
    assert exited.value.code != 0


def test_cli_metabolism_observe_and_propose_json_output_with_zero_writes_and_zero_paid_calls(monkeypatch, capsys):
    real_now = datetime.now(UTC)
    doc_uuid = uuid4()
    fake_conn = FakeConnection(
        document_rows=[
            _pg_doc_row(
                doc_id=doc_uuid,
                tenant_id="tenant-alpha",
                workspace_id="ws-core",
                drift_status="stale_suspected",
                created_at=real_now - 30 * DAY,
                updated_at=real_now - 2 * DAY,
            )
        ],
        trace_rows=[
            _pg_trace_row(
                document_id=doc_uuid,
                tenant_id="tenant-alpha",
                workspace_id="ws-core",
                created_at=real_now - DAY,
            ),
            _pg_trace_row(
                document_id=doc_uuid,
                tenant_id="tenant-alpha",
                workspace_id="ws-core",
                created_at=real_now - timedelta(hours=6),
            ),
        ],
    )
    fake_repo = FakeRepo(fake_conn)

    def _forbid(*args, **kwargs):
        raise AssertionError("AI services/ports or HTTP must never be called by knowgate metabolism CLI")

    monkeypatch.setattr(cli, "_build_services", _forbid)
    monkeypatch.setattr(httpx.Client, "send", _forbid)
    monkeypatch.setattr(cli, "PostgresKnowledgeRepository", lambda *_, **__: fake_repo)

    cfg = _settings(knowgate_storage_backend="postgres", metabolism_mode="propose")

    # 1) `knowgate metabolism observe --json`
    assert (
        cli.main(
            ["metabolism", "observe", "--tenant", "tenant-alpha", "--workspace", "ws-core", "--json"],
            cfg,
        )
        == 0
    )
    obs_out = json.loads(capsys.readouterr().out)
    assert obs_out["mode"] == "observe"
    assert obs_out["tenant_id"] == "tenant-alpha"
    assert obs_out["workspace_id"] == "ws-core"
    assert obs_out["paid_calls"] == 0
    assert obs_out["writes_performed"] == 0
    assert obs_out["scanned_documents"] == 1
    assert obs_out["candidate_count"] == len(obs_out["proposals"])
    assert obs_out["bundle"] is None

    # 2) `knowgate metabolism prune --mode propose --json`
    assert (
        cli.main(
            ["metabolism", "prune", "--mode", "propose", "--tenant", "tenant-alpha", "--workspace", "ws-core", "--json"],
            cfg,
        )
        == 0
    )
    prop_out = json.loads(capsys.readouterr().out)
    assert prop_out["mode"] == "propose"
    assert prop_out["paid_calls"] == 0
    assert prop_out["writes_performed"] == 0
    assert prop_out["bundle"] is not None
    assert prop_out["bundle"]["requires_owner_approval"] is True
    assert prop_out["bundle"]["applied"] is False
    assert prop_out["bundle"]["paid_calls"] == 0
    assert re.fullmatch(r"^sha256:[0-9a-f]{64}$", prop_out["bundle"]["bundle_id"])

    # Verify zero write SQL across both CLI invocations.
    for raw_sql, _ in fake_conn.queries:
        low = " ".join(raw_sql.lower().split())
        for dml in ("insert ", "update ", "delete ", "truncate "):
            assert dml not in low, f"CLI metabolism command executed write SQL: {raw_sql}"


# ---------------------------------------------------------------------------
# 6. Block Boundaries & Zero-Migration Contract
# ---------------------------------------------------------------------------


def test_blocks_toml_registers_signals_and_pruner_in_metabolism_ops_block():
    assert BLOCKS_TOML_PATH.is_file()
    spec = tomllib.loads(BLOCKS_TOML_PATH.read_text(encoding="utf-8"))
    metabolism_block = spec["blocks"]["metabolism"]
    assert metabolism_block["layer"] == "ops"
    assert SIGNALS_MODULE_NAME in metabolism_block["modules"]
    assert PRUNER_MODULE_NAME in metabolism_block["modules"]


def test_signals_and_pruner_ast_respect_ops_block_boundaries():
    forbidden_prefixes = (
        # Other isolated ops blocks
        "knowgate.improve",
        "knowgate.tasks",
        "knowgate.approvals",
        "knowgate.status",
        "knowgate.skills",
        "knowgate.eval",
        "knowgate.demo",
        # Host layer blocks
        "knowgate.api",
        "knowgate.cli",
        "knowgate.config",
        "knowgate.security",
        # Unrelated plug blocks & AI adapters
        "knowgate.auth",
        "knowgate.mcp",
        "knowgate.wiki",
        "knowgate.live_tools",
        "knowgate.integrations",
        "knowgate.adapters.ai",
        "knowgate.adapters.egress",
        "knowgate.services",
    )
    allowed_by_module = {
        SIGNALS_MODULE_PATH: {
            "knowgate.domain.metabolism",
            "knowgate.domain.models",
            "knowgate.metabolism.ledger",
            "knowgate.adapters.storage.postgres_repo",
        },
        PRUNER_MODULE_PATH: {
            "knowgate.domain.metabolism",
            "knowgate.domain.models",
            "knowgate.metabolism.ledger",
            "knowgate.metabolism.signals",
        },
    }

    for path, allowed in allowed_by_module.items():
        assert path.is_file(), f"Missing target module: {path}"
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        imported = _extract_imported_modules(tree)

        assert any(
            mod == "knowgate.domain.metabolism" or mod.startswith("knowgate.domain.metabolism.")
            for mod in imported
        ), f"{path.name} must import pure contracts from knowgate.domain.metabolism"

        violations: list[str] = []
        for mod in sorted(imported):
            if mod.startswith("<"):
                violations.append(f"disallowed relative/dynamic import: {mod}")
                continue
            if mod == "knowgate" or mod.startswith("knowgate."):
                if any(mod == prefix or mod.startswith(prefix + ".") for prefix in forbidden_prefixes):
                    violations.append(f"forbidden cross-block import: {mod}")
                elif mod not in allowed and not mod.startswith("knowgate.metabolism."):
                    violations.append(f"unexpected knowgate import in {path.name}: {mod}")
        assert violations == [], f"Boundary violations in {path.name}: {violations}"


def test_boundaries_gate_passes_with_zero_known_violations_for_pr4():
    assert SIGNALS_MODULE_PATH.is_file(), f"Missing target module: {SIGNALS_MODULE_PATH}"
    assert PRUNER_MODULE_PATH.is_file(), f"Missing target module: {PRUNER_MODULE_PATH}"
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
    assert report["blocks"].get("metabolism", 0) >= 4


def test_zero_new_db_migrations_added_beyond_047():
    assert SIGNALS_MODULE_PATH.is_file(), f"Missing target module: {SIGNALS_MODULE_PATH}"
    assert PRUNER_MODULE_PATH.is_file(), f"Missing target module: {PRUNER_MODULE_PATH}"

    sql_files = sorted(p.name for p in MIGRATIONS_DIR.glob("*.sql"))
    for name in sql_files:
        match = re.match(r"^(\d+)_", name)
        assert match is not None, f"Unexpected migration filename: {name}"
        number = int(match.group(1))
        assert number <= 47 or name in ("048_metabolism_apply.sql", "049_metabolism_monthly_approvals.sql", "050_healing_ledger.sql", "051_paid_call_owner_quarantine.sql", "052_memory_predecessor.sql", "053_project_log.sql"), f"PR 4 must add 0 DB migrations beyond 047, found {name}"
        assert "pruner" not in name.lower(), f"PR 4 must not add a pruner migration: {name}"


# ---------------------------------------------------------------------------
# 7. Public OSS Hygiene & Optional Live PG16 E2E Verification
# ---------------------------------------------------------------------------


def test_pr4_files_pass_public_oss_hygiene():
    assert SIGNALS_MODULE_PATH.is_file(), f"Missing target module: {SIGNALS_MODULE_PATH}"
    assert PRUNER_MODULE_PATH.is_file(), f"Missing target module: {PRUNER_MODULE_PATH}"
    local_home_re = re.compile(r"(?:/Us" + r"ers/|/ho" + r"me/|[A-Za-z]:\\\\Us" + r"ers\\\\)")
    email_re = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

    for target in (SIGNALS_MODULE_PATH, PRUNER_MODULE_PATH, Path(__file__)):
        text = target.read_text(encoding="utf-8")
        assert not has_any_secret_in_full(text), f"secret pattern detected in {target.name}"
        assert not local_home_re.search(text), f"local filesystem path detected in {target.name}"
        assert not email_re.search(text), f"email address detected in {target.name}"


@pytest.fixture(scope="module")
def pg_047():
    """Disposable PG16 database with existing 001..047 migrations (skips cleanly when PG16 is unavailable)."""
    admin_url = os.getenv(hub_pg.ADMIN_ENV) or hub_pg.missing_postgres()
    migrations = [p.name for p in sorted(hub_pg.MIGRATIONS.glob("*.sql")) if p.name <= MIGRATION_047_NAME]
    with hub_pg.provisioned_dsn(admin_url) as dsn:
        admin_dsn = make_conninfo(admin_url, dbname=conninfo_to_dict(dsn)["dbname"])
        apply_migrations(admin_url, dsn, *migrations)
        with psycopg.connect(admin_dsn, autocommit=True) as admin:
            with PostgresKnowledgeRepository(dsn) as repo:
                yield SimpleNamespace(dsn=dsn, admin=admin, repo=repo)


def test_pg16_non_rls_isolation_zero_writes_and_cli_e2e(pg_047, capsys):
    sig_mod = _signals_mod()
    pruner_mod = _pruner_mod()
    tenant_a = f"pr4-a-{uuid4().hex[:8]}"
    tenant_b = f"pr4-b-{uuid4().hex[:8]}"
    ws_1, ws_2 = "ws-one", "ws-two"

    def _seed_doc(tenant_id: str, workspace_id: str, *, drift: DriftStatus = DriftStatus.SYNCED) -> DocumentRecord:
        doc = DocumentRecord(
            tenant_id=tenant_id,
            workspace_id=workspace_id,
            title=f"Doc {tenant_id}/{workspace_id}",
            tier=KnowledgeTier.GROUP,
            owner_id="owner-1",
            allowed_roles=["dev"],
            scope_labels={"env": "prod"},
            source_type="mcp_memory",
            source_filename=f"notes/{uuid4().hex[:6]}.md",
            raw_content=f"content-{uuid4().hex}",
            drift_status=drift,
        )
        chunk = ChunkRecord(
            document_id=doc.id,
            tenant_id=doc.tenant_id,
            workspace_id=doc.workspace_id,
            chunk_index=0,
            section_path="root",
            raw_text="chunk text",
            contextual_text="chunk text",
            embedding=[0.01] * 768,
            tier=doc.tier,
            owner_id=doc.owner_id,
            allowed_roles=list(doc.allowed_roles),
            scope_labels=dict(doc.scope_labels),
            doc_status=DocumentStatus.ACTIVE,
        )
        pg_047.repo.save_document(doc, [chunk])
        return doc

    doc_a1 = _seed_doc(tenant_a, ws_1, drift=DriftStatus.STALE_SUSPECTED)
    doc_a2 = _seed_doc(tenant_a, ws_2, drift=DriftStatus.STALE_SUSPECTED)
    doc_b1 = _seed_doc(tenant_b, ws_1, drift=DriftStatus.STALE_SUSPECTED)

    # Record Room 1 ledger events so timestamps and kinds are explicit (relative to wall-clock UTC for CLI E2E).
    real_now = datetime.now(UTC)
    ledger = ledger_mod.PostgresMetabolismLedger(pg_047.repo, mode=ledger_mod.MetabolismMode.OBSERVE)
    for d in (doc_a1, doc_a2, doc_b1):
        ledger.record_document_saved(d, knowledge_kind=dom.KnowledgeKind.EPHEMERAL, occurred_at=real_now - 10 * DAY)

    # Seed 2 down-voted traces per document across tenants and workspaces (query_traces has NO RLS).
    for d in (doc_a1, doc_a2, doc_b1):
        for offset in (2, 1):
            pg_047.admin.execute(
                """INSERT INTO public.query_traces
                       (tenant_id, workspace_id, user_id, query_text, abstained,
                        mcp_evidence_document_ids, feedback, feedback_reason, created_at)
                   VALUES (%s, %s, 'owner-1', 'synthetic query', false, %s, 'down', 'WRONG_CITATION', %s)""",
                (d.tenant_id, d.workspace_id, [d.id], real_now - offset * DAY),
            )
    pg_047.admin.execute(
        "UPDATE public.documents SET updated_at = %s WHERE id = ANY(%s)",
        (real_now - 2 * DAY, [doc_a1.id, doc_a2.id, doc_b1.id]),
    )

    def _table_counts() -> dict[str, int]:
        tables = (
            "documents",
            "document_chunks",
            "query_traces",
            "operating_rules",
            "knowledge_events",
            "knowledge_bodies",
        )
        return {
            table: pg_047.admin.execute(f"SELECT count(*) FROM public.{table}").fetchone()[0]
            for table in tables
        }

    counts_before = _table_counts()

    # 1) Direct reader + pruner on (tenant_a, ws_1): must see ONLY doc_a1, zero bleed from doc_a2 or doc_b1.
    reader = sig_mod.PostgresMetabolismSignalReader(pg_047.repo, ledger=ledger, mode="propose")
    report = pruner_mod.FirstPassPruner(reader, mode="propose").run(tenant_a, workspace_id=ws_1, now=real_now)
    assert report.scanned_documents == 1
    assert [p.document_id for p in report.proposals] == [str(doc_a1.id)]
    assert report.proposals[0].recommended_action is dom.MetabolismAction.DEMOTE_QUARANTINE
    assert report.bundle is not None and report.paid_calls == 0 and report.writes_performed == 0

    # 2) Live CLI observe + propose against real PG16.
    cfg = _settings(knowgate_storage_backend="postgres", knowgate_database_url=pg_047.dsn, metabolism_mode="propose")
    assert cli.main(["metabolism", "observe", "--tenant", tenant_a, "--workspace", ws_1, "--json"], cfg) == 0
    cli_obs = json.loads(capsys.readouterr().out)
    assert cli_obs["mode"] == "observe" and cli_obs["bundle"] is None and cli_obs["writes_performed"] == 0

    assert (
        cli.main(["metabolism", "prune", "--mode", "propose", "--tenant", tenant_a, "--workspace", ws_1, "--json"], cfg)
        == 0
    )
    cli_prop = json.loads(capsys.readouterr().out)
    assert cli_prop["mode"] == "propose" and cli_prop["bundle"] is not None and cli_prop["writes_performed"] == 0

    # 3) Zero mutations across all Room 1 and Room 2 tables.
    assert _table_counts() == counts_before
