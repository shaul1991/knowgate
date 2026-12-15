from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import httpx

from knowgate.adapters.ai.deterministic import DeterministicEmbeddingAdapter
from knowgate.adapters.ai.jev_client import JevSystemOneClient
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
from knowgate.cli import main as cli_main
from knowgate.config import Settings
from knowgate.domain.models import DocumentStatus, KnowledgeTier, Principal
from knowgate.services.folder_sync import parse_markdown_frontmatter, sync_markdown_folder
from knowgate.services.jev_classifier import KnowGateJevClassifier
from knowgate.services.knowledge_service import KnowledgeService


def _make_knowledge_svc() -> tuple[InMemoryKnowledgeRepository, KnowledgeService]:
    repo = InMemoryKnowledgeRepository()
    svc = KnowledgeService(
        repo=repo,
        connector=MarkdownFileConnector(),
        embedder=DeterministicEmbeddingAdapter(),
        freshness=GitHashFreshnessAdapter(),
    )
    return repo, svc


def test_parse_obsidian_yaml_frontmatter() -> None:
    raw = """---
title: "정산 런북 #1" # inline comment
tier: group # group tier
allowed_roles: [ops_oncall, settlement_team] # roles
domain: settlement # domain comment
scope_labels:
  env: prod # production
  project: core
doc_version: v2
knowgate_ignore: false # active note
---
# Heading
본문 내용입니다.
"""
    meta, body = parse_markdown_frontmatter(raw)
    assert meta["title"] == "정산 런북 #1"
    assert meta["tier"] == "group"
    assert meta["allowed_roles"] == ["ops_oncall", "settlement_team"]
    assert meta["domain"] == "settlement"
    assert meta["scope_labels"] == {"env": "prod", "project": "core"}
    assert meta["doc_version"] == "v2"
    assert meta["knowgate_ignore"] is False
    assert body.startswith("# Heading")

    # Standard YAML constructs used in Obsidian: flow mapping, indentless block sequence, literal scalar
    raw_yaml_std = """---
title: |-
  Operations Runbook
allowed_roles:
- sec_admin
- ops_oncall
scope_labels: {env: prod, domain: security}
---
# Runbook
Body
"""
    meta2, body2 = parse_markdown_frontmatter(raw_yaml_std)
    assert meta2["title"] == "Operations Runbook"
    assert meta2["allowed_roles"] == ["sec_admin", "ops_oncall"]
    assert meta2["scope_labels"] == {"env": "prod", "domain": "security"}
    assert body2.startswith("# Runbook")


def test_folder_sync_idempotent_update_prune_and_security_guards(tmp_path: Path) -> None:
    repo, svc = _make_knowledge_svc()

    vault = tmp_path / "vault"
    vault.mkdir()
    (vault / ".obsidian").mkdir()
    (vault / ".obsidian" / "workspace.md").write_text("# ignored obsidian internal", encoding="utf-8")

    # 1. Normal personal note + frontmatter trying to escalate to company (MUST stay personal by default!)
    note1 = vault / "note1.md"
    note1.write_text(
        "---\ntier: company\ndomain: payment\n---\n# 쿠폰 메모\n정률 쿠폰은 FLOOR 버림 처리.\n",
        encoding="utf-8",
    )

    # 2. Explicitly ignored note (including inline YAML comment)
    (vault / "ignored.md").write_text(
        "---\nknowgate_ignore: true # keep this note private\n---\n비밀 메모",
        encoding="utf-8",
    )

    # 3. File containing PEM private key -> MUST be skipped_security
    (vault / "leak.md").write_text(
        "# Key\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n-----END PRIVATE KEY-----\n",
        encoding="utf-8",
    )

    # 4. Symlink pointing outside vault -> MUST be skipped_outside_root
    outside = tmp_path / "outside.md"
    outside.write_text("# Outside secret", encoding="utf-8")
    (vault / "escape.md").symlink_to(outside)

    # 5. Malformed YAML frontmatter -> Fail-Closed skipped_invalid_frontmatter
    (vault / "broken_fm.md").write_text("---\nscope_labels: [unclosed\n---\n# Broken\nBody", encoding="utf-8")

    # 6. Unterminated YAML frontmatter -> Fail-Closed skipped_invalid_frontmatter
    (vault / "unterminated_fm.md").write_text(
        "---\nknowgate_ignore: true\n# Secret\nDo not ingest",
        encoding="utf-8",
    )

    # First sync (dry_run=True -> writes nothing)
    r_dry = sync_markdown_folder(svc, vault, owner_id="dev_minsu", dry_run=True)
    assert r_dry.created == 1
    assert r_dry.skipped == 5
    assert len(svc.list_documents()) == 0

    # Real first sync
    r1 = sync_markdown_folder(svc, vault, owner_id="dev_minsu")
    assert r1.created == 1
    assert r1.updated == 0
    assert r1.unchanged == 0
    assert r1.skipped == 5
    active_docs = [d for d in svc.list_documents() if d.status == DocumentStatus.ACTIVE]
    assert len(active_docs) == 1
    assert active_docs[0].title == "쿠폰 메모"
    assert active_docs[0].tier == KnowledgeTier.PERSONAL  # Fail-Closed: frontmatter company ignored!
    assert active_docs[0].scope_labels == {"domain": "payment"}

    # Second sync with no changes -> unchanged (0 writes)
    r2 = sync_markdown_folder(svc, vault, owner_id="dev_minsu")
    assert r2.created == 0
    assert r2.updated == 0
    assert r2.unchanged == 1

    # Edit note1 -> updated (old archived, new active)
    note1.write_text(
        "---\ntier: company\ndomain: payment\n---\n# 쿠폰 메모 v2\n최신 정책 반영.\n",
        encoding="utf-8",
    )
    r3 = sync_markdown_folder(svc, vault, owner_id="dev_minsu", allow_frontmatter_tier=True)
    assert r3.updated == 1
    docs_all = svc.list_documents()
    assert sum(1 for d in docs_all if d.status == DocumentStatus.ARCHIVED) == 1
    active_after = [d for d in docs_all if d.status == DocumentStatus.ACTIVE]
    assert len(active_after) == 1
    assert active_after[0].title == "쿠폰 메모 v2"
    assert active_after[0].tier == KnowledgeTier.COMPANY

    # Delete note1 and sync with --prune -> archived
    note1.unlink()
    r4 = sync_markdown_folder(svc, vault, owner_id="dev_minsu", prune=True)
    assert r4.archived == 1
    assert [d for d in svc.list_documents() if d.status == DocumentStatus.ACTIVE] == []

    # Verify RLS search sees 0 active chunks after prune
    hits = repo.hybrid_search(
        Principal(user_id="dev_minsu", roles=["dev_general"], context={"domain": "payment"}),
        "쿠폰 메모",
        DeterministicEmbeddingAdapter().embed("쿠폰 메모"),
    )
    assert hits == []


def test_folder_sync_with_jev_recommendation_and_cli(tmp_path: Path, capsys) -> None:
    _, svc = _make_knowledge_svc()
    vault = tmp_path / "notes"
    vault.mkdir()
    (vault / "runbook.md").write_text("# 정산 복구 런북\nERR_SETTLE_409 재처리 절차", encoding="utf-8")

    transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200,
            content='{"answers":{"tier":{"choice":"group","confidence":0.94},"domain":{"choice":"settlement","confidence":0.91}}}',
            request=req,
        )
    )
    real_cls = httpx.Client
    clf = KnowGateJevClassifier(JevSystemOneClient(api_key="ts_test_key"))
    with patch("knowgate.adapters.ai.jev_client.httpx.Client", side_effect=lambda **kw: real_cls(transport=transport, **kw)):
        rep = sync_markdown_folder(svc, vault, owner_id="dev_minsu", recommend=True, jev_classifier=clf)

    assert rep.created == 1
    assert rep.files[0].recommendation is not None
    assert rep.files[0].recommendation.recommended_tier == KnowledgeTier.GROUP
    assert rep.files[0].recommendation.recommended_scope_labels == {"domain": "settlement"}
    assert rep.files[0].recommendation.requires_human_approval is False

    # CLI end-to-end (in-memory Settings, --json)
    cfg = Settings(
        _env_file=None,
        knowgate_storage_backend="memory",
        knowgate_embed_provider="deterministic",
        knowgate_chat_provider="deterministic",
    )
    rc = cli_main(["sync", str(vault), "--dry-run", "--json"], settings=cfg)
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["created"] == 1
    assert out["dry_run"] is True

    rc_status = cli_main(["status", "--json"], settings=cfg)
    assert rc_status == 0
    st = json.loads(capsys.readouterr().out)
    assert st["storage"] == "memory"


def test_folder_sync_preserves_previous_active_doc_when_embed_fails(tmp_path: Path) -> None:
    _, svc = _make_knowledge_svc()
    vault = tmp_path / "vault"
    vault.mkdir()
    note = vault / "stable.md"
    note.write_text("# Stable\nOriginal body\n", encoding="utf-8")

    r1 = sync_markdown_folder(svc, vault, owner_id="dev_minsu")
    assert r1.created == 1

    note.write_text("# Stable\nUpdated body\n", encoding="utf-8")
    with patch.object(svc.embedder, "embed", side_effect=RuntimeError("embed failed")):
        try:
            sync_markdown_folder(svc, vault, owner_id="dev_minsu")
            assert False, "Expected RuntimeError"
        except RuntimeError:
            pass

    active_docs = [d for d in svc.list_documents() if d.status == DocumentStatus.ACTIVE]
    assert len(active_docs) == 1
    assert active_docs[0].source_filename == "stable.md"


def test_folder_sync_auto_extracts_path_tags_and_dates(tmp_path: Path) -> None:
    _, svc = _make_knowledge_svc()
    vault = tmp_path / "vault"
    nested = vault / "devices" / "macbook-m4"
    nested.mkdir(parents=True)
    (nested / "development.md").write_text("# Dev Setup\nLocal setup notes.\n", encoding="utf-8")

    journal = vault / "personal" / "journal"
    journal.mkdir(parents=True)
    (journal / "2026-12-15.md").write_text("---\ntags: [daily]\n---\n# Daily Log\nSynced work.\n", encoding="utf-8")

    rep = sync_markdown_folder(svc, vault, owner_id="me", workspace_id="ops")
    assert rep.created == 2
    by_path = {d.source_filename: d for d in svc.list_documents(workspace_id="ops") if d.status == DocumentStatus.ACTIVE}

    dev_doc = by_path["devices/macbook-m4/development.md"]
    assert "devices" in dev_doc.tags
    assert "macbook-m4" in dev_doc.tags

    j_doc = by_path["personal/journal/2026-12-15.md"]
    assert j_doc.tags[0] == "daily"
    assert "personal" in j_doc.tags
    assert "journal" in j_doc.tags
    assert str(j_doc.effective_date) == "2026-12-15"
