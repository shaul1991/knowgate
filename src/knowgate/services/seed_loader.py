from __future__ import annotations

import json
from pathlib import Path

from knowgate.domain.models import DocumentCreateRequest
from knowgate.services.knowledge_service import KnowledgeService


def load_seed_pack(knowledge_service: KnowledgeService, seed_dir: Path, *, tenant_id: str = "default") -> int:
    manifest_path = seed_dir / "manifest.json"
    if not manifest_path.exists():
        return 0
    items = json.loads(manifest_path.read_text(encoding="utf-8"))
    loaded = 0
    for item in items:
        content_path = seed_dir / item["file"]
        if not content_path.exists():
            continue
        req = DocumentCreateRequest(
            title=item["title"],
            content=content_path.read_text(encoding="utf-8"),
            tier=item["tier"],
            owner_id=item.get("owner_id", "system"),
            allowed_roles=item.get("allowed_roles", []),
            status=item.get("status", "active"),
            doc_version=item.get("doc_version", "v1"),
            source_type=item.get("source_type", "upload"),
            source_filename=item["file"],
            tenant_id=tenant_id,
            workspace_id=item.get("workspace_id", "eng-ops"),
            linked_repo=item.get("linked_repo"),
            linked_paths=item.get("linked_paths", []),
            verified_commit_sha=item.get("verified_commit_sha"),
        )
        knowledge_service.ingest_document(req)
        loaded += 1
    return loaded
