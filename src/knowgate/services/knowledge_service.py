from __future__ import annotations

from uuid import UUID

from knowgate.domain.models import (
    GITHUB_PENDING_PREFIX,
    DocumentCreateRequest,
    DocumentPatchRequest,
    DocumentRecord,
    GitSyncSignal,
)
from knowgate.domain.ports import (
    ConnectorPort,
    EmbeddingPort,
    FreshnessSignalPort,
    KnowledgeRepositoryPort,
)


class KnowledgeService:
    """지식 자산 등록, 계층/권한/상태 지속 수정, Code-Doc Drift 시그널 처리."""

    def __init__(
        self,
        repo: KnowledgeRepositoryPort,
        connector: ConnectorPort,
        embedder: EmbeddingPort,
        freshness: FreshnessSignalPort,
    ) -> None:
        self.repo = repo
        self.connector = connector
        self.embedder = embedder
        self.freshness = freshness

    def ingest_document(self, req: DocumentCreateRequest) -> tuple[DocumentRecord, int]:
        doc = DocumentRecord(
            tenant_id=req.tenant_id,
            workspace_id=req.workspace_id,
            title=req.title,
            tier=req.tier,
            owner_id=req.owner_id,
            allowed_roles=req.allowed_roles,
            scope_labels=req.scope_labels,
            tags=req.tags,
            status=req.status,
            doc_version=req.doc_version,
            effective_date=req.effective_date,
            valid_until=req.valid_until,
            source_type=req.source_type,
            source_filename=req.source_filename,
            raw_content=(
                req.content
                if (
                    req.source_type == "mcp_memory"
                    or (req.source_type == "local_sync" and req.source_filename.startswith("mcp/"))
                )
                else None
            ),
            linked_repo=req.linked_repo,
            linked_paths=req.linked_paths,
            verified_commit_sha=req.verified_commit_sha,
            latest_code_sha=req.verified_commit_sha,
        )
        chunks = self.connector.parse_and_chunk(doc, req.content, self.embedder)
        saved = self.repo.save_document(doc, chunks)
        return saved, len(chunks)

    def patch_document(self, doc_id: UUID, patch: DocumentPatchRequest) -> DocumentRecord | None:
        return self.repo.patch_document(doc_id, patch)

    def list_documents(
        self,
        tenant_id: str = "default",
        workspace_id: str = "eng-ops",
    ) -> list[DocumentRecord]:
        return self.repo.list_documents(tenant_id=tenant_id, workspace_id=workspace_id)

    def handle_git_sync_signal(
        self,
        signal: GitSyncSignal,
        tenant_id: str = "default",
        workspace_id: str = "eng-ops",
    ) -> list[DocumentRecord]:
        # L1_PERSONAL 격리: 공용(company/group) 문서만 Git CI Drift 시그널 대상에 포함
        shared_docs = [
            d for d in self.repo.list_documents(tenant_id=tenant_id, workspace_id=workspace_id)
            if d.tier.value != "personal"
        ]
        affected = self.freshness.match_affected_documents(signal, shared_docs)
        prefix = "[HOTFIX] " if signal.is_hotfix else ""
        summary = f"{prefix}{signal.pr_title or '코드 변경 감지'} ({signal.commit_sha[:7]})"
        updated: list[DocumentRecord] = []
        for doc in affected:
            res = self.repo.mark_drift(
                doc_id=doc.id,
                latest_sha=signal.commit_sha,
                pr_url=signal.pr_url,
                summary=summary,
            )
            if res:
                updated.append(res)
        return updated

    def verify_document(self, doc_id: UUID, commit_sha: str | None = None) -> DocumentRecord | None:
        doc = self.repo.get_document(doc_id)
        if doc is not None and (doc.latest_code_sha or "").startswith(GITHUB_PENDING_PREFIX):
            commit_sha = None  # GitHub 커밋을 미룬 표시를 덮어쓰지 않는다
        return self.repo.verify_document(doc_id, commit_sha=commit_sha)

    def purge_archived_documents(
        self,
        tenant_id: str = "default",
        workspace_id: str = "eng-ops",
        older_than_days: int | None = None,
        dry_run: bool = False,
    ) -> dict[str, int]:
        """보관(archived) 문서와 그 청크를 영구 삭제한다. 활성·폐기 예정(deprecated) 문서는 대상이 아니다."""
        return self.repo.purge_archived_documents(
            tenant_id=tenant_id,
            workspace_id=workspace_id,
            older_than_days=older_than_days,
            dry_run=dry_run,
        )
