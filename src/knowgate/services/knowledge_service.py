from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from uuid import UUID

from knowgate.domain.models import (
    GITHUB_PENDING_PREFIX,
    DocumentCreateRequest,
    DocumentPatchRequest,
    DocumentRecord,
    DocumentStatus,
    GitSyncSignal,
)
from knowgate.domain.ports import (
    ConnectorPort,
    DocumentLedgerPort,
    EmbeddingPort,
    FreshnessSignalPort,
    KnowledgeRepositoryPort,
)

logger = logging.getLogger(__name__)


class KnowledgeService:
    """지식 자산 등록, 계층/권한/상태 지속 수정, Code-Doc Drift 시그널 처리."""

    def __init__(
        self,
        repo: KnowledgeRepositoryPort,
        connector: ConnectorPort,
        embedder: EmbeddingPort,
        freshness: FreshnessSignalPort,
        *,
        ledger: DocumentLedgerPort | None = None,
    ) -> None:
        self.repo = repo
        self.connector = connector
        self.embedder = embedder
        self.freshness = freshness
        self.ledger = ledger

    def write_ledger(self, doc_id: UUID, write: Callable[[DocumentLedgerPort], None]) -> bool:
        """원장에 기록하고 성공했는지 돌려준다. 이미 끝난 저장을 실패로 만들지 않으며, 예외 문구에는 본문이나
        비밀값이 섞일 수 있어 종류만 로그에 남긴다."""
        if self.ledger is None:
            return False
        try:
            write(self.ledger)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Ledger write failed for document %s (%s)", doc_id, type(exc).__name__)
            return False
        return True

    def sync_ledger(self, doc_id: UUID, **reasons: str) -> None:
        """저장소에서 직접 바꾼 문서를 다시 읽어 원장을 맞춘다."""

        def write(ledger: DocumentLedgerPort) -> None:
            if (doc := self.repo.get_document(doc_id)) is not None:
                ledger.sync_document(doc, **reasons)

        self.write_ledger(doc_id, write)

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
        self.write_ledger(saved.id, lambda ledger: ledger.record_saved(saved, raw_content=req.content))
        return saved, len(chunks)

    def patch_document(self, doc_id: UUID, patch: DocumentPatchRequest) -> DocumentRecord | None:
        updated = self.repo.patch_document(doc_id, patch)
        if updated is not None:
            asked = [name for name in ("tier", "allowed_roles", "scope_labels") if getattr(patch, name) is not None]
            # 권한을 요청하지 않은 변경은 그사이 넓어진 권한을 원장에 확정하지 않는다
            options = {"requested": asked} if asked else {}
            self.write_ledger(updated.id, lambda ledger: ledger.sync_document(updated, **options))
        return updated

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
        updated = self.repo.verify_document(doc_id, commit_sha=commit_sha)
        if updated is not None:
            self.write_ledger(updated.id, lambda ledger: ledger.record_verified(updated))
        return updated

    def purge_archived_documents(
        self,
        tenant_id: str = "default",
        workspace_id: str = "eng-ops",
        older_than_days: int | None = None,
        dry_run: bool = False,
    ) -> dict[str, int]:
        """보관(archived) 문서와 그 청크를 영구 삭제한다. 활성·폐기 예정(deprecated) 문서는 대상이 아니다.

        원장을 쓰면 은퇴를 먼저 기록하고, 기록하지 못한 문서는 지우지 않는다. 지운 뒤에는 되살아나는 것을 막을 근거가 없다.
        """
        if dry_run or self.ledger is None:
            return self.repo.purge_archived_documents(
                tenant_id=tenant_id,
                workspace_id=workspace_id,
                older_than_days=older_than_days,
                dry_run=dry_run,
            )
        # 기간이 잘못됐으면 원장에 쓰기 전에 여기서 거부된다
        preview = self.repo.purge_archived_documents(
            tenant_id=tenant_id, workspace_id=workspace_id, older_than_days=older_than_days, dry_run=True
        )
        if not preview["documents"]:
            return preview
        cutoff = None if older_than_days is None else datetime.now(UTC) - timedelta(days=older_than_days)
        retired = [
            doc.id
            for doc in self.repo.list_documents(tenant_id=tenant_id, workspace_id=workspace_id)
            if doc.status == DocumentStatus.ARCHIVED
            and doc.metabolism_status is None
            and (cutoff is None or doc.updated_at < cutoff)
            and self.write_ledger(doc.id, lambda ledger, doc=doc: ledger.retire_for_purge(doc, reason="purged"))
        ]
        if not retired:
            return {"documents": 0, "chunks": 0}
        # 저장소가 조건을 다시 확인하므로 그사이 복원된 문서는 지워지지 않는다. 그런 문서의 원장은 다시 맞춘다
        purged = self.repo.purge_archived_documents(
            tenant_id=tenant_id, workspace_id=workspace_id, older_than_days=older_than_days, doc_ids=retired
        )
        if purged["documents"] < len(retired):
            for doc_id in retired:
                self.sync_ledger(doc_id)
        return purged
