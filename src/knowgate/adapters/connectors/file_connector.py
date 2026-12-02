from __future__ import annotations

import re

from knowgate.domain.models import ChunkRecord, DocumentRecord
from knowgate.domain.ports import EmbeddingPort, embed_for_document

HEADING_RE = re.compile(r"^(#{1,3})\s+(.+)$")


class MarkdownFileConnector:
    """Port 2 구현체: Markdown/Text 섹션 분할 + Contextual Chunking (앞 문맥 주입)."""

    def parse_and_chunk(
        self,
        doc: DocumentRecord,
        raw_content: str,
        embedder: EmbeddingPort,
    ) -> list[ChunkRecord]:
        sections: list[tuple[str, str]] = []
        current_heading = "개요"
        buf: list[str] = []

        for line in raw_content.splitlines():
            m = HEADING_RE.match(line.strip())
            if m:
                if buf:
                    body = "\n".join(buf).strip()
                    if body:
                        sections.append((current_heading, body))
                    buf = []
                current_heading = m.group(2).strip()
            else:
                buf.append(line)

        if buf:
            body = "\n".join(buf).strip()
            if body:
                sections.append((current_heading, body))

        if not sections:
            sections = [("본문", raw_content.strip())]

        chunks: list[ChunkRecord] = []
        for idx, (section_path, raw_text) in enumerate(sections):
            # Anthropic Contextual Retrieval 패턴: 청크 앞에 문서·계층·버전·섹션 문맥 주입
            contextual_text = (
                f"[문서: {doc.title} | 계층: {doc.tier.value} | 버전: {doc.doc_version} "
                f"| 섹션: {section_path}]\n{raw_text}"
            )
            chunks.append(
                ChunkRecord(
                    document_id=doc.id,
                    tenant_id=doc.tenant_id,
                    workspace_id=doc.workspace_id,
                    chunk_index=idx,
                    section_path=section_path,
                    page_number=idx + 1,
                    raw_text=raw_text,
                    contextual_text=contextual_text,
                    embedding=embed_for_document(embedder, contextual_text),
                    embedding_model=embedder.model_id,
                    tier=doc.tier,
                    owner_id=doc.owner_id,
                    allowed_roles=list(doc.allowed_roles),
                    scope_labels=dict(doc.scope_labels),
                    doc_status=doc.status,
                )
            )
        return chunks
