from __future__ import annotations

import re

from knowgate.domain.models import ChunkRecord, DocumentRecord
from knowgate.domain.ports import EmbeddingPort, embed_for_document

HEADING_RE = re.compile(r"^(#{1,4})\s+(.+)$")
FENCE_RE = re.compile(r"^(`{3,}|~{3,})")

DEFAULT_MAX_CHUNK_CHARS = 1200
DEFAULT_CHUNK_OVERLAP_CHARS = 150


def _split_long_section(text: str, max_chars: int, overlap_chars: int) -> list[str]:
    """긴 섹션을 문단(\n\n) -> 줄(\n) -> 문자 경계 순으로 오버랩을 두고 분할한다."""
    stripped = text.strip()
    if not stripped or max_chars <= 0 or len(stripped) <= max_chars:
        return [stripped] if stripped else []

    overlap = max(0, min(overlap_chars, max_chars // 3))
    paragraphs = [p.strip() for p in re.split(r"\n{2,}", stripped) if p.strip()]

    # 단일 문단이 max_chars를 넘으면 줄 단위로 쪼갠다.
    units: list[str] = []
    for para in paragraphs:
        if len(para) <= max_chars:
            units.append(para)
            continue
        lines = para.splitlines()
        cur_lines: list[str] = []
        cur_len = 0
        for line in lines:
            if len(line) > max_chars:
                if cur_lines:
                    units.append("\n".join(cur_lines))
                    cur_lines = []
                    cur_len = 0
                step = max(1, max_chars - overlap)
                for pos in range(0, len(line), step):
                    piece = line[pos : pos + max_chars].strip()
                    if piece:
                        units.append(piece)
                    if pos + max_chars >= len(line):
                        break
                continue
            add_len = len(line) + (1 if cur_lines else 0)
            if cur_lines and cur_len + add_len > max_chars:
                units.append("\n".join(cur_lines))
                cur_lines = [line]
                cur_len = len(line)
            else:
                cur_lines.append(line)
                cur_len += add_len
        if cur_lines:
            units.append("\n".join(cur_lines))

    chunks: list[str] = []
    current: list[str] = []
    current_len = 0

    for unit in units:
        sep_len = 2 if current else 0
        if current and current_len + sep_len + len(unit) > max_chars:
            chunk_text = "\n\n".join(current).strip()
            if chunk_text:
                chunks.append(chunk_text)
            if overlap > 0 and chunk_text:
                tail = chunk_text[-overlap:].lstrip()
                current = [tail, unit] if tail and len(tail) + 2 + len(unit) <= max_chars else [unit]
                current_len = sum(len(x) for x in current) + 2 * (len(current) - 1)
            else:
                current = [unit]
                current_len = len(unit)
        else:
            current.append(unit)
            current_len += sep_len + len(unit)

    if current:
        chunk_text = "\n\n".join(current).strip()
        if chunk_text:
            chunks.append(chunk_text)

    return chunks


class MarkdownFileConnector:
    """Port 2 구현체: 계층형 Markdown 섹션 분할 + 크기/오버랩 분할 + Contextual Chunking."""

    def __init__(
        self,
        *,
        max_chunk_chars: int = DEFAULT_MAX_CHUNK_CHARS,
        chunk_overlap_chars: int = DEFAULT_CHUNK_OVERLAP_CHARS,
    ) -> None:
        self.max_chunk_chars = max_chunk_chars
        self.chunk_overlap_chars = chunk_overlap_chars

    def parse_and_chunk(
        self,
        doc: DocumentRecord,
        raw_content: str,
        embedder: EmbeddingPort,
    ) -> list[ChunkRecord]:
        sections: list[tuple[str, str]] = []
        heading_stack: list[tuple[int, str]] = []
        current_path = "개요"
        buf: list[str] = []
        in_fence = False
        fence_char = ""
        fence_len = 0

        for line in raw_content.splitlines():
            stripped = line.strip()
            fence_match = FENCE_RE.match(stripped)
            if fence_match:
                marker = fence_match.group(1)
                rest = stripped[len(marker) :].strip()
                if not in_fence:
                    in_fence = True
                    fence_char = marker[0]
                    fence_len = len(marker)
                elif marker[0] == fence_char and len(marker) >= fence_len and not rest:
                    in_fence = False
                    fence_char = ""
                    fence_len = 0
                buf.append(line)
                continue

            m = HEADING_RE.match(stripped) if not in_fence else None
            if m:
                if buf:
                    body = "\n".join(buf).strip()
                    if body:
                        sections.append((current_path, body))
                    buf = []
                level = len(m.group(1))
                title_text = m.group(2).strip()
                while heading_stack and heading_stack[-1][0] >= level:
                    heading_stack.pop()
                heading_stack.append((level, title_text))
                current_path = " > ".join(h for _, h in heading_stack)
            else:
                buf.append(line)

        if buf:
            body = "\n".join(buf).strip()
            if body:
                sections.append((current_path, body))

        if not sections:
            stripped_all = raw_content.strip()
            sections = [("본문", stripped_all)] if stripped_all else []

        date_part = f" | 날짜: {doc.effective_date.isoformat()}" if doc.effective_date else ""
        tags_part = f" | 태그: {', '.join(doc.tags[:12])}" if doc.tags else ""

        chunks: list[ChunkRecord] = []
        idx = 0
        for section_path, section_body in sections:
            pieces = _split_long_section(section_body, self.max_chunk_chars, self.chunk_overlap_chars)
            total_pieces = len(pieces)
            for part_no, raw_text in enumerate(pieces, start=1):
                part_path = f"{section_path} ({part_no}/{total_pieces})" if total_pieces > 1 else section_path
                # Anthropic Contextual Retrieval 패턴: 문서·워크스페이스·계층·버전·날짜·태그·계층 섹션 문맥 주입
                contextual_text = (
                    f"[문서: {doc.title} | 워크스페이스: {doc.workspace_id} | 계층: {doc.tier.value} "
                    f"| 버전: {doc.doc_version}{date_part}{tags_part} | 섹션: {part_path}]\n{raw_text}"
                )
                chunks.append(
                    ChunkRecord(
                        document_id=doc.id,
                        tenant_id=doc.tenant_id,
                        workspace_id=doc.workspace_id,
                        chunk_index=idx,
                        section_path=part_path,
                        page_number=idx + 1,
                        raw_text=raw_text,
                        contextual_text=contextual_text,
                        embedding=embed_for_document(embedder, contextual_text),
                        embedding_model=embedder.model_id,
                        tier=doc.tier,
                        owner_id=doc.owner_id,
                        allowed_roles=list(doc.allowed_roles),
                        scope_labels=dict(doc.scope_labels),
                        tags=list(doc.tags),
                        doc_status=doc.status,
                    )
                )
                idx += 1
        return chunks
