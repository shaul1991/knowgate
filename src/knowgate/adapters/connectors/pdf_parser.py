from __future__ import annotations

import io
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from anyio import BrokenWorkerProcess, CapacityLimiter, fail_after, to_process
from anyio.lowlevel import RunVar

PdfEngine = Literal["auto", "pdfplumber", "docling"]

DEFAULT_MAX_PDF_BYTES = 20 * 1024 * 1024  # 20 MB
DEFAULT_MAX_PDF_PAGES = 200
PDF_WORKER_TIMEOUT_SECONDS = 120.0

_pdf_worker_limiter: RunVar[CapacityLimiter] = RunVar("_pdf_worker_limiter")


@dataclass(frozen=True)
class PdfExtractResult:
    markdown: str
    page_count: int
    table_count: int
    engine: str


def is_pdf_payload(filename: str | None, raw_bytes: bytes) -> bool:
    """파일명 확장자 또는 %PDF- 매직 헤더로 PDF 여부를 판별한다."""
    if raw_bytes.startswith(b"%PDF-"):
        return True
    if filename and filename.strip().lower().endswith(".pdf"):
        return True
    return False


def _clean_cell(val: object) -> str:
    if val is None:
        return ""
    text = " ".join(str(val).replace("|", "\\|").split())
    return text


def format_markdown_table(rows: list[list[object]]) -> str:
    """2차원 표 셀을 GFM Markdown 표로 변환한다."""
    cleaned = [[_clean_cell(c) for c in row] for row in rows if row and any(str(c or "").strip() for c in row)]
    if not cleaned:
        return ""
    col_count = max(len(r) for r in cleaned)
    normalized = [r + [""] * (col_count - len(r)) for r in cleaned]
    header = normalized[0]
    sep = ["---"] * col_count
    lines = [
        "| " + " | ".join(header) + " |",
        "| " + " | ".join(sep) + " |",
    ]
    for row in normalized[1:]:
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines)


def _extract_with_docling(raw_bytes: bytes, *, max_pages: int) -> PdfExtractResult:
    try:
        from docling.document_converter import DocumentConverter  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError("Docling extra is not installed. Run: pip install 'knowgate[docling]'") from exc

    with tempfile.NamedTemporaryFile(suffix=".pdf", delete=True) as tmp:
        tmp.write(raw_bytes)
        tmp.flush()
        converter = DocumentConverter()
        conv = converter.convert(Path(tmp.name))
        md = conv.document.export_to_markdown().strip()
        pages = len(getattr(conv.document, "pages", {}) or {}) or 1
        if pages > max_pages:
            raise ValueError(f"PDF page count ({pages}) exceeds limit ({max_pages})")
        if not md:
            raise ValueError("PDF contains no extractable text or tables")
        tables = len(getattr(conv.document, "tables", []) or [])
        return PdfExtractResult(
            markdown=md,
            page_count=pages,
            table_count=tables,
            engine="docling",
        )


def _extract_with_pdfplumber(raw_bytes: bytes, *, max_pages: int) -> PdfExtractResult:
    try:
        import pdfplumber  # type: ignore[import-untyped]
    except ImportError as exc:
        raise RuntimeError("pdfplumber is required for PDF extraction") from exc

    sections: list[str] = []
    table_count = 0
    try:
        with pdfplumber.open(io.BytesIO(raw_bytes)) as pdf:
            page_count = len(pdf.pages)
            if page_count == 0:
                raise ValueError("PDF contains no pages")
            if page_count > max_pages:
                raise ValueError(f"PDF page count ({page_count}) exceeds limit ({max_pages})")

            for idx, page in enumerate(pdf.pages, start=1):
                parts: list[str] = [f"## Page {idx}"]
                found_tables = page.find_tables() or []
                bboxes = [t.bbox for t in found_tables if getattr(t, "bbox", None)]

                # 표 영역 밖 본문 텍스트만 먼저 추출해 표 셀 중복을 줄인다
                prose_page = page
                if bboxes:
                    def _outside_tables(obj: dict[str, object], _boxes: list[tuple[float, float, float, float]] = bboxes) -> bool:
                        x0 = float(obj.get("x0", 0) or 0)
                        top = float(obj.get("top", 0) or 0)
                        x1 = float(obj.get("x1", x0) or x0)
                        bottom = float(obj.get("bottom", top) or top)
                        cx = (x0 + x1) / 2.0
                        cy = (top + bottom) / 2.0
                        for bx0, btop, bx1, bbot in _boxes:
                            if bx0 <= cx <= bx1 and btop <= cy <= bbot:
                                return False
                        return True

                    try:
                        prose_page = page.filter(_outside_tables)
                    except Exception:
                        prose_page = page

                prose = (prose_page.extract_text() or "").strip()
                if prose:
                    parts.append(prose)

                for tbl in found_tables:
                    rows = tbl.extract() or []
                    md_table = format_markdown_table(rows)
                    if md_table:
                        table_count += 1
                        parts.append(md_table)

                if len(parts) > 1:
                    sections.append("\n\n".join(parts))
                # 쪽별 글자·선 캐시를 비우지 않으면 200쪽에서 메모리를 10배 가까이 쓴다
                page.close()
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"Failed to parse PDF document: {type(exc).__name__}") from exc

    markdown = "\n\n".join(sections).strip()
    if not markdown:
        raise ValueError("PDF contains no extractable text or tables")
    return PdfExtractResult(
        markdown=markdown,
        page_count=page_count,
        table_count=table_count,
        engine="pdfplumber",
    )


def extract_pdf_to_markdown(
    raw_bytes: bytes,
    *,
    engine: PdfEngine = "pdfplumber",
    max_bytes: int = DEFAULT_MAX_PDF_BYTES,
    max_pages: int = DEFAULT_MAX_PDF_PAGES,
) -> PdfExtractResult:
    """PDF 바이너리를 페이지·표 구조를 보존한 Markdown으로 변환한다.

    - engine='pdfplumber'(기본): 경량 내장 파서(GFM 표 추출 포함)
    - engine='auto': docling extra가 설치되어 있으면 docling, 아니면 pdfplumber 사용
    - engine='docling': 선택적 Docling 백엔드 강제
    """
    if not raw_bytes:
        raise ValueError("Empty PDF payload")
    if len(raw_bytes) > max_bytes:
        raise ValueError(f"PDF payload ({len(raw_bytes)} bytes) exceeds limit ({max_bytes} bytes)")
    if not raw_bytes.startswith(b"%PDF-"):
        raise ValueError("Invalid PDF header (missing %PDF- magic bytes)")

    if max_pages < 1:
        raise ValueError("max_pages must be >= 1")

    result: PdfExtractResult | None = None
    if engine == "docling":
        result = _extract_with_docling(raw_bytes, max_pages=max_pages)
    elif engine == "auto":
        try:
            result = _extract_with_docling(raw_bytes, max_pages=max_pages)
        except RuntimeError:
            result = None
    if result is None:
        result = _extract_with_pdfplumber(raw_bytes, max_pages=max_pages)

    if result.page_count <= 0:
        raise ValueError("PDF contains no pages")
    if result.page_count > max_pages:
        raise ValueError(f"PDF page count ({result.page_count}) exceeds limit ({max_pages})")
    if not result.markdown.strip():
        raise ValueError("PDF contains no extractable text or tables")
    return result


async def extract_pdf_in_worker(raw_bytes: bytes) -> PdfExtractResult:
    """별도 프로세스에서 PDF를 변환한다. 서버 요청 처리 중에는 이 함수를 쓴다.

    파서는 CPU를 계속 쓰는 순수 Python 코드라서 스레드로 옮겨도 GIL을 두고 다투며 다른 요청을 늦춘다.
    메모리와 CPU 사용을 제한하려고 한 번에 한 건만 변환하고 나머지는 기다린다. 제한 시간은 차례가 온
    뒤부터 잰다. 시간을 넘기면 프로세스를 종료하므로 다음 업로드를 막지 않는다.
    """
    try:
        limiter = _pdf_worker_limiter.get()
    except LookupError:
        limiter = CapacityLimiter(1)
        _pdf_worker_limiter.set(limiter)

    async with limiter:
        try:
            with fail_after(PDF_WORKER_TIMEOUT_SECONDS):
                return await to_process.run_sync(extract_pdf_to_markdown, raw_bytes, cancellable=True)
        except TimeoutError as exc:
            raise ValueError(f"PDF parsing exceeded {PDF_WORKER_TIMEOUT_SECONDS:g} seconds") from exc
        except BrokenWorkerProcess as exc:
            raise RuntimeError("PDF parsing worker stopped unexpectedly") from exc
