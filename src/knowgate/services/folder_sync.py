from __future__ import annotations

import hashlib
import json
import re
from datetime import date, datetime
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from knowgate.domain.models import (
    DocumentCreateRequest,
    DocumentPatchRequest,
    DocumentStatus,
    KnowledgeTier,
)
from knowgate.services.jev_classifier import (
    DocumentClassificationRecommendation,
    KnowGateJevClassifier,
)
from knowgate.services.knowledge_service import KnowledgeService

DEFAULT_SKIP_DIRS = frozenset(
    {
        ".git",
        ".obsidian",
        ".trash",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
    }
)
MARKDOWN_SUFFIXES = frozenset({".md", ".markdown"})
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE KEY-----")
_H1_RE = re.compile(r"^#\s+(.+?)\s*$", re.MULTILINE)
_ISO_DATE_RE = re.compile(r"\b(20\d{2}-\d{2}-\d{2})\b")
_WIKILINK_RE = re.compile(r"^\[\[(.+?)\]\]$")
MAX_DOC_TAGS = 40


class SyncFileResult(BaseModel):
    path: str
    action: str  # created | updated | unchanged | archived | skipped_ignored | skipped_security | skipped_outside_root
    title: str | None = None
    tier: str | None = None
    chunk_count: int = 0
    reason: str | None = None
    recommendation: DocumentClassificationRecommendation | None = None


class FolderSyncReport(BaseModel):
    root_dir: str
    tenant_id: str
    workspace_id: str
    dry_run: bool
    created: int = 0
    updated: int = 0
    unchanged: int = 0
    archived: int = 0
    skipped: int = 0
    files: list[SyncFileResult] = Field(default_factory=list)


class FrontmatterParseError(ValueError):
    """YAML frontmatter 파싱 실패 시 Fail-Closed로 문서를 건너뛰기 위한 예외."""


def parse_markdown_frontmatter(raw_text: str) -> tuple[dict[str, Any], str]:
    """Obsidian/Markdown YAML frontmatter(--- ... ---) 표준 `yaml.safe_load` 파서."""
    normalized = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    if not re.match(r"^---[ \t]*\n", normalized):
        return {}, normalized

    first_nl = normalized.index("\n")
    rest = normalized[first_nl + 1 :]
    end_match = re.search(r"(?m)^---[ \t]*$", rest)
    if not end_match:
        raise FrontmatterParseError("Unterminated YAML frontmatter (missing closing '---')")

    fm_block = rest[: end_match.start()]
    after_end = end_match.end()
    body = rest[after_end + 1 :] if after_end < len(rest) and rest[after_end] == "\n" else rest[after_end:]

    try:
        loaded = yaml.safe_load(fm_block)
    except yaml.YAMLError as exc:
        raise FrontmatterParseError(f"Invalid YAML frontmatter: {exc}") from exc

    if loaded is None:
        return {}, body
    if not isinstance(loaded, dict):
        raise FrontmatterParseError("YAML frontmatter root must be a mapping")
    return loaded, body


def _extract_title(meta: dict[str, Any], body: str, rel_path: Path) -> str:
    if isinstance(meta.get("title"), str) and meta["title"].strip():
        return meta["title"].strip()
    m = _H1_RE.search(body)
    if m and m.group(1).strip():
        return m.group(1).strip()
    return rel_path.stem


def _extract_scope_labels(meta: dict[str, Any], default_scope: dict[str, str]) -> dict[str, str]:
    merged = dict(default_scope)
    if "scope_labels" in meta and meta["scope_labels"] is not None:
        raw_scope = meta["scope_labels"]
        if not isinstance(raw_scope, dict):
            raise FrontmatterParseError("scope_labels must be a YAML mapping")
        for k, v in raw_scope.items():
            if not isinstance(k, str) or not k.strip() or isinstance(v, (dict, list)) or v is None:
                raise FrontmatterParseError(f"Invalid scope_labels entry: {k!r}")
            val_str = str(v).strip()
            if val_str:
                merged[k.strip()] = val_str
    raw_domain = meta.get("domain")
    if isinstance(raw_domain, str) and raw_domain.strip() and "domain" not in merged:
        merged["domain"] = raw_domain.strip()
    return merged


def _normalize_doc_tag(raw: Any) -> str | None:
    if raw is None or isinstance(raw, (dict, list, bool)):
        return None
    text = str(raw).strip()
    if not text:
        return None
    wiki = _WIKILINK_RE.match(text)
    if wiki:
        text = wiki.group(1).split("|", 1)[0].strip()
    text = text.lstrip("#").strip().lower()
    if not text or len(text) > 64:
        return None
    return text


_SKIP_PATH_TAG_SEGMENTS = frozenset({"mcp", "docs", "notes", "readme", "index", "misc", "tmp"})


def _extract_path_tags(rel_posix: str) -> list[str]:
    """상대 디렉터리 경로 세그먼트에서 검색용 정규화 태그를 자동 추출한다(예: devices/macbook-m4/dev.md -> ['devices', 'macbook-m4'])."""
    if not rel_posix:
        return []
    parts = Path(rel_posix).parts[:-1]  # 파일명 제외, 디렉터리 경로만 태그로 사용
    out: list[str] = []
    seen: set[str] = set()
    for seg in parts:
        cleaned = seg.strip().lower()
        if not cleaned or cleaned.startswith(".") or len(cleaned) < 2:
            continue
        if cleaned in _SKIP_PATH_TAG_SEGMENTS or cleaned.isdigit() or _ISO_DATE_RE.fullmatch(cleaned):
            continue
        norm = _normalize_doc_tag(cleaned)
        if norm and norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


def _extract_doc_tags(meta: dict[str, Any], rel_posix: str = "") -> list[str]:
    """YAML frontmatter의 tags, stack, domain, topics, aliases, type, role과 디렉터리 경로 세그먼트를 정규화 태그 배열로 수집한다."""
    collected: list[str] = []
    seen: set[str] = set()

    def _add(val: Any) -> None:
        norm = _normalize_doc_tag(val)
        if norm and norm not in seen and len(collected) < MAX_DOC_TAGS:
            seen.add(norm)
            collected.append(norm)

    for key in ("tags", "stack", "domain", "topics", "aliases"):
        raw = meta.get(key)
        if isinstance(raw, list):
            for item in raw:
                _add(item)
        elif isinstance(raw, str):
            for part in raw.split(","):
                _add(part)

    for key in ("type", "role", "scope"):
        raw = meta.get(key)
        if isinstance(raw, str):
            _add(raw)

    for path_tag in _extract_path_tags(rel_posix):
        _add(path_tag)

    return collected


def _parse_date_value(raw: Any) -> date | None:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, datetime):
        return raw.date()
    if isinstance(raw, date):
        return raw
    if isinstance(raw, str):
        m = _ISO_DATE_RE.search(raw.strip())
        if m:
            try:
                return date.fromisoformat(m.group(1))
            except ValueError:
                return None
    return None


def _extract_effective_date(meta: dict[str, Any], rel_posix: str) -> date | None:
    for key in ("effective_date", "date", "updated"):
        parsed = _parse_date_value(meta.get(key))
        if parsed is not None:
            return parsed
    # 파일명·경로에 포함된 YYYY-MM-DD (예: personal/journal/2026-12-15.md, health/bada-2026-12-06.md)
    m = _ISO_DATE_RE.search(rel_posix)
    if m:
        try:
            return date.fromisoformat(m.group(1))
        except ValueError:
            return None
    return None


def _compute_sync_sha(
    *,
    title: str,
    tier: KnowledgeTier,
    owner_id: str,
    allowed_roles: list[str],
    scope_labels: dict[str, str],
    tags: list[str] | None = None,
    effective_date: date | None = None,
    valid_until: date | None = None,
    status: DocumentStatus,
    doc_version: str,
    body: str,
    embedding_model: str = "",
) -> str:
    # 임베딩 모델(공간)과 메타데이터(태그·날짜)가 바뀌면 재색인하도록 판정 해시에 포함한다.
    payload = json.dumps(
        {
            "embedding_model": embedding_model,
            "title": title,
            "tier": tier.value,
            "owner_id": owner_id,
            "allowed_roles": sorted(allowed_roles),
            "scope_labels": dict(sorted(scope_labels.items())),
            "tags": list(tags or []),
            "effective_date": effective_date.isoformat() if effective_date else None,
            "valid_until": valid_until.isoformat() if valid_until else None,
            "status": status.value,
            "doc_version": doc_version,
            "body": body,
        },
        ensure_ascii=False,
        sort_keys=True,
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    return f"sync-sha256:{digest}"


def sync_markdown_folder(
    knowledge_service: KnowledgeService,
    root_dir: str | Path,
    *,
    owner_id: str = "dev_minsu",
    default_tier: KnowledgeTier = KnowledgeTier.PERSONAL,
    default_roles: list[str] | None = None,
    default_scope_labels: dict[str, str] | None = None,
    tenant_id: str = "default",
    workspace_id: str = "eng-ops",
    allow_frontmatter_tier: bool = False,
    prune: bool = False,
    dry_run: bool = False,
    recommend: bool = False,
    jev_classifier: KnowGateJevClassifier | None = None,
    include_pdf: bool = False,
    auto_path_tags: bool = True,
) -> FolderSyncReport:
    """로컬 폴더 / Obsidian Vault의 Markdown(.md) 문서를 KnowGate에 멱등 동기화한다.

    Fail-Closed 불변식:
    - 기본 계층은 `personal`이며 `allow_frontmatter_tier=True`가 아니면 frontmatter로 공용 계층 승격 불가
    - 루트 폴더 밖을 가리키는 심볼릭 링크와 PEM 개인키가 포함된 파일은 자동 제외
    - `--prune`은 해당 `root_dir`(`source_type == "local_sync"`, `linked_repo == str(root_resolved)`)가 만든 문서만 아카이브
    """
    root_path = Path(root_dir).expanduser().resolve()
    if not root_path.exists() or not root_path.is_dir():
        raise FileNotFoundError(f"Sync directory not found: {root_path}")

    root_key = str(root_path)
    base_roles = [r.strip() for r in (default_roles or []) if r.strip()]
    base_scope = dict(default_scope_labels or {})
    # 임베딩 공간 식별자(모델·taskType 포함). 바뀌면 내용이 같아도 재임베딩 대상이 된다.
    embedding_model_id = str(getattr(getattr(knowledge_service, "embedder", None), "model_id", "") or "")

    all_ws_docs = knowledge_service.list_documents(tenant_id=tenant_id, workspace_id=workspace_id)
    existing_docs = [
        d
        for d in all_ws_docs
        if d.source_type == "local_sync" and d.linked_repo == root_key and d.status == DocumentStatus.ACTIVE
    ]
    active_mcp_memory_paths: set[str] = set()
    for d in all_ws_docs:
        if d.source_type == "mcp_memory" and d.status == DocumentStatus.ACTIVE and d.source_filename:
            active_mcp_memory_paths.add(d.source_filename)
            if d.source_filename.startswith("mcp/"):
                active_mcp_memory_paths.add(f"mcp/{workspace_id}/{d.source_filename[len('mcp/'):]}")
    existing_by_path: dict[str, list[Any]] = {}
    for d in existing_docs:
        existing_by_path.setdefault(d.source_filename, []).append(d)

    report = FolderSyncReport(
        root_dir=root_key,
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        dry_run=dry_run,
    )
    seen_active_paths: set[str] = set()

    allowed_suffixes = MARKDOWN_SUFFIXES | ({".pdf"} if include_pdf else frozenset())
    candidates: list[Path] = []
    for path in sorted(root_path.rglob("*")):
        rel_parts = path.relative_to(root_path).parts
        if any(part in DEFAULT_SKIP_DIRS or part.startswith(".") for part in rel_parts[:-1]):
            continue
        if path.name.startswith("."):
            continue
        if path.suffix.lower() not in allowed_suffixes:
            continue
        if not path.is_file():
            continue
        candidates.append(path)

    for file_path in candidates:
        rel_path = file_path.relative_to(root_path)
        rel_posix = rel_path.as_posix()

        if rel_posix in active_mcp_memory_paths:
            report.skipped += 1
            report.files.append(
                SyncFileResult(
                    path=rel_posix,
                    action="skipped_ignored",
                    reason="Already indexed as active mcp_memory document",
                )
            )
            continue

        try:
            resolved_file = file_path.resolve(strict=True)
            if not resolved_file.is_relative_to(root_path):
                report.skipped += 1
                report.files.append(
                    SyncFileResult(
                        path=rel_posix,
                        action="skipped_outside_root",
                        reason="Symlink points outside sync root",
                    )
                )
                continue
        except OSError:
            report.skipped += 1
            report.files.append(
                SyncFileResult(path=rel_posix, action="skipped_outside_root", reason="Unreadable path")
            )
            continue

        if file_path.suffix.lower() == ".pdf":
            from knowgate.adapters.connectors.pdf_parser import DEFAULT_MAX_PDF_BYTES, extract_pdf_to_markdown

            try:
                if resolved_file.stat().st_size > DEFAULT_MAX_PDF_BYTES:
                    raise ValueError(f"PDF payload exceeds limit ({DEFAULT_MAX_PDF_BYTES} bytes)")
                parsed_pdf = extract_pdf_to_markdown(resolved_file.read_bytes())
            except (ValueError, RuntimeError, OSError) as exc:
                report.skipped += 1
                report.files.append(
                    SyncFileResult(
                        path=rel_posix,
                        action="skipped_ignored",
                        reason=f"Invalid PDF: {exc}",
                    )
                )
                continue
            raw_text = parsed_pdf.markdown
        else:
            raw_text = resolved_file.read_text(encoding="utf-8", errors="replace")
        if _PRIVATE_KEY_RE.search(raw_text):
            report.skipped += 1
            report.files.append(
                SyncFileResult(
                    path=rel_posix,
                    action="skipped_security",
                    reason="Contains PEM private key block",
                )
            )
            continue

        try:
            meta, body = parse_markdown_frontmatter(raw_text)
        except FrontmatterParseError as exc:
            report.skipped += 1
            report.files.append(
                SyncFileResult(
                    path=rel_posix,
                    action="skipped_invalid_frontmatter",
                    reason=str(exc),
                )
            )
            continue

        # 공유 GitHub 저장소 write-through 파일(mcp/...)은 frontmatter workspace가 일치할 때만 색인
        if rel_posix.startswith("mcp/"):
            fm_ws = meta.get("workspace")
            if isinstance(fm_ws, str) and fm_ws.strip() and fm_ws.strip() != workspace_id:
                report.skipped += 1
                report.files.append(
                    SyncFileResult(
                        path=rel_posix,
                        action="skipped_ignored",
                        reason=f"Belongs to workspace '{fm_ws.strip()}'",
                    )
                )
                continue

        if meta.get("knowgate_ignore") is True or not body.strip():
            report.skipped += 1
            report.files.append(
                SyncFileResult(
                    path=rel_posix,
                    action="skipped_ignored",
                    reason="knowgate_ignore=true or empty body",
                )
            )
            continue

        title = _extract_title(meta, body, rel_path)
        tier = default_tier
        if allow_frontmatter_tier and isinstance(meta.get("tier"), str):
            try:
                tier = KnowledgeTier(meta["tier"].strip().lower())
            except ValueError:
                tier = default_tier

        raw_roles = meta.get("allowed_roles")
        if isinstance(raw_roles, list) and all(isinstance(r, str) for r in raw_roles):
            roles = [r.strip() for r in raw_roles if r.strip()]
        else:
            roles = list(base_roles)

        try:
            scope_labels = _extract_scope_labels(meta, base_scope)
        except FrontmatterParseError as exc:
            report.skipped += 1
            report.files.append(
                SyncFileResult(
                    path=rel_posix,
                    action="skipped_invalid_frontmatter",
                    title=title,
                    tier=tier.value,
                    reason=str(exc),
                )
            )
            continue
        doc_version = str(meta.get("doc_version") or "v1").strip() or "v1"
        tags = _extract_doc_tags(meta, rel_posix if auto_path_tags else "")
        effective_date = _extract_effective_date(meta, rel_posix)
        valid_until = _parse_date_value(meta.get("valid_until"))

        status = DocumentStatus.ACTIVE
        if isinstance(meta.get("status"), str):
            try:
                status = DocumentStatus(meta["status"].strip().lower())
            except ValueError:
                status = DocumentStatus.ACTIVE

        if status != DocumentStatus.ACTIVE:
            report.skipped += 1
            report.files.append(
                SyncFileResult(
                    path=rel_posix,
                    action="skipped_ignored",
                    title=title,
                    tier=tier.value,
                    reason=f"frontmatter status={status.value}",
                )
            )
            continue

        seen_active_paths.add(rel_posix)
        sync_sha = _compute_sync_sha(
            embedding_model=embedding_model_id,
            title=title,
            tier=tier,
            owner_id=owner_id,
            allowed_roles=roles,
            scope_labels=scope_labels,
            tags=tags,
            effective_date=effective_date,
            valid_until=valid_until,
            status=status,
            doc_version=doc_version,
            body=body,
        )

        prev_docs = existing_by_path.get(rel_posix, [])
        if len(prev_docs) == 1 and prev_docs[0].verified_commit_sha == sync_sha:
            report.unchanged += 1
            report.files.append(
                SyncFileResult(
                    path=rel_posix,
                    action="unchanged",
                    title=title,
                    tier=tier.value,
                )
            )
            continue

        action = "updated" if prev_docs else "created"
        recommendation: DocumentClassificationRecommendation | None = None
        if recommend and jev_classifier is not None:
            try:
                recommendation = jev_classifier.recommend_document_classification(
                    title=title,
                    excerpt=body,
                    source_hint=rel_posix,
                )
            except Exception:
                recommendation = DocumentClassificationRecommendation(source="fallback:classifier_error")

        chunk_count = 0
        if not dry_run:
            req = DocumentCreateRequest(
                title=title,
                content=body,
                tier=tier,
                owner_id=owner_id,
                allowed_roles=roles,
                scope_labels=scope_labels,
                tags=tags,
                status=status,
                doc_version=doc_version,
                effective_date=effective_date,
                valid_until=valid_until,
                workspace_id=workspace_id,
                tenant_id=tenant_id,
                source_type="local_sync",
                source_filename=rel_posix,
                linked_repo=root_key,
                linked_paths=[rel_posix],
                verified_commit_sha=sync_sha,
            )
            # 새 버전 색인이 성공한 뒤에만 이전 버전을 아카이브해 임베딩 실패 시 기존 문서 유실 방지
            _, chunk_count = knowledge_service.ingest_document(req)
            for old_doc in prev_docs:
                knowledge_service.patch_document(
                    old_doc.id,
                    DocumentPatchRequest(status=DocumentStatus.ARCHIVED),
                )

        if action == "created":
            report.created += 1
        else:
            report.updated += 1

        report.files.append(
            SyncFileResult(
                path=rel_posix,
                action=action,
                title=title,
                tier=tier.value,
                chunk_count=chunk_count,
                recommendation=recommendation,
            )
        )

    if prune:
        for rel_posix, prev_docs in sorted(existing_by_path.items()):
            if rel_posix in seen_active_paths:
                continue
            for old_doc in prev_docs:
                if not dry_run:
                    knowledge_service.patch_document(
                        old_doc.id,
                        DocumentPatchRequest(status=DocumentStatus.ARCHIVED),
                    )
                report.archived += 1
                report.files.append(
                    SyncFileResult(
                        path=rel_posix,
                        action="archived",
                        title=old_doc.title,
                        tier=old_doc.tier.value,
                        reason="Removed or ignored on disk (--prune)",
                    )
                )

    return report
