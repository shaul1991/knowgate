from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from datetime import date, datetime
from functools import partial
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from knowgate.domain.models import (
    DocumentCreateRequest,
    DocumentPatchRequest,
    DocumentRecord,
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
# 한 번에 보관할 문서가 두 기준을 모두 넘으면 --prune 보관을 건너뛴다.
MASS_ARCHIVE_MIN_DOCS = 10
MASS_ARCHIVE_MAX_RATIO = 0.2
# PostgreSQL이 저장하지 못하는 문자: NUL과 짝이 맞지 않게 이스케이프된 서로게이트
_UNSTORABLE_RE = re.compile("[\x00\ud800-\udfff]")
_KEPT_NOTE = "이전본은 보관하지 않고 유지"


class SyncFileResult(BaseModel):
    path: str
    # created | updated | unchanged | archived | archive_blocked | skipped_ignored | skipped_security
    # | skipped_outside_root | skipped_unreadable | skipped_invalid_frontmatter | skipped_invalid_pdf
    # | skipped_invalid_text | skipped_demoted
    action: str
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
    archive_blocked: int = 0
    # 비어 있지 않으면 사람이 확인해야 한다(CLI는 종료 코드 1).
    problems: list[str] = Field(default_factory=list)
    files: list[SyncFileResult] = Field(default_factory=list)


class FrontmatterParseError(ValueError):
    """YAML frontmatter 파싱 실패 시 Fail-Closed로 문서를 건너뛰기 위한 예외."""


class EmptySyncFolderError(RuntimeError):
    """문서 파일이 하나도 없는데 이 폴더에서 온 활성 문서가 남아 있어 동기화를 멈춘다."""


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
    except Exception as exc:  # PyYAML은 잘못된 값에 ValueError·KeyError·AttributeError·RecursionError도 낸다
        raise FrontmatterParseError(f"Invalid YAML frontmatter: {type(exc).__name__}: {exc}") from exc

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


def _active_mcp_memory_paths(docs: list[DocumentRecord], workspace_id: str) -> set[str]:
    paths: set[str] = set()
    for d in docs:
        if d.source_type == "mcp_memory" and d.status == DocumentStatus.ACTIVE and d.source_filename:
            paths.add(d.source_filename)
            if d.source_filename.startswith("mcp/"):
                paths.add(f"mcp/{workspace_id}/{d.source_filename[len('mcp/'):]}")
    return paths


def _scan_documents(root_path: Path, suffixes: frozenset[str]) -> tuple[list[Path], list[str]]:
    """문서 파일 목록과, 목록을 읽지 못한 하위 폴더의 상대 경로를 돌려준다."""
    files: list[Path] = []
    unreadable_dirs: list[str] = []

    def _on_error(exc: OSError) -> None:
        unreadable_dirs.append(Path(exc.filename).relative_to(root_path).as_posix())

    for current, dirnames, filenames in os.walk(root_path, onerror=_on_error):
        dirnames[:] = [d for d in dirnames if d not in DEFAULT_SKIP_DIRS and not d.startswith(".")]
        for name in filenames:
            path = Path(current, name)
            if name.startswith(".") or path.suffix.lower() not in suffixes:
                continue
            try:
                if not stat.S_ISREG(path.stat().st_mode):
                    continue
            except (FileNotFoundError, NotADirectoryError):
                continue  # 스캔 중 지워졌거나 대상이 없는 링크
            except OSError:
                pass  # 존재하지만 확인할 수 없음: 아래 단계에서 읽기 실패로 처리
            files.append(path)
    return sorted(files), sorted(unreadable_dirs)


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
    allow_mass_archive: bool = False,
) -> FolderSyncReport:
    """로컬 폴더 / Obsidian Vault의 Markdown(.md) 문서를 KnowGate에 멱등 동기화한다.

    Fail-Closed 불변식:
    - 기본 계층은 `personal`이며 `allow_frontmatter_tier=True`가 아니면 frontmatter로 공용 계층 승격 불가
    - 루트 폴더 밖을 가리키는 심볼릭 링크와 PEM 개인키가 포함된 파일은 자동 제외
    - `--prune`은 해당 `root_dir`(`source_type == "local_sync"`, `linked_repo == str(root_resolved)`)가 만든 문서만 아카이브

    대량 보관 방지:
    - 문서 파일이 하나도 없는데 활성 문서가 있으면 `EmptySyncFolderError`로 멈춘다
    - 사라진 문서가 10건과 20%를 모두 넘으면 보관하지 않고 `problems`에 남긴다
    - 형식 오류나 읽기 실패로 건너뛴 파일의 이전본은 보관하지 않고 `problems`에 남긴다
    - 읽지 못한 파일과 폴더는 이전본이 없어도 `problems`에 남긴다
    - 앞의 두 가지는 `allow_mass_archive=True`로 넘길 수 있다
    - 개인키, `knowgate_ignore`, frontmatter `status`, 폴더 밖 링크로 뺀 파일의 이전본은 건수와 상관없이 보관한다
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
    active_mcp_memory_paths = _active_mcp_memory_paths(all_ws_docs, workspace_id)
    # 대사로 강등된 문서. 임베딩 모델만 바뀐 것을 새 내용으로 보지 않도록 색인할 때의 모델도 함께 둔다.
    demoted_docs = [
        d
        for d in all_ws_docs
        if d.source_type == "local_sync" and d.linked_repo == root_key
        and d.metabolism_status is not None and d.status != DocumentStatus.ACTIVE
    ]
    demoted_models = (
        knowledge_service.repo.document_embedding_models([d.id for d in demoted_docs]) if demoted_docs else {}
    )
    demoted_versions = {
        (d.source_filename, model, d.verified_commit_sha)
        for d in demoted_docs
        for model in {embedding_model_id, *demoted_models.get(d.id, ())}
    }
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
    excluded_paths: set[str] = set()  # 파일에 명시한 제외: 대량 보관 기준과 상관없이 보관
    kept_paths: set[str] = set()  # 형식 오류·읽기 실패: 이전본을 보관하지 않음

    def _skip_broken(rel: str, action: str, reason: str, **extra: Any) -> None:
        reason = " ".join(reason.split())
        if rel in existing_by_path:
            kept_paths.add(rel)
            reason = f"{reason}; {_KEPT_NOTE}"
        # 읽기 실패는 이전본이 없어도 알린다. 권한만 고치면 내용이 그대로라 변경 감지로는 다시 색인되지 않는다
        if rel in kept_paths or action == "skipped_unreadable":
            report.problems.append(f"{rel}: {reason}")
        report.skipped += 1
        report.files.append(SyncFileResult(path=rel, action=action, reason=reason, **extra))

    allowed_suffixes = MARKDOWN_SUFFIXES | (frozenset({".pdf"}) if include_pdf else frozenset())
    candidates, unreadable_dirs = _scan_documents(root_path, allowed_suffixes)
    if not candidates and existing_docs and not allow_mass_archive:
        raise EmptySyncFolderError(
            f"{root_key}에 문서 파일이 하나도 없는데 활성 문서 {len(existing_docs)}건이 있어 동기화를 멈췄습니다. "
            "폴더 경로·마운트·권한을 확인하세요. 문서를 모두 정리한 것이 맞으면 이번 한 번만 "
            "--allow-mass-archive를 붙여 실행하세요."
        )
    for rel_dir in unreadable_dirs:
        under = sorted(p for p in existing_by_path if rel_dir == "." or p.startswith(f"{rel_dir}/"))
        kept_paths.update(under)
        reason = "폴더를 읽을 수 없음"
        if under:
            reason += f"; 이 폴더의 이전본 {len(under)}건은 보관하지 않고 유지"
        report.problems.append(f"{rel_dir}/: {reason}")
        report.skipped += 1
        report.files.append(SyncFileResult(path=f"{rel_dir}/", action="skipped_unreadable", reason=reason))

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
            # 폴더 밖 링크인지 먼저 본다. 대상이 읽히지 않아도 밖을 가리키면 제외다.
            if not file_path.resolve().is_relative_to(root_path):
                excluded_paths.add(rel_posix)
                report.skipped += 1
                report.files.append(
                    SyncFileResult(
                        path=rel_posix,
                        action="skipped_outside_root",
                        reason="Symlink points outside sync root",
                    )
                )
                continue
            resolved_file = file_path.resolve(strict=True)
        except (OSError, RuntimeError) as exc:  # 3.12 이하는 링크 순환을 RuntimeError로 알린다
            _skip_broken(rel_posix, "skipped_unreadable", f"Unreadable path: {type(exc).__name__}")
            continue

        if file_path.suffix.lower() == ".pdf":
            from knowgate.adapters.connectors.pdf_parser import (
                DEFAULT_MAX_PDF_BYTES,
                extract_pdf_to_markdown,
            )

            try:
                if resolved_file.stat().st_size > DEFAULT_MAX_PDF_BYTES:
                    raise ValueError(f"PDF payload exceeds limit ({DEFAULT_MAX_PDF_BYTES} bytes)")
                raw_pdf = resolved_file.read_bytes()
            except OSError as exc:
                _skip_broken(rel_posix, "skipped_unreadable", f"Unreadable file: {type(exc).__name__}")
                continue
            except ValueError as exc:
                _skip_broken(rel_posix, "skipped_invalid_pdf", f"Invalid PDF: {exc}")
                continue
            try:
                parsed_pdf = extract_pdf_to_markdown(raw_pdf)
            except (ValueError, RuntimeError, OSError) as exc:
                _skip_broken(rel_posix, "skipped_invalid_pdf", f"Invalid PDF: {exc}")
                continue
            raw_text = parsed_pdf.markdown
        else:
            try:
                raw_text = resolved_file.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                _skip_broken(rel_posix, "skipped_unreadable", f"Unreadable file: {type(exc).__name__}")
                continue
        if _PRIVATE_KEY_RE.search(raw_text):
            excluded_paths.add(rel_posix)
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
            _skip_broken(rel_posix, "skipped_invalid_frontmatter", str(exc))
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
            if meta.get("knowgate_ignore") is True:
                excluded_paths.add(rel_posix)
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
        safe_title = _UNSTORABLE_RE.sub("?", title)  # 건너뛴 파일의 제목이 JSON 출력을 깨뜨리지 않게 한다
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
            _skip_broken(rel_posix, "skipped_invalid_frontmatter", str(exc), title=safe_title, tier=tier.value)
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
            excluded_paths.add(rel_posix)
            report.skipped += 1
            report.files.append(
                SyncFileResult(
                    path=rel_posix,
                    action="skipped_ignored",
                    title=safe_title,
                    tier=tier.value,
                    reason=f"frontmatter status={status.value}",
                )
            )
            continue

        stored_text = [title, doc_version, body, *roles, *tags, *scope_labels.keys(), *scope_labels.values()]
        if any(_UNSTORABLE_RE.search(text) for text in stored_text):
            _skip_broken(rel_posix, "skipped_invalid_text", "저장할 수 없는 문자(NUL 또는 서로게이트)가 있음")
            continue

        seen_active_paths.add(rel_posix)
        hash_for_model = partial(
            _compute_sync_sha,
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
        sync_sha = hash_for_model(embedding_model=embedding_model_id)

        prev_docs = existing_by_path.get(rel_posix, [])
        if len(prev_docs) == 1 and prev_docs[0].verified_commit_sha == sync_sha:
            report.unchanged += 1
            if not dry_run:
                # 원장을 켜기 전에 색인된 파일도 여기서 채워진다. 이미 기록된 내용이면 아무것도 추가되지 않는다.
                knowledge_service.write_ledger(
                    prev_docs[0].id,
                    lambda ledger, doc=prev_docs[0], text=body: ledger.sync_document(doc, raw_content=text),
                )
            report.files.append(
                SyncFileResult(
                    path=rel_posix,
                    action="unchanged",
                    title=title,
                    tier=tier.value,
                )
            )
            continue

        if any(
            path == rel_posix and sha == hash_for_model(embedding_model=model)
            for path, model, sha in demoted_versions
        ):
            # 파일이 강등된 내용 그대로다. 되살리지 않고, 그사이의 다른 버전은 더 이상 파일과 같지 않으므로 보관한다.
            for old_doc in prev_docs:
                if not dry_run:
                    knowledge_service.patch_document(old_doc.id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))
                report.archived += 1
            report.skipped += 1
            report.files.append(
                SyncFileResult(path=rel_posix, action="skipped_demoted", title=title, tier=tier.value,
                               reason="승인된 대사로 강등된 내용과 같음")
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
            except Exception:  # noqa: BLE001 - 추천이 실패해도 동기화는 계속한다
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
        targets = [
            (rel_posix, old_doc)
            for rel_posix, prev_docs in sorted(existing_by_path.items())
            if rel_posix not in seen_active_paths and rel_posix not in kept_paths
            for old_doc in prev_docs
        ]
        guarded = sum(1 for rel_posix, _ in targets if rel_posix not in excluded_paths)
        blocked = (
            not allow_mass_archive
            and guarded > MASS_ARCHIVE_MIN_DOCS
            and guarded > len(existing_docs) * MASS_ARCHIVE_MAX_RATIO
        )
        if blocked:
            report.problems.append(
                f"보관할 문서가 {guarded}건으로 활성 문서 {len(existing_docs)}건의 "
                f"{MASS_ARCHIVE_MAX_RATIO:.0%}를 넘어 보관을 건너뛰었습니다. "
                "정리한 것이 맞으면 이번 한 번만 --allow-mass-archive를 붙여 실행하세요."
            )
        for rel_posix, old_doc in targets:
            if blocked and rel_posix not in excluded_paths:
                report.archive_blocked += 1
                action, reason = "archive_blocked", "Mass archive guard"
            else:
                if not dry_run:
                    knowledge_service.patch_document(
                        old_doc.id,
                        DocumentPatchRequest(status=DocumentStatus.ARCHIVED),
                    )
                report.archived += 1
                action, reason = "archived", "Removed or ignored on disk (--prune)"
            report.files.append(
                SyncFileResult(
                    path=rel_posix,
                    action=action,
                    title=old_doc.title,
                    tier=old_doc.tier.value,
                    reason=reason,
                )
            )

    return report


class RestoreItem(BaseModel):
    path: str
    # restored | skipped_active_exists | skipped_newer_archive | skipped_demoted | skipped_embedding_model
    # | skipped_changed
    action: str
    title: str
    archived_at: datetime


class RestoreReport(BaseModel):
    root_dir: str
    tenant_id: str
    workspace_id: str
    since: datetime
    until: datetime
    dry_run: bool
    restored: int = 0
    skipped: int = 0
    files: list[RestoreItem] = Field(default_factory=list)


def restore_archived_folder(
    knowledge_service: KnowledgeService,
    root_dir: str | Path,
    *,
    since: datetime,
    until: datetime,
    tenant_id: str = "default",
    workspace_id: str = "eng-ops",
    dry_run: bool = True,
) -> RestoreReport:
    """폴더 동기화가 `since`~`until`에 보관한 문서를 다시 임베딩하지 않고 활성으로 되돌린다.

    보관 시각은 `updated_at`이다. 경로마다 가장 최근 보관본 하나만 대상이며, 그 보관본이 범위 밖이면
    더 오래된 내용을 되살리지 않도록 건너뛴다. 폴더가 디스크에 없어도 실행할 수 있다.
    """
    if since > until:
        raise ValueError("시작 시각이 끝 시각보다 늦습니다")
    root_key = str(Path(root_dir).expanduser().resolve())
    all_docs = knowledge_service.list_documents(tenant_id=tenant_id, workspace_id=workspace_id)
    folder_docs = [d for d in all_docs if d.source_type == "local_sync" and d.linked_repo == root_key]
    active_paths = {d.source_filename for d in folder_docs if d.status == DocumentStatus.ACTIVE}
    active_paths |= _active_mcp_memory_paths(all_docs, workspace_id)

    archived_by_path: dict[str, list[DocumentRecord]] = {}
    for d in folder_docs:
        if d.status == DocumentStatus.ARCHIVED:
            archived_by_path.setdefault(d.source_filename, []).append(d)

    # (경로, 범위 안의 최신 보관본, 건너뛰는 이유)
    picks: list[tuple[str, DocumentRecord, str | None]] = []
    for path, docs in sorted(archived_by_path.items()):
        # 보관본을 수정하면 updated_at이 바뀌므로 버전 순서는 created_at으로 정한다
        docs.sort(key=lambda d: d.created_at, reverse=True)
        in_range = [d for d in docs if since <= d.updated_at <= until]
        if not in_range:
            continue
        reason = None
        if path in active_paths:
            reason = "skipped_active_exists"
        elif in_range[0] is not docs[0]:
            reason = "skipped_newer_archive"
        elif in_range[0].metabolism_status is not None:
            reason = "skipped_demoted"  # 되돌리기는 대사 승인함의 묶음 롤백으로만 한다
        picks.append((path, in_range[0], reason))

    repo = knowledge_service.repo
    wanted = [d.id for _, d, reason in picks if reason is None]
    # 임베딩 모델이 다른 청크가 섞이면 검색 전체가 오류로 끝나므로 되살리지 않는다
    model_id = knowledge_service.embedder.model_id
    models = repo.document_embedding_models(wanted) if wanted else {}
    mismatched = {doc_id for doc_id, found in models.items() if found != {model_id}}
    wanted = [doc_id for doc_id in wanted if doc_id not in mismatched]
    done = set(wanted) if dry_run or not wanted else set(
        repo.restore_archived_documents(tenant_id, workspace_id, wanted)
    )
    if not dry_run:
        for doc_id in done:
            knowledge_service.sync_ledger(doc_id, reinstate_reason="folder_restore")

    report = RestoreReport(
        root_dir=root_key,
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        since=since,
        until=until,
        dry_run=dry_run,
    )
    for path, doc, reason in picks:
        if reason is None:
            if doc.id in done:
                reason = "restored"
            else:
                reason = "skipped_embedding_model" if doc.id in mismatched else "skipped_changed"
        if reason == "restored":
            report.restored += 1
        else:
            report.skipped += 1
        report.files.append(RestoreItem(path=path, action=reason, title=doc.title, archived_at=doc.updated_at))
    return report
