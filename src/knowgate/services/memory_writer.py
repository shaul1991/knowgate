from __future__ import annotations

import base64
import hashlib
import logging
import re
from datetime import date, datetime, timezone
from typing import Any, Literal, Protocol
from uuid import uuid4

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator

from knowgate.adapters.ai.jev_client import _contains_secret
from knowgate.domain.models import (
    ChunkRecord,
    DocumentCreateRequest,
    DocumentPatchRequest,
    DocumentRecord,
    DocumentStatus,
    KnowledgeTier,
    Principal,
)
from knowgate.services.jev_classifier import (
    KnowGateJevClassifier,
    PersonalDocumentClassification,
    PersonalMemoryType,
)
from knowgate.services.knowledge_service import KnowledgeService

logger = logging.getLogger(__name__)

_SLUG_RE = re.compile(r"[^a-z0-9가-힣_-]+")
_SAFE_KEY_RE = re.compile(r"^[a-z0-9가-힣][a-z0-9가-힣/_.-]{0,120}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


class MemorySinkPort(Protocol):
    """선택적 원격 저장 싱크(예: GitHub Contents API write-through)."""

    def write_markdown(
        self,
        *,
        workspace_id: str,
        rel_path: str,
        markdown_text: str,
        commit_message: str,
    ) -> str | None: ...


class GitHubContentsMemorySink:
    """read-only 컨테이너에서도 동작하는 GitHub Contents API 기반 SSoT write-through 싱크."""

    def __init__(
        self,
        token: str,
        workspace_repos: dict[str, str],
        *,
        branch: str = "main",
        timeout: float = 15.0,
        api_base: str = "https://api.github.com",
    ) -> None:
        self.token = token.strip()
        self.workspace_repos = {
            k.strip(): v.strip()
            for k, v in workspace_repos.items()
            if k.strip() and _REPO_RE.match(v.strip())
        }
        self.branch = branch.strip() or "main"
        self.timeout = timeout
        self.api_base = api_base.rstrip("/")

    def write_markdown(
        self,
        *,
        workspace_id: str,
        rel_path: str,
        markdown_text: str,
        commit_message: str,
    ) -> str | None:
        repo = self.workspace_repos.get(workspace_id)
        if not self.token or not repo:
            return None
        clean_path = rel_path.lstrip("/")
        if "\\" in clean_path or ".." in clean_path.split("/"):
            raise ValueError("Invalid relative path for GitHub sink")
        # 여러 워크스페이스가 같은 저장소를 공유하면 mcp/<workspace_id>/ 하위로 격리해 파일 충돌을 방지한다
        shared_repo_ws = [ws for ws, r in self.workspace_repos.items() if r == repo]
        if len(shared_repo_ws) > 1 and clean_path.startswith("mcp/") and not clean_path.startswith(f"mcp/{workspace_id}/"):
            clean_path = f"mcp/{workspace_id}/{clean_path[len('mcp/'):]}"

        url = f"{self.api_base}/repos/{repo}/contents/{clean_path}"
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        encoded = base64.b64encode(markdown_text.encode("utf-8")).decode("ascii")

        with httpx.Client(timeout=self.timeout) as client:
            sha: str | None = None
            get_resp = client.get(url, headers=headers, params={"ref": self.branch})
            if get_resp.status_code == 200:
                existing = get_resp.json()
                if isinstance(existing, dict) and isinstance(existing.get("sha"), str):
                    sha = existing["sha"]
            elif get_resp.status_code != 404:
                get_resp.raise_for_status()

            payload: dict[str, Any] = {
                "message": commit_message[:120],
                "content": encoded,
                "branch": self.branch,
            }
            if sha is not None:
                payload["sha"] = sha

            put_resp = client.put(url, headers=headers, json=payload)
            put_resp.raise_for_status()
            data = put_resp.json()
            html_url = (data.get("content") or {}).get("html_url") if isinstance(data, dict) else None
            return str(html_url) if html_url else f"https://github.com/{repo}/blob/{self.branch}/{clean_path}"


class SaveMemoryInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(..., min_length=1, max_length=200, description="Note or event title")
    content: str = Field(..., min_length=1, max_length=30000, description="Markdown body to record")
    workspace_id: str = Field(
        default="auto",
        max_length=64,
        description="Target workspace ('auto' lets Jev route, or explicit e.g. 'main', 'family', 'personal', 'ops')",
    )
    memory_type: Literal["auto", "ssot", "event_log", "career_note", "research"] = Field(
        default="auto",
        description="Curation type; 'auto' lets Jev classify",
    )
    mode: Literal["upsert", "append", "create"] = Field(
        default="upsert",
        description="'upsert' replaces same key, 'append' appends a dated entry, 'create' always creates a unique note",
    )
    tags: list[str] = Field(default_factory=list, max_length=20, description="Optional normalized tags")
    effective_date: str | None = Field(default=None, description="Optional ISO date YYYY-MM-DD (defaults to today)")
    memory_key: str | None = Field(
        default=None,
        max_length=120,
        description="Optional stable key/slug for idempotent upsert/append (e.g. 'bada-med-log')",
    )
    source_agent: str = Field(
        default="",
        max_length=64,
        description="Originating AI agent name (e.g. claude, codex, agy, muse, hermes)",
    )
    allow_work_meta_abstraction: bool = Field(
        default=False,
        description="Set true only if employer-related content is already abstracted to work-meta level",
    )

    @field_validator("effective_date")
    @classmethod
    def _validate_date(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip()
        if not cleaned:
            return None
        if not _DATE_RE.match(cleaned):
            raise ValueError("effective_date must be YYYY-MM-DD")
        date.fromisoformat(cleaned)
        return cleaned

    @field_validator("tags")
    @classmethod
    def _clean_tags(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        seen: set[str] = set()
        for raw in values:
            tag = raw.strip().lstrip("#").lower()
            if not tag or len(tag) > 64:
                continue
            if tag not in seen:
                seen.add(tag)
                cleaned.append(tag)
        return cleaned


def _slugify(text: str) -> str:
    lowered = text.strip().lower()
    slug = _SLUG_RE.sub("-", lowered).strip("-_")
    if not slug:
        slug = hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]
    return slug[:64]


def _canonical_path(memory_type: str, eff_date: date, title: str, memory_key: str | None, mode: str) -> str:
    if memory_key:
        cleaned = memory_key.strip().lower().lstrip("/")
        if ".." in cleaned.split("/") or not _SAFE_KEY_RE.match(cleaned):
            raise ValueError("Invalid memory_key format")
        stem = cleaned[:-3] if cleaned.endswith(".md") else cleaned
        if mode == "create":
            stem = f"{stem}-{uuid4().hex[:8]}"
        if "/" in stem:
            return f"mcp/{stem}.md"
        return f"mcp/{memory_type}/{stem}.md"

    slug = _slugify(title)
    if mode == "create":
        return f"mcp/{memory_type}/{eff_date.isoformat()}-{slug}-{uuid4().hex[:8]}.md"
    if memory_type == "event_log":
        return f"mcp/{memory_type}/{eff_date.isoformat()}-{slug}.md"
    return f"mcp/{memory_type}/{slug}.md"


def _render_markdown(
    *,
    title: str,
    workspace_id: str,
    memory_type: str,
    eff_date: date,
    tags: list[str],
    source_agent: str,
    body: str,
) -> str:
    tags_yaml = ", ".join(tags)
    agent_line = f"\nsource_agent: {source_agent}" if source_agent else ""
    return (
        "---\n"
        f'title: "{title.replace(chr(34), chr(39))}"\n'
        f"workspace: {workspace_id}\n"
        f"type: {memory_type}\n"
        f"updated: {eff_date.isoformat()}\n"
        f"tags: [{tags_yaml}]{agent_line}\n"
        "---\n\n"
        f"{body.strip()}\n"
    )


class PersonalMemoryWriter:
    """멀티 AI 세컨드브레인 쓰기 게이트웨이: 비밀값 차단 + Jev 분류 + 즉시 RAG 색인 + 선택적 GitHub 싱크."""

    def __init__(
        self,
        knowledge_service: KnowledgeService,
        *,
        jev_classifier: KnowGateJevClassifier | None = None,
        allowed_tenant: str | None = None,
        allowed_workspaces: list[str] | None = None,
        default_workspace: str = "main",
        sink: MemorySinkPort | None = None,
    ) -> None:
        self.knowledge_service = knowledge_service
        self.jev_classifier = jev_classifier
        self.allowed_tenant = allowed_tenant.strip() if isinstance(allowed_tenant, str) and allowed_tenant.strip() else None
        self.allowed_workspaces = [w.strip() for w in (allowed_workspaces or ["main", "family", "personal", "ops"]) if w.strip()]
        self.default_workspace = default_workspace
        self.sink = sink

    def _authorize(self, principal: Principal, requested_ws: str | None, scoped_workspaces: list[str] | None) -> list[str]:
        if self.allowed_tenant is not None and principal.tenant_id != self.allowed_tenant:
            raise PermissionError("Memory write access denied for this tenant")
        effective_allowed = list(self.allowed_workspaces)
        if scoped_workspaces is not None:
            effective_allowed = [w for w in effective_allowed if w in scoped_workspaces]
            if not effective_allowed:
                raise PermissionError("Token is not authorized for any memory write workspace")
        if requested_ws and requested_ws != "auto" and requested_ws not in effective_allowed:
            raise PermissionError(f"Workspace '{requested_ws}' is not authorized for memory write")
        return effective_allowed

    def save_memory(
        self,
        principal: Principal,
        params: SaveMemoryInput,
        *,
        scoped_workspaces: list[str] | None = None,
    ) -> dict[str, Any]:
        # 1. Fail-Closed 비밀값 차단 (title·content·tags·memory_key·source_agent 전 필드 선차단)
        fields_to_scan = [
            params.title,
            params.content,
            params.memory_key or "",
            params.source_agent,
            *params.tags,
        ]
        if any(_contains_secret(f) for f in fields_to_scan if f):
            raise ValueError("Refused to store memory: suspected secret/credential pattern detected")

        effective_allowed = self._authorize(principal, params.workspace_id, scoped_workspaces)
        eff_date = date.fromisoformat(params.effective_date) if params.effective_date else date.today()

        # 2. Jev 자동 분류 (workspace/memory_type 자동 판별 + 민감도 가드)
        jev_cls: PersonalDocumentClassification | None = None
        if self.jev_classifier is not None:
            try:
                jev_cls = self.jev_classifier.classify_personal_document(
                    params.title,
                    params.content,
                    source_hint=params.memory_key or params.source_agent,
                    allowed_workspaces=effective_allowed,
                    default_workspace=self.default_workspace if self.default_workspace in effective_allowed else effective_allowed[0],
                )
            except Exception:
                logger.warning("Jev personal document classification failed; using safe defaults")

        if jev_cls is not None and jev_cls.requires_abstraction and not params.allow_work_meta_abstraction:
            raise ValueError(
                "Refused to store memory: suspected employer-confidential content. "
                "Abstract to work-meta level and pass allow_work_meta_abstraction=true if appropriate."
            )

        if params.memory_type == "auto" and jev_cls is not None and jev_cls.memory_type == PersonalMemoryType.RAW_SKIP:
            return {
                "saved": False,
                "skipped_reason": "low_signal_raw_skip",
                "classification": jev_cls.model_dump(mode="json"),
            }

        # memory_key가 지정된 append/upsert에서 workspace/memory_type이 auto이면
        # 기존 활성 문서를 우선 찾아 고정해 Jev 분류 변동으로 중복 문서가 갈라지지 않도록 한다.
        pinned_ws: str | None = None
        pinned_type: str | None = None
        if (
            params.memory_key
            and params.mode in ("upsert", "append")
            and (params.workspace_id == "auto" or params.memory_type == "auto")
        ):
            pinned = self._find_existing_by_memory_key(
                tenant_id=principal.tenant_id,
                owner_id=principal.user_id,
                memory_key=params.memory_key,
                search_workspaces=(
                    effective_allowed if params.workspace_id == "auto" else [params.workspace_id]
                ),
            )
            if pinned is not None:
                pinned_ws, pinned_type = pinned

        if params.workspace_id != "auto":
            target_ws = params.workspace_id
        elif pinned_ws is not None and pinned_ws in effective_allowed:
            target_ws = pinned_ws
        elif jev_cls is not None and jev_cls.workspace in effective_allowed:
            target_ws = jev_cls.workspace
        else:
            target_ws = self.default_workspace if self.default_workspace in effective_allowed else effective_allowed[0]

        if params.memory_type != "auto":
            resolved_type = params.memory_type
        elif pinned_type is not None:
            resolved_type = pinned_type
        elif jev_cls is not None and jev_cls.memory_type != PersonalMemoryType.RAW_SKIP:
            resolved_type = jev_cls.memory_type.value
        else:
            resolved_type = "event_log"

        base_tags: list[str] = []
        seen_tags: set[str] = set()
        for raw_tag in [*params.tags, resolved_type, target_ws, *(jev_cls.suggested_tags if jev_cls else [])]:
            t = raw_tag.strip().lower()
            if t and t not in seen_tags:
                seen_tags.add(t)
                base_tags.append(t)
        if params.source_agent.strip():
            agent_tag = f"agent:{params.source_agent.strip().lower()}"
            if agent_tag not in seen_tags:
                seen_tags.add(agent_tag)
                base_tags.append(agent_tag)

        canonical = _canonical_path(resolved_type, eff_date, params.title, params.memory_key, params.mode)
        sync_aliases = {canonical}
        if canonical.startswith("mcp/"):
            sync_aliases.add(f"mcp/{target_ws}/{canonical[len('mcp/'):]}")
        recovered_local_docs = [
            d
            for d in self.knowledge_service.list_documents(tenant_id=principal.tenant_id, workspace_id=target_ws)
            if d.source_type == "local_sync"
            and d.status == DocumentStatus.ACTIVE
            and d.source_filename in sync_aliases
        ]
        dr_fallback_raw: str | None = None
        dr_fallback_tags: list[str] = []
        if params.mode == "append" and recovered_local_docs:
            dr_doc = recovered_local_docs[0]
            dr_fallback_raw = (
                dr_doc.raw_content
                if isinstance(dr_doc.raw_content, str) and dr_doc.raw_content.strip()
                else self._reconstruct_existing_body(dr_doc.id)
            )
            dr_fallback_tags = list(dr_doc.tags)

        # 3. 원자적 읽기 → 본문 결합 → 청킹/임베딩 → 저장 → 이전 버전 아카이브 (동시 append 유실 차단)
        final_body_holder: list[str] = []
        final_tags_holder: list[str] = []

        def _build_doc_and_chunks(
            prev_raw: str | None,
            prev_tags: list[str],
        ) -> tuple[DocumentRecord, list[ChunkRecord]]:
            effective_prev_raw = prev_raw
            effective_prev_tags = list(prev_tags)
            if params.mode == "append" and not (isinstance(effective_prev_raw, str) and effective_prev_raw.strip()):
                if isinstance(dr_fallback_raw, str) and dr_fallback_raw.strip():
                    effective_prev_raw = dr_fallback_raw
                    if not effective_prev_tags and dr_fallback_tags:
                        effective_prev_tags = list(dr_fallback_tags)
            body = params.content.strip()
            if params.mode == "append":
                agent_suffix = f" ({params.source_agent.strip()})" if params.source_agent.strip() else ""
                entry = f"## {eff_date.isoformat()}{agent_suffix}\n{body}"
                if isinstance(effective_prev_raw, str) and effective_prev_raw.strip():
                    body = f"{effective_prev_raw.strip()}\n\n{entry}"
                else:
                    body = entry
            merged_tags = list(base_tags)
            if params.mode == "append" and effective_prev_tags:
                seen = set(merged_tags)
                for pt in effective_prev_tags:
                    norm = pt.strip().lower()
                    if norm and norm not in seen and len(merged_tags) < 40:
                        seen.add(norm)
                        merged_tags.append(norm)
            final_body_holder.clear()
            final_body_holder.append(body)
            final_tags_holder.clear()
            final_tags_holder.extend(merged_tags)
            content_sha = "mcp-sha256:" + hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]
            doc = DocumentRecord(
                tenant_id=principal.tenant_id,
                workspace_id=target_ws,
                title=params.title.strip(),
                tier=KnowledgeTier.PERSONAL,
                owner_id=principal.user_id,
                allowed_roles=list(principal.roles),
                scope_labels={},
                tags=merged_tags,
                status=DocumentStatus.ACTIVE,
                doc_version=eff_date.isoformat(),
                effective_date=eff_date,
                source_type="mcp_memory",
                source_filename=canonical,
                raw_content=body,
                verified_commit_sha=content_sha,
                latest_code_sha=content_sha,
            )
            chunks = self.knowledge_service.connector.parse_and_chunk(doc, body, self.knowledge_service.embedder)
            return doc, chunks

        atomic_fn = getattr(self.knowledge_service.repo, "atomic_upsert_memory", None)
        if callable(atomic_fn):
            saved_doc, chunk_count, archived_previous = atomic_fn(
                tenant_id=principal.tenant_id,
                workspace_id=target_ws,
                owner_id=principal.user_id,
                source_filename=canonical,
                archive_previous=(params.mode in ("upsert", "append")),
                builder=_build_doc_and_chunks,
            )
            final_body = final_body_holder[0]
            merged_tags = list(final_tags_holder)
        else:
            existing_docs = [
                d
                for d in self.knowledge_service.list_documents(tenant_id=principal.tenant_id, workspace_id=target_ws)
                if d.source_type == "mcp_memory"
                and d.source_filename == canonical
                and d.status == DocumentStatus.ACTIVE
                and d.owner_id == principal.user_id
            ]
            prev_raw = existing_docs[0].raw_content if existing_docs else None
            prev_tags = list(existing_docs[0].tags) if existing_docs else []
            if params.mode == "append" and existing_docs and not (isinstance(prev_raw, str) and prev_raw.strip()):
                prev_raw = self._reconstruct_existing_body(existing_docs[0].id)
            doc_obj, chunks_obj = _build_doc_and_chunks(prev_raw, prev_tags)
            saved_doc = self.knowledge_service.repo.save_document(doc_obj, chunks_obj)
            chunk_count = len(chunks_obj)
            final_body = final_body_holder[0]
            merged_tags = list(final_tags_holder)
            archived_previous = 0
            if params.mode in ("upsert", "append"):
                for old_doc in existing_docs:
                    self.knowledge_service.patch_document(
                        old_doc.id,
                        DocumentPatchRequest(status=DocumentStatus.ARCHIVED),
                    )
                    archived_previous += 1

        # 4. 재해 복구(local_sync)로 색인된 동일 경로 문서가 남아있다면 즉시 아카이브해 중복 청크 방지
        # (append 모드에서는 위에서 dr_fallback_raw로 기존 본문을 무손실 병합한 뒤 아카이브)
        if params.mode in ("upsert", "append"):
            for existing_doc in recovered_local_docs:
                if existing_doc.id != saved_doc.id:
                    self.knowledge_service.patch_document(
                        existing_doc.id,
                        DocumentPatchRequest(status=DocumentStatus.ARCHIVED),
                    )
                    archived_previous += 1

        # 5. 선택적 GitHub SSoT write-through (실패해도 RAG 저장은 보존)
        github_url: str | None = None
        github_synced = False
        if self.sink is not None:
            rendered = _render_markdown(
                title=params.title.strip(),
                workspace_id=target_ws,
                memory_type=resolved_type,
                eff_date=eff_date,
                tags=merged_tags,
                source_agent=params.source_agent.strip(),
                body=final_body,
            )
            try:
                github_url = self.sink.write_markdown(
                    workspace_id=target_ws,
                    rel_path=canonical,
                    markdown_text=rendered,
                    commit_message=f"memory({resolved_type}): {params.title.strip()}",
                )
                github_synced = github_url is not None
            except Exception:
                logger.warning("GitHub memory sink failed for %s; RAG document retained", canonical)

        return {
            "saved": True,
            "document_id": str(saved_doc.id),
            "workspace_id": target_ws,
            "memory_type": resolved_type,
            "mode": params.mode,
            "source_filename": canonical,
            "effective_date": eff_date.isoformat(),
            "tags": merged_tags,
            "chunk_count": chunk_count,
            "archived_previous": archived_previous,
            "github_synced": github_synced,
            "github_url": github_url,
            "classification": jev_cls.model_dump(mode="json") if jev_cls is not None else None,
        }

    def _find_existing_by_memory_key(
        self,
        *,
        tenant_id: str,
        owner_id: str,
        memory_key: str,
        search_workspaces: list[str],
    ) -> tuple[str, str | None] | None:
        cleaned = memory_key.strip().lower().lstrip("/")
        if ".." in cleaned.split("/") or not _SAFE_KEY_RE.match(cleaned):
            raise ValueError("Invalid memory_key format")
        stem = cleaned[:-3] if cleaned.endswith(".md") else cleaned
        valid_types = ("ssot", "event_log", "career_note", "research")
        if "/" in stem:
            candidate_filenames = {f"mcp/{stem}.md": None}
        else:
            candidate_filenames = {f"mcp/{mt}/{stem}.md": mt for mt in valid_types}

        matches: list[tuple[Any, str, str | None]] = []
        for ws in search_workspaces:
            ws_candidates: dict[str, str | None] = dict(candidate_filenames)
            for fname, mt in candidate_filenames.items():
                if fname.startswith("mcp/"):
                    ws_candidates[f"mcp/{ws}/{fname[len('mcp/'):]}"] = mt
            for d in self.knowledge_service.list_documents(tenant_id=tenant_id, workspace_id=ws):
                if d.status != DocumentStatus.ACTIVE or d.source_filename not in ws_candidates:
                    continue
                if (d.source_type == "mcp_memory" and d.owner_id == owner_id) or d.source_type == "local_sync":
                    matches.append((d.updated_at, ws, ws_candidates[d.source_filename]))
        if not matches:
            return None
        matches.sort(key=lambda item: item[0], reverse=True)
        _, ws, mem_type = matches[0]
        return ws, mem_type

    def _reconstruct_existing_body(self, doc_id: Any) -> str:
        """InMemory/Postgres 저장소에서 이전 mcp_memory 문서 본문을 복원한다."""
        repo = self.knowledge_service.repo
        # InMemory repo direct lookup
        chunks_map = getattr(repo, "_chunks", None)
        if isinstance(chunks_map, dict):
            chunks = sorted(
                (ch for ch in chunks_map.values() if ch.document_id == doc_id),
                key=lambda ch: ch.chunk_index,
            )
            return "\n\n".join(ch.raw_text for ch in chunks if ch.raw_text).strip()

        # Postgres repo lookup
        connect_fn = getattr(repo, "_connect", None)
        if callable(connect_fn):
            try:
                with connect_fn() as conn, conn.cursor() as cur:
                    cur.execute("SELECT set_config('app.admin_sync', 'on', true)")
                    cur.execute(
                        "SELECT raw_text FROM document_chunks WHERE document_id = %s ORDER BY chunk_index ASC",
                        (doc_id,),
                    )
                    rows = cur.fetchall()
                return "\n\n".join(str(r["raw_text"]) for r in rows if r.get("raw_text")).strip()
            except Exception:
                logger.warning("Could not load prior body for append on doc %s", doc_id)
        return ""
