from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
from dataclasses import dataclass
from datetime import date, datetime, timezone
from typing import Any, Literal, Protocol
from uuid import UUID, uuid4

import httpx
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from knowgate.domain.models import (
    GITHUB_PENDING_PREFIX,
    ChunkRecord,
    DocumentCreateRequest,
    DocumentPatchRequest,
    DocumentRecord,
    DocumentStatus,
    KnowledgeTier,
    Principal,
)
from knowgate.domain.secret_text import contains_secret as _contains_secret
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
_FRONTMATTER_RE = re.compile(r"\A---[ \t]*\n.*?^---[ \t]*(?:\n|\Z)", re.DOTALL | re.MULTILINE)
_MEMORY_TYPES = ("ssot", "event_log", "career_note", "research")

# GitHub에 아직 올리지 못한 mcp_memory 문서는 latest_code_sha에 이 표시를 둔다(올리면 본문 해시로 돌아간다).
# 형식: github-pending:<classifier|->:<GitHub에 남아 있을 수 있는 저장본의 본문 해시, 쉼표 구분>


@dataclass(frozen=True)
class RemoteMemoryFile:
    """GitHub에 있는 파일의 현재 상태. 파일이 없으면 text와 sha가 None이다."""

    text: str | None
    sha: str | None
    url: str


class GitHubFileChanged(RuntimeError):
    """확인한 뒤 쓰기 전에 GitHub의 파일이나 브랜치가 바뀌어 쓰기가 거절됨."""


class _MemoryConflict(Exception):
    def __init__(self, remote: RemoteMemoryFile) -> None:
        super().__init__("GitHub body differs from the last saved version")
        self.remote = remote


def _normalize_body(text: str) -> str:
    """줄바꿈 종류, BOM, 앞뒤 공백 차이를 없앤다."""
    return text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n").strip()


def _body_hash(body: str) -> str:
    return hashlib.sha256(_normalize_body(body).encode("utf-8")).hexdigest()[:16]


def _remote_body(text: str) -> str:
    return _FRONTMATTER_RE.sub("", _normalize_body(text), count=1).strip()


def _pending_marker(known: set[str], *, held_by_classifier: bool) -> str:
    return f"{GITHUB_PENDING_PREFIX}{'classifier' if held_by_classifier else '-'}:{','.join(sorted(known))}"


def _parse_pending(marker: str | None) -> tuple[bool, set[str]] | None:
    if not marker or not marker.startswith(GITHUB_PENDING_PREFIX):
        return None
    holder, _, hashes = marker[len(GITHUB_PENDING_PREFIX):].partition(":")
    return holder == "classifier", {h for h in hashes.split(",") if h}


def _content_sha(body: str) -> str:
    return "mcp-sha256:" + hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]


class MemorySinkPort(Protocol):
    """선택적 원격 저장 싱크(예: GitHub Contents API write-through)."""

    def read_markdown(self, *, workspace_id: str, rel_path: str) -> RemoteMemoryFile | None:
        """현재 원격 파일. 이 워크스페이스에 연결된 저장소가 없으면 None."""
        ...

    def write_markdown(
        self,
        *,
        workspace_id: str,
        rel_path: str,
        markdown_text: str,
        commit_message: str,
        expected_sha: str | None = None,
    ) -> str | None:
        """expected_sha 상태일 때만 쓴다(None은 파일이 없을 때). 달라졌으면 GitHubFileChanged."""
        ...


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

    def _locate(self, workspace_id: str, rel_path: str) -> tuple[str, str] | None:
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
        return repo, clean_path

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def read_markdown(self, *, workspace_id: str, rel_path: str) -> RemoteMemoryFile | None:
        located = self._locate(workspace_id, rel_path)
        if located is None:
            return None
        repo, clean_path = located
        web_url = f"https://github.com/{repo}/blob/{self.branch}/{clean_path}"
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.get(
                f"{self.api_base}/repos/{repo}/contents/{clean_path}",
                headers=self._headers(),
                params={"ref": self.branch},
            )
        if resp.status_code == 404:
            return RemoteMemoryFile(text=None, sha=None, url=web_url)
        resp.raise_for_status()
        data = resp.json()
        # 1MB를 넘는 파일은 본문 없이 encoding="none"으로 온다. 비교할 수 없으므로 조회 실패로 다룬다.
        if not isinstance(data, dict) or data.get("encoding") != "base64" or not isinstance(data.get("sha"), str):
            raise ValueError("Unexpected GitHub contents response")
        text = base64.b64decode(data.get("content") or "").decode("utf-8", errors="replace")
        return RemoteMemoryFile(text=text, sha=data["sha"], url=web_url)

    def write_markdown(
        self,
        *,
        workspace_id: str,
        rel_path: str,
        markdown_text: str,
        commit_message: str,
        expected_sha: str | None = None,
    ) -> str | None:
        located = self._locate(workspace_id, rel_path)
        if located is None:
            return None
        repo, clean_path = located
        payload: dict[str, Any] = {
            "message": commit_message[:120],
            "content": base64.b64encode(markdown_text.encode("utf-8")).decode("ascii"),
            "branch": self.branch,
        }
        if expected_sha is not None:
            payload["sha"] = expected_sha
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.put(
                f"{self.api_base}/repos/{repo}/contents/{clean_path}", headers=self._headers(), json=payload
            )
        # 409: sha나 브랜치가 그 사이 바뀜, 422: 없던 파일이 생겨 sha가 필요해짐
        if resp.status_code in (409, 422):
            raise GitHubFileChanged(f"GitHub refused the write (HTTP {resp.status_code})")
        resp.raise_for_status()
        data = resp.json()
        html_url = (data.get("content") or {}).get("html_url") if isinstance(data, dict) else None
        return str(html_url) if html_url else f"https://github.com/{repo}/blob/{self.branch}/{clean_path}"


class GitHubSinkSettings(Protocol):
    """The settings build_github_sink reads. knowgate.config.Settings has them."""

    knowgate_memory_github_token: SecretStr
    knowgate_memory_github_repos: str
    knowgate_memory_github_branch: str
    knowgate_memory_github_timeout: float


def build_github_sink(cfg: GitHubSinkSettings) -> GitHubContentsMemorySink | None:
    """설정된 GitHub 싱크. 토큰이나 저장소 매핑이 없으면 None."""
    token = cfg.knowgate_memory_github_token.get_secret_value().strip()
    if not token:
        return None
    try:
        repos = json.loads((cfg.knowgate_memory_github_repos or "").strip() or "{}")
    except json.JSONDecodeError as exc:
        raise RuntimeError("KNOWGATE_MEMORY_GITHUB_REPOS must be a valid JSON object") from exc
    if not isinstance(repos, dict):
        raise RuntimeError("KNOWGATE_MEMORY_GITHUB_REPOS must be a JSON object mapping workspace_id to owner/repo")
    if not repos:
        return None
    return GitHubContentsMemorySink(
        token=token,
        workspace_repos={str(k): str(v) for k, v in repos.items()},
        branch=cfg.knowgate_memory_github_branch,
        timeout=cfg.knowgate_memory_github_timeout,
    )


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
    accept_github_sha: str | None = Field(
        default=None,
        max_length=64,
        description=(
            "Only after a github_changed conflict: the github_sha from that response, once its edits were reviewed. "
            "Treats that GitHub body as the last saved version (append keeps it, upsert replaces it)"
        ),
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
        f'title: "{" ".join(title.split()).replace(chr(34), chr(39))}"\n'
        f"workspace: {workspace_id}\n"
        f"type: {memory_type}\n"
        f"updated: {eff_date.isoformat()}\n"
        f"tags: [{tags_yaml}]{agent_line}\n"
        "---\n\n"
        f"{body.strip()}\n"
    )


_RETRY_STEP = (
    "Saved in the database, but not committed to GitHub. Tell the owner: `knowgate memory-publish` lists deferred "
    "notes, and adding --apply commits them."
)
_DEFERRED_NEXT_STEPS = {
    "github_check_failed": _RETRY_STEP,
    "github_write_failed": _RETRY_STEP,
    "classifier_failed": (
        "Saved in the database, but not committed to GitHub because the classifier gave no verdict. Tell the owner: "
        "`knowgate memory-publish --id <document_id>` prints the note, and adding --apply commits it after review."
    ),
    "github_changed": (
        "Saved in the database, but the GitHub file changed during this save, so it was left as it is. If a newer save "
        "changed it, nothing is needed. Otherwise the next save_memory for this note explains how to resolve it."
    ),
}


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
        # 분류기를 쓰는데 판정을 받지 못했으면 GitHub 커밋을 미룬다(API 키가 없으면 분류기를 쓰지 않는 것이다)
        classifier_failed = self.jev_classifier is not None and (
            jev_cls is None or (jev_cls.source.startswith("fallback:") and jev_cls.source != "fallback:no_api_key")
        )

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

        # DB에 쓰기 전에 GitHub의 현재 본문을 읽는다. 조회에 실패하면 DB에는 저장하고 커밋은 미룬다.
        remote: RemoteMemoryFile | None = None
        github_enabled = False
        github_check_failed = False
        if self.sink is not None:
            try:
                remote = self.sink.read_markdown(workspace_id=target_ws, rel_path=canonical)
                github_enabled = remote is not None
            except Exception as exc:
                logger.warning("GitHub check failed for %s (%s); commit deferred", canonical, type(exc).__name__)
                github_enabled = github_check_failed = True
        known_hashes: set[str] = set()
        held_by_classifier = classifier_failed

        # 3. 원자적 읽기 → 본문 결합 → 청킹/임베딩 → 저장 → 이전 버전 아카이브 (동시 append 유실 차단)
        final_body_holder: list[str] = []
        final_tags_holder: list[str] = []

        def _build_doc_and_chunks(
            prev_raw: str | None,
            prev_tags: list[str],
            prev_sync: str | None,
        ) -> tuple[DocumentRecord, list[ChunkRecord]]:
            nonlocal remote, held_by_classifier
            pending = _parse_pending(prev_sync)
            accepted_body: str | None = None
            if github_enabled:
                last_saved = prev_raw or (recovered_local_docs[0].raw_content if recovered_local_docs else None)
                if last_saved:
                    known_hashes.add(_body_hash(last_saved))
                if pending is not None:
                    known_hashes.update(pending[1])
                acceptable = set(known_hashes)
                if params.mode != "append":
                    acceptable.add(_body_hash(params.content))

                def _differs(file: RemoteMemoryFile | None) -> bool:
                    return (
                        file is not None
                        and file.text is not None
                        and _body_hash(_remote_body(file.text)) not in acceptable
                    )

                if _differs(remote):
                    # 잠금을 기다리는 동안 다른 저장이 커밋했을 수 있어 잠금 안에서 한 번 더 읽는다
                    try:
                        remote = self.sink.read_markdown(workspace_id=target_ws, rel_path=canonical) or remote
                    except Exception:
                        logger.warning("GitHub re-check failed for %s", canonical)
                if _differs(remote):
                    if not params.accept_github_sha or params.accept_github_sha.strip() != remote.sha:
                        raise _MemoryConflict(remote)
                    accepted_body = _remote_body(remote.text)
                    known_hashes.add(_body_hash(accepted_body))
            if params.mode == "append" and accepted_body is None and pending is not None and pending[0]:
                held_by_classifier = True  # 판정받지 못한 앞 내용이 이어 쓴 글에 그대로 들어 있다

            effective_prev_raw = prev_raw
            if params.mode == "append" and accepted_body is not None:
                if _contains_secret(accepted_body):
                    raise ValueError("Refused to store memory: suspected secret/credential pattern in the GitHub body")
                effective_prev_raw = accepted_body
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
            content_sha = _content_sha(body)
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
                latest_code_sha=(
                    _pending_marker(known_hashes, held_by_classifier=held_by_classifier)
                    if github_enabled
                    else content_sha
                ),
            )
            chunks = self.knowledge_service.connector.parse_and_chunk(doc, body, self.knowledge_service.embedder)
            return doc, chunks

        def _conflict_response(conflict: _MemoryConflict) -> dict[str, Any]:
            next_step = (
                "Nothing was saved. The file on GitHub differs from the last saved version: it was edited elsewhere, "
                "or an earlier save never reached GitHub. Tell the owner and review the file "
                "at github_url. Then call save_memory again with the same arguments plus retry_with: mode='append' keeps "
                "the GitHub body and adds the new entry; mode='upsert' replaces it, so merge the edits to keep into "
                "content first. In both modes, also include anything still needed from the last saved version that is "
                "missing on GitHub."
            )
            return {
                "saved": False,
                "conflict": "github_changed",
                "workspace_id": target_ws,
                "memory_type": resolved_type,
                "mode": params.mode,
                "source_filename": canonical,
                "github_synced": False,
                "github_url": conflict.remote.url,
                "github_sha": conflict.remote.sha,
                "retry_with": {
                    "workspace_id": target_ws,
                    "memory_type": resolved_type,
                    "effective_date": eff_date.isoformat(),
                    "accept_github_sha": conflict.remote.sha,
                },
                "next_step": next_step,
            }

        replaced_ids: list[UUID] = []
        atomic_fn = getattr(self.knowledge_service.repo, "atomic_upsert_memory", None)
        if callable(atomic_fn):
            try:
                saved_doc, chunk_count, archived_previous = atomic_fn(
                    tenant_id=principal.tenant_id,
                    workspace_id=target_ws,
                    owner_id=principal.user_id,
                    source_filename=canonical,
                    archive_previous=(params.mode in ("upsert", "append")),
                    builder=_build_doc_and_chunks,
                    archived_doc_ids=replaced_ids,
                )
            except _MemoryConflict as conflict:
                return _conflict_response(conflict)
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
            prev_sync = existing_docs[0].latest_code_sha if existing_docs else None
            try:
                doc_obj, chunks_obj = _build_doc_and_chunks(prev_raw, prev_tags, prev_sync)
            except _MemoryConflict as conflict:
                return _conflict_response(conflict)
            saved_doc = self.knowledge_service.repo.save_document(doc_obj, chunks_obj)
            chunk_count = len(chunks_obj)
            final_body = final_body_holder[0]
            merged_tags = list(final_tags_holder)
            archived_previous = 0
            if params.mode in ("upsert", "append"):
                for old_doc in existing_docs:
                    self.knowledge_service.repo.patch_document(
                        old_doc.id,
                        DocumentPatchRequest(status=DocumentStatus.ARCHIVED),
                    )
                    replaced_ids.append(old_doc.id)
                    archived_previous += 1

        # 저장소에 직접 썼으므로 원장도 여기서 맞춘다
        self.knowledge_service.write_ledger(saved_doc.id, lambda ledger: ledger.record_saved(saved_doc))
        for replaced_id in replaced_ids:
            self.knowledge_service.sync_ledger(replaced_id, retire_reason="replaced")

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
        deferred_reason: str | None = None
        if github_enabled:
            if held_by_classifier:
                deferred_reason = "classifier_failed"
            elif github_check_failed:
                deferred_reason = "github_check_failed"
            else:
                github_url, deferred_reason = self._publish(
                    saved_doc,
                    remote,
                    known_hashes,
                    memory_type=resolved_type,
                    source_agent=params.source_agent.strip(),
                )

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
            "github_synced": github_url is not None,
            "github_url": github_url,
            "github_deferred": (
                {"reason": deferred_reason, "next_step": _DEFERRED_NEXT_STEPS[deferred_reason]} if deferred_reason is not None else None
            ),
            "classification": jev_cls.model_dump(mode="json") if jev_cls is not None else None,
        }

    def _publish(
        self,
        doc: DocumentRecord,
        remote: RemoteMemoryFile,
        known_hashes: set[str],
        *,
        memory_type: str,
        source_agent: str,
    ) -> tuple[str | None, str | None]:
        """확인한 GitHub 상태 위에만 커밋한다. (URL, None) 또는 (None, 미룬 사유)."""
        body = doc.raw_content or ""
        rendered = _render_markdown(
            title=doc.title,
            workspace_id=doc.workspace_id,
            memory_type=memory_type,
            eff_date=doc.effective_date or doc.created_at.date(),
            tags=doc.tags,
            source_agent=source_agent,
            body=body,
        )
        url: str | None = None
        try:
            for _ in range(3):
                try:
                    url = self.sink.write_markdown(
                        workspace_id=doc.workspace_id,
                        rel_path=doc.source_filename,
                        markdown_text=rendered,
                        commit_message=f"memory({memory_type}): {doc.title}",
                        expected_sha=remote.sha,
                    )
                    break
                except GitHubFileChanged:
                    # 다른 커밋과 겹쳤다. 파일이 아는 저장본 그대로일 때만 새 sha로 다시 시도한다.
                    remote = self.sink.read_markdown(workspace_id=doc.workspace_id, rel_path=doc.source_filename)
                    if remote.text is not None and _body_hash(_remote_body(remote.text)) not in {
                        *known_hashes, _body_hash(body)
                    }:
                        return None, "github_changed"
        except Exception as exc:
            logger.warning(
                "GitHub memory sink failed for %s (%s); RAG document retained", doc.source_filename, type(exc).__name__
            )
        if url is None:
            return None, "github_write_failed"
        try:
            self.knowledge_service.repo.verify_document(doc.id, _content_sha(body))
        except Exception:
            # 표시가 남아도 GitHub 본문이 이 저장본과 같아 다음 저장이나 memory-publish가 정리한다
            logger.warning("Could not clear the GitHub pending mark for %s", doc.source_filename)
        return url, None

    def publish_deferred(
        self,
        tenant_id: str,
        *,
        document_ids: set[UUID] | None = None,
        apply: bool = False,
    ) -> list[dict[str, Any]]:
        """GitHub에 올리지 못한 활성 글을 확인하고, apply일 때만 커밋한다.

        분류기 판정을 받지 못한 글은 소유자가 읽고 document_ids로 지정해야 커밋한다.
        """
        if self.sink is None:
            raise RuntimeError("GitHub memory sink is not configured")
        results: list[dict[str, Any]] = []
        for ws in self.allowed_workspaces:
            for doc in self.knowledge_service.list_documents(tenant_id=tenant_id, workspace_id=ws):
                pending = _parse_pending(doc.latest_code_sha)
                if (
                    pending is None
                    or doc.source_type != "mcp_memory"
                    or doc.status != DocumentStatus.ACTIVE
                    or (document_ids is not None and doc.id not in document_ids)
                ):
                    continue
                held, known = pending
                url: str | None = None
                try:
                    remote = self.sink.read_markdown(workspace_id=ws, rel_path=doc.source_filename)
                except Exception:
                    result = "github_check_failed"
                else:
                    if remote is None:
                        result = "no_repository"
                    elif remote.text is not None and _body_hash(_remote_body(remote.text)) not in {
                        *known, _body_hash(doc.raw_content or "")
                    }:
                        result, url = "github_changed", remote.url
                    elif held and document_ids is None:
                        result = "needs_review"
                    elif not apply:
                        result = "ready"
                    else:
                        parts = doc.source_filename.split("/")
                        memory_type = next((t for t in [*parts[1:-1], *doc.tags] if t in _MEMORY_TYPES), "event_log")
                        agent = next((t[len("agent:"):] for t in doc.tags if t.startswith("agent:")), "")
                        url, reason = self._publish(doc, remote, known, memory_type=memory_type, source_agent=agent)
                        result = reason or "published"
                results.append(
                    {
                        "document_id": str(doc.id),
                        "workspace_id": ws,
                        "source_filename": doc.source_filename,
                        "title": doc.title,
                        "held_by_classifier": held,
                        "result": result,
                        "github_url": url,
                        "content": doc.raw_content if document_ids is not None else None,
                    }
                )
        return results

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
        if "/" in stem:
            candidate_filenames = {f"mcp/{stem}.md": None}
        else:
            candidate_filenames = {f"mcp/{mt}/{stem}.md": mt for mt in _MEMORY_TYPES}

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
