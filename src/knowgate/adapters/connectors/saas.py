from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from html.parser import HTMLParser
from typing import Any, Protocol
from urllib.parse import urlsplit

import httpx

from knowgate.adapters.connectors.pdf_parser import extract_pdf_to_markdown, format_markdown_table
# The guard lives in adapters.egress. The old private names stay here as the same objects.
from knowgate.adapters.egress import (  # noqa: F401
    FORBIDDEN_HOST_SUFFIXES as _FORBIDDEN_HOST_SUFFIXES,
    assert_public_dns as _assert_public_dns,
    build_pinned_transport as _build_pinned_transport,
    is_forbidden_ip as _is_forbidden_ip,
    open_safe_http_client as _open_safe_http_client,
    resolve_public_ips as _resolve_public_ips,
    validate_https_base_url as _validate_https_base_url,
)
from knowgate.domain.models import (
    DocumentCreateRequest,
    DocumentPatchRequest,
    DocumentStatus,
    KnowledgeTier,
)
from knowgate.services.knowledge_service import KnowledgeService

_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_MAX_PAGES_DEFAULT = 100


@dataclass(frozen=True)
class ExternalDocument:
    """외부 SaaS(Notion·Confluence·Google Drive·Slack)에서 수집한 정규화 문서."""

    external_id: str
    title: str
    markdown: str
    source_type: str
    source_filename: str
    revision_id: str = ""
    tier: KnowledgeTier = KnowledgeTier.GROUP
    owner_id: str = "system"
    allowed_roles: list[str] = field(default_factory=list)
    scope_labels: dict[str, str] = field(default_factory=dict)
    tags: list[str] = field(default_factory=list)
    effective_date: date | None = None
    valid_until: date | None = None
    linked_repo: str | None = None
    linked_paths: list[str] = field(default_factory=list)


class ExternalSourceConnector(Protocol):
    @property
    def source_type(self) -> str: ...

    @property
    def source_name(self) -> str: ...

    def fetch_documents(self) -> list[ExternalDocument]: ...


@dataclass
class ExternalSyncReport:
    source_type: str
    source_name: str
    tenant_id: str
    workspace_id: str
    dry_run: bool = False
    created: int = 0
    updated: int = 0
    unchanged: int = 0
    archived: int = 0
    skipped: int = 0
    prune_skipped_truncated: bool = False
    document_ids: list[str] = field(default_factory=list)


def _compute_ext_sha(doc: ExternalDocument, embedding_model: str) -> str:
    payload = "|".join(
        [
            embedding_model,
            doc.title,
            doc.tier.value,
            doc.owner_id,
            ",".join(sorted(doc.allowed_roles)),
            ",".join(f"{k}={v}" for k, v in sorted(doc.scope_labels.items())),
            ",".join(sorted(doc.tags)),
            doc.effective_date.isoformat() if doc.effective_date else "",
            doc.valid_until.isoformat() if doc.valid_until else "",
            doc.revision_id,
            doc.markdown,
        ]
    )
    return "ext-sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]


def sync_external_source(
    knowledge_service: KnowledgeService,
    connector: ExternalSourceConnector,
    *,
    tenant_id: str = "default",
    workspace_id: str = "eng-ops",
    prune: bool = False,
    dry_run: bool = False,
) -> ExternalSyncReport:
    """외부 SaaS 커넥터에서 문서를 수집해 증분 색인(생성·갱신·변경없음·보관)한다."""
    source_type = connector.source_type
    source_key = connector.source_name
    embedding_model_id = str(getattr(getattr(knowledge_service, "embedder", None), "model_id", "") or "")

    existing_docs = [
        d
        for d in knowledge_service.list_documents(tenant_id=tenant_id, workspace_id=workspace_id)
        if d.source_type == source_type and d.linked_repo == source_key and d.status == DocumentStatus.ACTIVE
    ]
    existing_by_path: dict[str, list[Any]] = {}
    for d in existing_docs:
        existing_by_path.setdefault(d.source_filename, []).append(d)

    report = ExternalSyncReport(
        source_type=source_type,
        source_name=source_key,
        tenant_id=tenant_id,
        workspace_id=workspace_id,
        dry_run=dry_run,
    )
    seen_paths: set[str] = set()

    for ext in connector.fetch_documents():
        if not ext.markdown.strip() or _PEM_RE.search(ext.markdown):
            report.skipped += 1
            continue
        seen_paths.add(ext.source_filename)
        sha = _compute_ext_sha(ext, embedding_model_id)
        prev = existing_by_path.get(ext.source_filename, [])
        if len(prev) == 1 and prev[0].verified_commit_sha == sha:
            report.unchanged += 1
            continue

        if not dry_run:
            req = DocumentCreateRequest(
                title=ext.title,
                content=ext.markdown,
                tier=ext.tier,
                owner_id=ext.owner_id,
                allowed_roles=list(ext.allowed_roles),
                scope_labels=dict(ext.scope_labels),
                tags=list(ext.tags),
                status=DocumentStatus.ACTIVE,
                doc_version=ext.revision_id or "v1",
                effective_date=ext.effective_date,
                valid_until=ext.valid_until,
                workspace_id=workspace_id,
                tenant_id=tenant_id,
                source_type=source_type,
                source_filename=ext.source_filename,
                linked_repo=ext.linked_repo or source_key,
                linked_paths=list(ext.linked_paths or [ext.source_filename]),
                verified_commit_sha=sha,
            )
            saved, _ = knowledge_service.ingest_document(req)
            report.document_ids.append(str(saved.id))
            for old_doc in prev:
                knowledge_service.patch_document(old_doc.id, DocumentPatchRequest(status=DocumentStatus.ARCHIVED))

        if prev:
            report.updated += 1
        else:
            report.created += 1

    if prune:
        if getattr(connector, "last_fetch_truncated", False):
            # 페이지/개수 상한으로 전체 목록을 다 읽지 못했을 때는 기존 문서를 잘못 보관(삭제)하지 않는다
            report.prune_skipped_truncated = True
        else:
            for path, prev_docs in sorted(existing_by_path.items()):
                if path in seen_paths:
                    continue
                for old_doc in prev_docs:
                    if not dry_run:
                        knowledge_service.patch_document(
                            old_doc.id,
                            DocumentPatchRequest(status=DocumentStatus.ARCHIVED),
                        )
                    report.archived += 1

    return report


# ---------------------------------------------------------------------------
# 1. Notion Connector
# ---------------------------------------------------------------------------


def _notion_rich_text(items: list[dict[str, Any]] | None) -> str:
    return "".join(str(x.get("plain_text") or "") for x in (items or []))


def _notion_page_title(page: dict[str, Any]) -> str:
    props = page.get("properties") or {}
    for prop in props.values():
        if isinstance(prop, dict) and prop.get("type") == "title":
            txt = _notion_rich_text(prop.get("title"))
            if txt.strip():
                return txt.strip()
    return f"Notion Page {str(page.get('id') or '')[:8]}"


class NotionConnector:
    """Notion REST API (v2022-06-28) 페이지·블록·표 수집 커넥터."""

    source_type = "notion"

    def __init__(
        self,
        *,
        api_token: str,
        source_name: str = "notion:workspace",
        tier: KnowledgeTier = KnowledgeTier.GROUP,
        allowed_roles: list[str] | None = None,
        scope_labels: dict[str, str] | None = None,
        base_url: str = "https://api.notion.com",
        max_pages: int = _MAX_PAGES_DEFAULT,
        timeout: float = 15.0,
        http_client: httpx.Client | None = None,
        allow_http_for_tests: bool = False,
    ) -> None:
        if not api_token.strip():
            raise ValueError("Notion api_token is required")
        self._token = api_token.strip()
        self.source_name = source_name
        self.tier = tier
        self.allowed_roles = list(allowed_roles or [])
        self.scope_labels = dict(scope_labels or {})
        self.base_url = _validate_https_base_url(base_url, allow_http_for_tests=allow_http_for_tests)
        self._allow_http_for_tests = allow_http_for_tests
        self.max_pages = max(1, max_pages)
        self.timeout = timeout
        self._http_client = http_client
        self.last_fetch_truncated = False

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._token}",
            "Notion-Version": "2022-06-28",
            "Content-Type": "application/json",
        }

    def _fetch_all_children(self, client: httpx.Client, block_id: str) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        cursor: str | None = None
        for _ in range(50):
            params: dict[str, Any] = {"page_size": 100}
            if cursor:
                params["start_cursor"] = cursor
            resp = client.get(
                f"{self.base_url}/v1/blocks/{block_id}/children",
                headers=self._headers(),
                params=params,
            )
            resp.raise_for_status()
            payload = resp.json() or {}
            batch = payload.get("results") or []
            results.extend(batch)
            if not payload.get("has_more") or not payload.get("next_cursor"):
                break
            cursor = str(payload["next_cursor"])
        return results

    def _render_blocks(self, client: httpx.Client, block_id: str, depth: int = 0) -> list[str]:
        if depth > 4:
            return []
        lines: list[str] = []
        results = self._fetch_all_children(client, block_id)
        for blk in results:
            btype = str(blk.get("type") or "")
            data = blk.get(btype) if isinstance(blk.get(btype), dict) else {}
            text = _notion_rich_text(data.get("rich_text"))
            if btype == "heading_1" and text:
                lines.append(f"# {text}")
            elif btype == "heading_2" and text:
                lines.append(f"## {text}")
            elif btype == "heading_3" and text:
                lines.append(f"### {text}")
            elif btype == "paragraph" and text:
                lines.append(text)
            elif btype == "bulleted_list_item" and text:
                lines.append(f"- {text}")
            elif btype == "numbered_list_item" and text:
                lines.append(f"1. {text}")
            elif btype in ("quote", "callout") and text:
                lines.append(f"> {text}")
            elif btype == "code" and text:
                lang = str(data.get("language") or "")
                lines.append(f"```{lang}\n{text}\n```")
            elif btype == "table" and blk.get("has_children"):
                row_blocks = self._fetch_all_children(client, str(blk["id"]))
                t_rows: list[list[object]] = []
                for row_blk in row_blocks:
                    cells = (row_blk.get("table_row") or {}).get("cells") or []
                    t_rows.append([_notion_rich_text(c) for c in cells])
                md_tbl = format_markdown_table(t_rows)
                if md_tbl:
                    lines.append(md_tbl)
            if blk.get("has_children") and btype != "table":
                lines.extend(self._render_blocks(client, str(blk["id"]), depth + 1))
        return lines

    def fetch_documents(self) -> list[ExternalDocument]:
        client, owned = _open_safe_http_client(
            self.base_url,
            timeout=self.timeout,
            http_client=self._http_client,
            allow_http_for_tests=self._allow_http_for_tests,
        )
        docs: list[ExternalDocument] = []
        self.last_fetch_truncated = False
        try:
            cursor: str | None = None
            while True:
                body: dict[str, Any] = {"filter": {"property": "object", "value": "page"}, "page_size": 50}
                if cursor:
                    body["start_cursor"] = cursor
                resp = client.post(f"{self.base_url}/v1/search", headers=self._headers(), json=body)
                resp.raise_for_status()
                payload = resp.json() or {}
                for page in payload.get("results") or []:
                    if page.get("archived"):
                        continue
                    if len(docs) >= self.max_pages:
                        self.last_fetch_truncated = True
                        break
                    pid = str(page.get("id") or "")
                    if not pid:
                        continue
                    title = _notion_page_title(page)
                    lines = self._render_blocks(client, pid)
                    md = "\n\n".join(lines).strip()
                    if not md:
                        continue
                    last_edited = str(page.get("last_edited_time") or "")
                    eff_date: date | None = None
                    if len(last_edited) >= 10:
                        try:
                            eff_date = date.fromisoformat(last_edited[:10])
                        except ValueError:
                            eff_date = None
                    docs.append(
                        ExternalDocument(
                            external_id=pid,
                            title=title,
                            markdown=md,
                            source_type=self.source_type,
                            source_filename=f"notion/{pid}.md",
                            revision_id=last_edited,
                            tier=self.tier,
                            allowed_roles=list(self.allowed_roles),
                            scope_labels=dict(self.scope_labels),
                            tags=["notion"],
                            effective_date=eff_date,
                        )
                    )
                if self.last_fetch_truncated:
                    break
                if not payload.get("has_more") or not payload.get("next_cursor"):
                    break
                if len(docs) >= self.max_pages:
                    self.last_fetch_truncated = True
                    break
                cursor = str(payload["next_cursor"])
        finally:
            if owned:
                client.close()
        return docs


# ---------------------------------------------------------------------------
# 2. Confluence Connector (HTML Storage -> Markdown + GFM Table)
# ---------------------------------------------------------------------------


class _StorageHtmlToMarkdown(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._out: list[str] = []
        self._skip_depth = 0
        self._in_table = False
        self._rows: list[list[str]] = []
        self._cur_row: list[str] | None = None
        self._cur_cell: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in ("script", "style"):
            self._skip_depth += 1
            return
        if self._skip_depth:
            return
        if t in ("h1", "h2", "h3", "h4"):
            self._out.append("\n\n" + "#" * int(t[1]) + " ")
        elif t in ("p", "div", "br"):
            self._out.append("\n")
        elif t == "li":
            self._out.append("\n- ")
        elif t == "pre":
            self._out.append("\n\n```\n")
        elif t == "table":
            self._in_table = True
            self._rows = []
        elif t == "tr" and self._in_table:
            self._cur_row = []
        elif t in ("td", "th") and self._cur_row is not None:
            self._cur_cell = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in ("script", "style") and self._skip_depth:
            self._skip_depth -= 1
            return
        if self._skip_depth:
            return
        if t in ("h1", "h2", "h3", "h4", "p"):
            self._out.append("\n")
        elif t == "pre":
            self._out.append("\n```\n\n")
        elif t in ("td", "th") and self._cur_cell is not None and self._cur_row is not None:
            self._cur_row.append(" ".join("".join(self._cur_cell).split()))
            self._cur_cell = None
        elif t == "tr" and self._cur_row is not None:
            if any(self._cur_row):
                self._rows.append(self._cur_row)
            self._cur_row = None
        elif t == "table" and self._in_table:
            self._in_table = False
            md_tbl = format_markdown_table(self._rows)  # type: ignore[arg-type]
            if md_tbl:
                self._out.append("\n\n" + md_tbl + "\n\n")
            self._rows = []

    def handle_data(self, data: str) -> None:
        if self._skip_depth:
            return
        if self._cur_cell is not None:
            self._cur_cell.append(data)
        else:
            self._out.append(data)

    def render(self) -> str:
        text = "".join(self._out)
        text = re.sub(r"\n{3,}", "\n\n", text)
        return text.strip()


def confluence_html_to_markdown(html_body: str) -> str:
    parser = _StorageHtmlToMarkdown()
    parser.feed(html_body or "")
    parser.close()
    return parser.render()


class ConfluenceConnector:
    """Confluence Cloud/Server REST API 페이지 수집 커넥터."""

    source_type = "confluence"

    def __init__(
        self,
        *,
        base_url: str,
        api_token: str,
        email: str = "",
        space_key: str = "",
        tier: KnowledgeTier = KnowledgeTier.GROUP,
        allowed_roles: list[str] | None = None,
        scope_labels: dict[str, str] | None = None,
        max_pages: int = _MAX_PAGES_DEFAULT,
        timeout: float = 15.0,
        http_client: httpx.Client | None = None,
        allow_http_for_tests: bool = False,
    ) -> None:
        if not api_token.strip():
            raise ValueError("Confluence api_token is required")
        self.base_url = _validate_https_base_url(base_url, allow_http_for_tests=allow_http_for_tests)
        self._allow_http_for_tests = allow_http_for_tests
        self._token = api_token.strip()
        self._email = email.strip()
        self.space_key = space_key.strip()
        host_key = (urlsplit(self.base_url).hostname or "host").lower()
        self.source_name = f"confluence:{host_key}:{self.space_key or 'all'}"
        self.tier = tier
        self.allowed_roles = list(allowed_roles or [])
        self.scope_labels = dict(scope_labels or {})
        self.max_pages = max(1, max_pages)
        self.timeout = timeout
        self._http_client = http_client
        self.last_fetch_truncated = False

    def _request_kwargs(self) -> dict[str, Any]:
        if self._email:
            return {"auth": (self._email, self._token), "headers": {"Accept": "application/json"}}
        return {"headers": {"Authorization": f"Bearer {self._token}", "Accept": "application/json"}}

    def fetch_documents(self) -> list[ExternalDocument]:
        client, owned = _open_safe_http_client(
            self.base_url,
            timeout=self.timeout,
            http_client=self._http_client,
            allow_http_for_tests=self._allow_http_for_tests,
        )
        docs: list[ExternalDocument] = []
        self.last_fetch_truncated = False
        try:
            start = 0
            limit = 50
            while len(docs) < self.max_pages:
                cur_limit = min(limit, self.max_pages - len(docs))
                params: dict[str, Any] = {
                    "type": "page",
                    "status": "current",
                    "expand": "body.storage,version,space,metadata.labels",
                    "start": start,
                    "limit": cur_limit,
                }
                if self.space_key:
                    params["spaceKey"] = self.space_key
                resp = client.get(f"{self.base_url}/rest/api/content", params=params, **self._request_kwargs())
                resp.raise_for_status()
                payload = resp.json() or {}
                results = payload.get("results") or []
                if not results:
                    break
                for item in results:
                    if len(docs) >= self.max_pages:
                        self.last_fetch_truncated = True
                        break
                    cid = str(item.get("id") or "")
                    title = str(item.get("title") or "").strip() or f"Confluence {cid}"
                    html_body = str(((item.get("body") or {}).get("storage") or {}).get("value") or "")
                    md = confluence_html_to_markdown(html_body)
                    if not md:
                        continue
                    ver_obj = item.get("version") or {}
                    rev = f"v{ver_obj.get('number', 1)}"
                    when = str(ver_obj.get("when") or "")
                    eff_date: date | None = None
                    if len(when) >= 10:
                        try:
                            eff_date = date.fromisoformat(when[:10])
                        except ValueError:
                            eff_date = None
                    labels = [
                        str(lbl.get("name") or "").strip().lower()
                        for lbl in (((item.get("metadata") or {}).get("labels") or {}).get("results") or [])
                        if isinstance(lbl, dict) and str(lbl.get("name") or "").strip()
                    ]
                    space = str((item.get("space") or {}).get("key") or self.space_key or "space")
                    docs.append(
                        ExternalDocument(
                            external_id=cid,
                            title=title,
                            markdown=md,
                            source_type=self.source_type,
                            source_filename=f"confluence/{space}/{cid}.md",
                            revision_id=rev,
                            tier=self.tier,
                            allowed_roles=list(self.allowed_roles),
                            scope_labels=dict(self.scope_labels),
                            tags=sorted({"confluence", space.lower(), *labels}),
                            effective_date=eff_date,
                        )
                    )
                has_next = bool((payload.get("_links") or {}).get("next")) or len(results) >= cur_limit
                if len(docs) >= self.max_pages and has_next:
                    self.last_fetch_truncated = True
                    break
                if len(results) < cur_limit and not (payload.get("_links") or {}).get("next"):
                    break
                start += len(results)
        finally:
            if owned:
                client.close()
        return docs


# ---------------------------------------------------------------------------
# 3. Google Drive Connector (Docs Export + PDF Table Extraction)
# ---------------------------------------------------------------------------


class GoogleDriveConnector:
    """Google Drive v3 문서(Google Docs·Markdown·PDF) 수집 커넥터."""

    source_type = "google_drive"

    def __init__(
        self,
        *,
        access_token: str,
        folder_id: str = "",
        tier: KnowledgeTier = KnowledgeTier.GROUP,
        allowed_roles: list[str] | None = None,
        scope_labels: dict[str, str] | None = None,
        base_url: str = "https://www.googleapis.com",
        max_files: int = _MAX_PAGES_DEFAULT,
        timeout: float = 20.0,
        http_client: httpx.Client | None = None,
        allow_http_for_tests: bool = False,
    ) -> None:
        if not access_token.strip():
            raise ValueError("Google Drive access_token is required")
        self._token = access_token.strip()
        self.folder_id = folder_id.strip()
        self.source_name = f"gdrive:{self.folder_id or 'root'}"
        self.tier = tier
        self.allowed_roles = list(allowed_roles or [])
        self.scope_labels = dict(scope_labels or {})
        self.base_url = _validate_https_base_url(base_url, allow_http_for_tests=allow_http_for_tests)
        self._allow_http_for_tests = allow_http_for_tests
        self.max_files = max(1, max_files)
        self.timeout = timeout
        self._http_client = http_client
        self.last_fetch_truncated = False

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._token}"}

    def fetch_documents(self) -> list[ExternalDocument]:
        client, owned = _open_safe_http_client(
            self.base_url,
            timeout=self.timeout,
            http_client=self._http_client,
            allow_http_for_tests=self._allow_http_for_tests,
        )
        docs: list[ExternalDocument] = []
        self.last_fetch_truncated = False
        try:
            q_parts = ["trashed = false"]
            if self.folder_id:
                q_parts.append(f"'{self.folder_id}' in parents")
            q_str = " and ".join(q_parts)
            page_token: str | None = None
            while True:
                params: dict[str, Any] = {
                    "q": q_str,
                    "fields": "nextPageToken,files(id,name,mimeType,modifiedTime,version)",
                    "pageSize": min(100, self.max_files),
                }
                if page_token:
                    params["pageToken"] = page_token
                resp = client.get(f"{self.base_url}/drive/v3/files", headers=self._headers(), params=params)
                resp.raise_for_status()
                payload = resp.json() or {}
                files = payload.get("files") or []
                for f in files:
                    fid = str(f.get("id") or "")
                    name = str(f.get("name") or fid)
                    mime = str(f.get("mimeType") or "")
                    if not fid:
                        continue
                    if len(docs) >= self.max_files:
                        self.last_fetch_truncated = True
                        break
                    if mime == "application/vnd.google-apps.document":
                        dl = client.get(
                            f"{self.base_url}/drive/v3/files/{fid}/export",
                            headers=self._headers(),
                            params={"mimeType": "text/markdown"},
                        )
                        dl.raise_for_status()
                        md = dl.text.strip()
                    elif mime == "application/pdf" or name.lower().endswith(".pdf"):
                        dl = client.get(
                            f"{self.base_url}/drive/v3/files/{fid}",
                            headers=self._headers(),
                            params={"alt": "media"},
                        )
                        dl.raise_for_status()
                        md = extract_pdf_to_markdown(dl.content).markdown
                    elif mime.startswith("text/") or name.lower().endswith((".md", ".txt")):
                        dl = client.get(
                            f"{self.base_url}/drive/v3/files/{fid}",
                            headers=self._headers(),
                            params={"alt": "media"},
                        )
                        dl.raise_for_status()
                        md = dl.text.strip()
                    else:
                        continue

                    if not md:
                        continue
                    mod_time = str(f.get("modifiedTime") or "")
                    eff_date: date | None = None
                    if len(mod_time) >= 10:
                        try:
                            eff_date = date.fromisoformat(mod_time[:10])
                        except ValueError:
                            eff_date = None
                    rev = str(f.get("version") or mod_time or "v1")
                    docs.append(
                        ExternalDocument(
                            external_id=fid,
                            title=name,
                            markdown=md,
                            source_type=self.source_type,
                            source_filename=f"gdrive/{fid}/{name}",
                            revision_id=rev,
                            tier=self.tier,
                            allowed_roles=list(self.allowed_roles),
                            scope_labels=dict(self.scope_labels),
                            tags=["google-drive"],
                            effective_date=eff_date,
                        )
                    )
                if self.last_fetch_truncated:
                    break
                next_tok = str(payload.get("nextPageToken") or "").strip()
                if not next_tok:
                    break
                if len(docs) >= self.max_files:
                    self.last_fetch_truncated = True
                    break
                page_token = next_tok
        finally:
            if owned:
                client.close()
        return docs


# ---------------------------------------------------------------------------
# 4. Slack Channel Knowledge Connector
# ---------------------------------------------------------------------------


class SlackChannelConnector:
    """Slack 채널 스레드(장애 대응·운영 공지)를 구조화된 Markdown 문서로 수집하는 커넥터."""

    source_type = "slack"

    def __init__(
        self,
        *,
        bot_token: str,
        channel_id: str,
        channel_name: str = "",
        tier: KnowledgeTier = KnowledgeTier.GROUP,
        allowed_roles: list[str] | None = None,
        scope_labels: dict[str, str] | None = None,
        base_url: str = "https://slack.com/api",
        limit: int = 50,
        timeout: float = 15.0,
        http_client: httpx.Client | None = None,
        allow_http_for_tests: bool = False,
    ) -> None:
        if not bot_token.strip() or not channel_id.strip():
            raise ValueError("Slack bot_token and channel_id are required")
        self._token = bot_token.strip()
        self.channel_id = channel_id.strip()
        self.channel_name = (channel_name or channel_id).strip().lstrip("#")
        self.source_name = f"slack:{self.channel_id}"
        self.tier = tier
        self.allowed_roles = list(allowed_roles or [])
        self.scope_labels = dict(scope_labels or {})
        self.base_url = _validate_https_base_url(base_url, allow_http_for_tests=allow_http_for_tests)
        self._allow_http_for_tests = allow_http_for_tests
        self.limit = max(1, min(limit, 200))
        self.timeout = timeout
        self._http_client = http_client
        self.last_fetch_truncated = False

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._token}"}

    def fetch_documents(self) -> list[ExternalDocument]:
        client, owned = _open_safe_http_client(
            self.base_url,
            timeout=self.timeout,
            http_client=self._http_client,
            allow_http_for_tests=self._allow_http_for_tests,
        )
        docs: list[ExternalDocument] = []
        self.last_fetch_truncated = False
        try:
            cursor: str | None = None
            while True:
                params: dict[str, Any] = {
                    "channel": self.channel_id,
                    "limit": min(200, max(1, self.limit - len(docs))),
                }
                if cursor:
                    params["cursor"] = cursor
                resp = client.get(
                    f"{self.base_url}/conversations.history",
                    headers=self._headers(),
                    params=params,
                )
                resp.raise_for_status()
                payload = resp.json() or {}
                if not payload.get("ok"):
                    raise RuntimeError(f"Slack conversations.history failed: {payload.get('error', 'unknown')}")

                for msg in payload.get("messages") or []:
                    ts = str(msg.get("ts") or "")
                    text = str(msg.get("text") or "").strip()
                    if not ts or not text or msg.get("subtype") in ("channel_join", "channel_leave"):
                        continue
                    if len(docs) >= self.limit:
                        self.last_fetch_truncated = True
                        break
                    lines = [f"# #{self.channel_name} 스레드 ({ts})", "", f"- **{msg.get('user', 'unknown')}**: {text}"]
                    reply_count = int(msg.get("reply_count") or 0)
                    if reply_count > 0:
                        rep_cursor: str | None = None
                        first_rep_page = True
                        for _ in range(20):
                            r_params: dict[str, Any] = {"channel": self.channel_id, "ts": ts, "limit": 50}
                            if rep_cursor:
                                r_params["cursor"] = rep_cursor
                            r_resp = client.get(
                                f"{self.base_url}/conversations.replies",
                                headers=self._headers(),
                                params=r_params,
                            )
                            r_resp.raise_for_status()
                            r_payload = r_resp.json() or {}
                            if not r_payload.get("ok"):
                                raise RuntimeError(
                                    f"Slack conversations.replies failed: {r_payload.get('error', 'unknown')}"
                                )
                            r_msgs = r_payload.get("messages") or []
                            slice_start = 1 if first_rep_page else 0
                            first_rep_page = False
                            for rep in r_msgs[slice_start:]:
                                r_txt = str(rep.get("text") or "").strip()
                                if r_txt:
                                    lines.append(f"  - **{rep.get('user', 'unknown')}**: {r_txt}")
                            next_rc = str((r_payload.get("response_metadata") or {}).get("next_cursor") or "").strip()
                            if not r_payload.get("has_more") or not next_rc:
                                break
                            rep_cursor = next_rc

                    eff_date: date | None = None
                    try:
                        eff_date = datetime.fromtimestamp(float(ts.split(".")[0]), tz=timezone.utc).date()
                    except (ValueError, OSError):
                        eff_date = None

                    title_snippet = text.splitlines()[0][:60]
                    docs.append(
                        ExternalDocument(
                            external_id=f"{self.channel_id}:{ts}",
                            title=f"[#{self.channel_name}] {title_snippet}",
                            markdown="\n".join(lines),
                            source_type=self.source_type,
                            source_filename=f"slack/{self.channel_id}/{ts}.md",
                            revision_id=str(msg.get("latest_reply") or ts),
                            tier=self.tier,
                            allowed_roles=list(self.allowed_roles),
                            scope_labels=dict(self.scope_labels),
                            tags=["slack", self.channel_name.lower()],
                            effective_date=eff_date,
                        )
                    )
                if self.last_fetch_truncated:
                    break
                next_cur = str((payload.get("response_metadata") or {}).get("next_cursor") or "").strip()
                has_more = bool(payload.get("has_more")) or bool(next_cur)
                if not has_more or not next_cur:
                    if has_more and len(docs) >= self.limit:
                        self.last_fetch_truncated = True
                    break
                if len(docs) >= self.limit:
                    self.last_fetch_truncated = True
                    break
                cursor = next_cur
        finally:
            if owned:
                client.close()
        return docs
