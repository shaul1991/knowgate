from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from html.parser import HTMLParser
from typing import Any, Protocol
from urllib.parse import urlsplit

import httpx

from knowgate.adapters.connectors.pdf_parser import extract_pdf_to_markdown, format_markdown_table
from knowgate.domain.models import (
    DocumentCreateRequest,
    DocumentPatchRequest,
    DocumentStatus,
    KnowledgeTier,
)
from knowgate.services.knowledge_service import KnowledgeService

_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_MAX_PAGES_DEFAULT = 100


_FORBIDDEN_HOST_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".localdomain",
    ".home.arpa",
    ".lan",
    ".corp",
    ".intranet",
)


def _is_forbidden_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """공인 인터넷 주소가 아닌 모든 IP(루프백·사설·링크로컬·CGNAT·예약·멀티캐스트·IPv4-mapped)를 차단한다."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _is_forbidden_ip(ip.ipv4_mapped)
    return (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def _resolve_public_ips(
    host: str,
    port: int,
    *,
    resolver: Callable[..., list[Any]] | None = None,
) -> list[str]:
    """호스트명을 1회 DNS 조회하고 모든 반환 주소가 공인 IP인지 검증해 IP 목록을 반환한다."""
    cleaned_host = host.strip().lower().rstrip(".")
    if not cleaned_host:
        raise ValueError("Invalid external connector host")
    getaddr = resolver or socket.getaddrinfo
    try:
        infos = getaddr(cleaned_host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"DNS resolution failed for external connector host: {cleaned_host}") from exc
    if not infos:
        raise ValueError(f"DNS resolution returned no addresses for host: {cleaned_host}")
    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        ip = ipaddress.ip_address(raw_ip)
        if _is_forbidden_ip(ip):
            raise ValueError(f"Resolved non-public IP is forbidden for external connectors: {cleaned_host}")
        norm = str(ip)
        if norm not in seen:
            seen.add(norm)
            ips.append(norm)
    return ips


def _assert_public_dns(
    base_url: str,
    *,
    resolver: Callable[..., list[Any]] | None = None,
) -> list[str]:
    """실제 네트워크 요청 전 DNS 조회 결과가 모두 공인 IP인지 검증한다(DNS 리바인딩·사설 DNS SSRF 방어)."""
    parsed = urlsplit(base_url)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return _resolve_public_ips(host, port, resolver=resolver)


def _validate_https_base_url(
    base_url: str,
    *,
    allow_http_for_tests: bool = False,
    resolve_dns: bool = False,
    dns_resolver: Callable[..., list[Any]] | None = None,
) -> str:
    """커넥터 대상 URL의 스킴·호스트·IP 표기 변형을 검증해 SSRF(사설/루프백/단축/정수 IP·비HTTPS)를 차단한다."""
    cleaned = base_url.strip().rstrip("/")
    parsed = urlsplit(cleaned)
    if not allow_http_for_tests and parsed.scheme != "https":
        raise ValueError("External connector base_url must use https")
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise ValueError("Invalid external connector base_url")
    if parsed.username or parsed.password:
        raise ValueError("Embedded credentials in external connector base_url are forbidden")
    host = parsed.hostname.lower().rstrip(".")
    if not host:
        raise ValueError("Invalid external connector base_url")
    if not allow_http_for_tests:
        if host in ("localhost", "127.0.0.1", "::1", "0.0.0.0") or host.endswith(_FORBIDDEN_HOST_SUFFIXES):
            raise ValueError("Loopback/local/internal host is forbidden for external connectors")
        # 표준 IPv4/IPv6 리터럴 검증
        is_ip_literal = False
        try:
            ip = ipaddress.ip_address(host)
            is_ip_literal = True
            if _is_forbidden_ip(ip):
                raise ValueError("Private or reserved IP is forbidden for external connectors")
        except ValueError as exc:
            if "forbidden" in str(exc):
                raise
        # 비표준 IPv4 축약/정수/8진/16진 표기(127.1, 2130706433, 0x7f000001, 0177.0.0.1 등) 차단
        if not is_ip_literal:
            try:
                packed = socket.inet_aton(host)
            except OSError:
                packed = None
            if packed is not None:
                canonical = ipaddress.IPv4Address(packed)
                if str(canonical) != host or _is_forbidden_ip(canonical):
                    raise ValueError("Non-canonical or non-public IP is forbidden for external connectors")
            elif "." not in host:
                raise ValueError("Single-label host is forbidden for external connectors")
        if resolve_dns:
            _assert_public_dns(cleaned, resolver=dns_resolver)
    return cleaned


def _build_pinned_transport() -> httpx.HTTPTransport:
    """TCP 연결 시점에 DNS를 1회만 조회·검증하고 검증된 공인 IP로 직접 연결(TLS SNI 유지)해 DNS 리바인딩(TOCTOU)을 차단한다."""
    import httpcore

    class _PinnedPublicIPBackend(httpcore.SyncBackend):
        def connect_tcp(
            self,
            host: str,
            port: int,
            timeout: float | None = None,
            local_address: str | None = None,
            socket_options: Any = None,
        ) -> Any:
            verified_ips = _resolve_public_ips(host, port)
            last_exc: Exception | None = None
            for ip in verified_ips:
                try:
                    return super().connect_tcp(
                        ip,
                        port,
                        timeout=timeout,
                        local_address=local_address,
                        socket_options=socket_options,
                    )
                except Exception as exc:
                    last_exc = exc
            assert last_exc is not None
            raise last_exc

    transport = httpx.HTTPTransport(trust_env=False)
    transport._pool._network_backend = _PinnedPublicIPBackend()
    return transport


def _open_safe_http_client(
    base_url: str,
    *,
    timeout: float,
    http_client: httpx.Client | None,
    allow_http_for_tests: bool = False,
) -> tuple[httpx.Client, bool]:
    """외부 HTTP 클라이언트 생성 시 DNS 1회 고정(IP pinning)·리다이렉트 차단·환경 프록시 차단을 강제한다."""
    if http_client is not None:
        return http_client, False
    if allow_http_for_tests:
        return httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False), True
    return (
        httpx.Client(
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
            transport=_build_pinned_transport(),
        ),
        True,
    )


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
