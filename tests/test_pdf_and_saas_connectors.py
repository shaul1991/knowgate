from __future__ import annotations

import asyncio
import json
import os
import time
from collections.abc import Callable
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from knowgate.adapters.ai.deterministic import DeterministicEmbeddingAdapter
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.connectors import pdf_parser as pdf_parser_mod
from knowgate.adapters.connectors.pdf_parser import (
    PdfExtractResult,
    extract_pdf_to_markdown,
    format_markdown_table,
    is_pdf_payload,
)
from knowgate.adapters.connectors.saas import (
    ConfluenceConnector,
    GoogleDriveConnector,
    NotionConnector,
    SlackChannelConnector,
    _validate_https_base_url,
    confluence_html_to_markdown,
    sync_external_source,
)
from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
from knowgate.api.app import create_app
from knowgate.config import Settings
from knowgate.domain.models import DocumentStatus, KnowledgeTier
from knowgate.services.folder_sync import sync_markdown_folder
from knowgate.services.knowledge_service import KnowledgeService


def _build_minimal_pdf_with_table() -> bytes:
    """외부 폰트/라이브러리 없이 표준 Helvetica + 격자선 표가 포함된 실제 유효 PDF 1.4 바이트를 생성한다."""
    # 페이지 상단 본문 + 2x2 격자선 표 (pdfplumber가 find_tables()로 표 인식)
    stream_lines = [
        "BT /F1 12 Tf 50 750 Td (Coupon Policy v2 2026 Overview) Tj ET",
        # 2x2 grid: x in [50, 220, 400], y in [650, 680, 710]
        "0.5 w",
        "50 710 m 400 710 l S",
        "50 680 m 400 680 l S",
        "50 650 m 400 650 l S",
        "50 650 m 50 710 l S",
        "220 650 m 220 710 l S",
        "400 650 m 400 710 l S",
        "BT /F1 10 Tf 60 692 Td (Severity) Tj ET",
        "BT /F1 10 Tf 230 692 Td (SLA) Tj ET",
        "BT /F1 10 Tf 60 662 Td (SEV-1) Tj ET",
        "BT /F1 10 Tf 230 662 Td (15min) Tj ET",
    ]
    stream = "\n".join(stream_lines).encode("ascii")

    objs: list[bytes] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n",
        f"4 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"\nendstream\nendobj\n",
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    ]

    buf = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objs:
        offsets.append(len(buf))
        buf.extend(obj)
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(buf)


def test_pdf_parser_extracts_prose_and_gfm_table_and_validates_limits() -> None:
    pdf_bytes = _build_minimal_pdf_with_table()
    assert is_pdf_payload("sev_matrix.pdf", pdf_bytes) is True
    assert is_pdf_payload("note.md", b"# Hello") is False

    res = extract_pdf_to_markdown(pdf_bytes, engine="pdfplumber")
    assert res.engine == "pdfplumber"
    assert res.page_count == 1
    assert res.table_count >= 1
    assert "Coupon Policy v2 2026 Overview" in res.markdown
    assert "| Severity | SLA |" in res.markdown
    assert "| SEV-1 | 15min |" in res.markdown

    # 크기 초과·헤더 위조·미설치 docling 엔진 에러 확인
    with pytest.raises(ValueError, match="exceeds limit"):
        extract_pdf_to_markdown(pdf_bytes, max_bytes=10)
    with pytest.raises(ValueError, match="Invalid PDF header"):
        extract_pdf_to_markdown(b"not a pdf")
    with pytest.raises(RuntimeError, match="Docling extra"):
        extract_pdf_to_markdown(pdf_bytes, engine="docling")

    # docling / auto 경로에서도 max_pages 상한이 동일하게 강제되는지 확인
    from unittest.mock import patch

    fake_large = PdfExtractResult(markdown="# synthetic", page_count=201, table_count=0, engine="docling")
    # 기본 엔진은 docling 설치 여부와 무관하게 경량 pdfplumber 유지
    with patch.object(pdf_parser_mod, "_extract_with_docling", return_value=fake_large):
        res_default = extract_pdf_to_markdown(pdf_bytes)
        assert res_default.engine == "pdfplumber"
        for eng in ("auto", "docling"):
            with pytest.raises(ValueError, match="exceeds limit"):
                extract_pdf_to_markdown(pdf_bytes, engine=eng, max_pages=200)  # type: ignore[arg-type]

    assert format_markdown_table([["A|B", "C"], ["1", "2"]]) == "| A\\|B | C |\n| --- | --- |\n| 1 | 2 |"


def test_pdf_upload_endpoint_and_folder_sync_include_pdf(tmp_path: Path) -> None:
    pdf_bytes = _build_minimal_pdf_with_table()
    app = create_app(
        Settings(
            _env_file=None,
            knowgate_deployment="local",
            knowgate_storage_backend="memory",
            knowgate_embed_provider="deterministic",
            knowgate_chat_provider="deterministic",
            knowgate_auth_mode="demo",
            knowgate_auto_seed=False,
        )
    )
    client = TestClient(app)

    # 정상 PDF 업로드 → 표 포함 Markdown 색인 + pdf_meta 반환
    r_ok = client.post(
        "/api/v1/documents/upload",
        headers={"X-Demo-User": "sec_lead", "X-Demo-Roles": "sec_admin"},
        data={"title": "SEV SLA PDF", "tier": "group", "allowed_roles": '["ops_oncall"]', "recommend_classification": "false"},
        files={"file": ("sev_matrix.pdf", pdf_bytes, "application/pdf")},
    )
    assert r_ok.status_code == 200, r_ok.text
    body = r_ok.json()
    assert body["pdf_meta"]["engine"] == "pdfplumber"
    assert body["pdf_meta"]["page_count"] == 1
    assert body["pdf_meta"]["table_count"] >= 1
    assert body["chunk_count"] >= 1

    # 손상된 PDF 업로드 → 400
    r_bad = client.post(
        "/api/v1/documents/upload",
        headers={"X-Demo-User": "sec_lead", "X-Demo-Roles": "sec_admin"},
        data={"title": "Bad PDF", "tier": "personal", "recommend_classification": "false"},
        files={"file": ("broken.pdf", b"%PDF-1.4 broken-garbage", "application/pdf")},
    )
    assert r_bad.status_code == 400

    # folder_sync include_pdf=True / False
    (tmp_path / "sev_matrix.pdf").write_bytes(pdf_bytes)
    (tmp_path / "readme.md").write_text("# 안내\n본문입니다.\n", encoding="utf-8")
    svc = app.state.knowledge_service
    rep_md_only = sync_markdown_folder(svc, tmp_path, workspace_id="ws-pdf", include_pdf=False)
    assert rep_md_only.created == 1
    rep_with_pdf = sync_markdown_folder(svc, tmp_path, workspace_id="ws-pdf", include_pdf=True)
    assert rep_with_pdf.created == 1
    assert rep_with_pdf.unchanged == 1


def _local_app() -> FastAPI:
    return create_app(
        Settings(
            _env_file=None,
            knowgate_deployment="local",
            knowgate_storage_backend="memory",
            knowgate_embed_provider="deterministic",
            knowgate_chat_provider="deterministic",
            knowgate_auth_mode="demo",
            knowgate_auto_seed=False,
        )
    )


async def _upload_pdf(client: httpx.AsyncClient, raw_bytes: bytes) -> httpx.Response:
    return await client.post(
        "/api/v1/documents/upload",
        headers={"X-Demo-User": "alice", "X-Demo-Roles": "dev_general"},
        data={"title": "Synthetic PDF", "tier": "personal", "recommend_classification": "false"},
        files={"file": ("synthetic.pdf", raw_bytes, "application/pdf")},
    )


# 아래 대역 파서는 작업 프로세스가 이름으로 불러오므로 모듈 최상위에 둔다.
def _parser_waiting_for_release(raw_bytes: bytes) -> PdfExtractResult:
    signals = Path(raw_bytes.decode("utf-8").split("\n", 1)[1])
    (signals / "started").touch()
    deadline = time.monotonic() + 10
    while not (signals / "release").exists():
        if time.monotonic() > deadline:
            raise ValueError("not released")
        time.sleep(0.01)
    return PdfExtractResult(markdown="# synthetic", page_count=1, table_count=0, engine=f"pid-{os.getpid()}")


def _parser_that_crashes(raw_bytes: bytes) -> PdfExtractResult:
    os._exit(1)


def _parser_that_hangs(raw_bytes: bytes) -> PdfExtractResult:
    time.sleep(60)
    raise AssertionError("unreachable")


def test_pdf_upload_parses_in_another_process_while_serving_requests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pdf_parser_mod, "extract_pdf_to_markdown", _parser_waiting_for_release)

    async def _scenario() -> tuple[httpx.Response, httpx.Response]:
        transport = httpx.ASGITransport(app=_local_app())
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            upload = asyncio.create_task(_upload_pdf(client, f"%PDF-1.4\n{tmp_path}".encode()))
            while not (tmp_path / "started").exists() and not upload.done():
                await asyncio.sleep(0.01)
            # 변환이 끝나기 전에 응답해야 한다. 이 응답이 온 뒤에만 변환을 끝낸다.
            health = await client.get("/health")
            assert not upload.done()
            (tmp_path / "release").touch()
            return health, await upload

    health, uploaded = asyncio.run(_scenario())
    assert health.status_code == 200
    assert uploaded.status_code == 200, uploaded.text
    engine = uploaded.json()["pdf_meta"]["engine"]
    assert engine.startswith("pid-") and engine != f"pid-{os.getpid()}"


@pytest.mark.parametrize(
    ("broken_parser", "message"),
    [(_parser_that_crashes, "stopped unexpectedly"), (_parser_that_hangs, "exceeded 0.5 seconds")],
)
def test_pdf_upload_recovers_after_worker_failure(
    broken_parser: Callable[[bytes], PdfExtractResult], message: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _scenario() -> tuple[httpx.Response, httpx.Response]:
        transport = httpx.ASGITransport(app=_local_app())
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            with monkeypatch.context() as patched:
                patched.setattr(pdf_parser_mod, "extract_pdf_to_markdown", broken_parser)
                if broken_parser is _parser_that_hangs:
                    patched.setattr(pdf_parser_mod, "PDF_WORKER_TIMEOUT_SECONDS", 0.5)
                failed = await _upload_pdf(client, b"%PDF-1.4 synthetic")
            return failed, await _upload_pdf(client, _build_minimal_pdf_with_table())

    failed, recovered = asyncio.run(_scenario())
    assert failed.status_code == 400
    assert message in failed.json()["detail"]
    assert recovered.status_code == 200, recovered.text
    assert recovered.json()["pdf_meta"]["page_count"] == 1


def test_saas_connectors_ssrf_guard_and_incremental_sync_with_mocks() -> None:
    # SSRF / 비HTTPS / 변형 루프백·정수·축약·사설 DNS 방어
    with pytest.raises(ValueError, match="https"):
        ConfluenceConnector(base_url="http://example.atlassian.net/wiki", api_token="t")
    for blocked_url in (
        "https://127.0.0.1/wiki",
        "https://169.254.169.254/latest",
        "https://localhost./wiki",
        "https://127.1/wiki",
        "https://2130706433/wiki",
        "https://0x7f000001/wiki",
        "https://0177.0.0.1/wiki",
        "https://[::ffff:127.0.0.1]/wiki",
        "https://metadata.google.internal/wiki",
        "https://intranet/wiki",
        "https://user:pass@example.atlassian.net/wiki",
    ):
        with pytest.raises(ValueError, match="forbidden"):
            ConfluenceConnector(base_url=blocked_url, api_token="t")

    # DNS 조회 결과가 사설/루프백 IP일 때도 차단
    def _private_dns(*_args, **_kwargs):
        return [(2, 1, 6, "", ("10.0.0.5", 443))]

    with pytest.raises(ValueError, match="forbidden"):
        _validate_https_base_url(
            "https://internal.example/wiki",
            resolve_dns=True,
            dns_resolver=_private_dns,
        )

    def _public_dns(*_args, **_kwargs):
        return [(2, 1, 6, "", ("93.184.216.34", 443))]

    assert (
        _validate_https_base_url(
            "https://example.atlassian.net/wiki",
            resolve_dns=True,
            dns_resolver=_public_dns,
        )
        == "https://example.atlassian.net/wiki"
    )

    repo = InMemoryKnowledgeRepository()
    ks = KnowledgeService(
        repo=repo,
        connector=MarkdownFileConnector(),
        embedder=DeterministicEmbeddingAdapter(),
        freshness=GitHashFreshnessAdapter(),
    )

    # 1) Notion mock
    notion_state = {"rev": "2026-12-15T10:00:00.000Z", "text": "쿠폰 정책 v2 본문"}

    def _notion_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v1/search":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "id": "page-1",
                            "archived": False,
                            "last_edited_time": notion_state["rev"],
                            "properties": {"Name": {"type": "title", "title": [{"plain_text": "쿠폰 정책"}]}},
                        }
                    ],
                    "has_more": False,
                },
            )
        if req.url.path == "/v1/blocks/page-1/children":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {"id": "b1", "type": "heading_2", "heading_2": {"rich_text": [{"plain_text": "환불 규칙"}]}},
                        {"id": "b2", "type": "paragraph", "paragraph": {"rich_text": [{"plain_text": notion_state["text"]}]}},
                        {"id": "t1", "type": "table", "has_children": True, "table": {}},
                    ]
                },
            )
        if req.url.path == "/v1/blocks/t1/children":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {"type": "table_row", "table_row": {"cells": [[{"plain_text": "항목"}], [{"plain_text": "값"}]]}},
                        {"type": "table_row", "table_row": {"cells": [[{"plain_text": "기한"}], [{"plain_text": "7일"}]]}},
                    ]
                },
            )
        return httpx.Response(404)

    notion_client = httpx.Client(transport=httpx.MockTransport(_notion_handler))
    notion = NotionConnector(
        api_token="secret_notion_mock",
        allowed_roles=["dev_general"],
        http_client=notion_client,
    )
    r1 = sync_external_source(ks, notion, tenant_id="t1", workspace_id="eng-ops")
    assert r1.created == 1 and r1.updated == 0
    r2 = sync_external_source(ks, notion, tenant_id="t1", workspace_id="eng-ops")
    assert r2.unchanged == 1 and r2.created == 0
    notion_state["rev"] = "2026-12-15T11:00:00.000Z"
    notion_state["text"] = "쿠폰 정책 v2 갱신 본문"
    r3 = sync_external_source(ks, notion, tenant_id="t1", workspace_id="eng-ops")
    assert r3.updated == 1

    # 2) Confluence mock (HTML + Table + script strip)
    html_md = confluence_html_to_markdown(
        "<h1>장애 런북</h1><script>alert(1)</script><p>ERR_SETTLE_409 대응</p>"
        "<table><tr><th>코드</th><th>조치</th></tr><tr><td>409</td><td>재시도</td></tr></table>"
    )
    assert "alert(1)" not in html_md
    assert "| 코드 | 조치 |" in html_md

    def _conf_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "results": [
                    {
                        "id": "9901",
                        "title": "정산 장애 런북",
                        "space": {"key": "OPS"},
                        "version": {"number": 3, "when": "2026-12-15T09:00:00.000Z"},
                        "metadata": {"labels": {"results": [{"name": "runbook"}]}},
                        "body": {"storage": {"value": "<h2>대응</h2><p>수동 보정 실행</p>"}},
                    }
                ]
            },
        )

    conf = ConfluenceConnector(
        base_url="https://example.atlassian.net/wiki",
        api_token="conf_tok",
        email="bot@example.com",
        space_key="OPS",
        allowed_roles=["ops_oncall"],
        http_client=httpx.Client(transport=httpx.MockTransport(_conf_handler)),
    )
    rc = sync_external_source(ks, conf, tenant_id="t1", workspace_id="eng-ops")
    assert rc.created == 1

    # 3) Google Drive mock (Google Doc + PDF with table)
    pdf_bytes = _build_minimal_pdf_with_table()

    def _gd_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/drive/v3/files":
            return httpx.Response(
                200,
                json={
                    "files": [
                        {"id": "gd1", "name": "아키텍처.gdoc", "mimeType": "application/vnd.google-apps.document", "modifiedTime": "2026-12-15T08:00:00Z", "version": "2"},
                        {"id": "gd2", "name": "sla.pdf", "mimeType": "application/pdf", "modifiedTime": "2026-12-15T08:00:00Z", "version": "1"},
                    ]
                },
            )
        if req.url.path == "/drive/v3/files/gd1/export":
            return httpx.Response(200, text="# 정산 아키텍처\n핵심 테이블 설명")
        if req.url.path == "/drive/v3/files/gd2":
            return httpx.Response(200, content=pdf_bytes)
        return httpx.Response(404)

    gd = GoogleDriveConnector(
        access_token="gd_tok",
        folder_id="folder-1",
        allowed_roles=["dev_general"],
        http_client=httpx.Client(transport=httpx.MockTransport(_gd_handler)),
    )
    rgd = sync_external_source(ks, gd, tenant_id="t1", workspace_id="eng-ops")
    assert rgd.created == 2

    # 4) Slack Channel mock (thread + reply + PEM skip guard)
    def _slack_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/conversations.history"):
            return httpx.Response(
                200,
                json={
                    "ok": True,
                    "messages": [
                        {"ts": "1765780000.000100", "user": "U1", "text": "SEV-1 캐시 장애 조치 완료", "reply_count": 1, "latest_reply": "1765780100.000200"},
                        {"ts": "1765780200.000300", "user": "U2", "text": "-----BEGIN PRIVATE KEY-----\nSECRET"},
                    ],
                },
            )
        if req.url.path.endswith("/conversations.replies"):
            return httpx.Response(
                200,
                json={
                    "ok": True,
                    "messages": [
                        {"ts": "1765780000.000100", "user": "U1", "text": "SEV-1 캐시 장애 조치 완료"},
                        {"ts": "1765780100.000200", "user": "U3", "text": "원인: Redis 연결 풀 고갈"},
                    ],
                },
            )
        return httpx.Response(404)

    slack_conn = SlackChannelConnector(
        bot_token="xoxb-mock",
        channel_id="C_INCIDENT",
        channel_name="ops-incident",
        allowed_roles=["ops_oncall"],
        http_client=httpx.Client(transport=httpx.MockTransport(_slack_handler)),
    )
    rsl = sync_external_source(ks, slack_conn, tenant_id="t1", workspace_id="eng-ops", prune=True)
    assert rsl.created == 1
    assert rsl.skipped == 1  # PEM 개인키 포함 메시지 자동 스킵

    active_types = sorted(
        d.source_type for d in ks.list_documents("t1", "eng-ops") if d.status == DocumentStatus.ACTIVE
    )
    assert active_types == ["confluence", "google_drive", "google_drive", "notion", "slack"]


def test_saas_connectors_pagination_and_truncated_prune_safety() -> None:
    """Notion 블록 페이지네이션, Google Drive nextPageToken, Slack truncated prune 보호를 검증한다."""
    # 1) Notion block children pagination
    def _notion_paged(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/search"):
            return httpx.Response(200, json={"results": [{"id": "p1", "properties": {}}], "has_more": False})
        if req.url.params.get("start_cursor") == "next-blocks":
            return httpx.Response(
                200,
                json={
                    "results": [{"id": "b2", "type": "paragraph", "paragraph": {"rich_text": [{"plain_text": "SECOND_PAGE_TEXT"}]}}],
                    "has_more": False,
                },
            )
        return httpx.Response(
            200,
            json={
                "results": [{"id": "b1", "type": "paragraph", "paragraph": {"rich_text": [{"plain_text": "FIRST_PAGE_TEXT"}]}}],
                "has_more": True,
                "next_cursor": "next-blocks",
            },
        )

    ndocs = NotionConnector(
        api_token="notion-tok",
        http_client=httpx.Client(transport=httpx.MockTransport(_notion_paged)),
    ).fetch_documents()
    assert len(ndocs) == 1
    assert "FIRST_PAGE_TEXT" in ndocs[0].markdown
    assert "SECOND_PAGE_TEXT" in ndocs[0].markdown

    # 2) Google Drive nextPageToken pagination
    def _drive_paged(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/drive/v3/files":
            second = req.url.params.get("pageToken") == "next-files"
            return httpx.Response(
                200,
                json={
                    "files": [{"id": "f2" if second else "f1", "name": f"note-{'2' if second else '1'}.md", "mimeType": "text/markdown"}],
                    **({} if second else {"nextPageToken": "next-files"}),
                },
            )
        return httpx.Response(200, text="Drive file body")

    gdocs = GoogleDriveConnector(
        access_token="gd-tok",
        max_files=10,
        http_client=httpx.Client(transport=httpx.MockTransport(_drive_paged)),
    ).fetch_documents()
    assert len(gdocs) == 2

    # 3) Slack truncated fetch must NOT prune still-existing older messages
    ks = KnowledgeService(
        repo=InMemoryKnowledgeRepository(),
        connector=MarkdownFileConnector(),
        embedder=DeterministicEmbeddingAdapter(),
        freshness=GitHashFreshnessAdapter(),
    )
    state = {"new": False}

    def _slack_paged(req: httpx.Request) -> httpx.Response:
        second = bool(req.url.params.get("cursor"))
        ts = "1765780200.000300" if state["new"] and not second else "1765780000.000100"
        has_more = state["new"] and not second
        return httpx.Response(
            200,
            json={
                "ok": True,
                "messages": [{"ts": ts, "text": "장애 대응 기록", "user": "U1"}],
                "has_more": has_more,
                "response_metadata": {"next_cursor": "older" if has_more else ""},
            },
        )

    slack = SlackChannelConnector(
        bot_token="xoxb-mock",
        channel_id="C_TEST",
        limit=1,
        http_client=httpx.Client(transport=httpx.MockTransport(_slack_paged)),
    )
    sync_external_source(ks, slack, tenant_id="default", workspace_id="eng-ops", prune=True)
    state["new"] = True
    rep = sync_external_source(ks, slack, tenant_id="default", workspace_id="eng-ops", prune=True)
    assert rep.prune_skipped_truncated is True
    assert rep.archived == 0
    active_count = sum(d.status == DocumentStatus.ACTIVE for d in ks.list_documents("default", "eng-ops"))
    assert active_count == 2


def test_pinned_transport_blocks_dns_rebinding_without_second_lookup() -> None:
    """DNS 리바인딩(1차 공인 IP -> 2차 루프백 IP) 시 connect_tcp가 1차 검증 IP로만 연결하고 2차 조회하지 않음을 검증한다."""
    import socket
    from unittest.mock import patch

    from knowgate.adapters.connectors.saas import _build_pinned_transport

    dns_calls: list[str] = []
    connect_targets: list[tuple[str, int]] = []

    def _rebinding_getaddrinfo(host, port, *args, **kwargs):
        dns_calls.append(host)
        ip = "93.184.216.34" if len(dns_calls) == 1 else "127.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, int(port or 443)))]

    def _fake_connect_tcp(self, host, port, *args, **kwargs):
        connect_targets.append((host, port))
        raise OSError("synthetic-stop-before-network")

    import httpcore

    transport = _build_pinned_transport()
    backend = transport._pool._network_backend
    with (
        patch.object(socket, "getaddrinfo", side_effect=_rebinding_getaddrinfo),
        patch.object(httpcore.SyncBackend, "connect_tcp", _fake_connect_tcp),
    ):
        with pytest.raises(OSError, match="synthetic-stop-before-network"):
            backend.connect_tcp("rebind.example", 443)

    assert dns_calls == ["rebind.example"]  # DNS는 단 1회만 조회
    assert connect_targets == [("93.184.216.34", 443)]  # 검증된 공인 IP로만 직접 연결 (127.0.0.1 시도 불가)

    # Confluence 서로 다른 호스트는 source_name이 분리되어야 하며, Slack replies ok=False 시 오류를 발생시켜 답글 유실을 방지한다
    c1 = ConfluenceConnector(base_url="https://a.atlassian.net/wiki", api_token="t", space_key="OPS")
    c2 = ConfluenceConnector(base_url="https://b.atlassian.net/wiki", api_token="t", space_key="OPS")
    assert c1.source_name != c2.source_name

    def _slack_reply_err(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/conversations.history"):
            return httpx.Response(200, json={"ok": True, "messages": [{"ts": "1.1", "text": "장애", "reply_count": 2}]})
        return httpx.Response(200, json={"ok": False, "error": "ratelimited"})

    sc = SlackChannelConnector(
        bot_token="xoxb-mock",
        channel_id="C1",
        http_client=httpx.Client(transport=httpx.MockTransport(_slack_reply_err)),
    )
    with pytest.raises(RuntimeError, match="ratelimited"):
        sc.fetch_documents()
