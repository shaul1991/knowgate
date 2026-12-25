from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from knowgate.auth.membership import MembershipSnapshot, RoleGrant
from knowgate.mcp.server import IdentityDefaults, KnowGateMCPAdapter

from knowgate.adapters.ai.deterministic import (
    DeterministicChatAdapter,
    DeterministicEmbeddingAdapter,
    DeterministicRerankerAdapter,
    char_ngrams,
)
from knowgate.adapters.ai.jev_client import JevAnswer, JevDecisionResult, JevSystemOneClient
from knowgate.adapters.ai.reranker import GeminiRerankerAdapter
from knowgate.adapters.connectors.file_connector import MarkdownFileConnector
from knowgate.adapters.freshness.git_signal import GitHashFreshnessAdapter
from knowgate.adapters.storage.memory_repo import InMemoryKnowledgeRepository
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.adapters.tools.empty_registry import EmptyToolRegistry
from knowgate.api.app import create_app
from knowgate.config import Settings
from knowgate.domain.models import (
    ChunkRecord,
    DocumentCreateRequest,
    DocumentRecord,
    KnowledgeTier,
    Principal,
    RetrievedChunk,
    SearchFilters,
)
from knowgate.services.ask_service import AskService
from knowgate.services.folder_sync import sync_markdown_folder
from knowgate.services.jev_classifier import (
    KnowGateJevClassifier,
    PersonalMemoryType,
    PersonalQueryIntent,
)
from knowgate.services.knowledge_service import KnowledgeService
from knowgate.services.memory_writer import (
    GitHubContentsMemorySink,
    PersonalMemoryWriter,
    RemoteMemoryFile,
    SaveMemoryInput,
)
from knowgate.tasks.models import CompleteTaskInput, TaskItem
from knowgate.tasks.service import TaskHubService
from knowgate.tasks.store import InMemoryTaskStateStore


# ---------------------------------------------------------------------------
# Phase 1: Hierarchical Chunking, Frontmatter Tags/Dates, Korean Hybrid Search & Reranking
# ---------------------------------------------------------------------------


def test_hierarchical_markdown_chunking_preserves_heading_path_ignores_fences_and_splits_long_sections() -> None:
    embedder = DeterministicEmbeddingAdapter()
    connector = MarkdownFileConnector(max_chunk_chars=200, chunk_overlap_chars=30)
    doc = DocumentRecord(
        title="세컨드브레인 운영 기준",
        workspace_id="main",
        tier=KnowledgeTier.PERSONAL,
        owner_id="owner_demo",
        tags=["second-brain", "career"],
        effective_date=date(2026, 12, 15),
        source_filename="career/second-brain.md",
    )
    long_para_a = "아키텍처 설계 원칙은 데이터 원본과 검색 인덱스를 분리하는 것입니다. " * 6
    long_para_b = "특히 멀티 AI 환경에서는 서버 측 스키마 게이트가 일관된 품질을 보장합니다. " * 6
    content = (
        "# 상위 제목\n"
        "## 세부 섹션\n"
        "```bash\n"
        "# 코드 블록 안의 주석은 헤딩으로 처리되면 안 된다\n"
        "echo ok\n"
        "```\n\n"
        f"{long_para_a}\n\n{long_para_b}\n"
        "### 하위 항목\n"
        "짧은 하위 메모입니다.\n"
    )
    chunks = connector.parse_and_chunk(doc, content, embedder)
    assert len(chunks) >= 3
    # 코드 블록 주석이 헤딩이 되지 않고 상위 > 세부 경로 유지 + 분할 번호 표시
    assert chunks[0].section_path.startswith("상위 제목 > 세부 섹션 (1/")
    assert chunks[-1].section_path == "상위 제목 > 세부 섹션 > 하위 항목"
    assert chunks[0].tags == ["second-brain", "career"]
    assert "워크스페이스: main" in chunks[0].contextual_text
    assert "날짜: 2026-12-15" in chunks[0].contextual_text
    assert "태그: second-brain, career" in chunks[0].contextual_text


def test_folder_sync_extracts_rich_frontmatter_tags_and_filename_date(tmp_path: Path) -> None:
    repo = InMemoryKnowledgeRepository()
    embedder = DeterministicEmbeddingAdapter()
    svc = KnowledgeService(
        repo=repo,
        connector=MarkdownFileConnector(),
        embedder=embedder,
        freshness=GitHashFreshnessAdapter(),
    )

    career_dir = tmp_path / "career"
    career_dir.mkdir()
    (career_dir / "backend-search.md").write_text(
        "---\n"
        "title: 검색 엔진 고도화\n"
        "type: career-note\n"
        "role: backend\n"
        "updated: 2026-12-14\n"
        "domain: [backend, search]\n"
        "stack: [postgresql, pgvector]\n"
        "tags: [career, '#rag']\n"
        "topics:\n"
        '  - "[[second-brain]]"\n'
        "aliases: [검색개선]\n"
        "---\n\n"
        "## 핵심 구현\npg_trgm과 RRF를 결합했습니다.\n",
        encoding="utf-8",
    )

    journal_dir = tmp_path / "journal"
    journal_dir.mkdir()
    (journal_dir / "2026-12-06.md").write_text(
        "# 가족 병원 방문\n바다 해열제 교차 복용 기록.\n",
        encoding="utf-8",
    )

    report = sync_markdown_folder(svc, tmp_path, tenant_id="personal", workspace_id="main", owner_id="owner_demo")
    assert report.created == 2

    docs = {d.source_filename: d for d in svc.list_documents(tenant_id="personal", workspace_id="main")}
    career_doc = docs["career/backend-search.md"]
    assert career_doc.effective_date == date(2026, 12, 14)
    for expected in ("career", "rag", "postgresql", "pgvector", "backend", "search", "second-brain", "검색개선", "career-note", "role" if False else "backend"):
        assert expected in career_doc.tags

    journal_doc = docs["journal/2026-12-06.md"]
    assert journal_doc.effective_date == date(2026, 12, 6)

    # 태그 변경 시 sync_sha가 바뀌어 재색인됨
    (career_dir / "backend-search.md").write_text(
        "---\n"
        "title: 검색 엔진 고도화\n"
        "updated: 2026-12-15\n"
        "tags: [career, rag, jev]\n"
        "---\n\n"
        "## 핵심 구현\npg_trgm과 RRF를 결합했습니다.\n",
        encoding="utf-8",
    )
    report2 = sync_markdown_folder(svc, tmp_path, tenant_id="personal", workspace_id="main", owner_id="owner_demo")
    assert report2.updated == 1
    assert report2.unchanged == 1


def test_korean_ngram_reranker_semantic_preservation_recency_and_expiry() -> None:
    assert "세컨" in char_ngrams("세컨드 브레인")
    assert "드브" in char_ngrams("세컨드 브레인")  # 띄어쓰기 무시 복합어 매칭

    reranker = DeterministicRerankerAdapter()
    today = date.today()

    recent_doc = DocumentRecord(
        title="세컨드 브레인 아키텍처",
        workspace_id="main",
        tier=KnowledgeTier.PERSONAL,
        owner_id="owner_demo",
        tags=["second-brain", "이력서"],
        effective_date=today - timedelta(days=3),
        source_filename="a.md",
    )
    expired_doc = DocumentRecord(
        title="세컨드 브레인 구버전",
        workspace_id="main",
        tier=KnowledgeTier.PERSONAL,
        owner_id="owner_demo",
        effective_date=today - timedelta(days=300),
        valid_until=today - timedelta(days=10),
        source_filename="b.md",
    )

    c_recent = ChunkRecord(
        document_id=recent_doc.id,
        chunk_index=0,
        section_path="개요",
        raw_text="세컨드 브레인 기반 이력서 자동 정리",
        contextual_text="[문서: 세컨드 브레인 아키텍처] 세컨드 브레인 기반 이력서 자동 정리",
        embedding=[],
        tier=KnowledgeTier.PERSONAL,
        owner_id="owner_demo",
    )
    c_expired = ChunkRecord(
        document_id=expired_doc.id,
        chunk_index=0,
        section_path="개요",
        raw_text="세컨드 브레인 기반 이력서 자동 정리",
        contextual_text="[문서: 세컨드 브레인 구버전] 세컨드 브레인 기반 이력서 자동 정리",
        embedding=[],
        tier=KnowledgeTier.PERSONAL,
        owner_id="owner_demo",
    )

    ranked = reranker.rerank(
        "세컨드브레인에서 이력서를 뽑는 법",
        [
            RetrievedChunk(chunk=c_expired, document=expired_doc, dense_score=0.60),
            RetrievedChunk(chunk=c_recent, document=recent_doc, dense_score=0.60),
        ],
    )
    assert ranked[0].document.id == recent_doc.id
    assert ranked[0].rerank_score > ranked[1].rerank_score

    # 의미 벡터 점수(0.75)가 높은데 어절이 완전히 다른 한국어 동의어 질의도 부당 기권되지 않는다
    sem_doc = DocumentRecord(
        title="바다 투약 가이드",
        workspace_id="family",
        tier=KnowledgeTier.PERSONAL,
        owner_id="owner_demo",
        source_filename="med.md",
    )
    sem_chunk = ChunkRecord(
        document_id=sem_doc.id,
        chunk_index=0,
        section_path="해열제",
        raw_text="아세트아미노펜과 이부프로펜 교차 복용 간격은 2~3시간입니다.",
        contextual_text="[문서: 바다 투약 가이드] 아세트아미노펜과 이부프로펜 교차 복용 간격은 2~3시간입니다.",
        embedding=[],
        tier=KnowledgeTier.PERSONAL,
        owner_id="owner_demo",
    )
    sem_ranked = reranker.rerank(
        "아이 열날 때 약 먹이는 간격",
        [RetrievedChunk(chunk=sem_chunk, document=sem_doc, dense_score=0.75)],
    )
    assert sem_ranked[0].rerank_score >= 0.35

    # 반대로 비관련 문서의 중간 코사인(0.55, 어휘/n-gram 겹침 0)은 rerank_threshold(0.28)를 넘지 않아 기권 게이트를 보존한다
    unrelated_ranked = reranker.rerank(
        "전혀 무관한 질문",
        [RetrievedChunk(chunk=sem_chunk, document=sem_doc, dense_score=0.55)],
    )
    assert unrelated_ranked[0].rerank_score < 0.28


def test_gemini_reranker_blends_scores_and_falls_back_safely() -> None:
    doc1 = DocumentRecord(title="문서1", tier=KnowledgeTier.PERSONAL, owner_id="u1", source_filename="1.md")
    doc2 = DocumentRecord(title="문서2", tier=KnowledgeTier.PERSONAL, owner_id="u1", source_filename="2.md")
    c1 = ChunkRecord(document_id=doc1.id, chunk_index=0, section_path="s", raw_text="일반 텍스트", contextual_text="일반 텍스트", embedding=[], tier=KnowledgeTier.PERSONAL, owner_id="u1")
    c2 = ChunkRecord(document_id=doc2.id, chunk_index=0, section_path="s", raw_text="정답 텍스트", contextual_text="정답 텍스트", embedding=[], tier=KnowledgeTier.PERSONAL, owner_id="u1")
    cands = [
        RetrievedChunk(chunk=c1, document=doc1, dense_score=0.6),
        RetrievedChunk(chunk=c2, document=doc2, dense_score=0.5),
    ]

    class _FakeResp:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, Any]:
            return {
                "candidates": [
                    {"content": {"parts": [{"text": '{"scores": [{"index": 0, "score": 0.1}, {"index": 1, "score": 0.95}]}'}]}}
                ]
            }

    reranker = GeminiRerankerAdapter(api_key="test-key", model="gemini-3.8-flash")
    with patch("httpx.Client.post", return_value=_FakeResp()) as mock_post:
        ranked = reranker.rerank("질문", cands)
    assert ranked[0].document.id == doc2.id
    # API 키는 URL 쿼리가 아닌 x-goog-api-key 헤더로만 전송한다
    call_kwargs = mock_post.call_args.kwargs
    assert call_kwargs.get("headers", {}).get("x-goog-api-key") == "test-key"
    assert "params" not in call_kwargs or "key" not in (call_kwargs.get("params") or {})

    # 네트워크 예외 시 로컬 하이브리드 리랭커로 안전 폴백
    with patch("httpx.Client.post", side_effect=RuntimeError("network down")):
        fallback_ranked = reranker.rerank("질문", cands)
    assert len(fallback_ranked) == 2


def test_memory_repo_filters_tags_dates_and_multi_workspace() -> None:
    repo = InMemoryKnowledgeRepository()
    embedder = DeterministicEmbeddingAdapter()
    svc = KnowledgeService(
        repo=repo,
        connector=MarkdownFileConnector(),
        embedder=embedder,
        freshness=GitHashFreshnessAdapter(),
    )
    svc.ingest_document(
        DocumentCreateRequest(
            title="커리어 검색 최적화",
            content="PostgreSQL pgvector 하이브리드 검색을 구축했습니다.",
            tier=KnowledgeTier.PERSONAL,
            owner_id="owner_demo",
            tags=["career", "backend", "postgres"],
            effective_date=date(2026, 12, 10),
            workspace_id="main",
            tenant_id="personal",
            source_filename="career.md",
        )
    )
    svc.ingest_document(
        DocumentCreateRequest(
            title="바다 응급실 진료",
            content="서울아산병원 소아응급실 처방과 실비 청구 내역입니다.",
            tier=KnowledgeTier.PERSONAL,
            owner_id="owner_demo",
            tags=["family", "health", "claim"],
            effective_date=date(2026, 12, 6),
            workspace_id="family",
            tenant_id="personal",
            source_filename="health.md",
        )
    )

    principal = Principal(user_id="owner_demo", roles=["owner"], tenant_id="personal", workspace_id="all")
    q_vec = embedder.embed("실비 청구")

    # 다중 워크스페이스 통합 검색
    all_hits = repo.hybrid_search(
        principal, "실비 청구", q_vec, filters=SearchFilters(workspaces=["main", "family"])
    )
    assert any(h.document.workspace_id == "family" for h in all_hits)
    assert any(h.document.workspace_id == "main" for h in all_hits)

    # 태그 all 필터
    tag_hits = repo.hybrid_search(
        principal,
        "검색",
        embedder.embed("검색"),
        filters=SearchFilters(workspaces=["main", "family"], tags=["career", "postgres"], tag_match="all"),
    )
    assert len(tag_hits) == 1
    assert tag_hits[0].document.title == "커리어 검색 최적화"

    # 기간 필터
    date_hits = repo.hybrid_search(
        principal,
        "진료",
        embedder.embed("진료"),
        filters=SearchFilters(
            workspaces=["main", "family"],
            date_from=date(2026, 12, 1),
            date_to=date(2026, 12, 7),
        ),
    )
    assert len(date_hits) == 1
    assert date_hits[0].document.workspace_id == "family"


def test_postgres_repo_multi_workspace_and_filter_sql_generation() -> None:
    executed: list[tuple[str, Any]] = []

    class _FakeCur:
        def __enter__(self) -> _FakeCur:
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def execute(self, sql: str, params: Any = None) -> None:
            executed.append((" ".join(sql.split()), params))

        def fetchall(self) -> list[dict[str, Any]]:
            return []

    class _FakeConn:
        def __enter__(self) -> _FakeConn:
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def cursor(self) -> _FakeCur:
            return _FakeCur()

    repo = PostgresKnowledgeRepository("postgresql://knowgate_app:x@localhost/kg")
    repo._connect = lambda: _FakeConn()  # type: ignore[method-assign]

    principal = Principal(user_id="owner_demo", roles=["owner"], tenant_id="personal", workspace_id="auto")
    repo.hybrid_search(
        principal,
        "세컨드브레인",
        [0.0] * 768,
        filters=SearchFilters(
            workspaces=["main", "family"],
            tags=["career", "backend"],
            tag_match="all",
            date_from=date(2026, 12, 1),
            date_to=date(2026, 12, 31),
        ),
    )
    assert "app.workspace_ids" in executed[0][0]
    assert executed[0][1][2] == "main,family"
    search_sql, search_params = executed[1]
    assert "word_similarity(" in search_sql
    assert "c.tags @> %s::text[]" in search_sql
    assert "COALESCE(d.effective_date, d.updated_at::date) >= %s" in search_sql
    assert "COALESCE(d.effective_date, d.updated_at::date) <= %s" in search_sql
    assert ["career", "backend"] in search_params


# ---------------------------------------------------------------------------
# Phase 2: Jev Personal Profile Routing & Document Classification
# ---------------------------------------------------------------------------


class _StubJevClient(JevSystemOneClient):
    def __init__(self, result: JevDecisionResult) -> None:
        super().__init__(api_key="stub-key")
        self._result = result
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def decide(self, state: str, questions: dict[str, Any]) -> JevDecisionResult:
        self.calls.append((state, questions))
        return self._result


def test_jev_personal_query_routing_and_auto_fallback() -> None:
    repo = InMemoryKnowledgeRepository()
    embedder = DeterministicEmbeddingAdapter()
    knowledge_svc = KnowledgeService(
        repo=repo,
        connector=MarkdownFileConnector(),
        embedder=embedder,
        freshness=GitHashFreshnessAdapter(),
    )
    knowledge_svc.ingest_document(
        DocumentCreateRequest(
            title="바다 해열제 기록",
            content="바다 체온 38.5도, 맥시부펜 복용 후 3시간 간격으로 관찰했습니다.",
            tier=KnowledgeTier.PERSONAL,
            owner_id="owner_demo",
            tags=["family", "health"],
            workspace_id="family",
            tenant_id="personal",
            source_filename="family/med.md",
        )
    )
    knowledge_svc.ingest_document(
        DocumentCreateRequest(
            title="OCI 서버 배포 절차",
            content="cloud-node /opt/knowgate에서 docker compose up -d --build로 배포합니다.",
            tier=KnowledgeTier.PERSONAL,
            owner_id="owner_demo",
            tags=["ops", "oci"],
            workspace_id="ops",
            tenant_id="personal",
            source_filename="ops/deploy.md",
        )
    )

    # 1) Jev가 family로 정확히 라우팅
    jev_family = _StubJevClient(
        JevDecisionResult(
            ok=True,
            answers={
                "target_workspace": JevAnswer(choice="family", confidence=0.92),
                "personal_intent": JevAnswer(choice="TIMELINE_EVENT", confidence=0.88),
            },
        )
    )
    ask_svc = AskService(
        repo=repo,
        embedder=embedder,
        reranker=DeterministicRerankerAdapter(),
        chat_model=DeterministicChatAdapter(),
        tools=EmptyToolRegistry(),
        jev_classifier=KnowGateJevClassifier(jev_family, profile="personal"),
        jev_profile="personal",
        personal_workspaces=["main", "family", "personal", "ops"],
    )
    principal = Principal(user_id="owner_demo", roles=["owner"], tenant_id="personal", workspace_id="auto")
    res = ask_svc.ask(principal, "바다 맥시부펜 복용 기록 알려줘")
    assert res.abstained is False
    assert res.routed_workspaces == ["family"]
    assert res.query_intent == PersonalQueryIntent.TIMELINE_EVENT.value
    assert res.citations[0].document_title == "바다 해열제 기록"

    # 2) Jev가 잘못된 워크스페이스(main)로 라우팅해도 근거 부족이면 전체 허용 워크스페이스로 자동 확장해 정답 반환
    jev_miss = _StubJevClient(
        JevDecisionResult(
            ok=True,
            answers={
                "target_workspace": JevAnswer(choice="main", confidence=0.85),
                "personal_intent": JevAnswer(choice="FACT_LOOKUP", confidence=0.82),
            },
        )
    )
    ask_svc_fb = AskService(
        repo=repo,
        embedder=embedder,
        reranker=DeterministicRerankerAdapter(),
        chat_model=DeterministicChatAdapter(),
        tools=EmptyToolRegistry(),
        jev_classifier=KnowGateJevClassifier(jev_miss, profile="personal"),
        jev_profile="personal",
        personal_workspaces=["main", "family", "personal", "ops"],
    )
    res_fb = ask_svc_fb.ask(principal, "cloud-node docker compose 배포 방법")
    assert res_fb.abstained is False
    assert res_fb.routed_workspaces == ["main", "family", "personal", "ops"]
    assert res_fb.citations[0].document_title == "OCI 서버 배포 절차"


# ---------------------------------------------------------------------------
# Phase 3: Multi-AI Memory Write (save_memory), Auto-Worklog, Scoped Tokens
# ---------------------------------------------------------------------------


def test_personal_memory_writer_jev_routing_upsert_append_and_guards() -> None:
    repo = InMemoryKnowledgeRepository()
    embedder = DeterministicEmbeddingAdapter()
    knowledge_svc = KnowledgeService(
        repo=repo,
        connector=MarkdownFileConnector(),
        embedder=embedder,
        freshness=GitHashFreshnessAdapter(),
    )

    jev_client = _StubJevClient(
        JevDecisionResult(
            ok=True,
            answers={
                "workspace": JevAnswer(choice="family", confidence=0.94),
                "memory_type": JevAnswer(choice="event_log", confidence=0.91),
                "sensitivity": JevAnswer(choice="safe", confidence=0.95),
            },
        )
    )
    written_sink: list[tuple[str, str, str]] = []

    class _FakeSink:
        def read_markdown(self, *, workspace_id: str, rel_path: str) -> RemoteMemoryFile:
            text = next((t for ws, path, t in reversed(written_sink) if (ws, path) == (workspace_id, rel_path)), None)
            return RemoteMemoryFile(text=text, sha=None if text is None else "sha", url="https://github.com/example-org/x")

        def write_markdown(
            self,
            *,
            workspace_id: str,
            rel_path: str,
            markdown_text: str,
            commit_message: str,
            expected_sha: str | None = None,
        ) -> str:
            written_sink.append((workspace_id, rel_path, markdown_text))
            return f"https://github.com/example-org/family-assistant/blob/main/{rel_path}"

    writer = PersonalMemoryWriter(
        knowledge_svc,
        jev_classifier=KnowGateJevClassifier(jev_client, profile="personal"),
        allowed_tenant="personal",
        allowed_workspaces=["main", "family", "personal", "ops"],
        sink=_FakeSink(),
    )
    principal = Principal(user_id="owner_demo", roles=["owner"], tenant_id="personal", workspace_id="main")

    # 1) 시크릿 패턴은 title/content/tags/source_agent/memory_key 전 필드에서 Fail-Closed 차단
    with pytest.raises(ValueError, match="secret"):
        writer.save_memory(
            principal,
            SaveMemoryInput(title="키 메모", content="API KEY is " + "sk-" + "1234567890abcdef1234567890"),
        )
    with pytest.raises(ValueError, match="secret"):
        writer.save_memory(
            principal,
            SaveMemoryInput(title="PAT", content="token " + "github_pat_" + "1234567890abcdef1234"),
        )
    with pytest.raises(ValueError, match="secret"):
        writer.save_memory(
            principal,
            SaveMemoryInput(title="태그 유출", content="정상 본문", tags=["ghp_" + "a" * 30]),
        )
    with pytest.raises(ValueError, match="secret"):
        writer.save_memory(
            principal,
            SaveMemoryInput(title="에이전트 유출", content="정상 본문", source_agent="ghp_" + "a" * 30),
        )
    with pytest.raises(ValueError, match="secret"):
        writer.save_memory(
            principal,
            SaveMemoryInput(title="키 필드 유출", content="정상 본문", memory_key="ghp_" + "a" * 30),
        )

    # 2) 정상 저장 + Jev 자동 라우팅(family/event_log) + GitHub sink write-through + 즉시 RAG 검색 가능
    res1 = writer.save_memory(
        principal,
        SaveMemoryInput(
            title="바다 투약 일지",
            content="### 아침\n오전 10시 해열제 5ml 복용",
            workspace_id="auto",
            memory_type="auto",
            mode="append",
            memory_key="bada-med-log",
            effective_date="2026-12-15",
            source_agent="muse",
        ),
    )
    assert res1["saved"] is True
    assert res1["workspace_id"] == "family"
    assert res1["memory_type"] == "event_log"
    assert res1["github_synced"] is True
    assert "agent:muse" in res1["tags"]
    assert len(written_sink) == 1

    # 3) 같은 키로 append 호출 시 기존 날짜·하위 헤딩이 손실 없이 보존되고 이전 문서가 아카이브됨
    res2 = writer.save_memory(
        principal,
        SaveMemoryInput(
            title="바다 투약 일지",
            content="오후 2시 체온 37.2도 정상 회복",
            workspace_id="family",
            memory_type="event_log",
            mode="append",
            memory_key="bada-med-log",
            effective_date="2026-12-15",
            source_agent="claude",
        ),
    )
    assert res2["saved"] is True
    assert res2["archived_previous"] == 1
    assert "## 2026-12-15 (muse)" in written_sink[-1][2]
    assert "### 아침" in written_sink[-1][2]
    assert "오전 10시 해열제 5ml 복용" in written_sink[-1][2]
    assert "## 2026-12-15 (claude)" in written_sink[-1][2]
    assert "오후 2시 체온 37.2도 정상 회복" in written_sink[-1][2]

    # 3b) 다중 청크로 분할되는 긴 문서에 여러 번 append해도 오버랩이 중복 누적되지 않는다
    long_body = "\n\n".join(f"문단{i} " + ("가나다라" * 60) for i in range(10))
    writer.save_memory(
        principal,
        SaveMemoryInput(
            title="장문 로그",
            content=long_body,
            workspace_id="main",
            memory_type="event_log",
            mode="append",
            memory_key="long-log",
            effective_date="2026-12-14",
        ),
    )
    len_after_first = len(written_sink[-1][2])
    writer.save_memory(
        principal,
        SaveMemoryInput(
            title="장문 로그",
            content="짧은 추가 1",
            workspace_id="main",
            memory_type="event_log",
            mode="append",
            memory_key="long-log",
            effective_date="2026-12-15",
        ),
    )
    len_after_second = len(written_sink[-1][2])
    writer.save_memory(
        principal,
        SaveMemoryInput(
            title="장문 로그",
            content="짧은 추가 2",
            workspace_id="main",
            memory_type="event_log",
            mode="append",
            memory_key="long-log",
            effective_date="2026-12-15",
        ),
    )
    len_after_third = len(written_sink[-1][2])
    # 매 append마다 추가 텍스트 길이(<= 40자)만큼만 늘어나야 한다(오버랩 150자*N 중복 없음)
    assert (len_after_second - len_after_first) < 60
    assert (len_after_third - len_after_second) < 60

    # 4) 회사 기밀 감지 시 allow_work_meta_abstraction=False면 차단
    jev_secret = _StubJevClient(
        JevDecisionResult(
            ok=True,
            answers={
                "workspace": JevAnswer(choice="main", confidence=0.90),
                "memory_type": JevAnswer(choice="career_note", confidence=0.90),
                "sensitivity": JevAnswer(choice="work_meta_only", confidence=0.88),
            },
        )
    )
    writer_guard = PersonalMemoryWriter(
        knowledge_svc,
        jev_classifier=KnowGateJevClassifier(jev_secret, profile="personal"),
        allowed_tenant="personal",
        allowed_workspaces=["main", "family"],
    )
    with pytest.raises(ValueError, match="confidential"):
        writer_guard.save_memory(principal, SaveMemoryInput(title="사내 DB", content="내부 고객 매출 원문"))

    # 5) Jev가 raw_skip으로 분류하면 잡음 저장 생략
    jev_skip = _StubJevClient(
        JevDecisionResult(
            ok=True,
            answers={
                "workspace": JevAnswer(choice="personal", confidence=0.80),
                "memory_type": JevAnswer(choice="raw_skip", confidence=0.90),
                "sensitivity": JevAnswer(choice="safe", confidence=0.95),
            },
        )
    )
    writer_skip = PersonalMemoryWriter(
        knowledge_svc,
        jev_classifier=KnowGateJevClassifier(jev_skip, profile="personal"),
        allowed_tenant="personal",
        allowed_workspaces=["personal"],
    )
    res_skip = writer_skip.save_memory(principal, SaveMemoryInput(title="테스트", content="ㅋㅋㅋ"))
    assert res_skip["saved"] is False
    assert res_skip["skipped_reason"] == "low_signal_raw_skip"


def test_complete_task_auto_indexes_worklog_into_rag() -> None:
    repo = InMemoryKnowledgeRepository()
    embedder = DeterministicEmbeddingAdapter()
    knowledge_svc = KnowledgeService(
        repo=repo,
        connector=MarkdownFileConnector(),
        embedder=embedder,
        freshness=GitHashFreshnessAdapter(),
    )
    ask_svc = AskService(
        repo=repo,
        embedder=embedder,
        reranker=DeterministicRerankerAdapter(),
        chat_model=DeterministicChatAdapter(),
        tools=EmptyToolRegistry(),
        jev_profile="personal",
        personal_workspaces=["main"],
    )

    class _FakeTracker:
        def search_issues(self, jql: str, *, max_results: int = 20) -> list[TaskItem]:
            return []

        def get_issue(self, key: str) -> TaskItem:
            return TaskItem(
                key=key,
                url=f"https://example.atlassian.net/browse/{key}",
                summary="pg_trgm 한국어 검색 엔진 구축",
                labels=["area:infra", "req:any"],
            )

        def create_issue(self, **kwargs: Any) -> TaskItem:
            return TaskItem(key="HUB-99", summary=kwargs["summary"])

        def transition_issue(self, key: str, target_names: tuple[str, ...]) -> str | None:
            return target_names[0]

        def add_comment(self, key: str, text: str) -> None:
            return None

    hub = TaskHubService(
        tracker=_FakeTracker(),
        state_store=InMemoryTaskStateStore(),
        ask_service=ask_svc,
        knowledge_service=knowledge_svc,
        record_to_knowledge=True,
        worklog_workspace="main",
        allowed_tenant="personal",
    )
    principal = Principal(user_id="owner_demo", roles=["owner"], tenant_id="personal", workspace_id="main")
    res = hub.complete_task(
        principal,
        CompleteTaskInput(
            task_key="HUB-13",
            summary="pg_trgm 3-way 하이브리드 검색과 Jev 개인 라우터를 적용했습니다.",
            artifacts=["https://github.com/example-org/knowgate/pull/7"],
            device="laptop-a",
            agent="agy",
        ),
    )
    assert res["completed"] is True
    assert res["knowledge_indexed"] is True
    assert res["knowledge_document_id"] is not None

    # 방금 완료한 작업이 즉시 KnowGate RAG에서 검색된다
    ask_res = ask_svc.ask(principal, "HUB-13 pg_trgm 하이브리드 검색 결과")
    assert ask_res.abstained is False
    assert "[Worklog] HUB-13" in ask_res.citations[0].document_title

    # family 전용 토큰은 main 워크스페이스로 worklog를 자동 적재할 수 없다
    res_scoped = hub.complete_task(
        principal,
        CompleteTaskInput(task_key="HUB-14", summary="가족 전용 토큰 완료 테스트"),
        allowed_workspaces=["family"],
    )
    assert res_scoped["completed"] is True
    assert res_scoped["knowledge_indexed"] is False
    assert res_scoped["knowledge_document_id"] is None
    assert not any("HUB-14" in d.source_filename for d in knowledge_svc.list_documents("personal", "main"))


def test_mcp_http_token_scoped_workspaces_and_company_multi_workspace_isolation() -> None:
    tokens = {
        "tok-owner": {"user_id": "owner_demo", "roles": ["owner"], "tenant_id": "personal"},
        "tok-family": {
            "user_id": "owner_demo",
            "roles": ["owner"],
            "tenant_id": "personal",
            "allowed_workspaces": ["family"],
        },
        "tok-empty": {
            "user_id": "owner_demo",
            "roles": ["owner"],
            "tenant_id": "personal",
            "allowed_workspaces": [],
        },
    }
    cfg = Settings(
        _env_file=None,
        knowgate_deployment="local",
        knowgate_storage_backend="memory",
        knowgate_embed_provider="deterministic",
        knowgate_rerank_provider="deterministic",
        knowgate_chat_provider="deterministic",
        jev_api_key="",
        typesafe_api_key="",
        knowgate_auth_mode="token",
        knowgate_api_tokens=json.dumps(tokens),
        knowgate_default_tenant="personal",
        knowgate_default_workspace="main",
        knowgate_default_user="owner_demo",
        knowgate_default_roles="owner",
        knowgate_jev_profile="personal",
        knowgate_personal_workspaces="main,family,personal,ops",
        knowgate_memory_write_enabled=True,
        knowgate_auto_seed=False,
    )
    app = create_app(cfg)
    client = TestClient(app)

    # 1) owner 토큰으로 main과 family에 각각 save_memory 호출
    def mcp_call(token: str, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        resp = client.post(
            "/mcp",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": tool, "arguments": arguments},
            },
        )
        assert resp.status_code == 200
        return resp.json()["result"]

    r_main = mcp_call(
        "tok-owner",
        "save_memory",
        {"title": "이력서 핵심 성과", "content": "Rust와 PostgreSQL로 지연시간 40% 감축", "workspace_id": "main", "memory_type": "career_note"},
    )
    assert r_main["isError"] is False

    r_fam = mcp_call(
        "tok-owner",
        "save_memory",
        {"title": "가족 실비 안내", "content": "우체국 4세대 실손 통원 청구 완료", "workspace_id": "family", "memory_type": "event_log"},
    )
    assert r_fam["isError"] is False

    # 2) family 전용 토큰은 main 직접 조회·쓰기 차단
    denied_read = mcp_call("tok-family", "ask_knowgate", {"query": "이력서 핵심 성과", "workspace_id": "main"})
    assert denied_read["isError"] is True
    assert "denied" in denied_read["content"][0]["text"].lower()

    denied_write = mcp_call(
        "tok-family",
        "save_memory",
        {"title": "무단 기록", "content": "main에 쓰기 시도", "workspace_id": "main"},
    )
    assert denied_write["isError"] is True

    # 3) family 전용 토큰이 workspace_id="all"로 물어도 family만 검색되어 main이 절대 새지 않음
    scoped_all = mcp_call("tok-family", "ask_knowgate", {"query": "우체국 실손 청구", "workspace_id": "all"})
    assert scoped_all["isError"] is False
    body = json.loads(scoped_all["content"][0]["text"])
    assert body["routed_workspaces"] == ["family"]
    assert body["abstained"] is False

    # 4) allowed_workspaces=[] 인 토큰은 전체 차단 (unrestricted로 오해되지 않음)
    empty_denied = mcp_call("tok-empty", "ask_knowgate", {"query": "실손 청구", "workspace_id": "family"})
    assert empty_denied["isError"] is True

    # 5) 회사(company) 프로필에서는 save_memory 미노출 + workspace_id="all" 차단
    company_cfg = Settings(
        _env_file=None,
        knowgate_deployment="local",
        knowgate_storage_backend="memory",
        knowgate_embed_provider="deterministic",
        knowgate_rerank_provider="deterministic",
        knowgate_chat_provider="deterministic",
        jev_api_key="",
        typesafe_api_key="",
        knowgate_auth_mode="token",
        knowgate_api_tokens=json.dumps({"tok-co": {"user_id": "dev", "roles": ["dev_general"], "tenant_id": "default"}}),
        knowgate_jev_profile="company",
        knowgate_memory_write_enabled=False,
        knowgate_auto_seed=False,
    )
    co_client = TestClient(create_app(company_cfg))
    tools_resp = co_client.post(
        "/mcp",
        headers={"Authorization": "Bearer tok-co"},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
    )
    tool_names = [t["name"] for t in tools_resp.json()["result"]["tools"]]
    assert "save_memory" not in tool_names

    co_multi = co_client.post(
        "/mcp",
        headers={"Authorization": "Bearer tok-co"},
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "ask_knowgate", "arguments": {"query": "테스트", "workspace_id": "all"}},
        },
    )
    assert co_multi.json()["result"]["isError"] is True


def test_github_contents_memory_sink_path_traversal_blocked() -> None:
    sink = GitHubContentsMemorySink(token="ghp_test", workspace_repos={"main": "example-org/knowledge"})
    with pytest.raises(ValueError, match="Invalid relative path"):
        sink.write_markdown(workspace_id="main", rel_path="../secret.md", markdown_text="x", commit_message="m")
    with pytest.raises(ValueError, match="Invalid relative path"):
        sink.write_markdown(workspace_id="main", rel_path="a\\b.md", markdown_text="x", commit_message="m")


def test_concurrent_memory_append_has_zero_lost_updates() -> None:
    repo = InMemoryKnowledgeRepository()
    svc = KnowledgeService(
        repo=repo,
        connector=MarkdownFileConnector(),
        embedder=DeterministicEmbeddingAdapter(),
        freshness=GitHashFreshnessAdapter(),
    )
    writer = PersonalMemoryWriter(svc, allowed_tenant="personal", allowed_workspaces=["main"])
    principal = Principal(user_id="owner_demo", roles=["owner"], tenant_id="personal", workspace_id="main")

    def _ap(tag: str) -> bool:
        return bool(
            writer.save_memory(
                principal,
                SaveMemoryInput(
                    title="동시성 로그",
                    content=f"ENTRY-{tag}.",
                    workspace_id="main",
                    memory_type="event_log",
                    mode="append",
                    memory_key="concurrent-k",
                    effective_date="2026-12-15",
                ),
            )["saved"]
        )

    assert _ap("base") is True
    with ThreadPoolExecutor(max_workers=6) as pool:
        assert all(pool.map(_ap, [str(i) for i in range(6)]))
    assert _ap("final") is True

    active = [d for d in svc.list_documents("personal", "main") if d.status.value == "active"]
    assert len(active) == 1
    body = active[0].raw_content or ""
    for expected in ["base", "0", "1", "2", "3", "4", "5", "final"]:
        assert f"ENTRY-{expected}." in body


def test_company_membership_complete_task_respects_workspace_grants() -> None:
    repo = InMemoryKnowledgeRepository()
    embedder = DeterministicEmbeddingAdapter()
    svc = KnowledgeService(
        repo=repo,
        connector=MarkdownFileConnector(),
        embedder=embedder,
        freshness=GitHashFreshnessAdapter(),
    )
    ask_svc = AskService(
        repo=repo,
        embedder=embedder,
        reranker=DeterministicRerankerAdapter(),
        chat_model=DeterministicChatAdapter(),
        tools=EmptyToolRegistry(),
    )

    class _FakeTracker:
        def search_issues(self, jql: str, *, max_results: int = 20) -> list[TaskItem]:
            return []

        def get_issue(self, key: str) -> TaskItem:
            return TaskItem(key=key, summary="민감 작업", labels=["area:infra"])

        def create_issue(self, **kwargs: Any) -> TaskItem:
            return TaskItem(key="HUB-1", summary=kwargs["summary"])

        def transition_issue(self, key: str, target_names: tuple[str, ...]) -> str | None:
            return target_names[0]

        def add_comment(self, key: str, text: str) -> None:
            return None

    hub = TaskHubService(
        tracker=_FakeTracker(),
        state_store=InMemoryTaskStateStore(),
        ask_service=ask_svc,
        knowledge_service=svc,
        record_to_knowledge=True,
        worklog_workspace="ws-private",
        allowed_tenant="acme",
    )
    adapter = KnowGateMCPAdapter(
        ask_service=ask_svc,
        knowledge_service=svc,
        defaults=IdentityDefaults(tenant_id="acme", workspace_id="ws-private", user_id="u1", roles=()),
        task_hub=hub,
    )
    membership = MembershipSnapshot(
        tenant_id="acme",
        email="member@acme.test",
        status="active",
        grants=(RoleGrant(role="dev", workspace_id="ws-public"),),
    )
    resp = adapter.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "complete_task", "arguments": {"task_key": "HUB-55", "summary": "완료"}},
        },
        caller_user="member@acme.test",
        caller_roles=[],
        caller_tenant="acme",
        caller_membership=membership,
    )
    assert resp is not None
    result = resp["result"]
    assert result["isError"] is False
    payload = json.loads(result["content"][0]["text"])
    assert payload["completed"] is True
    assert payload["knowledge_indexed"] is False
    assert svc.list_documents("acme", "ws-private") == []

    # 접근 역할이 아닌 capability 역할(manager@ws-private)도 worklog 적재 거부
    cap_only = MembershipSnapshot(
        tenant_id="acme",
        email="mgr@acme.test",
        status="active",
        grants=(RoleGrant(role="manager", workspace_id="ws-private"),),
    )
    resp_cap = adapter.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "complete_task", "arguments": {"task_key": "HUB-56", "summary": "완료"}},
        },
        caller_user="mgr@acme.test",
        caller_roles=[],
        caller_tenant="acme",
        caller_membership=cap_only,
    )
    assert resp_cap is not None and resp_cap["result"]["isError"] is False
    assert json.loads(resp_cap["result"]["content"][0]["text"])["knowledge_indexed"] is False
    assert svc.list_documents("acme", "ws-private") == []

    # 정상 와일드카드 접근 역할(dev@*)은 worklog 적재 허용
    wildcard_member = MembershipSnapshot(
        tenant_id="acme",
        email="dev@acme.test",
        status="active",
        grants=(RoleGrant(role="dev", workspace_id="*"),),
    )
    resp_ok = adapter.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "complete_task", "arguments": {"task_key": "HUB-57", "summary": "정상 완료"}},
        },
        caller_user="dev@acme.test",
        caller_roles=[],
        caller_tenant="acme",
        caller_membership=wildcard_member,
    )
    assert resp_ok is not None and resp_ok["result"]["isError"] is False
    assert json.loads(resp_ok["result"]["content"][0]["text"])["knowledge_indexed"] is True
    assert len(svc.list_documents("acme", "ws-private")) == 1


def test_memory_key_auto_pins_existing_workspace_type_preserves_tags_and_blocks_nested_fence_heading() -> None:
    # 1) 4-backtick 코드 블록 내부의 3-backtick과 # 주석이 헤딩으로 오인되지 않는다
    embedder = DeterministicEmbeddingAdapter()
    connector = MarkdownFileConnector()
    doc = DocumentRecord(title="Fence", tier=KnowledgeTier.PERSONAL, owner_id="u", source_filename="f.md")
    md = "# A\n````markdown\n```\n# not heading\n```\n````\n## B\n본문\n"
    chunks = connector.parse_and_chunk(doc, md, embedder)
    assert all("not heading" not in ch.section_path for ch in chunks)

    # 2) memory_key + auto append 시 Jev 분류가 흔들려도 기존 문서에 누적되고 이전 태그도 보존된다
    repo = InMemoryKnowledgeRepository()
    svc = KnowledgeService(repo=repo, connector=connector, embedder=embedder, freshness=GitHashFreshnessAdapter())

    class _ShiftingJev(KnowGateJevClassifier):
        def __init__(self) -> None:
            super().__init__(JevSystemOneClient(api_key=""), profile="personal")
            self.seq = [("family", PersonalMemoryType.EVENT_LOG), ("main", PersonalMemoryType.SSOT)]

        def classify_personal_document(self, *args: Any, **kwargs: Any) -> Any:
            from knowgate.services.jev_classifier import PersonalDocumentClassification

            ws, mt = self.seq.pop(0)
            return PersonalDocumentClassification(workspace=ws, memory_type=mt, suggested_tags=[mt.value, ws], source="jev")

    writer = PersonalMemoryWriter(svc, jev_classifier=_ShiftingJev(), allowed_tenant="personal", allowed_workspaces=["main", "family"])
    p = Principal(user_id="u", roles=["owner"], tenant_id="personal", workspace_id="main")
    r1 = writer.save_memory(p, SaveMemoryInput(title="일지", content="첫 항목", memory_key="bada-log", mode="append", tags=["health"]))
    r2 = writer.save_memory(p, SaveMemoryInput(title="일지", content="둘째 항목", memory_key="bada-log", mode="append", tags=["fever"]))
    assert r1["workspace_id"] == "family" and r1["memory_type"] == "event_log"
    assert r2["workspace_id"] == "family" and r2["memory_type"] == "event_log"
    assert r2["archived_previous"] == 1
    assert "health" in r2["tags"] and "fever" in r2["tags"]
    assert svc.list_documents("personal", "main") == []

    # 3) mode="create" + 동일 memory_key는 고유 경로를 만들어 서로 덮어쓰거나 충돌하지 않는다
    c1 = writer.save_memory(p, SaveMemoryInput(title="리서치", content="AAA", workspace_id="main", memory_type="research", mode="create", memory_key="k"))
    c2 = writer.save_memory(p, SaveMemoryInput(title="리서치", content="BBB", workspace_id="main", memory_type="research", mode="create", memory_key="k"))
    assert c1["source_filename"] != c2["source_filename"]
    assert len(svc.list_documents("personal", "main")) == 2

    # 4) Atlassian API 토큰·JWT 패턴도 차단
    with pytest.raises(ValueError, match="secret"):
        writer.save_memory(p, SaveMemoryInput(title="jira", content="ATATT3x" + "FfGF01234567890abcdef"))
    with pytest.raises(ValueError, match="secret"):
        writer.save_memory(p, SaveMemoryInput(title="jwt", content="eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature1234567890"))


def test_personal_ask_defaults_to_auto_and_broadens_on_unsupported_claim(tmp_path: Path) -> None:
    """personal 프로필에서 workspace_id 생략 시 auto로 라우팅하고, 단일 WS가 UNSUPPORTED_CLAIM 기권 시 1회 자동 확장한다."""
    from knowgate.adapters.tools.empty_registry import EmptyToolRegistry
    from knowgate.domain.models import ChatRequest, ChatResponse
    from knowgate.mcp.server import IdentityDefaults, KnowGateMCPAdapter
    from knowgate.services.ask_service import AskService
    from knowgate.services.jev_classifier import PersonalQueryIntent, PersonalQueryRoutingResult

    repo = InMemoryKnowledgeRepository()
    embedder = DeterministicEmbeddingAdapter()
    svc = KnowledgeService(repo=repo, connector=MarkdownFileConnector(), embedder=embedder, freshness=GitHashFreshnessAdapter())

    # main에는 관련은 낮지만 키워드가 겹치는 문서, ops에는 실제 배포 정답 문서 적재
    svc.ingest_document(
        DocumentCreateRequest(
            title="커리어 회고",
            content="cloud-node에 대한 일반적인 회고만 있고 포트 정보는 없습니다.",
            tier=KnowledgeTier.PERSONAL,
            owner_id="owner_demo",
            workspace_id="main",
            tenant_id="personal",
            source_filename="career.md",
        )
    )
    ops_doc, _ = svc.ingest_document(
        DocumentCreateRequest(
            title="cloud-node 배포 문서",
            content="cloud-node에서 knowgate-personal API는 포트 8000으로 구동되며 Caddy가 프록시합니다.",
            tier=KnowledgeTier.PERSONAL,
            owner_id="owner_demo",
            workspace_id="ops",
            tenant_id="personal",
            source_filename="knowgate.md",
        )
    )
    ops_chunk_id = str(next(ch.id for ch in repo._chunks.values() if ch.document_id == ops_doc.id))

    class _WrongFirstRouteJev(KnowGateJevClassifier):
        def __init__(self) -> None:
            super().__init__(JevSystemOneClient(api_key=""), profile="personal")

        def classify_personal_query(self, query: str, allowed_workspaces: list[str] | None = None) -> PersonalQueryRoutingResult:
            return PersonalQueryRoutingResult(
                target_workspace="main",
                intent=PersonalQueryIntent.FACT_LOOKUP,
                workspace_confidence=0.92,
                intent_confidence=0.95,
                source="jev",
            )

    class _SelectiveChat:
        provider = "test"
        model_id = "test-chat"

        def __init__(self) -> None:
            self.calls = 0

        def complete(self, req: ChatRequest) -> ChatResponse:
            self.calls += 1
            if ops_chunk_id in req.user_prompt:
                return ChatResponse(
                    text=f"포트 8000으로 구동됩니다 [{ops_chunk_id}].",
                    provider=self.provider,
                    model_id=self.model_id,
                    input_tokens=100,
                    output_tokens=20,
                    cost_usd=0.001,
                )
            return ChatResponse(
                text="INSUFFICIENT_EVIDENCE",
                provider=self.provider,
                model_id=self.model_id,
                input_tokens=80,
                output_tokens=5,
                cost_usd=0.0005,
            )

    chat = _SelectiveChat()
    ask_svc = AskService(
        repo=repo,
        embedder=embedder,
        reranker=DeterministicRerankerAdapter(),
        chat_model=chat,
        tools=EmptyToolRegistry(),
        rerank_threshold=0.01,
        jev_classifier=_WrongFirstRouteJev(),
        jev_profile="personal",
        personal_workspaces=["main", "ops"],
    )
    mcp = KnowGateMCPAdapter(
        ask_service=ask_svc,
        knowledge_service=svc,
        defaults=IdentityDefaults(user_id="owner_demo", roles=["owner"], tenant_id="personal", workspace_id="main"),
        personal_workspaces=["main", "ops"],
        allow_multi_workspace=True,
    )

    # workspace_id를 생략해도 personal 모드에서는 auto 라우팅 + UNSUPPORTED_CLAIM 시 ops로 1회 확장해 정답 반환
    rpc = mcp.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "ask_knowgate", "arguments": {"query": "cloud-node knowgate-personal API 포트"}},
        },
        caller_user="owner_demo",
        caller_roles=["owner"],
        caller_tenant="personal",
    )
    assert rpc is not None
    payload = json.loads(rpc["result"]["content"][0]["text"])
    assert payload["abstained"] is False
    assert ops_chunk_id in payload["answer"]
    assert set(payload["routed_workspaces"]) == {"main", "ops"}
    assert chat.calls == 2

    # caller_allowed_workspaces=["main"] 토큰은 workspace_id 생략 시에도 ops로 확장되지 않고 기권 유지
    chat.calls = 0
    rpc_scoped = mcp.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "ask_knowgate", "arguments": {"query": "cloud-node knowgate-personal API 포트"}},
        },
        caller_user="owner_demo",
        caller_roles=["owner"],
        caller_tenant="personal",
        caller_allowed_workspaces=["main"],
    )
    assert rpc_scoped is not None
    scoped_payload = json.loads(rpc_scoped["result"]["content"][0]["text"])
    assert scoped_payload["abstained"] is True
    assert scoped_payload["routed_workspaces"] == ["main"]
    assert chat.calls == 1


def test_folder_sync_skips_active_mcp_memory_and_other_workspace_mcp_files(tmp_path: Path) -> None:
    """GitHub write-through로 생성된 mcp/ 파일은 중복 색인되지 않으며, DB에 없을 때(복구 시)는 정상 색인된다."""
    from knowgate.domain.models import DocumentStatus
    from knowgate.services.folder_sync import sync_markdown_folder

    repo = InMemoryKnowledgeRepository()
    embedder = DeterministicEmbeddingAdapter()
    svc = KnowledgeService(repo=repo, connector=MarkdownFileConnector(), embedder=embedder, freshness=GitHashFreshnessAdapter())
    writer = PersonalMemoryWriter(svc, allowed_tenant="personal", allowed_workspaces=["main", "ops"])
    p = Principal(user_id="owner_demo", roles=["owner"], tenant_id="personal", workspace_id="main")

    saved = writer.save_memory(
        p,
        SaveMemoryInput(
            title="중복 방지 메모",
            content="세컨드브레인 write-through 테스트",
            workspace_id="main",
            memory_type="ssot",
            memory_key="dedup-test",
            effective_date="2026-12-15",
        ),
    )
    assert saved["source_filename"] == "mcp/ssot/dedup-test.md"

    # 공유 레포 구조 시뮬레이션: mcp/main/ssot/dedup-test.md (활성 mcp_memory 존재) + mcp/ops/ssot/ops-only.md (다른 WS) + 일반 파일
    (tmp_path / "mcp" / "main" / "ssot").mkdir(parents=True)
    (tmp_path / "mcp" / "main" / "ssot" / "dedup-test.md").write_text(
        "---\ntitle: 중복 방지 메모\nworkspace: main\n---\n\n본문\n", encoding="utf-8"
    )
    (tmp_path / "mcp" / "ops" / "ssot").mkdir(parents=True)
    (tmp_path / "mcp" / "ops" / "ssot" / "ops-only.md").write_text(
        "---\ntitle: 운영 전용\nworkspace: ops\n---\n\n운영 본문\n", encoding="utf-8"
    )
    (tmp_path / "regular.md").write_text("# 일반 노트\n정상 색인 대상\n", encoding="utf-8")

    rep = sync_markdown_folder(svc, tmp_path, tenant_id="personal", workspace_id="main", owner_id="owner_demo")
    assert rep.created == 1
    assert rep.skipped == 2
    active_main = [d for d in svc.list_documents("personal", "main") if d.status == DocumentStatus.ACTIVE]
    assert len(active_main) == 2  # mcp_memory 1 + regular.md 1 (중복 0건!)

    # 재해 복구 시나리오: 빈 DB에서 sync_markdown_folder 실행 시 main용 mcp/main/... 파일은 정상 복구 색인되고 ops용은 스킵
    fresh_svc = KnowledgeService(
        repo=InMemoryKnowledgeRepository(),
        connector=MarkdownFileConnector(),
        embedder=embedder,
        freshness=GitHashFreshnessAdapter(),
    )
    rep_dr = sync_markdown_folder(fresh_svc, tmp_path, tenant_id="personal", workspace_id="main", owner_id="owner_demo")
    assert rep_dr.created == 2
    assert rep_dr.skipped == 1

    # DR 복구 후 save_memory(append) 재저장 시 기존 local_sync 본문을 무손실 이어붙이고 --prune 없이도 local_sync 사본을 즉시 아카이브
    fresh_writer = PersonalMemoryWriter(fresh_svc, allowed_tenant="personal", allowed_workspaces=["main", "ops"])
    fresh_writer.save_memory(
        p,
        SaveMemoryInput(
            title="중복 방지 메모",
            content="복구 후 추가된 항목",
            workspace_id="auto",
            memory_type="auto",
            mode="append",
            memory_key="dedup-test",
            effective_date="2026-12-15",
        ),
    )
    active_after_resave = [
        d for d in fresh_svc.list_documents("personal", "main") if d.status == DocumentStatus.ACTIVE
    ]
    active_pairs = [(d.source_type, d.source_filename) for d in active_after_resave]
    assert ("mcp_memory", "mcp/ssot/dedup-test.md") in active_pairs
    assert ("local_sync", "mcp/main/ssot/dedup-test.md") not in active_pairs
    assert len(active_pairs) == 2  # mcp_memory 1 + regular.md 1
    mcp_doc = next(d for d in active_after_resave if d.source_type == "mcp_memory")
    assert mcp_doc.raw_content is not None
    assert "본문" in mcp_doc.raw_content
    assert "복구 후 추가된 항목" in mcp_doc.raw_content

    # 공유 레포 GitHubContentsMemorySink 경로 네임스페이스 검증
    captured: list[str] = []

    class _FakeResp:
        def __init__(self, code: int, payload: dict[str, Any]) -> None:
            self.status_code = code
            self._payload = payload

        def json(self) -> dict[str, Any]:
            return self._payload

        def raise_for_status(self) -> None:
            return None

    class _FakeClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def __enter__(self) -> _FakeClient:
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def get(self, url: str, **kwargs: Any) -> _FakeResp:
            captured.append(url)
            return _FakeResp(404, {})

        def put(self, url: str, **kwargs: Any) -> _FakeResp:
            captured.append(url)
            return _FakeResp(201, {"content": {"html_url": url}})

    import knowgate.services.memory_writer as mw_mod

    orig_client = mw_mod.httpx.Client
    mw_mod.httpx.Client = _FakeClient  # type: ignore[misc]
    try:
        shared_sink = GitHubContentsMemorySink(
            token="ghp_test",
            workspace_repos={"main": "example-org/knowledge", "ops": "example-org/knowledge", "family": "example-org/family-assistant"},
        )
        u_ops = shared_sink.write_markdown(
            workspace_id="ops", rel_path="mcp/ssot/server.md", markdown_text="# s", commit_message="m"
        )
        u_fam = shared_sink.write_markdown(
            workspace_id="family", rel_path="mcp/event_log/visit.md", markdown_text="# f", commit_message="m"
        )
        assert u_ops is not None and "/contents/mcp/ops/ssot/server.md" in u_ops
        assert u_fam is not None and "/contents/mcp/event_log/visit.md" in u_fam
    finally:
        mw_mod.httpx.Client = orig_client  # type: ignore[misc]


def test_personal_vs_company_default_workspace_in_schema_and_rest() -> None:
    """personal 프로필은 MCP tools/list 스키마와 REST /api/v1/ask 모두 생략 시 'auto', company는 기본 워크스페이스를 유지한다."""
    from fastapi.testclient import TestClient

    from knowgate.api.app import create_app
    from knowgate.config import Settings

    for profile, expected_ws in (("personal", "auto"), ("company", "main")):
        app = create_app(
            Settings(
                _env_file=None,
                knowgate_storage_backend="memory",
                knowgate_embed_provider="deterministic",
                knowgate_chat_provider="deterministic",
                knowgate_auth_mode="demo",
                knowgate_auto_seed=False,
                knowgate_jev_profile=profile,
                knowgate_default_tenant="personal",
                knowgate_default_workspace="main",
                knowgate_default_user="owner_demo",
            )
        )
        adapter = app.state.mcp_adapter
        tools_res = adapter.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert tools_res is not None
        ask_tool = next(t for t in tools_res["result"]["tools"] if t["name"] == "ask_knowgate")
        assert ask_tool["inputSchema"]["properties"]["workspace_id"]["default"] == expected_ws

        seen_ws: list[str] = []
        orig_ask = adapter.ask_service.ask

        def _spy(principal: Principal, query: str, filters: Any = None, _o: Any = orig_ask) -> Any:
            seen_ws.append(principal.workspace_id)
            return _o(principal, query, filters=filters) if filters is not None else _o(principal, query)

        adapter.ask_service.ask = _spy  # type: ignore[method-assign]
        client = TestClient(app)
        resp = client.post("/api/v1/ask", json={"query": "테스트"})
        assert resp.status_code == 200
        assert seen_ws[-1] == expected_ws
