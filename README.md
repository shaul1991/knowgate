# KnowGate — Production RAG Support Assistant (Work AI)

사내 지식 자산(정책서·아키텍처·장애 런북·보안 기준)을 **지식 계층(`L0`~`L4`)**, **DB 레벨 Pre-filtering 권한(PostgreSQL Forced RLS)**, **출처 인용·기권(Abstention)**, **Git Hash 기반 Code–Doc Drift 감지**로 통제하는 단일 백엔드 API 기반 프로덕션 RAG 시스템입니다.

## 핵심 설계 원칙
1. **단단한 그릇 + 지속 수정 가능한 내용물**: 지식 계층·권한·평가·관측의 틀을 먼저 세우고, 각 계층에 들어가는 문서·권한·버전(`active`/`deprecated`)은 API(`PATCH /api/v1/documents/{id}`)로 언제든 수정·관리합니다.
2. **Domain-Agnostic Core + 5대 Extension Port**: 1차는 이커머스 개발·운영(`eng-ops`)으로 시작하되 `tenant_id + workspace_id + 동적 allowed_roles[]`와 5개 Port(`Authorization`, `Connector`, `FreshnessSignal`, `ToolRegistry`, `ModelAdapter`)로 전사 부서·커넥터·MCP 확장에 열려 있습니다.
3. **보안 불변식**: 권한 밖 문서는 검색 전 단계(RLS)에서 차단하며, Existence Leakage를 막기 위해 사용자에겐 미존재 문서와 동일한 중립 기권 문구를 반환하고 내부 감사 로그에만 `DENIED_ACL`을 기록합니다.
4. **Code–Doc Drift 결정적 감지**: `POST /api/v1/signals/git-sync`로 GitHub Actions/CI의 `changed_paths + commit_sha` 시그널을 받아 LLM 비용 0원으로 `stale_suspected` 경고를 띄우고, 담당자 승인(`POST /verify`) 시 SHA를 동기화합니다.

## 아키텍처 결정 기록 (ADR)
- [ADR-001: 단일 백엔드 API 스택으로 Python (FastAPI) 선택](docs/adr/001-backend-stack.md)

## 빠른 시작 (로컬 실행 & 테스트)

```bash
# 1. 의존성 설치 및 테스트 실행 (API 키·Docker 없이 즉시 검증)
uv venv --python 3.12
uv pip install -e ".[dev]"
uv run pytest -v

# 2. 로컬 API 서버 실행 (메모리 모드 + 시드 10종 자동 로드)
uv run uvicorn knowgate.api.app:app --reload

# 3. Gemini API + PostgreSQL(pgvector + Forced RLS)로 실행
cp .env.example .env
# .env에 GEMINI_API_KEY 입력 후
docker compose up --build
```

## 핵심 API 엔드포인트
- `POST /api/v1/ask` — 질의 실행 (`X-Demo-User`, `X-Demo-Roles` 헤더로 역할 전환)
- `POST /api/v1/documents` — 문서 등록 및 Contextual 청킹·인덱싱
- `PATCH /api/v1/documents/{id}` — 계층·권한·`active`/`deprecated` 상태 실시간 수정
- `POST /api/v1/signals/git-sync` — Git CI Code–Doc Drift 시그널 수신
- `POST /api/v1/documents/{id}/verify` — 담당자 코드 동기화 검증 완료
- `GET /api/v1/traces/{trace_id}` / `POST /api/v1/traces/{trace_id}/feedback` — 관측·감사·피드백 환류
