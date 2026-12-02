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

## 임베딩 공간과 재색인

Gemini 임베딩은 검색용 taskType(질의 `RETRIEVAL_QUERY`, 문서 `RETRIEVAL_DOCUMENT`)을 기본으로 사용하며 임베딩 공간 이름은 `gemini-embedding-001+retrieval-task`입니다(`GEMINI_EMBED_TASK_TYPES=false`면 기존 `gemini-embedding-001`). 임베딩 모델이나 이 설정을 바꾸면 기존 색인과 섞이지 않도록 질의가 `Embedding space mismatch`로 차단되고, 다음 `knowgate sync`에서 폴더 문서가 자동으로 다시 임베딩됩니다. API로 업로드한 문서는 다시 업로드해야 합니다.

## 인스턴스 프로필 (개인용·회사용 분리)

한 코드로 여러 인스턴스를 띄울 때는 DB와 신원 기본값을 인스턴스 프로필 파일에 둡니다. 프로필 파일(`.env.*`)은 git에서 무시됩니다.

```bash
# .env.personal (예시 값)
KNOWGATE_STORAGE_BACKEND=postgres
KNOWGATE_DATABASE_URL=postgresql://knowgate_app:knowgate_app@localhost:5439/knowgate_personal
KNOWGATE_DEFAULT_TENANT=personal
KNOWGATE_DEFAULT_WORKSPACE=main
KNOWGATE_DEFAULT_USER=alice

# CLI: --owner/--workspace/--tenant를 생략하면 프로필 값을 사용
KNOWGATE_ENV_FILE=.env.personal uv run knowgate sync ~/notes --prune
KNOWGATE_ENV_FILE=.env.personal uv run knowgate status
```

stdio MCP 서버는 MCP 클라이언트 설정의 env에 `KNOWGATE_ENV_FILE=<프로필 절대 경로>`를 넣으면 같은 신원 기본값으로 동작합니다. 도구 인자로 `user_id`·`workspace_id`를 명시하면 그 값이 우선하고, token 모드에서는 토큰에 묶인 신원이 항상 우선합니다. HTTP API는 기존처럼 헤더·요청 본문으로 신원을 받습니다.

## 핵심 API 엔드포인트
- `POST /api/v1/ask` — 질의 실행 (`X-Demo-User`, `X-Demo-Roles` 헤더로 역할 전환)
- `POST /api/v1/documents` — 문서 등록 및 Contextual 청킹·인덱싱
- `PATCH /api/v1/documents/{id}` — 계층·권한·`active`/`deprecated` 상태 실시간 수정
- `POST /api/v1/signals/git-sync` — Git CI Code–Doc Drift 시그널 수신
- `POST /api/v1/documents/{id}/verify` — 담당자 코드 동기화 검증 완료
- `GET /api/v1/traces/{trace_id}` / `POST /api/v1/traces/{trace_id}/feedback` — 관측·감사·피드백 환류
