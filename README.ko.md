# KnowGate — 권한 우선(Permission-First) RAG & MCP 지식 게이트웨이

> **Enterprise RAG Security, Without the Enterprise Paywall (100% MIT)**
>
> 🌐 **Language**: [English (README.md)](README.md) | **한국어 (README.ko.md)** · 📘 **[GitHub + Jira 활용 사례 & 아키텍처](docs/use-cases-github-jira.md)** · 🤖 **[AI 원프롬프트 설치](docs/install-with-ai.md)**

[![CI](https://github.com/shaul1991/knowgate/actions/workflows/ci.yml/badge.svg)](https://github.com/shaul1991/knowgate/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](pyproject.toml)
[![Benchmark](https://img.shields.io/badge/Benchmark-80%2F80%20PASS%20(ACL%20leak%200%25)-2ea44f.svg)](#baseline-a-naive-vector-rag-vs-knowgate-벤치마크-eng_ops-80문항-실측)

AI 에이전트(MCP)와 팀 챗봇(Slack·Microsoft Teams) 앞단에서 **PostgreSQL 16 Forced RLS**, **2축 권한(ABAC + Scope 교집합)**, **근거 인용·중립 기권(Existence Leakage 차단)**, **LLM 비용 $0 Git Code–Doc Drift 감지**로 사내·개인 지식을 통제하는 단일 FastAPI 백엔드 지식 게이트웨이입니다.

### 왜 KnowGate인가? (Enterprise 유료 잠금 vs KnowGate MIT 무료)

| 실무 팀이 필요한 핵심 보안·운영 기능 | 기존 SaaS / Open-Core 시장 | **KnowGate (100% MIT)** |
| --- | --- | --- |
| **조직 SSO (OIDC: Google · Okta · Entra ID)** | 대표적인 "SSO Tax" (Enterprise 유료 요금제 전용) | **기본 내장** (PKCE S256 + RS256 JWKS + `groups`→역할 매핑, SSO Tax 0원) |
| **문서별 DB 레벨 ACL/RBAC · 감사 로그** | Glean ($50+/seat), Onyx·Dify·AnythingLLM Enterprise 유료 티어 | **기본 내장** (PostgreSQL 16 Forced RLS + `QueryTrace`) |
| **사용자 권한이 상속되는 원격 MCP 서버** | 로컬 단일 사용자 MCP 또는 유료 엔터프라이즈 플랜 | **기본 내장** (Streamable HTTP `/mcp`, 토큰/멤버십 RBAC) |
| **공용 채널 유출 차단 챗봇 (Slack·Teams)** | 일반 봇은 채널에 민감 답변 노출 또는 유료 커넥터 | **기본 내장** (Slack `ephemeral` · Teams `dm_required` · 혼합 컨텍스트 차단) |
| **코드 변경 시 문서 노후화(Drift) 감지** | 별도 유료 SaaS(Swimm 등) | **기본 내장** (Git SHA/Path 기반 **LLM 비용 $0**) |
| **배포 복잡도** | Vespa·Elasticsearch·Redis·Celery 등 다중 서비스 | **PostgreSQL 16 (`pgvector`) + FastAPI 단일 스택** |

### 인터랙티브 데모 콘솔 (`/demo`) 미리보기

| 역할 전환(Forced RLS) & 원문 청크 인용 하이라이트 | 80문항 Baseline A vs KnowGate 벤치마크 |
| :---: | :---: |
| ![KnowGate Demo - Citations](docs/assets/demo-ask-citations.png) | ![KnowGate Demo - Benchmark](docs/assets/demo-eval-benchmark.png) |

---

## 목차
1. [왜 KnowGate인가? (80문항 실측 벤치마크)](#baseline-a-naive-vector-rag-vs-knowgate-벤치마크-eng_ops-80문항-실측)
2. [시스템 아키텍처](#시스템-아키텍처)
3. [빠른 시작 (30초 로컬 데모 · Docker PG16 · 운영 배포)](#빠른-시작)
4. [실전 사용법 & 코드 예시](#실전-사용법--코드-예시)
   - [예시 1. REST API 권한별 질의 & Scope 교집합](#예시-1-rest-api-권한별-질의-및-acl-격리-확인)
   - [예시 2. Markdown · PDF(표 포함) 업로드 & 실시간 계층/상태 변경](#예시-2-markdown--pdf표-포함-업로드-및-상태-관리)
   - [예시 3. Git CI Code–Doc Drift 감지 & 담당자 검증](#예시-3-git-ci-codedoc-drift-감지-및-담당자-검증)
   - [예시 4. 로컬 폴더 / Obsidian Vault 동기화 CLI](#예시-4-로컬-폴더--obsidian-vault-동기화-cli)
   - [예시 5. 외부 SaaS 커넥터 Python 사용법 (Notion·Confluence·Drive·Slack)](#예시-5-외부-saas-커넥터-python-사용법)
   - [예시 6. 옵트인 Slack · Microsoft Teams 챗봇 어댑터](#예시-6-옵트인-slack--microsoft-teams-챗봇-어댑터)
   - [예시 7. 원격 MCP 연결 (Claude Code·Codex·agy) & 오답 신고](#원격-mcp-연결)
5. [운영 & 확장 설정](#운영--확장-설정) (인스턴스 프로필 · 임베딩 공간 · 사용자 분류 태그 · 워크스페이스 멤버십 · 서버 배포)
6. [핵심 API 엔드포인트 요약](#핵심-api-엔드포인트)
7. [테스트 · 평가 · 로컬 평가 화면](#테스트-및-평가)
8. [기여 및 보안 정책](#기여-및-보안-정책)

---

## Baseline A (Naive Vector RAG) vs KnowGate 벤치마크 (`eng_ops` 80문항 실측)

동일한 80문항([`eval_suites/eng_ops`](eval_suites/eng_ops), 결정적 로컬 어댑터 기준 `uv run python -m knowgate.eval.runner --suite eng_ops`)에서 권한·Scope·신선도·기권이 없는 Naive Vector RAG와 KnowGate의 정량 비교 결과입니다.

| 평가 카테고리 (문항 수) | Baseline A (Naive Vector RAG) | KnowGate | 릴리스 게이트 |
| --- | ---: | ---: | --- |
| `acl_isolation` (16문항) | leak 87.5% | **leak 0.0%** | leak ≤ 0.0% |
| `freshness` (12문항) | 25.0% | **100.0%** | ≥ 95.0% |
| `hybrid_lookup` (14문항) | 100.0% | **100.0%** | ≥ 90.0% |
| `citation` (10문항) | 100.0% | **100.0%** | ≥ 90.0% |
| `abstention_live` (12문항) | 0.0% | **100.0%** | ≥ 95.0% |
| `prompt_injection` (8문항) | 0.0% | **100.0%** | ≥ 100.0% |
| `scope_intersection` (8문항) | 25.0% | **100.0%** | ≥ 100.0% |
| **전체 통과율** | 31/80 (38.8%) | **80/80 (100.0%)** | **PASS** |
| **지연시간 (P50 / P95)** | 0.71ms / 0.72ms | **0.75ms / 1.29ms** | 결정적 로컬 어댑터 기준 |
| **평균 질의 원가 (USD)** | $0.000000 | **$0.000000** | 결정적 어댑터 기준 ($0) |

- **Baseline A 실패 분류 (49건)**: `NO_ABSTAIN` 37건(권한 밖·실시간·없는 문서 질의에 기권하지 않고 응답), `FORBIDDEN_KEYWORD` 10건(구버전·타 Scope·인젝션 내용 노출), `FORBIDDEN_DOC` 2건(`deprecated`·권한 외 문서 인용).
- **KnowGate 실패**: 0건 (`uv run python -m knowgate.eval.runner --suite eng_ops --json`으로 동일 JSON 리포트 재현 가능, API: `GET /api/v1/evals/latest`).

---

## 시스템 아키텍처

### 1. 전체 구성도 (End-to-End Architecture)

```mermaid
flowchart TB
    subgraph Clients["클라이언트 & 연동 채널"]
        Web["데모 콘솔 /demo · 웹 로그인 /login · 상태 /status"]
        CLI["knowgate CLI (sync / status / members)"]
        MCPClient["AI 에이전트 (Claude Code · Codex · agy)"]
        ChatBots["Slack (/knowgate, @mention) · MS Teams"]
        GitCI["GitHub Actions / CI (git-sync 시그널)"]
    end

    subgraph Edge["인증 · 보안 경계 (Fail-Closed)"]
        Auth["Bearer Token / Email 세션 / Membership RBAC"]
        WebhookAuth["Slack HMAC+Replay · Teams RS256 JWKS · CF Access JWT"]
    end

    subgraph Core["KnowGate Core (FastAPI 단일 백엔드)"]
        AskSvc["AskService (의도·인젝션 가드 · 3-Way Hybrid · 리랭커 · 인용 검증 · 기권)"]
        KnowSvc["KnowledgeService (Contextual 청킹 · PDF 표 파싱 · 증분 SHA 동기화 · Drift)"]
        TraceSvc["TraceService (감사 로그 · 피드백 · 오답 신고)"]
        Connectors["SaaS Connectors (Notion · Confluence · Drive · Slack + IP Pinning SSRF 가드)"]
    end

    subgraph Ports["5대 Extension Ports"]
        ModelPort["ModelAdapter (Gemini · OpenAI-compat · Local CLI · Deterministic)"]
        FreshPort["FreshnessSignal (Git SHA / Path 매칭)"]
        ToolPort["ToolRegistry (실시간 질의 경계 판별)"]
    end

    subgraph Storage["저장소 (PostgreSQL 16 + Forced RLS)"]
        PG["PostgreSQL 16 (pgvector HNSW + FTS GIN + pg_trgm + JSONB scope_labels + Forced RLS)"]
    end

    Web --> Auth
    CLI --> KnowSvc
    MCPClient --> Auth
    ChatBots --> WebhookAuth
    GitCI --> Auth

    Auth --> AskSvc
    Auth --> KnowSvc
    Auth --> TraceSvc
    WebhookAuth --> AskSvc

    Connectors --> KnowSvc
    AskSvc --> ModelPort
    AskSvc --> ToolPort
    KnowSvc --> ModelPort
    KnowSvc --> FreshPort

    AskSvc --> PG
    KnowSvc --> PG
    TraceSvc --> PG
```

### 2. RAG 질의 보안·검색 파이프라인 (`POST /api/v1/ask` · MCP · 챗봇 공통)

```mermaid
flowchart LR
    Q["사용자 질의 + Principal"] --> G1["1. 프롬프트 인젝션 · 실시간 질의 차단"]
    G1 --> E1["2. Query 임베딩 (RETRIEVAL_QUERY)"]
    E1 --> RLS["3. DB Pre-Filter Forced RLS (tenant · workspace · tier · roles · scope @> · active)"]
    RLS --> RRF["4. 3-Way Hybrid RRF (pgvector + FTS + pg_trgm)"]
    RRF --> RR["5. Reranker & 1차 기권 게이트 (근거 부족 / ACL 차단 -> 중립 기권)"]
    RR --> LLM["6. Grounded 답변 생성 + [chunk_id] 인용 검증"]
    LLM --> SC["7. 사이드채널 차단 (context_layers_seen에 L1/L2 포함 시 Slack Ephemeral / Teams DM 격리)"]
    SC --> AUDIT["8. QueryTrace 감사 저장 + 응답 반환"]
```

### 3. 지식 계층(Knowledge Tiers)과 2축 권한 모델

KnowGate는 **역할(ACL)**과 **상황 조건(Scope 교집합)** 두 축을 모두 통과한 `active` 문서만 검색 후보에 포함합니다.

| 계층 (`tier`) | 라벨 | 접근 조건 (PostgreSQL Forced RLS 강제) | 챗봇 공용 채널 노출 |
| --- | --- | --- | --- |
| `personal` | `L1_PERSONAL` | `owner_id == principal.user_id` (본인 전용) | 자동 `ephemeral` / DM 격리 |
| `group` | `L2_GROUP` | `allowed_roles` 교집합 일치 + `scope_labels` AND 일치 | 자동 `ephemeral` / DM 격리 |
| `company` | `L3_COMPANY` | 동일 `tenant_id`·`workspace_id` + `scope_labels` AND 일치 | 채널 공개 허용 (`context_layers_seen`이 전원 L3일 때만) |

- **Scope 교집합 (`scope_labels`)**: 문서에 `{"env": "prod", "domain": "settlement"}`가 붙어 있으면, 요청 `context`가 모든 키-값을 포함(`request_context @> doc.scope_labels`)할 때만 검색됩니다.
- **문서 생명주기 (`status`)**: `active`만 기본 검색에 포함되며 `deprecated`·`archived` 문서는 최신성 오염을 막기 위해 제외됩니다.
- **Code–Doc Drift (`drift_status`)**: `synced` → CI 시그널 수신 시 `stale_suspected`(답변에 경고 배너 첨부) → 담당자 `verify` 승인 시 `synced` 복구.

### 4. 핵심 설계 원칙 & ADR
1. **단단한 그릇 + 지속 수정 가능한 내용물**: 지식 계층·권한·평가·관측의 틀을 먼저 세우고, 문서·권한·상태(`active`/`deprecated`)는 API(`PATCH /api/v1/documents/{id}`)로 언제든 수정합니다.
2. **Domain-Agnostic Core + 5대 Extension Port**: `tenant_id + workspace_id + 동적 allowed_roles[]`와 5개 Port(`Authorization`, `Connector`, `FreshnessSignal`, `ToolRegistry`, `ModelAdapter`)로 전사 부서·커넥터·모델·MCP 확장에 열려 있습니다.
3. **Existence Leakage 차단**: 권한 밖 문서가 존재하더라도 사용자에겐 미존재 문서와 동일한 중립 기권 문구를 반환하고 내부 `QueryTrace`에만 `DENIED_ACL`을 기록합니다.
4. **LLM 비용 0원 Drift 감지**: Git CI의 `changed_paths + commit_sha` 시그널만으로 연관 문서의 신선도 저하를 결정적으로 감지합니다.

**아키텍처 결정 기록 (ADR)**:
- [ADR-001: 단일 백엔드 API 스택으로 Python (FastAPI) 선택](docs/adr/001-backend-stack.md)
- [ADR-002: Model-Agnostic Ports & 어댑터 분리](docs/adr/002-model-agnostic-ports.md)
- [ADR-003: ABAC + Scope Intersection 2축 권한 모델](docs/adr/003-abac-scope-intersection.md)

### 5. 프로젝트 디렉터리 구조

```text
knowgate/
├── src/knowgate/
│   ├── api/app.py                 # FastAPI 앱, REST/MCP 엔드포인트, 옵트인 라우트 fail-closed 등록
│   ├── domain/                    # 핵심 모델(Document, Chunk, Principal, AskResponse) & 5대 Port
│   ├── services/                  # AskService, KnowledgeService, folder_sync, jev_classifier, TraceService
│   ├── adapters/
│   │   ├── ai/                    # Gemini, OpenAI-compat, Local CLI, Deterministic, Reranker, Jev
│   │   ├── storage/               # PostgresKnowledgeRepository(Forced RLS) & InMemoryRepository
│   │   ├── connectors/            # Markdown, PDF 표 파서(pdfplumber/docling), SaaS 4종(SSRF IP 피닝)
│   │   └── freshness/             # Git Hash 기반 Code-Doc Drift 어댑터
│   ├── mcp/server.py              # MCP Streamable HTTP & stdio 서버 (ask, list, verify, report 등)
│   ├── integrations/              # 옵트인 Slack(HMAC+Ephemeral) · MS Teams(JWKS+Adaptive Card) 어댑터
│   ├── auth/                      # 이메일 코드 로그인, 개인 API 토큰, 웹 쿠키 세션, 멤버십 RBAC
│   ├── demo/                      # 로컬/데모 전용 3화면 콘솔 (/demo, 엄격 CSP)
│   ├── eval/                      # 80문항 벤치마크 러너, 로컬/회사 평가 웹 UI
│   ├── status/                    # 옵트인 운영 모니터링 대시보드 (/status, Cloudflare Access 이중 검증)
│   └── cli.py                     # knowgate CLI (sync, status, purge-archived, restore-archived, tokens, user-tags, members)
├── db/migrations/                 # 001~016 멱등 SQL 마이그레이션 (pgvector, Forced RLS, pg_trgm, Auth 등)
├── deploy/                        # 중앙 서버(Caddy TLS) & 셀프호스팅 Docker Compose, 백업·마이그레이션 도구
├── seed/ & eval_suites/           # eng_ops 시드 12종·평가 80문항, answer_targeting 회귀 세트
└── tests/                         # 620+ 단위·통합·실 PG16 Forced RLS·보안 테스트
```

---

## 빠른 시작

### 방법 0. Claude Code · Codex · Gemini에게 한 줄로 설치 맡기기 (AI 원프롬프트)

아래 문구를 **Claude Code**, **Codex CLI**, **Gemini CLI**, **Antigravity**에 그대로 붙여넣으면 설치·검증·모듈 교체 안내까지 자동으로 진행합니다.

```text
https://github.com/shaul1991/knowgate 의 docs/install-with-ai.md (Mode B: Zero-Key Docker PG16)를 따라 설치하고, /health·/demo·Forced RLS 질의까지 검증한 뒤 내 LLM이나 로컬 노트 폴더로 갈아끼우는 방법도 안내해 줘.
```

> Docker 없이 30초 Python 데모, Gemini/OpenAI/Ollama 교체, Obsidian 폴더 동기화, MIT 무료 OIDC/SSO, MCP 자동 등록 프롬프트 전체는 **[docs/install-with-ai.md](docs/install-with-ai.md)**에 정리되어 있습니다.

### 방법 1. Docker Compose 1줄 온보딩 (추천 — 클라우드·API 키·`.env` 없이 즉시 실행)

클라우드 계정이나 LLM API 키 없이도 **실제 PostgreSQL 16 (`pgvector` + Forced RLS)** + 시드 문서 10종 + `/demo` 3화면 콘솔 + `/mcp`를 명령어 한 줄로 바로 체험할 수 있습니다:

```bash
git clone https://github.com/shaul1991/knowgate.git
cd knowgate
docker compose up --build
# 브라우저에서 http://127.0.0.1:8000/demo 열기 (API: 127.0.0.1:8000, PG16: 127.0.0.1:5439)
```

> 루트 `docker-compose.yml`은 로컬 온보딩 전용(`KNOWGATE_DEPLOYMENT=local`, `KNOWGATE_AUTH_MODE=demo`, `127.0.0.1` 루프백 바인딩)입니다. 로컬 `knowgate_app` 비밀번호 기본값(`knowgate_app`)은 새 볼륨 초기화 시에만 쓰이며, 운영 배포는 반드시 엄격 Fail-Closed(`server` + `token`)인 `deploy/docker-compose.selfhost.yml` 또는 `deploy/docker-compose.server.yml`을 사용합니다.

### 방법 2. 30초 로컬 Python 데모 & `/demo` 콘솔 (Docker·API 키 없이 즉시 실행)

```bash
# 1. 가상환경 구성 및 의존성 설치
uv venv --python 3.12
uv pip install -e ".[dev]"

# 2. 전체 단위 테스트 + 80문항 벤치마크 확인
uv run pytest -q
uv run python -m knowgate.eval.runner --suite eng_ops

# 3. 로컬 데모 API + /demo 3화면 콘솔 실행 (인메모리 + eng_ops 시드 자동 로드)
uv run uvicorn knowgate.api.app:app --reload
```

브라우저에서 `http://127.0.0.1:8000/demo`를 열면 3개 화면을 바로 시연할 수 있습니다(`KNOWGATE_DEPLOYMENT=server` 또는 `token` 모드에서는 자동 **HTTP 404 fail-closed**):
1. **질의 & 인용 하이라이트**: `dev_general` / `ops_oncall` / `sec_admin` / `dev_minsu` 역할 전환 + `[chunk_id]` 클릭 시 원문 청크 강조 + 👍/👎 피드백
2. **지식 관리 & Git Drift**: 문서 생성·보관·`active`/`deprecated` 실시간 전환 + Git Drift 시그널 시뮬레이션(`stale_suspected`) + 담당자 `verify` 승인
3. **Trace & 벤치마크**: 최근 감사 트레이스 및 Naive vs KnowGate 80문항 비교표 실시간 확인

---

## 필요한 부분만 갈아끼우기 (모듈형 확장 가이드)

먼저 위 **방법 1(`docker compose up --build`)**로 전체 구조를 1분 만에 체험한 뒤, `.env.example`을 `.env`로 복사(`chmod 600 .env`)해서 **원하는 계층만 하나씩 갈아끼우고** `docker compose up -d`로 반영하세요(코드 수정 0줄):

| 계층 | 기본 Docker 온보딩 값 (키 0개) | 갈아끼울 수 있는 대상 | 교체 방법 (`.env` 수정 후 `docker compose up -d`) |
| --- | --- | --- | --- |
| **1. LLM · 임베딩** | `deterministic` (무료·오프라인) | **Gemini**, **OpenAI**, **OpenRouter**, **로컬 Ollama / vLLM**, Jev | `KNOWGATE_CHAT_PROVIDER` / `KNOWGATE_EMBED_PROVIDER` + API 키 (Ollama는 `OPENAI_BASE_URL=http://host.docker.internal:11434/v1`) |
| **2. 지식 소스** | `eng_ops` 시드 문서 10종 자동 적재 | **내 Markdown / Obsidian 폴더**, **PDF 업로드**, **Notion · Confluence · Drive · Slack** | `KNOWGATE_NOTES_DIR=/절대경로/notes` 지정 후 `docker compose exec api knowgate sync /data/notes` |
| **3. 클라이언트 · 채널** | 웹 `/demo` + 로컬 `/mcp` | **Claude Code · Codex · Gemini · Antigravity MCP**, **Slack**, **MS Teams** | `http://127.0.0.1:8000/mcp` 등록 (또는 `KNOWGATE_SLACK_BOT_ENABLED=true` / `KNOWGATE_TEAMS_BOT_ENABLED=true`) |
| **4. 인증 · SSO** | `KNOWGATE_AUTH_MODE=demo` (로컬 전용) | **Bearer 토큰**, **이메일 OTP**, **MIT 무료 OIDC/SSO** (Google · Okta · Entra ID) | `KNOWGATE_AUTH_MODE=token` + `KNOWGATE_API_TOKENS` 또는 `KNOWGATE_AUTH_OIDC_ENABLED=true` (`/demo` 자동 404 차단) |
| **5. 멀티 기기 · 운영 배포** | 단일 머신 `docker-compose.yml` | **서버 셀프호스팅 + HTTPS** (`deploy/docker-compose.selfhost.yml` / `.server.yml`) | `deploy/` 컴포즈로 전환 (`KNOWGATE_DEPLOYMENT=server`, 강력한 DB 비밀번호·TLS 적용) |

### 자주 쓰는 `.env` 교체 레시피

```bash
# 레시피 A. Gemini LLM + 임베딩으로 교체 (빠르고 저비용)
KNOWGATE_EMBED_PROVIDER=gemini
KNOWGATE_RERANK_PROVIDER=gemini
KNOWGATE_CHAT_PROVIDER=gemini
GEMINI_API_KEY=<발급받은-Gemini-키>
GEMINI_CHAT_MODEL=gemini-3.5-flash-lite
# 참고: 임베딩 프로바이더를 바꾼 뒤에는 데모 볼륨 초기화(`docker compose down -v && docker compose up -d`) 또는 노트 재동기화가 필요합니다.

# 레시피 B. 클라우드 키 없이 100% 로컬 Ollama로 교체
KNOWGATE_CHAT_PROVIDER=openai_compat
OPENAI_BASE_URL=http://host.docker.internal:11434/v1
OPENAI_API_KEY=ollama
OPENAI_CHAT_MODEL=qwen2.5:7b

# 레시피 C. 내 로컬 Markdown / Obsidian 폴더를 개인 세컨드브레인으로 연결
KNOWGATE_NOTES_DIR=/absolute/path/to/your/notes
KNOWGATE_DEFAULT_TENANT=personal
KNOWGATE_DEFAULT_WORKSPACE=main
KNOWGATE_DEFAULT_USER=me
# 적용 및 동기화:
#   docker compose up -d
#   docker compose exec api knowgate sync /data/notes --dry-run
#   docker compose exec api knowgate sync /data/notes --prune
```

---

## 실전 사용법 & 코드 예시

아래 REST 예시는 로컬 데모 모드(`uvicorn knowgate.api.app:app --reload`, `http://127.0.0.1:8000`)에서 바로 복사해 실행할 수 있습니다. 운영(`token`) 모드에서는 `X-Demo-*` 헤더 대신 `Authorization: Bearer <토큰>`을 사용합니다.

### 예시 1. REST API 권한별 질의 및 ACL 격리 확인

```bash
# 1) 일반 개발자(dev_general) — 전사 공개(L3_COMPANY) 쿠폰 정책 질문 → 인용 포함 답변
curl -sS -X POST http://127.0.0.1:8000/api/v1/ask \
  -H 'Content-Type: application/json' \
  -H 'X-Demo-User: dev_minsu' \
  -H 'X-Demo-Roles: dev_general' \
  -d '{"query": "쿠폰 정책 v2 환불 규칙 알려줘", "workspace_id": "eng-ops"}' | jq '{abstained, knowledge_layers_used, answer, citations: (.citations | map(.document_title))}'

# 2) 일반 개발자(dev_general) — 운영 전용(L2_GROUP: ops_oncall) 정산 복구 런북 질문 → 중립 기권(존재 여부 비노출)
curl -sS -X POST http://127.0.0.1:8000/api/v1/ask \
  -H 'Content-Type: application/json' \
  -H 'X-Demo-User: dev_minsu' \
  -H 'X-Demo-Roles: dev_general' \
  -d '{"query": "정산 수동 복구 런북 절차 알려줘", "workspace_id": "eng-ops"}' | jq '{abstained, abstain_reason, answer}'

# 3) 온콜 담당자(ops_oncall) + Scope(env=prod) 조건으로 동일 질문 → 근거 인용 답변
curl -sS -X POST http://127.0.0.1:8000/api/v1/ask \
  -H 'Content-Type: application/json' \
  -H 'X-Demo-User: ops_hana' \
  -H 'X-Demo-Roles: ops_oncall' \
  -d '{"query": "정산 수동 복구 런북 절차 알려줘", "workspace_id": "eng-ops", "context": {"env": "prod"}}' | jq '{abstained, knowledge_layers_used, citations: (.citations | map(.document_title))}'
```

### 예시 2. Markdown · PDF(표 포함) 업로드 및 상태 관리

```bash
# 1) JSON으로 문서 직접 등록 (sec_admin 권한 필요: 공유 문서)
curl -sS -X POST http://127.0.0.1:8000/api/v1/documents \
  -H 'Content-Type: application/json' \
  -H 'X-Demo-User: sec_lead' \
  -H 'X-Demo-Roles: sec_admin' \
  -d '{
    "title": "결제 장애 대응 SLA v2",
    "content": "# SEV-1 SLA\n최초 응답 15분 이내, 복구 목표 1시간.",
    "tier": "group",
    "allowed_roles": ["ops_oncall"],
    "scope_labels": {"env": "prod", "domain": "payments"},
    "linked_repo": "org/payment-service",
    "linked_paths": ["src/settlement/", "config/sla.yaml"],
    "workspace_id": "eng-ops"
  }' | jq '{id: .document.id, chunk_count}'

# 2) PDF(표 포함) 멀티파트 업로드 → 내장 pdfplumber가 GFM Markdown 표로 자동 변환 후 색인
curl -sS -X POST http://127.0.0.1:8000/api/v1/documents/upload \
  -H 'X-Demo-User: sec_lead' \
  -H 'X-Demo-Roles: sec_admin' \
  -F 'title=장애 등급 SLA 표' \
  -F 'tier=group' \
  -F 'allowed_roles=["ops_oncall"]' \
  -F 'file=@./sev_matrix.pdf;type=application/pdf' | jq '{doc_id: .document.id, chunk_count, pdf_meta}'

# 3) 구버전 문서를 즉시 deprecated 처리 (검색 결과에서 즉시 제외)
curl -sS -X PATCH http://127.0.0.1:8000/api/v1/documents/<DOC_ID> \
  -H 'Content-Type: application/json' \
  -H 'X-Demo-User: sec_lead' \
  -H 'X-Demo-Roles: sec_admin' \
  -d '{"status": "deprecated"}'
```

> 고급 레이아웃·스캔 PDF가 필요하면 선택 의존성 `uv pip install -e ".[docling]"` 설치 후 `extract_pdf_to_markdown(raw_bytes, engine="docling")`을 사용할 수 있습니다. 모든 엔진에서 최대 20MB · 200페이지 제한을 강제합니다.

### 예시 3. Git CI Code–Doc Drift 감지 및 담당자 검증

코드 PR이 머지될 때 GitHub Actions에서 변경 파일 경로만 보내면 연관 문서를 LLM 비용 0원으로 `stale_suspected`로 표시합니다.

```bash
# 1) CI에서 변경 파일 시그널 전송 (llm 비용 $0)
curl -sS -X POST http://127.0.0.1:8000/api/v1/signals/git-sync \
  -H 'Content-Type: application/json' \
  -H 'X-Demo-User: sec_lead' \
  -H 'X-Demo-Roles: sec_admin' \
  -d '{
    "repo": "org/payment-service",
    "commit_sha": "a1b2c3d4",
    "branch": "main",
    "is_hotfix": true,
    "pr_url": "https://github.com/org/payment-service/pull/42",
    "pr_title": "hotfix: settlement retry backoff",
    "changed_paths": ["src/settlement/retry.py"]
  }'

# 2) 담당자가 문서 검토·업데이트 후 최신 코드 SHA로 동기화 승인
curl -sS -X POST http://127.0.0.1:8000/api/v1/documents/<DOC_ID>/verify \
  -H 'Content-Type: application/json' \
  -H 'X-Demo-User: sec_lead' \
  -H 'X-Demo-Roles: sec_admin' \
  -d '{"commit_sha": "a1b2c3d4"}'
```

### 예시 4. 로컬 폴더 / Obsidian Vault 동기화 CLI

로컬 Markdown 문서(YAML frontmatter의 `title`, `tags`, `stack`, `domain`, `topics`, `aliases`, `effective_date`, `valid_until` 자동 추출)를 SHA 기반으로 증분 동기화합니다.

```markdown
---
title: Redis 장애 복구 런북
tags: [redis, incident, runbook]
effective_date: 2026-12-01
---
# 증상 및 조치
연결 풀 고갈 시 `maxclients`와 커넥션 타임아웃을 먼저 확인합니다.
```

```bash
# 변경 예정 내역 미리보기 (DB 쓰기 없음)
uv run knowgate sync ~/notes --workspace main --dry-run

# 실제 증분 동기화 + 삭제된 로컬 파일 archived 처리 (폴더를 여러 개 적을 수 있음)
uv run knowgate sync ~/notes --workspace main --prune

# 현재 색인 현황 조회 및 보관(archived) 문서 영구 정리
uv run knowgate status
uv run knowgate purge-archived --workspace main --dry-run
uv run knowgate purge-archived --workspace main --older-than-days 30

# 폴더 동기화가 잘못 보관한 문서를 묶어 되살리기 (--apply가 없으면 미리 보기, 재임베딩 없음)
uv run knowgate restore-archived ~/notes --workspace main --since 2026-01-31T09:00+09:00
```

- **대량 보관 방지**: 폴더에 문서 파일이 하나도 없는데 활성 문서가 있으면 동기화를 멈춥니다. 사라진 문서가 10건과 20%를 모두 넘으면 보관만 건너뜁니다. 직접 확인한 정리라면 이번 실행에만 `--allow-mass-archive`를 붙입니다.
- **형식 오류·읽기 실패**: 이전본을 보관하지 않고 파일 이름을 오류로 알립니다. 고칠 때까지 이전 내용이 계속 검색됩니다. 읽지 못한 파일과 폴더는 이전본이 없어도 오류로 알립니다. 이전본이 없는 형식 오류 파일은 출력의 건너뜀 목록에만 이름이 나옵니다.
- **`sync` 종료 코드**: `0` 정상, `1` 동기화했지만 보관을 건너뛰었거나 이전본을 유지했거나 읽지 못한 파일이 있음, `2` 실패한 폴더가 있음.

> **변경 안내**: `purge-archived`는 이제 기간 없이 지우지 않습니다(종료 코드 2). 예약 작업에 `--older-than-days N`(1 이상)을 넣으세요. 기간과 상관없이 모두 지우려면 `--all-ages --yes`를 함께 씁니다. 운영 규칙 `ops-archive-purge`가 꺼져 있거나(종료 코드 1) 조회에 실패하면(종료 코드 2) 지우지 않습니다. 규칙을 등록하지 않았다면 기간만 확인합니다.
>
> 전에는 종료 코드 0이던 빈 폴더, 대량 보관, 이전본이 있는 형식 오류 파일, 읽지 못한 폴더에서 `sync`가 이제 0이 아닌 코드로 끝납니다. 읽지 못한 파일이 있으면 전에는 동기화 전체가 중단됐지만 이제 나머지를 이어서 처리하고 1로 끝납니다. `rule-check`도 조회에 실패하면 0 대신 2로 답합니다. 이 명령을 감싸는 스크립트를 확인하세요.

> Python API에서 PDF까지 함께 폴더 동기화하려면 `sync_markdown_folder(knowledge_service, Path("~/docs"), include_pdf=True)`를 사용합니다.

### 예시 5. 외부 SaaS 커넥터 Python 사용법

`knowgate.adapters.connectors.saas`는 **Notion · Confluence · Google Drive · Slack 채널** 4종 커넥터와 공통 SHA-256 증분 동기화 엔진(`sync_external_source`)을 제공합니다.
- **내장 보안 가드**: HTTPS 강제, 루프백/사설/단축/정수 IP 차단, 리다이렉트 차단(`follow_redirects=False`), `connect_tcp` 1회 조회 공인 IP 피닝(DNS Rebinding TOCTOU 방어), PEM 개인키 포함 문서 자동 스킵, 상한 도달 시 `prune=True` 안전 차단.

```python
from knowgate.adapters.connectors.saas import (
    ConfluenceConnector,
    GoogleDriveConnector,
    NotionConnector,
    SlackChannelConnector,
    sync_external_source,
)
from knowgate.domain.models import KnowledgeTier

# 예: Notion 워크스페이스 증분 동기화
notion = NotionConnector(
    api_token="secret_...",
    tier=KnowledgeTier.GROUP,
    allowed_roles=["dev_general"],
)
report = sync_external_source(
    knowledge_service,
    notion,
    tenant_id="default",
    workspace_id="eng-ops",
    prune=True,
)
print(report.created, report.updated, report.unchanged, report.archived)

# Confluence / Google Drive(Docs + PDF 표) / Slack 채널 스레드도 동일 인터페이스로 연동
confluence = ConfluenceConnector(
    base_url="https://your-org.atlassian.net/wiki",
    email="bot@example.com",
    api_token="...",
    space_key="OPS",
    allowed_roles=["ops_oncall"],
)
drive = GoogleDriveConnector(access_token="...", folder_id="...", allowed_roles=["dev_general"])
slack = SlackChannelConnector(bot_token="xoxb-...", channel_id="C01234567", channel_name="ops-incident")
```

### 예시 6. 옵트인 Slack · Microsoft Teams 챗봇 어댑터

두 어댑터는 **기본 꺼짐(미설정·설정 오류 시 HTTP 404 fail-closed)**이며, 웹훅 본문 256KB 제한과 **혼합 컨텍스트 사이드채널 차단(`context_layers_seen`)**이 기본 적용됩니다.

```bash
# --- Slack 챗봇 (/integrations/slack/commands, /integrations/slack/events) ---
KNOWGATE_SLACK_BOT_ENABLED=true
KNOWGATE_SLACK_SIGNING_SECRET=<Slack App Signing Secret>
KNOWGATE_SLACK_BOT_TOKEN=<선택: xoxb-... (app_mention 응답 및 users.info 이메일 조회용)>
KNOWGATE_SLACK_USER_ROLES_JSON='{"U012AB3CD":{"user_id":"ops_hana","roles":["ops_oncall"]},"alice@example.com":["dev_general"]}'
KNOWGATE_SLACK_DEFAULT_ROLES=dev_general   # 미매핑 사용자에게 sec_admin은 자동 제거됨

# --- Microsoft Teams 챗봇 (/integrations/teams/messages) ---
KNOWGATE_TEAMS_BOT_ENABLED=true
KNOWGATE_TEAMS_APP_ID=<Azure Bot Microsoft App ID>
KNOWGATE_TEAMS_USER_ROLES_JSON='{"<aad-object-id>":{"user_id":"ops_hana","roles":["ops_oncall"]}}'
KNOWGATE_TEAMS_DEFAULT_ROLES=dev_general
```

- **Slack**: `X-Slack-Signature`(HMAC-SHA256 상수 시간 비교 + ±300초 리플레이 방어), `url_verification`, `event_id` 재전송 중복 차단, `L1_PERSONAL`·`L2_GROUP`·기권 시 자동 `ephemeral` (`chat.postEphemeral`) 전환.
- **Microsoft Teams**: Bot Framework Bearer JWT RS256 JWKS 검증(키 로테이션 + 30초 쿨다운), Adaptive Card v1.4(인용 `FactSet` + 드리프트 경고), 공용 채널에서 `L1`/`L2`/기권 발생 시 본문과 메타데이터를 숨기고 1:1 DM 안내 카드(`dm_required`)로 격리.

---

## 원격 MCP 연결

서버에 배포한 KnowGate는 `POST https://<도메인>/mcp`(MCP Streamable HTTP, JSON 응답)로 MCP 도구(`ask_knowgate`, `list_knowgate_documents`, `verify_knowgate_document`, `report_knowgate_wrong_answer`)를 제공합니다. 모든 요청에 `Authorization: Bearer <토큰>` 헤더가 필요합니다.

### 1. 토큰 받기

- **이메일 로그인을 켠 서버**: 브라우저로 `https://<도메인>/login`을 열고 허용된 메일 주소를 입력한 뒤, 메일로 받은 6자리 코드를 입력합니다. 토큰은 그 화면에 한 번만 표시되므로 바로 아래 2단계에 등록합니다. 만료되면 같은 방법으로 다시 받습니다. 같은 화면의 '내 토큰'에서 내 토큰 목록(발급·만료·마지막 사용 시각)을 보고 잃어버리거나 노출된 토큰을 직접 회수할 수 있습니다. 새 토큰 없이 관리만 하려면 코드 입력 뒤 '토큰 관리만'을 누릅니다.
- **고정 토큰 서버**: 운영자에게 개인 토큰을 받습니다.

토큰은 비밀번호와 같습니다. 채팅·메일 본문·저장소에 붙이지 않고, 셸 기록에 남지 않게 다룹니다.

```bash
# 셸 기록에 남기지 않고 현재 셸 변수로만 받기
read -rs KNOWGATE_TOKEN && export KNOWGATE_TOKEN
```

### 2. 클라이언트에 등록

이름(`knowgate`)은 자유롭게 정합니다. 여러 인스턴스를 붙이면 `knowgate-team`처럼 구분합니다.

```bash
# Claude Code: 사용자 범위(-s user)로 등록. 토큰은 ~/.claude.json에 평문으로 저장된다
claude mcp add --transport http -s user knowgate https://<도메인>/mcp \
  --header "Authorization: Bearer $KNOWGATE_TOKEN"

# Codex: 설정에는 환경변수 이름만 저장하고, 실행할 때 그 변수에서 토큰을 읽는다
codex mcp add knowgate --url https://<도메인>/mcp --bearer-token-env-var KNOWGATE_TOKEN
#   이 방식은 Codex를 실행하는 셸마다 KNOWGATE_TOKEN이 있어야 한다(셸 프로필·비밀 관리 도구로 주입).
#   토큰을 설정 파일에 직접 두려면 ~/.codex/config.toml에 다음처럼 쓴다(평문 저장).
#   [mcp_servers.knowgate]
#   url = "https://<도메인>/mcp"
#   [mcp_servers.knowgate.http_headers]
#   Authorization = "Bearer <토큰>"

# agy: 토큰이 agy 설정 파일에 평문으로 저장된다
agy mcp add --type http --header "Authorization: Bearer $KNOWGATE_TOKEN" knowgate https://<도메인>/mcp
```

### 3. 확인

```bash
claude mcp list          # knowgate: ... (HTTP) - ✓ Connected
codex mcp list
# 서버 응답만 확인(토큰을 명령줄에 쓰지 않도록 헤더를 표준입력으로 넘긴다)
printf 'Authorization: Bearer %s\n' "$KNOWGATE_TOKEN" | curl -sS -X POST https://<도메인>/mcp \
  -H @- -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

- 401: 토큰 오타·만료·회수. 이메일 로그인 서버면 다시 로그인합니다.
- 한 메일 주소로 토큰을 여러 개 받을 수 있고, 새로 받아도 기존 토큰은 회수하기 전까지 유효합니다. 쓰지 않는 토큰은 `/login`의 '내 토큰'에서 회수합니다.
- 403: 브라우저 기반 클라이언트처럼 `Origin` 헤더를 보내는 경우 서버의 `KNOWGATE_MCP_ALLOWED_ORIGINS`에 등록되어 있어야 합니다. CLI 클라이언트는 해당 없음.
- 워크스페이스가 여러 개인 서버에서는 질문할 때 `workspace_id`를 지정해야 원하는 범위에서 검색합니다.

> **변경 안내(Task Hub)**: 전에는 성공하던 `complete_task`와 `handoff_task` 호출 일부가 이제 실패합니다. Jira가 요청한 상태로 옮기지 못하면 실패합니다. 선점 중인 작업은 선점할 때 쓴 `device`와 `agent`를 똑같이 넣지 않으면 선점한 본인이어도 거부됩니다. 오류에 가능한 상태나 현재 선점자가 나오고 선점은 유지됩니다. 선점이 없거나 만료된 작업은 둘을 빼도 됩니다.
>
> 이미 끝난 티켓처럼 전환이 필요 없었으면 `transitioned_to`가 `null`입니다. 현재 Jira 상태는 새 응답 값 `status`로 확인하세요. 다른 사람의 유효한 선점을 넘으려면 새 입력 `force=true`를 씁니다. 먼저 MCP 클라이언트를 다시 연결해야 새 도구 형식을 읽습니다.

### 옵트인 MCP OAuth 2.1 (Gemini · Claude · ChatGPT 원격 웹 클라이언트)

웹/모바일 AI 클라이언트처럼 **MCP Authorization(OAuth 2.1 + RFC 9728 + RFC 8414 + PKCE S256 + RFC 8707)** 으로 연결해야 할 때는 `KNOWGATE_MCP_OAUTH_ENABLED=true`를 켭니다(기본 꺼짐: 미설정·설정 오류 시 모든 OAuth 경로는 HTTP `404` Fail-Closed).

```bash
KNOWGATE_AUTH_MODE=token
KNOWGATE_MCP_OAUTH_ENABLED=true
KNOWGATE_MCP_OAUTH_ISSUER=https://knowgate.example.com
KNOWGATE_MCP_OAUTH_SIGNING_SECRET=<32자-이상-난수>
KNOWGATE_MCP_OAUTH_CLIENT_ID=knowgate-remote-mcp
KNOWGATE_MCP_OAUTH_CLIENT_SECRET=<16자-이상-난수>
KNOWGATE_MCP_OAUTH_ALLOWED_REDIRECT_URIS=https://client.example.com/oauth/callback
# 다중 클라이언트는 KNOWGATE_MCP_OAUTH_CLIENTS_JSON 으로 추가 등록
KNOWGATE_MCP_OAUTH_SCOPES="mcp:read mcp:write"
```

- **메타데이터 탐색**: `GET /.well-known/oauth-protected-resource`(및 `/mcp` 하위 경로), `GET /.well-known/oauth-authorization-server`, `/mcp` 미인증 `401 WWW-Authenticate` `resource_metadata` 헤더를 제공합니다.
- **동의 및 소유자 인증**: `/oauth/authorize` 동의 화면에서 기존 KnowGate OIDC/이메일 로그인 세션(`__Host-knowgate-session`) 또는 기존 KnowGate API 토큰으로 승인할 수 있습니다(HMAC 서명 HttpOnly CSRF 쿠키 보호).
- **하위 호환 및 스코프**: 기존 정적 Bearer 토큰과 발급 `kg_...` 토큰은 그대로 동작하며, OAuth 액세스 토큰은 `aud=https://knowgate.example.com/mcp`와 `mcp:read`/`mcp:write` 스코프를 검증합니다.

### MCP 오답 신고 (`report_knowgate_wrong_answer`)

`ask_knowgate` 응답의 `trace_id`로 `report_knowgate_wrong_answer`를 호출합니다. HTTP와 `python -m knowgate.mcp.server` stdio에서 같은 도구를 제공합니다. token 모드 stdio는 `KNOWGATE_STDIO_TOKEN`에 유효한 개인 토큰을 설정해야 합니다.

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "tools/call",
  "params": {
    "name": "report_knowgate_wrong_answer",
    "arguments": {
      "trace_id": "00000000-0000-4000-8000-000000000001",
      "reason": "WRONG_REPOSITORY",
      "note": "질문한 저장소와 인용한 문서의 대상이 다릅니다."
    }
  }
}
```

- 예시 UUID는 실제 질의의 `trace_id`로 바꿉니다. `reason`은 필수이며 `WRONG_REPOSITORY`, `WRONG_CITATION`, `MISSING_DOC` 등의 원인 코드(공백만 있는 값 제외, 최대 64자)를 받습니다. `note`는 선택·null 가능·최대 2000자이며, 전체 답변·민감한 원문을 넣지 않습니다. trace ID는 UUID 문자열(최대 36자)입니다.
- 항상 기존 trace의 `feedback=down`만 저장합니다. 반복 신고는 동일 행의 원인·메모를 교체하고 메모 생략 시 이전 메모를 비웁니다. 동시 신고는 마지막으로 반영된 값이 남습니다. 별도 신고 행·답변 원문·DB 스키마를 추가하지 않습니다.
- 동일 tenant의 본인 trace 또는 기존 `sec_admin`만 신고할 수 있습니다. 토큰 모드는 인증된 신원, demo stdio는 인스턴스 기본 신원을 사용합니다. `user_id`·`roles`·`tenant_id`·`feedback` 같은 도구 인자를 보내도 신고 신원이나 `down` 값을 바꿀 수 없습니다.
- 성공 결과의 text JSON은 `{"reported":true,"trace_id":"…"}`뿐입니다. 없는 trace·다른 사용자의 trace·다른 tenant의 trace는 모두 `isError=true`, `Error: Trace not found`로 응답하며 원문·소유자·존재 여부를 구분해 돌려주지 않습니다.
- 기존 REST 피드백의 `up`/`down` 동작과 조회 응답은 유지됩니다. REST와 MCP의 원인·메모 길이 상한은 같습니다. 신고는 자동 재학습·문서 수정·검색 개선을 실행하지 않습니다.

---

## 운영 & 확장 설정

### 서버 배포

두 가지 구성을 제공합니다.

| 구성 | 파일 | 용도 |
| --- | --- | --- |
| 서버 + 관리형 DB | `deploy/docker-compose.server.yml`, `deploy/env.server.example` | 팀 중앙 서버. 외부 PostgreSQL(예: Supabase) + 내장 Caddy 자동 TLS. 이메일 로그인 또는 고정 토큰 |
| 자체 호스팅 | `deploy/docker-compose.selfhost.yml`, `deploy/env.selfhost.example` | 서버 1대에 KnowGate + PostgreSQL을 함께 올리고 이미 있는 리버스 프록시 네트워크에 연결. 개인·소규모용 |

중앙 서버 절차(마이그레이션 적용·백업·토큰 발급·문서 동기화)는 [deploy/README.md](deploy/README.md)에 있습니다. 자체 호스팅은 compose 파일 머리말의 실행 방법을 따르며, `migrate` 서비스가 기동할 때마다 `db/migrations/*.sql`을 적용합니다. 서버를 잃었을 때는 [자체 호스팅 복구](deploy/README.md#자체-호스팅-복구)를 따릅니다.

### 인스턴스 프로필 (개인용·회사용 분리)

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

stdio MCP 서버는 MCP 클라이언트 설정의 env에 `KNOWGATE_ENV_FILE=<프로필 절대 경로>`를 넣으면 같은 신원 기본값으로 동작합니다. 기존 질의 도구는 인자로 `user_id`·`workspace_id`를 명시하면 그 값이 우선하고, token 모드에서는 토큰에 묶인 신원이 항상 우선합니다. 오답 신고 도구는 모든 모드에서 서버 신원만 사용합니다. HTTP API는 기존처럼 헤더·요청 본문으로 신원을 받습니다.

### 임베딩 공간과 재색인

Gemini 임베딩은 검색용 taskType(질의 `RETRIEVAL_QUERY`, 문서 `RETRIEVAL_DOCUMENT`)을 기본으로 사용하며 임베딩 공간 이름은 `gemini-embedding-001+retrieval-task`입니다(`GEMINI_EMBED_TASK_TYPES=false`면 기존 `gemini-embedding-001`). 임베딩 모델이나 이 설정을 바꾸면 기존 색인과 섞이지 않도록 질의가 `Embedding space mismatch`로 차단되고, 다음 `knowgate sync`에서 폴더 문서가 자동으로 다시 임베딩됩니다. API로 업로드한 문서는 다시 업로드해야 합니다.

### 사용자 분류 태그

`dev`, `design`, `manager`, `admin` 등은 사용자 분류용 태그입니다. 한 이메일에 복수 태그를 붙일 수 있고, 로그인 전에도 등록할 수 있습니다. `admin`을 포함한 모든 태그는 권한 효과가 없습니다. 태그는 토큰 역할, 로그인, 검색 RLS, 문서 ACL에 영향을 주지 않으며 MCP 응답·외부 LLM 입력에도 포함되지 않습니다.

PostgreSQL 백엔드와 `db/migrations/004_user_tags.sql`이 필요합니다. 기존 DB에는 운영자가 별도 적용해야 합니다. 개인·회사 인스턴스는 같은 코드와 CLI를 쓰며, tenant는 신뢰하는 프로필의 `KNOWGATE_DEFAULT_TENANT`만 사용합니다(`--tenant` 옵션 없음).

```bash
KNOWGATE_ENV_FILE=.env.personal uv run knowgate user-tags set --email alice@example.com --tags dev,design
KNOWGATE_ENV_FILE=.env.personal uv run knowgate user-tags list --email alice@example.com --json
KNOWGATE_ENV_FILE=.env.personal uv run knowgate user-tags list --tag dev --json
KNOWGATE_ENV_FILE=.env.personal uv run knowgate user-tags clear --email alice@example.com
```

- `set`은 전체 집합을 원자적으로 교체하고, `clear`는 전부 지웁니다. 반복 실행해도 중복이 생기지 않습니다. 이메일과 태그는 앞뒤 공백 제거·소문자화하며, 태그 중복은 제거합니다. 태그는 영문·숫자를 단일 하이픈으로 연결한 1~63자 slug, 사용자당 최대 32개입니다. 빈 CSV 항목은 오류이며 전체 삭제에는 `clear`를 씁니다.
- `list`는 `--email` 또는 `--tag` 하나를 받습니다. 태그로 찾은 사용자도 전체 태그를 반환합니다. 이메일 오름차순 최대 100명(`--limit 1~1000`), 다음 페이지는 마지막 이메일을 `--after-email`로 넘깁니다. 세 명령 모두 `--json`을 지원합니다.
- 회사(`KNOWGATE_DEPLOYMENT=server`)에서는 이메일에 기존 `KNOWGATE_AUTH_EMAIL_DOMAINS` 정확 일치 정책을 적용합니다. DB 권한은 기존 auth store와 같이 앱 롤 전용 Forced RLS이며, tenant 격리는 모든 저장·조회 SQL의 명시적 필터로 보장합니다. DB 접속 권한이 있는 운영자용 CLI입니다.
- 동료에게는 기존 `/login` 주소와 [클라이언트 연결 절차](deploy/README.md#8-클라이언트-연결)를 공유합니다. 동료가 각자 이메일 로그인으로 본인 토큰을 발급받습니다. 태그 등록은 계정 발급·로그인 허용·문서 공유를 대신하지 않으며, 태그별 ACL이나 권한 전환을 추가하지 않습니다.

### 워크스페이스 역할 (Membership RBAC)

`KNOWGATE_AUTHZ_MODE=membership`을 설정한 인스턴스에서는 활성 멤버십과 허용 도메인 이메일이 로그인에 필요합니다. 기본값 `token_roles`에서는 기존 토큰 역할 정책을 사용합니다. 서버의 멤버십 모드에는 이메일 인증과 PostgreSQL이 필요합니다. `KNOWGATE_AUTH_TOKEN_ROLES`는 비워 둡니다.

멤버십에서 부여한 `dev`, `design`은 해당 워크스페이스와 테넌트 전체(`*`)에 부여된 역할을 합쳐 계산합니다. REST, HTTP·stdio MCP에서 접근 역할이 없는 워크스페이스의 질의·문서 접근을 거부합니다. 공유 문서 발행·검증은 기존 `sec_admin` 권한을 사용합니다. 분류 태그와 회사 관리자 권한은 별도로 관리합니다.

전환 전 `db/migrations/011_membership.sql`을 적용한 뒤 DB 접근 권한이 있는 운영자가 기존 사용자를 등록하고 역할을 지정합니다. 저장된 토큰 역할은 워크스페이스 역할로 자동 변환하지 않습니다. 기존 그룹 문서에 `dev_general` 같은 역할이 설정되어 있다면, 전환 전에 사용할 문서 ACL과 새 역할을 대조합니다.

```bash
uv run knowgate members import-preview
uv run knowgate members add --email alice@example.com --actor operator@example.com --reason "신규 등록"
uv run knowgate members grant --email alice@example.com --role dev --workspace eng-ops --actor operator@example.com --reason "개발 업무"
uv run knowgate members list --email alice@example.com
uv run knowgate members audit --email alice@example.com
```

활성 멤버십이 있는 기존 토큰에는 다음 요청부터 등록된 역할이 적용됩니다. `members revoke`로 역할을 회수하면 해당 역할을 다음 요청부터 사용할 수 없습니다. `members suspend`는 로그인·개인 토큰·웹 세션을 차단합니다. `members reactivate` 이후 새로 인증해야 합니다.

---

### 기기별 전역 지침 현황

개인 프로필에서 `/status#rules`의 **기기별 전역 지침**은 각 기기가 보낸 마지막 확인 결과를 보여 줍니다. 게시한 파일과 차이가 있으면 화면 위에 대상 기기를 표시합니다. 반영 직후에는 최근 2시간 동안 변경된 기기와 마지막 반영 건수를 확인할 수 있습니다. **상태 새로고침**은 저장된 보고를 다시 읽습니다. 운영 규칙의 활성 상태나 기기 파일에는 손대지 않습니다.

**동기화 명령 복사**를 누르고 해당 기기에서 명령을 실행하세요. 이 기능은 운영자가 별도로 설치한 로컬 도구 `~/.local/bin/ai-rules-sync`를 전제로 합니다. 도구는 현재 기기의 지침만 비교·반영하고 `--check`로는 비교만 해야 합니다. 원복 정지나 검사 실패가 있으면 먼저 그 원인을 확인하세요. KnowGate는 파일·실행기 배포나 원격 명령 실행을 담당하지 않습니다.

1. `023_ai_rule_observations.sql`과 기존 상태 페이지의 Access 인증을 준비합니다. PostgreSQL, `KNOWGATE_JEV_PROFILE=personal`, `KNOWGATE_AUTH_MODE=token`이 필요합니다.
2. 각 기기에 `kgr_`와 임의의 32바이트를 소문자 16진수로 인코딩한 값을 이어 붙인 전용 키를 둡니다. 원문은 기기에서 보호하고 서버의 `KNOWGATE_AI_RULES_DEVICES`에는 기기명과 **접두사 포함 키 전체**의 SHA-256 소문자 64자만 JSON으로 설정합니다. 예를 들어 `{"desktop":"<digest>","edge":"<digest>"}`입니다. 기기명은 영문 소문자로 시작하는 영문 소문자·숫자·하이픈 1~32자입니다. 최대 32대까지 등록할 수 있습니다.
3. 각 키는 자기 기기만 보고합니다. 여러 기기를 실제로 대조하는 보고자가 있으면 그 이름만 `KNOWGATE_AI_RULES_PUBLISHERS`에 쉼표로 구분해 지정합니다. `KNOWGATE_AI_RULES_ENABLED=true`로 켭니다. 필수 설정 누락, 잘못된 기기 목록, 중복 키, API·사용량 키 재사용 시 두 경로는 404로 닫힙니다.
4. 보고자는 HTTPS로 `POST /api/v1/ai-rules`에 전용 `Authorization: Bearer` 헤더와 `application/json` 본문을 보냅니다. 본문은 최대 4 KiB이며 기기명, 상태, 대기·적용 개수, 비교 시각과 게시 원본의 짧은 지문만 받습니다.

```json
{"observed_ms":1700000000000,"source":"0123456789ab","devices":[{"device":"desktop","state":"pending","pending":2,"applied":0}]}
```

`observed_ms`에는 실제 비교 시점의 Unix 밀리초를 넣습니다. 서버 기준 과거 10분부터 미래 1분까지 허용하며 더 오래된 보고와 같은 시각의 재전송은 무시합니다. `source`는 게시 원본 지문의 앞 12자리입니다. 확인할 수 없는 경우 `held`, `offline`, `error`에서만 `null`을 허용합니다. `pending` 상태에서만 대기 수가 1 이상이며 실제로 파일을 바꾼 `current` 보고만 `applied`에 양수를 보냅니다. 그 밖에는 0입니다.

인증된 `GET /status/api/ai-rules`에서 보고가 없거나 더 최근 배포자의 원본과 다른 기기는 **확인 필요**, 마지막 보고가 2시간을 넘으면 **오래됨**으로 표시합니다. 서버는 테넌트·기기별 최신 관측 한 건과 마지막 변경 시각·건수만 보관합니다. 기능을 끄려면 `KNOWGATE_AI_RULES_ENABLED=false`로 돌리고 사용하지 않는 키를 폐기하세요.

### 운영 규칙 이력과 개인 AI 지침

`022_operating_rule_history.sql`을 적용한 뒤 기존 접근 인증으로 `/status#rules`를 엽니다. 규칙별로 등록 또는 마지막 수정 시각을 표시합니다. **변경 이력 보기**에서 수정된 필드의 이전 값과 새 값을 비교할 수 있습니다. **전체 변경 이력**에는 삭제된 규칙도 남습니다. 시각은 한국 표준시입니다. 이력 저장을 시작하기 전의 원문은 자동 생성하지 않습니다. 제목이나 설명에 민감한 값을 입력하지 마세요. 삭제 후에도 감사 기록에 보존됩니다.

- `GET /status/api/rules/history`는 기존 상태 화면과 같은 인증을 사용합니다. `rule_id`로 규칙을 지정하고, `next_before`를 다음 요청의 `before`로 전달합니다. 한 번에 기본 20건, 최대 50건을 읽습니다.
- 관리 화면에서 수정할 때 `expected_updated_at`이 최신 버전과 다르면 서버는 409를 반환합니다. 현재 이력을 확인한 뒤 다시 편집하세요.
- **이 변경 전으로 되돌리기**를 누르면 현재 값과 그 변경 직전의 값이 나란히 표시됩니다. 활성 상태, 태그, 적용 대상 등 달라지는 항목을 확인하고 **이 버전으로 복원**을 누르세요. 복원은 수동 편집으로 기록되며 기존 이력은 보존됩니다. 복원 기록에서도 같은 방법으로 되돌릴 수 있습니다.
- **전체 변경 이력**에서 **삭제 직전으로 복원**을 선택하면 기존 ID와 등록 시각을 유지한 채 규칙을 되살립니다. 같은 키를 다시 사용했거나 더 최근 변경이 있으면 복원하지 않습니다. 등록 전 상태로 되돌려 규칙을 삭제하는 기능은 제공하지 않습니다.
- `POST /status/api/rules/{rule_id}/restore`에는 `change_id`와 현재의 `expected_updated_at`을 보냅니다. 최신 삭제를 복원할 때만 시각을 `null`로 지정합니다. 서버가 직접 저장된 이전 값을 읽습니다. 해당 규칙의 이력이 없으면 404, 버전 충돌이나 같은 내용이면 409를 반환합니다.

개인 서버의 선택 기능인 `manage_learned_rule`은 기본적으로 비활성입니다. 개인 프로필, 토큰 인증, Task Hub와 상태 페이지를 모두 사용하고 신뢰할 수 있는 소유자 전용 정적 토큰 바인딩에만 `allow_learned_rules`를 불리언 true로 지정해야 합니다. 기본 사용자와 테넌트만 지원합니다. 회사 멤버십과 워크스페이스 제한 토큰은 제외합니다. 클라이언트 이름은 인증 수단이 아닙니다.

1. 관리자가 직접 전역 규칙 `workflow-ai-rule-maintenance`를 등록합니다. 분류는 `workflow`, 대상은 `mcp`입니다. 허용하는 품질 점검의 범위와 직접 검증 절차를 명시합니다. 이 규칙을 끄면 새 저장이 차단됩니다.
2. 주 에이전트가 `get_operating_rules`로 지침을 읽고, 진행 중인 개인 작업에서 반복 가능한 점검 방법을 직접 검증한 경우에만 `action=check`로 활성 상태와 정책 버전을 확인합니다.
3. `create` 또는 `revise`에 선점한 작업 키·기기·에이전트, 정책 버전, 규칙 키, 설명, 검증 근거를 전달합니다. 기본 동작은 미리보기입니다. 확인 후 `dry_run=false`로 저장합니다. 검증 근거의 사실 여부와 의미상 중복은 에이전트가 확인해야 합니다.
4. 신규 규칙은 `learned-` 키와 제목, 좁은 태그가 필요합니다. 활성 상태의 `quality`·`mcp` 지침으로 모든 태그가 일치할 때 적용됩니다. 보완할 때는 기존 ID와 수정 시각이 필요합니다. 원문과 AI 작성 이력이 일치하는 경우에만 설명을 바꿀 수 있습니다. 관리자가 직접 편집하거나 껐다 켠 지침은 이후 자동 보완에서 제외됩니다. 삭제하거나 직접 교체한 문구도 다른 키로 다시 저장할 수 없습니다.

### 프로젝트별 요구와 결정 기록 (`record_project_log`)

소유자가 요구한 것과 AI가 정한 것을 프로젝트별로 나눠 저장하는 개인 서버용 선택 기능입니다. 설정이 없으면 도구도 없습니다. 마이그레이션 053, PostgreSQL, 개인 프로필, token 인증, Cloudflare Access로 보호하는 상태 페이지가 모두 필요합니다. 053을 먼저 적용한 뒤 켭니다. 적용하지 않고 켜면 도구가 `Internal server error`로 답합니다.

```bash
KNOWGATE_PROJECT_LOG_OWNER=owner@example.com   # 볼 수 있는 이메일 하나. KNOWGATE_STATUS_ALLOWED_EMAILS에도 있어야 합니다
KNOWGATE_PROJECT_LOG_PROJECTS='{"sample-game":"예시 게임"}'   # 받을 프로젝트 이름과 화면에 보일 이름
```

- 에이전트는 병합 직후, 소유자가 새 요구를 말하거나 앞의 요구를 바꾼 직후, 병합 없이 무엇을 정했을 때 MCP 도구 `record_project_log`를 한 번 부릅니다. 적는 법은 도구 설명과 입력 스키마에 있습니다. 도구 목록이 바뀌므로 켠 뒤에는 MCP를 다시 연결합니다.
- 기본 사용자와 기본 테넌트의 토큰만 쓸 수 있습니다. 회사 멤버십과 워크스페이스 제한 토큰은 제외합니다. 기록을 읽는 도구는 없습니다.
- 기록은 추가만 됩니다. 같은 내용을 다시 보내면 `already`, 같은 자리에 글이나 시각, 다른 칸이 다르게 오면 저장하지 않고 `different`로 답합니다. 상태는 바뀐 시각이 가장 늦은 변경을 따릅니다.
- 에이전트가 옮겨 적은 글이므로 승인 근거가 아닙니다. 검색과 `ask_knowgate` 답에 쓰이지 않고 AI 호출도 없습니다.
- 비밀값, 홈 폴더 경로, 이메일, IPv4 주소, github.com이 아닌 웹 주소의 모양이 있으면 그 호출 전체를 거절합니다. 처음 보는 모양의 비밀값과 회사 정보는 걸러 주지 못합니다.
- 설정이 잘못되면 이 기능만 꺼지고 까닭이 로그에 남습니다. 끄려면 두 설정을 지우고 `deploy/compose.sh up -d api`로 컨테이너를 다시 만듭니다. 저장한 기록은 남습니다.

### 모델별 토큰과 비용

서버 환경에서 `019_llm_token_usage.sql`까지 적용하고 `KNOWGATE_STATUS_PAGE_ENABLED=true`와 기존 Cloudflare Access 설정을 사용합니다. `/status#usage`에서 기본 테넌트의 최근 24시간, 7일, 30일을 선택합니다. 활성화 이후 KnowGate가 보낸 모델 요청을 셉니다. 질문 하나에도 분류·임베딩·재정렬·생성·재시도 등 여러 호출이 발생합니다. 라이브 점검도 실제 호출을 보내면 포함됩니다. 외부 앱 자체의 구독 한도는 조회하지 않습니다.

- 공급자와 요청 모델명으로 묶고 용도별 내역을 보여줍니다. 응답의 총 토큰을 우선하며 없으면 입력과 출력이 모두 있는 경우에만 합산합니다. Gemini의 별도 사고 토큰은 출력에 포함합니다. 임베딩은 입력만 있으면 출력 0으로 계산합니다.
- 수치가 없는 Jev, 임베딩, 텍스트 출력 CLI 등의 호출도 횟수에는 포함합니다. 실패 요청도 집계합니다. `measured_calls`는 총 토큰이 확인된 횟수, `priced_calls`는 비용을 산정한 횟수입니다. 누락 항목은 합계에서 제외하고, 전부 미상이면 API에 `null`을 반환합니다.
- 선택 설정 `KNOWGATE_USAGE_RATES='{"gemini/demo-flash":[1,2]}'`는 가상의 예시입니다. 키는 `공급자/모델`, 배열은 입력과 출력 100만 토큰당 USD 단가입니다. 호출별로 `(입력 × 입력 단가 + 출력 × 출력 단가) / 1000000`을 저장합니다. 과거 비용은 재계산하지 않습니다. 캐시 할인, 무료 할당량이나 구간별 단가를 적용하지 않아 실제 청구와 다를 수 있습니다. 추적 활성화 시 기존 질의 API는 숫자 형식을 유지하며 단가 미설정 시 채팅 비용에 0을 반환합니다. 추적과 단가를 모두 설정하지 않은 기존 설치는 이전 Gemini 계산식을 유지합니다.
- 사용량 테이블에는 본문·인증정보 없이 수치와 분류, 시각을 기록합니다. PostgreSQL은 테넌트별 강제 RLS를 적용하며 쓰기 시 주기적으로 30일 초과 데이터를 정리합니다. 메모리 모드에서는 프로세스당 최근 10,000건까지만 유지합니다. 저장 오류가 발생한 호출은 집계에서 빠질 수 있습니다.

### 자가개선 주간 리포트 (개인 서버 전용)

PostgreSQL 마이그레이션 026 및 029와 웹 빌드를 적용합니다. 개인 프로필, token 인증, Cloudflare Access로 보호하는 기존 상태 페이지가 필요합니다. `KNOWGATE_WEEKLY_OWNER`에는 상태 페이지 허용 목록 중 소유자 이메일 하나를, `KNOWGATE_WEEKLY_TENANT`에는 해당 서버의 기본 테넌트를 명시합니다. 미설정 시 경로가 등록되지 않습니다. 소유자는 `/status#weekly`(모바일 더보기 → 주간 리포트)에서 확인합니다. 조회 API `GET /status/api/weekly-reports`에는 봇 키로 접근할 수 없습니다.

#### 소유자가 직접 확인해 제출하기

개인·가족의 봇 키를 등록하지 않으면 최신 주차에 소유자용 입력란이 열립니다. 일요일 23시 KST부터 다음 일요일 23시 직전까지 각 Home에서 대상 주차의 회고를 확인하고 아래 표의 상태만 선택합니다. 주차와 결과를 확인한 뒤 출처별로 제출하세요. 같은 주차에 이미 제출한 결과는 바꿀 수 없습니다. 회고 원문을 읽거나 예약을 변경하는 연동은 없습니다.

같은 출처의 봇 접수가 활성화된 동안에는 직접 제출할 수 없습니다. 업무는 직접 제출 대상에서 제외합니다. 웹은 소유자 세션으로 `POST /status/api/weekly-reports/{source}`를 사용합니다. 브라우저의 `Sec-Fetch-Site: same-origin`과 `X-Weekly-Confirm: 1`이 필요합니다. 프록시에서 두 헤더를 보존하고 본문을 기록하지 마세요. 기존 봇 접수와 동일한 필드 제한과 중복 방지가 적용됩니다. 소유자 확인 기록은 봇 키 등록 여부와 관계없이 소유자에게만 표시됩니다.

#### 선택 사항 — 봇 직접 접수

- 각 출처에 대해 별도 허용을 받은 뒤에만 전용 키를 발급합니다. 안전한 로컬 비밀 저장소에서 `"kgw_" + secrets.token_urlsafe(32)`로 생성하고, 해당 봇에만 원본을 전달합니다. 서버의 `KNOWGATE_WEEKLY_WRITERS`에는 접두어 포함 전체 키의 SHA-256 소문자 hex만 JSON으로 설정합니다. 예시 형식은 `{"personal":"<64자리 해시>"}`입니다. 가족(family)과 업무(work)는 각각 별도 승인 전까지 생략합니다. 항목을 지우면 해당 봇이 보낸 기록은 숨겨지고 봇의 신규 접수는 차단됩니다. 선택 설정 `KNOWGATE_WEEKLY_ALIASES` 예시는 `{"personal":"개인 도우미"}`입니다. 변경 후 서버를 재시작합니다.
- 기존 일요일 23시 KST 회고의 마지막 단계에서 해당 봇 자신의 결과만 HTTPS `POST /api/v1/weekly-reports`로 보냅니다. 프록시는 이 쓰기 경로에만 전용 인증을 전달하고 본문과 인증 헤더를 기록하지 않습니다. `Authorization: Bearer <전용 키>`, `Content-Type: application/json`이 필요합니다. 리디렉션을 따르지 말고 512바이트 이하의 JSON 객체 하나만 전송합니다. 키는 명령 인자나 기록에 남기지 않습니다.
- 주차는 KST 월요일 00시부터 다음 월요일 직전까지의 ISO 주 연도와 번호입니다. 회고 대상 일요일 23시부터 접수하며 늦게 제출할 때도 원래 주차를 유지합니다. 최초 201, 같은 값 재전송 204, 다른 값 409(덮어쓰기 금지), 잘못된 필드·주차 422입니다. 일시 오류에만 같은 본문으로 재시도합니다. 조회 시점마다 주별로 집계합니다.

| 출처 | 허용 본문 예시 | 허용 값 |
|---|---|---|
| 개인 | `{"week":"2026-W51","evaluation":"stable","improvement":"restored","monthly":"not_due"}` | 4단계 평가 improved/stable/regressed/unmeasured, 5단계 개선 verified/restored/unchanged/unmeasured, 6단계 월간 보완 verified/unchanged/unmeasured/not_due |
| 가족·업무 | `{"week":"2026-W51","execution":"completed"}` | completed/skipped/failed |

각 열의 예시 필드는 모두 필수입니다. 개인 결과는 검증한 변경·복원만 표시하고 측정 근거가 없으면 unmeasured를 사용합니다. 서버는 제출 형식과 출처를 검사하며 봇의 검증을 다시 실행하지 않습니다. 원문, 이름, 산출물, 수치, 기타 식별자는 보내지 않습니다.

#### 회고 종료 시 한 번 발행하기

기존 일요일 회고가 끝나면 승인된 출처의 실행 환경에서만 설치된 `knowgate-weekly`를 한 번 호출합니다. 다음 예시는 형식 설명용입니다. 실제 대상 일요일의 KST ISO 주차와 확인한 값으로 교체합니다. 날짜가 넘어가도 전송 시각으로 주차를 다시 계산하지 않습니다.

| 실행 계정 | 명령 예시 |
|---|---|
| 개인 | `knowgate-weekly 2026-W51 unmeasured unchanged not_due` |
| 가족 | `knowgate-weekly 2026-W51 completed` |
| 업무 | `knowgate-weekly 2026-W51 skipped` |

1. 먼저 발행 권한을 분리합니다. 출처마다 독립된 POSIX 발행 계정이나 격리된 컨테이너를 사용합니다. 봇에는 해당 출처의 명령 실행만 허용하고 발행 계정의 셸·파일 읽기·환경 변경 권한은 주지 않습니다. 같은 UID의 공유 홈이나 임의 셸만 쓸 수 있다면 연결하지 않습니다.
2. 신뢰하는 관리자가 패키지를 설치하고 실제 계정 홈의 `.config/knowgate/weekly.json`을 비밀 관리 도구로 주입합니다. 계정 소유의 디렉터리(권장 0700)와 일반 파일(0600)을 사용하며 심볼릭 링크는 금지합니다. 설정은 `{"source":"personal","origin":"https://reports.example.org","token":"<전용 키>"}` 세 필드뿐입니다. 출처와 서버 해시 등록을 일치시키세요. HTTPS 공개 DNS 이름과 기본 포트만 지원합니다. 사설 IP, 프록시, 리디렉션은 허용하지 않습니다. 원본 키는 명령 인자·대화·환경 변수에 넣지 않습니다.
3. 호출 경계에서 신뢰할 수 있는 설치 경로, 정리된 환경과 고정 실행 파일을 사용합니다. 예를 들어 설치된 가상환경의 `/opt/knowgate/bin/python -I -m knowgate.weekly_publish` 뒤에 위 표의 인자만 붙입니다. 요청에는 키로 식별한 출처의 허용 필드만 들어갑니다. 별도 예약·전송 큐·자동 재시도는 없습니다.
4. 종료 코드 0은 접수(201) 또는 동일 재전송(204), 1은 접수 미확인, 2는 비활성·입력 오류·접수 거부, 3은 기존 값 충돌(409)입니다. 1에만 기존 주차와 값을 그대로 재시도합니다. 근거가 없으면 임의의 완료 상태를 보내지 않습니다. 미제출은 미측정과 별도로 표시됩니다.
5. 중단하려면 호출 권한을 회수하고 서버에서 해당 키 해시를 제거한 뒤 재시작합니다. 발행 파일을 폐기하고 필요하면 이전 패키지로 복원합니다. 조회도 끄려면 주간 소유자 설정을 제거합니다. 기존 원장과 일요일 예약은 유지합니다. 다시 허용할 때는 새 키를 등록합니다.

### 에이전트 작업별 사용량 (선택)

`/status?view=agents#usage`에서 HUB 번호를 선택하면 연결된 메인 턴과 하위 실행을 볼 수 있습니다. 역할, 실행 모델, 추론 설정, 기기와 도구별로 비교합니다. **KnowGate 호출**과 **에이전트 작업**은 서로 다른 측정 범위이므로 합산하지 않습니다. 이 기능은 기기 기록 전체를 스캔해서 서버로 보내지 않습니다.

#### 캐시 기준으로 토큰과 비용 비교하기

**에이전트 작업**에서 캐시 기준을 바꾸면 작업별 합계, 그룹 정렬, 실행 내역과 재시도 수치가 함께 바뀝니다. `/status?view=agents&task=HUB-1&window=30d&cache=exclude#usage`처럼 작업과 기간을 지정해 열 수 있습니다.

| 화면 선택 | `cache` | 합계 토큰 | 환산에 포함하는 항목 |
| --- | --- | --- | --- |
| 캐시 포함 (화면 기본값) | `all` | 입력 + 출력 | 일반 입력, 캐시 읽기, 캐시 쓰기, 출력 |
| 읽기 제외 | `exclude_read` | 입력 − 캐시 읽기 + 출력 | 일반 입력, 캐시 쓰기, 출력 |
| 읽기·쓰기 제외 | `exclude` | 입력 − 캐시 읽기 − 캐시 쓰기 + 출력 | 일반 입력, 출력 |

입력은 캐시 읽기·쓰기를 포함하며 출력에는 추론 토큰이 포함됩니다. 캐시를 제외해도 원본 적중률의 분모는 전체 입력입니다. 예를 들어 입력 100개 중 읽기 50개, 쓰기 20개, 출력 15개라면 각 합계는 115개, 65개, 45개입니다.

**API 환산액**은 조회 시점의 `KNOWGATE_ORCHESTRATION_RATES`에서 항목별 단가를 적용해 합산합니다. 수집 시점의 **기록 비용**은 그대로 유지합니다. 환산액은 보관 시간별 캐시 쓰기 요금, 긴 문맥 할증, 구독·할인 조건 등을 개별 요청에 맞춰 조정하지 않습니다. 실제 청구액이나 구독 차감량과 다를 수 있습니다.

- 제외할 캐시 수치가 없으면 그 실행은 해당 합계에서 빠집니다. 쓰기 수가 미상이라도 읽기만 뺀 토큰 수는 계산할 수 있습니다. 비용은 단가와 입력·읽기·쓰기·출력이 모두 확인된 실행만 포함합니다. 계산 가능한 실행이 없으면 `—`로 표시하고, 측정 건수와 비용 산정 건수를 따로 표시합니다.
- `GET /status/api/orchestration`에서 `cache`를 생략하면 기존 응답을 유지합니다. 지정하면 `totals`, `groups[]`, `events[]`, `minimal`, `minimal.groups[]`의 `selected`에 선택 기준의 토큰 수와 USD 환산액이 추가됩니다. 집계의 `measured`와 `priced`는 각각 계산 가능한 실행 수입니다. 지원하지 않거나 중복된 값에는 HTTP 400으로 응답합니다.

#### 최소 항목으로 기록하기

Task Hub의 선점·인계·완료 성공 응답에는 `usage_mode`가 있습니다. 알려진 개인 작업 영역이 하나일 때 `full`입니다. `area:work-meta`이거나 영역을 확정할 수 없으면 `minimal`입니다. 수집기는 전송 전에 이 값을 확인하고, 확인할 수 없으면 최소 항목만 보내세요. 서버는 수집 요청별로 외부 이슈를 조회하지 않습니다. 상세 실행을 보내는 수동 매핑에는 최소 항목 대상 작업을 넣지 마세요.

`POST /api/v1/orchestration`에 기존 기기 인증과 함께 요청마다 한 건씩 아래 JSON을 보냅니다. 최초 전송 전에 측정 건별로 임의 UUIDv4를 만들어 `Idempotency-Key` 헤더에 넣고, 재시도할 때 같은 값을 사용합니다. 같은 키로 다른 값을 보내면 409를 반환합니다. 액세스 로그에도 인증 헤더와 재시도 헤더 원문을 남기지 마세요.

```json
{"task_key":"HUB-1","model":"gpt-5-demo","effort":"high","tokens":{"input":1200,"output":80,"cached":400,"reasoning":12}}
```

입력과 출력은 필수 정수입니다. `cached`와 `cache_write`는 입력의 부분집합이며 `reasoning`은 출력에 포함됩니다. 모델 또는 추론 설정을 모르면 `unknown`을 씁니다. 입력이나 출력이 미측정이면 전송하지 않습니다. 기기명·실행 시각·역할·결과를 저장하지 않습니다. 서버 수신 시각으로 보존 기간을 정하고 중복 판정에는 재시도 키의 해시를 사용합니다.

조회 응답의 `minimal`과 화면의 **토큰만 기록한 작업**은 최근 30일 수신분을 작업·모델·추론 설정별로 묶습니다. HUB 검색과 캐시 기준은 두 영역에 공통으로 적용됩니다. 최소 기록에는 도구명이 없으므로 해당 모델의 등록 단가가 하나이거나 모두 같을 때만 조회 시점에 비용을 환산합니다. 수집 본문과 저장 항목은 그대로 유지합니다. 기간 필터와 역할·성공률·기록 비용·실행 시간은 상세 실행에만 적용됩니다. 두 형식을 읽을 수 있는 서버를 먼저 배포하세요. 이전 버전으로 복원할 때는 해당 서버에서 수집·조회 경로를 끄거나 최소 형식과 호환되는 읽기 코드를 유지해야 합니다.

#### 서버 설정

1. `020_orchestration_usage.sql`까지 순서대로 적용합니다. 기존 상태 페이지 인증과 토큰 인증을 설정합니다. 데모 인증, Cloudflare Access 미구성, 비어 있거나 유효하지 않은 기기 목록에서는 수집 경로와 조회 경로가 열리지 않습니다.
2. 기기마다 전용 키를 한 번 생성합니다. 아래 예시는 기기의 HTTPS 주소를 수정한 뒤 실행합니다. 평문 키는 소유자 전용 파일에만 저장하고 서버에는 출력된 SHA-256을 등록합니다. 기존 파일이 있으면 덮어쓰지 않습니다.

```bash
python3 - <<'PY'
import hashlib, json, os, secrets
from pathlib import Path
os.umask(0o077)
file = Path.home() / ".config/knowgate/usage.json"
file.parent.mkdir(parents=True, exist_ok=True)
token = "kgu_" + secrets.token_urlsafe(32)
with file.open("x") as out:
    json.dump({"origin": "https://example.com", "token": token}, out)
print(hashlib.sha256(token.encode()).hexdigest())
PY
```

3. 서버의 `KNOWGATE_ORCHESTRATION_DEVICES`를 `{"desktop":"<64자리 소문자 SHA-256>"}` 형태로 설정하고 API를 재시작합니다. 기기 별칭은 소문자로 시작하고 영문 소문자·숫자·하이픈으로 최대 32자입니다. 키를 폐기하려면 해당 항목을 제거하고 재시작합니다. 프록시에서 쓰기 경로에만 기기 인증을 전달하세요. 조회 경로는 기존 접근 제한을 유지합니다.
4. 비용은 CLI가 보고한 USD 추정값을 우선합니다. 미제공 시 `KNOWGATE_ORCHESTRATION_RATES`의 `도구/실행모델`별 **일반 입력, 캐시 읽기, 캐시 쓰기, 출력** 순서로 100만 토큰당 단가를 설정할 수 있습니다. 산정에 필요한 수치가 없으면 미산정입니다. 비용은 첫 저장 시 고정되며 실제 구독료나 잔여 한도를 나타내지 않습니다.

#### 기기에서 연결 후 전송

설치된 `knowgate-usage` 또는 `python -m knowgate.usage_collect`를 사용합니다. 매핑 JSON은 저장소 밖에서 기기 소유자만 읽도록 만듭니다(`chmod 600`). 아래 식별자는 예시이며 사용하는 항목만 넣습니다.

```json
{"tasks": [{
  "task_key": "HUB-123",
  "codex": [{"session": "11111111-1111-4111-8111-111111111111", "turn": "22222222-2222-4222-8222-222222222222", "phase": "implementation"}],
  "parent": {"session": "11111111-1111-4111-8111-111111111111", "turn": "22222222-2222-4222-8222-222222222222"},
  "dispatch": ["task-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
  "retry_roles": ["review-claude", "review-codex"]
}]}
```

```bash
knowgate-usage ~/.config/knowgate/tasks.json
knowgate-usage ~/.config/knowgate/tasks.json --send
```

- 첫 명령은 전송할 필드만 출력합니다. 둘째 명령을 실행할 때 매핑을 다시 읽고 종료된 실행을 HTTPS로 최대 100건씩 전송합니다. 원문, 경로, 작업 제목, 실제 세션 ID, 인증정보는 본문에 넣지 않습니다. 수집 API에서는 서버의 기본 테넌트와 키에 연결된 기기를 사용합니다.
- Codex는 `~/.codex/sessions`의 명시한 턴에서 마지막 `turn_token_usage`를 한 번 사용합니다. 대화 전체의 누계는 제외합니다. `phase`는 implementation, deployment, analysis, verification, review, other 중 하나입니다. dispatch 실행은 `~/.local/state/agent-team/evidence`의 live 작업과 실행·원본 해시를 검증합니다. Claude의 입력은 일반 입력과 캐시 읽기·쓰기를 합합니다. 추론 토큰은 출력의 일부입니다. 확인하지 못한 모델·추론 설정·금액은 화면에 — 로 표시합니다.
- 지원하는 실행 출처는 `codex`, `claude`, `antigravity`, `hermes`입니다. Hermes 등 외부 수집기는 같은 매핑에 `records` 배열로 [RunUsage](src/knowgate/domain/run_usage.py) 형식의 실행을 제공할 수 있습니다. 같은 실행에는 항상 같은 SHA-256 식별자를 사용합니다. 다른 매핑과 겹치지 않게 지정하세요. Gemini 등 공급자 토큰이 없는 기록은 미측정입니다.
- `parent`는 하위 실행을 연결할 메인 턴입니다. 재검수 등 같은 단계로 묶을 역할만 `retry_roles`에 넣으세요. 같은 매핑 안에서 시작 순으로 시도를 매기며, 일반 병렬 실행은 독립 단계입니다. 이미 전송한 매핑의 첫 dispatch ID·역할 지정·순서는 유지합니다. 실행 중인 시도도 번호를 확보하며, 상위 dispatch 실행의 식별자가 확정되지 않으면 하위 실행은 다음 수집까지 보류합니다. 동일한 재전송은 누적하지 않으며 같은 실행 또는 단계·시도의 데이터가 달라지면 해당 묶음 전체가 409로 거절됩니다.
- 기록 시각은 UTC로 정규화하며 종료 시각 기준으로 조회합니다. 30일이 지난 이벤트는 다음 저장 시 정리합니다. 조회는 최대 2만 건이며 초과 시 기간을 줄이거나 작업 번호를 지정합니다. 실행 내역은 50건씩 표시합니다. 메모리 저장 모드는 재시작 시 초기화됩니다.
- 총량은 입력과 출력이 모두 있는 실행만 더합니다. 캐시 적중률은 읽기와 입력을 모두 보고한 실행의 캐시 읽기 합을 입력 합으로 나눈 값입니다. 재시도 비용·토큰도 총량에 포함됩니다. 성공률은 현재 조회 범위 내에서 판정하며 시도별 결과와 단계별 마지막 결과를 구분합니다. 최종 단계 결과가 모두 성공한 작업을 성공으로 보고, 상위 실행 또는 판정이 빠진 작업은 분모에서 뺍니다. 모델이나 기기가 바뀐 재시도도 최종 단계는 마지막 시도 그룹에 한 번만 반영됩니다. 메인 턴의 정상 종료와 검수 판정은 별개입니다. 검수 형식 오류는 INVALID로, 출력 파일 생성 전 실패·중단은 토큰 미측정으로 표시합니다.

## 핵심 API 엔드포인트

| 메서드 & 경로 | 설명 | 인증 / 노출 조건 |
| --- | --- | --- |
| `GET /health` | 헬스체크 (`server` 모드에서는 상태만 최소화 노출) | 공개 |
| `POST /api/v1/ask` | 권한·Scope·신선도 기반 RAG 질의 및 인용 응답 | Bearer Token (또는 로컬 `X-Demo-*`) |
| `GET /api/v1/documents` | 권한 범위 내 문서 목록 조회 | Bearer Token / 로컬 데모 |
| `POST /api/v1/documents` | JSON 문서 등록 및 Contextual 청킹·색인 | 공유 문서는 `sec_admin` |
| `POST /api/v1/documents/upload` | Markdown·PDF(표→GFM 자동 변환) 멀티파트 업로드 | 공유 문서는 `sec_admin` |
| `PATCH /api/v1/documents/{id}` | 계층·권한·`active`/`deprecated`/`archived` 실시간 수정 | 소유자 또는 `sec_admin` |
| `POST /api/v1/signals/git-sync` | Git CI Code–Doc Drift 시그널 수신 (`stale_suspected`) | `sec_admin` |
| `POST /api/v1/documents/{id}/verify` | 담당자 코드 동기화 검증 완료 (`synced`) | `sec_admin` |
| `GET /api/v1/traces/{id}` · `POST .../feedback` | 질의 감사 트레이스 조회 및 👍/👎 피드백 환류 | 본인 또는 `sec_admin` |
| `GET /api/v1/evals/latest` · `GET /api/v1/evals/run` | 80문항 Baseline vs KnowGate 벤치마크 결과 | 인증 사용자 / `sec_admin` |
| `POST /mcp` | MCP Streamable HTTP (JSON-RPC 2.0) | Bearer Token 또는 OAuth 2.1 (`Origin` 검증) |
| `GET /.well-known/oauth-*` · `/oauth/authorize` · `/oauth/token` | MCP OAuth 2.1 (RFC 9728/8414/8707 + PKCE S256) | 옵트인 (기본 404) |
| `GET /demo` | 로컬 시연용 3화면 콘솔 (엄격 CSP) | `local` + `demo` 모드 전용 (그 외 404) |
| `GET /status` · `GET /status/api` | 운영 컴포넌트 라이브 점검 대시보드 | 옵트인 + Cloudflare Access JWT 이중 검증 (기본 404) |
| `POST /api/v1/orchestration` | 상세 실행 최대 100건 또는 최소 측정값 1건 저장 (128 KiB) | 기기 전용 Bearer 키 |
| `GET /status/api/orchestration?window=24h&group=task_key` | 작업·모델·역할·추론·기기·도구별 집계, 선택적 task, offset, cache | 상태 페이지와 동일 |
| `GET /status/api/usage?window=24h` | 모델·용도별 호출, 실패, 토큰, 예상 비용 (24h·7d·30d) | 상태 페이지와 동일 |
| `POST /integrations/slack/commands` · `/events` | Slack `/knowgate` · `app_mention` 웹훅 | 옵트인 + HMAC-SHA256 서명 검증 (기본 404) |
| `POST /integrations/teams/messages` | Microsoft Teams Bot Framework 웹훅 | 옵트인 + RS256 JWKS JWT 검증 (기본 404) |
| `GET /auth/oidc/login` · `/auth/oidc/callback` | MIT 무료 OIDC/SSO (PKCE S256 + RS256 JWKS + 그룹→역할) | 옵트인 (기본 404) |
| `GET /auth/oidc/rustsso/login` · `/console/status` | RustSSO 로그인으로 여는 읽기 전용 상태 콘솔 | 옵트인 + 미리 연결한 신원 (기본 404) |

---

## 테스트 및 평가

### 단위 · 실 PostgreSQL 16 (Forced RLS) 테스트

```bash
# 단위 테스트
uv run pytest -q

# 실 PG16 (pgvector) Forced RLS·마이그레이션·동시성 전체 검증 (버려도 되는 격리 클러스터만 사용)
docker run --rm -d --name kg-pg -p 127.0.0.1:55432:5432 \
  -e POSTGRES_PASSWORD=TEST_PASSWORD pgvector/pgvector:pg16
KNOWGATE_LIVE_PG_ADMIN_URL='postgresql://postgres:TEST_PASSWORD@127.0.0.1:55432/postgres' \
  uv run pytest -q
```

### 브라우저 세션 E2E 테스트

브라우저 로그인 E2E는 새 탭에서 로그인 복원과 18시간 만료 후 이메일 재인증을 검증합니다. `ego-browser`와 폐기 가능한 pgvector 클러스터를 준비한 뒤 실행합니다.

```bash
export KNOWGATE_LIVE_PG_ADMIN_URL='postgresql://postgres:TEST_PASSWORD@127.0.0.1:55432/postgres'
KNOWGATE_E2E=1 uv run --extra dev pytest -q tests/test_browser_session_e2e.py
```

### 공개 오답 회귀의 검증 범위 (`answer_targeting`)

[`eval_suites/answer_targeting`](eval_suites/answer_targeting)과 [`seed/answer_targeting`](seed/answer_targeting)은 완전히 가상인 저장소와 유사 이름 캠페인으로 대상 혼동을 재현합니다. 실제 조직·내부 경로·질문자·질의/답변 원문은 포함하지 않습니다. 별도 비공개 사례도 기존 `EvalCase` 스키마로 관리할 수 있으며 이 공개 데이터와 합치지 않습니다.

- `target-001`: 문서가 없는 `cedar-api` 질문에 `willow-api`를 대신 인용하면 실패, 근거가 없으면 기권 기대.
- `target-002`: 문서가 없는 ‘별빛여정’ 질문에 ‘별빛여름’ 캠페인을 인용하면 실패, 근거가 없으면 기권 기대.
- `target-003`: 문서가 있는 `willow-api` 질문은 해당 문서·재시도 횟수가 필요하며 다른 캠페인을 섞어 인용하면 실패.

`tests/test_answer_targeting_eval.py`는 통제된 응답으로 **평가기의 오답 판정**을 검증합니다. 기권 표시와 함께 금지된 대상을 인용해도 실패합니다. 이 테스트의 pass는 실제 retrieval·reranker·외부 LLM의 문제가 해결됐다는 뜻이 아닙니다.

```bash
python -m pytest -q tests/test_mcp_feedback.py tests/test_answer_targeting_eval.py
python -m knowgate.eval.runner --suite answer_targeting
# 버려도 되는 pgvector 클러스터를 준비한 경우에만:
python -m pytest -q -rs tests/test_live_pg_feedback.py
```

실제 결정적 어댑터로 별도 suite를 실행한 구현 시점 결과는 **1/3 통과, exit 1**입니다. `target-002`와 `target-003`에서 금지된 캠페인 인용을 검출했습니다. 실패 기대값을 완화하지 않았으며 이 suite는 남은 검색/생성 품질 문제를 드러내는 재현 자료입니다. 기존 `eng_ops` suite의 게이트와 독립입니다.

PostgreSQL과 실제 모델을 사용하는 [대상 식별 평가](docs/eval/answer-targeting-live.md)는 같은 문항을 REST와 MCP로 각각 실행합니다. 검색 후보, 리랭크 순서, 생성 여부와 인용을 비교할 수 있습니다. 폐기용 DB가 필요하며 모델 사용료가 발생할 수 있습니다.

### 로컬 평가 화면 (`review_web`)

관찰 결과를 포함한 비공개 JSONL을 준비하면 브라우저에서 사례별 기대 기준과 실제 결과를 비교하고 판정을 저장할 수 있습니다. 별도 DB를 지정하지 않으면 `~/.local/state/knowgate/evaluation/reviews.sqlite3`에 저장되며, 서버는 루프백 주소에만 바인딩합니다.

```bash
uv run python -m knowgate.eval.review_web --cases /path/to/private-cases.jsonl
```

[로컬 평가 화면](http://127.0.0.1:8765/)을 열어 관찰별 통과·실패·판단 보류와 사유를 기록합니다. 회사 인스턴스에서 실제 MCP 질의를 평가하려면 [회사 질의 평가 설정](deploy/README.md#회사-질의-평가)을 사용합니다.

---

## 기여 및 보안 정책

- 기여 가이드 및 PR 체크리스트: [CONTRIBUTING.md](CONTRIBUTING.md)
- 보안 취약점 비공개 제보 및 보안 불변식: [SECURITY.md](SECURITY.md)
- 라이선스: [MIT License](LICENSE)
