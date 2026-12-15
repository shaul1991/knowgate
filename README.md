# KnowGate — Production RAG Support Assistant (Work AI)

사내 지식 자산(정책서·아키텍처·장애 런북·보안 기준)을 **지식 계층(`L0`~`L4`)**, **DB 레벨 Pre-filtering 권한(PostgreSQL Forced RLS)**, **출처 인용·기권(Abstention)**, **Git Hash 기반 Code–Doc Drift 감지**로 통제하는 단일 백엔드 API 기반 프로덕션 RAG 시스템입니다.

## 핵심 설계 원칙
1. **단단한 그릇 + 지속 수정 가능한 내용물**: 지식 계층·권한·평가·관측의 틀을 먼저 세우고, 각 계층에 들어가는 문서·권한·버전(`active`/`deprecated`)은 API(`PATCH /api/v1/documents/{id}`)로 언제든 수정·관리합니다.
2. **Domain-Agnostic Core + 5대 Extension Port**: 1차는 이커머스 개발·운영(`eng-ops`)으로 시작하되 `tenant_id + workspace_id + 동적 allowed_roles[]`와 5개 Port(`Authorization`, `Connector`, `FreshnessSignal`, `ToolRegistry`, `ModelAdapter`)로 전사 부서·커넥터·MCP 확장에 열려 있습니다.
3. **보안 불변식**: 권한 밖 문서는 검색 전 단계(RLS)에서 차단하며, Existence Leakage를 막기 위해 사용자에겐 미존재 문서와 동일한 중립 기권 문구를 반환하고 내부 감사 로그에만 `DENIED_ACL`을 기록합니다.
4. **Code–Doc Drift 결정적 감지**: `POST /api/v1/signals/git-sync`로 GitHub Actions/CI의 `changed_paths + commit_sha` 시그널을 받아 LLM 비용 0원으로 `stale_suspected` 경고를 띄우고, 담당자 승인(`POST /verify`) 시 SHA를 동기화합니다.

## 아키텍처 결정 기록 (ADR)
- [ADR-001: 단일 백엔드 API 스택으로 Python (FastAPI) 선택](docs/adr/001-backend-stack.md)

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

## 30초 시연용 역할 전환 데모 콘솔 (`/demo`)

로컬 데모 모드(`KNOWGATE_DEPLOYMENT=local`, `KNOWGATE_AUTH_MODE=demo`)로 서버를 띄우면 `http://127.0.0.1:8000/demo`에서 3개 화면을 바로 시연할 수 있습니다(`KNOWGATE_DEPLOYMENT=server` 또는 `token` 모드에서는 자동 404 fail-closed).

1. **질의 & 인용 하이라이트**: `dev_general` / `ops_oncall` / `sec_admin` / `dev_minsu` 역할 전환 + `[chunk_id]` 인용 배지 클릭 시 원문 청크 강조 + 👍/👎 피드백
2. **지식 관리 & Git Drift**: 문서 `active`/`deprecated` 실시간 전환 + Git Drift 시그널 시뮬레이션(`stale_suspected`) + 담당자 `verify` 승인
3. **Trace & 벤치마크**: 최근 질의 감사 트레이스 및 Naive vs KnowGate 80문항 비교표 실시간 확인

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

### 핵심 동작 테스트

테스트를 추가할 때는 재현할 실패와 보호할 동작을 먼저 정합니다. 중요한 정책 경계는 관련 단위·통합 테스트로 검증하고, 여러 화면과 서버를 잇는 핵심 사용자 흐름은 E2E로 확인합니다. 기존 검증이 같은 실패를 잡으면 그 검증을 재사용합니다.

브라우저 로그인 E2E는 새 탭에서 로그인 복원과 18시간 만료 후 이메일로 재인증해야 화면을 다시 열 수 있는지 검증합니다. `ego-browser`와 폐기 가능한 pgvector 클러스터를 준비한 뒤 아래 명령을 실행합니다. 메일과 시간은 테스트에서 제어하며 브라우저와 DB에는 실제 요청을 보냅니다.

```bash
export KNOWGATE_LIVE_PG_ADMIN_URL='postgresql://postgres:TEST_PASSWORD@127.0.0.1:55432/postgres'
KNOWGATE_E2E=1 uv run --extra dev pytest -q tests/test_browser_session_e2e.py
```

### 변경 작업과 PR

별도 브랜치에서 작업하고 변경 범위에 필요한 검증을 실행한 뒤 커밋합니다. 브랜치를 푸시하고 `main`을 대상으로 PR을 생성해 변경 내용과 검증 결과를 남깁니다. 리뷰와 필수 검사 결과를 확인한 뒤 GitHub에서 머지합니다.

worktree를 정리할 때는 원격 `main`에 변경이 반영됐고 커밋되지 않은 작업 파일이 없는지 확인합니다. 검토할 변경이 남은 worktree는 PR과 함께 유지합니다.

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

stdio MCP 서버는 MCP 클라이언트 설정의 env에 `KNOWGATE_ENV_FILE=<프로필 절대 경로>`를 넣으면 같은 신원 기본값으로 동작합니다. 기존 질의 도구는 인자로 `user_id`·`workspace_id`를 명시하면 그 값이 우선하고, token 모드에서는 토큰에 묶인 신원이 항상 우선합니다. 오답 신고 도구는 모든 모드에서 서버 신원만 사용합니다. HTTP API는 기존처럼 헤더·요청 본문으로 신원을 받습니다.

## 사용자 분류 태그

`dev`, `design`, `manager`, `admin` 등은 사용자 분류용 태그입니다. 한 이메일에 복수 태그를 붙일 수 있고, 로그인 전에도 등록할 수 있습니다. `admin`을 포함한 모든 태그는 권한 효과가 없습니다. 태그는 토큰 역할, 로그인, 검색 RLS, 문서 ACL에 영향을 주지 않으며 MCP 응답·외부 LLM 입력에도 포함되지 않습니다.

PostgreSQL 백엔드와 새 `db/migrations/004_user_tags.sql`이 필요합니다. 기존 DB에는 운영자가 별도 적용해야 합니다. 개인·회사 인스턴스는 같은 코드와 CLI를 쓰며, tenant는 신뢰하는 프로필의 `KNOWGATE_DEFAULT_TENANT`만 사용합니다(`--tenant` 옵션 없음).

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

태그 스키마·동시성·롤백·권한 회귀의 실제 DB 검증은 **버려도 되는 격리 pgvector 클러스터**에서 실행합니다. 운영·개발 DB URL을 사용하지 않습니다.

```bash
KNOWGATE_LIVE_PG_ADMIN_URL=<격리-클러스터-superuser-URL> uv run pytest tests/test_live_pg_user_tags.py -v
```

## 워크스페이스 역할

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

## 서버 배포

두 가지 구성을 제공합니다.

| 구성 | 파일 | 용도 |
| --- | --- | --- |
| 서버 + 관리형 DB | `deploy/docker-compose.server.yml`, `deploy/env.server.example` | 팀 중앙 서버. 외부 PostgreSQL(예: Supabase) + 내장 Caddy 자동 TLS. 이메일 로그인 또는 고정 토큰 |
| 자체 호스팅 | `deploy/docker-compose.selfhost.yml`, `deploy/env.selfhost.example` | 서버 1대에 KnowGate + PostgreSQL을 함께 올리고 이미 있는 리버스 프록시 네트워크에 붙인다. 개인·소규모용 |

중앙 서버 절차(마이그레이션 적용·백업·토큰 발급·문서 동기화)는 [deploy/README.md](deploy/README.md)에 있습니다. 자체 호스팅은 compose 파일 머리말의 실행 방법을 따르며, `migrate` 서비스가 기동할 때마다 `db/migrations/*.sql`을 적용합니다.

로컬 `docker compose`의 앱 롤(`knowgate_app`) 비밀번호는 `KNOWGATE_APP_DB_PASSWORD`(기본값 `knowgate_app`, 로컬 개발 전용)로 정하며, 새 볼륨을 초기화할 때만 적용됩니다. 서버에서는 개발용 기본값을 쓰지 않습니다.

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

## 핵심 API 엔드포인트
- `POST /api/v1/ask` — 질의 실행 (`X-Demo-User`, `X-Demo-Roles` 헤더로 역할 전환)
- `POST /api/v1/documents` — 문서 등록 및 Contextual 청킹·인덱싱
- `POST /api/v1/documents/upload` — Markdown·PDF(내장 `pdfplumber` 표→GFM 변환, 선택 `knowgate[docling]`) 멀티파트 업로드
- `PATCH /api/v1/documents/{id}` — 계층·권한·`active`/`deprecated` 상태 실시간 수정
- `POST /api/v1/signals/git-sync` — Git CI Code–Doc Drift 시그널 수신
- `POST /api/v1/documents/{id}/verify` — 담당자 코드 동기화 검증 완료
- `GET /api/v1/evals/latest` — 최신 80-케이스 Baseline vs KnowGate 벤치마크 스냅샷
- `GET /api/v1/traces/{trace_id}` / `POST /api/v1/traces/{trace_id}/feedback` — 관측·감사·피드백 환류

## 외부 커넥터 & 옵트인 챗봇 어댑터
- **PDF & SaaS 커넥터**: `knowgate.adapters.connectors.pdf_parser` (`pdfplumber` 경량 기본 + 선택 `pip install 'knowgate[docling]'`) 및 `knowgate.adapters.connectors.saas` (`NotionConnector`, `ConfluenceConnector`, `GoogleDriveConnector`, `SlackChannelConnector`, SHA-256 증분 동기화·PEM 스킵·SSRF/DNS 리바인딩 IP 피닝 방어)
- **Slack 챗봇 (기본 꺼짐, 미설정 시 404 fail-closed)**:
  - `KNOWGATE_SLACK_BOT_ENABLED=true`, `KNOWGATE_SLACK_SIGNING_SECRET`, 선택 `KNOWGATE_SLACK_BOT_TOKEN`, `KNOWGATE_SLACK_USER_ROLES_JSON`
  - `POST /integrations/slack/commands` (`/knowgate`), `POST /integrations/slack/events` (`url_verification`, `app_mention`) — `X-Slack-Signature` HMAC-SHA256 + 5분 리플레이 방어, L1/L2/기권 시 자동 `ephemeral` 응답
- **Microsoft Teams 챗봇 (기본 꺼짐, 미설정 시 404 fail-closed)**:
  - `KNOWGATE_TEAMS_BOT_ENABLED=true`, `KNOWGATE_TEAMS_APP_ID`, `KNOWGATE_TEAMS_USER_ROLES_JSON`
  - `POST /integrations/teams/messages` — Bot Framework RS256 JWKS JWT 검증 + Adaptive Card v1.4 응답 (공용 채널에서 L1/L2/기권 응답은 1:1 DM 안내 카드로 격리)

## MCP 오답 신고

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

## 공개 오답 회귀의 검증 범위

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

실제 결정적 어댑터로 별도 suite를 실행한 구현 시점 결과는 **1/3 통과, exit 1**입니다. `target-002`와 `target-003`에서 금지된 캠페인 인용을 검출했습니다. 실패 기대값을 완화하지 않았으며 이 suite는 남은 검색/생성 품질 문제를 드러내는 재현 자료입니다. 기존 `eng_ops` suite의 게이트와 독립입니다. live PG 테스트는 `KNOWGATE_LIVE_PG_ADMIN_URL`로 지정한 격리 클러스터에서만 실행하며, 미설정 시 건너뜁니다.

## 로컬 평가 화면

관찰 결과를 포함한 비공개 JSONL을 준비하면 브라우저에서 사례별 기대 기준과 실제 결과를 비교하고 판정을 저장할 수 있습니다. 별도 DB를 지정하지 않으면 `~/.local/state/knowgate/evaluation/reviews.sqlite3`에 저장됩니다. 실행 서버는 이 컴퓨터의 루프백 주소에만 바인딩합니다.

```bash
uv run python -m knowgate.eval.review_web --cases /path/to/private-cases.jsonl
```

[로컬 평가 화면](http://127.0.0.1:8765/)을 열어 관찰별 통과·실패·판단 보류와 사유를 기록합니다. 사례는 기존 `EvalCase` 필드에 `expected_outcome`과 `observations`를 추가하며, 각 관찰에는 `id`, `label`, `summary`가 필요합니다. `evidence`, `baseline`, 사례의 `workspace_id`, `target_repository`, `target_url`은 선택입니다. 같은 사례·관찰 조합에 다시 저장하면 해당 판정을 수정합니다.

회사 인스턴스에서 실제 MCP 질의를 평가하려면 [회사 질의 평가 설정](deploy/README.md#회사-질의-평가)을 사용합니다.
