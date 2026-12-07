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

## 사용자 분류 태그

`dev`, `design`, `manager`, `admin` 등은 사용자 분류용 태그입니다. 한 이메일에 복수 태그를 붙일 수 있고, 로그인 전에도 등록할 수 있습니다. `admin`을 포함한 모든 태그는 권한 효과가 없습니다. 기존 토큰 `roles`·`dev_general` 접근 정책, 로그인, 검색 RLS, 문서 ACL은 그대로이며, 태그는 MCP 응답·외부 LLM 입력에도 포함되지 않습니다.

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

## 서버 배포

두 가지 구성을 제공합니다.

| 구성 | 파일 | 용도 |
| --- | --- | --- |
| 서버 + 관리형 DB | `deploy/docker-compose.server.yml`, `deploy/env.server.example` | 팀 중앙 서버. 외부 PostgreSQL(예: Supabase) + 내장 Caddy 자동 TLS. 이메일 로그인 또는 고정 토큰 |
| 자체 호스팅 | `deploy/docker-compose.selfhost.yml`, `deploy/env.selfhost.example` | 서버 1대에 KnowGate + PostgreSQL을 함께 올리고 이미 있는 리버스 프록시 네트워크에 붙인다. 개인·소규모용 |

중앙 서버 절차(마이그레이션 적용·백업·토큰 발급·문서 동기화)는 [deploy/README.md](deploy/README.md)에 있습니다. 자체 호스팅은 compose 파일 머리말의 실행 방법을 따르며, `migrate` 서비스가 기동할 때마다 `db/migrations/*.sql`을 적용합니다.

로컬 `docker compose`의 앱 롤(`knowgate_app`) 비밀번호는 `KNOWGATE_APP_DB_PASSWORD`(기본값 `knowgate_app`, 로컬 개발 전용)로 정하며, 새 볼륨을 초기화할 때만 적용됩니다. 서버에서는 개발용 기본값을 쓰지 않습니다.

## 원격 MCP 연결

서버에 배포한 KnowGate는 `POST https://<도메인>/mcp`(MCP Streamable HTTP, JSON 응답)로 MCP 도구(`ask_knowgate`, `list_knowgate_documents`, `verify_knowgate_document`)를 제공합니다. 모든 요청에 `Authorization: Bearer <토큰>` 헤더가 필요합니다.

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
- `PATCH /api/v1/documents/{id}` — 계층·권한·`active`/`deprecated` 상태 실시간 수정
- `POST /api/v1/signals/git-sync` — Git CI Code–Doc Drift 시그널 수신
- `POST /api/v1/documents/{id}/verify` — 담당자 코드 동기화 검증 완료
- `GET /api/v1/traces/{trace_id}` / `POST /api/v1/traces/{trace_id}/feedback` — 관측·감사·피드백 환류
