# Install KnowGate with AI (Claude Code · Codex · Gemini · Antigravity)

This playbook is written so **AI coding agents** (Claude Code, OpenAI Codex CLI, Gemini CLI, Google Antigravity, Cursor, etc.) can install, configure, verify, and register **KnowGate** end-to-end from a single user prompt.

---

## Copy-Paste Prompts for Users

### English Prompts

- **A. 30-Second Local Demo (No API Key, No Docker)**
  > Install https://github.com/shaul1991/knowgate following `docs/install-with-ai.md` (Mode A: Local Demo), run the test suite & 80-case benchmark, start the local server on `127.0.0.1:8000`, and verify `/health` and `/demo`.

- **B. Zero-Key Docker PG16 (`pgvector` + Forced RLS) Onboarding + Optional Modular Swap-In**
  > Install https://github.com/shaul1991/knowgate following `docs/install-with-ai.md` (Mode B: Zero-Key Docker PG16), start Docker Compose with zero API keys first, verify `/health`, `/demo`, and Forced RLS `/api/v1/ask`, then ask me which modules (Gemini/OpenAI/Ollama, local notes folder, MCP client) I want to swap in.

- **C. Personal MCP Second Brain (Sync My Obsidian / Markdown Folder)**
  > Install https://github.com/shaul1991/knowgate following `docs/install-with-ai.md` (Mode C: Personal Second Brain), index my notes folder at `~/notes` using `knowgate sync --dry-run` first and then live sync, and connect KnowGate as my MCP server.

- **D. Production Team Server with MIT-Free OIDC/SSO (Google Workspace · Okta · Entra ID)**
  > Help me deploy https://github.com/shaul1991/knowgate following `docs/install-with-ai.md` (Mode D: Production Server + OIDC SSO) and `deploy/README.md`. Verify fail-closed security defaults before starting.

### 한국어 프롬프트

- **A. 30초 로컬 데모 (API 키·Docker 불필요)**
  > `https://github.com/shaul1991/knowgate` 의 `docs/install-with-ai.md` (Mode A: Local Demo)를 따라 설치하고, 테스트와 80문항 벤치마크를 실행한 뒤 `127.0.0.1:8000`에서 `/health`와 `/demo` 동작까지 검증해 줘.

- **B. 클라우드·API 키 없는 Docker PG16 (`pgvector` + Forced RLS) 온보딩 + 모듈 교체**
  > `https://github.com/shaul1991/knowgate` 의 `docs/install-with-ai.md` (Mode B: Zero-Key Docker PG16)를 따라 API 키 없이 먼저 Docker Compose로 띄우고 `/health`·`/demo`·Forced RLS 질의를 검증한 뒤, 내가 원하는 모듈(Gemini/OpenAI/Ollama, 로컬 노트 폴더, MCP 등록)을 안전하게 교체해 줘.

- **C. 내 Obsidian / Markdown 폴더를 개인 MCP 세컨드브레인으로 연결**
  > `https://github.com/shaul1991/knowgate` 의 `docs/install-with-ai.md` (Mode C)를 따라 설치하고, 내 노트 폴더(`~/notes`)를 `--dry-run` 확인 후 동기화한 다음 MCP로 바로 검색할 수 있게 연결해 줘.

- **D. 사내 팀 서버 + MIT 무료 OIDC/SSO (Google Workspace · Okta · Entra ID)**
  > `https://github.com/shaul1991/knowgate` 의 `docs/install-with-ai.md` (Mode D)와 `deploy/README.md`를 참고해 사내 서버용 설정과 OIDC/SSO 연동 구성을 잡아줘.

---

## Agent Execution Playbook (Instructions for Claude / Codex / Gemini)

> **Security Rules for the Installing Agent**
> 1. **Never commit `.env`, `deploy/.env.*`, API keys, tokens, or `KNOWGATE_AUTH_PEPPER`** to Git.
> 2. **Never print secrets** to stdout, logs, or chat summaries. Always use `chmod 600` on `.env*` files.
> 3. **Never connect the API as a PostgreSQL `SUPERUSER` or `BYPASSRLS` role** in production; always use the non-privileged `knowgate_app` role.
> 4. Ask the user only for missing secrets/paths; verify every step with actual command outputs before reporting success.

### Step 0: Check Prerequisites & Clone

```bash
git --version
python3 --version   # Python 3.11+ required (3.12 recommended)
uv --version || curl -LsSf https://astral.sh/uv/install.sh | sh

git clone https://github.com/shaul1991/knowgate.git
cd knowgate
```

### Mode A: 30-Second Local Demo (Zero External Dependencies)

```bash
uv venv --python 3.12
uv pip install -e ".[dev]"

# Verify unit tests & 80-case RAG security benchmark
uv run pytest -q
uv run python -m knowgate.eval.runner --suite eng_ops

# Start local API + interactive /demo 3-screen console
uv run uvicorn knowgate.api.app:app --host 127.0.0.1 --port 8000
```

**Verification checklist**:
- `curl -fsS http://127.0.0.1:8000/health` returns `{"status":"ok", ...}`
- `curl -fsS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8000/demo` returns `200`
- Report `http://127.0.0.1:8000/demo` to the user.

### Mode B: Zero-Key Docker Compose Onboarding (PostgreSQL 16 `pgvector` + Forced RLS)

1. Confirm `docker compose version` works.
2. Start the full stack immediately with **zero `.env` file and zero API keys** (real PostgreSQL 16 Forced RLS + 10 auto-seeded engineering/ops docs + `/demo` + `/mcp`):

```bash
docker compose up -d --build --wait
curl -fsS http://127.0.0.1:8000/health
curl -fsS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8000/demo
docker compose exec -T api knowgate status
```

3. Verify Forced RLS access isolation on live PostgreSQL 16:
   - `dev_general` asking about `"쿠폰 정책 v2 환불 규칙 알려줘"` → `abstained: false` with citations
   - `dev_general` asking about `"정산 수동 복구 런북 절차 알려줘"` → `abstained: true` (neutral abstention, no existence leak)
   - `ops_oncall` asking about `"정산 수동 복구 런북 절차 알려줘"` → `abstained: false` with citations
4. **Optional Modular Swap-In** (only after confirming the baseline works): copy `.env.example` to `.env` (`chmod 600 .env`) and ask the user which modules they want to upgrade:
   - **LLM / Embeddings**: swap `deterministic` → `gemini` (`GEMINI_API_KEY`, `GEMINI_CHAT_MODEL=gemini-3.5-flash-lite`), `openai_compat` (OpenAI / OpenRouter / local Ollama at `http://host.docker.internal:11434/v1`)
   - **Local Notes Folder**: set `KNOWGATE_NOTES_DIR=/abs/path/to/notes`, run `docker compose up -d`, then `docker compose exec api knowgate sync /data/notes --dry-run`
   - **Auth**: flip `KNOWGATE_AUTH_MODE=token` + `KNOWGATE_API_TOKENS` or MIT-free OIDC/SSO
   - **MCP Client**: register `http://127.0.0.1:8000/mcp` (see **Step: Register MCP Client** below).

### Mode C: Personal MCP Second Brain (Local / Obsidian Markdown Folder)

1. Complete Mode B (Docker PG16) or point `KNOWGATE_DATABASE_URL` to PostgreSQL 16 `pgvector`.
2. Either mount your folder directly in Docker (`.env` with `chmod 600`):

```bash
KNOWGATE_NOTES_DIR=/absolute/path/to/your/notes
KNOWGATE_DEFAULT_TENANT=personal
KNOWGATE_DEFAULT_WORKSPACE=main
KNOWGATE_DEFAULT_USER=me
KNOWGATE_JEV_PROFILE=personal
```

3. Preview first (`--dry-run`), confirm document count with the user, then run live sync:

```bash
docker compose up -d
docker compose exec api knowgate sync /data/notes --dry-run
docker compose exec api knowgate sync /data/notes --prune
docker compose exec api knowgate status
```

> Or run via host CLI using an instance profile `.env.personal` (`KNOWGATE_ENV_FILE=.env.personal uv run knowgate sync /path/to/notes --dry-run`).

### Mode D: Production Team Server + MIT-Free OIDC/SSO

1. Choose `deploy/docker-compose.server.yml` (external PG + Caddy auto-TLS) or `deploy/docker-compose.selfhost.yml` (single-host PG + existing reverse proxy) per [`deploy/README.md`](../deploy/README.md).
2. Generate strong secrets (`openssl rand -base64 36`) for `KNOWGATE_AUTH_PEPPER` and `KNOWGATE_APP_DB_PASSWORD`.
3. Configure OIDC/SSO (Google Workspace, Okta, Microsoft Entra ID, or any standard OIDC IdP):

```bash
KNOWGATE_DEPLOYMENT=server
KNOWGATE_AUTH_MODE=token
KNOWGATE_AUTH_PEPPER=<32+-char-random-secret>
KNOWGATE_AUTH_EMAIL_DOMAINS=yourcompany.com
KNOWGATE_PUBLIC_BASE_URL=https://knowgate.yourcompany.com

# MIT-free OIDC / SSO (zero SSO tax)
KNOWGATE_AUTH_OIDC_ENABLED=true
KNOWGATE_AUTH_OIDC_PROVIDER_NAME="Company SSO"
KNOWGATE_AUTH_OIDC_ISSUER=https://accounts.google.com   # or https://your-org.okta.com/oauth2/default
KNOWGATE_AUTH_OIDC_CLIENT_ID=<oidc-client-id>
KNOWGATE_AUTH_OIDC_CLIENT_SECRET=<oidc-client-secret>
KNOWGATE_AUTH_OIDC_GROUP_ROLES_JSON='{"eng-oncall":["ops_oncall"],"engineering":["dev_general"]}'
```

4. Register the callback URL `https://knowgate.yourcompany.com/auth/oidc/callback` in the IdP console.
5. Verify fail-closed posture after startup:
   - `GET /health` → `200 {"status":"ok"}`
   - `GET /demo` → `404`
   - `POST /mcp` (without token) → `401`
   - `GET /login` → `200` with SSO button (and `GET /auth/oidc/login` → `302` to IdP with `code_challenge_method=S256`)

---

### Step: Register KnowGate in the User's AI Client (MCP)

#### Option 1: Remote HTTP MCP (`https://<domain>/mcp` or `http://127.0.0.1:8000/mcp`)

```bash
# Claude Code
claude mcp add --transport http -s user knowgate https://<domain>/mcp \
  --header "Authorization: Bearer $KNOWGATE_TOKEN"

# OpenAI Codex CLI
codex mcp add knowgate --url https://<domain>/mcp --bearer-token-env-var KNOWGATE_TOKEN

# Gemini CLI (~/.gemini/settings.json -> mcpServers)
# {
#   "mcpServers": {
#     "knowgate": {
#       "httpUrl": "https://<domain>/mcp",
#       "headers": { "Authorization": "Bearer <YOUR_TOKEN>" }
#     }
#   }
# }

# Antigravity (agy)
agy mcp add --type http --header "Authorization: Bearer $KNOWGATE_TOKEN" knowgate https://<domain>/mcp
```

#### Option 2: Local stdio MCP (No HTTP Server Required)

```bash
# Claude Code (local stdio)
claude mcp add -s user knowgate -- uv --directory /absolute/path/to/knowgate run python -m knowgate.mcp.server

# Codex CLI (local stdio)
codex mcp add knowgate -- uv --directory /absolute/path/to/knowgate run python -m knowgate.mcp.server
```

Verify connection by listing MCP tools (`ask_knowgate`, `list_knowgate_documents`, `verify_knowgate_document`, `report_knowgate_wrong_answer`).
