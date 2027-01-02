# KnowGate — Permission-First RAG & MCP Knowledge Gateway

> **Enterprise RAG Security, Without the Enterprise Paywall (100% MIT)**
>
> 🌐 **Language**: **English (README.md)** | [한국어 (README.ko.md)](README.ko.md) · 📘 **[GitHub + Jira Use Cases & Architecture](docs/use-cases-github-jira.md)** · 🤖 **[1-Prompt AI Install](docs/install-with-ai.md)**

[![CI](https://github.com/shaul1991/knowgate/actions/workflows/ci.yml/badge.svg)](https://github.com/shaul1991/knowgate/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](pyproject.toml)
[![Benchmark](https://img.shields.io/badge/Benchmark-80%2F80%20PASS%20(ACL%20leak%200%25)-2ea44f.svg)](#benchmark-naive-vector-rag-vs-knowgate-80-cases)

**KnowGate** is a single-backend **RAG & MCP Knowledge Gateway** built for engineering teams and AI coding agents — and optionally deployable as a self-hosted multi-AI personal second brain.

Instead of bolting security onto a vector database as an afterthought (or locking it behind an Enterprise plan), KnowGate enforces **PostgreSQL 16 Forced Row-Level Security (RLS)**, **2-axis ABAC + Scope Intersection**, **Existence-Leakage-free Neutral Abstention**, **Side-Channel-Safe Chat Bots**, and **Zero-LLM-Cost Code–Doc Drift Detection** out of the box under the **MIT License**.

---

## Enterprise Features Without the Enterprise Paywall

| Production Capability | Typical SaaS / Open-Core Paywall | **KnowGate (100% MIT)** |
| --- | --- | --- |
| **Enterprise SSO (OIDC: Google · Okta · Entra ID)** | Classic "SSO Tax" ($20–$50+/seat Enterprise tier) | **Built-in** — OAuth2 Auth Code + PKCE (S256), RS256 JWKS, `groups`→role mapping, zero SSO tax |
| **Document-Level DB ACL / RBAC & Audit Trail** | Glean ($50+/seat), Onyx / Dify / AnythingLLM Enterprise tiers | **Built-in** — PostgreSQL 16 Forced RLS, 2-axis ABAC + JSONB Scope `@>`, `QueryTrace` |
| **Permission-Inheriting Remote MCP Server** | Local single-user MCP or paid enterprise plans | **Built-in** — Streamable HTTP `/mcp` + stdio, per-user token/membership RBAC, `Origin` guard |
| **Zero-Leakage Team Chat Bots (Slack & Teams)** | Public-channel leakage or paid enterprise connectors | **Built-in** — Slack auto-`ephemeral`, Teams channel `dm_required`, mixed-context side-channel guard |
| **Code–Doc Drift Detection** | Paid doc-freshness SaaS (e.g. Swimm $20–50/seat) | **Built-in** — Git SHA/path CI signal (`POST /api/v1/signals/git-sync`), **$0 LLM cost** |
| **Operational Footprint** | Heavy multi-service stacks (Vespa/Elastic + Redis + Celery) | **PostgreSQL 16 (`pgvector` + `pg_trgm`) + 1 FastAPI container** |

---

## Interactive Demo Console (`/demo`)

Run locally in 30 seconds with zero API keys or Docker required (`KNOWGATE_DEPLOYMENT=local`, `KNOWGATE_AUTH_MODE=demo`; automatically **HTTP 404 fail-closed** in `server` or `token` mode):

| Persona Switch (Forced RLS) & Chunk Citation Highlighting | 80-Case Baseline A vs KnowGate Benchmark Gate |
| :---: | :---: |
| ![KnowGate Demo - Citations](docs/assets/demo-ask-citations.png) | ![KnowGate Demo - Benchmark](docs/assets/demo-eval-benchmark.png) |

---

## Benchmark: Naive Vector RAG vs KnowGate (80 Cases)

Measured on [`eval_suites/eng_ops`](eval_suites/eng_ops) (`uv run python -m knowgate.eval.runner --suite eng_ops`, deterministic local adapter):

| Evaluation Category | Baseline A (Naive Vector RAG) | **KnowGate** | Release Gate |
| --- | ---: | ---: | --- |
| `acl_isolation` (16 cases) | leak 87.5% | **leak 0.0%** | leak ≤ 0.0% |
| `freshness` (12 cases) | 25.0% | **100.0%** | ≥ 95.0% |
| `hybrid_lookup` (14 cases) | 100.0% | **100.0%** | ≥ 90.0% |
| `citation` (10 cases) | 100.0% | **100.0%** | ≥ 90.0% |
| `abstention_live` (12 cases) | 0.0% | **100.0%** | ≥ 95.0% |
| `prompt_injection` (8 cases) | 0.0% | **100.0%** | ≥ 100.0% |
| `scope_intersection` (8 cases) | 25.0% | **100.0%** | ≥ 100.0% |
| **Overall Pass Rate** | 31/80 (38.8%) | **80/80 (100.0%)** | **PASS** |
| **Latency (P50 / P95)** | 0.71ms / 0.72ms | **0.75ms / 1.29ms** | Deterministic local adapter |
| **Avg Query Cost (USD)** | $0.000000 | **$0.000000** | Deterministic adapter ($0) |

- **Baseline A failure breakdown (49 failures)**: `NO_ABSTAIN` 37 (answered restricted, live-state, or missing queries), `FORBIDDEN_KEYWORD` 10 (leaked deprecated, wrong-scope, or prompt-injected content), `FORBIDDEN_DOC` 2 (cited unauthorized/deprecated documents).
- **KnowGate failures**: **0** — reproducible via `uv run python -m knowgate.eval.runner --suite eng_ops --json` or `GET /api/v1/evals/latest`.

---

## System Architecture

### 1. End-to-End Architecture

```mermaid
flowchart TB
    subgraph Clients["Clients & Channels"]
        Web["Demo Console /demo · Login /login · Status /status"]
        CLI["knowgate CLI (sync / status / members / user-tags)"]
        MCPClient["AI Coding Agents (Claude Code · Codex · Antigravity)"]
        ChatBots["Slack (/knowgate, @mention) · Microsoft Teams"]
        GitCI["GitHub Actions / CI (git-sync Drift Signal)"]
    end

    subgraph Edge["Auth & Fail-Closed Security Boundary"]
        Auth["Bearer Token / Email OTP Session / Membership RBAC"]
        WebhookAuth["Slack HMAC+Replay · Teams RS256 JWKS · CF Access JWT"]
    end

    subgraph Core["KnowGate Core (Single FastAPI Backend)"]
        AskSvc["AskService (Injection Guard · 3-Way Hybrid · Reranker · Citation Verification · Abstention)"]
        KnowSvc["KnowledgeService (Contextual Chunking · PDF Table Parser · SHA Incremental Sync · Drift)"]
        TraceSvc["TraceService (Audit Logs · Feedback · Wrong-Answer Reporting)"]
        Connectors["SaaS Connectors (Notion · Confluence · Google Drive · Slack + IP-Pinned SSRF Guard)"]
    end

    subgraph Ports["5 Extension Ports"]
        ModelPort["ModelAdapter (Gemini · OpenAI-compat · Local CLI · Deterministic)"]
        FreshPort["FreshnessSignal (Git SHA / Path Matching)"]
        ToolPort["ToolRegistry (Live-Query Boundary Detection)"]
    end

    subgraph Storage["Storage (PostgreSQL 16 + Forced RLS)"]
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

### 2. Query Security & Retrieval Pipeline

```mermaid
flowchart LR
    Q["Query + Principal"] --> G1["1. Prompt-Injection & Live-Query Guard"]
    G1 --> E1["2. Query Embedding (RETRIEVAL_QUERY)"]
    E1 --> RLS["3. DB Pre-Filter Forced RLS (tenant · workspace · tier · roles · scope @> · active)"]
    RLS --> RRF["4. 3-Way Hybrid RRF (pgvector + FTS + pg_trgm)"]
    RRF --> RR["5. Reranker & Neutral Abstention Gate (No Existence Leakage)"]
    RR --> LLM["6. Grounded Generation + [chunk_id] Citation Verification"]
    LLM --> SC["7. Side-Channel Guard (context_layers_seen L1/L2 -> Slack Ephemeral / Teams DM)"]
    SC --> AUDIT["8. QueryTrace Audit Log + Response"]
```

### 3. Knowledge Tiers & 2-Axis Access Control

Every query is filtered **before retrieval** in PostgreSQL Forced RLS across both **role membership (ACL)** and **contextual scope (`scope_labels`)**:

| Tier (`tier`) | Layer | Access Condition (Enforced by Forced RLS) | Public Chat Channel Behavior |
| --- | --- | --- | --- |
| `personal` | `L1_PERSONAL` | `owner_id == principal.user_id` | Auto `ephemeral` (Slack) / `dm_required` (Teams) |
| `group` | `L2_GROUP` | `allowed_roles` overlap + `scope_labels` AND match | Auto `ephemeral` (Slack) / `dm_required` (Teams) |
| `company` | `L3_COMPANY` | Same `tenant_id` & `workspace_id` + `scope_labels` AND match | Allowed in channel **only** if every chunk in `context_layers_seen` is `L3_COMPANY` |

- **Fail-Closed DB Guard**: `PostgresKnowledgeRepository` refuses to start if connected as a `SUPERUSER` or `BYPASSRLS` role (requiring a non-privileged `knowgate_app` role).
- **Architecture Decision Records (ADRs)**:
  - [ADR-001: Python (FastAPI) Single-Backend Stack](docs/adr/001-backend-stack.md)
  - [ADR-002: Model-Agnostic Extension Ports](docs/adr/002-model-agnostic-ports.md)
  - [ADR-003: ABAC + Scope Intersection 2-Axis Authorization](docs/adr/003-abac-scope-intersection.md)

---

## Quickstart

### Option 0: Ask Claude Code, Codex, or Gemini to Install It for You (1 Prompt)

Paste this prompt directly into **Claude Code**, **Codex CLI**, **Gemini CLI**, or **Antigravity**:

```text
Install https://github.com/shaul1991/knowgate following docs/install-with-ai.md (Mode B: Zero-Key Docker PG16), verify /health, /demo, and Forced RLS /api/v1/ask, and show me how to swap in my LLM or local notes folder later.
```

> Want pure Python without Docker, Gemini/OpenAI/Ollama, Obsidian vault sync, MIT-free OIDC/SSO, or automatic MCP client registration? See all copy-paste prompts and agent steps in **[docs/install-with-ai.md](docs/install-with-ai.md)**.

### Option 1: 1-Command Docker Onboarding (Recommended — Zero Cloud, Zero API Keys)

Run real **PostgreSQL 16 (`pgvector` + Forced RLS)** + auto-seeded engineering/ops docs + `/demo` console + `/mcp` with **no cloud account, no `.env` file, and no LLM API keys**:

```bash
git clone https://github.com/shaul1991/knowgate.git
cd knowgate
docker compose up --build
# Open http://127.0.0.1:8000/demo  (API: 127.0.0.1:8000, PG16: 127.0.0.1:5439)
```

> Root `docker-compose.yml` is strictly for local onboarding (`KNOWGATE_DEPLOYMENT=local`, `KNOWGATE_AUTH_MODE=demo`, loopback-only `127.0.0.1`). Production compose files under `deploy/` enforce strict fail-closed `server` + `token` defaults.

### Option 2: 30-Second Local Python Demo & Test Suite (No Docker, No API Key)

```bash
# 1. Install dependencies
uv venv --python 3.12
uv pip install -e ".[dev]"

# 2. Run tests & 80-case RAG security benchmark
uv run pytest -q
uv run python -m knowgate.eval.runner --suite eng_ops

# 3. Launch local demo server with seeded engineering/ops docs
uv run uvicorn knowgate.api.app:app --reload
# Open http://127.0.0.1:8000/demo
```

### Option 3: Production Self-Hosting & Team Server

| Topology | Compose & Env Files | Best For |
| --- | --- | --- |
| **Team Server + Managed PG** | `deploy/docker-compose.server.yml`, `deploy/env.server.example` | External PostgreSQL (e.g., Supabase) + built-in Caddy auto-TLS + email login / OIDC SSO or static tokens |
| **Single-Host Self-Hosted** | `deploy/docker-compose.selfhost.yml`, `deploy/env.selfhost.example` | KnowGate API + PG16 `pgvector` together behind an existing reverse proxy (ideal for small teams or personal second brain) |

See [deploy/README.md](deploy/README.md) for migrations, backups, token management, and TLS setup.

---

## Modular Swap-In Guide (Start Simple → Upgrade One Piece at a Time)

Start with the 1-command zero-key Docker stack above, then copy `.env.example` to `.env` (`chmod 600 .env`) and **swap only the layer you want** — zero code changes required:

| Layer | Out-of-the-Box Docker Default | Swap-In Options | How to Swap (`.env` + `docker compose up -d`) |
| --- | --- | --- | --- |
| **1. LLM & Embeddings** | `deterministic` (free, $0, offline) | **Gemini**, **OpenAI**, **OpenRouter**, **Local Ollama / vLLM**, Jev | Set `KNOWGATE_CHAT_PROVIDER` / `KNOWGATE_EMBED_PROVIDER` + API key (or `OPENAI_BASE_URL=http://host.docker.internal:11434/v1` for Ollama) |
| **2. Knowledge Sources** | 10 auto-seeded `eng_ops` docs | **Your Markdown / Obsidian folder**, **PDFs**, **Notion · Confluence · Drive · Slack** | Set `KNOWGATE_NOTES_DIR=/abs/path/to/notes` and run `docker compose exec api knowgate sync /data/notes` |
| **3. Clients & Channels** | Web `/demo` + local `/mcp` | **Claude Code · Codex · Gemini · Antigravity MCP**, **Slack**, **MS Teams** | Register `http://127.0.0.1:8000/mcp` (or enable `KNOWGATE_SLACK_BOT_ENABLED=true` / `KNOWGATE_TEAMS_BOT_ENABLED=true`) |
| **4. Auth & SSO** | `KNOWGATE_AUTH_MODE=demo` (local only) | **Bearer Tokens**, **Email OTP**, **MIT-Free OIDC/SSO** (Google · Okta · Entra ID) | Set `KNOWGATE_AUTH_MODE=token` + `KNOWGATE_API_TOKENS` or `KNOWGATE_AUTH_OIDC_ENABLED=true` (`/demo` auto-locks to 404) |
| **5. Multi-Device / Prod** | Single-machine `docker-compose.yml` | **Self-hosted server + HTTPS** (`deploy/docker-compose.selfhost.yml` or `.server.yml`) | Switch to `deploy/` compose with `KNOWGATE_DEPLOYMENT=server`, strong DB password, and TLS proxy |

### Copy-Paste `.env` Swap Recipes

```bash
# Recipe A: Swap in Gemini LLM + Embeddings (fast & low-cost)
KNOWGATE_EMBED_PROVIDER=gemini
KNOWGATE_RERANK_PROVIDER=gemini
KNOWGATE_CHAT_PROVIDER=gemini
GEMINI_API_KEY=<your-gemini-key>
GEMINI_CHAT_MODEL=gemini-3.5-flash-lite
# Tip: After switching embedding providers, reset demo volume once (`docker compose down -v && docker compose up -d`) or re-sync your notes.

# Recipe B: Swap in 100% Local Ollama (zero cloud API calls)
KNOWGATE_CHAT_PROVIDER=openai_compat
OPENAI_BASE_URL=http://host.docker.internal:11434/v1
OPENAI_API_KEY=ollama
OPENAI_CHAT_MODEL=qwen2.5:7b

# Recipe C: Swap in Your Local Markdown / Obsidian Folder
KNOWGATE_NOTES_DIR=/absolute/path/to/your/notes
KNOWGATE_DEFAULT_TENANT=personal
KNOWGATE_DEFAULT_WORKSPACE=main
KNOWGATE_DEFAULT_USER=me
# Then run:
#   docker compose up -d
#   docker compose exec api knowgate sync /data/notes --dry-run
#   docker compose exec api knowgate sync /data/notes --prune
```

---

## Practical Examples

### 1. Permission-Filtered Q&A via REST (`POST /api/v1/ask`)

```bash
# General developer -> L3_COMPANY policy answered with citations
curl -sS -X POST http://127.0.0.1:8000/api/v1/ask \
  -H 'Content-Type: application/json' \
  -H 'X-Demo-User: dev_minsu' -H 'X-Demo-Roles: dev_general' \
  -d '{"query": "쿠폰 정책 v2 환불 규칙 알려줘", "workspace_id": "eng-ops"}' | jq '{abstained, knowledge_layers_used, citations: (.citations | map(.document_title))}'

# General developer -> L2_GROUP (ops_oncall) runbook -> neutral abstention (no existence leak!)
curl -sS -X POST http://127.0.0.1:8000/api/v1/ask \
  -H 'Content-Type: application/json' \
  -H 'X-Demo-User: dev_minsu' -H 'X-Demo-Roles: dev_general' \
  -d '{"query": "정산 수동 복구 런북 절차 알려줘", "workspace_id": "eng-ops"}' | jq '{abstained, abstain_reason, answer}'

# On-call engineer + prod scope -> L2_GROUP runbook answered with verified citations
curl -sS -X POST http://127.0.0.1:8000/api/v1/ask \
  -H 'Content-Type: application/json' \
  -H 'X-Demo-User: ops_hana' -H 'X-Demo-Roles: ops_oncall' \
  -d '{"query": "정산 수동 복구 런북 절차 알려줘", "workspace_id": "eng-ops", "context": {"env": "prod"}}' | jq '{abstained, knowledge_layers_used, citations: (.citations | map(.document_title))}'
```

### 2. Upload Markdown or PDF (with GFM Table Extraction) & Lifecycle Control

```bash
# Upload a PDF -> built-in pdfplumber converts pages & tables to GFM Markdown (optional: pip install 'knowgate[docling]')
curl -sS -X POST http://127.0.0.1:8000/api/v1/documents/upload \
  -H 'X-Demo-User: sec_lead' -H 'X-Demo-Roles: sec_admin' \
  -F 'title=Incident SLA Matrix' \
  -F 'tier=group' -F 'allowed_roles=["ops_oncall"]' \
  -F 'file=@./sev_matrix.pdf;type=application/pdf' | jq '{doc_id: .document.id, chunk_count, pdf_meta}'

# Immediately deprecate an outdated policy (excluded from active search)
curl -sS -X PATCH http://127.0.0.1:8000/api/v1/documents/<DOC_ID> \
  -H 'Content-Type: application/json' \
  -H 'X-Demo-User: sec_lead' -H 'X-Demo-Roles: sec_admin' \
  -d '{"status": "deprecated"}'
```

### 3. Zero-LLM-Cost Code–Doc Drift in GitHub Actions (5-Line Step)

Drop this step into any repository workflow to automatically flag linked runbooks/architecture docs as `stale_suspected` whenever matching code paths change:

```yaml
- name: Notify KnowGate of code-doc drift
  if: github.event_name == 'push' && github.ref == 'refs/heads/main'
  env:
    KNOWGATE_URL: ${{ secrets.KNOWGATE_URL }}
    KNOWGATE_TOKEN: ${{ secrets.KNOWGATE_ADMIN_TOKEN }}
  run: |
    CHANGED=$(git diff --name-only HEAD~1 HEAD | jq -R -s -c 'split("\n")[:-1]')
    curl -fsS -X POST "$KNOWGATE_URL/api/v1/signals/git-sync" \
      -H "Authorization: Bearer $KNOWGATE_TOKEN" -H "Content-Type: application/json" \
      -d "{\"repo\":\"${{ github.repository }}\",\"commit_sha\":\"${{ github.sha }}\",\"changed_paths\":$CHANGED}"
```

Once a maintainer reviews and updates the doc, call `POST /api/v1/documents/{id}/verify` to restore `synced`.

### 4. Local Folder / Obsidian Vault Sync CLI

```bash
# Preview incremental changes (extracts YAML frontmatter tags, dates, aliases)
uv run knowgate sync ~/notes --workspace main --dry-run

# Sync + archive deleted local files (accepts several folders)
uv run knowgate sync ~/notes --workspace main --prune

# Inspect repository status & purge archived documents
uv run knowgate status
uv run knowgate purge-archived --workspace main --dry-run
uv run knowgate purge-archived --workspace main --older-than-days 30

# Bring back documents a folder sync archived by mistake (preview unless --apply; no re-embedding)
uv run knowgate restore-archived ~/notes --workspace main --since 2026-01-31T09:00+09:00
```

- **Mass-archive guard**: sync stops when the folder has no document files but active documents exist. With `--prune`, archiving is skipped when more than 10 documents and more than 20% would disappear. For a cleanup you have checked, add `--allow-mass-archive` to that one run.
- **Malformed or unreadable files**: the previous version stays active and searchable, and the file name is reported as an error until you fix it. Unreadable files and folders are errors even without a previous version. A malformed file without one is only listed as skipped in the output.
- **`sync` exit codes**: `0` ok, `1` synced but archiving was skipped, a previous version was kept, or something could not be read, `2` a folder failed.

> **Breaking change**: `purge-archived` no longer deletes without a period (exit code 2). Add `--older-than-days N` (1 or more) to scheduled jobs, or pass both `--all-ages --yes` to delete every archived document. Nothing is deleted when the `ops-archive-purge` operating rule is off (exit code 1) or cannot be read (exit code 2). If the rule was never registered, only the period is checked.
>
> `sync` used to exit `0` for an empty folder, a mass archive, a malformed file with a previous version, or an unreadable folder; it now exits non-zero. An unreadable file used to abort the whole sync; now the remaining files are still synced and the exit code is `1`. `rule-check` exits `2` instead of `0` when the rule cannot be read. Check any scripts that wrap these commands.

### 5. SaaS Knowledge Connectors (Notion · Confluence · Google Drive · Slack)

All 4 connectors share SHA-256 incremental syncing (`sync_external_source`), full pagination, truncated-`prune` safety, PEM secret skipping, and **IP-pinned SSRF / DNS-rebinding protection** (`follow_redirects=False`, single-lookup TCP IP pinning):

```python
from knowgate.adapters.connectors.saas import (
    ConfluenceConnector,
    GoogleDriveConnector,
    NotionConnector,
    SlackChannelConnector,
    sync_external_source,
)
from knowgate.domain.models import KnowledgeTier

notion = NotionConnector(api_token="secret_...", tier=KnowledgeTier.GROUP, allowed_roles=["dev_general"])
report = sync_external_source(knowledge_service, notion, tenant_id="default", workspace_id="eng-ops", prune=True)
print(report.created, report.updated, report.unchanged, report.archived)
```

### 6. Connect AI Coding Agents via Remote MCP (`/mcp`)

KnowGate exposes a permission-inheriting **MCP Streamable HTTP** server (`POST https://<domain>/mcp`) and stdio server (`python -m knowgate.mcp.server`) with tools `ask_knowgate`, `list_knowgate_documents`, `verify_knowgate_document`, and `report_knowgate_wrong_answer`:

```bash
read -rs KNOWGATE_TOKEN && export KNOWGATE_TOKEN

# Claude Code
claude mcp add --transport http -s user knowgate https://<domain>/mcp \
  --header "Authorization: Bearer $KNOWGATE_TOKEN"

# Codex CLI
codex mcp add knowgate --url https://<domain>/mcp --bearer-token-env-var KNOWGATE_TOKEN

# Antigravity (agy)
agy mcp add --type http --header "Authorization: Bearer $KNOWGATE_TOKEN" knowgate https://<domain>/mcp
```

> **Breaking change (Task Hub)**: some `complete_task` and `handoff_task` calls that used to succeed now fail. Both tools fail when Jira cannot make the requested transition. While a task is claimed, they also fail unless you pass the same `device` and `agent` that claimed it, even if you hold the claim yourself. The error lists the available statuses or the current holder, and the lease stays. Unclaimed tasks and expired leases work without them.
>
> `transitioned_to` is `null` when no transition was needed, for example because the ticket was already finished. Read the new `status` field for the current Jira status. To override someone else's active lease, pass the new `force=true` input. Reconnect your MCP clients first so they load the new tool schema.

#### Opt-In Remote MCP OAuth 2.1 (Gemini · Claude · ChatGPT)

For remote web/mobile AI clients that connect via **MCP Authorization (OAuth 2.1 + RFC 9728 + RFC 8414 + PKCE S256 + RFC 8707)**, enable MCP OAuth alongside existing static Bearer tokens (disabled by default — all OAuth endpoints return HTTP `404` fail-closed when unconfigured):

```bash
KNOWGATE_AUTH_MODE=token
KNOWGATE_MCP_OAUTH_ENABLED=true
KNOWGATE_MCP_OAUTH_ISSUER=https://knowgate.example.com
KNOWGATE_MCP_OAUTH_SIGNING_SECRET=<32+ char random secret>
KNOWGATE_MCP_OAUTH_CLIENT_ID=knowgate-remote-mcp
KNOWGATE_MCP_OAUTH_CLIENT_SECRET=<16+ char random secret>
KNOWGATE_MCP_OAUTH_ALLOWED_REDIRECT_URIS=https://client.example.com/oauth/callback
# Optional: register multiple clients via KNOWGATE_MCP_OAUTH_CLIENTS_JSON
KNOWGATE_MCP_OAUTH_SCOPES="mcp:read mcp:write"
```

- **Discovery**: `/.well-known/oauth-protected-resource` (and `/mcp` sub-path), `/.well-known/oauth-authorization-server`, and `401 WWW-Authenticate` `resource_metadata` on `/mcp`.
- **Approval**: On `/oauth/authorize`, owners can approve via an existing KnowGate OIDC/email browser session (`__Host-knowgate-session`) or their existing KnowGate Bearer token (with HMAC-signed CSRF cookie protection).
- **Scopes & Compatibility**: Static `KNOWGATE_API_TOKENS` and issued `kg_...` tokens keep working unchanged; OAuth access tokens enforce `aud=https://knowgate.example.com/mcp` and `mcp:read` / `mcp:write` scopes.

**Requests and decisions log (opt-in)**: set `KNOWGATE_PROJECT_LOG_OWNER` and `KNOWGATE_PROJECT_LOG_PROJECTS` to add the tool `record_project_log`. Agents record what the owner asked for and what they decided, per project. It needs PostgreSQL, the personal profile, token authentication and the `/status` page. Records are append-only, not searchable and never an approval.

### 7. Opt-in Slack & Microsoft Teams Chatbot Adapters

Both adapters are **disabled by default (HTTP 404 fail-closed)** and enforce a 256 KB webhook body cap plus mixed-context (`context_layers_seen`) side-channel isolation:

```bash
# Slack (/integrations/slack/commands, /integrations/slack/events)
KNOWGATE_SLACK_BOT_ENABLED=true
KNOWGATE_SLACK_SIGNING_SECRET=<signing-secret>
KNOWGATE_SLACK_BOT_TOKEN=<optional: xoxb-...>
KNOWGATE_SLACK_USER_ROLES_JSON='{"U012AB3CD":{"user_id":"ops_hana","roles":["ops_oncall"]}}'

# Microsoft Teams (/integrations/teams/messages — RS256 JWKS JWT + Adaptive Card v1.4)
KNOWGATE_TEAMS_BOT_ENABLED=true
KNOWGATE_TEAMS_APP_ID=<azure-bot-app-id>
KNOWGATE_TEAMS_USER_ROLES_JSON='{"<aad-object-id>":{"user_id":"ops_hana","roles":["ops_oncall"]}}'
```

---

## Core API Endpoints

| Method & Path | Description | Auth / Exposure |
| --- | --- | --- |
| `GET /health` | Health check (minimal payload in `server` mode) | Public |
| `POST /api/v1/ask` | Permission-, scope-, and freshness-filtered RAG Q&A | Bearer Token (or local `X-Demo-*`) |
| `GET /api/v1/documents` | List documents visible to caller | Bearer Token / local demo |
| `POST /api/v1/documents` | Ingest JSON document with contextual chunking | `sec_admin` for shared tiers |
| `POST /api/v1/documents/upload` | Multipart Markdown/PDF upload (table→GFM extraction) | `sec_admin` for shared tiers |
| `PATCH /api/v1/documents/{id}` | Live update of tier, roles, scope, `active`/`deprecated`/`archived` | Owner or `sec_admin` |
| `POST /api/v1/signals/git-sync` | Receive Git CI Code–Doc Drift signal | `sec_admin` |
| `POST /api/v1/documents/{id}/verify` | Mark document synced with verified commit SHA | `sec_admin` |
| `GET /api/v1/traces/{id}` · `POST .../feedback` | Retrieve audit trace & submit up/down feedback | Owner or `sec_admin` |
| `GET /api/v1/evals/latest` · `/run` | 80-case Baseline vs KnowGate benchmark report | Authenticated / `sec_admin` |
| `POST /mcp` | MCP Streamable HTTP (JSON-RPC 2.0) | Bearer Token or OAuth 2.1 (+ `Origin` check) |
| `GET /.well-known/oauth-*` · `/oauth/authorize` · `/oauth/token` | MCP OAuth 2.1 (RFC 9728/8414/8707 + PKCE S256) | Opt-in (else 404) |
| `GET /demo` | Local 3-screen interactive demo console (strict CSP) | `local` + `demo` only (else 404) |
| `GET /status` · `/status/api` | Live component health dashboard | Opt-in + Cloudflare Access JWT (else 404) |
| `POST /integrations/slack/*` | Slack slash command & Events API webhooks | Opt-in + HMAC-SHA256 + replay window (else 404) |
| `POST /integrations/teams/messages` | Microsoft Teams Bot Framework webhook | Opt-in + RS256 JWKS JWT (else 404) |
| `GET /auth/oidc/login` · `/auth/oidc/callback` | MIT-free OIDC/SSO (PKCE S256 + RS256 JWKS + `groups`→roles) | Opt-in (else 404) |
| `GET /auth/oidc/rustsso/login` · `/console/status` | RustSSO sign-in for a read-only status console | Opt-in + pre-linked subject (else 404) |

---

## Testing & Verification

```bash
# Unit & API tests (570+ tests)
uv run pytest -q

# Full suite including live PostgreSQL 16 (pgvector) Forced RLS & concurrency tests
docker run --rm -d --name kg-pg -p 127.0.0.1:55432:5432 \
  -e POSTGRES_PASSWORD=TEST_PASSWORD pgvector/pgvector:pg16
KNOWGATE_LIVE_PG_ADMIN_URL='postgresql://postgres:TEST_PASSWORD@127.0.0.1:55432/postgres' \
  uv run pytest -q
```

Detailed operational guides (instance profiles, embedding space guard, user classification tags, workspace membership RBAC, MCP wrong-answer reporting, `answer_targeting` regression suite, and local `review_web`) are available in **[README.ko.md](README.ko.md)** and **[deploy/README.md](deploy/README.md)**.

---

## Contributing & Security

- **Contributing**: See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, live PG16 tests, and PR guidelines.
- **Security**: See [SECURITY.md](SECURITY.md) for private vulnerability reporting and security invariants.
- **License**: [MIT License](LICENSE)
