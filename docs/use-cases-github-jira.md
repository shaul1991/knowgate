# Using KnowGate with GitHub & Jira (Reference Architecture & 10 Use Cases)

> 🌐 **Guide**: Practical adoption playbook for solo multi-AI developers and engineering teams already using **GitHub** and **Jira**.

Instead of replacing your existing tools, **KnowGate** sits between **GitHub** (permanent source of truth for code, ADRs, runbooks, and Markdown notes) and **Jira** (task status, leases, and handoffs) to provide a **permission-first, citation-verified knowledge & task gateway** for every AI client (Claude Code, Codex CLI, Gemini CLI, Cursor, Antigravity) and team chat channel (Slack, Microsoft Teams).

---

## 1. Three-Layer Reference Architecture

```mermaid
flowchart TB
    subgraph SSoT["GitHub (Source of Truth)"]
        Code["Application Code & PRs"]
        Docs["ADRs · Runbooks · Markdown Notes"]
        Actions["GitHub Actions (5-Line git-sync)"]
    end

    subgraph Gateway["KnowGate (PG16 Forced RLS + MCP + Status Rules)"]
        Sync["Incremental Sync (Path Auto-Tags + SHA + PDF Tables)"]
        Drift["Zero-LLM-Cost Code-Doc Drift"]
        Ask["Permission-First RAG (Forced RLS + Citations + Neutral Abstention)"]
        Rules["/status Operating Rules & Telemetry"]
    end

    subgraph State["Jira (Task Hub State Engine)"]
        Issues["Issues · Sprints · Cross-Device Leases"]
    end

    subgraph Clients["AI Coding Agents & Team Channels"]
        AI["Claude Code · Codex · Gemini · Cursor · Antigravity (/mcp)"]
        Chat["Slack (auto-ephemeral) · MS Teams (DM-guarded)"]
    end

    Code --> Actions -->|"POST /api/v1/signals/git-sync ($0)"| Drift
    Docs -->|"knowgate sync / GitHub Write-Through"| Sync
    Sync --> Ask
    Drift --> Ask
    Issues <-->|"list / get_context / claim / handoff / complete"| Ask
    Issues -->|"complete_task -> auto worklog RAG"| Ask
    Ask <--> AI
    Ask <--> Chat
    Rules -.->|"Toggle & track operational standards"| Gateway
```

---

## 2. Built-In GitHub & Jira Integration Options

| Option | Env / Endpoint | What It Does Out of the Box |
| --- | --- | --- |
| **Zero-Cost Code–Doc Drift** | `POST /api/v1/signals/git-sync` + `verify_knowgate_document` | GitHub Actions sends changed file paths on push; matching docs flip to `stale_suspected` with warning banners until verified ($0 LLM cost) |
| **GitHub Write-Through Memory** | `KNOWGATE_MEMORY_WRITE_ENABLED=true`, `KNOWGATE_MEMORY_GITHUB_TOKEN`, `KNOWGATE_MEMORY_GITHUB_REPOS` | MCP `save_memory` indexes immediately into PostgreSQL AND commits Markdown back to your GitHub repo (works even in read-only containers) |
| **Jira Cloud Task Hub MCP** | `KNOWGATE_TASK_HUB_ENABLED=true`, `KNOWGATE_JIRA_*` | Exposes `list_tasks`, `get_task_context`, `create_task`, `claim_task` (device/agent lease), `handoff_task`, and `complete_task` over `/mcp` |
| **Verified Completion & Handoff** | `complete_task`, `handoff_task` | Succeed only after Jira makes the requested transition; otherwise the call fails with the available statuses and the lease stays. While a task is claimed, pass the same `device` and `agent` that claimed it: leaving them out is refused even for the holder, and another holder's lease needs `force=true`. Calling `complete_task` again finishes the remaining steps without duplicating follow-ups. See the [compatibility note](../README.md#6-connect-ai-coding-agents-via-remote-mcp-mcp) |
| **Linked Follow-Up Issues** | `KNOWGATE_JIRA_FOLLOWUP_LINK_TYPE` (default `Relates`) | Follow-ups created by `complete_task` are linked to the source issue in Jira. The source shows the link type's outward text and the follow-up its inward text, so a custom type can tell them apart. Leave empty to skip linking; if linking fails, the task still completes and `linked_to_source` is `false` |
| **Completed Worklog Auto-RAG** | `KNOWGATE_TASK_HUB_RECORD_TO_KNOWLEDGE=true` | Every `complete_task` summary & artifact link is automatically indexed into RAG so completed tickets become searchable institutional memory |
| **Path-Aware Auto-Tagging** | `knowgate sync <dir> --prune` | Extracts YAML frontmatter tags + relative directory slugs (`devices/macbook/setup.md` → `devices`, `macbook`) and `YYYY-MM-DD` dates automatically |
| **Requests & Decisions Log** | `KNOWGATE_PROJECT_LOG_OWNER`, `KNOWGATE_PROJECT_LOG_PROJECTS` | MCP `record_project_log` stores what the owner asked for and what an AI decided, per project, without any AI call. Records are not searchable and never count as an approval. Needs PostgreSQL, the personal profile, token authentication and the `/status` page |
| **`/status` Operating Rules UI** | `KNOWGATE_STATUS_PAGE_ENABLED=true` + `/status/api/rules` | Manage, toggle ON/OFF, edit, and delete operational rules directly in the Cloudflare-Access-protected `/status` dashboard |

`save_memory` compares the body of the GitHub file with the last saved version before it writes. If the body was edited elsewhere, nothing is saved, and the response (`"saved": false, "conflict": "github_changed"`) explains how to accept the edit and retry. When GitHub is unreachable or a configured classifier gives no verdict, the note is saved in PostgreSQL only and the response sets `github_deferred`. List such notes with `knowgate memory-publish` and commit them with `--apply`. Notes without a classifier verdict must be read and named first: `--id <document-id>` prints the text, and adding `--apply` commits it. Front matter is regenerated on every save, and a file deleted on GitHub is created again.

---

## 3. Ten Concrete Use Cases

### Engineering Teams (GitHub + Jira)

1. **Instant Stale-Runbook Alerts on PR Merge ($0 LLM Cost)**
   - Add [`.github/workflows/knowgate-drift.yml`](../.github/workflows/knowgate-drift.yml) (5-line step) to application repos.
   - When `src/refund/**` changes on `main`, linked runbooks automatically receive a `stale_suspected` warning banner in AI & Slack answers until a maintainer updates the doc and calls `verify_knowgate_document`.

2. **One-Call Ticket Context Injection (`get_task_context`)**
   - Before writing code on `PROJ-123`, Claude Code / Codex / Gemini calls `get_task_context("PROJ-123")`.
   - KnowGate returns the Jira description, prior handoff summary, and related ADRs/postmortems from RAG in one round-trip.

3. **Role-Isolated AI Assistance Without Enterprise Paywalls (MIT SSO + Forced RLS)**
   - Contractors, general developers, on-call SREs, and security admins authenticate via MIT-free OIDC/SSO (Google Workspace, Okta, Entra ID).
   - PostgreSQL 16 Forced RLS prevents unauthorized roles from retrieving restricted `L2_GROUP` runbooks or `L1_PERSONAL` notes — returning neutral abstention with zero existence leakage.

4. **Side-Channel-Safe Slack & MS Teams Support Bots**
   - Public L3 policy answers post in-channel (`in_channel`), while any L1/L2 or mixed-context answer automatically downgrades to `ephemeral` (Slack) or `dm_required` (Teams).

5. **Real-Time Architecture & Error-Code Enforcement During PR Authoring**
   - Sync `docs/` on every merge; AI agents query `ask_knowgate` over `/mcp` for error-code dictionaries, migration rules, and SLA tables (including uploaded PDFs parsed into GFM tables via `pdfplumber`).

6. **Institutional Memory That Writes Itself (`complete_task` → Worklog RAG)**
   - When engineers close tasks via `complete_task` with PR links and verified metrics, future questions like *"Why did we cap the DB pool at 5?"* retrieve the exact ticket key, PR, and evidence.

### Solo Multi-AI & Multi-Device Developers (Personal Second Brain)

7. **Cross-AI / Cross-Device Relay Handoffs**
   - Acquire with `claim_task(task_key, device, agent, lease_id)`, using a new UUID for each acquisition. Use the same UUID to renew and to hand off or complete. After handoff or expiry, read `get_task_context` and acquire with a fresh UUID. Older clients can continue using device and agent for claims made without a UUID.

8. **Vendor-Lock-Free Obsidian / GitHub Second Brain**
   - Mount your notes via `KNOWGATE_NOTES_DIR` or sync from a private GitHub repo; use `save_memory` so new decisions are indexed immediately in PostgreSQL AND committed to GitHub Markdown.

9. **Evidence-Backed Career Notes & Annual Reviews**
   - Completed Jira worklogs and timestamped notes accumulate verified metrics, architecture trade-offs, and troubleshooting outcomes for frictionless resume/review drafting.

10. **Zero-Friction Day 1 → Day 30 Adoption Path**
    - **Day 1**: `docker compose up --build` (zero cloud, zero API keys, live PG16 Forced RLS + `/demo`).
    - **Day 3**: Swap in Gemini / OpenAI / local Ollama + mount `KNOWGATE_NOTES_DIR` + connect `/mcp`.
    - **Day 7**: Enable Jira Task Hub + GitHub `git-sync` drift + `save_memory` write-through.
    - **Day 30**: Move to `deploy/docker-compose.selfhost.yml` with OIDC SSO, Slack/Teams bots, and `/status` Operating Rules.

### Retrying Personal Task Hub calls

| Operation | Client behavior |
|---|---|
| Create | Add a UUID `request_id` to `create_task`, for example `{"title":"Review example","request_id":"61f96062-70f2-472e-84ed-667803564243"}`. On an uncertain response, repeat the same input with the same ID. If Jira search has not caught up, the server reports an unconfirmed creation and allows another lookup with the same ID. An unresolved reservation may need manual investigation. |
| Handoff or completion | Pass the original device, agent, and lease UUID. If the response is lost, read `get_task_context` and retry with identical inputs, including the original follow-ups. A released or expired UUID cannot change the task. An identical completed call returns its recorded result and reuses a successful worklog document. A failed worklog index can retry, and `knowledge_pending` indicates an attempt is still in progress. An unresolved attempt after a process interruption needs manual investigation. A task with session lease history needs a fresh claim before another handoff or completion can change it. |
| Completion evidence | Include `verification: {"result":"passed","check":"Regression suite","references":["test-report.txt"]}`. A failed or skipped check leaves the task open. Jira status and the `completion` record are separate. A receipt with `current: false` predates a later claim. The server records the caller's verification without running the referenced checks. Older calls can omit verification, which leaves the field empty. |
| Operating guidance | Retrieve active guidance with `get_operating_rules`. Jira descriptions, comments, handoff text, and `related_knowledge` provide context. Retrieval results carry provenance and cannot supply approval. |

Keyed creation uses persistent receipts with the PostgreSQL backend. The memory backend keeps them until restart. Completion follow-ups and finish comments use receipts to reconcile an uncertain Jira response. Retry the same inputs and give Jira time to show the original comment. The retry checks the request, the comment, and the recorded Jira status. An accepted transition name can differ from that status. If Jira has since moved elsewhere, or the original comment is missing or edited, the task stays claimed for manual review. A pending finish receipt from a version that did not record this context also requires manual review. Jira and PostgreSQL commit separately, so a process or connection loss can still leave Jira writes without a local receipt.

---

## 4. Quick Configuration Templates

### Jira Task Hub + GitHub Write-Through (`.env` snippet)

```bash
KNOWGATE_TASK_HUB_ENABLED=true
KNOWGATE_JIRA_BASE_URL=https://your-org.atlassian.net
KNOWGATE_JIRA_EMAIL=you@example.com
KNOWGATE_JIRA_API_TOKEN=<jira-api-token>
KNOWGATE_JIRA_DEFAULT_PROJECT=HUB
KNOWGATE_TASK_HUB_RECORD_TO_KNOWLEDGE=true

KNOWGATE_MEMORY_WRITE_ENABLED=true
KNOWGATE_MEMORY_GITHUB_TOKEN=<fine-grained-github-pat>
KNOWGATE_MEMORY_GITHUB_REPOS='{"main":"your-user/knowledge"}'
```

### Operational Hygiene Best Practices (Recommended `/status` Rules)

1. **Archive Purge Schedule**: Periodically run `knowgate purge-archived --older-than-days 14` + `VACUUM ANALYZE document_chunks` so stale archived chunks do not bloat vector/FTS retrieval latency.
2. **Read Before Writing**: Query `ask_knowgate` before starting non-trivial tasks, and persist durable decisions via `save_memory`.
3. **Fast Incremental Sync**: Run lightweight Git HEAD change detection (e.g., every 5 minutes) and invoke `knowgate sync --prune` only when commits change.
4. **Monitor Citation Abstentions**: Track `UNSUPPORTED_CLAIM` rates in `query_traces` and `/status` to keep prompt/citation quality high.
