# Security Policy

## Supported Versions

Security fixes are applied to the `main` branch.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.
Instead, use GitHub **Private Vulnerability Reporting** (Security tab -> *Report a vulnerability*) so the issue can be investigated and patched before public disclosure.

Please include:
- A clear description of the vulnerability and potential impact (e.g., ACL/RLS bypass, SSRF, signature verification bypass, secret leakage).
- Minimal reproduction steps or a synthetic proof of concept (never include real production credentials or private customer data).

## Built-in Security Invariants

KnowGate follows fail-closed defaults for production (`KNOWGATE_DEPLOYMENT=server`):
- **Pre-filter ACL & Forced PostgreSQL RLS**: Unauthorized documents are excluded before LLM generation; `PostgresKnowledgeRepository` refuses superuser / `BYPASSRLS` connections by default.
- **Opt-in Surfaces Fail Closed (404)**: `/demo`, `/status`, `/integrations/slack/*`, and `/integrations/teams/*` are disabled by default and return HTTP 404 when disabled or misconfigured.
- **Outbound SSRF & DNS Rebinding Guard**: SaaS connectors and webhook adapters enforce HTTPS-only URLs, block loopback/private/non-canonical IPs, disable redirects, and pin verified public IPs per TCP connection.
- **Side-Channel Privacy in Chat Adapters**: Slack (`ephemeral`) and Teams shared channels (`dm_required`) isolate responses whenever `L1_PERSONAL` or `L2_GROUP` chunks enter the LLM context or when a query abstains.
