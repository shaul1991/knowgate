# Bitwarden Credential Approval Relay — Spec & Setup Guide

Channel-neutral approval relay hosted inside KnowGate (`/approvals`) paired with a local macOS Blind-Fill Credential Broker (`tools/bw-broker/`).

- **Phase 1**: Resend email one-time action link + local `bw-broker` (`exec` & `ego-browser` `fill-browser`).
- **Owner access**: [Web inbox, Web Push and native credential migration](approval-inbox.md). Rotate the Expo app credential before updating the server.

---

## 1. Security Invariants

1. **Zero-Secret Relay**: KnowGate never accepts, stores, or logs passwords, TOTP seeds, or `BW_SESSION` values. All create/notice endpoints forbid extra fields (`extra="forbid"`) and reject secret patterns in metadata.
2. **Opt-In Fail-Closed**: Disabled by default (`KNOWGATE_APPROVAL_RELAY_ENABLED=false` -> HTTP `404`). In `server` mode, `/approvals` requires `KNOWGATE_AUTH_MODE=token`, an `https://` `APPROVAL_PUBLIC_BASE_URL` (or `KNOWGATE_PUBLIC_BASE_URL`), and a 32+ character pepper (`APPROVAL_TOKEN_PEPPER` or `KNOWGATE_AUTH_PEPPER`); otherwise routes are not registered (`404`). With the approval inbox on, a pepper or passkey pin that does not match has the same effect, and the container health check fails (see [Mismatched pepper or pin](approval-inbox.md#mismatched-pepper-or-pin)).
3. **Caller / Owner Scoping**: Request creation, audit notices, requester checks and wait routes require either a static token with `"allow_approvals": true`, a user listed in `APPROVAL_ALLOWED_USERS` (in `KNOWGATE_DEFAULT_TENANT`), or—when `APPROVAL_ALLOWED_USERS` is unset—the instance owner (`KNOWGATE_DEFAULT_USER`) or `sec_admin` role. Non-owner users receive `403` and cannot trigger emails to `APPROVAL_TO_EMAIL`.
4. **Prefetcher-Safe Email Links**: `GET /approvals/{id}?token=...` is strictly read-only and never mutates state. Decisions require explicit `POST /approvals/{id}/decide`.
5. **One-Time Action Tokens**: 256-bit CSPRNG token stored only as HMAC-SHA256 / SHA-256 hash, compared in constant time (`hmac.compare_digest`), consumed atomically (`409` on replay, `410` on expiry).
6. **Forced RLS**: PostgreSQL tables `public.approval_requests` and `public.approval_devices` (`db/migrations/025_approval_relay.sql`) enforce Forced RLS (`NULLIF(current_setting('app.tenant_id', true), '')`) for `knowgate_app` with `PUBLIC` and Supabase API roles revoked.
7. **Local Blind Fill**: `bw-broker` keeps Bitwarden credentials in memory only, fetches secrets/TOTP strictly *after* human approval (or pre-use `auto` audit notice), reuses a mode-scoped `(mode, item_name, target)` 10m permission only while the relay's own record confirms it, enforces `allowed_collection_ids` / `allowed_folder_ids` and HTTPS-only browser fill (loopback `http://` exempt), supports macOS Keychain `BW_SESSION` storage (`bw-broker unlock` / `bw-broker lock`) via `/usr/bin/security -i` stdin with zero plaintext files or argv secrets, injects `BW_SESSION` strictly into the `bw` subprocess, strips broker env vars from both `exec` and `ego-browser` subprocesses, scrubs raw + Basic Auth `base64(user:pass)` + URL/JSON-encoded secrets from child output, and pipes browser fill scripts to `ego-browser nodejs` via `stdin`.

### What the broker does and does not protect against

`bw-broker` prevents mistakes by cooperating agents. It does not stop malicious software running under the same OS account, which can reach the unlocked vault, the policy file and the relay token without going through the broker.

| Situation | Result |
| --- | --- |
| Item set to `auto`, and at least one channel accepts the notice | Runs without asking |
| Item set to `auto`, but every channel fails or none is configured | Stops before reading the secret |
| Item set to `ask`, with a 10m grant confirmed by the relay | Runs without asking again |
| Item set to `ask`, with a 10m grant the relay does not confirm | Requests a new approval |
| Relay unreachable or returning an error | Stops before reading the secret |
| `exec` on an item with a registered address under a `deny` domain | Stops before asking or notifying |
| `default_policy: auto` | Policy file is rejected and every use stops |

- Automatic-use notices go out by email and Expo push, not Web Push. With no registered mobile app, an email outage alone stops every `auto` item. Acceptance by a channel does not prove that the notice was delivered or read.
- For `exec`, `deny` domains are compared with the addresses registered on the Bitwarden item, by exact host or `*.` wildcard. While any `deny` domain is configured, an address that is not a plain host or URL, such as a regular expression, also stops `exec`. `ask` domain rules apply only to `fill-browser`. An item with no registered address has nothing to compare and follows its item rule.
- `--target` is a free-text label for approval and audit and is not used for that check. The broker cannot limit which hosts the command actually contacts.

---

## 2. Phase 2 Expo App API Contract

Base path: `https://<your-knowgate-domain>/approvals`  
Auth header (all endpoints except email-link `GET /approvals/{id}` and form `POST /approvals/{id}/decide`):  
`Authorization: Bearer <requester-or-dedicated-mobile-credential>`. Legacy email forms are disabled when the web inbox is enabled.

### Endpoints

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| `GET` | `/approvals/requester` | Bearer | Verify broker access without returning any approvals. |
| `POST` | `/approvals` | Bearer | Create pending approval (default TTL `120s`, range `15..600s`) and dispatch enabled notifiers. Returns `201`. |
| `POST` | `/approvals/notice` | Bearer | Record & dispatch the audit notification for `auto`-policy items. The relay returns `201` with per-channel results; `bw-broker` sends it before use and stops if no channel accepted it. |
| `GET` | `/approvals/{id}/wait?timeout=30` | Bearer | Long-poll until decided/expired or timeout slice (`1..90s`, safe under Caddy `120s` timeout). Fail-closed on expiry. |
| `GET` | `/approvals/{id}?token=<tok>` | One-time token | Mobile-friendly read-only HTML approval page (strict CSP, escaped metadata, 3 POST buttons). Never mutates state. |
| `POST` | `/approvals/{id}/decide` | Form token OR Mobile owner Bearer JSON | Atomically decide once or deny. Ten minutes and form tokens remain available until passkey cutover. Returns `200`, `409` (replay), `410` (expired), `403` (bad token). |
| `GET` | `/approvals?status=<st>&limit=50` | Mobile owner Bearer | List pending and recent approval/audit history (`status` in `pending`, `approved_once`, `approved_10m`, `denied`, `expired`, `auto_notified`). |
| `POST` | `/approvals/devices` | Mobile owner Bearer | Register/upsert Expo push token (`ios` \| `android`). Returns `201`. |
| `GET` | `/approvals/devices` | Mobile owner Bearer | List registered devices for the authenticated owner (masked token previews). |
| `DELETE` | `/approvals/devices/{device_id}` | Mobile owner Bearer | Remove a registered device. Returns `200` or `404`. |

### Key Request / Response Schemas

**Create approval (`POST /approvals`)**
```json
{
  "item_name": "github-deploy-bot",
  "requester": "mac-agent",
  "target": "github.com",
  "mode": "browser",
  "reason": "PR review login",
  "ttl_seconds": 120
}
```

**Approval object (returned by `POST`, `GET /wait`, `POST /decide`, `GET /approvals`)**
```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "item_name": "github-deploy-bot",
  "requester": "mac-agent",
  "target": "github.com",
  "mode": "browser",
  "reason": "PR review login",
  "ttl_seconds": 120,
  "status": "approved_10m",
  "approved": true,
  "created_at": "2026-12-23T00:00:00+00:00",
  "expires_at": "2026-12-23T00:02:00+00:00",
  "decided_at": "2026-12-23T00:00:12+00:00",
  "decided_by_channel": "expo_push",
  "decision_scope": "10m",
  "grant_expires_at": "2026-12-23T00:10:12+00:00"
}
```

**Register Expo device (`POST /approvals/devices`)**
```json
{
  "platform": "ios",
  "expo_push_token": "ExponentPushToken[xxxxxxxxxxxxxxxxxxxxxx]",
  "device_name": "Owner iPhone",
  "enabled": true
}
```

**Mobile JSON decision (`POST /approvals/{id}/decide`)**
```json
{
  "decision": "approved_once",
  "channel": "expo_push"
}
```
With the inbox off or in registration only, the relay accepts `approved_once`, `approved_10m` and `denied`. After pinning, each list item has `allow_10m: false`. Only `approved_once` and `denied` are allowed. Old app attempts at ten minutes and all token forms return 403. Older servers may omit the flag. PostgreSQL checks its clock after locking the request and commits expiry before returning 410. Expired requests issue no grant.

Allowed `channel` values: `api`, `expo_push`, `mobile_app`.

### Expo Push Payload (`APPROVAL_ENABLE_EXPO_PUSH=true`)

Sent to `https://exp.host/--/api/v2/push/send` for every enabled device owned by `(tenant_id, user_id)`:
```json
{
  "to": "ExponentPushToken[...]",
  "title": "Approve: github-deploy-bot",
  "body": "mac-agent -> github.com (browser)",
  "sound": "default",
  "priority": "high",
  "categoryId": "approval_request",
  "data": {
    "type": "approval_request",
    "approval_id": "550e8400-e29b-41d4-a716-446655440000",
    "item_name": "github-deploy-bot",
    "requester": "mac-agent",
    "target": "github.com",
    "mode": "browser",
    "reason": "PR review login",
    "expires_at": "2026-12-23T00:02:00+00:00"
  }
}
```
No email one-time token or secret is sent via push; the Expo app calls `GET /approvals` and `POST /approvals/{id}/decide` with its own Bearer token stored in `expo-secure-store`.

### Recommended Phase 2 Biometric Gate

Before invoking `POST /approvals/{id}/decide` for `approved_once` or `approved_10m`, require local device authentication with `expo-local-authentication`:
1. Check `LocalAuthentication.hasHardwareAsync()` and `isEnrolledAsync()`.
2. Prompt `LocalAuthentication.authenticateAsync({ promptMessage: "Approve credential use", cancelLabel: "Cancel", disableDeviceFallback: false })`.
3. Only send `POST /approvals/{id}/decide` when `result.success === true`; `denied` may be sent immediately without biometric friction.

---

## 3. Owner Setup Checklist

### A. Resend Domain & API Key
1. In Resend Dashboard, add your sending domain (`<your-domain>`) and verify the required DNS records (SPF, DKIM, and DMARC).
2. Create a sending-only API key (`RESEND_API_KEY`) scoped to that domain.

### B. Server Deployment (`.env.server` + Migration)
1. Apply DB migration `db/migrations/025_approval_relay.sql`:
   ```bash
   sudo deploy/apply-migrations.sh --env-file /etc/knowgate/admin.env --skip-app-password
   ```
2. Add the following to `deploy/.env.server` (`chmod 600`):
   ```env
   KNOWGATE_APPROVAL_RELAY_ENABLED=true
   RESEND_API_KEY=<resend-api-key>
   APPROVAL_FROM_EMAIL=noreply@<your-domain>
   APPROVAL_TO_EMAIL=<your-receiving-email>
   APPROVAL_PUBLIC_BASE_URL=https://<your-knowgate-domain>
   APPROVAL_ENABLE_EXPO_PUSH=false
   APPROVAL_TOKEN_PEPPER=<32-char-random-hex>
   APPROVAL_ALLOWED_USERS=<owner-user-id>
   ```
3. **Reverse Proxy Access-Log Redaction (Recommended)**: Because email action links pass `?token=<one_time_token>` in the query string on `GET /approvals/{id}`, redact query strings in Caddy access logs (e.g., `format filter { fields { request>uri query { delete token } } }` in your server `Caddyfile`) so one-time tokens are never written to proxy logs during their 120s TTL window.
4. Recreate containers so the updated environment takes effect:
   ```bash
   deploy/compose.sh up -d --build
   ```

### C. Local Machine (`bw` CLI + `bw-broker`)
1. Create a dedicated Bitwarden agent account (or grant it read-only access to a dedicated shared collection) so personal vault items remain isolated.
2. Install and authenticate Bitwarden CLI, then unlock into macOS Keychain (so separate shell sessions such as bots, agents, and cron can access the unlocked vault without plaintext session files):
   ```bash
   brew install bitwarden-cli
   bw login
   bw-broker unlock
   ```
   - `bw-broker unlock` prompts interactively via `bw unlock --raw` and stores `BW_SESSION` in macOS Keychain (`service="bw-broker"`, `account="BW_SESSION"`) over `/usr/bin/security -i` stdin (never prints the token and never passes it on process `argv`).
   - Session lookup precedence: `BW_SESSION` environment variable (`session_source: "env"`) -> macOS Keychain (`session_source: "macos_keychain"`) -> none (`session_source: "none"`). On non-macOS systems, export `BW_SESSION="$(bw unlock --raw)"` in your shell.
   - To lock the vault and clear the Keychain entry when finished:
     ```bash
     bw-broker lock
     ```
3. Symlink `bw-broker` into `~/.local/bin`:
   ```bash
   mkdir -p ~/.local/bin ~/.config/bw-broker
   ln -sf "$(pwd)/tools/bw-broker/bw-broker" ~/.local/bin/bw-broker
   ```
4. Create `~/.config/bw-broker/policy.yaml` from the template and lock permissions:
   ```bash
   cp tools/bw-broker/policy.example.yaml ~/.config/bw-broker/policy.yaml
   chmod 600 ~/.config/bw-broker/policy.yaml
   ```
   Fill in `relay_url`, `allowed_collection_ids` (from `bw list collections`), and per-item `ask`/`auto`/`deny` rules. When upgrading, first change an existing `default_policy: auto` to `ask` and list the items that should stay automatic under `items`.
5. Export the KnowGate API Bearer token (`export BW_BROKER_RELAY_TOKEN="<token>"` or configure a `0600` `relay_token_file`) and run dry-run checks:
   ```bash
   bw-broker status
   bw-broker policy list
   bw-broker test-approval --item demo-item --target dry-run
   ```
