# Personal approval inbox

Open `/inbox/` directly or from the personal status console. Enter the exact approval recipient address and request a code. Enter the eight digits within five minutes in the same browser or installed app that requested them. After a reload or reopening that app, enter the existing code directly. Do not switch between Safari and an installed app during verification. Never share codes. The inbox does not use the status identity, account login, OAuth or API tokens. A login alone cannot display requests or decide them.

During registration, create a passkey on the trusted device and compare its full fingerprint separately with the operator. Keep using the existing approval emails until cutover. After cutover, sign in again and open the inbox with that passkey. The list refreshes every four seconds for five minutes and on foregrounding. Each decision requires fresh user verification. Check the device label, host, mode and time left. Requester labels are untrusted. Deny unexpected requests. The login itself stays on the device (see [Staying signed in](#staying-signed-in)). Use 로그아웃 on a shared device.

## Recover the comparison display before cutover

Keep the registration page open to compare all 64 hexadecimal characters, in four rows of 16. After a reload or reopening the home-screen app, sign in again if prompted and select **패스키로 지문 다시 확인**. Choose the existing passkey and complete user verification. The display is not saved locally. Never delete or recreate a saved passkey to recover the display. If only registration appears despite a saved key, if several records exist or if verification fails, stop and have the operator check the deployment, owner, origin and enrollment records. A cancelled first registration reserves the prompt for 90 seconds.

Only one live, intact record for that owner permits rechecking. A fresh, single-use 90-second assertion binds the session, origin, owner, action and credential. Success displays only its fingerprint. It grants no inbox access and does not pin or replace anything. The operator must independently recompute the fingerprint from the unique trusted registration record (see below). Compare every character through a separate trusted channel. On any discrepancy keep the current email path and investigate before cutover.

From a read-only operator connection, first verify the running revision, expected HTTPS origin and the existing approval recipient mapping. Under that tenant and owner scope require exactly one credential row, live and intact. Using the deployed InboxStore cipher in protected memory, decrypt the stored registration object and recompute `browser_push.digest` over the complete object (SHA-256 over sorted compact JSON). Require equality with the stored digest. Output only the public comparison string to the trusted operator channel. Never log the object, identifiers, session, secrets or keys. Stop without displaying a value on any mismatch. Pin only after independent owner confirmation and the cutover checks below.

With `docker-compose.selfhost.yml` the following does that check inside the running server and prints only the fingerprint. It stops with an error unless exactly one live, intact record exists. Run it from the repository root on the server.

```bash
docker compose --env-file deploy/.env.selfhost -f deploy/docker-compose.selfhost.yml exec -T api python - <<'PY'
from knowgate.adapters.storage.postgres_repo import PostgresKnowledgeRepository
from knowgate.approvals.browser_push import InboxStore, digest
from knowgate.approvals.store import PostgresApprovalStore
from knowgate.config import get_settings

cfg = get_settings()
pepper = cfg.approval_token_pepper.get_secret_value().strip() or cfg.knowgate_auth_pepper.get_secret_value().strip()
with PostgresKnowledgeRepository(cfg.knowgate_database_url) as repo:
    store = InboxStore(PostgresApprovalStore(repo), cfg.approval_owner_tenant, cfg.approval_owner_user, pepper)
    state, record = store.registration()  # decrypts and compares with the stored digest
if state != "recheck":
    raise SystemExit(f"Stop: no single intact record ({state})")
print(digest(record))
PY
```

## Dedicated login

Only the configured Resend recipient can receive a login code. The server never uses a submitted address as the delivery destination. It accepts one send per minute and five per rolling hour, including failed delivery attempts. Only a successful resend from the same browser replaces its previous code. Other browsers cannot use or invalidate it. Reloading, an unsuccessful send or throttling does not reset the five-minute deadline. Five incorrect eight-digit attempts consume it. The encrypted PostgreSQL record stores a keyed verifier, browser nonce digest, expiry and counters. A transaction lock serializes issuance and consumption across workers.

All addresses share a request limit of ten per minute per client network bucket (IPv4 or IPv6 /64). The server uses the ASGI peer address. Configure trusted proxy forwarding and edge throttling so unrelated clients do not share a proxy quota. The encrypted rolling ledger retains the latest 256 admitted requests. The common limit returns 429 without changing cookies and applies only to requesting codes. Other requests for delivery receive the same 202 and signed browser cookie, even for unknown addresses, provider errors or exhausted mail quota. The response finishes before the provider call. A 202 does not confirm delivery. Unknown addresses never consume the actual send quota. The browser stores no login code.

The session is scoped to the exact HTTPS origin, tenant, user, recipient and passkey pin. The nonce and session use separate Secure, HttpOnly, SameSite=Strict host cookies. Keep the relay on a trusted origin. Same-origin JSON POSTs to `/inbox/action` require the browser header. No login code or session is placed in a URL. The inbox does not register account authentication routes or mint API/OAuth tokens. Keep generic email login and OIDC off on an inbox-only deployment. Do not change existing status or MCP OAuth permissions.

## Staying signed in

A login survives closing the app or browser. It ends 30 days after its last use, and 90 days after the emailed code in any case. Use extends it, recorded at most once an hour. Safari and an installed home-screen app keep separate cookies, so sign in once in each.

A login opens only the locked inbox. Listing requests, deciding them and changing notifications still require the passkey, and an opened list still closes after five minutes.

- **로그아웃** ends this device's login. **모든 기기에서 로그아웃** ends every login of this owner. It does not remove notification subscriptions. If a device is lost, sign in elsewhere and use the second button.
- Signing in issues a new random value and ends the login that browser held before. The server stores only a hash of it.
- Removing the stored passkey refuses every login immediately. Starting the server with a different recipient, passkey pin or origin deletes the logins made under the previous one. Turning the inbox off keeps them, so sign out of all devices first if they should not return when it is turned on again.
- Restoring a database backup also restores logins that were ended after it was taken. Before opening the restored inbox to traffic, delete the rows of `public.approval_inbox` with `kind='view'` under the owner scope. For a self-hosted server follow [the recovery steps](../deploy/README.md#자체-호스팅-복구), which include this deletion.
- The previous version does not recognize these logins, nor this version the earlier 30-minute ones. After an upgrade or rollback sign in once more.
- The previous version cannot end these logins either. After rolling back, or after returning to an earlier recipient, pin or origin, delete the same rows once the replaced server has stopped. Otherwise a login could work again after the next switch.
- Starting a candidate with a different recipient, pin or origin signs the owner out of the running server too, even if the candidate is abandoned.

## Losing the relay pepper

`APPROVAL_TOKEN_PEPPER` (or `KNOWGATE_AUTH_PEPPER` when it is empty) encrypts the stored passkey record, logins and notification subscriptions. It is not in a database backup and cannot be derived from one. Keep a copy off the server, apart from the backups. With a different pepper approvals stay closed, in enrollment mode too, while the old rows remain. Step 6 of [the self-hosted recovery](../deploy/README.md#자체-호스팅-복구) removes those rows so the owner can register again.

## Mismatched pepper or pin

If the pepper cannot decrypt the stored passkey, or `APPROVAL_PASSKEY_PIN` does not match a live record of the owner, the server starts with approvals closed. Every `/inbox/*` and `/approvals*` path returns the same 404 as when the feature is off: no login, registration, email link, device or API decision works, and no new request is accepted. Nothing stored is changed. Document search, MCP and the other features keep working. A database failure is not a mismatch and still stops startup.

- **Cause**: the server log and the owner's `/status` page name the setting to check, never a value.
- **Deployments still fail**: `/health` returns 503 to requests made inside the container, so the Docker health check reports `unhealthy`, `docker compose up --wait` fails and a rollout that checks the candidate this way rolls back. Requests from other addresses, or with a forwarding header, get the normal answer, so anonymous visitors learn nothing. If a reverse proxy reaches the server over loopback on the same host, have it send `X-Forwarded-For`.
- **Recover**: restore the original values and recreate the container. Checks run only at startup. If the pepper is lost, follow [Losing the relay pepper](#losing-the-relay-pepper).

## Access transition

- **Upgrade the broker and native clients together with the server.** Requester tokens retain creation, notice, wait and the read-only `GET /approvals/requester` probe. The old broker status command used a privileged list request. API tokens (including admin and legacy approval grants) lose list, device and JSON decision access even when the inbox is off.
- Map exactly one existing relay principal via `APPROVAL_OWNER_TENANT` and `APPROVAL_OWNER_USER`. The broker must resolve to that pair. Set `APPROVAL_OWNER_EMAIL` exactly equal to the confirmed single `APPROVAL_TO_EMAIL` recipient. Do not infer it from the broker label, forwarded headers or status access. If this mapping cannot be verified, leave the inbox off.
- For Expo, provision a separate high-entropy mobile credential on the owner's trusted device. Use the literal prefix `kgmobile_` plus 32 random bytes encoded as unpadded base64url. Provision only the SHA-256 hex digest of the complete string as `APPROVAL_MOBILE_SHA256`. Never add it to the API registry, shell history, a broker, or a shared session. Transfer privately into app secure storage. Rotate the digest to revoke the old app. An empty digest denies all mobile operations. Leave it unset for passkey-only operation. After cutover, the app and browser can only approve once or deny. Legacy app requests for ten minutes return HTTP 403 without consuming the request. Drain any existing broker grants before enabling.
- Drain pending requests and ten-minute grants immediately before cutover. Only the pinned phase disables legacy token links and form decisions. Fallback mail links only to the authenticated inbox. Login codes and post-use notices remain separate.

## Expo device lifecycle

Apply migration 028 before updating the relay, including installations with the inbox off. Re-register trusted phones after enabling or rotating the mobile credential. Registrations are bound to the current credential through a peppered digest. Legacy, disabled and mismatched registrations receive neither requests nor notices. Removing the credential stops Expo after restart. Delete old registrations with the owner device API before rollback or reuse of a credential. Never restore a revoked credential. A synchronous Expo `DeviceNotRegistered` ticket removes the matching registration. Delayed delivery receipts are not polled. In legacy mode unbound registrations continue to work.

## Deployment and recovery

1. Serialize deployments. Fetch main, verify the reviewed merge is an ancestor of the exact candidate SHA and the running revision is its ancestor too. Confirm the previous weekly rollout and migration 026. Recheck the deployed revision immediately before switching. Stop on drift or a newer deployment. Preserve the last healthy image digest, restricted environment, proxy config and DB revision. Avoid logging environment values or request bodies.
2. Use the existing protected admin connection with `umask 077`. Run `pg_dump -Fc -f "$BACKUP"`, verify a nonempty archive and inspect `pg_restore --list "$BACKUP"` in protected storage. Test restoration into an isolated database before switching. Apply 027 and 028 after 026 with `psql -X -v ON_ERROR_STOP=1 --single-transaction -f db/migrations/027_approval_inbox.sql -f db/migrations/028_approval_mobile_binding.sql`. Verify both RLS flags on `public.approval_inbox`, no public API role grants and a non-superuser, non-BYPASSRLS app role. Without both tenant and owner settings it must see zero rows. The isolated PG16 tests apply the migration twice and exercise cross-owner isolation.
3. Use a restricted Compose environment or secret injection. Require PostgreSQL, token auth, relay enabled, a stable random relay pepper of at least 32 characters, Resend sender/key/recipient and a root HTTPS `APPROVAL_PUBLIC_BASE_URL`. If set, `KNOWGATE_PUBLIC_BASE_URL` must match. No SMTP, general email domain allowlist or shared browser session is needed. Preserve Host, Origin and cookies at proxies. Permit `/inbox/*` and relay paths. Disable caching and request body, query and cookie logging. Apply edge rate limits. Never forward a bearer into the inbox.
4. Enable `APPROVAL_INBOX_ENABLED=true` with `APPROVAL_ENROLLMENT=true` and an empty pin. The owner can log in and register, but cannot list, subscribe or decide via the inbox. The relay still sends and accepts legacy email actions. Compare the full fingerprint on the owner's trusted device through a separate trusted operator channel. Never pick a key by registration time. After draining requests and grants, set `APPROVAL_PASSKEY_PIN` to the verified fingerprint and `APPROVAL_ENROLLMENT=false` together, then recreate the server container (`docker compose up -d`; `restart` does not read new environment values). A missing or mismatched stored credential keeps approvals closed and fails the health check (see [Mismatched pepper or pin](#mismatched-pepper-or-pin)). Verify the candidate before switching traffic. The new pin invalidates registration sessions. Each WebAuthn challenge requires user verification and is bound to the action and session for 90 seconds. Leave mobile credentials unset for passkey-only decisions.
5. Generate one stable VAPID P-256 key in protected storage. Inject the unpadded base64url private scalar as `APPROVAL_VAPID_PRIVATE` and a monitored `mailto:` contact as `APPROVAL_VAPID_SUBJECT`. Never print the secret or put it on the command line. The browser gets only the public point. Permit outbound HTTPS to the explicitly listed Apple, Google and Mozilla push endpoints and enabled mail/Expo providers. Block private network egress. Redirects are disabled. Missing VAPID does not prevent direct use. Renew subscriptions within 90 days. Reconnect after key rotation. Remove with 알림 끄기. Expired records are ignored and cleaned up on writes. Provider 404/410 removes the matching subscription.
6. Verify the candidate image health and `/health`, existing status and weekly controls, login, `/inbox/`, manifest and JavaScript MIME for `/inbox/sw.js`. Anonymous status, list and decision actions must return 403. Check no-store and verify legacy forms remain available during enrollment and are blocked after cutover. Test subscriptions and decisions only with owner participation. Switch traffic after checks. On failure restore the last healthy image and matching protected environment, retain additive 027 and 028, delete the login rows (see [Staying signed in](#staying-signed-in)), and recheck health. Before cutover, turning off the inbox keeps legacy decisions available. After cutover prefer the last verified pin and image. If trust is lost, disable relay access and clear affected owner sessions, credentials and subscriptions under controlled maintenance before reenrollment. Never reuse a compromised pin or pepper. Keep legacy relay access disabled during rollback if it would restore requester self-approval. Restore data only into a separate verified target and reconcile intervening writes before any cutover.

## Owner-assisted smoke test

On iOS 16.4+ add the HTTPS inbox to the Home Screen, launch there, sign in, verify and tap 알림 켜기. Allow notifications and confirm subscription with the passkey. On Android use a supported browser, such as Chrome, with OS and site notifications enabled. Without support or permission open the inbox directly. See [WebKit](https://webkit.org/blog/13878/web-push-for-web-apps-on-ios-and-ipados/) and [MDN](https://developer.mozilla.org/en-US/docs/Web/API/PushManager/subscribe).

Only after the owner confirms readiness, use the existing trusted broker environment. Run once from its Python environment with the broker package available. This calls only the relay, creates no vault item and never requests a password. Use a unique synthetic label. Do not retry an ambiguous timeout automatically.

```python
import secrets
from bw_broker.cli import _build_relay_client
from bw_broker.policy import load_policy

client = _build_relay_client(load_policy(None), None)
label = "demo-" + secrets.token_hex(4)
print(label, flush=True)
r = client.create_approval(item_name="demo", requester=label, target="example.org",
                           mode="browser", ttl_seconds=180)
channels = {n["channel"]: n["sent"] for n in r["notifications"]}
print("push accepted", channels.get("web_push"), "mail attempted", "resend_email" in channels, flush=True)
result = client.wait_for_approval(r["id"], total_timeout_seconds=180)
print("matched once", result["id"] == r["id"] and result["status"] == "approved_once"
      and result["decided_by_channel"] == "web")
```

Record provider acceptance separately from owner-confirmed phone receipt. With no other subscriptions active, confirm a generic notification, tap to focus or launch the inbox, compare label and host, verify and approve once. Confirm the matching result, no mail attempt and no pending row. Normal decision history remains. No credential, grant cache or temporary device should be created. Web Push and Expo are independent. Only acceptance by at least one browser push provider suppresses fallback. With Web Push unconfigured, no subscriptions or all attempts failed, the relay attempts one inbox email per request even if Expo succeeds. A provider acceptance does not guarantee delivery. A timeout can mean unknown acceptance.
