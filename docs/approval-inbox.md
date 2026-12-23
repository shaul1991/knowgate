# Personal approval inbox

Open `/inbox/` directly or from the personal status console. Enter the exact approval recipient address and request a code. Enter the eight digits in the same browser within five minutes. Never share codes. The inbox does not use the status identity, account login, OAuth or API tokens. A login alone cannot display requests or decide them.

During registration, create a passkey on the trusted device and compare its full fingerprint separately with the operator. Keep using the existing approval emails until cutover. After cutover, sign in again and open the inbox with that passkey. The list refreshes every four seconds for five minutes and on foregrounding. Each decision requires fresh user verification. Check the device label, host, mode and time left. Requester labels are untrusted. Deny unexpected requests. Use 로그아웃 to invalidate this browser session.

## Dedicated login

Only the configured Resend recipient can receive a login code. The server never uses a submitted address as the delivery destination. It accepts one send per minute and five per rolling hour, including failed delivery attempts. A new code replaces the old one. Five incorrect eight-digit attempts consume it. The encrypted PostgreSQL record stores a keyed verifier, browser nonce digest, expiry and counters. A transaction lock serializes issuance and consumption across workers.

The 30-minute session is scoped to the exact HTTPS origin, tenant, user, recipient and passkey pin. The nonce and session use separate Secure, HttpOnly, SameSite=Strict host cookies. Keep the relay on a trusted origin. Same-origin JSON POSTs to `/inbox/action` require the browser header. No login code or session is placed in a URL. The inbox does not register account authentication routes or mint API/OAuth tokens. Keep generic email login and OIDC off on an inbox-only deployment. Do not change existing status or MCP OAuth permissions.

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
4. Enable `APPROVAL_INBOX_ENABLED=true` with `APPROVAL_ENROLLMENT=true` and an empty pin. The owner can log in and register, but cannot list, subscribe or decide via the inbox. The relay still sends and accepts legacy email actions. Compare the full fingerprint on the owner's trusted device through a separate trusted operator channel. Never pick a key by registration time. After draining requests and grants, set `APPROVAL_PASSKEY_PIN` to the verified fingerprint and `APPROVAL_ENROLLMENT=false` together, then restart. A missing or mismatched stored credential stops startup. Verify the candidate before switching traffic. The new pin invalidates registration sessions. Each WebAuthn challenge requires user verification and is bound to the action and session for 90 seconds. Leave mobile credentials unset for passkey-only decisions.
5. Generate one stable VAPID P-256 key in protected storage. Inject the unpadded base64url private scalar as `APPROVAL_VAPID_PRIVATE` and a monitored `mailto:` contact as `APPROVAL_VAPID_SUBJECT`. Never print the secret or put it on the command line. The browser gets only the public point. Permit outbound HTTPS to the explicitly listed Apple, Google and Mozilla push endpoints and enabled mail/Expo providers. Block private network egress. Redirects are disabled. Missing VAPID does not prevent direct use. Renew subscriptions within 90 days. Reconnect after key rotation. Remove with 알림 끄기. Expired records are ignored and cleaned up on writes. Provider 404/410 removes the matching subscription.
6. Verify the candidate image health and `/health`, existing status and weekly controls, login, `/inbox/`, manifest and JavaScript MIME for `/inbox/sw.js`. Anonymous status, list and decision actions must return 403. Check no-store and verify legacy forms remain available during enrollment and are blocked after cutover. Test subscriptions and decisions only with owner participation. Switch traffic after checks. On failure restore the last healthy image and matching protected environment, retain additive 027 and 028, and recheck health. Before cutover, turning off the inbox keeps legacy decisions available. After cutover prefer the last verified pin and image. If trust is lost, disable relay access and clear affected owner sessions, credentials and subscriptions under controlled maintenance before reenrollment. Never reuse a compromised pin or pepper. Keep legacy relay access disabled during rollback if it would restore requester self-approval. Restore data only into a separate verified target and reconcile intervening writes before any cutover.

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
