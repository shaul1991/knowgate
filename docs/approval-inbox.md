# Personal approval inbox

Open `/inbox/` directly, via `/login` → 승인함 열기 or from the personal status console (desktop sidebar or mobile 더보기). The status proxy identity alone grants no inbox access. Sign in on the same origin using the browser login flow and choose token management without issuance. Return via 승인함 열기. Open with the registered passkey. The open view polls every four seconds for five minutes and refreshes on foregrounding. A decision needs a fresh user verification. Check the device label, host, mode and time left. Requester-supplied labels are not proof of identity. Deny unexpected requests.

## Access transition

- **Upgrade the broker and native clients together with the server.** Requester tokens retain creation, notice, wait and the read-only `GET /approvals/requester` probe. The old broker status command used a privileged list request. API tokens (including admin and legacy approval grants) lose list, device and JSON decision access even when the inbox is off.
- Map exactly one existing relay principal via `APPROVAL_OWNER_TENANT` and `APPROVAL_OWNER_USER`. The broker must resolve to that pair. Set `APPROVAL_OWNER_EMAIL` to the verified login identity in that tenant and match the fallback recipient. Do not infer it from the broker label, forwarded headers or status access. If this mapping cannot be verified, leave the inbox off.
- For Expo, provision a separate high-entropy mobile credential on the owner's trusted device. Use the literal prefix `kgmobile_` plus 32 random bytes encoded as unpadded base64url. Provision only the SHA-256 hex digest of the complete string as `APPROVAL_MOBILE_SHA256`. Never add it to the API registry, shell history, a broker, or a shared session. Transfer privately into app secure storage. Rotate the digest to revoke the old app. An empty digest denies all mobile operations. Leave it unset for passkey-only operation. With the inbox on, the app and browser can only approve once or deny. Legacy app requests for ten minutes return HTTP 403 without consuming the request. Drain any existing broker grants before enabling.
- Drain pending requests first. Enabling the inbox disables legacy token links and form decisions. Fallback mail links only to the authenticated inbox. Login codes and post-use notices remain separate.

## Expo device lifecycle

Apply migration 028 before updating the relay, including installations with the inbox off. In inbox mode, re-register trusted phones after enabling or rotating the mobile credential. Registrations are bound to the current credential through a peppered digest. Legacy, disabled and mismatched registrations receive neither requests nor notices. Removing the credential stops Expo after restart. Delete old registrations with the owner device API before rollback or reuse of a credential. Never restore a revoked credential. A synchronous Expo `DeviceNotRegistered` ticket removes the matching registration. Delayed delivery receipts are not polled. In legacy mode unbound registrations continue to work.

## Deployment and recovery

1. Serialize deployments. Fetch main, verify the reviewed merge is an ancestor of the exact candidate SHA and the running revision is its ancestor too. Confirm the previous weekly rollout and migration 026. Recheck the deployed revision immediately before switching. Stop on drift or a newer deployment. Preserve the last healthy image digest, restricted environment, proxy config and DB revision. Avoid logging environment values or request bodies.
2. Use the existing protected admin connection with `umask 077`. Run `pg_dump -Fc -f "$BACKUP"`, verify a nonempty archive and inspect `pg_restore --list "$BACKUP"` in protected storage. Test restoration into an isolated database before switching. Apply 027 and 028 after 026 with `psql -X -v ON_ERROR_STOP=1 --single-transaction -f db/migrations/027_approval_inbox.sql -f db/migrations/028_approval_mobile_binding.sql`. Verify both RLS flags on `public.approval_inbox`, no public API role grants and a non-superuser, non-BYPASSRLS app role. Without both tenant and owner settings it must see zero rows. The isolated PG16 tests apply the migration twice and exercise cross-owner isolation.
3. Use the server Compose environment file with restricted permissions or equivalent secret injection. Require PostgreSQL, token auth, browser sessions (009), email auth, relay enabled, HTTPS and identical root public origins for login and relay. Keep the existing random relay pepper stable (at least 32 characters). It also protects stored credential and subscription data. Losing it requires reenrollment and resubscription. Configure Resend sender, key and recipient before enabling. Caddy already forwards all paths. At any additional proxy preserve Host, Origin and cookies, allow `/inbox/*`, `/login*`, `/auth/*` and the relay, disable caching and request/query logging, and apply request rate limits. Keep the status access policy. Do not proxy a bearer into the inbox. The manifest permits same-origin login navigation. The worker controls only `/inbox/` and has no fetch cache.
4. Set `APPROVAL_INBOX_ENABLED=true` and briefly enable `APPROVAL_ENROLLMENT=true` with an empty pin. The owner registers from a trusted independent device. Registration does not authorize anyone. Independently verify the entire fingerprint shown on that device and provision it as `APPROVAL_PASSKEY_PIN` through the trusted operator channel. Disable enrollment and restart. Never select a pending key by time or accept a fingerprint from the requester. Keep deployment access outside agent control. For replacement, disable access, purge the old owner's encrypted records under controlled maintenance and repeat. WebAuthn requires user verification and a single-use 90-second challenge tied to the session and exact action. Web decisions allow only once or deny.
5. Generate one stable VAPID P-256 key in protected storage. Inject the unpadded base64url private scalar as `APPROVAL_VAPID_PRIVATE` and a monitored `mailto:` contact as `APPROVAL_VAPID_SUBJECT`. Never print the secret or put it on the command line. The browser gets only the public point. Permit outbound HTTPS to the explicitly listed Apple, Google and Mozilla push endpoints and enabled mail/Expo providers. Block private network egress. Redirects are disabled. Missing VAPID does not prevent direct use. Renew subscriptions within 90 days. Reconnect after key rotation. Remove with 알림 끄기. Expired records are ignored and cleaned up on writes. Provider 404/410 removes the matching subscription.
6. Verify the candidate image health and `/health`, existing status and weekly controls, login, `/inbox/`, manifest and JavaScript MIME for `/inbox/sw.js`. Anonymous JSON POST to `/inbox/action` must fail with 403. Check no-store and that the old form cannot decide. Test subscriptions and decisions only with owner participation. Switch traffic after checks. On failure restore the previous image and environment, retain additive 027 and 028, and recheck health. Keep legacy relay access disabled during rollback if it would restore requester self-approval. Restore data only into a separate verified target and reconcile intervening writes before any cutover.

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
