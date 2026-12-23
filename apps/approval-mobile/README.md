# KnowGate Approval Mobile (Expo)

iOS/Android remote-control approval app for the KnowGate Bitwarden Approval Relay (`/approvals`).
See [docs/approval-relay-spec.md](../../docs/approval-relay-spec.md) for the server API contract and security invariants.

## Features

- **Pending Approvals**: pull-to-refresh + 5s foreground polling, live remaining-TTL countdown, `BROWSER`/`CLI` mode badge, and `1회 허용` and `거부` actions. The app hides `10분 허용` when the server returns `allow_10m: false` in inbox mode. Older clients receive HTTP 403 for that decision. Re-register trusted phones for Expo after enabling the inbox or rotating the mobile credential.
- **Biometric Approval Lock (Default ON)**: requires Face ID / Touch ID / Android Biometric (with device passcode fallback) before `approved_once`, `approved_10m`, or disabling the biometric lock itself. `denied` executes immediately with zero friction.
- **History & Audit**: chronological view of past decisions and `auto_notified` audit events with `All`, `Approved`, `Denied`, `Expired`, and `Notice` filter chips.
- **Secure Storage & HTTPS Enforcement**: Bearer token is stored strictly in `expo-secure-store` (iOS Keychain / Android Keystore, `WHEN_UNLOCKED_THIS_DEVICE_ONLY`) and never logged or leaked in errors. Release builds enforce `https://` unconditionally; local dev `http://` is restricted to `__DEV__` loopback/RFC1918/mDNS hosts.
- **Expo Push Notifications**: registers physical devices with `POST /approvals/devices` and focuses the matching approval card when a push notification is tapped.

## Quick Start (Expo Go — Local Testing)

```bash
cd apps/approval-mobile
npm install
npm start
```

1. Scan the QR code with Expo Go on your device.
2. Open the **Settings** tab and enter:
   - **Relay Server URL**: `https://knowgate.example.com` (in `__DEV__`, loopback/LAN `http://` can be opted in explicitly for local testing).
   - **Bearer Token**: a dedicated owner-only mobile credential. See the [rotation procedure](../../docs/approval-inbox.md).
3. Tap **저장** and **연결 테스트**.

> Remote Expo Push notifications (APNs / FCM) require an EAS Preview or Production Build on a physical device; Expo Go is for local UI/API testing only.

## EAS Build (Required for Real Push Notifications)

1. Update placeholder identifiers in `app.json` (`ios.bundleIdentifier` and `android.package`) to your own reverse-DNS identifier before building.
2. Link your Expo account and project locally:
   ```bash
   npx eas-cli login
   npx eas-cli init
   ```
3. Build a standalone internal Preview binary or Production binary:
   ```bash
   # Internal standalone build (install directly on your device; no Metro server needed)
   npx eas-cli build --profile preview --platform ios
   npx eas-cli build --profile preview --platform android

   # Production build
   npx eas-cli build --profile production --platform ios
   npx eas-cli build --profile production --platform android
   ```
4. Install the build on a physical device, open **Settings**, and tap **Push 등록**.

## Server Setup (OCI / Docker)

Enable Expo Push delivery on your KnowGate server in `deploy/.env.server`:

```env
KNOWGATE_APPROVAL_RELAY_ENABLED=true
APPROVAL_ENABLE_EXPO_PUSH=true
```

Then recreate the container so the environment change takes effect:

```bash
deploy/compose.sh up -d --build
```

## Verification

```bash
cd apps/approval-mobile
npm run typecheck
npm test
```
