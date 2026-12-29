# Privacy Policy

**English** · [简体中文](docs/PRIVACY.zh-CN.md)

## 1. Overview

**Telrio** is a self-hosted voice, SMS, and GSMA SGP.22 eUICC/eSIM client for iOS, macOS, and Android. It connects directly to **`telrio-hub`** and **`telrio-node`** instances that you deploy on your own server and hardware. The developer does not operate telecom services, sell phone numbers, or run user accounts.

## 2. Data We Collect: None

We **do not** collect, store, sell, or share personal data, usage analytics, crash reports, or device identifiers:

- **No Accounts or Telemetry:** The apps contain no third-party analytics, advertising, or tracking SDKs (`NSPrivacyTracking = false`, `NSPrivacyCollectedDataTypes = []`).
- **Self-Hosted Storage:** Server addresses, authentication tokens, phone numbers, call audio, call logs, SMS content, and SIM/eUICC metadata stay between your client devices and your own `telrio-hub` / `telrio-node`.
- **Encrypted Transport:** Control signaling and relayed audio between clients, hubs, and nodes are authenticated and encrypted with ephemeral `P-256 ECDH`, `HKDF`, and `AES-128-GCM`, with per-call `ICE/SRTP` encryption for direct media paths.

## 3. Stateless Blind APNs Push Relay (iOS)

If your self-hosted `telrio-hub` uses the project's stateless APNs push relay (`telrio-hub relay`) instead of your own Apple `.p8` key:

- **Blind-Encrypted Payloads:** Before contacting the relay, `telrio-hub` encrypts incoming-call payloads with `AES-128-GCM` under a key derived from your private `client_token`, and sends SMS pushes as generic localized wake alerts containing no sender or message content. The relay never has your `client_token` and **cannot decrypt** caller IDs, phone numbers, or SMS text.
- **Offline App Attest Verification:** When push tokens change, the iOS app generates an Apple `App Attest` attestation binding its own push tokens, and the relay exchanges that attestation for stateless `HMAC-SHA256` push tickets. The attestation proves only that a genuine app instance holds those tokens; it includes no user or hardware identity, and the relay verifies it locally against Apple's root CA without contacting Apple.
- **Zero Persistence:** The relay runs in memory with no database and writes no persistent logs of device tokens, IP addresses, or push requests.

## 4. Software Updates

Standalone Android builds, release-packaged macOS builds, and `telrio-hub` check for newer releases and download packages only when you confirm an upgrade:

- **Endpoints:** Release manifests and binaries are fetched over HTTPS from GitHub Releases, falling back to `telrio.xinvexo.com` when GitHub is unreachable. `telrio-node` makes no external update requests and receives verified packages from its hub.
- **Request Contents:** Plain HTTPS `GET` requests for the signed `manifest.json` and target binary, carrying no user identifiers, server addresses, phone numbers, or call/SMS data.
- **Logs:** Like any HTTPS request, the serving endpoint sees the client IP address during transfer. `telrio.xinvexo.com` is fronted by Cloudflare, and our origin server disables access logging for release downloads.

The iOS App Store build is updated exclusively through the App Store and makes no update requests of its own.

## 5. Device Permissions & Carrier SM-DP+ Provisioning

- **Camera (`NSCameraUsageDescription` / `android.permission.CAMERA`):** Used strictly on-device when you scan a GSMA SGP.22 eSIM activation QR code (`LPA:1$...`). Camera frames and selected QR images are decoded locally in memory and never leave your device.
- **Microphone (`NSMicrophoneUsageDescription`):** Used only during active voice calls to stream audio to your `telrio-hub` / `telrio-node`. Audio is never recorded or sent to the developer.
- **Local Network (`NSLocalNetworkUsageDescription`):** Used to connect to a `telrio-hub` on your LAN and to establish direct peer-to-peer `ICE/SRTP` audio paths with your node.
- **Push Notifications (`PushKit` VoIP & User Notifications):** Used to wake the iOS app for incoming calls via `LiveCommunicationKit` and to show incoming SMS alerts triggered by your `telrio-hub`.
- **Carrier SM-DP+ (`ES9+`):** When you preview, install, or delete an eSIM profile, your `telrio-node` connects directly over HTTPS to the carrier `SM-DP+` server specified in that profile's activation code or notification metadata.

## 6. Local Data Retention & Deletion

Cached messages, call logs, and server settings are stored locally on your device and on your own `telrio-hub`. You can delete messages, threads, or server credentials in the app at any time, or remove all local client data by uninstalling Telrio.

## 7. Contact

For privacy questions, open an issue at:  
https://github.com/xinvexo/telrio/issues
