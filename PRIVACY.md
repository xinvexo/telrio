# Privacy Policy

**English** · [简体中文](docs/PRIVACY.zh-CN.md)

## 1. Overview

**Telrio** is a self-hosted voice, SMS, and GSMA SGP.22 eUICC/eSIM client for iOS, macOS, and Android. Telrio connects directly to a **`telrio-hub`** and **`telrio-node`** instance deployed and controlled by you on your own server and hardware gateway. The developer of Telrio does not provide telecom carrier services, phone numbers, or cloud-hosted user accounts.

## 2. Data We Collect: None

We **do not** collect, store, sell, or share any personal data, usage analytics, crash telemetry, or identifiers:

- **No Accounts or Telemetry:** Telrio includes zero third-party analytics, advertising, or tracking SDKs (`NSPrivacyTracking = false`, `NSPrivacyCollectedDataTypes = []`).
- **Self-Hosted Communication:** Your server address, authentication tokens, phone numbers, call audio, call logs, SMS content, and SIM/eUICC metadata stay exclusively between your client devices and your own self-hosted `telrio-hub` / `telrio-node`.
- **End-to-End Transport Encryption:** Control and relayed audio links between clients, hubs, and nodes are authenticated and encrypted using ephemeral `P-256 ECDH`, `HKDF`, and `AES-128-GCM`, with direct per-call `ICE/SRTP` media encryption.

## 3. Stateless Blind APNs Push Relay (iOS)

If your self-hosted `telrio-hub` uses the official stateless APNs push relay (`telrio-hub relay`) instead of your own Apple `.p8` key:

- **End-to-End Sealed Payloads:** Before contacting the relay, your `telrio-hub` encrypts incoming call and SMS notification payloads with `AES-128-GCM` under a key derived from your private `client_token`. The push relay does not possess your `client_token` and **cannot decrypt** caller IDs, phone numbers, or SMS text.
- **Stateless Anti-Abuse Verification:** When its push tokens change, your iOS device has Apple attest a key for the app (`App Attest`) with those tokens sealed in, and the relay gives a stateless HMAC ticket for each token on the strength of that attestation. The attestation says that a genuine instance of the app holds the tokens; it names neither you nor your device, and the relay checks it without contacting Apple.
- **Zero Persistence:** The relay operates purely in memory with no database and stores no persistent logs of device tokens, IP addresses, or push requests.

## 4. Software Updates

The Android app, the macOS app installed from a release package, and `telrio-hub` look for newer releases of themselves, and fetch one when you choose to upgrade:

- **Where:** The release is read on GitHub, or on the project's site (`telrio.xinvexo.com`) where GitHub cannot be reached. A `telrio-node` asks neither: its hub hands it the release.
- **What Is Sent:** A plain HTTPS download of the release's signed manifest and of one package. It carries no identifier and nothing about your server, phone numbers, calls, or messages.
- **What Is Kept:** As with any download, the server that answers sees the IP address the request comes from. The project's site is served through Cloudflare, and our server keeps no log of these requests.

The iOS app is updated by the App Store and makes no such request.

## 5. Device Permissions

- **Microphone (`NSMicrophoneUsageDescription`):** Captured strictly during active voice calls and streamed solely to your own `telrio-hub` / `telrio-node`. Audio is never recorded or transmitted to the developer.
- **Local Network (`NSLocalNetworkUsageDescription`):** Used solely to connect to a `telrio-hub` on your local network and to establish low-latency peer-to-peer `ICE/SRTP` voice paths with your hardware gateway.
- **Push Notifications (`PushKit` VoIP & User Notifications):** Used solely to wake the app for incoming calls via Apple `LiveCommunicationKit` and to display incoming SMS notifications sent by your own `telrio-hub`.

## 6. Local Data Retention & Deletion

Cached messages, call history, and server connection settings are stored locally on your device and on your own `telrio-hub`. You can delete individual messages, threads, or server credentials inside the app at any time, or remove all local client data by uninstalling Telrio.

## 7. Contact

For privacy questions, please open an issue at:  
https://github.com/xinvexo/telrio/issues
