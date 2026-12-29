<div align="center">

# Telrio

[![iOS](https://img.shields.io/badge/iOS-18%2B%20App%20Store-007AFF?logo=apple&logoColor=white)](https://apps.apple.com/app/telrio/id6846988195)
![Android](https://img.shields.io/badge/Android-ARM64-34A853?logo=android&logoColor=white)
![macOS](https://img.shields.io/badge/macOS-Apple%20Silicon%20%7C%20Intel-000000?logo=apple&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-x64%20%7C%20ARM64%20%7C%20ARMv7-FCC624?logo=linux&logoColor=white)
[![License](https://img.shields.io/badge/License-Apache--2.0-75B81D)](LICENSE)

**English** · [简体中文](docs/README.zh-CN.md)

</div>

Self-hosted VoWiFi/VoLTE voice, SMS, and GSMA SGP.22 eSIM platform written in Rust.

Run **`telrio-node`** on the Linux host holding your SIM or eUICC (OpenWrt router, 4G/5G USB modem host, Qualcomm stick, or PC/SC smart-card reader), connect it to **`telrio-hub`** on a VPS, and handle calls, SMS/OTP codes, and SGP.22 eSIM profile switching from native **iOS** (`PushKit` + `LiveCommunicationKit` + `VoiceProcessingIO`), **Android** (`Jetpack Compose` + `JNI`), and **macOS** (`AppKit` + `CoreAudio`) clients.

<p align="center">
  <img src="docs/images/ios-gateway.png" width="19%" alt="Node & eSIM Management" />
  <img src="docs/images/ios-messages.png" width="19%" alt="Messages & One-Tap OTP Copy" />
  <img src="docs/images/ios-recents.png" width="19%" alt="Recent Calls" />
  <img src="docs/images/ios-dialpad.png" width="19%" alt="Dialpad" />
  <img src="docs/images/ios-call.png" width="19%" alt="HD Voice Call" />
</p>

---

## Architecture

```text
             [SIM / GSMA SGP.22 eUICC / 4G-5G Modem / VoWiFi-VoLTE]
                                         │
             (PC/SC reader, serial or Unix AT, QMI, command script)
                                         ▼
                                   [telrio-node]  ◀── SGP.22 eUICC + VoWiFi/VoLTE
                                         │
             (Outbound WS / WSS, optional SOCKS5, encrypted control and voice relay)
                                         ▼
                                   [telrio-hub]   ◀── VPS relay, redb store & APNs push (blind relay or .p8)
                                         ▲
               (WS / WSS carrying encrypted control and native AMR / G.711 voice)
                                         │
           ┌─────────────────────────────┼─────────────────────────────┐
           ▼                             ▼                             ▼
[iOS: mobile/ios]                [Android: mobile/android]     [macOS: desktop/telrio]
PushKit + LiveCommunicationKit   Jetpack Compose + JNI         AppKit + telrio-ui reconciler
+ VoiceProcessingIO (iOS 18+)    + AudioTrack/AudioRecord AEC  + CoreAudio 16 kHz
```

- **Per-call ICE/SRTP with hub fallback**: `telrio-hub` coordinates signaling and call state while each call negotiates a direct IPv4/IPv6 `ICE/SRTP` media path between client and node. When a direct path is unavailable, audio relays through the hub without affecting other active calls.
- **Network handoff**: Reconnects control links and re-establishes media paths across interface changes (such as Wi-Fi to cellular) without dropping active calls.
- **No transcoding on nodes**: Nodes forward carrier RTP packets (`AMR-WB`, `AMR-NB`, or `G.711`) as-is. Encoding and decoding run on the client, keeping CPU load low on small routers and USB modems.

## Workspace Layout

| Path | Role |
| --- | --- |
| `crates/telrio-proto` | Wire framing, signaling messages, authenticated link encryption (ephemeral P-256 ECDH, HKDF, AES-128-GCM), WebSocket transport, per-call ICE/SRTP, OTP extraction, and `AMR-WB` / `AMR-NB` / `G.711` packetization and codecs |
| `crates/telrio-amr-wb` | `AMR-WB` codec wrapping `amr-wb` (bit-exact against 3GPP TS 26.174 test vectors), extended with lookahead packet-loss concealment (interpolating single lost frames when the next frame is buffered) and post-loss level clamping |
| `crates/telrio-node` | Edge daemon with a cross-platform userspace IMS stack: 3GPP SWu Wi-Fi Calling (`IKEv2` + `EAP-AKA`, UDP:4500 tunnel-mode ESP), TS 33.203 `ipsec-3gpp` transport-mode ESP, minimal userspace IPv4/IPv6 TCP/UDP stack, `IMS SIP` registration / calls / SMS-over-IP, passthrough `AMR-WB` / `AMR-NB` / `G.711` RTP, and Linux cellular `VoLTE` over the modem IMS bearer with NAS SMS fallback. Drives USB `PC/SC` readers, serial/Unix AT modems, QMI, or custom scripts (including GSMA SGP.22 eUICC operations), plus `telrio-node console` for standalone terminal testing |
| `crates/telrio-hub` | Central server with `redb` storage, multi-node aggregation, call ownership arbitration, built-in STUN (or external `--stun`), direct Apple `.p8` HTTP/2 APNs or `--apns-relay`, the `telrio-hub relay` stateless blind APNs relay subcommand, and an optional `--demo` sandbox |
| `crates/telrio-tls` | Shared RSA/ECDSA signature verification (for ePDG IKEv2 and GSMA SGP.22 certificates) and a minimal `rustls` TLS provider used for APNs and `wss://` / HTTPS connections |
| `crates/telrio-core` | Shared client state machine: reconnection, cursor-based history sync, call/media control, AMR codecs with DTX and comfort noise, adaptive jitter buffer, lookahead PLC, audio resampling, and incremental UI diffs |
| `crates/telrio-ffi` | C ABI (`include/telrio_ffi.h`) and JNI bindings exposing real-time audio I/O and JSON state updates to mobile clients |
| `desktop/telrio-ui` | Zero-dependency declarative desktop view tree and keyed reconciler |
| `desktop/telrio` | Native macOS `AppKit` (`objc2`) two-column desktop app with menu bar tray and CoreAudio 16 kHz `VoiceProcessingIO` |
| `mobile/ios` | Native iOS 18+ app (`PushKit`, `LiveCommunicationKit`, blind-encrypted APNs wakeup, and `VoiceProcessingIO` hardware AEC) |
| `mobile/android` | Native Android app (`Jetpack Compose` + `JNI`) |

---

## Quick Start

### 1. Start `telrio-hub` (VPS)

```sh
cargo build --locked --release -p telrio-hub

./target/release/telrio-hub \
  --data-dir /var/lib/telrio-hub \
  --bind 0.0.0.0:9472
```

Set `TELRIO_AGENT_SECRET` (for nodes) and `TELRIO_CLIENT_TOKEN` (for clients) as separate environment variables, and grant the service user write access to `--data-dir`. Nodes and clients share port `9472`: TCP handles WebSocket connections and UDP serves STUN. Peers declare their role during the handshake and authenticate against the corresponding secret.

Neither secret is sent in cleartext. Each connection runs an ephemeral P-256 ECDH handshake keyed with the pre-shared secret for mutual authentication, deriving per-session `AES-128-GCM` keys for all commands, SMS, and relayed audio. Because encryption happens inside the protocol frame, plain `ws://` is still end-to-end encrypted between peers and the hub, so `telrio-hub` does not need its own TLS certificate.

#### Running behind a reverse proxy or CDN

You can put an HTTPS reverse proxy or CDN (such as Nginx, Caddy, a Cloudflare proxied record, or a Cloudflare Tunnel pointing to `http://127.0.0.1:9472`) in front of `telrio-hub`. Connect nodes with `--hub wss://hub.example.com` and enable **TLS** (port `443`) in client settings. The proxy only sees the outer WebSocket; the inner protocol traffic remains encrypted directly between the hub and each peer. Turn off browser bot challenges on the hub hostname so WebSocket connections are not blocked.

HTTP proxies and CDNs do not forward UDP, so the hub's built-in STUN listener will not be reachable through the proxied hostname. Configure an external STUN server instead:

```sh
./target/release/telrio-hub \
  --data-dir /var/lib/telrio-hub \
  --bind 127.0.0.1:9472 \
  --stun stun.cloudflare.com
```

Clients and nodes will still establish direct P2P audio whenever NAT traversal succeeds (or directly over public IPv6 without STUN), falling back to WebSocket media relay through the proxy if needed.

#### iOS Push Notifications (APNs)

Without APNs configured, macOS, Android, and foreground iOS sessions work normally, but iOS cannot wake from the background or lock screen for incoming calls and SMS. Three mutually exclusive configurations are supported:

1. **App Store build (Official Stateless Blind Relay)**

   The App Store build (`com.xinvexo.telrio`) is signed by the project's Apple Developer team, so a self-hosted hub cannot push to it directly with a third-party `.p8` key. Point `telrio-hub` at the project's stateless push relay:

   ```sh
   ./target/release/telrio-hub \
     --data-dir /var/lib/telrio-hub \
     --bind 0.0.0.0:9472 \
     --apns-relay https://telrio.xinvexo.com/push
   ```

   Or set `TELRIO_APNS_RELAY=https://telrio.xinvexo.com/push` in the environment.

   - **Blind-encrypted payloads**: Before contacting the relay, `telrio-hub` encrypts incoming-call metadata with `AES-128-GCM` using a key derived via `HKDF-SHA256` from your `TELRIO_CLIENT_TOKEN`. SMS pushes contain no sender IDs, phone numbers, or message text, sending only a generic localized wake alert so the app fetches messages directly from your hub. The relay never has your `client_token` and cannot decrypt call or SMS metadata.
   - **Offline App Attest verification & zero persistence**: The relay runs in memory with no database and no access logs. When the iOS app registers push tokens, it generates an Apple `App Attest` attestation binding its own push tokens into `clientDataHash`. Your hub exchanges this attestation at `/v1/attest` for stateless `HMAC-SHA256` push tickets. The relay verifies the certificate chain locally against Apple's App Attest root CA, issuing tickets only for tokens held by a genuine app instance and rejecting invalid requests locally without contacting Apple.
   - **Rate limits**: `6` pushes/min and `60` pushes/day per device token; `30` pushes/min and `10` attestations/min per source (IPv4 address or IPv6 `/64` prefix). Tokens rejected by Apple are cached as dead for 24 hours. If Apple rejects `20` pushes within an hour (including in-flight unproven tokens), the relay temporarily restricts delivery to previously accepted tokens for the remainder of that hour.

2. **Self-signed iOS build (Direct Apple `.p8` APNs)**

   If you build and sign `mobile/ios` under your own Apple Developer team, configure `telrio-hub` to send HTTP/2 pushes directly to Apple APNs:

   ```sh
   ./target/release/telrio-hub \
     --data-dir /var/lib/telrio-hub \
     --bind 0.0.0.0:9472 \
     --apns-team-id <YOUR_TEAM_ID> \
     --apns-key-id <YOUR_KEY_ID> \
     --apns-key-file /etc/telrio/AuthKey_<YOUR_KEY_ID>.p8
   ```

   Environment equivalents: `TELRIO_APNS_TEAM_ID`, `TELRIO_APNS_KEY_ID`, and `TELRIO_APNS_KEY_FILE`.

3. **Self-hosting a Push Relay (`telrio-hub relay`)**

   If you distribute a custom-signed iOS build across multiple hubs and want to keep your `.p8` key (requires **APNs** permission) isolated in one stateless service, run `telrio-hub relay`. The app must be signed under `--apns-team-id` with `--bundle-id` and the **App Attest** capability enabled:

   ```sh
   ./target/release/telrio-hub relay \
     --bind 127.0.0.1:9473 \
     --bundle-id <YOUR_BUNDLE_ID> \
     --apns-team-id <YOUR_TEAM_ID> \
     --apns-key-id <YOUR_KEY_ID> \
     --apns-key-file /etc/telrio-relay/AuthKey_<YOUR_KEY_ID>.p8 \
     --trust-proxy-headers
   ```

   Put a TLS reverse proxy in front of `/healthz`, `/v1/attest`, and `/v1/push` (stripping any prefix such as `/push`, which `--apns-relay` handles automatically) and disable access logs. With `--trust-proxy-headers`, the relay rate-limits against the **last** IP in `X-Forwarded-For` so client-supplied header prefixes are ignored. In nginx, use `proxy_set_header X-Forwarded-For $remote_addr;` (when behind a CDN, restore `$remote_addr` first via `real_ip_header` and `set_real_ip_from`). `GET /healthz` returns `200 ok`.

### 2. Start `telrio-node` (Edge Host)

```sh
cargo build --locked --release -p telrio-node

./target/release/telrio-node \
  --hub "${TELRIO_HUB_HOST}:9472" \
  --state-dir /var/lib/telrio-node \
  --modem auto
```

Set `TELRIO_HUB_HOST` to the hub's hostname or IP and provide the matching `TELRIO_AGENT_SECRET` in the environment. Use `--hub wss://HOST` when connecting through a TLS proxy, and pass `--socks5 HOST:PORT` if an outbound proxy is required. Run `telrio-node --help` to see all modem backend flags.

Cross-compiling a static ARMv7 soft-float Linux binary:

```sh
rustup target add armv7-unknown-linux-musleabi
CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABI_LINKER=rust-lld \
  cargo build --locked --release --target armv7-unknown-linux-musleabi -p telrio-node
```

Interactive standalone mode (drives SIM/modem lines directly from a terminal without a hub):

```sh
./target/release/telrio-node console --modem pcsc --iccids "$TELRIO_ICCIDS"
```

### 3. Install & Connect Mobile Clients (iOS / Android)

Enter the hub host, port, and `TELRIO_CLIENT_TOKEN` in the app. On first connection, the client syncs call and SMS history from the hub.

#### iOS

Install from the **[App Store](https://apps.apple.com/app/telrio/id6846988195)** (iOS 18.0+), and configure `--apns-relay https://telrio.xinvexo.com/push` on your `telrio-hub` to receive background call and SMS push notifications.

To build from source, install Xcode and XcodeGen, then set your own Team ID and custom Bundle ID in `mobile/ios/Local.xcconfig` (gitignored; a paid Apple Developer account is required for Push Notifications and App Attest entitlements):

```ini
DEVELOPMENT_TEAM = <YOUR_TEAM_ID>
PRODUCT_BUNDLE_IDENTIFIER = <YOUR_BUNDLE_ID>
```

Build the Rust static library, generate the Xcode project, and open it in Xcode to sign and run on your device:

```sh
mobile/ios/build-rust-ios.sh
xcodegen generate --spec mobile/ios/project.yml
open mobile/ios/Telrio.xcodeproj
```

#### Android

Requires JDK 17, Android SDK 36, NDK `26.3.11579264`, and the Rust `aarch64-linux-android` target. Gradle builds `libtelrio_ffi.so` automatically:

```sh
rustup target add aarch64-linux-android
(cd mobile/android && ./gradlew assembleRelease)
```

Output APK: `mobile/android/app/build/outputs/apk/release/app-release.apk`.

### 4. macOS Desktop Client (Optional)

```sh
cargo run --locked --release -p telrio
```

Connect with the same hub host, port, and client token.

## Privacy

See [PRIVACY.md](PRIVACY.md).

## Verification

```sh
cargo build --locked -p telrio -p telrio-hub
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

`crates/telrio-hub/tests/live_lines.rs` contains opt-in hardware tests that place real carrier calls and SMS (standard carrier rates apply). Set `TELRIO_LIVE_HUB`, `TELRIO_CLIENT_TOKEN`, `TELRIO_LIVE_DEVICE`, `TELRIO_LIVE_FROM`, and `TELRIO_LIVE_TO` (two distinct registered E.164 lines on the same idle node) and run one test at a time:

```sh
cargo test --release --locked -p telrio-hub --test live_lines -- --ignored --exact live_sms_between_the_nodes_own_lines --nocapture
cargo test --release --locked -p telrio-hub --test live_lines -- --ignored --exact live_call_between_the_nodes_own_lines --nocapture
```

`live_voice_between_the_nodes_own_lines` streams a 16 kHz mono 16-bit PCM WAV file (`TELRIO_LIVE_SPEECH`) in both directions over a live call and records arrival timestamps, raw RTP frames, and rendered output into `TELRIO_LIVE_TRACE`. `voice_lab` can then replay real network packet traces deterministically when tuning jitter-buffer or PLC changes, or simulate random packet loss offline:

```sh
cargo run --release -p telrio-core --example voice_lab -- replay <trace> <out.wav>
cargo run --release -p telrio-core --example voice_lab -- lose <speech.wav> <percent> <seed> <out.wav>
```

For testing live Wi-Fi-to-cellular handoff on physical hardware, `crates/telrio-core/examples/roam.rs` provides a headless client intended to run on an Android phone over `adb` (placing a loopback call with `TELRIO_LOOP` while toggling interfaces via `svc wifi disable`). Build and usage instructions are in the header of `roam.rs`.

## Disclaimer

- **Lawful Personal Use Only**: Telrio is built for managing SIM/eSIM cards and hardware that you personally and lawfully own, for self-hosted personal communication and technical research. Unauthorized telecom access, bulk/automated calling or messaging, spam, fraud, or any unlawful use is prohibited.
- **Compliance & Carrier Charges**: You are responsible for complying with local telecommunications laws and your carrier's terms of service, and for any carrier fees, roaming charges, or account restrictions incurred.
- **No Emergency Calling**: Telrio is not a replacement for standard telephone service and does not guarantee access to emergency numbers (such as 110, 112, or 911). Do not rely on it for emergency calls.
- **No Warranty or Liability**: Provided "AS IS" under the [Apache-2.0 License](LICENSE) without warranty of any kind. The authors and contributors assume no liability for any damages or misuse.

## License & Community

- **License**: [Apache License, Version 2.0](LICENSE) (`Apache-2.0`).
- **Community**: [LINUX DO](https://linux.do)
