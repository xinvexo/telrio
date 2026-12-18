<div align="center">

# Telrio

[![iOS](https://img.shields.io/badge/iOS-18%2B%20App%20Store-007AFF?logo=apple&logoColor=white)](https://apps.apple.com/app/telrio/id6846988195)
![Android](https://img.shields.io/badge/Android-ARM64-34A853?logo=android&logoColor=white)
![macOS](https://img.shields.io/badge/macOS-Apple%20Silicon%20%7C%20Intel-000000?logo=apple&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-x64%20%7C%20ARM64%20%7C%20ARMv7-FCC624?logo=linux&logoColor=white)
[![License](https://img.shields.io/badge/License-Apache--2.0-75B81D)](LICENSE)

**English** · [简体中文](docs/README.zh-CN.md)

</div>

Universal self-hosted voice, SMS & eSIM management platform.

Run **`telrio-node`** on your edge device (Linux/OpenWrt router, 4G/5G USB modem host, Snapdragon stick, PC/SC smart-card box, or SIP gateway), connect it to **`telrio-hub`** on your VPS, and make/receive phone calls, receive OTP SMS, and switch GSMA SGP.22 eUICC / eSIM profiles natively on **iOS** (`PushKit` + `LiveCommunicationKit` + `VoiceProcessingIO`), **Android** (`Jetpack Compose` + `JNI`), and **macOS** (`AppKit` + `CoreAudio`).

<p align="center">
  <img src="docs/images/ios-gateway.png" width="19%" alt="Gateway & eSIM Management" />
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
             (Outbound WS / WSS, optional SOCKS5, protected control and voice relay)
                                         ▼
                                   [telrio-hub]   ◀── VPS relay, redb store & APNs push (blind relay or .p8)
                                         ▲
               (WS / WSS carrying protected control and the line's own AMR / G.711 voice)
                                         │
           ┌─────────────────────────────┼─────────────────────────────┐
           ▼                             ▼                             ▼
[iOS: mobile/ios]                [Android: mobile/android]     [macOS: desktop/telrio]
PushKit + LiveCommunicationKit   Jetpack Compose + JNI         AppKit + telrio-ui reconciler
+ VoiceProcessingIO (iOS 18+)    + AudioTrack/AudioRecord AEC  + CoreAudio 16 kHz
```

- **Direct P2P with relay fallback**: `telrio-hub` handles signaling and call state, while each call establishes its own IPv4/IPv6 `ICE/SRTP` direct path between client and node. Media falls back to the hub seamlessly whenever direct connectivity is unavailable, and concurrent calls do not interfere with each other.
- **Seamless network handoff**: Automatically picks the best available path and reconnects across network changes (such as Wi-Fi to cellular) without dropping the call.
- **Zero transcoding on nodes**: Voice passes through nodes in the carrier's native codec (`AMR-WB`, `AMR`, or `G.711`) and is encoded/decoded on the client, keeping CPU usage minimal on routers and USB sticks.

## Workspace Layout

| Path | Role |
| --- | --- |
| `crates/telrio-proto` | Wire framing, role-specific signaling, protected links (ephemeral P-256 ECDH, HKDF and AES-128-GCM), WebSocket, per-call ICE/SRTP, OTP extraction, and the voice of a call as its line carries it: the `AMR-WB` / `AMR-NB` / `G.711` formats, the packet, and the codec a client speaks and hears through; and the releases of the workspace's programs: the signed manifest, and a package taking the place of a file or of the program that runs |
| `crates/telrio-amr-wb` | The AMR-WB codec: the `amr-wb` crate (bit-exact on the 3GPP TS 26.174 vectors), with one thing added to its decoder. A frame that was lost is made up from the frames on both sides of it, where the one after it has come, and what follows a loss is held to the level the speech had |
| `crates/telrio-node` | On-device daemon. Its IMS engine runs entirely in userspace and is the same on every host: 3GPP SWu Wi-Fi Calling (`IKEv2` + `EAP-AKA`, tunnel-mode ESP in UDP:4500), TS 33.203 `ipsec-3gpp` transport-mode ESP, its own small IPv4/IPv6 TCP/UDP stack, `IMS SIP` registration / calls / SMS-over-IP and `AMR-WB` / `AMR-NB` / `G.711` RTP, relayed to and from whoever has the call without transcoding; cellular `VoLTE` over the modem's IMS bearer on Linux, with SMS over NAS through the modem where the network offers none over IP. Underneath, one modem layer of typed operations (radio, registration, IMS bearer, SMS, card and GSMA SGP.22 eUICC) over USB `PC/SC` readers, serial / Unix AT modems or a custom script; and `telrio-node console` to drive lines from a terminal without a hub |
| `crates/telrio-hub` | Relay server with `redb` storage, node aggregation, call ownership, embedded STUN (or one named with `--stun`) and per-call credential exchange, direct Apple `.p8` HTTP/2 APNs or `--apns-relay`, `telrio-hub relay` stateless blind APNs stamping relay, upgrades of itself and of its nodes to the newest release, and an optional `--demo` sandbox device |
| `crates/telrio-tls` | The public-key checks the workspace needs, in one place: RSA / ECDSA signature verification (used by the node for the ePDG's IKEv2 certificate), on top of it a minimal `rustls` crypto provider (TLS 1.3, `TLS_AES_128_GCM_SHA256`, P-256), and the TLS client connections made with it: the hub's to APNs, a node's or a client's to a hub behind a TLS proxy, and the HTTPS requests a release is read with |
| `crates/telrio-core` | Shared client engine with reconnect, cursor sync, call and media state, the voice codec of each call's line (AMR with discontinuous transmission and comfort noise as between phones), adaptive jitter buffering, lost frames made up with the frame after them in hand, resampling and incremental UI updates |
| `crates/telrio-ffi` | Real-time audio & JSON state C-ABI (`include/telrio_ffi.h`) and JNI bindings for native mobile apps |
| `desktop/telrio-ui` | Zero-dependency declarative desktop UI tree and keyed reconciler |
| `desktop/telrio` | Native macOS `AppKit` (`objc2`) 2-column desktop client + Menu Bar Tray + CoreAudio 16 kHz `VoiceProcessingIO` client |
| `mobile/ios` | Native iOS 18+ iPhone app (`PushKit`, `LiveCommunicationKit`, lock-screen sealed APNs wakeup, and `VoiceProcessingIO` hardware earpiece AEC) |
| `mobile/android` | Native Android client sharing `telrio-core` / `telrio-ffi` over JNI |

---

## Quick Start

### 1. Start `telrio-hub` (VPS)

```sh
cargo build --locked --release -p telrio-hub

./target/release/telrio-hub \
  --data-dir /var/lib/telrio-hub \
  --bind 0.0.0.0:9472
```

Provide `TELRIO_AGENT_SECRET` and `TELRIO_CLIENT_TOKEN` as separate secrets in the service
environment. The hub user needs write access to the data directory. Nodes and clients come to
the same port: TCP 9472 carries the WebSocket of either, UDP 9472 answers STUN. What a peer
says it is when it opens its link decides which of the two secrets it has to hold.

Neither secret ever crosses the network. A node or client opens its link with an ephemeral
Diffie-Hellman exchange keyed with the secret it shares with the hub; each side proves that it
holds the secret, and everything after that (commands, messages, relayed voice) is encrypted
and authenticated under keys made for that one connection. This holds on plain `ws://`: the
hub needs no certificate, and speaks no TLS itself.

#### Behind a reverse proxy or a CDN

Something that ends TLS can stand in front of the hub: a reverse proxy, or a content delivery
network such as Cloudflare (a proxied DNS record, or a Cloudflare Tunnel pointed at
`http://127.0.0.1:9472`). Nodes and clients then come to it over `wss://`, at the root of its
host: a node with `--hub wss://hub.example.com`, a client with **Use TLS** switched on in its
server form (port 443). What the proxy sees is the WebSocket; the link inside it stays sealed
between the hub and its peer, as above. A proxy that challenges visitors it takes for bots has
to let the hub's host through: nodes and clients are programs, not browsers.

Such a proxy passes no UDP on, so the hub's own STUN server is not reached at the hub's name.
Name one for the two ends of a call to ask instead:

```sh
./target/release/telrio-hub \
  --data-dir /var/lib/telrio-hub \
  --bind 127.0.0.1:9472 \
  --stun stun.cloudflare.com
```

A call's voice then still goes directly between client and node where a path is found (and
with public IPv6 at both ends one is found without any STUN server). Where none is, it goes
through the hub, which is through the proxy twice: it is then as good as the way from each end
to the proxy's edge.

#### iOS Push Notifications (APNs)

Without APNs configured, `telrio-hub` works normally for macOS, Android, and foreground iOS sessions,
but iOS will not wake from the lock screen or background for incoming calls and SMS. Three modes are
supported (relay and direct `.p8` flags are mutually exclusive):

1. **App Store build — Official Stateless Blind Relay**

   The App Store app (`com.xinvexo.telrio`) is signed with the project's Apple team key, so your
   self-hosted hub cannot sign APNs pushes for it directly. Point `telrio-hub` at the project's
   stateless blind push relay:

   ```sh
   ./target/release/telrio-hub \
     --data-dir /var/lib/telrio-hub \
     --bind 0.0.0.0:9472 \
     --apns-relay https://telrio.xinvexo.com/push
   ```

   You can also set `TELRIO_APNS_RELAY=https://telrio.xinvexo.com/push` in the service environment.

   - **End-to-end sealed & PII-free**: Before calling the relay, your hub seals incoming-call
     payloads with `AES-128-GCM` under a key derived via `HKDF-SHA256` from your private
     `TELRIO_CLIENT_TOKEN`. SMS pushes carry no phone numbers, sender IDs, or message text—only a
     generic wake alert so the app fetches the message directly from your hub. The relay never sees
     your `client_token` and cannot read caller IDs, numbers, or SMS text.
   - **Zero persistence & anti-abuse**: The relay keeps no database and disables access logs. When
     the app registers its push tokens, it has Apple attest a key for it (App Attest) with those
     tokens sealed in, and your hub hands the attestation to `/v1/attest` for stateless
     HMAC-SHA256 push tickets, one for each token. The relay judges the attestation by itself,
     against Apple's root: only an instance of the app gets tickets, only for the tokens it holds,
     and what is forged is never put to Apple.
   - **Rate limits**: `6` pushes/min and `60` pushes/day per device token; `30` pushes/min and `10`
     attestations/min per source (an IPv4 address, or an IPv6 /64); a token Apple refused is not
     tried again for 24h; and once Apple has refused `20` pushes in an hour, only tokens it has
     taken a push for are sent to until the hour is over.

2. **Self-signed iOS build — Direct Apple `.p8` APNs**

   If you compile and sign `mobile/ios` under your own Apple Developer team, configure `telrio-hub`
   to talk directly to Apple's HTTP/2 APNs endpoints:

   ```sh
   ./target/release/telrio-hub \
     --data-dir /var/lib/telrio-hub \
     --bind 0.0.0.0:9472 \
     --apns-team-id <YOUR_TEAM_ID> \
     --apns-key-id <YOUR_KEY_ID> \
     --apns-key-file /etc/telrio/AuthKey_<YOUR_KEY_ID>.p8
   ```

   Equivalent environment variables: `TELRIO_APNS_TEAM_ID`, `TELRIO_APNS_KEY_ID`, and
   `TELRIO_APNS_KEY_FILE`.

3. **Self-hosting a Push Relay (`telrio-hub relay`)**

   To serve multiple hubs for your own signed bundle ID while isolating the `.p8` key (with
   **APNs** enabled) in one stateless process. The key's team and `--bundle-id` name the app whose
   attestations the relay takes, and that app is built with the **App Attest** capability, as
   `mobile/ios` is:

   ```sh
   ./target/release/telrio-hub relay \
     --bind 127.0.0.1:9473 \
     --bundle-id <YOUR_BUNDLE_ID> \
     --apns-team-id <YOUR_TEAM_ID> \
     --apns-key-id <YOUR_KEY_ID> \
     --apns-key-file /etc/telrio-relay/AuthKey_<YOUR_KEY_ID>.p8 \
     --trust-proxy-headers
   ```

   Expose it behind a TLS reverse proxy that forwards `/healthz`, `/v1/attest`, and `/v1/push`
   (any path prefix such as `/push` is stripped before proxying and handled automatically by
   `--apns-relay`), writes the client's address last in `X-Forwarded-For`, and disables access
   logs. With `--trust-proxy-headers` the relay counts a request against the last address in
   that header, the one the proxy wrote: what a client sends along stands before it and is not
   believed. In nginx that is `proxy_set_header X-Forwarded-For $remote_addr;`, and behind a
   CDN `$remote_addr` is first made the client's with `real_ip_header` and `set_real_ip_from`
   for the CDN's addresses. `GET /healthz` returns `200 ok`.

### 2. Start `telrio-node` (On Edge Device — Out-of-the-Box)

```sh
cargo build --locked --release -p telrio-node

./target/release/telrio-node \
  --hub "${TELRIO_HUB_HOST}:9472" \
  --state-dir /var/lib/telrio-node \
  --modem auto
```

Set `TELRIO_HUB_HOST` to the hub's DNS name or IP and pass the same `TELRIO_AGENT_SECRET`
in the node's environment. For a hub behind a TLS proxy the address is `--hub wss://HOST`.
Use `--socks5 HOST:PORT` only when a proxy is needed. Install the
binary and state directory on persistent storage. The service manager should run the binary
directly. Use `telrio-node --help` for modem options.

For example, build a static ARMv7 soft-float Linux binary with the standard Rust target.

```sh
rustup target add armv7-unknown-linux-musleabi
CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABI_LINKER=rust-lld \
  cargo build --locked --release --target armv7-unknown-linux-musleabi -p telrio-node
```

Lines can also be exercised without a hub or a client, straight from a terminal:

```sh
./target/release/telrio-node console --modem pcsc --iccids "$TELRIO_ICCIDS"
```

### 3. Install & Connect Mobile Clients (iOS / Android)

Enter the hub host, port, and client token in the app to connect. On first sync, the client pulls history from the hub automatically (when the local history schema changes in an upgrade, only the history cache is rebuilt while your server settings stay).

#### iOS

Install from the **[App Store](https://apps.apple.com/app/telrio/id6846988195)** (requires iOS 18.0 or later), and configure `--apns-relay https://telrio.xinvexo.com/push` on your `telrio-hub` for lock-screen incoming calls and SMS notifications.

To build and self-sign from source instead, you need Xcode, XcodeGen, and an Apple Developer signing team with Push Notifications and App Attest enabled. Put `DEVELOPMENT_TEAM = <YOUR_TEAM_ID>` in `mobile/ios/Local.xcconfig` (gitignored, or pass `DEVELOPMENT_TEAM=<YOUR_TEAM_ID>` to `xcodebuild`), then build the Rust framework and archive from the workspace root:

```sh
mobile/ios/build-rust-ios.sh
xcodegen generate --spec mobile/ios/project.yml
xcodebuild -project mobile/ios/Telrio.xcodeproj -scheme Telrio -configuration Release \
  -destination 'generic/platform=iOS' -archivePath "$PWD/target/Telrio.xcarchive" archive
xcodebuild -exportArchive -archivePath "$PWD/target/Telrio.xcarchive" \
  -exportPath "$PWD/target/ios-production" -exportOptionsPlist mobile/ios/ExportOptions.plist \
  -allowProvisioningUpdates
```

`mobile/ios/ExportOptions.plist` defaults to `app-store-connect` for App Store Connect / TestFlight uploads (switch to `release-testing` for Ad Hoc exports to registered devices). Check `aps-environment` in the exported app's signature for the push environment.

#### Android

Requires JDK 17, Android SDK 36, NDK `26.3.11579264`, and the Rust `aarch64-linux-android` target. Gradle builds the Rust JNI library (`libtelrio_ffi.so`) automatically:

```sh
rustup target add aarch64-linux-android
(cd mobile/android && ./gradlew assembleRelease)
```

The APK is written to `mobile/android/app/build/outputs/apk/release/app-release.apk`.

### 4. macOS Desktop Client (Optional)

```sh
cargo run --locked --release -p telrio
```

Connect using the same hub host, port, and client token.

### Upgrades

A release is published on GitHub with a package for each target it was built for and a
manifest that names them (the release's version, and which of its files each package is, how
long it is and what its SHA-256 is), signed with the release key. Nothing of a release is
taken on any other word: whoever reads the manifest checks the signature against the public
half the program carries, and a package against the manifest.

So it does not matter where a release is read. The project's site keeps a copy of the newest
releases for where GitHub cannot be reached, laid out as GitHub lays them out (`PUBLISHED_AT`
in `crates/telrio-proto/src/release.rs`). A program asks GitHub, then the site, takes the
release from the first that gives its manifest, and asks for the release's packages there
first; a package that does not come whole from one is begun anew at the other.

- The hub looks at the newest release when a client connects or comes to the foreground and
  what it knows is older than twelve hours, and when a client asks. Where the hub and each
  of its nodes stand with the releases is a part of what the hub says of itself and of that
  node, as the version each runs is, and a client shows it there: the server's version under
  Settings > Server, where the hub is also asked to look again, and a gateway's software
  version among the gateway's status. A newer release is offered in that same row, and the
  hub becomes it or has the node become it once the user has agreed. One at a time, and not
  during a call.
- A node fetches nothing. Its hub fetches the node's package, checks it, and passes it on
  over the link the two have; the node is handed the manifest as it was published and checks
  for itself whose it is and that the package is the one it names.
- A program that takes the place of a hub or a node is run first, where it is to run, and
  has to say that it is the release's version (`--version`), which it does only after it has
  drawn random numbers from the system. One that does not run there, or is not the version,
  leaves the program that runs as it is. The program then starts again in its process as the
  new one, whatever it was started by.
- The hub's file has to be one the hub may replace: the hub writes the new program beside it
  (`telrio-hub.part`) and renames it. A hub run by a service user from a directory that
  belongs to root will say that it has no permission to.
- The macOS app and the Android app look at the releases themselves and fetch their own
  package, from the app's version under Settings > General: the macOS app puts the new
  bundle in its place and opens it, the Android app hands the package to the system's
  installer. An app from a store is the store's to bring up to date, and a macOS app signed
  with a developer's certificate is not replaced by a release, which is signed ad hoc: such
  an app shows its version and no more.

A package is named for its target, `telrio-<hub|node|app>-<system>-<processor>`, the name
the program that looks for it gives itself.

Pushing the tag `v<version>`, the workspace's version in `Cargo.toml`, runs
`.github/workflows/release.yml`, which builds the packages, signs the manifest and publishes
the release. It needs three secrets: `TELRIO_RELEASE_SIGNING_KEY` (the release key, a P-256
private key as PKCS#8 PEM: `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256`;
its public half is `RELEASE_PUBLIC_KEY` in `crates/telrio-proto/src/release.rs`, and the
signing tool prints the bytes to put there for a key that is not the one the programs
carry), and `ANDROID_KEYSTORE` with `ANDROID_KEYSTORE_PASSWORD` (the keystore every Android
release is signed with, in Base64, the key under the alias `telrio`: Android puts an app in
the place of another only if one key signed both).

## Privacy

See [PRIVACY.md](PRIVACY.md).

## Verification

```sh
cargo build --locked -p telrio -p telrio-hub
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

The opt-in tests in `crates/telrio-hub/tests/live_lines.rs` send real traffic and may incur
carrier charges. Set `TELRIO_LIVE_HUB` (the hub's address, as a node is given it),
`TELRIO_CLIENT_TOKEN`, `TELRIO_LIVE_DEVICE`, `TELRIO_LIVE_FROM` and `TELRIO_LIVE_TO`. The two
international numbers must identify distinct registered lines on the same idle device. Run one
test at a time.

```sh
cargo test --release --locked -p telrio-hub --test live_lines -- --ignored --exact live_sms_between_the_nodes_own_lines --nocapture
cargo test --release --locked -p telrio-hub --test live_lines -- --ignored --exact live_call_between_the_nodes_own_lines --nocapture
```

`live_voice_between_the_nodes_own_lines` places the same call and plays the speech of a WAV
file through it, one way and then the other (`TELRIO_LIVE_SPEECH`: 16 kHz, mono, 16 bits). Into
the directory `TELRIO_LIVE_TRACE` it writes every packet that arrived, with its time, and the
sound the client made of them. Such a record plays again through the client's own path from
packets to sound, as often as wanted and always the same, so what a change to that path does
to a call a real network carried is heard, and measured, without placing the call again;
`lose` takes packets out of a recording at random instead, as a line would that loses them one
by one.

```sh
cargo run --release -p telrio-core --example voice_lab -- replay <trace> <out.wav>
cargo run --release -p telrio-core --example voice_lab -- lose <speech.wav> <per cent> <seed> <out.wav>
```

What a call does when its client's network goes away shows only on a device that has a
network to lose. `roam` is a client without an interface for such a device (an Android phone
over adb): it places a call from one of the node's lines, to the other one and answered there
by itself with `TELRIO_LOOP`, and says where its link and its calls stand whenever that
changes, while the network is switched from outside (`svc wifi disable`). How to build and
run it is at the top of `crates/telrio-core/examples/roam.rs`.

## Disclaimer

- **Lawful Personal Use Only**: Telrio is intended solely for managing SIM/eSIM cards and hardware that you personally and lawfully own, for self-hosted personal communication and technical research. Any unauthorized telecom access, bulk/automated calling or messaging, spam, fraud, or other unlawful use is strictly prohibited.
- **Compliance & Carrier Charges**: You are solely responsible for complying with applicable telecommunications laws, regulations, and your carrier's terms of service, as well as any carrier fees, roaming charges, or account restrictions resulting from using this software.
- **No Emergency Calling**: Telrio is not a replacement for standard emergency telecommunications services and does not guarantee access to emergency numbers (e.g., 110, 112, 911). Do not rely on it for emergency calls.
- **No Warranty or Liability**: Provided "AS IS" under the [Apache-2.0 License](LICENSE) without warranties of any kind. The authors and contributors assume no liability for any direct or indirect damages, or for any third-party modification, redistribution, or misuse of this software.

## License & Community

- **License**: Licensed under the [Apache License, Version 2.0](LICENSE) (`Apache-2.0`).
- **Community**: [LINUX DO](https://linux.do)
