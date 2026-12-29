<div align="center">

# Telrio

[![iOS](https://img.shields.io/badge/iOS-18%2B%20App%20Store-007AFF?logo=apple&logoColor=white)](https://apps.apple.com/app/telrio/id6846988195)
![Android](https://img.shields.io/badge/Android-ARM64-34A853?logo=android&logoColor=white)
![macOS](https://img.shields.io/badge/macOS-Apple%20Silicon%20%7C%20Intel-000000?logo=apple&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-x64%20%7C%20ARM64%20%7C%20ARMv7-FCC624?logo=linux&logoColor=white)
[![License](https://img.shields.io/badge/License-Apache--2.0-75B81D)](../LICENSE)

[English](../README.md) · **简体中文**

</div>

基于 Rust 编写的自托管 VoWiFi/VoLTE 语音通话、短信与 GSMA SGP.22 eSIM 管理平台。

在插卡的 Linux 设备（OpenWrt 路由器、4G/5G 网卡主机、高通随身 Wi-Fi 棒或接了 PC/SC 读卡器的机器）上运行 **`telrio-node`**，连到云服务器上的 **`telrio-hub`**，就能在 **iOS**（`PushKit` + `LiveCommunicationKit` + `VoiceProcessingIO`）、**Android**（`Jetpack Compose` + `JNI`）与 **macOS**（`AppKit` + `CoreAudio`）原生客户端上接打电话、收发短信与验证码，以及远程写卡、切换和管理 GSMA SGP.22 eSIM。

<p align="center">
  <img src="images/ios-gateway.png" width="19%" alt="节点与多 eSIM 管理" />
  <img src="images/ios-messages.png" width="19%" alt="短信与验证码一键复制" />
  <img src="images/ios-recents.png" width="19%" alt="最近通话" />
  <img src="images/ios-dialpad.png" width="19%" alt="拨号盘" />
  <img src="images/ios-call.png" width="19%" alt="HD 高清语音通话" />
</p>

---

## 架构概览

```text
             [SIM / GSMA SGP.22 eUICC / 4G-5G Modem / VoWiFi-VoLTE]
                                         │
               (PC/SC 读卡器、串口或 Unix AT、QMI、自定义脚本)
                                         ▼
                                   [telrio-node]  ◀── SGP.22 eUICC + VoWiFi/VoLTE
                                         │
             (主动出站 WS / WSS，可选 SOCKS5，加密控制链路与语音中继)
                                         ▼
                                   [telrio-hub]   ◀── VPS 中继、redb 存储与 APNs 推送（盲加密中继或自备 .p8）
                                         ▲
               (WS / WSS 承载加密控制信令与原生 AMR / G.711 语音)
                                         │
           ┌─────────────────────────────┼─────────────────────────────┐
           ▼                             ▼                             ▼
[iOS: mobile/ios]                [Android: mobile/android]     [macOS: desktop/telrio]
PushKit + LiveCommunicationKit   Jetpack Compose + JNI         AppKit + telrio-ui 视图协调器
+ VoiceProcessingIO (iOS 18+)    + AudioTrack/AudioRecord AEC  + CoreAudio 16 kHz
```

- **单通电话独立 ICE/SRTP 直连与中继回退**：`telrio-hub` 负责信令与状态同步，每通电话在客户端与节点之间独立协商 IPv4/IPv6 `ICE/SRTP` 点对点语音通道；无法直连时自动经 `telrio-hub` 中继，多路并发通话互不干扰。
- **切网不断话**：Wi-Fi 与蜂窝网络切换时自动重连控制链路并重建媒体路径，保持通话不断。
- **节点零转码**：节点直接透传运营商原生 RTP 语音包（`AMR-WB`、`AMR-NB` 或 `G.711`），编解码在客户端完成，小型路由器与随身 Wi-Fi 棒也能低负载运行。

## 工作区目录结构

| 路径 | 职责说明 |
| --- | --- |
| `crates/telrio-proto` | 线协议分帧、角色信令、认证加密传输链路（临时 `P-256 ECDH`、`HKDF`、`AES-128-GCM`）、WebSocket、单通话 `ICE/SRTP`、验证码提取及 `AMR-WB` / `AMR-NB` / `G.711` 封包与编解码器 |
| `crates/telrio-amr-wb` | `AMR-WB` 编解码器：封装 `amr-wb`（通过 3GPP TS 26.174 测试向量逐位验证），解码侧扩展了单帧前瞻丢包补偿（利用已缓冲的后一帧插值恢复丢失帧）与丢包后电平限幅 |
| `crates/telrio-node` | 插卡主机节点守护进程，内置跨平台全用户态 IMS 协议栈：3GPP SWu Wi-Fi Calling（`IKEv2` + `EAP-AKA`、UDP:4500 隧道模式 ESP）、TS 33.203 `ipsec-3gpp` 传输模式 ESP、精简用户态 IPv4/IPv6 TCP/UDP 栈、`IMS SIP` 注册/呼叫/SMS-over-IP、零转码 RTP 透传，以及 Linux 蜂窝硬件上的 `VoLTE` 与 NAS 短信回退。底层统一驱动 USB `PC/SC` 读卡器、串口/Unix AT 模组、QMI 或自定义脚本（含 GSMA SGP.22 eUICC 管理），并提供脱离 Hub 独立调试的 `telrio-node console` |
| `crates/telrio-hub` | 中继服务端：内置 `redb` 存储、多节点聚合、通话接管仲裁、内嵌 STUN（或 `--stun` 指定外部 STUN）、Apple `.p8` HTTP/2 APNs 直推或 `--apns-relay`、`telrio-hub relay` 无状态盲加密 APNs 中继子命令，以及可选的 `--demo` 沙箱模式 |
| `crates/telrio-tls` | 统一 RSA / ECDSA 签名校验（用于节点验证运营商 ePDG IKEv2 与 GSMA SGP.22 证书）与最小 `rustls` TLS 提供器，用于 APNs 及 `wss://` / HTTPS 连接 |
| `crates/telrio-core` | 跨平台客户端核心状态机：自动重连、游标历史同步、通话与音频控制、带 DTX 与舒适噪声的 AMR 编解码、自适应抖动缓冲、前瞻丢包补偿、重采样与增量 UI 更新 |
| `crates/telrio-ffi` | 面向移动端原生客户端的实时音频 I/O 与 JSON 状态 C-ABI（`include/telrio_ffi.h`）及 JNI 绑定 |
| `desktop/telrio-ui` | 零第三方依赖的声明式桌面视图树与增量协调器 |
| `desktop/telrio` | 原生 macOS `AppKit`（`objc2`）双栏桌面客户端，支持菜单栏托盘与 CoreAudio 16 kHz `VoiceProcessingIO` |
| `mobile/ios` | 原生 iOS 18+ 客户端（`PushKit`、`LiveCommunicationKit`、锁屏盲加密 APNs 唤醒与 `VoiceProcessingIO` 硬件回声消除） |
| `mobile/android` | 原生 Android 客户端（`Jetpack Compose` + `JNI`） |

---

## 快速开始

### 1. 启动 `telrio-hub`（云服务器 / VPS）

```sh
cargo build --locked --release -p telrio-hub

./target/release/telrio-hub \
  --data-dir /var/lib/telrio-hub \
  --bind 0.0.0.0:9472
```

在环境变量中分别设置 `TELRIO_AGENT_SECRET`（供节点认证）与 `TELRIO_CLIENT_TOKEN`（供客户端认证），并确保运行用户对 `--data-dir` 有写权限。节点与客户端共用 `9472` 端口：TCP 跑 WebSocket，UDP 跑 STUN，握手时按各自的角色和密钥完成双向认证。

两项密钥都不会在网络上明文传输。每次连接都会用预共享密钥配合临时 P-256 ECDH 密钥交换完成双向认证，并协商独立的会话级 `AES-128-GCM` 密钥；后续所有控制指令、短信与中继语音都在协议内部加密传输。即使直接走 `ws://`，数据也全程加密，`telrio-hub` 本身不需要配置 HTTPS/TLS 证书。

#### 套反向代理或 CDN（HTTPS / WSS）

在 `telrio-hub` 前面加一层 HTTPS 反向代理或 CDN（比如 Nginx、Caddy、Cloudflare 代理或指向 `http://127.0.0.1:9472` 的 Cloudflare Tunnel）。节点改用 `--hub wss://hub.example.com` 连接，客户端在服务器设置里打开 **TLS**（端口 `443`）即可。反代和 CDN 只能看到外层 WebSocket 流量，内部数据依然由 Hub 与各端直接加密。记得关掉该域名的人机验证（如 Cloudflare 五秒盾），避免 WebSocket 连接被拦截。

HTTP 反代和 CDN 不转发 UDP，Hub 自带的 STUN 无法通过反代域名使用，需要改用外部 STUN 服务器：

```sh
./target/release/telrio-hub \
  --data-dir /var/lib/telrio-hub \
  --bind 127.0.0.1:9472 \
  --stun stun.cloudflare.com
```

NAT 打洞成功（或双方都有公网 IPv6）时，通话语音仍在客户端与节点之间直连；打洞失败时自动走 WebSocket 中继。

#### iOS 锁屏推送（APNs）

不配 APNs 时，macOS、Android 以及前台打开的 iOS 客户端都能正常用，只是 iOS 退到后台或锁屏后收不到来电唤醒和新短信提醒。可按安装方式三选一配置：

1. **App Store 正式版（使用官方无状态盲加密中继）**

   App Store 版（`com.xinvexo.telrio`）由项目方的 Apple 开发者团队签名，自建 Hub 无法用第三方 `.p8` 密钥直接推送，将 `telrio-hub` 指向官方无状态推送中继即可：

   ```sh
   ./target/release/telrio-hub \
     --data-dir /var/lib/telrio-hub \
     --bind 0.0.0.0:9472 \
     --apns-relay https://telrio.xinvexo.com/push
   ```

   也可在环境变量中设置 `TELRIO_APNS_RELAY=https://telrio.xinvexo.com/push`。

   - **盲加密载荷**：Hub 在请求中继前，先用 `TELRIO_CLIENT_TOKEN` 经 `HKDF-SHA256` 派生的密钥对来电信息做 `AES-128-GCM` 加密；短信推送只发一条不含号码与正文的唤醒通知，App 唤醒后再连回你的 Hub 拉取内容。中继不持有 `client_token`，无法解密任何号码或短信正文。
   - **本地离线 App Attest 校验与零持久化**：中继纯内存运行，无数据库、无访问日志。iOS 客户端注册推送令牌时，通过 Apple `App Attest` 把自身的推送令牌绑定到设备证明里，Hub 拿这份证明向 `/v1/attest` 换取无状态 `HMAC-SHA256` 推送票据。中继用内置的 Apple 根证书在本地离线验签，只给正版 App 自己的令牌签发票据，非法请求直接在本地拦截，无需请求 Apple。
   - **限流与熔断**：单设备令牌上限 `6` 次/分钟、`60` 次/天；单来源（IPv4 地址或 IPv6 `/64` 前缀）上限 `30` 次推送/分钟、`10` 次换票/分钟。被 Apple 拒绝的失效令牌缓存 24 小时不再重试；若一小时内被 Apple 拒收累计达 `20` 次，该小时剩余时间内仅向此前已成功推送过的设备令牌放行。

2. **源码自签版（自备 Apple `.p8` 密钥直连 APNs）**

   若使用你自己的 Apple 开发者团队编译签名 `mobile/ios`，可配置 `telrio-hub` 通过 HTTP/2 直连 Apple APNs：

   ```sh
   ./target/release/telrio-hub \
     --data-dir /var/lib/telrio-hub \
     --bind 0.0.0.0:9472 \
     --apns-team-id <你的 Team ID> \
     --apns-key-id <你的 Key ID> \
     --apns-key-file /etc/telrio/AuthKey_<你的 Key ID>.p8
   ```

   对应环境变量：`TELRIO_APNS_TEAM_ID`、`TELRIO_APNS_KEY_ID`、`TELRIO_APNS_KEY_FILE`。

3. **自建推送中继（`telrio-hub relay`）**

   若你向多台 Hub 分发自定义签名的 iOS 客户端，希望将 `.p8` 私钥（仅需勾选 **APNs** 权限）隔离在单一无状态进程中，可运行 `telrio-hub relay`。对应客户端须归属 `--apns-team-id` 与 `--bundle-id`，并开启 **App Attest** 权限：

   ```sh
   ./target/release/telrio-hub relay \
     --bind 127.0.0.1:9473 \
     --bundle-id <你的 Bundle ID> \
     --apns-team-id <你的 Team ID> \
     --apns-key-id <你的 Key ID> \
     --apns-key-file /etc/telrio-relay/AuthKey_<你的 Key ID>.p8 \
     --trust-proxy-headers
   ```

   前面配一层带 HTTPS 的反向代理，转发 `/healthz`、`/v1/attest` 与 `/v1/push`（如果路径带 `/push` 等前缀，在反代里去掉前缀即可，`--apns-relay` 会自动适配）并关闭访问日志。开启 `--trust-proxy-headers` 后，中继按 `X-Forwarded-For` 里**最后一个** IP 做限流，忽略客户端自己伪造的请求头。nginx 可直接配置 `proxy_set_header X-Forwarded-For $remote_addr;`（若前面还套了 CDN，先用 `real_ip_header` 与 `set_real_ip_from` 还原客户端真实 IP）。`GET /healthz` 返回 `200 ok`。

### 2. 启动 `telrio-node`（插卡主机）

```sh
cargo build --locked --release -p telrio-node

./target/release/telrio-node \
  --hub "${TELRIO_HUB_HOST}:9472" \
  --state-dir /var/lib/telrio-node \
  --modem auto
```

将 `TELRIO_HUB_HOST` 设为 Hub 的域名或 IP，并在环境变量里设置相同的 `TELRIO_AGENT_SECRET`。走 HTTPS 反代时填 `--hub wss://HOST`，需要走代理出站时加 `--socks5 HOST:PORT`。可执行 `telrio-node --help` 查看全部调制解调器与读卡器参数。

交叉编译静态链接的 ARMv7 软浮点 Linux 二进制：

```sh
rustup target add armv7-unknown-linux-musleabi
CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABI_LINKER=rust-lld \
  cargo build --locked --release --target armv7-unknown-linux-musleabi -p telrio-node
```

脱离 Hub 直接在终端交互式调试号卡与线路：

```sh
./target/release/telrio-node console --modem pcsc --iccids "$TELRIO_ICCIDS"
```

### 3. 安装并连接移动端客户端（iOS / Android）

在客户端中填写 Hub 地址、端口与 `TELRIO_CLIENT_TOKEN` 即可连接并自动同步历史记录。

#### iOS

推荐直接从 **[App Store](https://apps.apple.com/app/telrio/id6846988195)** 安装（需 iOS 18.0 及以上），并在 `telrio-hub` 上配置 `--apns-relay https://telrio.xinvexo.com/push` 以接收锁屏来电与新短信推送。

如需从源码自行编译安装，请先安装 Xcode 与 XcodeGen，在 `mobile/ios/Local.xcconfig`（已加入 `.gitignore`）中填入你自己的开发者 Team ID 与自定义 Bundle ID（开启推送与 App Attest 需付费 Apple 开发者账号）：

```ini
DEVELOPMENT_TEAM = <你的 Team ID>
PRODUCT_BUNDLE_IDENTIFIER = <你的 Bundle ID>
```

然后在仓库根目录生成静态库与 Xcode 工程，用 Xcode 打开即可签名安装到手机：

```sh
mobile/ios/build-rust-ios.sh
xcodegen generate --spec mobile/ios/project.yml
open mobile/ios/Telrio.xcodeproj
```

#### Android

需要 JDK 17、Android SDK 36、NDK `26.3.11579264` 与 Rust `aarch64-linux-android` 目标，Gradle 会自动构建 `libtelrio_ffi.so`：

```sh
rustup target add aarch64-linux-android
(cd mobile/android && ./gradlew assembleRelease)
```

产物路径：`mobile/android/app/build/outputs/apk/release/app-release.apk`。

### 4. macOS 桌面客户端（可选）

```sh
cargo run --locked --release -p telrio
```

填入相同的 Hub 地址、端口与客户端 Token 即可连接。

## 隐私政策

参见 [PRIVACY.zh-CN.md](PRIVACY.zh-CN.md)。

## 构建与测试验证

```sh
cargo build --locked -p telrio -p telrio-hub
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

`crates/telrio-hub/tests/live_lines.rs` 包含可选的真机实网测试，会触发真实蜂窝/VoWiFi 通话与短信并产生运营商资费。设置 `TELRIO_LIVE_HUB`、`TELRIO_CLIENT_TOKEN`、`TELRIO_LIVE_DEVICE`、`TELRIO_LIVE_FROM` 与 `TELRIO_LIVE_TO`（同一空闲节点上两条已注册的不同 E.164 国际格式号码）后逐条运行：

```sh
cargo test --release --locked -p telrio-hub --test live_lines -- --ignored --exact live_sms_between_the_nodes_own_lines --nocapture
cargo test --release --locked -p telrio-hub --test live_lines -- --ignored --exact live_call_between_the_nodes_own_lines --nocapture
```

`live_voice_between_the_nodes_own_lines` 会在真实通话中双向发送 16 kHz 单声道 16-bit WAV 音频（`TELRIO_LIVE_SPEECH`），并把到达时间戳、原始 RTP 包及客户端渲染结果记录到 `TELRIO_LIVE_TRACE`。之后可用 `voice_lab` 回放抓包记录来调试抖动缓冲与丢包补偿，或离线模拟随机丢包：

```sh
cargo run --release -p telrio-core --example voice_lab -- replay <trace> <out.wav>
cargo run --release -p telrio-core --example voice_lab -- lose <speech.wav> <百分比> <种子> <out.wav>
```

测试真机 Wi-Fi 与蜂窝切网时，可使用无界面客户端 `crates/telrio-core/examples/roam.rs`：经 `adb` 部署到 Android 手机上发起环回呼叫（`TELRIO_LOOP`），在外部执行 `svc wifi disable` 断网切换并观察链路与通话恢复日志。编译与运行参数见 `roam.rs` 文件头注释。

## 免责声明

- **仅限个人合法用途**：本项目仅面向个人合法持有的 SIM/eSIM 号卡与自有硬件，用于自托管个人通信及技术研究。严禁用于未经授权的通信接入、骚扰群呼、垃圾短信、电信诈骗或任何违法违规用途。
- **合规与资费自负**：使用者须自行遵守所在司法辖区的电信法律法规及运营商服务条款；因使用本项目产生的通信资费、漫游费用或号卡风控限制均由使用者自行承担。
- **不适用于紧急呼叫**：本项目不是标准电信应急服务，不保证可拨通紧急救援号码（如 110、119、120、112、911 等），请勿依赖本软件拨打紧急电话。
- **按“现状”提供与免责**：本软件依据 [Apache-2.0 协议](../LICENSE) 按「现状（AS IS）」提供，不附带任何明示或默示担保。作者及贡献者不对使用或滥用本软件造成的任何损失承担法律责任。

## 开源协议与社区

- **开源协议**：[Apache License, Version 2.0](../LICENSE)（`Apache-2.0`）。
- **交流社区**：[LINUX DO](https://linux.do)
