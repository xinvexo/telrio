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

在插有 SIM 卡或 eUICC 卡的 Linux 主机（OpenWrt 路由器、4G/5G USB 调制解调器主机、高通随身 Wi-Fi 棒或 PC/SC 读卡器主机）上运行 **`telrio-node`**，连接到云服务器上的 **`telrio-hub`**，即可在 **iOS**（`PushKit` + `LiveCommunicationKit` + `VoiceProcessingIO`）、**Android**（`Jetpack Compose` + `JNI`）与 **macOS**（`AppKit` + `CoreAudio`）原生客户端上接打电话、收发短信/验证码，并远程切换 GSMA SGP.22 eSIM 配置文件。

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
| `crates/telrio-proto` | 线协议分帧、角色信令、认证加密传输链路（临时 `P-256 ECDH`、`HKDF`、`AES-128-GCM`）、WebSocket、单通话 `ICE/SRTP`、验证码提取、`AMR-WB` / `AMR-NB` / `G.711` 封包与编解码器、发布清单验签及二进制原地替换 |
| `crates/telrio-amr-wb` | `AMR-WB` 编解码器：封装 `amr-wb`（通过 3GPP TS 26.174 测试向量逐位验证），解码侧扩展了单帧前瞻丢包补偿（利用已缓冲的后一帧插值恢复丢失帧）与丢包后电平限幅 |
| `crates/telrio-node` | 插卡主机节点守护进程，内置跨平台全用户态 IMS 协议栈：3GPP SWu Wi-Fi Calling（`IKEv2` + `EAP-AKA`、UDP:4500 隧道模式 ESP）、TS 33.203 `ipsec-3gpp` 传输模式 ESP、精简用户态 IPv4/IPv6 TCP/UDP 栈、`IMS SIP` 注册/呼叫/SMS-over-IP、零转码 RTP 透传，以及 Linux 蜂窝硬件上的 `VoLTE` 与 NAS 短信回退。底层统一驱动 USB `PC/SC` 读卡器、串口/Unix AT 模组、QMI 或自定义脚本（含 GSMA SGP.22 eUICC 管理），并提供脱离 Hub 独立调试的 `telrio-node console` |
| `crates/telrio-hub` | 中继服务端：内置 `redb` 存储、多节点聚合、通话接管仲裁、内嵌 STUN（或 `--stun` 指定外部 STUN）、Apple `.p8` HTTP/2 APNs 直推或 `--apns-relay`、`telrio-hub relay` 无状态盲加密 APNs 中继子命令、远程自升级与节点升级，以及可选的 `--demo` 沙箱模式 |
| `crates/telrio-tls` | 统一 RSA / ECDSA 签名校验（用于节点验证运营商 ePDG IKEv2 证书）与最小 `rustls` TLS 1.3 提供器（`TLS_AES_128_GCM_SHA256`、`P-256`），用于 APNs、`wss://` 连接及 HTTPS 发布包下载 |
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

在环境变量中分别设置 `TELRIO_AGENT_SECRET`（供节点认证）与 `TELRIO_CLIENT_TOKEN`（供客户端认证），并确保运行用户对 `--data-dir` 有写权限。节点与客户端共用 `9472` 端口：TCP 承载 WebSocket，UDP 响应 STUN。对端在握手时声明自身角色并按对应密钥完成双向认证。

两项密钥均不在网络上明文传输。每次建连通过预共享密钥绑定的临时 P-256 ECDH 交换完成双向认证并派生单会话 `AES-128-GCM` 密钥，后续所有控制指令、短信与中继语音均在协议帧内认证加密。即使直接运行在明文 `ws://` 上链路依然端到端受保护，`telrio-hub` 自身无需配置 TLS 证书。

#### 部署在反向代理或 CDN 之后

可以在 `telrio-hub` 前端挂载终止 TLS 的反向代理或 CDN（如开启代理的 Cloudflare DNS 记录，或指向 `http://127.0.0.1:9472` 的 Cloudflare Tunnel）。节点使用 `--hub wss://hub.example.com` 连接，客户端在服务器设置中打开 **TLS**（端口 `443`）。代理层仅看到外层 WebSocket，内层协议链路仍在 Hub 与各端之间加密。请为该域名关闭面向浏览器的反爬虫人机质询，以免拦截程序发起的 WebSocket 握手。

由于 HTTP 反向代理和 CDN 不转发 UDP，Hub 内嵌的 STUN 无法通过该域名访问，需显式指定外部 STUN 服务器：

```sh
./target/release/telrio-hub \
  --data-dir /var/lib/telrio-hub \
  --bind 127.0.0.1:9472 \
  --stun stun.cloudflare.com
```

NAT 打洞成功（或两端具备公网 IPv6）时通话音频仍在客户端与节点间直连；无法直连时自动回退为经代理的 WebSocket 中继。

#### iOS 锁屏推送（APNs）

未配置 APNs 时，macOS、Android 及前台 iOS 会话均可正常使用，但 iOS 退至后台或锁屏后无法唤醒响铃或提示新短信。支持以下三种互斥配置：

1. **App Store 正式版（使用官方无状态盲加密中继）**

   App Store 版（`com.xinvexo.telrio`）使用项目方的 Apple 开发者团队签名，自建 Hub 无法用第三方 `.p8` 密钥直接推送。将 `telrio-hub` 指向官方无状态推送中继即可：

   ```sh
   ./target/release/telrio-hub \
     --data-dir /var/lib/telrio-hub \
     --bind 0.0.0.0:9472 \
     --apns-relay https://telrio.xinvexo.com/push
   ```

   也可在环境变量中设置 `TELRIO_APNS_RELAY=https://telrio.xinvexo.com/push`。

   - **盲加密载荷**：Hub 在请求中继前，先用 `TELRIO_CLIENT_TOKEN` 经 `HKDF-SHA256` 派生的密钥对来电元数据做 `AES-128-GCM` 加密；短信推送仅发送不含号码、发件人与正文的本地化通用唤醒通知，由 App 连回你的 Hub 拉取内容。中继不持有 `client_token`，无法解密任何号码或短信正文。
   - **本地离线 App Attest 校验与零持久化**：中继纯内存运行，无数据库、无访问日志。iOS 客户端注册推送令牌时，通过 Apple `App Attest` 生成将自身推送令牌绑定进 `clientDataHash` 的硬件证明；Hub 将证明提交至 `/v1/attest` 换取无状态 `HMAC-SHA256` 推送票据。中继对照内置的 Apple App Attest 根证书在本地离线验签，只为正版 App 实例自身持有的令牌签发票据，非法请求直接在本地拒绝，不会发往 Apple。
   - **限流与熔断**：单设备令牌上限 `6` 次/分钟、`60` 次/天；单来源（IPv4 地址或 IPv6 `/64` 前缀）上限 `30` 次推送/分钟、`10` 次换票/分钟。被 Apple 拒绝的失效令牌缓存 24 小时不再重试；若一小时内 Apple 拒绝次数（含在途未证实令牌）达到 `20` 次，该小时剩余时间内仅放行此前已被 Apple 正常接收过的令牌。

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

   在前端挂载 TLS 反向代理，转发 `/healthz`、`/v1/attest` 与 `/v1/push`（若有 `/push` 等前缀在反代层剥离，`--apns-relay` 会自动处理）并关闭访问日志。开启 `--trust-proxy-headers` 后，中继取 `X-Forwarded-For` 中**最后一个**地址做限流计数，忽略客户端伪造的前置头。nginx 可直接配置 `proxy_set_header X-Forwarded-For $remote_addr;`（若前置了 CDN，先用 `real_ip_header` 与 `set_real_ip_from` 还原客户端真实 IP）。`GET /healthz` 返回 `200 ok`。

### 2. 启动 `telrio-node`（插卡主机）

```sh
cargo build --locked --release -p telrio-node

./target/release/telrio-node \
  --hub "${TELRIO_HUB_HOST}:9472" \
  --state-dir /var/lib/telrio-node \
  --modem auto
```

将 `TELRIO_HUB_HOST` 设为 Hub 的域名或 IP，并在环境变量中传入一致的 `TELRIO_AGENT_SECRET`。经 TLS 反代连接时传 `--hub wss://HOST`，需代理出站时传 `--socks5 HOST:PORT`。请将二进制与 `--state-dir` 放在持久化目录以便自升级持久生效；执行 `telrio-node --help` 查看调制解调器参数。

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

在客户端中填写 Hub 地址、端口与 `TELRIO_CLIENT_TOKEN` 即可连接并自动同步历史记录。升级版本若变更本地缓存结构，仅重建本地历史缓存，已保存的服务器连接配置不受影响。

#### iOS

直接从 **[App Store](https://apps.apple.com/app/telrio/id6846988195)** 安装（iOS 18.0+），并在 `telrio-hub` 上配置 `--apns-relay https://telrio.xinvexo.com/push` 以启用锁屏来电与短信推送。

如需从源码自签构建，请安装 Xcode 与 XcodeGen，准备已开启 **Push Notifications** 与 **App Attest** 的 Apple 开发者团队，在 `mobile/ios/Local.xcconfig`（已加入 `.gitignore`）中写入 `DEVELOPMENT_TEAM = <你的 Team ID>`，然后在仓库根目录执行：

```sh
mobile/ios/build-rust-ios.sh
xcodegen generate --spec mobile/ios/project.yml
xcodebuild -project mobile/ios/Telrio.xcodeproj -scheme Telrio -configuration Release \
  -destination 'generic/platform=iOS' -archivePath "$PWD/target/Telrio.xcarchive" archive
xcodebuild -exportArchive -archivePath "$PWD/target/Telrio.xcarchive" \
  -exportPath "$PWD/target/ios-production" -exportOptionsPlist mobile/ios/ExportOptions.plist \
  -allowProvisioningUpdates
```

`mobile/ios/ExportOptions.plist` 默认设为 `app-store-connect`（Ad Hoc 侧载导出可改为 `release-testing`）。检查导出包签名中的 `aps-environment` 即可确认沙盒或生产推送环境。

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

### 版本升级

每次 GitHub Release 发布完整目标包快照（`telrio-<hub|node|app>-<system>-<processor>`）及使用离线 P-256 发布私钥签名的单文件 `manifest.json`（`latest/download/manifest.json`，按 `hub`、`node`、`macos`、`android` 独立记录各组件版本号、更新说明、文件名、字节长度与 SHA-256）。各端升级前均使用内置公钥 `RELEASE_PUBLIC_KEY`（`crates/telrio-proto/src/release.rs`）校验清单签名、仅比对自身所属组件版本，并核对安装包 SHA-256。

针对无法直连 GitHub 的网络环境，官网 `telrio.xinvexo.com` 同步镜像了带签名的发布目录（`PUBLISHED_AT`）。更新器优先访问 GitHub，失败或中断时自动回退至官网镜像重新拉取。

- **Hub 与节点**：客户端连接、切回前台（距上次检查超过 12 小时）或在「设置 > 服务器」手动刷新时，`telrio-hub` 会检查新版本。Hub 与在线节点的可升级状态直接显示在客户端对应条目旁，用户确认后逐个升级（通话进行中不执行升级）。
- **节点零外部 HTTP 请求**：节点不直接访问 GitHub 或官网。由所属 Hub 下载并校验节点新二进制后，连同原始签名 `manifest.json` 经加密链路下发给节点；节点独立重验 P-256 签名与 SHA-256 后再执行替换。
- **启动自检与原子替换**：写入临时文件（如 `telrio-hub.part`）覆盖原二进制前，先试运行 `<新二进制> --version`（包含系统随机数源初始化校验），确认可执行且版本号匹配后原子改名并原地 `exec` 重启进程。请确保运行账户对二进制所在目录有写权限。
- **桌面端与 Android**：发布包安装的 macOS 客户端与 Android 客户端可在「设置 > 通用」检查并下载更新（macOS 替换 `.app` 后重开，Android 拉起系统安装器）。App Store 版与使用 Developer ID 签名的 macOS 应用不开启内置自更新。

推送单组件标签（`hub-v<version>`、`node-v<version>`、`macos-v<version>`、`android-v<version>`）或多组件标签（`v<version>`，对应 `crates/telrio-hub/Cargo.toml`、`crates/telrio-node/Cargo.toml`、`desktop/telrio/Cargo.toml` 与 `mobile/android/VERSION`）会触发 `.github/workflows/release.yml` 仅编译版本号递增的组件，重验并复用上一版未变更包后原子切换最新签名快照。所需仓库 Secrets：
- `TELRIO_RELEASE_SIGNING_KEY`：PKCS#8 PEM 格式的 P-256 私钥（可用 `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256` 生成，`sign_release` 会打印对应的 `RELEASE_PUBLIC_KEY` 字节）。
- `ANDROID_KEYSTORE`（Base64 编码，密钥别名 `telrio`）与 `ANDROID_KEYSTORE_PASSWORD`：保持各版本 APK 签名一致以支持原地覆盖升级。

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

`live_voice_between_the_nodes_own_lines` 在真实通话双向播放 16 kHz 单声道 16-bit WAV 语音文件（`TELRIO_LIVE_SPEECH`），并将到达时间戳、原始语音包及客户端渲染音频写入 `TELRIO_LIVE_TRACE`。随后可用 `voice_lab` 确定性回放真实网络轨迹以对比抖动缓冲或丢包补偿改动效果，也可离线模拟随机丢包：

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
