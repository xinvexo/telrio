<div align="center">

# Telrio

[![iOS](https://img.shields.io/badge/iOS-18%2B%20App%20Store-007AFF?logo=apple&logoColor=white)](https://apps.apple.com/app/telrio/id6846988195)
![Android](https://img.shields.io/badge/Android-ARM64-34A853?logo=android&logoColor=white)
![macOS](https://img.shields.io/badge/macOS-Apple%20Silicon%20%7C%20Intel-000000?logo=apple&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-x64%20%7C%20ARM64%20%7C%20ARMv7-FCC624?logo=linux&logoColor=white)
[![License](https://img.shields.io/badge/License-Apache--2.0-75B81D)](../LICENSE)

[English](../README.md) · **简体中文**

</div>

通用自托管语音通话、短信与 GSMA SGP.22 eSIM 管理平台。

在边缘硬件（Linux/OpenWrt 路由器、4G/5G USB 蜂窝网卡主机、高通随身 Wi-Fi 棒、PC/SC 读卡器盒子或 SIP 网关）上运行 **`telrio-node`**，连接到云服务器上的 **`telrio-hub`**，即可在 **iOS**（`PushKit` + `LiveCommunicationKit` + `VoiceProcessingIO`）、**Android**（`Jetpack Compose` + `JNI`）与 **macOS**（`AppKit` + `CoreAudio`）原生客户端上拨打/接听电话、接收验证码短信并远程切换 GSMA SGP.22 eUICC / eSIM 配置文件。

<p align="center">
  <img src="images/ios-gateway.png" width="19%" alt="网关与多 eSIM 管理" />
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
             (主动出站 WS / WSS，可选 SOCKS5，受保护控制链路与语音中继)
                                         ▼
                                   [telrio-hub]   ◀── VPS 中继、redb 存储与 APNs 推送（盲加密中继或自备 .p8）
                                         ▲
               (WS / WSS 承载受保护控制信令与线路原生 AMR / G.711 语音)
                                         │
           ┌─────────────────────────────┼─────────────────────────────┐
           ▼                             ▼                             ▼
[iOS: mobile/ios]                [Android: mobile/android]     [macOS: desktop/telrio]
PushKit + LiveCommunicationKit   Jetpack Compose + JNI         AppKit + telrio-ui 视图协调器
+ VoiceProcessingIO (iOS 18+)    + AudioTrack/AudioRecord AEC  + CoreAudio 16 kHz
```

- **点对点直连 + 中继兜底**：`telrio-hub` 负责信令与状态同步，每通电话在客户端与节点之间独立建立 IPv4/IPv6 `ICE/SRTP` 点对点语音通道；直连未就绪或受限时自动经 `telrio-hub` 无缝中继，多路并发通话互不干扰。
- **切网自动续接**：多网络路径自动择优；Wi-Fi 与蜂窝切网时自动重连并重建语音直连，通话保持不断。
- **节点零转码**：语音按运营商协商的原生格式（`AMR-WB`、`AMR` 或 `G.711`）在节点原样透传，编解码在客户端完成，路由器或 USB 棒即可低负载运行。

## 工作区目录结构

| 路径 | 职责说明 |
| --- | --- |
| `crates/telrio-proto` | 线协议分帧、角色信令、受保护传输链路（临时 `P-256 ECDH`、`HKDF` 与 `AES-128-GCM`）、WebSocket、按通话隔离的 `ICE/SRTP`、OTP 提取，线路原生语音（`AMR-WB` / `AMR-NB` / `G.711` 格式、语音包与客户端编解码器），以及版本发布签名清单与自更新替换逻辑 |
| `crates/telrio-amr-wb` | AMR-WB 编解码器：即 `amr-wb` crate（在 3GPP TS 26.174 测试向量上逐位一致），只在解码器上加了一件事：丢失的帧在其后一帧已到时，由前后两帧共同补出；丢包之后的输出不超过丢包前语音的电平 |
| `crates/telrio-node` | 边缘设备守护进程。内置全用户态跨平台 IMS 引擎：3GPP SWu Wi-Fi Calling（`IKEv2` + `EAP-AKA`、UDP:4500 隧道模式 ESP）、TS 33.203 `ipsec-3gpp` 传输模式 ESP、精简用户态 IPv4/IPv6 TCP/UDP 协议栈、`IMS SIP` 注册/呼叫/SMS-over-IP 以及 `AMR-WB` / `AMR-NB` / `G.711` RTP（不转码，原样转发给接听通话的一端）；在 Linux 蜂窝硬件上支持基于 IMS 承载的 `VoLTE` 及 NAS 短信回退。底层通过强类型调制解调器抽象层统一驱动 USB `PC/SC` 读卡器、串口/Unix AT 模组、QMI 或自定义脚本（含 GSMA SGP.22 eUICC 切卡），并提供无需 Hub 的终端交互模式 `telrio-node console` |
| `crates/telrio-hub` | 中继服务器：内置 `redb` 持久化存储、多节点聚合、通话归属管理、内嵌 STUN（或用 `--stun` 指定外部 STUN）与通话凭证交换、Apple `.p8` HTTP/2 APNs 直推或 `--apns-relay` 对接、`telrio-hub relay` 无状态盲转发 APNs 签章中继，以及可选的 `--demo` 沙箱演示设备 |
| `crates/telrio-tls` | 工作区统一公钥验签与最小 TLS 1.3 提供层：实现 RSA / ECDSA 证书签名校验（用于节点侧 ePDG IKEv2 证书校验），在此之上构建最小 `rustls` 密码学提供器（`TLS_AES_128_GCM_SHA256`、`P-256`），以及用它建立的 TLS 客户端连接：Hub 到 APNs，节点或客户端到位于 TLS 代理之后的 Hub |
| `crates/telrio-core` | 跨平台共享客户端引擎：自动重连、游标增量同步、通话与媒体状态机、各线路的语音编解码（AMR 带 DTX 与舒适噪声）、自适应抖动缓冲、借助后一帧补出丢失帧的丢包补偿、重采样与按域增量 UI 补丁 |
| `crates/telrio-ffi` | 面向原生移动端应用的实时音频与 JSON 状态 C-ABI（`include/telrio_ffi.h`）及 JNI 接口 |
| `desktop/telrio-ui` | 零第三方依赖的声明式桌面 UI 树与增量协调器 |
| `desktop/telrio` | 原生 macOS `AppKit`（`objc2`）双栏桌面客户端 + 菜单栏托盘 + CoreAudio 16 kHz `VoiceProcessingIO` 语音引擎 |
| `mobile/ios` | 原生 iOS 18+ iPhone 客户端（`PushKit`、`LiveCommunicationKit`、锁屏端到端盲加密 APNs 唤醒与 `VoiceProcessingIO` 硬件听筒回声消除） |
| `mobile/android` | 通过 JNI 共享 `telrio-core` / `telrio-ffi` 的原生 Android 客户端 |

---

## 快速开始

### 1. 启动 `telrio-hub`（云服务器 / VPS）

```sh
cargo build --locked --release -p telrio-hub

./target/release/telrio-hub \
  --data-dir /var/lib/telrio-hub \
  --bind 0.0.0.0:9472
```

在服务环境变量中分别设置 `TELRIO_AGENT_SECRET` 与 `TELRIO_CLIENT_TOKEN`，并确保运行用户对数据目录具有写权限。节点与客户端连接同一个端口：TCP `9472` 承载两者的 WebSocket，UDP `9472` 应答 STUN。对端在建立链路时声明自己的角色，Hub 据此决定它必须持有两项密钥中的哪一项。

两项密钥均不会在网络上明文传输。节点与客户端在建连时基于共享密钥与临时椭圆曲线 Diffie-Hellman 交换双向认证并派生单连接会话密钥，后续所有信令、短信与中继语音均全程认证加密。明文 `ws://` 下同样如此：Hub 不需要证书，自身也不说 TLS。

#### 置于反向代理或 CDN 之后

可以在 Hub 前部署处理 TLS 的反向代理，或 Cloudflare 这类 CDN（开启代理的 DNS 记录，或指向 `http://127.0.0.1:9472` 的 Cloudflare Tunnel）。此时节点与客户端经 `wss://` 连接该域名根路径：节点使用 `--hub wss://hub.example.com`，客户端在服务器设置中开启「使用 TLS」（端口 443）。代理层仅转发 WebSocket，内部链路仍在 Hub 与对端之间端到端加密。若代理或 CDN 开启了人机验证，需为 Hub 域名放行（节点和客户端是程序，无法通过浏览器验证）。

这类代理不转发 UDP，Hub 自带的 STUN 在 Hub 的主机名上不可达。需另指定一台 STUN 服务器，供通话两端查询：

```sh
./target/release/telrio-hub \
  --data-dir /var/lib/telrio-hub \
  --bind 127.0.0.1:9472 \
  --stun stun.cloudflare.com
```

通话语音在找到直连路径时仍在客户端与节点之间直接传输（两端都有公网 IPv6 时不需要任何 STUN 服务器）。找不到时经 Hub 中继，也就是两次经过该代理：此时音质取决于两端各自到代理边缘节点的线路。

#### iOS 锁屏推送（APNs）

不配置 APNs 时，macOS、Android 以及 iOS 前台会话均不受影响，但 iOS 退到后台或锁屏后不会收到来电响铃与短信唤醒通知。`telrio-hub` 支持三种推送模式（`--apns-relay` 与直连 `.p8` 参数互斥）：

1. **App Store 正式版 — 使用官方无状态盲加密中继**

   App Store 版（`com.xinvexo.telrio`）由本项目 Apple 开发者密钥签名，自建 `telrio-hub` 无法直接向苹果签发该包名的 APNs 请求。启动 Hub 时指定官方无状态推送中继即可开箱即用：

   ```sh
   ./target/release/telrio-hub \
     --data-dir /var/lib/telrio-hub \
     --bind 0.0.0.0:9472 \
     --apns-relay https://telrio.xinvexo.com/push
   ```

   也可在服务环境变量中设置 `TELRIO_APNS_RELAY=https://telrio.xinvexo.com/push`。

   - **端到端盲加密与零隐私泄露**：Hub 在请求中继前，已使用 `TELRIO_CLIENT_TOKEN` 经 `HKDF-SHA256` 派生的密钥对来电载荷做 `AES-128-GCM` 加密；短信推送则仅发送不含号码、发件人与正文的通用唤醒信号，由客户端连回你的 Hub 拉取正文。中继不持有 `client_token`，无法解密或读取任何通话号码与短信内容。
   - **零持久化与硬件防刷**：中继纯内存运行、无数据库且已关闭该路径访问日志。App 注册推送令牌时，请 Apple 为它新生成的一把密钥出具证明（App Attest），证明里封着这两个令牌；Hub 把证明交给 `/v1/attest`，换取每个令牌各一张的无状态 HMAC-SHA256 推送票据。中继对照 Apple 的根证书自行验证这份证明：只有正版 App 的实例换得到票，也只换得到它自己持有的令牌的票，伪造的东西不会被送到 Apple。
   - **默认配额**：单设备令牌 `6` 次/分钟、`60` 次/天；单一来源（一个 IPv4 地址，或一个 IPv6 /64）`30` 次推送/分钟、`10` 次换票/分钟；被 Apple 拒绝的令牌 24 小时内不再尝试；Apple 一小时内拒绝满 `20` 次推送后，这一小时只向它接受过推送的令牌发送。

2. **源码自签版 — 自备 Apple `.p8` 密钥直连 APNs**

   如果使用你自己的 Apple 开发者团队从源码编译签名 `mobile/ios`，可让 `telrio-hub` 直接通过 HTTP/2 推送至苹果 APNs，无需经过任何中继：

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

   如果你用自己的包名分发客户端给多台 Hub 使用，并希望把 `.p8` 私钥隔离在单一无状态进程里（该 `.p8` 密钥需勾选 **APNs** 权限）。密钥所属团队与 `--bundle-id` 指明中继认哪个 App 的证明，该 App 需带 **App Attest** 能力（`mobile/ios` 已带）：

   ```sh
   ./target/release/telrio-hub relay \
     --bind 127.0.0.1:9473 \
     --bundle-id <你的 Bundle ID> \
     --apns-team-id <你的 Team ID> \
     --apns-key-id <你的 Key ID> \
     --apns-key-file /etc/telrio-relay/AuthKey_<你的 Key ID>.p8 \
     --trust-proxy-headers
   ```

   在前端挂 TLS 反向代理，将路径（例如 `/push/` 剥离前缀后）转发到 `/healthz`、`/v1/attest` 和 `/v1/push`，把客户端的真实地址写在 `X-Forwarded-For` 的最后，并关闭访问日志即可。带 `--trust-proxy-headers` 时，中继按该请求头的最后一个地址计数，也就是代理自己写入的那个；客户端自带的值排在它前面，不被采信。nginx 的写法是 `proxy_set_header X-Forwarded-For $remote_addr;`；前面还有 CDN 时，先用 `real_ip_header` 与针对 CDN 地址段的 `set_real_ip_from` 把 `$remote_addr` 还原成客户端地址。`GET /healthz` 返回 `200 ok`。

### 2. 启动 `telrio-node`（边缘硬件节点）

```sh
cargo build --locked --release -p telrio-node

./target/release/telrio-node \
  --hub "${TELRIO_HUB_HOST}:9472" \
  --state-dir /var/lib/telrio-node \
  --modem auto
```

将 `TELRIO_HUB_HOST` 设为 Hub 的域名或 IP，并在节点环境中传入相同的 `TELRIO_AGENT_SECRET`。Hub 位于 TLS 代理之后时，地址写作 `--hub wss://HOST`。仅在需要代理出站时传入 `--socks5 HOST:PORT`。建议将二进制与 `--state-dir` 放在持久化存储上并由系统服务管理器直接拉起；运行 `telrio-node --help` 可查看调制解调器参数。

例如，使用标准 Rust 目标交叉编译静态链接的 ARMv7 软浮点 Linux 二进制：

```sh
rustup target add armv7-unknown-linux-musleabi
CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABI_LINKER=rust-lld \
  cargo build --locked --release --target armv7-unknown-linux-musleabi -p telrio-node
```

也可以在不启动 Hub 和客户端的情况下，直接从终端交互式驱动线路：

```sh
./target/release/telrio-node console --modem pcsc --iccids "$TELRIO_ICCIDS"
```

### 3. 安装并连接移动端客户端（iOS / Android）

在客户端中填入 Hub 服务器地址、端口与客户端 Token 即可连接。首次同步会自动从 Hub 拉取历史记录；版本升级若调整本地历史缓存格式，仅重建历史缓存，服务器设置保留。

#### iOS

直接从 **[App Store](https://apps.apple.com/app/telrio/id6846988195)** 安装（需要 iOS 18.0 或更高版本）；使用 App Store 版时，请在你的 `telrio-hub` 上加上 `--apns-relay https://telrio.xinvexo.com/push` 以启用锁屏来电与短信推送。

如需自行从源码编译签名，请准备好 Xcode、XcodeGen 以及已开启 Push Notifications 与 App Attest 权限的 Apple 开发者团队签名。在 `mobile/ios/Local.xcconfig`（已加入 `.gitignore`）中写入 `DEVELOPMENT_TEAM = <你的 Team ID>`（或在 `xcodebuild` 命令行传入 `DEVELOPMENT_TEAM=<你的 Team ID>`），然后在工作区根目录执行 Rust 框架编译与 Release 归档：

```sh
mobile/ios/build-rust-ios.sh
xcodegen generate --spec mobile/ios/project.yml
xcodebuild -project mobile/ios/Telrio.xcodeproj -scheme Telrio -configuration Release \
  -destination 'generic/platform=iOS' -archivePath "$PWD/target/Telrio.xcarchive" archive
xcodebuild -exportArchive -archivePath "$PWD/target/Telrio.xcarchive" \
  -exportPath "$PWD/target/ios-production" -exportOptionsPlist mobile/ios/ExportOptions.plist \
  -allowProvisioningUpdates
```

`mobile/ios/ExportOptions.plist` 默认设为 `app-store-connect` 用于上传 App Store Connect / TestFlight（若需导出给已注册真机侧载测试，可改为 `release-testing`）。可通过检查导出包签名中的 `aps-environment` 确认推送环境。

#### Android

需要 JDK 17、Android SDK 36、NDK `26.3.11579264` 与 Rust `aarch64-linux-android` 目标，Gradle 会自动编译 Rust JNI 库（`libtelrio_ffi.so`）：

```sh
rustup target add aarch64-linux-android
(cd mobile/android && ./gradlew assembleRelease)
```

生成的安装包位于 `mobile/android/app/build/outputs/apk/release/app-release.apk`。

### 4. macOS 桌面客户端（可选）

```sh
cargo run --locked --release -p telrio
```

使用相同的 Hub 地址、端口与客户端 Token 连接即可。

## 构建与测试验证

```sh
cargo build --locked -p telrio -p telrio-hub
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

`crates/telrio-hub/tests/live_lines.rs` 中的可选真机实网测试会发送真实无线通信流量并可能产生运营商资费。运行时需设置 `TELRIO_LIVE_HUB`（Hub 地址，写法与节点的 `--hub` 相同）、`TELRIO_CLIENT_TOKEN`、`TELRIO_LIVE_DEVICE`、`TELRIO_LIVE_FROM` 与 `TELRIO_LIVE_TO`（两个国际格式号码须对应同一空闲网关上两条均已注册的不同线路），并逐项单独执行：

```sh
cargo test --release --locked -p telrio-hub --test live_lines -- --ignored --exact live_sms_between_the_nodes_own_lines --nocapture
cargo test --release --locked -p telrio-hub --test live_lines -- --ignored --exact live_call_between_the_nodes_own_lines --nocapture
```

`live_voice_between_the_nodes_own_lines` 拨打同样的通话，并把一个 WAV 文件里的语音先后沿两个方向放进去（`TELRIO_LIVE_SPEECH`：16 kHz、单声道、16 位）。到达的每个语音包及其到达时刻，连同客户端由此播放出的声音，都写入 `TELRIO_LIVE_TRACE` 指定的目录。这样的记录可以经客户端自己的「语音包到声音」链路反复重放，每次结果相同：改动这条链路之后，不必重新拨打，就能听到并量出它对一通真实网络通话的影响。`lose` 则从一段录音里随机去掉语音包，模拟逐个丢包的线路。

```sh
cargo run --release -p telrio-core --example voice_lab -- replay <trace> <out.wav>
cargo run --release -p telrio-core --example voice_lab -- lose <speech.wav> <百分比> <种子> <out.wav>
```

客户端所在网络消失时通话的表现，只有在一台有网络可断的设备上才看得到。`roam` 是给这种设备（经 adb 的 Android 手机）用的无界面客户端：它从节点的一条线路拨出电话（加 `TELRIO_LOOP` 则拨给节点的另一条线路并自己接听），在外部切换网络（`svc wifi disable`）期间，链路和通话的状态每有变化就打印出来。构建与运行方法见 `crates/telrio-core/examples/roam.rs` 开头。

## 隐私政策

参见 [PRIVACY.zh-CN.md](PRIVACY.zh-CN.md)。

## 免责声明

- **仅限个人合法用途**：本项目仅面向个人合法持有的 SIM/eSIM 号卡与自有硬件，用于自托管个人通信及技术研究。严禁用于未经授权的通信接入、骚扰群呼、垃圾短信、电信诈骗或任何违反所在国家/地区法律法规的用途。
- **合规与资费自负**：使用者须自行遵守所在司法辖区的电信法律法规及运营商服务条款；因使用本项目产生的通信资费、漫游费用或号卡风控限制均由使用者自行承担。
- **不适用于紧急呼叫**：本项目不是标准电信应急通信服务，不保证可拨通紧急救援电话（如 110、119、120、112、911 等），请勿将其用于紧急呼叫。
- **按“现状”提供与免责**：本软件依据 [Apache-2.0 协议](../LICENSE) 按「现状（AS IS）」提供，不附带任何明示或默示担保。作者及贡献者不对因使用本软件产生的任何直接或间接损失，以及任何第三方对本项目的修改、二次分发或滥用行为承担法律责任。

## 开源协议与社区

- **开源协议**：本项目基于 [Apache License, Version 2.0](../LICENSE)（`Apache-2.0`）开源。
- **交流社区**：[LINUX DO](https://linux.do)
