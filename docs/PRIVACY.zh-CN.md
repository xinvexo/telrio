# 隐私政策

[English](../PRIVACY.md) · **简体中文**

## 1. 概述

**Telrio** 是一款自托管语音通话、短信与 GSMA SGP.22 eUICC/eSIM 客户端（支持 iOS、macOS 与 Android）。除检查自身版本更新外，应用仅连接您自行部署的 **`telrio-hub`** 服务端与 **`telrio-node`** 插卡节点；开发者不提供运营商接入服务、不售卖电话号码，也不设云端账号体系。

## 2. 数据收集声明：零收集

我们**不收集、不存储、不出售、也不共享**任何个人数据、使用统计、崩溃报告或设备标识符：

- **无追踪与无第三方 SDK：** 应用不包含任何第三方统计、广告或追踪 SDK（`NSPrivacyTracking = false`，`NSPrivacyCollectedDataTypes = []`）。
- **数据完全自托管：** 服务器地址、访问令牌、电话号码、通话音频、通话记录、短信正文及 SIM/eUICC 元数据仅保存在您的客户端设备与您自建的 `telrio-hub` / `telrio-node` 上。
- **全程加密传输：** 客户端、Hub 与节点之间的控制信令与中继音频通过临时 `P-256 ECDH`、`HKDF` 与 `AES-128-GCM` 认证加密，直连媒体走单通话独立的 `ICE/SRTP` 加密通道。

## 3. 无状态盲加密 APNs 推送中继（iOS）

当自建 `telrio-hub` 选择使用官方无状态推送中继（`telrio-hub relay`）而非自备 Apple `.p8` 密钥时：

- **盲加密载荷：** 请求中继前，`telrio-hub` 使用由私有 `client_token` 派生的密钥对来电载荷做 `AES-128-GCM` 加密，短信推送则仅发送不含发件人、号码或正文的本地化通用唤醒通知。推送中继不持有 `client_token`，**无法解密**任何来电号码或短信内容。
- **本地离线 App Attest 校验：** 推送令牌变更时，iOS 客户端通过 Apple `App Attest` 生成绑定自身推送令牌的硬件证明，向中继换取无状态 `HMAC-SHA256` 推送票据。该证明仅证实正版应用实例持有对应令牌，不含用户身份或硬件序列号，且由中继对照 Apple 根证书在本地离线验签，无需请求 Apple。
- **零持久化存储：** 推送中继纯内存运行，无数据库，不落盘记录设备推送令牌、IP 地址或请求日志。

## 4. 软件更新

独立安装的 Android 客户端、发布包安装的 macOS 客户端以及 `telrio-hub` 会检查新版本，并仅在您确认升级时下载更新包：

- **下载源：** 通过 HTTPS 从 GitHub Releases 获取签名清单与二进制包；无法连接 GitHub 时自动回退至项目官网（`telrio.xinvexo.com`）。`telrio-node` 不对外发起更新请求，由所属 Hub 校验后下发。
- **请求内容：** 仅为下载 `manifest.json` 与对应二进制包的普通 HTTPS `GET` 请求，不携带用户标识、服务器地址、电话号码或通话/短信数据。
- **日志策略：** 与常规 HTTPS 下载相同，响应节点在传输期间可见请求来源 IP。项目官网前置 Cloudflare，源站已关闭发布包下载路径的访问日志。

iOS App Store 版本完全通过 App Store 更新，不会自行发起上述更新请求。

## 5. 设备权限用途与运营商 SM-DP+ 写卡

- **相机权限（`NSCameraUsageDescription` / `android.permission.CAMERA`）：** 仅在您扫码添加 GSMA SGP.22 eSIM 激活码（`LPA:1$...`）时使用。相机画面及所选二维码图片均在设备本地内存中解码，绝不上传或外传。
- **麦克风权限（`NSMicrophoneUsageDescription`）：** 仅在通话接通期间采集语音并发送至您自建的 `telrio-hub` / `telrio-node`，绝不录音或回传给开发者。
- **本地网络权限（`NSLocalNetworkUsageDescription`）：** 用于连接局域网内的 `telrio-hub`，或与节点直接建立低延迟 `ICE/SRTP` 点对点语音通道。
- **推送通知（`PushKit` VoIP 与系统通知）：** 用于接收您自建 `telrio-hub` 触发的来电唤醒（经 `LiveCommunicationKit` 拉起系统来电界面）与新短信提醒。
- **运营商 SM-DP+（`ES9+`）：** 仅当您主动预览、写入或删除 eSIM 配置时，您自建的 `telrio-node` 会通过 HTTPS 直接连接激活码或回执中指定的运营商 `SM-DP+` 服务器完成 SGP.22 双向鉴权与回执投递。

## 6. 本地数据保留与删除

本地缓存的短信、通话记录与服务器连接信息仅存储在您的设备及您自建的 `telrio-hub` 上。您可随时在应用内删除单条消息、会话或服务器凭证，卸载应用即可清除设备本地所有缓存数据。

## 7. 联系方式

如有隐私相关问题，请提交 GitHub Issue：  
https://github.com/xinvexo/telrio/issues
