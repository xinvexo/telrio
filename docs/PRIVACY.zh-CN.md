# 隐私政策

[English](../PRIVACY.md) · **简体中文**

## 1. 概述

**Telrio** 是一款面向个人自建硬件网关（`telrio-node`）与自托管中继服务（`telrio-hub`）的语音通话、短信与 GSMA SGP.22 eUICC/eSIM 管理客户端（支持 iOS、macOS 与 Android）。Telrio 仅连接您自行部署和掌控的服务器，开发者不提供电信运营商服务、电话号码销售或云端账号体系。

## 2. 数据收集声明：零收集

我们**不收集、不存储、不出售、也不共享**任何个人数据、使用统计、崩溃遥测或设备标识符：

- **无追踪与无第三方 SDK：** 应用内不包含任何第三方统计、广告或追踪代码（`NSPrivacyTracking = false`，`NSPrivacyCollectedDataTypes = []`）。
- **数据完全自托管：** 您的服务器地址、连接凭证、电话号码、通话语音、通话记录、短信内容及 SIM/eSIM 信息仅在您的客户端设备与您自建的 `telrio-hub` / `telrio-node` 之间传输与保存。
- **全程加密传输：** 客户端、Hub 与网关节点之间的控制信令与中继语音均通过临时 `P-256 ECDH`、`HKDF` 与 `AES-128-GCM` 认证加密，通话媒体支持端到端 `ICE/SRTP` 加密直连。

## 3. 无状态盲转发 APNs 推送中继（iOS）

当您自建的 `telrio-hub` 选择使用官方无状态 APNs 推送中继（`telrio-hub relay`）而非自备 Apple `.p8` 密钥时：

- **端到端盲加密载荷：** 您的 `telrio-hub` 在发送推送前，已使用您私有的 `client_token` 派生密钥对来电与短信载荷进行 `AES-128-GCM` 加密。推送中继不持有您的 `client_token`，**无法解密**任何号码或短信内容。
- **无状态防刷校验：** iOS 客户端仅在注册推送令牌时通过 Apple `DeviceCheck` 换取无状态 HMAC 转发票据。
- **零持久化存储：** 推送中继纯内存运行，无数据库，不落盘记录设备推送令牌、IP 地址或请求日志。

## 4. 设备权限用途

- **麦克风权限（`NSMicrophoneUsageDescription`）：** 仅在语音通话进行期间采集音频并传输至您自建的 `telrio-hub` / `telrio-node`，绝不录音或发送给开发者。
- **本地网络权限（`NSLocalNetworkUsageDescription`）：** 仅用于连接局域网内的 `telrio-hub`，或与您的网关建立低延迟点对点 `ICE/SRTP` 语音通道。
- **推送通知（`PushKit` VoIP 与系统通知）：** 仅用于接收来自您自建 `telrio-hub` 的来电唤醒（通过 `LiveCommunicationKit` 呈现系统来电界面）与短信通知。

## 5. 本地数据保留与删除

缓存的短信、通话记录与服务器连接配置仅保存在您的设备本地与您自建的 `telrio-hub` 中。您可以随时在应用内删除单条短信、整个会话或断开服务器连接，卸载应用即可彻底清除设备本地所有缓存数据。

## 6. 联系方式

如有任何隐私相关疑问，请通过 GitHub Issues 联系我们：  
https://github.com/xinvexo/telrio/issues
