# 安全政策

[English](../SECURITY.md) · **简体中文**

## 支持的版本

安全修复仅提供给最新版本及 `main` 分支。

| 版本 | 是否支持 |
| --- | --- |
| 最新发布版本 / `main` | 支持 |
| 更早版本 | 不支持 |

## 报告安全漏洞

**请勿通过公开的 GitHub Issues 提交安全漏洞。**

请通过本仓库的 GitHub 私密漏洞报告（Private Vulnerability Reporting）提交：

https://github.com/xinvexo/telrio/security/advisories/new

提交时请尽量包含以下信息：

- 受影响的组件（`telrio-hub`、`telrio-node`、`telrio-proto`、`telrio-tls`、`telrio-core` 或 iOS / Android / macOS 客户端）及版本号或提交哈希
- 清晰的复现步骤或最小复现示例（PoC）
- 漏洞影响范围与前置攻击条件
- 修复建议或缓解措施（如有）

在修复版本发布前，请勿公开披露漏洞利用细节。

## 关注范围

我们重点关注以下模块的安全问题：

- 客户端、Hub 与节点之间的身份认证、密钥交换与传输加密（`telrio-proto`、`telrio-tls`）
- `telrio-hub` 的权限边界、令牌校验、盲加密 APNs 推送中继与数据存储隔离
- `telrio-node` 的用户态 IMS / SIP / IPsec 协议栈、调制解调器 / PC/SC 接口及 GSMA SGP.22 eUICC 操作
- 单通通话的 `ICE/SRTP` 媒体传输与报文解析
- 发布清单签名校验与自更新程序替换流程

## 不在范围内

- 电信运营商网络行为、风控策略或号卡自身限制
- 部署环境配置不当（如使用弱 `TELRIO_AGENT_SECRET` / `TELRIO_CLIENT_TOKEN`、宿主机已被入侵或文件权限配置错误）
- 缺少实际可复现安全影响的自动化扫描结果
