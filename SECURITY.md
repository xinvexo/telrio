# Security Policy

**English** · [简体中文](docs/SECURITY.zh-CN.md)

## Supported Versions

Security fixes are applied to the latest release and the `main` branch.

| Version | Supported |
| --- | --- |
| Latest release / `main` | Yes |
| Older releases | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub Issues.**

Instead, use GitHub's Private Vulnerability Reporting for this repository:

https://github.com/xinvexo/telrio/security/advisories/new

When reporting, please include as much of the following as possible:

- Affected component (`telrio-hub`, `telrio-node`, `telrio-proto`, `telrio-tls`, `telrio-core`, iOS, Android, or macOS client) and version or commit SHA
- Clear reproduction steps or a minimal proof of concept
- Expected impact and attack prerequisites
- Suggested fix or mitigation, if you have one

Please avoid publicly disclosing exploit details until a fix has been released.

## Scope

We are particularly interested in vulnerabilities affecting:

- Authentication, key exchange, and transport encryption between clients, hubs, and nodes (`telrio-proto`, `telrio-tls`)
- `telrio-hub` authorization boundaries, token verification, blind APNs push relay, and storage isolation
- `telrio-node` userspace IMS/SIP/IPsec handling, modem/PC/SC interfaces, and GSMA SGP.22 eUICC operations
- Per-call `ICE/SRTP` media transport and packet parsing
- Signed release manifest verification and self-upgrade replacement logic

## Out of Scope

- Carrier network behavior, operator policies, or SIM/eSIM carrier restrictions
- Deployment misconfigurations (such as weak `TELRIO_AGENT_SECRET` / `TELRIO_CLIENT_TOKEN`, compromised host OS, or improper file permissions)
- Automated scanner output without a reproducible security impact
