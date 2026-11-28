# Security Policy

## Scope & Defensive Intent

**MirageGate** is a strictly defensive Layer 7 reverse proxy and active-deception attribution middleware. It operates solely on inbound HTTP traffic directed at your own infrastructure:

- It performs **no** outbound active probing, hack-back, or client-side code execution.
- It embeds **zero** prompt-injection payloads or offensive artifacts.
- It enforces a **Safe Activation Gate** with explicit bypass lists (`bypass_cidrs`, `bypass_paths`, `bypass_header`) so legitimate users pass through untouched to the upstream service.
- Its live Admin Web Console binds strictly to `127.0.0.1` by default and never shares the public proxy port.

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.1.x` | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in MirageGate—such as a cryptographic watermark verification bypass, Safe Activation Gate false-positive/bypass flaw, reverse-proxy request smuggling issue, or XSS in the HTML report / Admin Console—please report it responsibly rather than opening a public issue with an exploit:

1. Use GitHub's **Private Vulnerability Reporting** ("Security" → "Advisories" → "Report a vulnerability") on [`ejames-dev/MirageGate`](https://github.com/ejames-dev/MirageGate/security/advisories), or
2. Contact the maintainer directly with minimal reproduction steps and impact details.

## Operational Hardening Checklist

- Always provide a high-entropy secret (`>= 32` random bytes) via `MIRAGEGATE_SECRET` in production; never commit real secrets to version control.
- Configure `gate.bypass_cidrs` and `gate.bypass_paths` for internal health checks, monitoring agents, and synthetic QA runners before production rollout.
- Keep `server.admin_listen` bound to loopback (`127.0.0.1`) or behind authenticated private networking.
- Rotate `MIRAGEGATE_SECRET` on a scheduled cadence (note: rotating the key invalidates previously minted stateless breadcrumbs).
