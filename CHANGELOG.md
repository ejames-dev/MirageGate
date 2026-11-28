# Changelog

All notable changes to **MirageGate** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-11-28

### Added
- **Zero-Dependency Go L7 Reverse Proxy (`internal/proxy`):** Transparent reverse proxy with pre-gate cryptographic breadcrumb inspection, Safe Activation Gate, and deterministic mirage orchestration using only the Go standard library.
- **Cryptographic Breadcrumb Engine (`internal/watermark`):** Domain-separated HMAC-SHA256 24-byte authenticated envelope supporting five format-preserving artifact surfaces: shadow routes (`/v2-internal/...`), honey API keys (`mg_live_...`), RFC 7519 `HS256` Honey-JWTs, tenant-scope headers (`org_...`), and pagination cursors (`cur_...`), with both stateless cross-node and stateful cross-IP/UA handoff attribution.
- **Safe Activation Gate (`internal/gate`):** Strict zero-collateral bypass tier (`bypass_cidrs`, `bypass_paths`, `bypass_header`) evaluated before provably adversarial triggers (canary routes, tampered/`alg:none` JWT detection, GraphQL introspection probes, upstream WAF shunt headers, and sliding-window IDOR enumeration velocity).
- **Deterministic Procedural Near-Miss Labyrinth (`internal/labyrinth`, `internal/schema`):** OpenAPI 3.x YAML/JSON schema-driven state machine (Depth `0` → `5+`) seeded via `HMAC-SHA256` + `ChaCha8` PRNG, synthesizing realistic diagnostics, paginated shard catalogs, and honey-credentials at `$0.00` defender LLM cost.
- **Economics & SIEM Reporting (`internal/session`, `internal/report`):** Live defender CPU vs. cumulative attacker context-growth token/USD calculator, Elastic Common Schema (`ECS v8.11`) JSONL alert writer, zero-CDN standalone dark-mode HTML incident report, and live loopback Admin Web Console with an interactive breadcrumb inspector.
- **CLI & End-to-End Demo (`cmd/miragegate`, `internal/demo`):** Single-binary CLI with `serve`, `demo` (live 3-actor legitimate + offensive agent + cross-IP human handoff scenario), `inspect`, `bench`, and `version` commands.
