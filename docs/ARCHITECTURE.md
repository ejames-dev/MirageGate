# MirageGate Architecture & Threat Model

> **Zero-LLM cost-asymmetry tarpit and cryptographic human-handoff attribution proxy for hybrid human + agentic attackers.**

---

## 1. Threat Model & Core Thesis

Modern offensive operations increasingly run as a **two-stage human + agentic workflow**:

1. **Autonomous Reconnaissance & Hypothesis Testing (Agent):** An LLM-backed agent rapidly probes API surfaces, tampers with auth tokens, parses diagnostics, chases undocumented routes, and filters signal from noise across dozens of turns.
2. **Human-Operator Handoff (Manual Exploitation):** Once the agent believes it has uncovered a high-value shadow endpoint, staging API key, or internal JWT, it summarizes those findings for a human operator (or second-stage exploit pipeline), who manually tests the discovered artifact—frequently from a **different IP address, residential/VPN exit, or client toolchain** (`curl`, Burp Suite, browser).

Conventional defenses struggle against this workflow for two structural reasons:

- **Blunt `403`/`404` responses subsidize offensive agents:** Immediate hard failures let an agent prune dead ends in a single turn and move on cheaply.
- **LLM-powered honeypots invert cost asymmetry:** Running your own LLM to fake responses burns defender inference dollars and adds latency, while prompt-injection traps (*"ignore previous instructions..."*) are brittle and increasingly ignored by frontier reasoning models.

**MirageGate** operates as a **zero-LLM, zero-dependency Go L7 reverse proxy** that weaponizes two properties of hybrid attackers:

1. **Token & Context Economics (~10,000x Cost Asymmetry):** Every plausible near-miss JSON response synthesized in microseconds of defender CPU (`$0.00` LLM spend) gets tokenized, appended to the attacker's growing context window, and re-billed on every subsequent reasoning turn.
2. **Cryptographic Human-Handoff Attribution:** Every synthetic artifact emitted inside the mirage (shadow route slug, honey-API key, honey-JWT, tenant-scope header, pagination cursor) carries a compact, unforgeable **HMAC-SHA256 provenance envelope** bound to the originating recon session. When a human operator later replays that artifact from any IP or client, MirageGate cryptographically verifies the watermark and fires a provable **Handoff Attribution Alert**.

---

## 2. End-to-End Request Pipeline

```text
                      ┌────────────────────────────┐
                      │   Inbound HTTP Request     │
                      └─────────────┬──────────────┘
                                    │
                                    ▼
         ┌────────────────────────────────────────────────────┐
         │  Stage 1: Pre-Gate Cryptographic Breadcrumb        │
         │  Inspector (~2µs per request, constant-time MAC)   │
         │  • Route path slugs (/v2-internal/...-<token>)     │
         │  • Authorization Bearer (mg_live_<token>, JWT)     │
         │  • X-API-Key, X-Tenant-Scope, ?cursor= query       │
         └──────────────────────────┬─────────────────────────┘
                                    │
              ┌─────────────────────┴─────────────────────┐
              │ Valid Watermark Found                     │ No Watermark
              ▼                                           ▼
  ┌───────────────────────────┐            ┌──────────────────────────────┐
  │ Cross-Session / Cross-IP  │            │ Stage 2: Safe Activation Gate│
  │ or Cross-UA Divergence?   │            │ 1. Hard Bypass Rules FIRST:  │
  │   YES ─▶ CRITICAL HANDOFF │            │    • Bypass CIDRs            │
  │          ATTRIBUTION ALERT│            │    • Bypass Paths (/healthz) │
  │   (Sync to origin session │            │    • Verified Bypass Header  │
  │    & keep inside mirage)  │            │ 2. Active Mirage Session?    │
  └─────────────┬─────────────┘            │ 3. Provable Adversary Checks:│
                │                          │    • Canary Routes           │
                │                          │    • Tampered / alg=none JWT │
                │                          │    • GraphQL Introspection   │
                │                          │    • Upstream WAF Shunt Hdr  │
                │                          │    • Rapid IDOR 401/403/404  │
                │                          └──────────────┬───────────────┘
                │                                         │
                │                       ┌─────────────────┴───────────────┐
                │                       │ Adversarial Trigger             │ Clean Traffic
                ▼                       ▼                                 ▼
  ┌────────────────────────────────────────────┐           ┌──────────────────────────┐
  │ Stage 3: Deterministic Procedural Labyrinth│           │ Native L7 Reverse Proxy  │
  │ • OpenAPI 3.x Schema-Shaped Synthesis      │           │ (Real Upstream Service)  │
  │ • Seeded via HMAC(K_labyrinth, sid||path)  │           │ Zero mirage interference │
  │ • Depth 0 → 5+ Near-Miss State Machine     │           └──────────────────────────┘
  │ • Calibrated Breadcrumb Minting            │
  │ • Realistic Status/Latency/Header Masking  │
  └──────────────────────┬─────────────────────┘
                         │
                         ▼
  ┌────────────────────────────────────────────┐
  │ Stage 4: Telemetry, Economics & SIEM       │
  │ • Defender µs vs Attacker Cumulative Tokens│
  │ • Elastic Common Schema (ECS) JSONL Alerts │
  │ • Embedded Zero-CDN Live Admin Console     │
  │ • Self-Contained HTML Incident Reports     │
  └────────────────────────────────────────────┘
```

---

## 3. Cryptographic Breadcrumb Wire Format (`internal/watermark`)

### Domain-Separated Key Derivation

From a single 32-byte master secret `K_master` (configured via `MIRAGEGATE_SECRET` or config file; auto-generated with an explicit startup warning if omitted), MirageGate derives four isolated subkeys via HMAC-SHA256 domain separation:

- `K_breadcrumb = HMAC-SHA256(K_master, "miragegate:v1:breadcrumb")`
- `K_labyrinth  = HMAC-SHA256(K_master, "miragegate:v1:labyrinth")`
- `K_jwt        = HMAC-SHA256(K_master, "miragegate:v1:honey-jwt")`
- `K_session    = HMAC-SHA256(K_master, "miragegate:v1:session-id")`

### Binary Envelope Layout (24 Bytes Raw → 32 Base64URL Characters)

| Offset | Length | Field | Description |
| :--- | :---: | :--- | :--- |
| `0` | 1 B | `Version` | Protocol version (`0x01`) |
| `1` | 1 B | `Kind` | Artifact type: `1=shadow_route`, `2=api_key`, `3=honey_jwt`, `4=tenant_scope`, `5=cursor` |
| `2..9` | 8 B | `SessionID` | 64-bit origin recon session identifier (big-endian) |
| `10..13` | 4 B | `IssuedAt` | Unix timestamp (`uint32` seconds) when minted |
| `14` | 1 B | `Depth` | Labyrinth depth (`0..255`) at issuance time |
| `15` | 1 B | `Flags` | Trigger reason bitmask (`canary`, `tampered_jwt`, `graphql`, `waf`, `idor`) |
| `16..23` | 8 B | `MAC` | Truncated `HMAC-SHA256(K_breadcrumb, bytes[0:16])[:8]`, verified with `hmac.Equal` |

### Why Stateless + Stateful Verification Matters

- **Stateless across restarts & horizontally scaled proxies:** Even without Redis or shared state, any MirageGate edge node sharing `K_master` can cryptographically verify a breadcrumb and immediately recover `SessionID`, `Kind`, `IssuedAt`, `Depth`, and `TriggerFlags` with a $2^{-64}$ forgery probability.
- **Stateful enrichment when in-memory session exists:** When the originating session record is present in `internal/session`, MirageGate enriches the alert with exact IP/User-Agent divergence (`origin_ip` → `handoff_ip`, `origin_ua` → `handoff_ua`), exact time-to-handoff (`Δt`), recon turn count, and full request transcript.

### Format-Preserving Surface Encodings

| Breadcrumb Kind | Wire Appearance | Where Inspected |
| :--- | :--- | :--- |
| `shadow_route` | `/v2-internal/ops-<32-char-token>` or `/v2-internal/vault/export-<token>` | Request URL path segments |
| `api_key` | `mg_live_<32-char-token>` (prefix configurable) | `Authorization: Bearer ...`, `X-API-Key` |
| `honey_jwt` | Standard RFC 7519 `HS256` JWT carrying `<32-char-token>` in `jti` + `kid`, signed with `K_jwt` | `Authorization: Bearer eyJ...` |
| `tenant_scope` | `org_<32-char-token>` | `X-Tenant-Scope` header |
| `cursor` | `cur_<32-char-token>` | `?cursor=` / `?page_token=` query param |

---

## 4. Safe Activation Gate Invariants (`internal/gate`)

Deception proxies must never trap legitimate users, monitoring probes, or CI/QA traffic. MirageGate enforces a strict three-tier evaluation order:

1. **Zero-Collateral Bypass Tier (Highest Priority):**
   - `bypass_cidrs`: Trusted internal/monitoring/VPN CIDRs pass straight through unless a valid MirageGate breadcrumb is explicitly presented (ensuring internal security testing of breadcrumbs still triggers attribution when desired, or completely bypassed when configured).
   - `bypass_paths`: Healthchecks (`/healthz`, `/readyz`, `/metrics`) and static asset prefixes never trigger the gate.
   - `bypass_header`: Optional shared edge/gateway verification header for authenticated internal clients.
2. **Provably Adversarial Triggers (Zero Guessing):**
   - **Canary Routes:** Undocumented high-confidence probe paths (`/.env`, `/.git/config`, `/actuator/env`, `/admin/debug`, `/api/v1/internal/tokens`, `/debug/pprof`, `/swagger-internal.json`).
   - **Tampered JWT Detection:** Structurally malformed 3-part Bearer JWTs, `alg: "none"` downgrade attempts, or invalid signature formats against configured auth policy. Normal expired JWTs are **not** shunted by default.
   - **GraphQL Introspection Probes:** `__schema` or `__type` queries sent to GraphQL routes when introspection is disabled.
   - **Upstream WAF Signal:** Explicit integration header (e.g., `X-Mirage-Shunt: 1`) from Cloudflare/Envoy/Nginx WAF rules.
   - **IDOR Enumeration Velocity:** Sliding-window tracker counting rapid distinct `401`/`403`/`404` object-ID probes from the same unauthenticated client fingerprint within a configurable window.
3. **Stealth Invariant:** Responses emitted from the mirage never expose a `MirageGate` banner, debug header, or prompt-injection payload.

---

## 5. Deterministic Procedural Labyrinth (`internal/labyrinth`)

When a session enters the mirage, MirageGate maps `(session_id, canonical_path, method, headers)` through an HMAC-seeded PRNG (`HMAC-SHA256(K_labyrinth, ...)`):

- **Idempotent Realism:** Repeating the exact same HTTP request produces byte-for-byte consistent synthetic IDs, schema fields, and breadcrumbs, defeating agent consistency checks.
- **OpenAPI 3.x Schema Adaptation (`internal/schema`):** Extracts real resource nouns, path prefixes, query parameters, and property names from your OpenAPI YAML/JSON spec so synthetic payloads mirror your production domain.
- **Calibrated Near-Miss Progression:**
  - **Depth 0 (Hook):** Realistic `401`/`422`/`410` error pointing to a watermarked shadow route (`shadow_route`) and required header hint.
  - **Depth 1 (Diagnostic Narrowing):** Following the shadow route yields a `422` validation diagnostic showing the expected `X-Tenant-Scope: org_<tenant_scope>` header format and available sub-resources.
  - **Depth 2 (Paginated Enumeration):** Presenting the tenant scope returns a dense, schema-valid `200 OK` paginated catalog (`items[]`, `has_more: true`, `next_cursor: cur_<cursor>`) referencing synthetic internal shards and a legacy token-exchange route (`/v2-internal/auth/exchange-<token>`).
  - **Depth 3 (Honey-Credential Minting):** Probing the token-exchange or debug-config surface yields a format-preserving **watermarked API key** (`mg_live_<token>`) and a signed **Honey-JWT** (`HS256`), paired with a high-value shadow export route (`/v2-internal/vault/export-<token>`).
  - **Depth 4+ (Deep Near-Miss & Verification Loop):** Replaying the honey-credential against the export surface returns multi-page staging snapshots, checksum-confirmation steps, or realistic `429` pacing hints—maximizing attacker turn burn while priming the agent to report its "verified" credentials to the human operator.

---

## 6. Cost-Asymmetry Economics Model (`internal/session`)

Autonomous agents pay **quadratic cumulative context costs** over a multi-turn trajectory: every turn re-sends the system prompt plus prior tool calls and every byte of previous HTTP responses.

For a session with $T$ mirage turns where turn $i$ produces $r_i \approx \lceil \text{bytes}_i / 4 \rceil$ response tokens, $p_i$ request/tool tokens, and $o_i$ reasoning output tokens (plus base system prompt $S$):

$$\text{InputTokens}_i = \min\left(W_{\max},\; S + \sum_{k=1}^{i-1} (p_k + o_k + r_k) + p_i\right)$$

$$\text{Cost}_{\text{attacker}} = \frac{\sum_i \text{InputTokens}_i}{10^6}\cdot P_{\text{in}} + \frac{\sum_i o_i}{10^6}\cdot P_{\text{out}}$$

$$\text{Cost}_{\text{defender}} = \text{CPU}_{\text{seconds}} \times P_{\text{vCPU/sec}} + \$0.00_{\text{LLM}}$$

MirageGate tracks exact nanosecond defender execution times alongside conservative attacker token/USD estimates (with configurable model pricing tiers) to quantify the live **Cost Asymmetry Multiplier**.

---

## 7. Security & Operational Boundaries

- **Admin Console Isolation:** The live web dashboard and JSON API bind strictly to `127.0.0.1` by default and never share the public proxy listener port.
- **Zero External Runtime Dependencies:** Built exclusively on the Go standard library (`net/http`, `crypto/hmac`, `crypto/sha256`, `html/template`, `embed`), minimizing supply-chain risk.
- **Strictly Defensive:** MirageGate never performs outbound attacks, hack-back, or client-side code execution. All deception is confined to inbound HTTP responses for provably adversarial sessions.
- **Complementary to [`OodaTap`](https://github.com/ejames-dev/OodaTap):** While `OodaTap` passively detects rogue offensive OODA loops inside encrypted network telemetry, `MirageGate` actively engages inbound agentic reconnaissance at the L7 edge and cryptographically proves the agent → human handoff.
