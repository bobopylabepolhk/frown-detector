# Frown Detector

> Self-hosted, 152-FZ compliant, RKN/TSPU-resilient, multi-tenant ad-fraud prevention and CPA scenario gatekeeper for Russian lead-generation, web development, and performance marketing agencies.

Frown Detector protects CPA budgets and client CRMs from automated botnets, PF-warming farms (*«нагул профилей»*), antidetect browsers, micro-task exchanges (*«буксы»*), and leaked-phone lead spam (*«слитые базы»*) — **without** placing an inline reverse proxy in front of client websites and **without** persisting raw visitor PII.

---

## Key Capabilities

- **No Inline Reverse Proxy on Client Domains:** Client sites stay on their own hosting (Next.js, Node, PHP, 1C-Bitrix, WordPress, Tilda, Marquiz) with zero client-domain SPOF or SEO risk.
- **Passive RU Transport Forensics (`services/tls-ingress`):** A thin Go TLS/HTTP2 collector ingress (`api.<platform>.ru` or first-party client CNAME `fd.<client>.ru`) passively extracts **JA4 TLS**, **Akamai HTTP/2 / JA4H**, **TCP TTL / `TCP_INFO`**, and **TCP-vs-TLS RTT proxy-relay deltas** — with TLS 1.3 **ECH disabled** for RKN/TSPU compatibility.
- **5-Layer Explainable Detection Engine:** Combines network/transport forensics, cross-realm browser integrity (Dedicated `Blob` Worker + `OffscreenCanvas` + WASM + CDP traps + iframe prototype checks), behavioral biometrics & honeypot/hidden-link deception, adaptive Web Worker SHA-256 Proof-of-Work, and sliding-window velocity / opt-in anonymized Global Threat Graph signals. Outputs `riskScore` (`0–100`), `confidence` (`0–1`), `reasonCodes[]`, and explicit `coverageGaps[]`.
- **Dual-Tier Zero-PII Identity:** Every decision returns a self-healing `deviceId` (`fd_did_*`), a cookieless noise-resilient 64-bit SimHash `clusterId` (`fd_cls_*`), and a unique `decisionId` (`fd_dec_*`). Questionable leads are quarantined inside the **client's own CRM** tagged with these IDs, enabling closed-loop `Mark Human` / `Confirm Fraud` overrides in the Admin Panel.
- **Visual DAG Flow Builder & Agency Blueprints:** React Flow (`@xyflow/react`) visual editor compiles to a deterministic, versioned JSON Policy Graph DSL with **Draft → Shadow-Mode Dry-Run → Published** lifecycle, 1-click rollback, and 4 ready-to-clone CPA Blueprints (Tilda/Marquiz Shield, High-Ticket B2B Next.js, Messenger CTA Guard, Anti-«Буксы»/«Слитые базы» Quiz Shield).
- **Tiered Escalation & Pixel Gatekeeping:**
  - **Shadowban / Tarpit:** Returns a zero-oracle fake `200 OK` (*"Спасибо!"*), suppresses paid ad pixels (`ym(..., 'reachGoal', ...)`, VK Pixel), and keeps the CRM clean.
  - **Pluggable Step-Up Challenges:** Lazy-loaded **Yandex SmartCaptcha**, **Interactive Micro-UX**, **RU FlashCall / SMS OTP** (Zvonok, Ucaller, SMS.ru), and **Telegram Bot Deep-Link** (`/start fd_<pendingToken>`) with Redis-backed async resume.
  - **Conditional Pixel Gating:** Conversion goals fire **only** when the server issues a signed `passToken` with `allowPixel: true`.
- **Strict 152-FZ Zero-PII & RKN/TSPU Resilience:** Hosted strictly in Russia (Selectel / Yandex Cloud / Timeweb Cloud), zero foreign CDN/cloud dependencies on the visitor hot-path, zero raw PII persisted in PostgreSQL/Redis/ClickHouse/logs, and `fd.min.js` strictly **`<= 14 KB` gzipped** (safely below the 16 KB TSPU throttling cliff).

---

## System Architecture

```mermaid
flowchart TB
  subgraph ClientSites["Client Websites (Own Hosting — No Inline Proxy)"]
    App["Next.js / Node / Custom Web App<br/>@frown-detector/sdk-client + sdk-server + sdk-next"]
    NoCode["Tilda / Marquiz / 1C-Bitrix / WordPress<br/>fd.min.js (<=14KB gz) + Fail-Closed Webhook"]
  end

  subgraph RUCloud["Frown Detector Platform (RF Self-Hosted)"]
    GoIngress["Go TLS/HTTP2 Ingress<br/>JA4 · H2/JA4H · TCP_INFO · RTT · No ECH"]
    CoreAPI["Collector API & Flow Engine (Fastify)<br/>5-Layer Scoring · DAG Runtime · Webhook Relay"]
    AdminUI["Unified Agency / Client Admin Panel<br/>Next.js 15 + React Flow Studio + RBAC"]
    PG[("PostgreSQL 16<br/>Tenants · Flows · Keys · Overrides")]
    Valkey[("Valkey 8 / Redis<br/>Nonces · PendingTokens · Velocity")]
    CH[("ClickHouse 24.8<br/>Zero-PII Decisions · Signals · ROI")]
  end

  subgraph External["Client Targets"]
    CRM["Client CRM / Telegram<br/>Quarantine by fd_did_* & fd_dec_*"]
    Pixels["Ad Pixels (Metrika / VK)<br/>Gated by Signed passToken"]
  end

  App -->|"Telemetry / PoW / S2S verifyRequest()"| GoIngress
  NoCode -->|"Telemetry + Inbound Form Webhook"| GoIngress
  GoIngress -->|"VPC HTTP + Signed X-FD-Edge-* Headers"| CoreAPI
  CoreAPI --> PG
  CoreAPI --> Valkey
  CoreAPI -.->|"Async Zero-PII Batch"| CH
  CoreAPI -->|"HMAC-Signed Lead + fd_did/cls/dec"| CRM
  CoreAPI -.->|"allowPixel / passToken"| Pixels
  AdminUI --> CoreAPI
  AdminUI --> PG
  AdminUI --> CH
```

---

## Tech Stack

| Layer | Technology |
| --- | --- |
| **Monorepo & Runtime** | Node.js `>=20`, `npm` workspaces, TypeScript 5.7 |
| **TLS/HTTP2 Collector Ingress** | Go 1.25 (`services/tls-ingress`), `TCP_INFO` / IP TTL, JA4, Akamai H2 / JA4H, TLS 1.3 (no ECH) |
| **Core API & Flow Runtime** | Fastify 5, Zod, `@fastify/cors`, `@fastify/cookie`, `ioredis`, `pg` |
| **Admin Panel & Flow Studio** | Next.js 15 (App Router), React 19, `@xyflow/react`, `lucide-react` |
| **Drop-In Bundle** | `esbuild`, CI-enforced `<= 14,336 B` gzipped ceiling (`packages/dropin-script`) |
| **Data Stores** | PostgreSQL 16 (control plane), Valkey 8 / Redis (nonces, velocity, `pendingToken`), ClickHouse 24.8 (zero-PII analytics) |
| **Testing** | Vitest (`node` & `jsdom`), Testing Library (`@testing-library/react`), Go `testing` |
| **Deployment** | Docker Compose (`infra/docker/docker-compose.yml`) on RF cloud infrastructure |

---

## Repository Structure

```text
frown-detector/
├── apps/
│   ├── admin/                  # Next.js 15 + React Flow unified Agency/Client Admin Panel
│   └── collector-api/          # Fastify Core API, scoring runtime, Flow DAG executor, webhook relay
├── services/
│   └── tls-ingress/            # Thin Go 1.25 TLS/HTTP2 ingress sidecar (JA4, H2, JA4H, TCP_INFO, RTT)
├── packages/
│   ├── shared-types/           # Centralized constants, Zod schemas, Flow DSL AST, decision contracts
│   ├── detection-engine/       # Deterministic 5-layer scorer, SimHash clusterId, coverageGaps
│   ├── flow-engine/            # DAG compiler, cycle validator, runtime evaluator, Shadow-Mode engine
│   ├── sdk-client/             # Browser SDK (non-mutating createFrownFetch/client.fetch, pixel gate, PoW)
│   ├── sdk-server/             # Server SDK (verifyRequest, webhook signature verification, test overrides)
│   ├── sdk-next/               # Next.js App Router wrappers (FrownProvider, useFrownDetector, route/action guards)
│   ├── dropin-script/          # Standalone <= 14 KB gzipped fd.min.js for Tilda/Marquiz/Bitrix/WordPress
│   └── db/                     # PostgreSQL & ClickHouse SQL migrations, DB/Redis helpers
├── infra/
│   └── docker/                 # Self-hosted RF Docker Compose stack (PG, Valkey, CH, API, Ingress, Admin)
├── AGENTS.md                   # Engineering rules, locked invariants & SDK verification protocol
├── package.json                # npm workspaces root
└── tsconfig.base.json          # Shared TypeScript compiler configuration
```

---

## Integration Modes

### 1. API Keys & Deterministic Test Mode

Every project uses standard `.env` credentials (no vendor OIDC lock-in):

| Prefix | Scope | Environment | Notes |
| --- | --- | --- | --- |
| `fd_pub_live_*` / `fd_pub_test_*` | Browser | `live` / `test` | Calls `/v1/challenge`, `/v1/collect`, and step-up endpoints from `allowed_origins`. |
| `fd_sec_live_*` | Server `.env` only | `live` | Calls `/v1/verify`, webhooks, and overrides. **Strictly ignores `X-FD-Test-Verdict` / `X-FD-Test-Score` headers.** |
| `fd_sec_test_*` | Server `.env` / CI | `test` | Honors `testOptions.forceVerdict` / `X-FD-Test-Verdict` for deterministic CI/E2E testing. |

### 2. npm SDKs (`@frown-detector/sdk-client`, `sdk-server`, `sdk-next`)

`@frown-detector/sdk-client` **never monkey-patches `window.fetch` / `globalThis.fetch`**. Send protected requests via `client.fetch(...)`, standalone `createFrownFetch(...)`, or `useFrownDetector().fetch(...)` (from `@frown-detector/sdk-next`).

**Browser (`@frown-detector/sdk-client`):**

```ts
import { initFrownDetector } from '@frown-detector/sdk-client';

const fd = initFrownDetector({
  publicKey: process.env.NEXT_PUBLIC_FD_KEY!,
  endpoint: process.env.NEXT_PUBLIC_FD_ENDPOINT, // e.g. https://fd.client-domain.ru
  protect: [{ path: '/api/leads/*', method: 'POST', triggerType: 'form_submit' }],
  honeypot: { enabled: true, autoInjectForms: true, hiddenLinkTrap: true },
  pixelGate: { enabled: true, yandexCounterId: 12345678 },
});

const res = await fd.fetch('/api/leads/submit', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(payload),
});
const data = await res.json();

if (data.ok && data.allowPixel && data.passToken) {
  fd.registerDecision({
    decisionId: data.decisionId,
    deviceId: data.deviceId,
    allowPixel: true,
    passToken: data.passToken,
  });
  fd.fireGatedGoal('lead_submit', data.passToken);
}
```

**Server (`@frown-detector/sdk-server`):**

```ts
import { verifyRequest } from '@frown-detector/sdk-server';

export async function POST(request: Request) {
  const body = await request.json();

  const decision = await verifyRequest(request, {
    triggerType: 'form_submit',
    transientPii: { phone: body.phone, email: body.email }, // Hashed in RAM; never persisted raw
    context: { utmSource: body.utm_source, utmMedium: body.utm_medium, yclid: body.yclid },
    honeypotValue: body._hp_field,
  });

  if (decision.verdict === 'shadowban' || decision.verdict === 'tarpit') {
    return Response.json({ ok: true, message: 'Спасибо! Заявка принята.', allowPixel: false });
  }

  if (decision.verdict === 'challenge') {
    return Response.json({ ok: false, status: 'challenge_required', challenge: decision.challenge }, { status: 202 });
  }

  // Forward to client CRM tagged with decision.deviceId, decision.clusterId, decision.decisionId
  return Response.json({
    ok: true,
    allowPixel: decision.allowPixel,
    passToken: decision.passToken,
    decisionId: decision.decisionId,
    deviceId: decision.deviceId,
  });
}
```

See [packages/sdk-client/README.md](packages/sdk-client/README.md) for full client SDK usage and interceptor APIs.

### 3. Drop-In `<script>` (`fd.min.js`) & Webhook Relay (Tilda / Marquiz / Bitrix / WordPress)

```html
<script async src="https://fd.client-domain.ru/fd.min.js"
  data-fd-key="fd_pub_live_..."
  data-fd-mode="tilda"
  data-fd-gate-metrika="12345678"></script>
```

Point the form builder's native webhook to `https://fd.client-domain.ru/v1/inbound/<projectSlug>/<webhookSecret>`. Frown Detector hashes phone/email transiently in memory, evaluates the active Flow DAG, silently drops `shadowban` leads with HTTP `200`, and forwards `allow` / `quarantine_crm` leads synchronously to the client CRM with HMAC-SHA256 signatures (`X-FD-Signature`, `X-FD-Timestamp`, `Idempotency-Key`) and `fd_did_*` / `fd_cls_*` / `fd_dec_*` tags.

---

## Development & Verification

### Prerequisites

- **Node.js** `>= 20.0.0` & **`npm`** (use `npm` workspaces)
- **Go** `1.25` (for `services/tls-ingress`)
- **Docker** & **Docker Compose** (for PostgreSQL, Valkey, ClickHouse, and full-stack runs)

### Install & Build

```bash
# Install workspace dependencies
npm install

# Build shared packages and SDKs in dependency order
npm run --workspace=@frown-detector/shared-types build
npm run --workspace=@frown-detector/db build
npm run --workspace=@frown-detector/detection-engine build
npm run --workspace=@frown-detector/flow-engine build
npm run --workspace=@frown-detector/sdk-client build
npm run --workspace=@frown-detector/sdk-server build
npm run --workspace=@frown-detector/sdk-next build
npm run --workspace=@frown-detector/dropin-script build   # builds fd.min.js + enforces <= 14,336 B gzipped
```

### Typecheck & Tests

Run Vitest inside each target package directory so its local `vitest.config.ts` (`jsdom` vs `node`) is respected:

```powershell
# Typecheck all workspaces
npm run typecheck

# Run tests per package (PowerShell)
foreach ($pkg in @(
  'packages/detection-engine',
  'packages/sdk-client',
  'packages/sdk-server',
  'packages/sdk-next',
  'packages/dropin-script',
  'apps/collector-api',
  'apps/admin'
)) {
  Push-Location $pkg
  npx vitest run
  Pop-Location
}

# Verify drop-in bundle size (<= 14,336 B gzipped)
node packages/dropin-script/scripts/check-size.mjs
```

### Go TLS/HTTP2 Ingress (`services/tls-ingress`)

```powershell
Push-Location services/tls-ingress
go test ./...
go vet ./...
go build ./...

# Cross-compile check for Linux deployment
$env:GOOS='linux'; $env:GOARCH='amd64'; go build ./...; Remove-Item Env:GOOS, Env:GOARCH
Pop-Location
```

### Self-Hosted Docker Stack

Set required secrets (`INTERNAL_EDGE_HMAC_KEY`, `FD_PASS_TOKEN_SECRET`, `FD_SESSION_TOKEN_SECRET`, `FD_GLOBAL_PEPPER`, `FD_DAILY_IP_SALT`, and database passwords) in `infra/docker/.env`, then start the stack:

```bash
docker compose -f infra/docker/docker-compose.yml up -d --build
```

---

## Locked Architectural Invariants

| Invariant | Requirement |
| --- | --- |
| **Strict Zero-PII Pass-Through (152-FZ)** | Never persist raw names, phones, emails, form payloads, or raw IP addresses in PostgreSQL, Valkey/Redis, ClickHouse, or logs. Use transient in-memory HMAC hashing and return `fd_did_*`, `fd_cls_*`, and `fd_dec_*`. |
| **No Inline Client-Domain Proxy** | Transport forensics run solely on Frown Detector's RU Go Collector Ingress (`services/tls-ingress`). |
| **RKN / TSPU Resilience** | RF-only hosting, TLS 1.3 **without ECH**, and `packages/dropin-script/dist/fd.min.js` **`<= 14,336 B` gzipped**. |
| **No `fetch` Monkey-Patching** | Browser SDKs never mutate `globalThis.fetch` / `window.fetch`; protected fetch uses `createFrownFetch` / `client.fetch` / `useFrownDetector().fetch`. |
| **Browser Safety** | Browser packages (`sdk-client`, `dropin-script`) never import `node:*` or `/crypto`, and never use `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, or `eval`. |
| **Live-Key Safety** | `fd_sec_live_*` keys strictly ignore `X-FD-Test-Verdict` / `X-FD-Test-Score` override headers. |
| **Centralized Constants** | Domain literals and API error codes are defined as documented `as const` objects in `packages/shared-types/src/constants.ts` or service-local `constants.ts`. |
