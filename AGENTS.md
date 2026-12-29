# AGENTS.md — Engineering Rules & Verification Protocol

## 1. Environment & Tooling Rules
- **OS / Shell:** Windows PowerShell 5.1. Do **not** use `&&` or `||`; chain commands with `;` and check `$LASTEXITCODE`.
- **Node Package Manager:** Use **`npm` workspaces** (`npm`, `npx`). Do **not** use `pnpm` (system corepack shim is broken).
- **Go Toolchain:** `go 1.25` in `services/tls-ingress/`. Keep Linux-specific syscalls behind `//go:build linux` tags with portable `//go:build !linux` fallbacks so both `windows/amd64` and `GOOS=linux GOARCH=amd64` build and vet cleanly.
- **Per-Package Tests:** Always run Vitest inside the target package directory (`Push-Location <pkg>; npx vitest run; Pop-Location`) so each package's `vitest.config.ts` (`jsdom` vs `node`) is respected.

---

## 2. Locked Architectural Invariants (Zero-PII, No Inline Proxy, RKN Resilience & SDK Safety)
- **Strict Zero-PII Pass-Through (152-FZ):** Never persist raw names, phones, emails, form payloads, or raw IP addresses in PostgreSQL, Redis, ClickHouse, or logs. Use transient in-memory HMAC hashing and return `deviceId` (`fd_did_*`), `clusterId` (`fd_cls_*`), and `decisionId` (`fd_dec_*`) to clients.
- **No Inline Reverse Proxy on Client Domains:** Client sites keep their own hosting. Transport forensics (`JA4`, `H2/JA4H`, `TCP_INFO`, RTT delta) run solely on Frown Detector's RU Go Collector Ingress (`services/tls-ingress/`).
- **RKN / TSPU Resilience:** RF-only hosting, TLS 1.3 **without ECH**, and `packages/dropin-script/dist/fd.min.js` strictly **`<= 14,336 B` gzipped** (checked via `node packages/dropin-script/scripts/check-size.mjs`).
- **No `globalThis.fetch` / `window.fetch` Monkey-Patching:** Browser SDKs **never** redefine or mutate `globalThis.fetch`. Protected fetch traffic goes through the dedicated, non-mutating `createFrownFetch` / `client.fetch` / `useFrownDetector().fetch` wrapper with pluggable request/response interceptors.
- **Browser Safety:** Browser packages (`packages/sdk-client/`, `packages/dropin-script/`) must never import `node:*` or `@frown-detector/shared-types/crypto`, and must never use `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, or `eval`.
- **Live-Key Safety:** `fd_sec_live_*` keys must strictly ignore `X-FD-Test-Verdict` / `X-FD-Test-Score` override headers.
- **Centralized Documented Constants (No Raw Magic Strings):** Never inline raw domain string literals (coverage gaps, fail modes, verdicts, protocol headers, signal/reason codes, ASN types) or arbitrary API error codes/descriptions directly in route handlers or business logic. Define them as documented `as const` objects with JSDoc comments explaining what each constant represents in `packages/shared-types/src/constants.ts` (cross-package contracts) or a top-level `<service>/src/constants.ts` (service-local constants), and import them everywhere.

---

## 3. Mandatory Post-Breaking-Change SDK Verification Protocol

> **Rule:** Whenever you make a **breaking change or public API modification** to any shared or SDK package (`@frown-detector/shared-types`, `@frown-detector/sdk-client`, `@frown-detector/sdk-server`, `@frown-detector/sdk-next`, or `@frown-detector/dropin-script`), you **must come back and complete ALL 5 steps below** before finishing the task.

1. **Consumer & Snippet Audit:** Grep `packages/`, `apps/`, `.ctx/`, `README.md`, and `TESTING_PLAN.md` for stale imports, removed exports, or outdated usage patterns (including snippet generators such as `apps/admin/src/components/IntegrationsHub.tsx`).
2. **Spec & Doc Sync:** Update `.ctx/05-sdk-script-and-webhooks.md` (and any affected `.ctx/` spec files), the package `README.md`, and `TESTING_PLAN.md` in the same change. Add an explicit **Breaking Change / Migration** note describing what changed for callers.
3. **Dependency-Order Rebuild:** Re-emit `dist/` artifacts in order so downstream packages typecheck against fresh `.d.ts` declarations:
   - `packages/shared-types` → `packages/sdk-client` & `packages/sdk-server` → `packages/sdk-next` → `packages/dropin-script` (`scripts/build.mjs` + `scripts/check-size.mjs`).
4. **Full Cross-Package Verification:** Run `tsc` and Vitest across **all affected packages** (inside each package directory via `Push-Location`):
   - `packages/sdk-client`, `packages/sdk-server`, `packages/sdk-next`, `packages/dropin-script` (plus `apps/collector-api` and `apps/admin` if shared contracts changed).
5. **Invariants Audit:** Confirm:
   - Zero `globalThis.fetch` / `window.fetch` assignments or `Object.defineProperty(globalThis, 'fetch', ...)` in production code.
   - Zero `innerHTML` / `node:*` / `/crypto` in browser packages.
   - `packages/dropin-script/dist/fd.min.js` gzipped size `<= 14,336 B`.
   - Zero raw PII persisted or logged.
