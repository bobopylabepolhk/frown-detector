# `@frown-detector/sdk-client`

Browser SDK for Frown Detector: behavioral telemetry, cross-realm Worker probes, SHA-256 PoW, self-healing `deviceId`/`clusterId` storage, honeypot traps, pixel gatekeeping, and a dedicated non-mutating `fetch` wrapper.

> **Breaking Change Notice:** `initFrownDetector()` **no longer monkey-patches `window.fetch` / `globalThis.fetch`**. Calling raw `fetch('/api/leads')` will **not** attach `X-FD-Token`, `X-FD-DID`, or `X-FD-Event-Ctx`. You must send protected requests through `client.fetch(...)`, `createFrownFetch(...)`, or `useFrownDetector().fetch(...)` (from `@frown-detector/sdk-next`). `XMLHttpRequest.prototype.open/send/abort` interception remains active for legacy XHR callers.

## Quickstart Workflow

### 1. Environment Variables
```bash
NEXT_PUBLIC_FD_KEY=fd_pub_live_...
NEXT_PUBLIC_FD_ENDPOINT=https://fd.client-domain.ru
```

### 2. Initialize & Send Protected Requests
```ts
import { initFrownDetector } from '@frown-detector/sdk-client';

const fd = initFrownDetector({
  publicKey: process.env.NEXT_PUBLIC_FD_KEY!,
  endpoint: process.env.NEXT_PUBLIC_FD_ENDPOINT,
  protect: [{ path: '/api/leads/*', method: 'POST', triggerType: 'form_submit' }],
  honeypot: { enabled: true, autoInjectForms: true, hiddenLinkTrap: true },
  pixelGate: { enabled: true, yandexCounterId: 12345678 },
  fetchInterceptors: {
    request: [(ctx) => ctx.headers.set('X-Client-App', 'web')],
    response: [(res) => res],
  },
});

// Optional runtime interceptor registration (returns unsubscribe fn)
const unsub = fd.fetch.addRequestInterceptor((ctx) => {
  // Runs before dispatch on every fd.fetch() call
});

// Protected request — attaches X-FD-Token, X-FD-DID, X-FD-Event-Ctx
const res = await fd.fetch('/api/leads/submit', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(payload),
});
const data = await res.json();

// Register server decision & fire gated Metrika goal ONLY if allowed
if (data.ok && data.allowPixel && data.passToken) {
  fd.registerDecision({
    decisionId: data.decisionId,
    deviceId: data.deviceId,
    allowPixel: true,
    passToken: data.passToken,
  });
  fd.fireGatedGoal('lead_submit', data.passToken);
}

unsub();
// On unmount / teardown:
fd.destroy();
```

### 3. Next.js App Router (`@frown-detector/sdk-next`)
Wrap your app in `<FrownProvider config={...}>`, then call `const { fetch, registerDecision, fireGatedGoal } = useFrownDetector();`.

### 4. Standalone Fetch Wrapper (`createFrownFetch`)
Use `createFrownFetch({ rules, callbacks, baseFetch, requestInterceptors, responseInterceptors })` if you need a standalone non-mutating wrapper without calling `initFrownDetector()`.

## Testing & Verification
```powershell
npx tsc -p packages/sdk-client/tsconfig.json
Push-Location packages/sdk-client; npx vitest run; Pop-Location
```
See [TESTING_PLAN.md](TESTING_PLAN.md) and [TESTING_REPORT.md](TESTING_REPORT.md).
