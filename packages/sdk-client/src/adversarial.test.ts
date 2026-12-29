import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { resolve } from 'node:path';
import {
  createFrownFetch,
  initFrownDetector,
  validatePassToken,
  matchProtectRule,
  installNetworkInterceptors,
  mountHoneypot,
  BehavioralCollector,
  readAndHealIdentity,
  persistDeviceId,
  persistClusterId,
  mountShadowbanNotice,
  mountStepUpNotice,
  sha256Hex,
  solvePow,
  runWorkerProbe,
  diffMainAndWorker,
} from './index.js';
import type { MainProbeResult, WorkerProbeResult, FrownClientInstance } from './types.js';

function b64url(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}

function makePassToken(
  claims: Record<string, unknown>,
  sig = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
): string {
  return `fdpt1.${b64url(claims)}.${sig}`;
}

function validClaims(overrides: Record<string, unknown> = {}) {
  const nowSec = Math.floor(Date.now() / 1000);
  return {
    decisionId: 'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8YZ',
    deviceId: 'fd_did_4kLm9pQr2sTuVwXyZaBcDe',
    projectId: 'proj_test_1',
    allowPixel: true,
    iat: nowSec - 5,
    exp: nowSec + 300,
    ...overrides,
  };
}

function makeMockIdb() {
  const store = new Map<string, string>();
  const mockIdb = {
    open: () => {
      const req: Record<string, unknown> = {
        result: {
          objectStoreNames: { contains: () => true },
          createObjectStore: () => ({}),
          transaction: () => {
            const tx: Record<string, unknown> = {
              objectStore: () => ({
                get: (k: string) => {
                  const r: Record<string, unknown> = { result: store.get(k) };
                  queueMicrotask(() => (r.onsuccess as (() => void) | undefined)?.());
                  return r;
                },
                put: (v: string, k: string) => {
                  store.set(k, v);
                  const r: Record<string, unknown> = {};
                  queueMicrotask(() => {
                    (r.onsuccess as (() => void) | undefined)?.();
                    (tx.oncomplete as (() => void) | undefined)?.();
                  });
                  return r;
                },
              }),
              oncomplete: undefined as (() => void) | undefined,
              onerror: undefined as (() => void) | undefined,
              onabort: undefined as (() => void) | undefined,
            };
            return tx;
          },
          close: () => {},
        },
        onsuccess: undefined as (() => void) | undefined,
        onerror: undefined as (() => void) | undefined,
        onupgradeneeded: undefined as (() => void) | undefined,
        onblocked: undefined as (() => void) | undefined,
      };
      // Build tx reference per call cleanly
      const origResult = req.result as {
        transaction: () => Record<string, unknown>;
      };
      origResult.transaction = () => {
        const tx: Record<string, unknown> = {
          objectStore: () => ({
            get: (k: string) => {
              const r: Record<string, unknown> = { result: store.get(k) };
              queueMicrotask(() => (r.onsuccess as (() => void) | undefined)?.());
              return r;
            },
            put: (v: string, k: string) => {
              store.set(k, v);
              const r: Record<string, unknown> = {};
              queueMicrotask(() => {
                (r.onsuccess as (() => void) | undefined)?.();
                (tx.oncomplete as (() => void) | undefined)?.();
              });
              return r;
            },
          }),
        };
        return tx;
      };
      queueMicrotask(() => {
        (req.onupgradeneeded as (() => void) | undefined)?.();
        (req.onsuccess as (() => void) | undefined)?.();
      });
      return req;
    },
  };
  return { store, mockIdb };
}

describe('sdk-client adversarial suite', () => {
  const origFetch = globalThis.fetch;
  const origFetchDesc = Object.getOwnPropertyDescriptor(globalThis, 'fetch');
  const origYm = (globalThis as { ym?: unknown }).ym;
  const origIdb = (globalThis as { indexedDB?: unknown }).indexedDB;
  const activeInstances: FrownClientInstance[] = [];

  beforeEach(() => {
    document.body.innerHTML = '';
    document.cookie = '_fd_did=; Max-Age=0; Path=/';
    localStorage.clear();
    (globalThis as { ym?: unknown }).ym = vi.fn();
  });

  afterEach(() => {
    while (activeInstances.length > 0) {
      activeInstances.pop()?.destroy();
    }
    try {
      if (origFetchDesc && origFetchDesc.configurable) {
        Object.defineProperty(globalThis, 'fetch', origFetchDesc);
      } else {
        globalThis.fetch = origFetch;
      }
    } catch {
      // ignore if test deliberately locked fetch
    }
    (globalThis as { ym?: unknown }).ym = origYm;
    (globalThis as { indexedDB?: unknown }).indexedDB = origIdb;
    vi.restoreAllMocks();
  });

  // -------------------------------------------------------------------------
  // 1. fireGatedGoal / validatePassToken adversarial bypass tests
  // -------------------------------------------------------------------------
  describe('Pixel Gatekeeper (fireGatedGoal & validatePassToken)', () => {
    it('rejects empty, whitespace, malformed, JWT, short-sig, and allowPixel:false tokens', () => {
      const ym = vi.fn();
      (globalThis as { ym?: unknown }).ym = ym;
      const client = initFrownDetector({
        publicKey: 'fd_pub_test_1234567890abcdef1234567890ab',
        protect: [],
        lazyInit: true,
        pixelGate: { enabled: true, yandexCounterId: 12345678 },
      });
      activeInstances.push(client);

      const badTokens = [
        '',
        '   ',
        'fdst1.' + b64url(validClaims()) + '.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        'eyJhbGciOiJIUzI1NiJ9.' + b64url(validClaims()) + '.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        'fdpt1.' + b64url(validClaims()) + '.short',
        'fdpt1.' + b64url(validClaims()) + '.invalid+chars/here=1234567890',
        'fdpt1.not-valid-base64!!!.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        makePassToken(validClaims({ allowPixel: false })),
        makePassToken(validClaims({ exp: Math.floor(Date.now() / 1000) - 10 })),
        makePassToken(validClaims({ exp: Math.floor(Date.now() / 1000) })),
        makePassToken({ allowPixel: true, exp: Math.floor(Date.now() / 1000) + 300 }),
      ];

      for (const tok of badTokens) {
        expect(client.fireGatedGoal('lead', tok)).toBe(false);
      }
      expect(client.fireGatedGoal('', makePassToken(validClaims()))).toBe(false);
      expect(ym).not.toHaveBeenCalled();
    });

    it('rejects tampered signature or mismatched deviceId/decisionId when decision IS registered', () => {
      const ym = vi.fn();
      (globalThis as { ym?: unknown }).ym = ym;
      const client = initFrownDetector({
        publicKey: 'fd_pub_test_1234567890abcdef1234567890ab',
        protect: [],
        lazyInit: true,
        pixelGate: { enabled: true, yandexCounterId: 12345678 },
      });
      activeInstances.push(client);

      const realTok = makePassToken(validClaims(), 'validSigChars_0123456789abcdef0123456789');
      client.registerDecision({
        decisionId: 'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8YZ',
        deviceId: 'fd_did_4kLm9pQr2sTuVwXyZaBcDe',
        allowPixel: true,
        passToken: realTok,
      });

      // 1-char flip in signature
      const flippedSig = realTok.slice(0, -1) + (realTok.endsWith('9') ? '8' : '9');
      expect(client.fireGatedGoal('lead', flippedSig)).toBe(false);

      // Mismatched decisionId
      const otherDecTok = makePassToken(
        validClaims({ decisionId: 'fd_dec_99JFX9K2M4P6Q8R0S2T4V6W8ZZ' }),
        'validSigChars_0123456789abcdef0123456789'
      );
      expect(client.fireGatedGoal('lead', otherDecTok)).toBe(false);

      // Mismatched deviceId
      const otherDidTok = makePassToken(
        validClaims({ deviceId: 'fd_did_OTHER00000000000000000' }),
        'validSigChars_0123456789abcdef0123456789'
      );
      expect(client.fireGatedGoal('lead', otherDidTok)).toBe(false);

      expect(ym).not.toHaveBeenCalled();

      // Legitimate token fires exactly once
      expect(client.fireGatedGoal('lead', realTok, { order: 1 })).toBe(true);
      expect(ym).toHaveBeenCalledTimes(1);
      expect(ym).toHaveBeenCalledWith(12345678, 'reachGoal', 'lead', { order: 1 });
    });

    it('[SECURITY] refuses forged self-minted passToken when registerDecision was never called', () => {
      const ym = vi.fn();
      (globalThis as { ym?: unknown }).ym = ym;
      const client = initFrownDetector({
        publicKey: 'fd_pub_test_1234567890abcdef1234567890ab',
        protect: [],
        lazyInit: true,
        pixelGate: { enabled: true, yandexCounterId: 12345678 },
      });
      activeInstances.push(client);

      // Forged token with fake signature and no registered decision
      const forged = makePassToken(validClaims(), 'FORGED_SIGNATURE_1234567890');
      const fired = client.fireGatedGoal('lead_conversion', forged);
      expect(fired).toBe(false);
      expect(ym).not.toHaveBeenCalled();
    });

    it('[SECURITY] validatePassToken rejects bare prefix IDs (fd_dec_ / fd_did_) and iat > exp', () => {
      const nowSec = Math.floor(Date.now() / 1000);
      const res = validatePassToken(
        makePassToken({
          decisionId: 'fd_dec_',
          deviceId: 'fd_did_',
          projectId: 'p',
          allowPixel: true,
          iat: nowSec + 9999,
          exp: nowSec + 100,
        })
      );
      expect(res.valid).toBe(false);
    });

    it('[SECURITY] validatePassToken rejects device mismatch when activeDeviceId is null/unresolved', () => {
      const res = validatePassToken(makePassToken(validClaims()), {
        activeDeviceId: null,
      });
      // Without an active device binding or registered decision, an arbitrary deviceId token
      // should not be accepted blindly
      expect(res.valid).toBe(false);
    });
  });

  // -------------------------------------------------------------------------
  // 2. Wildcard protect route matching, ReDoS, cross-origin leak, XHR bug
  // -------------------------------------------------------------------------
  describe('Interceptor & protect route matching', () => {
    it('[PERF/SECURITY] wildcardToRegex resists ReDoS pattern /**/**/...', () => {
      const evilPattern = '/**'.repeat(14) + '/z';
      const nonMatchingPath = '/a'.repeat(14) + '!';
      const start = performance.now();
      const matched = matchProtectRule([{ path: evilPattern, method: 'POST' }], nonMatchingPath, 'POST');
      const elapsed = performance.now() - start;
      expect(matched).toBeNull();
      expect(elapsed).toBeLessThan(50);
    });

    it('[SECURITY] does NOT leak X-FD-Token to cross-origin URLs matching wildcard path', () => {
      // Relative protect rule '/api/*' should NOT match https://evil-third-party.example/api/leads
      const matched = matchProtectRule(
        [{ path: '/api/*', method: 'POST' }],
        'https://evil-third-party.example/api/leads',
        'POST',
        'https://api.frown-detector.ru'
      );
      expect(matched).toBeNull();
    });

    it('[SECURITY] does NOT match query string tricks when protecting pathname', () => {
      const matched = matchProtectRule(
        [{ path: '/api/leads/*', method: 'POST' }],
        'https://evil.example/bounce?next=/api/leads/submit',
        'POST'
      );
      expect(matched).toBeNull();
    });

    it('matches uppercase/lowercase HTTP methods and query strings on same-origin paths', () => {
      const rules = [{ path: '/api/leads/*', method: 'POST' as const }];
      expect(matchProtectRule(rules, '/api/leads/new?utm_source=ya', 'post')).not.toBeNull();
      expect(matchProtectRule(rules, '/api/leads/new', 'GET')).toBeNull();
      expect(
        matchProtectRule(rules, 'https://api.frown-detector.ru/v1/collect', 'POST', 'https://api.frown-detector.ru')
      ).toBeNull();
      expect(
        matchProtectRule(
          [{ path: '*', method: '*' }],
          'https://api.frown-detector.ru/v1/challenge?key=abc',
          'GET',
          'https://api.frown-detector.ru'
        )
      ).toBeNull();
    });

    it('[BUG] XHR interceptor attaches async X-FD-Token before origSend()', async () => {
      const capturedHeaders = new Map<string, string>();
      let headersAtSendTime: Map<string, string> | null = null;
      const origOpen = XMLHttpRequest.prototype.open;
      const origSend = XMLHttpRequest.prototype.send;
      const origSetHeader = XMLHttpRequest.prototype.setRequestHeader;

      XMLHttpRequest.prototype.setRequestHeader = function (name: string, val: string) {
        capturedHeaders.set(name, val);
        return origSetHeader.call(this, name, val);
      };
      XMLHttpRequest.prototype.send = function () {
        headersAtSendTime = new Map(capturedHeaders);
        return;
      };

      const handle = installNetworkInterceptors(
        [{ path: '/api/leads', method: 'POST' }],
        {
          getSessionToken: () => Promise.resolve('fdst1.cached.token'),
          getDeviceId: () => 'fd_did_4kLm9pQr2sTuVwXyZaBcDe',
          buildEventContext: () => ({ elapsedMs: 100, honeypotTriggered: false }),
        }
      );

      try {
        const xhr = new XMLHttpRequest();
        xhr.open('POST', '/api/leads', true);
        xhr.send('{}');
        await new Promise((r) => setTimeout(r, 0));
        expect(headersAtSendTime).not.toBeNull();
        expect(headersAtSendTime!.get('X-FD-DID')).toBe('fd_did_4kLm9pQr2sTuVwXyZaBcDe');
        expect(headersAtSendTime!.get('X-FD-Token')).toBe('fdst1.cached.token');
      } finally {
        handle.destroy();
        XMLHttpRequest.prototype.open = origOpen;
        XMLHttpRequest.prototype.send = origSend;
        XMLHttpRequest.prototype.setRequestHeader = origSetHeader;
      }
    });

    it('XHR interceptor attaches getSessionTokenSync() synchronously before xhr.send() returns', () => {
      const capturedHeaders = new Map<string, string>();
      let headersAtSendTime: Map<string, string> | null = null;
      const origOpen = XMLHttpRequest.prototype.open;
      const origSend = XMLHttpRequest.prototype.send;
      const origSetHeader = XMLHttpRequest.prototype.setRequestHeader;

      XMLHttpRequest.prototype.setRequestHeader = function (name: string, val: string) {
        capturedHeaders.set(name, val);
        return origSetHeader.call(this, name, val);
      };
      XMLHttpRequest.prototype.send = function () {
        headersAtSendTime = new Map(capturedHeaders);
        return;
      };

      const handle = installNetworkInterceptors(
        [{ path: '/api/leads', method: 'POST' }],
        {
          getSessionToken: () => Promise.resolve('fdst1.fresh.token'),
          getSessionTokenSync: () => 'fdst1.sync.token',
          getDeviceId: () => 'fd_did_4kLm9pQr2sTuVwXyZaBcDe',
          buildEventContext: () => ({ elapsedMs: 100, honeypotTriggered: false }),
        }
      );

      try {
        const xhr = new XMLHttpRequest();
        xhr.open('POST', '/api/leads', true);
        xhr.send('{}');
        expect(headersAtSendTime).not.toBeNull();
        expect(headersAtSendTime!.get('X-FD-Token')).toBe('fdst1.sync.token');
      } finally {
        handle.destroy();
        XMLHttpRequest.prototype.open = origOpen;
        XMLHttpRequest.prototype.send = origSend;
        XMLHttpRequest.prototype.setRequestHeader = origSetHeader;
      }
    });

    it('XHR interceptor cancels deferred origSend() when aborted before token resolves', async () => {
      let sendCalls = 0;
      let resolveToken!: (tok: string) => void;
      const origOpen = XMLHttpRequest.prototype.open;
      const origSend = XMLHttpRequest.prototype.send;
      const origAbort = XMLHttpRequest.prototype.abort;

      XMLHttpRequest.prototype.send = function () {
        sendCalls++;
        return;
      };

      const handle = installNetworkInterceptors(
        [{ path: '/api/leads', method: 'POST' }],
        {
          getSessionToken: () =>
            new Promise<string>((resolve) => {
              resolveToken = resolve;
            }),
          getDeviceId: () => 'fd_did_4kLm9pQr2sTuVwXyZaBcDe',
          buildEventContext: () => ({ elapsedMs: 100, honeypotTriggered: false }),
        }
      );

      try {
        const xhr = new XMLHttpRequest();
        xhr.open('POST', '/api/leads', true);
        xhr.send('{}');
        expect(sendCalls).toBe(0);
        xhr.abort();
        resolveToken('fdst1.late.token');
        await new Promise((r) => setTimeout(r, 0));
        expect(sendCalls).toBe(0);
      } finally {
        handle.destroy();
        XMLHttpRequest.prototype.open = origOpen;
        XMLHttpRequest.prototype.send = origSend;
        XMLHttpRequest.prototype.abort = origAbort;
      }
    });

    it('never mutates globalThis.fetch; client.fetch stays isolated per instance and supports teardown', async () => {
      const baseFetch = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => new Response('{}'));
      globalThis.fetch = baseFetch;

      const c1 = initFrownDetector({
        publicKey: 'fd_pub_test_11111111111111111111111111111111',
        protect: [{ path: '/api/a', method: 'POST' }],
        lazyInit: true,
      });
      const c2 = initFrownDetector({
        publicKey: 'fd_pub_test_22222222222222222222222222222222',
        protect: [{ path: '/api/b', method: 'POST' }],
        lazyInit: true,
      });
      activeInstances.push(c1, c2);

      // globalThis.fetch is NEVER redefined
      expect(globalThis.fetch).toBe(baseFetch);

      // Both dedicated wrappers inject headers independently
      await c1.fetch('/api/a', { method: 'POST' });
      const callA = baseFetch.mock.calls.find(([input]) => String(input) === '/api/a');
      expect(new Headers(callA?.[1]?.headers).get('X-FD-Event-Ctx')).toBeTruthy();

      // Destroy c1 while c2 is still active
      c1.destroy();
      expect(globalThis.fetch).toBe(baseFetch);

      baseFetch.mockClear();
      await c1.fetch('/api/a', { method: 'POST' });
      const callAAfterDestroy = baseFetch.mock.calls.find(([input]) => String(input) === '/api/a');
      expect(new Headers(callAAfterDestroy?.[1]?.headers).get('X-FD-Event-Ctx')).toBeNull();

      baseFetch.mockClear();
      await c2.fetch('/api/b', { method: 'POST' });
      const callB = baseFetch.mock.calls.find(([input]) => String(input) === '/api/b');
      expect(new Headers(callB?.[1]?.headers).get('X-FD-Event-Ctx')).toBeTruthy();

      // Behavioral teardown check for c2
      c2.destroy();
      expect(globalThis.fetch).toBe(baseFetch);
      baseFetch.mockClear();
      await c2.fetch('/api/b', { method: 'POST' });
      const callBAfterDestroy = baseFetch.mock.calls.find(([input]) => String(input) === '/api/b');
      expect(new Headers(callBAfterDestroy?.[1]?.headers).get('X-FD-Event-Ctx')).toBeNull();
    });

    it('createFrownFetch runs custom request/response interceptors, supports unsubscribe, and blocks cross-origin token leaks', async () => {
      const baseFetch = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) =>
        new Response(JSON.stringify({ ok: true }), { status: 200 })
      );
      const fdFetch = createFrownFetch({
        rules: [{ path: '/api/*', method: 'POST' }],
        callbacks: {
          getSessionToken: async () => 'fdst1.wrapped.token',
          getDeviceId: () => 'fd_did_4kLm9pQr2sTuVwXyZaBcDe',
          buildEventContext: () => ({ elapsedMs: 42, honeypotTriggered: false }),
        },
        baseFetch: baseFetch as unknown as typeof fetch,
      });

      const unsubReq = fdFetch.addRequestInterceptor((ctx) => {
        ctx.headers.set('X-Custom-Req', 'enabled');
      });
      const unsubRes = fdFetch.addResponseInterceptor((res) => {
        return new Response(res.body, { status: 201, headers: { 'X-Custom-Res': 'yes' } });
      });

      const res1 = await fdFetch('/api/leads', { method: 'POST' });
      const req1Headers = new Headers(baseFetch.mock.calls[0]?.[1]?.headers);
      expect(req1Headers.get('X-FD-Token')).toBe('fdst1.wrapped.token');
      expect(req1Headers.get('X-FD-DID')).toBe('fd_did_4kLm9pQr2sTuVwXyZaBcDe');
      expect(req1Headers.get('X-Custom-Req')).toBe('enabled');
      expect(res1.status).toBe(201);
      expect(res1.headers.get('X-Custom-Res')).toBe('yes');

      unsubReq();
      unsubRes();
      baseFetch.mockClear();

      const res2 = await fdFetch('https://evil-third-party.example/api/leads', { method: 'POST' });
      const req2Headers = new Headers(baseFetch.mock.calls[0]?.[1]?.headers);
      expect(req2Headers.get('X-FD-Token')).toBeNull();
      expect(req2Headers.get('X-FD-DID')).toBeNull();
      expect(req2Headers.get('X-Custom-Req')).toBeNull();
      expect(res2.status).toBe(200);
    });

    it('[BUG] destroy() aborts in-flight collectSession() so /v1/collect is never sent post-destroy', async () => {
      const calls: string[] = [];
      let resolveChallenge!: (res: Response) => void;
      const fetchMock = vi.fn((url: string | URL | Request) => {
        const u = String(url);
        calls.push(u);
        if (u.includes('/v1/challenge')) {
          return new Promise<Response>((res) => {
            resolveChallenge = res;
          });
        }
        return Promise.resolve(new Response(JSON.stringify({ sessionToken: 't', fd_did: 'fd_did_postdestroy123456' })));
      });

      const client = initFrownDetector({
        publicKey: 'fd_pub_test_1234567890abcdef1234567890ab',
        protect: [],
        fetchImpl: fetchMock as unknown as typeof fetch,
      });

      // Wait for healPromise + /v1/challenge to be dispatched
      for (let i = 0; i < 20 && !resolveChallenge; i++) {
        await new Promise((r) => setTimeout(r, 5));
      }
      expect(typeof resolveChallenge).toBe('function');
      client.destroy();

      resolveChallenge(new Response(JSON.stringify({ nonce: 'n1', difficulty: 0 })));
      await new Promise((r) => setTimeout(r, 50));

      expect(calls.some((u) => u.includes('/v1/collect'))).toBe(false);
    });
  });

  // -------------------------------------------------------------------------
  // 3. XSS / DOM Injection safety
  // -------------------------------------------------------------------------
  describe('UI XSS safety', () => {
    it('renders XSS payload in shadowbanMessage strictly as text node (no img/script elements)', () => {
      const payload = '<img src=x onerror=alert(1)><script>window.__xss=1</script>';
      const h = mountShadowbanNotice(payload);
      expect(h).not.toBeNull();
      expect(h!.element.querySelector('img')).toBeNull();
      expect(h!.element.querySelector('script')).toBeNull();
      expect(h!.element.textContent).toBe(payload);
      h!.destroy();
    });

    it('rejects javascript:, data:, and http: deepLinkUrl values in mountStepUpNotice', () => {
      for (const badUrl of [
        'javascript:alert(1)',
        'data:text/html,<script>alert(1)</script>',
        'vbscript:msgbox(1)',
        'http://t.me/bot?start=fd_abc',
      ]) {
        const h = mountStepUpNotice({
          pendingToken: 'tok',
          provider: 'telegram_deeplink',
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
          uiPayload: { deepLinkUrl: badUrl },
        });
        expect(h!.element.querySelector('a')).toBeNull();
        h!.destroy();
      }

      const good = mountStepUpNotice({
        pendingToken: 'tok',
        provider: 'telegram_deeplink',
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        uiPayload: { deepLinkUrl: 'https://t.me/mybot?start=fd_123' },
      });
      const link = good!.element.querySelector('a');
      expect(link).not.toBeNull();
      expect(link!.getAttribute('rel')).toBe('noopener noreferrer');
      good!.destroy();
    });

    it('static audit: zero innerHTML/outerHTML/insertAdjacentHTML/node: imports in sdk-client/src', () => {
      const dir = resolve(process.cwd(), 'src');
      const files = readdirSync(dir).filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'));
      for (const f of files) {
        const src = readFileSync(resolve(dir, f), 'utf8');
        const stripped = src
          .replace(/\/\*[\s\S]*?\*\//g, '')
          .replace(/\/\/.*$/gm, '');
        expect(stripped, f).not.toMatch(/\binnerHTML\b|\bouterHTML\b|\binsertAdjacentHTML\b|\bdocument\.write\b/);
        expect(stripped, f).not.toMatch(/from\s+['"]node:/);
        expect(stripped, f).not.toMatch(/shared-types\/crypto/);
      }
    });
  });

  // -------------------------------------------------------------------------
  // 4. Honeypot naming & autofill safety
  // -------------------------------------------------------------------------
  describe('Honeypot safety', () => {
    it('uses randomized autofill-safe name and required ARIA/tabindex/autocomplete attributes', () => {
      const form = document.createElement('form');
      document.body.appendChild(form);
      const hp = mountHoneypot(form, { hiddenLinkTrap: true, onlyOnPaidAttribution: false });
      expect(hp).not.toBeNull();
      expect(hp!.fieldName).toMatch(/^fd_hp_[a-z0-9]{10}$/);
      expect(hp!.fieldName).not.toMatch(/email|phone|name|address|zip/i);

      const wrap = form.querySelector('[data-fd-hp-wrap="1"]') as HTMLElement;
      const input = form.querySelector('input[data-fd-hp="1"]') as HTMLInputElement;
      expect(wrap.getAttribute('aria-hidden')).toBe('true');
      expect(wrap.hasAttribute('hidden')).toBe(true);
      expect(wrap.hasAttribute('inert')).toBe(true);
      expect(wrap.style.display).toBe('none');
      expect(wrap.style.pointerEvents).toBe('none');
      expect(input.getAttribute('tabindex')).toBe('-1');
      expect(input.getAttribute('autocomplete')).toBe('off');
      expect(input.getAttribute('autocorrect')).toBe('off');
      expect(input.getAttribute('autocapitalize')).toBe('off');
      expect(input.getAttribute('spellcheck')).toBe('false');

      const trap = form.querySelector('a[data-fd-trap="1"]') as HTMLAnchorElement;
      expect(trap.getAttribute('aria-hidden')).toBe('true');
      expect(trap.getAttribute('tabindex')).toBe('-1');

      input.value = 'spam';
      input.dispatchEvent(new Event('input', { bubbles: true }));
      expect(hp!.isTriggered()).toBe(true);

      trap.click();
      expect(hp!.isTrapClicked()).toBe(true);

      hp!.destroy();
      expect(form.querySelector('[data-fd-hp-wrap="1"]')).toBeNull();
      expect(form.getAttribute('data-fd-hp-mounted')).toBeNull();
    });

    it('[BUG] duplicate mountHoneypot(form) handle destroy() leaves trap-hit attribute and old listener behavior inconsistent', () => {
      const form = document.createElement('form');
      document.body.appendChild(form);
      const firstCb = vi.fn();
      const hp1 = mountHoneypot(form, {
        hiddenLinkTrap: true,
        onlyOnPaidAttribution: false,
        onTriggered: firstCb,
      });
      const hp2 = mountHoneypot(form, {
        hiddenLinkTrap: true,
        onlyOnPaidAttribution: false,
      });
      expect(hp2!.fieldName).toBe(hp1!.fieldName);

      // Click trap to set data-fd-trap-hit="1"
      form.querySelector<HTMLAnchorElement>('a[data-fd-trap="1"]')!.click();
      expect(form.getAttribute('data-fd-trap-hit')).toBe('1');

      // Destroy via duplicate handle should clean up data-fd-trap-hit just like primary handle
      hp2!.destroy();
      expect(form.getAttribute('data-fd-trap-hit')).toBeNull();
    });
  });

  // -------------------------------------------------------------------------
  // 5. BehavioralCollector ring buffer, isTrusted, destroy()
  // -------------------------------------------------------------------------
  describe('BehavioralCollector', () => {
    it('caps pointer ring buffer at 48 samples in chronological order after 120 events', () => {
      const col = new BehavioralCollector();
      for (let i = 0; i < 120; i++) {
        const ev = new Event('pointermove', { bubbles: true }) as PointerEvent;
        Object.defineProperties(ev, {
          clientX: { value: i },
          clientY: { value: i * 2 },
          pointerType: { value: 'mouse' },
        });
        document.dispatchEvent(ev);
      }
      const samples = col.getPointerSamples();
      expect(samples).toHaveLength(48);
      expect(samples[0]!.x).toBe(72);
      expect(samples[47]!.x).toBe(119);
      col.destroy();
    });

    it('captures isTrusted:false synthetic events and stops capturing after destroy()', () => {
      const col = new BehavioralCollector();
      document.dispatchEvent(new MouseEvent('click', { bubbles: true }));
      expect(col.getSnapshot().untrustedEventDetected).toBe(true);
      col.destroy();

      const before = col.getSnapshot().focusEvents;
      document.dispatchEvent(new Event('focusin', { bubbles: true }));
      expect(col.getSnapshot().focusEvents).toBe(before);
    });

    it('does NOT attach DeviceMotion listener when requestPermission exists (iOS Safari safe)', () => {
      const origDme = (globalThis as { DeviceMotionEvent?: unknown }).DeviceMotionEvent;
      const reqPerm = vi.fn();
      (globalThis as { DeviceMotionEvent?: unknown }).DeviceMotionEvent = {
        requestPermission: reqPerm,
      };
      try {
        const col = new BehavioralCollector();
        const snap = col.getSnapshot();
        expect(snap.iosMotionPermissionGated).toBe(true);
        expect(reqPerm).not.toHaveBeenCalled();
        expect(snap.deviceMotionVariance).toBeUndefined();
        col.destroy();
      } finally {
        (globalThis as { DeviceMotionEvent?: unknown }).DeviceMotionEvent = origDme;
      }
    });
  });

  // -------------------------------------------------------------------------
  // 6. Self-healing storage across cookie / localStorage / IndexedDB
  // -------------------------------------------------------------------------
  describe('Storage self-healing', () => {
    it('heals deviceId across cookie, localStorage, and IndexedDB wipes', async () => {
      const { store, mockIdb } = makeMockIdb();
      (globalThis as { indexedDB?: unknown }).indexedDB = mockIdb;
      const did = 'fd_did_4kLm9pQr2sTuVwXyZaBcDe';

      await persistDeviceId(did);
      expect(document.cookie).toContain(did);
      expect(localStorage.getItem('_fd_did')).toBe(did);
      expect(store.get('did')).toBe(did);

      // Wipe cookie only
      document.cookie = '_fd_did=; Max-Age=0; Path=/';
      let healed = await readAndHealIdentity();
      expect(healed.deviceId).toBe(did);
      expect(healed.healedFrom).toBe('localStorage');
      expect(healed.repairedTiers).toContain('cookie');
      expect(document.cookie).toContain(did);

      // Wipe cookie + localStorage -> heal from IndexedDB
      document.cookie = '_fd_did=; Max-Age=0; Path=/';
      localStorage.removeItem('_fd_did');
      healed = await readAndHealIdentity();
      expect(healed.deviceId).toBe(did);
      expect(healed.healedFrom).toBe('indexedDB');
      expect(healed.repairedTiers).toEqual(['cookie', 'localStorage']);
    });

    it('[BUG] heals clusterId back to localStorage when localStorage is wiped but IndexedDB survives', async () => {
      const { store, mockIdb } = makeMockIdb();
      (globalThis as { indexedDB?: unknown }).indexedDB = mockIdb;
      const cls = 'fd_cls_9f4e2a7c1b8d3056';

      await persistClusterId(cls);
      expect(localStorage.getItem('_fd_cls')).toBe(cls);
      expect(store.get('cls')).toBe(cls);

      localStorage.removeItem('_fd_cls');
      const healed = await readAndHealIdentity();
      expect(healed.clusterId).toBe(cls);
      // Should also repair localStorage tier, not leave it empty
      expect(localStorage.getItem('_fd_cls')).toBe(cls);
    });

    it('[SECURITY] rejects corrupted non-base62 deviceId values during storage healing', async () => {
      const { mockIdb } = makeMockIdb();
      (globalThis as { indexedDB?: unknown }).indexedDB = mockIdb;
      localStorage.setItem('_fd_did', 'fd_did_<script>alert(1)</script>');
      const healed = await readAndHealIdentity();
      expect(healed.deviceId).toBeNull();
    });

    it('survives localStorage.setItem throwing QuotaExceededError', async () => {
      const { mockIdb } = makeMockIdb();
      (globalThis as { indexedDB?: unknown }).indexedDB = mockIdb;
      vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
        throw new DOMException('QuotaExceededError', 'QuotaExceededError');
      });
      await expect(persistDeviceId('fd_did_4kLm9pQr2sTuVwXyZaBcDe')).resolves.toBeUndefined();
    });
  });

  // -------------------------------------------------------------------------
  // 7. SHA-256 PoW & Worker fallback
  // -------------------------------------------------------------------------
  describe('SHA-256 & Worker probe', () => {
    it('matches NIST SHA-256 test vectors and solves 10-bit PoW', () => {
      expect(sha256Hex('')).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
      expect(sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
      const pow = solvePow('adv-nonce', 10, 50_000, 2000);
      expect(pow.timedOut).toBe(false);
      expect(sha256Hex(`adv-nonce:${pow.solution}`).startsWith('00')).toBe(true);
    });

    it('falls back gracefully with workerUnavailable:true when Worker is absent', async () => {
      const res = await runWorkerProbe({ powPrefix: 'csp-test', powDifficulty: 4, timeoutMs: 1000 });
      expect(res.workerUnavailable).toBe(true);
      expect(res.powNonce).toBeDefined();
      const diff = diffMainAndWorker(
        { userAgent: 'A', platform: 'P', hardwareConcurrency: 4, webglRenderer: 'G1' } as MainProbeResult,
        res as WorkerProbeResult
      );
      expect(diff).toEqual({
        workerNavigatorDiff: false,
        workerPlatformDiff: false,
        workerHardwareDiff: false,
        workerCanvasDiff: false,
      });
    });
  });
});
