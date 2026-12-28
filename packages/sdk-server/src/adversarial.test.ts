import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import {
  verifyRequest,
  verifyWebhookSignature,
  signWebhookPayload,
  hashTransientPii,
  redactPiiForLog,
} from './index.js';

const SECRET_TEST = 'fd_sec_test_' + 'a'.repeat(48);
const SECRET_LIVE = 'fd_sec_live_' + 'b'.repeat(48);

function validDecision(overrides: Record<string, unknown> = {}) {
  return {
    decisionId: 'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8YZ',
    deviceId: 'fd_did_4kLm9pQr2sTuVwXyZaBcDe',
    clusterId: 'fd_cls_9f4e2a7c1b8d3056',
    verdict: 'allow',
    riskScore: 12,
    confidence: 0.94,
    reasonCodes: [],
    coverageGaps: [],
    allowPixel: true,
    ...overrides,
  };
}

describe('sdk-server adversarial suite', () => {
  const origEnvKey = process.env.FROWN_DETECTOR_SECRET_KEY;

  beforeEach(() => {
    delete process.env.FROWN_DETECTOR_SECRET_KEY;
  });

  afterEach(() => {
    if (origEnvKey !== undefined) {
      process.env.FROWN_DETECTOR_SECRET_KEY = origEnvKey;
    } else {
      delete process.env.FROWN_DETECTOR_SECRET_KEY;
    }
    vi.restoreAllMocks();
  });

  // -------------------------------------------------------------------------
  // 1. verifyRequest: fail_open vs fail_closed, errors, content-type, headers
  // -------------------------------------------------------------------------
  describe('verifyRequest resilience & fail modes', () => {
    it('handles missing FROWN_DETECTOR_SECRET_KEY with fail_open vs fail_closed', async () => {
      const open = await verifyRequest(
        { headers: {} },
        { triggerType: 'form_submit', failMode: 'fail_open' }
      );
      expect(open.degraded).toBe(true);
      expect(open.verdict).toBe('allow');
      expect(open.allowPixel).toBe(true);
      expect(open.reasonCodes).toContain('SDK_MISSING_SECRET');

      const closed = await verifyRequest(
        { headers: {} },
        { triggerType: 'form_submit', failMode: 'fail_closed' }
      );
      expect(closed.degraded).toBe(true);
      expect(closed.verdict).toBe('quarantine_crm');
      expect(closed.allowPixel).toBe(false);
      expect(closed.reasonCodes).toContain('SDK_MISSING_SECRET');
    });

    it('handles timeout, HTTP 500, malformed JSON, empty body, and schema mismatch', async () => {
      const req = new Request('https://client.ru/api/leads', { method: 'POST' });

      // Timeout via AbortError
      const timeoutFetch = vi.fn((_url: unknown, init?: RequestInit) => {
        return new Promise<Response>((_res, rej) => {
          init?.signal?.addEventListener('abort', () => {
            const err = new Error('The operation was aborted');
            err.name = 'AbortError';
            rej(err);
          });
        });
      });
      const timedOut = await verifyRequest(req, {
        secretKey: SECRET_TEST,
        triggerType: 'form_submit',
        timeoutMs: 30,
        failMode: 'fail_closed',
        fetchImpl: timeoutFetch as unknown as typeof fetch,
      });
      expect(timedOut.degraded).toBe(true);
      expect(timedOut.reasonCodes).toContain('SDK_TIMEOUT');
      expect(timedOut.allowPixel).toBe(false);

      // HTTP 500
      const http500 = await verifyRequest(req, {
        secretKey: SECRET_TEST,
        triggerType: 'form_submit',
        failMode: 'fail_open',
        fetchImpl: vi.fn().mockResolvedValue(new Response('err', { status: 500 })) as unknown as typeof fetch,
      });
      expect(http500.degraded).toBe(true);
      expect(http500.reasonCodes).toContain('SDK_UPSTREAM_ERROR');
      expect(http500.verdict).toBe('allow');

      // Malformed JSON
      const badJson = await verifyRequest(req, {
        secretKey: SECRET_TEST,
        triggerType: 'form_submit',
        failMode: 'fail_closed',
        fetchImpl: vi.fn().mockResolvedValue(new Response('{broken', { status: 200 })) as unknown as typeof fetch,
      });
      expect(badJson.degraded).toBe(true);
      expect(badJson.reasonCodes).toContain('SDK_MALFORMED_RESPONSE');

      // Empty body
      const emptyBody = await verifyRequest(req, {
        secretKey: SECRET_TEST,
        triggerType: 'form_submit',
        failMode: 'fail_closed',
        fetchImpl: vi.fn().mockResolvedValue(new Response('', { status: 200 })) as unknown as typeof fetch,
      });
      expect(emptyBody.degraded).toBe(true);
      expect(emptyBody.reasonCodes).toContain('SDK_MALFORMED_RESPONSE');

      // Invalid schema (riskScore > 100)
      const badSchema = await verifyRequest(req, {
        secretKey: SECRET_TEST,
        triggerType: 'form_submit',
        failMode: 'fail_closed',
        fetchImpl: vi
          .fn()
          .mockResolvedValue(new Response(JSON.stringify(validDecision({ riskScore: 999 })), { status: 200 })) as unknown as typeof fetch,
      });
      expect(badSchema.degraded).toBe(true);
      expect(badSchema.reasonCodes).toContain('SDK_MALFORMED_RESPONSE');
    });

    it('[BUG] returns degraded decision instead of crashing when request.headers is null/non-object', async () => {
      const res = await verifyRequest(
        { headers: null as unknown as Record<string, string> },
        { secretKey: SECRET_TEST, triggerType: 'form_submit', failMode: 'fail_open' }
      );
      expect(res.degraded).toBe(true);
    });

    it('[BUG] rejects HTTP 200 response with wrong Content-Type (text/plain or text/html)', async () => {
      const res = await verifyRequest(
        { headers: {} },
        {
          secretKey: SECRET_TEST,
          triggerType: 'form_submit',
          failMode: 'fail_closed',
          fetchImpl: vi.fn().mockResolvedValue(
            new Response(JSON.stringify(validDecision()), {
              status: 200,
              headers: { 'Content-Type': 'text/plain' },
            })
          ) as unknown as typeof fetch,
        }
      );
      expect(res.degraded).toBe(true);
      expect(res.reasonCodes).toContain('SDK_MALFORMED_RESPONSE');
    });

    it('[BUG] returns degraded decision instead of rejecting when context has circular reference', async () => {
      const circular: Record<string, unknown> = {};
      circular.self = circular;
      const res = await verifyRequest(
        { headers: {} },
        {
          secretKey: SECRET_TEST,
          triggerType: 'form_submit',
          context: circular as { utmSource?: string },
          failMode: 'fail_open',
        }
      );
      expect(res.degraded).toBe(true);
    });

    it('forwards testOptions headers and clamps forceScore; never leaks raw PII to outbound body or logs', async () => {
      const rawPhone = '+7 (999) 555-01-99';
      const rawEmail = 'CANARY.Secret@Example.RU';
      const logSpy = vi.spyOn(console, 'log');
      const warnSpy = vi.spyOn(console, 'warn');
      const errSpy = vi.spyOn(console, 'error');

      let capturedInit: RequestInit | undefined;
      const fetchMock = vi.fn(async (_url: unknown, init?: RequestInit) => {
        capturedInit = init;
        return new Response(JSON.stringify(validDecision({ verdict: 'shadowban', allowPixel: false })), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      });

      const res = await verifyRequest(
        { headers: { 'X-FD-DID': 'fd_did_4kLm9pQr2sTuVwXyZaBcDe', 'User-Agent': ['UA1', 'UA2'] } },
        {
          secretKey: SECRET_TEST,
          triggerType: 'form_submit',
          transientPii: { phone: rawPhone, email: rawEmail },
          testOptions: { forceVerdict: 'shadowban', forceScore: 150 },
          fetchImpl: fetchMock as unknown as typeof fetch,
        }
      );

      expect(res.verdict).toBe('shadowban');
      const hdrs = capturedInit?.headers as Record<string, string>;
      expect(hdrs['X-FD-Test-Verdict']).toBe('shadowban');
      expect(hdrs['X-FD-Test-Score']).toBe('100');
      expect(hdrs['User-Agent']).toBe('UA1');

      const bodyStr = String(capturedInit?.body ?? '');
      expect(bodyStr).not.toContain('999');
      expect(bodyStr).not.toContain(rawEmail);
      expect(bodyStr).not.toContain(rawEmail.toLowerCase());
      expect(JSON.parse(bodyStr).transientPiiHashes.phoneHash).toMatch(/^[0-9a-f]{64}$/);
      expect(JSON.parse(bodyStr).transientPiiHashes.emailHash).toMatch(/^[0-9a-f]{64}$/);

      for (const spy of [logSpy, warnSpy, errSpy]) {
        const joined = JSON.stringify(spy.mock.calls);
        expect(joined).not.toContain('999');
        expect(joined).not.toContain('canary');
      }
    });

    it('[SPEC-CHECK] forwards X-FD-Test-Verdict even with fd_sec_live_* (server-side enforcement required)', async () => {
      let capturedHeaders: Record<string, string> = {};
      await verifyRequest(
        { headers: {} },
        {
          secretKey: SECRET_LIVE,
          triggerType: 'form_submit',
          testOptions: { forceVerdict: 'allow' },
          fetchImpl: vi.fn(async (_url: unknown, init?: RequestInit) => {
            capturedHeaders = init?.headers as Record<string, string>;
            return new Response(JSON.stringify(validDecision()), { status: 200 });
          }) as unknown as typeof fetch,
        }
      );
      expect(capturedHeaders['X-FD-Test-Verdict']).toBe('allow');
    });
  });

  // -------------------------------------------------------------------------
  // 2. hashTransientPii & redactPiiForLog edge cases
  // -------------------------------------------------------------------------
  describe('PII hashing & redaction', () => {
    it('normalizes RU phones and emails identically', () => {
      const h1 = hashTransientPii({ phone: '+7 (999) 123-45-67', email: '  User@Example.RU ' }, 'pepper');
      const h2 = hashTransientPii({ phone: '89991234567', email: 'user@example.ru' }, 'pepper');
      const h3 = hashTransientPii({ phone: '9991234567', email: 'USER@EXAMPLE.RU' }, 'pepper');
      expect(h1.phoneHash).toBe(h2.phoneHash);
      expect(h2.phoneHash).toBe(h3.phoneHash);
      expect(h1.emailHash).toBe(h2.emailHash);
      expect(h2.emailHash).toBe(h3.emailHash);
    });

    it('[BUG] hashTransientPii collides unrelated non-phone strings that share digits', () => {
      const a = hashTransientPii({ phone: 'apt 123' }, 'pepper');
      const b = hashTransientPii({ phone: 'order #123' }, 'pepper');
      // Invalid phones should be omitted rather than hashing bare digits
      expect(a.phoneHash).toBeUndefined();
      expect(b.phoneHash).toBeUndefined();
    });

    it('[SECURITY] redactPiiForLog recursively redacts nested phone/email/authorization/arrays', () => {
      const redacted = redactPiiForLog({
        phone: '+79991234567',
        email: 'top@example.ru',
        nested: {
          phone: '+79990001122',
          email: 'nested@example.ru',
          authorization: 'Bearer fd_sec_live_xyz',
        },
        items: [{ email: 'arr@example.ru' }],
      });
      const json = JSON.stringify(redacted);
      expect(json).not.toContain('79991234567');
      expect(json).not.toContain('79990001122');
      expect(json).not.toContain('nested@example.ru');
      expect(json).not.toContain('arr@example.ru');
      expect(json).not.toContain('fd_sec_live_xyz');
    });
  });

  // -------------------------------------------------------------------------
  // 3. verifyWebhookSignature adversarial tests
  // -------------------------------------------------------------------------
  describe('verifyWebhookSignature', () => {
    const secret = 'whsec_test_secret_123456';
    const nowSec = 1_766_789_012;
    const body = '{"event":"lead.evaluated","lead":{"name":"Иван"}}';

    it('accepts valid string/Buffer signatures and rejects tampered/prefix/length/replay/duplicate', () => {
      const sig = signWebhookPayload(secret, nowSec, body);
      expect(verifyWebhookSignature(body, sig, nowSec, secret, 300, nowSec)).toBe(true);
      expect(verifyWebhookSignature(Buffer.from(body, 'utf8'), sig, String(nowSec), secret, 300, nowSec)).toBe(true);

      // 1-byte flip & whitespace change
      expect(verifyWebhookSignature(body.replace('Иван', 'Ивао'), sig, nowSec, secret, 300, nowSec)).toBe(false);
      expect(verifyWebhookSignature(body + ' ', sig, nowSec, secret, 300, nowSec)).toBe(false);

      // Invalid prefix / uppercase / missing prefix
      expect(verifyWebhookSignature(body, sig.replace('sha256=', 'sha1='), nowSec, secret, 300, nowSec)).toBe(false);
      expect(verifyWebhookSignature(body, sig.replace('sha256=', ''), nowSec, secret, 300, nowSec)).toBe(false);
      expect(verifyWebhookSignature(body, sig.toUpperCase(), nowSec, secret, 300, nowSec)).toBe(false);

      // Wrong lengths must NOT throw timingSafeEqual RangeError
      expect(() => verifyWebhookSignature(body, 'sha256=deadbeef', nowSec, secret, 300, nowSec)).not.toThrow();
      expect(verifyWebhookSignature(body, 'sha256=deadbeef', nowSec, secret, 300, nowSec)).toBe(false);
      expect(verifyWebhookSignature(body, sig + '00', nowSec, secret, 300, nowSec)).toBe(false);

      // Duplicate comma-joined header
      expect(verifyWebhookSignature(body, `${sig}, ${sig}`, nowSec, secret, 300, nowSec)).toBe(false);

      // Missing headers/secret
      expect(verifyWebhookSignature(body, undefined, nowSec, secret, 300, nowSec)).toBe(false);
      expect(verifyWebhookSignature(body, sig, undefined, secret, 300, nowSec)).toBe(false);
      expect(verifyWebhookSignature(body, sig, nowSec, '', 300, nowSec)).toBe(false);

      // Expired / future replay window
      expect(verifyWebhookSignature(body, sig, nowSec, secret, 300, nowSec + 301)).toBe(false);
      expect(verifyWebhookSignature(body, sig, nowSec, secret, 300, nowSec - 301)).toBe(false);
      expect(verifyWebhookSignature(body, sig, nowSec, secret, 60, nowSec + 61)).toBe(false);

      // Invalid timestamps
      for (const badTs of ['abc', '-100', '1766789012.5', '', '0', null, undefined]) {
        expect(verifyWebhookSignature(body, sig, badTs as string, secret, 300, nowSec)).toBe(false);
      }
    });

    it('[SECURITY] rejects NaN maxSkewSec instead of bypassing replay window', () => {
      const sig = signWebhookPayload(secret, nowSec - 999_999, body);
      expect(verifyWebhookSignature(body, sig, nowSec - 999_999, secret, Number.NaN, nowSec)).toBe(false);
    });
  });
});
