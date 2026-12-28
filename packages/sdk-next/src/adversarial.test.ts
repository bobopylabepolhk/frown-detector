import { describe, it, expect, vi } from 'vitest';
import { withFrownDetector, checkFrownAction } from './server.js';

const SECRET_TEST = 'fd_sec_test_' + 'a'.repeat(48);

function makeDecision(overrides: Record<string, unknown> = {}) {
  return {
    decisionId: 'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8YZ',
    deviceId: 'fd_did_4kLm9pQr2sTuVwXyZaBcDe',
    clusterId: 'fd_cls_9f4e2a7c1b8d3056',
    verdict: 'allow',
    riskScore: 10,
    confidence: 0.95,
    reasonCodes: [],
    coverageGaps: [],
    allowPixel: true,
    ...overrides,
  };
}

function mockFetchReturning(decision: Record<string, unknown>) {
  return vi.fn().mockResolvedValue(
    new Response(JSON.stringify(decision), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    })
  ) as unknown as typeof fetch;
}

describe('sdk-next adversarial suite', () => {
  it('returns zero-oracle HTTP 200 on shadowban and tarpit and does NOT invoke handler', async () => {
    for (const verdict of ['shadowban', 'tarpit'] as const) {
      const handler = vi.fn().mockResolvedValue(Response.json({ ok: true, id: 123 }));
      const wrapped = withFrownDetector(handler, {
        secretKey: SECRET_TEST,
        fetchImpl: mockFetchReturning(
          makeDecision({
            verdict,
            allowPixel: false,
            riskScore: 95,
            clientDirectives: {
              shadowbanMessage: 'Спасибо! Заявка принята.',
              tarpitDelayMs: 4000,
              tarpitPowBits: 18,
            },
          })
        ),
      });

      const res = await wrapped(new Request('https://client.ru/api/leads', { method: 'POST' }));
      expect(res.status).toBe(200);
      expect(handler).not.toHaveBeenCalled();

      const body = (await res.json()) as Record<string, unknown>;
      expect(body.ok).toBe(true);
      expect(body.allowPixel).toBe(false);
      expect(body.message).toBe('Спасибо! Заявка принята.');
    }
  });

  it('[SECURITY] zero-oracle response must NOT leak tarpitDelayMs / tarpitPowBits to bots', async () => {
    const handler = vi.fn().mockResolvedValue(Response.json({ ok: true }));
    const wrapped = withFrownDetector(handler, {
      secretKey: SECRET_TEST,
      fetchImpl: mockFetchReturning(
        makeDecision({
          verdict: 'tarpit',
          allowPixel: false,
          riskScore: 98,
          clientDirectives: {
            shadowbanMessage: 'Спасибо!',
            tarpitDelayMs: 5000,
            tarpitPowBits: 20,
          },
        })
      ),
    });

    const res = await wrapped(new Request('https://client.ru/api/leads', { method: 'POST' }));
    const raw = await res.text();
    // Exposing tarpitDelayMs/tarpitPowBits allows bots to immediately detect tarpit/shadowban!
    expect(raw).not.toContain('tarpitDelayMs');
    expect(raw).not.toContain('tarpitPowBits');
  });

  it('returns HTTP 202 with challenge payload on challenge verdict and does NOT invoke handler', async () => {
    const handler = vi.fn();
    const challenge = {
      pendingToken: 'pend_abc123',
      provider: 'smartcaptcha',
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
      uiPayload: { sitekey: 'ysc1_test' },
    };
    const wrapped = withFrownDetector(handler, {
      secretKey: SECRET_TEST,
      fetchImpl: mockFetchReturning(
        makeDecision({ verdict: 'challenge', allowPixel: false, riskScore: 65, challenge })
      ),
    });

    const res = await wrapped(new Request('https://client.ru/api/leads', { method: 'POST' }));
    expect(res.status).toBe(202);
    expect(handler).not.toHaveBeenCalled();
    const body = (await res.json()) as Record<string, unknown>;
    expect(body).toEqual({
      ok: false,
      status: 'challenge_required',
      challenge,
    });
  });

  it('invokes handler on allow, quarantine_crm, and when autoHandleVerdicts is false', async () => {
    const handler = vi.fn((_req, ctx) => Response.json({ verdict: ctx.frown.verdict }));

    for (const verdict of ['allow', 'quarantine_crm'] as const) {
      const wrapped = withFrownDetector(handler, {
        secretKey: SECRET_TEST,
        fetchImpl: mockFetchReturning(makeDecision({ verdict, allowPixel: verdict === 'allow' })),
      });
      const res = await wrapped(new Request('https://client.ru/api/leads', { method: 'POST' }));
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ verdict });
    }

    const manual = withFrownDetector(handler, {
      secretKey: SECRET_TEST,
      autoHandleVerdicts: false,
      fetchImpl: mockFetchReturning(makeDecision({ verdict: 'shadowban', allowPixel: false })),
    });
    const res = await manual(new Request('https://client.ru/api/leads', { method: 'POST' }));
    expect(await res.json()).toEqual({ verdict: 'shadowban' });
    expect(handler).toHaveBeenCalledTimes(3);
  });

  it('propagates handler, extractOptions, and onIntercept errors cleanly', async () => {
    const failingHandler = withFrownDetector(
      async () => {
        throw new Error('CRM_BOOM');
      },
      { secretKey: SECRET_TEST, fetchImpl: mockFetchReturning(makeDecision()) }
    );
    await expect(
      failingHandler(new Request('https://client.ru/api/leads', { method: 'POST' }))
    ).rejects.toThrow('CRM_BOOM');

    const failingExtract = withFrownDetector(
      () => Response.json({ ok: true }),
      {
        secretKey: SECRET_TEST,
        extractOptions: () => {
          throw new Error('BAD_BODY');
        },
        fetchImpl: mockFetchReturning(makeDecision()),
      }
    );
    await expect(
      failingExtract(new Request('https://client.ru/api/leads', { method: 'POST' }))
    ).rejects.toThrow('BAD_BODY');

    const failingIntercept = withFrownDetector(
      () => Response.json({ ok: true }),
      {
        secretKey: SECRET_TEST,
        onIntercept: () => {
          throw new Error('INTERCEPT_BOOM');
        },
        fetchImpl: mockFetchReturning(makeDecision({ verdict: 'shadowban', allowPixel: false })),
      }
    );
    await expect(
      failingIntercept(new Request('https://client.ru/api/leads', { method: 'POST' }))
    ).rejects.toThrow('INTERCEPT_BOOM');
  });

  it('checkFrownAction forwards explicit headers and degrades safely without next/headers', async () => {
    let capturedHeaders: Record<string, string> = {};
    const decision = await checkFrownAction({
      secretKey: SECRET_TEST,
      headers: { 'x-fd-did': 'fd_did_4kLm9pQr2sTuVwXyZaBcDe', 'x-fd-token': 'tok_123' },
      fetchImpl: vi.fn(async (_u: unknown, init?: RequestInit) => {
        capturedHeaders = init?.headers as Record<string, string>;
        return new Response(JSON.stringify(makeDecision()), { status: 200 });
      }) as unknown as typeof fetch,
    });
    expect(decision.verdict).toBe('allow');
    expect(capturedHeaders['X-FD-DID']).toBe('fd_did_4kLm9pQr2sTuVwXyZaBcDe');
    expect(capturedHeaders['X-FD-Token']).toBe('tok_123');
  });
});
