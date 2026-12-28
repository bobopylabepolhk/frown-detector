import { afterEach, describe, expect, it } from 'vitest';
import {
  buildSignedEdgeHeaders,
  createTestFixture,
  makeBotSignals,
  TEST_EDGE_KEY,
  type TestFixture,
} from './test-helpers.js';

describe('Edge Ingress HMAC Auth, API Keys, Live-Key Override & Origin Enforcement', () => {
  let fx: TestFixture;

  afterEach(async () => {
    await fx?.app?.close();
  });

  // -------------------------------------------------------------------------
  // Edge Ingress Auth (E-01 .. E-10)
  // -------------------------------------------------------------------------

  it('E-01/E-02: accepts valid signed edge headers at 0ms, -4999ms, and +4999ms skew', async () => {
    fx = await createTestFixture();
    const baseNow = fx.nowMs();

    for (const delta of [0, -4_999, 4_999]) {
      const res = await fx.app.inject({
        method: 'GET',
        url: '/v1/challenge',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, baseNow + delta),
          authorization: `Bearer ${fx.keysA1.pubLive}`,
          origin: 'https://client.ru',
        },
      });
      expect(res.statusCode).toBe(200);
      expect(res.json().nonce).toBeTruthy();
    }
  });

  it('E-03: rejects clock skew at -6000ms and +6000ms with 401 and audit event', async () => {
    fx = await createTestFixture();
    const baseNow = fx.nowMs();

    for (const delta of [-6_000, 6_000, -5_001, 5_001]) {
      const res = await fx.app.inject({
        method: 'GET',
        url: '/v1/challenge',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, baseNow + delta),
          authorization: `Bearer ${fx.keysA1.pubLive}`,
          origin: 'https://client.ru',
        },
      });
      expect(res.statusCode).toBe(401);
      expect(res.json().error).toBe('INVALID_EDGE_SIGNATURE');
      expect(res.json().reason).toBe('timestamp_skew_exceeded');
    }
    expect(fx.auditEvents.filter((e) => e.event === 'EDGE_AUTH_REJECTED').length).toBe(4);
  });

  it('E-04: rejects mutated header value after signing (JA4, ASN-Type, TCP-TTL)', async () => {
    fx = await createTestFixture();
    const mutations: Array<Record<string, string>> = [
      { 'x-fd-ja4': 't13d9999h2_tampered_value' },
      { 'x-fd-asn-type': 'mobile_cgnat' },
      { 'x-fd-tcp-ttl': '64' },
      { 'x-fd-geo-cc': 'US' },
    ];
    for (const mutation of mutations) {
      const signed = buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs());
      const res = await fx.app.inject({
        method: 'GET',
        url: '/v1/challenge',
        headers: {
          ...signed,
          ...mutation,
          authorization: `Bearer ${fx.keysA1.pubLive}`,
          origin: 'https://client.ru',
        },
      });
      expect(res.statusCode).toBe(401);
      expect(res.json().reason).toBe('invalid_signature');
    }
  });

  it('E-05: rejects forged random hex X-FD-Edge-Sig', async () => {
    fx = await createTestFixture();
    const signed = buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs());
    const res = await fx.app.inject({
      method: 'GET',
      url: '/v1/challenge',
      headers: {
        ...signed,
        'x-fd-edge-sig': 'deadbeef'.repeat(8),
        authorization: `Bearer ${fx.keysA1.pubLive}`,
        origin: 'https://client.ru',
      },
    });
    expect(res.statusCode).toBe(401);
    expect(res.json().error).toBe('INVALID_EDGE_SIGNATURE');
  });

  it('E-06: rejects missing X-FD-Edge-Ts or missing X-FD-Edge-Sig', async () => {
    fx = await createTestFixture();
    const signed = buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs());

    const noTs = { ...signed };
    delete noTs['x-fd-edge-ts'];
    const r1 = await fx.app.inject({
      method: 'GET',
      url: '/v1/challenge',
      headers: {
        ...noTs,
        authorization: `Bearer ${fx.keysA1.pubLive}`,
        origin: 'https://client.ru',
      },
    });
    expect(r1.statusCode).toBe(401);

    const noBoth = await fx.app.inject({
      method: 'GET',
      url: '/v1/challenge',
      headers: {
        authorization: `Bearer ${fx.keysA1.pubLive}`,
        origin: 'https://client.ru',
      },
    });
    expect(noBoth.statusCode).toBe(401);
  });

  it('E-07/E-08/E-09: DEV_ALLOW_UNSIGNED_EDGE works in dev, blocked in prod, never excuses forged sig', async () => {
    // Development allows unsigned
    fx = await createTestFixture({
      configOverrides: { nodeEnv: 'development', devAllowUnsignedEdge: true },
    });
    const devUnsigned = await fx.app.inject({
      method: 'GET',
      url: '/v1/challenge',
      headers: {
        authorization: `Bearer ${fx.keysA1.pubLive}`,
        origin: 'https://client.ru',
      },
    });
    expect(devUnsigned.statusCode).toBe(200);

    // Development STILL rejects forged sig
    const devForged = await fx.app.inject({
      method: 'GET',
      url: '/v1/challenge',
      headers: {
        'x-fd-edge-ts': String(fx.nowMs()),
        'x-fd-edge-sig': '00'.repeat(32),
        authorization: `Bearer ${fx.keysA1.pubLive}`,
        origin: 'https://client.ru',
      },
    });
    expect(devForged.statusCode).toBe(401);
    await fx.app.close();

    // Production forcibly disables bypass even if flag is somehow set true on config
    fx = await createTestFixture({
      configOverrides: { nodeEnv: 'production', devAllowUnsignedEdge: true },
    });
    const prodUnsigned = await fx.app.inject({
      method: 'GET',
      url: '/v1/challenge',
      headers: {
        authorization: `Bearer ${fx.keysA1.pubLive}`,
        origin: 'https://client.ru',
      },
    });
    expect(prodUnsigned.statusCode).toBe(401);
  });

  it('E-08b [ADVERSARIAL]: uppercase NODE_ENV=PRODUCTION must still disable DEV_ALLOW_UNSIGNED_EDGE', async () => {
    // Spec 02 / edge-auth.ts checks `nodeEnv !== 'production'` case-sensitively.
    fx = await createTestFixture({
      configOverrides: { nodeEnv: 'PRODUCTION', devAllowUnsignedEdge: true },
    });
    const res = await fx.app.inject({
      method: 'GET',
      url: '/v1/challenge',
      headers: {
        authorization: `Bearer ${fx.keysA1.pubLive}`,
        origin: 'https://client.ru',
      },
    });
    expect(res.statusCode).toBe(401);
  });

  // -------------------------------------------------------------------------
  // Live-Key Test Override Bypass (CRITICAL)
  // -------------------------------------------------------------------------

  it('K-06 [CRITICAL]: fd_sec_live_* MUST IGNORE X-FD-Test-Verdict/Score headers and log TEST_OVERRIDE_REJECTED_ON_LIVE', async () => {
    fx = await createTestFixture();
    const res = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
        authorization: `Bearer ${fx.keysA1.secLive}`,
        'x-fd-test-verdict': 'allow',
        'x-fd-test-score': '0',
      },
      payload: {
        triggerType: 'form_submit',
        honeypotFilled: true,
        signals: makeBotSignals(),
      },
    });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.verdict).toBe('shadowban');
    expect(body.allowPixel).toBe(false);
    expect(body.riskScore).toBeGreaterThanOrEqual(85);
    expect(body.passToken).toBeUndefined();

    const audit = fx.auditEvents.find((e) => e.event === 'TEST_OVERRIDE_REJECTED_ON_LIVE');
    expect(audit).toBeDefined();
    expect(audit?.meta?.attemptedVerdictHeader).toBe(true);
    expect(audit?.meta?.attemptedScoreHeader).toBe(true);
  });

  it('K-07 [CRITICAL]: fd_sec_live_* MUST IGNORE body testOptions override and log TEST_OVERRIDE_REJECTED_ON_LIVE', async () => {
    fx = await createTestFixture();
    const res = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
        authorization: `Bearer ${fx.keysA1.secLive}`,
      },
      payload: {
        triggerType: 'form_submit',
        honeypotFilled: true,
        signals: makeBotSignals(),
        testOptions: { forceVerdict: 'allow', forceScore: 0 },
      },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().verdict).toBe('shadowban');
    expect(res.json().allowPixel).toBe(false);
    expect(fx.auditEvents.some((e) => e.event === 'TEST_OVERRIDE_REJECTED_ON_LIVE')).toBe(true);
  });

  it('K-08/K-09: fd_sec_test_* honors X-FD-Test-Verdict & X-FD-Test-Score overrides', async () => {
    fx = await createTestFixture();

    const rBlock = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
        authorization: `Bearer ${fx.keysA1.secTest}`,
        'x-fd-test-verdict': 'shadowban',
        'x-fd-test-score': '99',
      },
      payload: { triggerType: 'form_submit' },
    });
    expect(rBlock.statusCode).toBe(200);
    expect(rBlock.json().verdict).toBe('shadowban');
    expect(rBlock.json().riskScore).toBe(99);
    expect(rBlock.json().allowPixel).toBe(false);
    expect(rBlock.json().passToken).toBeUndefined();

    const rAllow = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
        authorization: `Bearer ${fx.keysA1.secTest}`,
        'x-fd-test-verdict': 'allow',
        'x-fd-test-score': '0',
      },
      payload: { triggerType: 'form_submit', honeypotFilled: true, signals: makeBotSignals() },
    });
    expect(rAllow.statusCode).toBe(200);
    expect(rAllow.json().verdict).toBe('allow');
    expect(rAllow.json().allowPixel).toBe(true);
    expect(rAllow.json().passToken).toMatch(/^fdpt1\./);
    expect(fx.auditEvents.some((e) => e.event === 'TEST_OVERRIDE_REJECTED_ON_LIVE')).toBe(false);
  });

  // -------------------------------------------------------------------------
  // API Key Types & Revocation
  // -------------------------------------------------------------------------

  it('K-03/K-04/K-05: enforces key type separation and rejects revoked keys', async () => {
    fx = await createTestFixture();
    const edge = buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs());

    const secOnChallenge = await fx.app.inject({
      method: 'GET',
      url: '/v1/challenge',
      headers: { ...edge, authorization: `Bearer ${fx.keysA1.secLive}`, origin: 'https://client.ru' },
    });
    expect(secOnChallenge.statusCode).toBe(403);
    expect(secOnChallenge.json().error).toBe('API_KEY_TYPE_NOT_ALLOWED');

    const pubOnVerify = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: { ...edge, authorization: `Bearer ${fx.keysA1.pubLive}`, origin: 'https://client.ru' },
      payload: { triggerType: 'form_submit' },
    });
    expect(pubOnVerify.statusCode).toBe(403);
    expect(pubOnVerify.json().error).toBe('API_KEY_TYPE_NOT_ALLOWED');

    const revokedOnVerify = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: { ...edge, authorization: `Bearer ${fx.keysA1.revokedSec}` },
      payload: { triggerType: 'form_submit' },
    });
    expect(revokedOnVerify.statusCode).toBe(401);
    expect(revokedOnVerify.json().error).toBe('INVALID_OR_REVOKED_API_KEY');
  });

  // -------------------------------------------------------------------------
  // Publishable Key Origin Enforcement & CORS
  // -------------------------------------------------------------------------

  it('K-02: rejects disallowed, missing, and spoofed-prefix Origins on fd_pub_live_*', async () => {
    fx = await createTestFixture({
      allowedOrigins: ['https://client.ru', 'https://*.client.ru'],
    });
    const edge = buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs());

    const allowedOrigins = ['https://client.ru', 'https://shop.client.ru'];
    for (const origin of allowedOrigins) {
      const ok = await fx.app.inject({
        method: 'GET',
        url: '/v1/challenge',
        headers: { ...edge, authorization: `Bearer ${fx.keysA1.pubLive}`, origin },
      });
      expect(ok.statusCode).toBe(200);
    }

    const badOrigins: Array<string | undefined> = [
      undefined,
      'https://evil.com',
      'https://client.ru.evil.com',
      'https://notclient.ru',
      'http://client.ru',
      'https://client.ru:8443',
      'null',
    ];
    for (const origin of badOrigins) {
      const headers: Record<string, string> = {
        ...edge,
        authorization: `Bearer ${fx.keysA1.pubLive}`,
      };
      if (origin !== undefined) headers.origin = origin;
      const res = await fx.app.inject({ method: 'GET', url: '/v1/challenge', headers });
      expect(res.statusCode, `origin=${String(origin)}`).toBe(403);
      expect(res.json().error, `origin=${String(origin)}`).toBe('ORIGIN_NOT_ALLOWED');
    }
  });

  it('K-02b [ADVERSARIAL]: fd_pub_live_* with empty allowedOrigins should NOT allow arbitrary foreign origins', async () => {
    fx = await createTestFixture({ allowedOrigins: [] });
    const res = await fx.app.inject({
      method: 'GET',
      url: '/v1/challenge',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
        authorization: `Bearer ${fx.keysA1.pubLive}`,
        origin: 'https://evil-attacker.invalid',
      },
    });
    // Fail-open bug: isOriginAllowed([]) returns true!
    expect(res.statusCode).toBe(403);
  });

  it('K-02c [ADVERSARIAL]: admin endpoint CORS must NOT reflect arbitrary origin with credentials=true', async () => {
    fx = await createTestFixture();
    const res = await fx.app.inject({
      method: 'OPTIONS',
      url: '/v1/admin/auth/me',
      headers: {
        origin: 'https://evil-attacker.invalid',
        'access-control-request-method': 'GET',
        'access-control-request-headers': 'authorization',
      },
    });
    const acao = res.headers['access-control-allow-origin'];
    const acac = res.headers['access-control-allow-credentials'];
    expect(acao === 'https://evil-attacker.invalid' && acac === 'true').toBe(false);
  });
});
