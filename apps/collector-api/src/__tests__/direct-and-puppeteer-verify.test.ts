import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  generateDeviceId,
  hmacSha256Hex,
  sha256Hex,
  signSessionToken,
} from '@frown-detector/shared-types/crypto';
import { createDetectionEngine, solvePow } from '@frown-detector/detection-engine';
import {
  buildSignedEdgeHeaders,
  createTestFixture,
  TEST_EDGE_KEY,
  TEST_GLOBAL_PEPPER,
  TEST_SESSION_SECRET,
  TEST_TENANT_PEPPER,
  type TestFixture,
} from './test-helpers.js';

function encodeBase64UrlJson(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}

async function runCollectFlow(
  fx: TestFixture,
  opts: {
    edgeOverrides?: Record<string, string | number>;
    userAgent?: string;
    signals?: Record<string, unknown>;
    clusterFeatures?: Record<string, unknown>;
    deviceId?: string;
  } = {}
) {
  const ua =
    opts.userAgent ??
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
  const edgeHeaders = buildSignedEdgeHeaders(
    TEST_EDGE_KEY,
    opts.edgeOverrides ?? {},
    fx.nowMs()
  );

  const chRes = await fx.app.inject({
    method: 'GET',
    url: '/v1/challenge',
    headers: {
      ...edgeHeaders,
      authorization: `Bearer ${fx.keysA1.pubLive}`,
      origin: 'https://client.ru',
      'user-agent': ua,
    },
  });
  expect(chRes.statusCode).toBe(200);
  const ch = chRes.json();

  const solved = solvePow({
    projectId: fx.projectA1.id,
    nonce: ch.nonce,
    ja4Hash: ch.ja4Hash,
    uaHash: ch.uaHash,
    exp: ch.exp,
    difficultyBits: ch.difficulty,
  });
  expect(solved).not.toBeNull();

  const colRes = await fx.app.inject({
    method: 'POST',
    url: '/v1/collect',
    headers: {
      ...edgeHeaders,
      authorization: `Bearer ${fx.keysA1.pubLive}`,
      origin: 'https://client.ru',
      'user-agent': ua,
    },
    payload: {
      nonce: ch.nonce,
      powSolution: solved!.solution,
      exp: ch.exp,
      deviceId: opts.deviceId,
      clusterFeatures: opts.clusterFeatures,
      signals: opts.signals,
    },
  });
  expect(colRes.statusCode).toBe(200);
  return { collect: colRes.json(), challenge: ch, userAgent: ua };
}

describe('/v1/verify Adversarial Suite: Direct/Puppeteer, Session Carry-Over, S2S Edge Isolation & X-FD-Event-Ctx', () => {
  let fx: TestFixture;

  afterEach(async () => {
    await fx?.app?.close();
  });

  // -------------------------------------------------------------------------
  // 1. Direct Puppeteer / curl with NO X-FD-Token (V-01, V-02, V-03)
  // -------------------------------------------------------------------------
  describe('1. Direct / Missing Token Attacks', () => {
    it('V-01: direct curl/Puppeteer with NO token under fail_closed scores 65 (no double-penalty), SCRIPT_STRIPPED_MISSING, script_blocked, allowPixel=false', async () => {
      fx = await createTestFixture({ failMode: 'fail_closed' });

      const res = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
          'user-agent': 'curl/8.5.0',
        },
        payload: { triggerType: 'form_submit' },
      });

      expect(res.statusCode).toBe(200);
      const body = res.json();
      expect(body.reasonCodes).toContain('SCRIPT_STRIPPED_MISSING');
      expect(body.reasonCodes).not.toContain('POW_INVALID_OR_MISSING');
      expect(body.coverageGaps).toContain('script_blocked');
      expect(body.riskScore).toBe(65);
      expect(body.allowPixel).toBe(false);
    });

    it('V-02: empty and whitespace-only tokens (body & header) under fail_closed are treated as missing token', async () => {
      fx = await createTestFixture({ failMode: 'fail_closed' });

      const cases = [
        { name: 'body.token=""', headers: {}, payload: { triggerType: 'form_submit', token: '' } },
        { name: 'body.token="   "', headers: {}, payload: { triggerType: 'form_submit', token: '   \t\n ' } },
        {
          name: 'x-fd-token="   "',
          headers: { 'x-fd-token': '   ' },
          payload: { triggerType: 'form_submit' },
        },
        {
          name: 'x-fd-token=""',
          headers: { 'x-fd-token': '' },
          payload: { triggerType: 'form_submit' },
        },
      ];

      for (const c of cases) {
        const res = await fx.app.inject({
          method: 'POST',
          url: '/v1/verify',
          headers: {
            ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
            authorization: `Bearer ${fx.keysA1.secLive}`,
            ...c.headers,
          },
          payload: c.payload,
        });
        expect(res.statusCode, c.name).toBe(200);
        const body = res.json();
        expect(body.reasonCodes, c.name).toContain('SCRIPT_STRIPPED_MISSING');
        expect(body.reasonCodes, c.name).not.toContain('POW_INVALID_OR_MISSING');
        expect(body.coverageGaps, c.name).toContain('script_blocked');
        expect(body.riskScore, c.name).toBe(65);
        expect(body.allowPixel, c.name).toBe(false);
      }
    });

    it('V-02b [ADVERSARIAL]: blank body.token="" MUST NOT shadow a valid/replayed X-FD-Token header', async () => {
      fx = await createTestFixture({ failMode: 'fail_open', initialNowMs: Date.now() });
      const { collect } = await runCollectFlow(fx);

      // Consume the token once legitimately
      const first = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
          'x-fd-token': collect.sessionToken,
        },
        payload: { triggerType: 'form_submit' },
      });
      expect(first.statusCode).toBe(200);

      // Attack: replay the same X-FD-Token header while sending blank body.token=""
      const attack = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
          'x-fd-token': collect.sessionToken,
        },
        payload: { triggerType: 'form_submit', token: '' },
      });
      expect(attack.statusCode).toBe(200);
      const body = attack.json();
      expect(body.reasonCodes).toContain('POW_TOKEN_REPLAY');
      expect(body.riskScore).toBeGreaterThanOrEqual(95);
      expect(body.allowPixel).toBe(false);
    });

    it('V-02c [ADVERSARIAL]: blank body.token="   " under fail_closed MUST NOT downgrade replayed X-FD-Token from 95 to 65', async () => {
      fx = await createTestFixture({ failMode: 'fail_closed', initialNowMs: Date.now() });
      const { collect } = await runCollectFlow(fx);

      await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
          'x-fd-token': collect.sessionToken,
        },
        payload: { triggerType: 'form_submit' },
      });

      const attack = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
          'x-fd-token': collect.sessionToken,
        },
        payload: { triggerType: 'form_submit', token: '   ' },
      });
      expect(attack.statusCode).toBe(200);
      expect(attack.json().reasonCodes).toContain('POW_TOKEN_REPLAY');
      expect(attack.json().riskScore).toBeGreaterThanOrEqual(95);
    });

    it('V-01b [ADVERSARIAL]: missing token + body.signals.pow.scriptStripped=false MUST NOT suppress SCRIPT_STRIPPED_MISSING on fail_closed', async () => {
      fx = await createTestFixture({ failMode: 'fail_closed' });

      const res = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
        },
        payload: {
          triggerType: 'form_submit',
          signals: {
            pow: { scriptStripped: false },
          },
        },
      });
      expect(res.statusCode).toBe(200);
      const body = res.json();
      expect(body.reasonCodes).toContain('SCRIPT_STRIPPED_MISSING');
      expect(body.coverageGaps).toContain('script_blocked');
      expect(body.riskScore).toBeGreaterThanOrEqual(65);
      expect(body.allowPixel).toBe(false);
    });

    it('V-01c [ADVERSARIAL]: missing token + body.signals.pow.required=true under fail_closed must NOT double-penalize with POW_INVALID_OR_MISSING', async () => {
      fx = await createTestFixture({ failMode: 'fail_closed' });

      const res = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
        },
        payload: {
          triggerType: 'form_submit',
          signals: { pow: { required: true } },
        },
      });
      expect(res.statusCode).toBe(200);
      expect(res.json().reasonCodes).not.toContain('POW_INVALID_OR_MISSING');
      expect(res.json().riskScore).toBe(65);
    });

    it('V-03: direct request with NO token under fail_open omits SCRIPT_STRIPPED_MISSING, sets script_blocked & lower confidence, yet still catches honeypot/velocity/GTG', async () => {
      fx = await createTestFixture({ failMode: 'fail_open', globalThreatOptIn: true });

      // 1. Clean missing-token request under fail_open
      const clean = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
        },
        payload: { triggerType: 'form_submit' },
      });
      expect(clean.statusCode).toBe(200);
      const cleanBody = clean.json();
      expect(cleanBody.reasonCodes).not.toContain('SCRIPT_STRIPPED_MISSING');
      expect(cleanBody.coverageGaps).toContain('script_blocked');
      expect(cleanBody.confidence).toBeLessThan(1.0);
      expect(cleanBody.confidence).toBeCloseTo(0.4, 2); // ingress_ja4_missing (0.25) + script_blocked (0.35)
      expect(cleanBody.verdict).toBe('allow');
      expect(cleanBody.allowPixel).toBe(true);

      // 2. Honeypot filled under fail_open with no token
      const hp = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
        },
        payload: { triggerType: 'form_submit', honeypotFilled: true },
      });
      expect(hp.statusCode).toBe(200);
      expect(hp.json().reasonCodes).toContain('DEC_HONEYPOT_FILLED');
      expect(hp.json().reasonCodes).not.toContain('SCRIPT_STRIPPED_MISSING');
      expect(hp.json().coverageGaps).toContain('script_blocked');
      expect(hp.json().riskScore).toBeGreaterThanOrEqual(85);
      expect(hp.json().allowPixel).toBe(false);

      // 3. Velocity burst under fail_open with no token (same phone)
      const phone = '+79991112233';
      let lastVel;
      for (let i = 0; i < 6; i++) {
        const vr = await fx.app.inject({
          method: 'POST',
          url: '/v1/verify',
          headers: {
            ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
            authorization: `Bearer ${fx.keysA1.secLive}`,
          },
          payload: {
            triggerType: 'form_submit',
            transientPii: { phone },
          },
        });
        expect(vr.statusCode).toBe(200);
        lastVel = vr.json();
      }
      expect(lastVel.reasonCodes).toContain('VEL_PHONE_DUPLICATE');
      expect(lastVel.coverageGaps).toContain('script_blocked');

      // 4. GTG reputation under fail_open with no token
      const rawClusterId = createDetectionEngine().computeClusterId({}, TEST_TENANT_PEPPER);
      const globalClusterHmac = hmacSha256Hex(TEST_GLOBAL_PEPPER, `cls:${rawClusterId}`);
      await fx.hotState.updateGlobalClusterReputation(globalClusterHmac, 90, 'other-tenant-1');
      await fx.hotState.updateGlobalClusterReputation(globalClusterHmac, 0, 'other-tenant-2');
      const gtg = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
        },
        payload: { triggerType: 'form_submit' },
      });
      expect(gtg.statusCode).toBe(200);
      expect(gtg.json().reasonCodes).toContain('GTG_CLUSTER_REPUTATION');
      expect(gtg.json().coverageGaps).toContain('script_blocked');
    });

    it('V-03b [BUG]: fail_open missing-token with explicit body.signals.pow.required=true must NOT trigger POW_INVALID_OR_MISSING (+60)', async () => {
      fx = await createTestFixture({ failMode: 'fail_open' });
      const res = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
        },
        payload: {
          triggerType: 'form_submit',
          signals: { pow: { required: true } },
        },
      });
      expect(res.statusCode).toBe(200);
      expect(res.json().reasonCodes).not.toContain('POW_INVALID_OR_MISSING');
      expect(res.json().coverageGaps).toContain('script_blocked');
      expect(res.json().riskScore).toBe(0);
    });

    it('V-04: tampered, expired, and wrong-project non-empty tokens trigger POW_INVALID_OR_MISSING; replayed triggers POW_TOKEN_REPLAY (95)', async () => {
      fx = await createTestFixture({ failMode: 'fail_closed', initialNowMs: Date.now() });
      const { collect } = await runCollectFlow(fx);
      const nowSec = Math.floor(fx.nowMs() / 1000);

      const tampered = `${collect.sessionToken.slice(0, -4)}XXXX`;
      const expired = signSessionToken(TEST_SESSION_SECRET, {
        sessionId: 'fds_expired_1234567890',
        projectId: fx.projectA1.id,
        deviceId: generateDeviceId(),
        clusterId: 'fd_cls_1234567890abcdef',
        riskScore: 0,
        iat: nowSec - 1200,
        exp: nowSec - 60,
      });
      const wrongProject = signSessionToken(TEST_SESSION_SECRET, {
        sessionId: 'fds_wrong_proj_1234567890',
        projectId: 'project-other-999',
        deviceId: generateDeviceId(),
        clusterId: 'fd_cls_1234567890abcdef',
        riskScore: 0,
        iat: nowSec,
        exp: nowSec + 600,
      });

      for (const [label, tok] of [
        ['tampered', tampered],
        ['expired', expired],
        ['wrongProject', wrongProject],
      ] as const) {
        const res = await fx.app.inject({
          method: 'POST',
          url: '/v1/verify',
          headers: {
            ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
            authorization: `Bearer ${fx.keysA1.secLive}`,
            'x-fd-token': tok,
          },
          payload: { triggerType: 'form_submit' },
        });
        expect(res.statusCode, label).toBe(200);
        expect(res.json().reasonCodes, label).toContain('POW_INVALID_OR_MISSING');
        expect(res.json().riskScore, label).toBe(60);
      }

      // First legitimate use of collect token succeeds
      const ok = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
          'x-fd-token': collect.sessionToken,
        },
        payload: { triggerType: 'form_submit' },
      });
      expect(ok.statusCode).toBe(200);

      // Replay with explicit spoofed signals.pow.replayed=false MUST still trigger POW_TOKEN_REPLAY >= 95
      const replay = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
          'x-fd-token': collect.sessionToken,
        },
        payload: {
          triggerType: 'form_submit',
          signals: { pow: { replayed: false } },
        },
      });
      expect(replay.statusCode).toBe(200);
      expect(replay.json().reasonCodes).toContain('POW_TOKEN_REPLAY');
      expect(replay.json().riskScore).toBeGreaterThanOrEqual(95);
      expect(replay.json().allowPixel).toBe(false);
    });
  });

  // -------------------------------------------------------------------------
  // 2. Page-Loaded Puppeteer Carry-Over, Redis Eviction & Double-Counting
  // -------------------------------------------------------------------------
  describe('2. Page-Loaded Puppeteer Flow, Redis Eviction & Carry-Over Edge Cases', () => {
    it('V-05: full Puppeteer /v1/challenge -> /v1/collect -> /v1/verify carries over riskScore, reasonCodes, coverageGaps, visitor telemetry, and blocks', async () => {
      fx = await createTestFixture({
        failMode: 'fail_closed',
        useTildaBlueprint: true,
        initialNowMs: Date.now(),
      });

      const { collect } = await runCollectFlow(fx, {
        edgeOverrides: {
          ja4: 't13d0303h1_abcdef123456_654321fedcba',
          asnType: 'datacenter',
          geoRegion: 'RU-SPE',
          tcpRttUs: 8500,
          tlsRttUs: 19500,
        },
        signals: {
          browser: {
            cdpRuntimeLeak: true,
            cdpLeakConfirmCount: 2,
            webdriver: true,
            webglRenderer: 'Google SwiftShader',
            workerUnavailable: true,
          },
        },
      });

      expect(collect.reasonCodes).toContain('BRW_CDP_RUNTIME_LEAK');
      expect(collect.reasonCodes).toContain('BRW_WEBDRIVER_ARTIFACTS');
      expect(collect.reasonCodes).toContain('BRW_WEBGL_SWIFTSHADER');
      expect(collect.reasonCodes).toContain('NET_JA4_UA_MISMATCH');
      expect(collect.coverageGaps).toContain('worker_unavailable');
      expect(collect.riskScore).toBeGreaterThanOrEqual(70);

      // Verify from clean S2S backend hop
      const verRes = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(
            TEST_EDGE_KEY,
            {
              ja4: 't13d1516h2_cleanbackend_000000000000',
              asnType: 'residential',
              geoRegion: 'DE-HE',
              tcpRttUs: 1200,
              tlsRttUs: 2400,
            },
            fx.nowMs()
          ),
          authorization: `Bearer ${fx.keysA1.secLive}`,
          'x-fd-token': collect.sessionToken,
        },
        payload: { triggerType: 'form_submit' },
      });

      expect(verRes.statusCode).toBe(200);
      const dec = verRes.json();
      expect(dec.riskScore).toBeGreaterThanOrEqual(70);
      expect(dec.reasonCodes).toContain('BRW_CDP_RUNTIME_LEAK');
      expect(dec.reasonCodes).toContain('BRW_WEBDRIVER_ARTIFACTS');
      expect(dec.reasonCodes).toContain('BRW_WEBGL_SWIFTSHADER');
      expect(dec.reasonCodes).toContain('NET_JA4_UA_MISMATCH');
      expect(dec.coverageGaps).toContain('worker_unavailable');
      expect(dec.allowPixel).toBe(false);
      expect(['shadowban', 'tarpit']).toContain(dec.verdict);

      const stored = await fx.telemetry.getDecisionById(dec.decisionId, fx.tenantA1.id);
      expect(stored).not.toBeNull();
      expect(stored!.ja4Family).toBe('t13d0303h1');
      expect(stored!.tcpRttUs).toBe(8500);
      expect(stored!.tlsRttUs).toBe(19500);
      expect(stored!.asnType).toBe('datacenter');
      expect(stored!.geoRegion).toBe('RU-SPE');
    });

    it('V-05b [BUG]: live-key test override header MUST be ignored even on carried-over Puppeteer session', async () => {
      fx = await createTestFixture({
        failMode: 'fail_closed',
        useTildaBlueprint: true,
        initialNowMs: Date.now(),
      });
      const { collect } = await runCollectFlow(fx, {
        signals: { browser: { cdpRuntimeLeak: true, cdpLeakConfirmCount: 2 } },
      });

      const res = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
          'x-fd-token': collect.sessionToken,
          'x-fd-test-verdict': 'allow',
          'x-fd-test-score': '0',
        },
        payload: { triggerType: 'form_submit' },
      });
      expect(res.statusCode).toBe(200);
      expect(res.json().riskScore).toBeGreaterThanOrEqual(70);
      expect(res.json().allowPixel).toBe(false);
      expect(fx.auditEvents.some((e) => e.event === 'TEST_OVERRIDE_REJECTED_ON_LIVE')).toBe(true);
    });

    it('V-05c [BUG]: /v1/collect verifyPow omits nowSec and checks real wall-clock Date.now() instead of injected deps.now', async () => {
      fx = await createTestFixture({
        failMode: 'fail_closed',
        initialNowMs: Date.parse('2026-01-01T00:00:00.000Z'),
      });
      const { collect } = await runCollectFlow(fx);
      expect(collect.powValid).toBe(true);
      expect(collect.reasonCodes).not.toContain('POW_INVALID_OR_MISSING');
    });

    it('V-06: Redis session eviction fallback uses signed verifiedToken.riskScore and still blocks Puppeteer', async () => {
      fx = await createTestFixture({
        failMode: 'fail_closed',
        useTildaBlueprint: true,
        initialNowMs: Date.now(),
      });
      const { collect } = await runCollectFlow(fx, {
        signals: { browser: { cdpRuntimeLeak: true, cdpLeakConfirmCount: 2, webdriver: true } },
      });
      expect(collect.riskScore).toBeGreaterThanOrEqual(70);

      // Evict Redis session snapshot (simulate TTL expiry or Redis flush)
      const origGetSession = fx.hotState.getSession.bind(fx.hotState);
      fx.hotState.getSession = async () => null;

      try {
        const res = await fx.app.inject({
          method: 'POST',
          url: '/v1/verify',
          headers: {
            ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
            authorization: `Bearer ${fx.keysA1.secLive}`,
            'x-fd-token': collect.sessionToken,
          },
          payload: { triggerType: 'form_submit' },
        });
        expect(res.statusCode).toBe(200);
        const dec = res.json();
        expect(dec.riskScore).toBeGreaterThanOrEqual(70);
        expect(dec.allowPixel).toBe(false);
        expect(['shadowban', 'tarpit']).toContain(dec.verdict);
      } finally {
        fx.hotState.getSession = origGetSession;
      }
    });

    it('V-06b: tampered sessionToken alongside valid Redis sessionSnapshot must NOT trust sessionSnapshot', async () => {
      fx = await createTestFixture({ failMode: 'fail_closed', initialNowMs: Date.now() });
      const { collect } = await runCollectFlow(fx, {
        signals: { browser: { cdpRuntimeLeak: true, cdpLeakConfirmCount: 2 } },
      });
      // Confirm snapshot exists in Redis
      expect(await fx.hotState.getSession(collect.sessionId)).not.toBeNull();

      const tampered = `${collect.sessionToken.slice(0, -3)}ZZZ`;
      const res = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
          'x-fd-token': tampered,
        },
        payload: { triggerType: 'form_submit' },
      });
      expect(res.statusCode).toBe(200);
      expect(res.json().reasonCodes).toContain('POW_INVALID_OR_MISSING');
      expect(res.json().reasonCodes).not.toContain('BRW_CDP_RUNTIME_LEAK');
      expect(res.json().riskScore).toBe(60);
    });

    it('V-06c: replayed valid sessionToken with sessionSnapshot.score=0 MUST enforce POW_TOKEN_REPLAY hard floor 95', async () => {
      fx = await createTestFixture({ failMode: 'fail_closed', initialNowMs: Date.now() });
      const { collect } = await runCollectFlow(fx);
      // Force snapshot score=0 and include POW_TOKEN_REPLAY in reasonCodes to test hardFloor branch
      await fx.hotState.setSession(collect.sessionId, {
        did: collect.deviceId,
        cls: collect.clusterId,
        score: 0,
        gaps: [],
        geoRegion: 'RU-MOW',
        asnType: 'residential',
        updatedAtMs: fx.nowMs(),
        reasonCodes: ['POW_TOKEN_REPLAY'],
      });

      // Consume token once
      await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
          'x-fd-token': collect.sessionToken,
        },
        payload: { triggerType: 'form_submit' },
      });

      // Replay
      const res = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
          'x-fd-token': collect.sessionToken,
        },
        payload: { triggerType: 'form_submit' },
      });
      expect(res.statusCode).toBe(200);
      expect(res.json().reasonCodes).toContain('POW_TOKEN_REPLAY');
      expect(res.json().riskScore).toBe(95);
      expect(res.json().allowPixel).toBe(false);
    });

    it('V-07: zero double-counting when BEH_FAST_SUBMIT or DEC_HONEYPOT_FILLED fires in both /v1/collect and /v1/verify', async () => {
      fx = await createTestFixture({ failMode: 'fail_closed', initialNowMs: Date.now() });

      // Case 1: BEH_FAST_SUBMIT (weight 30)
      const c1 = await runCollectFlow(fx, {
        signals: { behavior: { elapsedMs: 100 } },
      });
      expect(c1.collect.riskScore).toBe(30);
      expect(c1.collect.reasonCodes).toContain('BEH_FAST_SUBMIT');

      const v1 = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
          'x-fd-token': c1.collect.sessionToken,
        },
        payload: {
          triggerType: 'form_submit',
          signals: { behavior: { elapsedMs: 100 } },
        },
      });
      expect(v1.statusCode).toBe(200);
      const b1 = v1.json();
      expect(b1.riskScore).toBe(30); // NOT 60!
      expect(b1.reasonCodes.filter((r: string) => r === 'BEH_FAST_SUBMIT')).toHaveLength(1);

      // Case 2: DEC_HONEYPOT_FILLED (weight 85)
      const c2 = await runCollectFlow(fx, {
        signals: { deception: { honeypotFilled: true } },
      });
      expect(c2.collect.riskScore).toBe(85);
      const v2 = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
          'x-fd-token': c2.collect.sessionToken,
        },
        payload: {
          triggerType: 'form_submit',
          honeypotFilled: true,
        },
      });
      expect(v2.statusCode).toBe(200);
      const b2 = v2.json();
      expect(b2.riskScore).toBe(85); // NOT 100!
      expect(b2.reasonCodes.filter((r: string) => r === 'DEC_HONEYPOT_FILLED')).toHaveLength(1);
    });

    it('V-07b [BUG]: corrupted Redis sessionSnapshot.score (NaN or negative) MUST NOT poison or downgrade merged riskScore', async () => {
      fx = await createTestFixture({ failMode: 'fail_closed', initialNowMs: Date.now() });

      // Subcase A: NaN score with non-empty reasonCodes + DEC_HONEYPOT_FILLED on /v1/verify
      const cNaN = await runCollectFlow(fx);
      await fx.hotState.setSession(cNaN.collect.sessionId, {
        did: cNaN.collect.deviceId,
        cls: cNaN.collect.clusterId,
        score: Number.NaN,
        gaps: [],
        geoRegion: 'RU-MOW',
        asnType: 'residential',
        updatedAtMs: fx.nowMs(),
        reasonCodes: ['NET_GEO_TZ_MISMATCH'],
        confidence: Number.NaN,
      });

      const rNaN = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
          'x-fd-token': cNaN.collect.sessionToken,
        },
        payload: { triggerType: 'form_submit', honeypotFilled: true },
      });
      expect(rNaN.statusCode).toBe(200);
      const bNaN = rNaN.json();
      expect(Number.isFinite(bNaN.riskScore)).toBe(true);
      expect(bNaN.riskScore).toBeGreaterThanOrEqual(85);
      expect(bNaN.allowPixel).toBe(false);
      expect(Number.isFinite(bNaN.confidence)).toBe(true);

      // Subcase B: Negative score (-50) subtracting from verify penalty (+85 -> 35!)
      const cNeg = await runCollectFlow(fx);
      await fx.hotState.setSession(cNeg.collect.sessionId, {
        did: cNeg.collect.deviceId,
        cls: cNeg.collect.clusterId,
        score: -50,
        gaps: [],
        geoRegion: 'RU-MOW',
        asnType: 'residential',
        updatedAtMs: fx.nowMs(),
        reasonCodes: ['NET_GEO_TZ_MISMATCH'],
      });

      const rNeg = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
          'x-fd-token': cNeg.collect.sessionToken,
        },
        payload: { triggerType: 'form_submit', signals: { browser: { webdriver: true } } },
      });
      expect(rNeg.statusCode).toBe(200);
      // BRW_WEBDRIVER_ARTIFACTS is +55 (no hard floor) -> with score=-50 it drops to 5!
      expect(rNeg.json().riskScore).toBeGreaterThanOrEqual(55);
    });

    it('V-07c [BUG]: merged reasonCodes should remain sorted descending by impact (not low-impact session signal before hard-floor trap)', async () => {
      fx = await createTestFixture({ failMode: 'fail_closed', initialNowMs: Date.now() });
      const { collect } = await runCollectFlow(fx, {
        edgeOverrides: { geoCc: 'RU', geoRegion: 'RU-MOW' },
        signals: { browser: { timezone: 'America/New_York' } }, // NET_GEO_TZ_MISMATCH (+12)
      });
      expect(collect.reasonCodes).toEqual(['NET_GEO_TZ_MISMATCH']);

      const ver = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
          'x-fd-token': collect.sessionToken,
        },
        payload: { triggerType: 'form_submit', honeypotFilled: true }, // DEC_HONEYPOT_FILLED (+85, floor 85)
      });
      expect(ver.statusCode).toBe(200);
      expect(ver.json().reasonCodes[0]).toBe('DEC_HONEYPOT_FILLED');
    });

    it('V-07d [BUG]: clean /v1/verify after valid /v1/collect with real JA4 should NOT suffer false ingress_ja4_missing (-0.25 confidence)', async () => {
      fx = await createTestFixture({ failMode: 'fail_closed', initialNowMs: Date.now() });
      const { collect } = await runCollectFlow(fx, {
        edgeOverrides: {
          ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
          asnType: 'residential',
          geoRegion: 'RU-MOW',
        },
      });
      expect(collect.coverageGaps).not.toContain('ingress_ja4_missing');
      expect(collect.confidence).toBe(1);

      const ver = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
          'x-fd-token': collect.sessionToken,
        },
        payload: { triggerType: 'form_submit' },
      });
      expect(ver.statusCode).toBe(200);
      expect(ver.json().coverageGaps).not.toContain('ingress_ja4_missing');
      expect(ver.json().confidence).toBe(1);
    });
  });

  // -------------------------------------------------------------------------
  // 3. S2S Client Backend `edge` Isolation (V-08)
  // -------------------------------------------------------------------------
  describe('3. S2S Client Backend edge Isolation', () => {
    it('V-08: 20 clean humans via shared AWS datacenter Node.js S2S backend suffer ZERO backend transport/velocity penalties and record visitor telemetry', async () => {
      fx = await createTestFixture({ failMode: 'fail_closed', initialNowMs: Date.now() });

      for (let i = 0; i < 20; i++) {
        const visitorJa4 = `t13d1516h2_visitor${String(i).padStart(2, '0')}aa_e5627efa2ab1`;
        const { collect } = await runCollectFlow(fx, {
          edgeOverrides: {
            ja4: visitorJa4,
            asn: 25159 + i,
            asnType: 'residential',
            geoCc: 'RU',
            geoRegion: 'RU-MOW',
            tcpRttUs: 12000 + i * 100,
            tlsRttUs: 24000 + i * 100,
            ipSubnetHmac: `visitor_subnet_${i}`,
          },
          clusterFeatures: {
            webglExtDigest: `webgl_user_${i}`,
            gpuFamily: `gpu_${i}`,
            cpuMemBucket: `${4 + (i % 4)}c-${8 + (i % 8)}g`,
          },
        });

        const verRes = await fx.app.inject({
          method: 'POST',
          url: '/v1/verify',
          headers: {
            ...buildSignedEdgeHeaders(
              TEST_EDGE_KEY,
              {
                ja4: 't13d_nodejs',
                asn: 16509,
                asnType: 'datacenter',
                ipSubnetHmac: 'shared_aws_backend_subnet',
                geoCc: 'DE',
                geoRegion: 'DE',
                tcpRttUs: 2000,
                tlsRttUs: 180000,
              },
              fx.nowMs()
            ),
            authorization: `Bearer ${fx.keysA1.secLive}`,
            'x-fd-token': collect.sessionToken,
          },
          payload: { triggerType: 'form_submit' },
        });

        expect(verRes.statusCode).toBe(200);
        const dec = verRes.json();
        expect(dec.verdict).toBe('allow');
        expect(dec.allowPixel).toBe(true);
        expect(dec.riskScore).toBe(0);
        expect(dec.reasonCodes).not.toContain('NET_ASN_DATACENTER');
        expect(dec.reasonCodes).not.toContain('NET_JA4_UA_MISMATCH');
        expect(dec.reasonCodes).not.toContain('NET_MID_SESSION_GEO_JUMP');
        expect(dec.reasonCodes).not.toContain('VEL_SUBNET_CORRELATED');
        expect(dec.reasonCodes).not.toContain('NET_RTT_PROXY_DELTA');

        const stored = await fx.telemetry.getDecisionById(dec.decisionId, fx.tenantA1.id);
        expect(stored).not.toBeNull();
        expect(stored!.ja4Family).toBe('t13d1516h2');
        expect(stored!.asnType).toBe('residential');
        expect(stored!.geoRegion).toBe('RU-MOW');
        expect(stored!.tcpRttUs).toBe(12000 + i * 100);
        expect(stored!.tlsRttUs).toBe(24000 + i * 100);
      }
    });

    it('V-08b: rawClusterId stays identical across different S2S backend ja4 headers when body.clusterFeatures is omitted', async () => {
      fx = await createTestFixture({ failMode: 'fail_open' });

      const r1 = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, { ja4: 't13d_nodejs_v20' }, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
        },
        payload: { triggerType: 'form_submit' },
      });
      const r2 = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, { ja4: 't12d_curl_8_5_0' }, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
        },
        payload: { triggerType: 'form_submit' },
      });
      expect(r1.statusCode).toBe(200);
      expect(r2.statusCode).toBe(200);
      expect(r1.json().clusterId).toBe(r2.json().clusterId);
    });
  });

  // -------------------------------------------------------------------------
  // 4. X-FD-Event-Ctx Adversarial Attacks (V-09, V-10)
  // -------------------------------------------------------------------------
  describe('4. X-FD-Event-Ctx Adversarial Attacks & Zero-PII', () => {
    it('V-09: valid eventCtx triggers DEC_HONEYPOT_FILLED, DEC_HIDDEN_LINK_TRAP, BEH_FAST_SUBMIT and backfills hashed utm_campaign', async () => {
      fx = await createTestFixture({ failMode: 'fail_open', initialNowMs: Date.now() });
      const { collect } = await runCollectFlow(fx);

      const ctxPayload = encodeBase64UrlJson({
        honeypotTriggered: true,
        trapClicked: true,
        elapsedMs: 120,
        utm: {
          source: 'yandex',
          medium: 'cpc',
          campaign: 'Spring_Sale_2026',
        },
      });

      const res = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
          'x-fd-token': collect.sessionToken,
          'x-fd-event-ctx': ctxPayload,
        },
        payload: { triggerType: 'form_submit' },
      });
      expect(res.statusCode).toBe(200);
      const dec = res.json();
      expect(dec.reasonCodes).toContain('DEC_HONEYPOT_FILLED');
      expect(dec.reasonCodes).toContain('DEC_HIDDEN_LINK_TRAP');
      expect(dec.reasonCodes).toContain('BEH_FAST_SUBMIT');
      expect(dec.riskScore).toBeGreaterThanOrEqual(90);
      expect(dec.allowPixel).toBe(false);

      const stored = await fx.telemetry.getDecisionById(dec.decisionId, fx.tenantA1.id);
      expect(stored).not.toBeNull();
      expect(stored!.utmSource).toBe('yandex');
      expect(stored!.utmMedium).toBe('cpc');
      const expectedCampHash = hmacSha256Hex(TEST_TENANT_PEPPER, 'camp:spring_sale_2026').slice(0, 16);
      expect(stored!.utmCampaignHash).toBe(expectedCampHash);
    });

    it('V-09b: eventCtx cannot clear server body.honeypotFilled=true or mask body.signals.behavior.elapsedMs=100', async () => {
      fx = await createTestFixture({ failMode: 'fail_open', initialNowMs: Date.now() });
      const { collect } = await runCollectFlow(fx);

      const cleanCtx = encodeBase64UrlJson({
        honeypotTriggered: false,
        trapClicked: false,
        elapsedMs: 999999,
      });

      const res = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
          'x-fd-token': collect.sessionToken,
          'x-fd-event-ctx': cleanCtx,
        },
        payload: {
          triggerType: 'form_submit',
          honeypotFilled: true,
          signals: { behavior: { elapsedMs: 100 } },
        },
      });
      expect(res.statusCode).toBe(200);
      const dec = res.json();
      expect(dec.reasonCodes).toContain('DEC_HONEYPOT_FILLED');
      expect(dec.reasonCodes).toContain('BEH_FAST_SUBMIT');
      expect(dec.riskScore).toBeGreaterThanOrEqual(85);
    });

    it('V-09c [SECURITY]: body.eventCtx={honeypotTriggered:false} MUST NOT shadow malicious X-FD-Event-Ctx header', async () => {
      fx = await createTestFixture({ failMode: 'fail_open', initialNowMs: Date.now() });
      const { collect } = await runCollectFlow(fx);

      const maliciousHeader = encodeBase64UrlJson({
        honeypotTriggered: true,
        trapClicked: true,
        elapsedMs: 100,
      });
      const benignBody = encodeBase64UrlJson({
        honeypotTriggered: false,
        trapClicked: false,
        elapsedMs: 90000,
      });

      const res = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
          'x-fd-token': collect.sessionToken,
          'x-fd-event-ctx': maliciousHeader,
        },
        payload: {
          triggerType: 'form_submit',
          eventCtx: benignBody,
        },
      });
      expect(res.statusCode).toBe(200);
      const dec = res.json();
      expect(dec.reasonCodes).toContain('DEC_HONEYPOT_FILLED');
      expect(dec.reasonCodes).toContain('DEC_HIDDEN_LINK_TRAP');
      expect(dec.reasonCodes).toContain('BEH_FAST_SUBMIT');
      expect(dec.riskScore).toBeGreaterThanOrEqual(90);
      expect(dec.allowPixel).toBe(false);
    });

    it('V-10: malformed, non-canonical padded, oversized, invalid JSON, array/primitive, out-of-range elapsedMs, and __proto__ eventCtx are safely ignored with zero pollution', async () => {
      fx = await createTestFixture({ failMode: 'fail_open' });

      const oversized = encodeBase64UrlJson({ formId: 'A'.repeat(50_000) });
      const over4k = encodeBase64UrlJson({ formId: 'B'.repeat(4_100) });
      const badPadding = encodeBase64UrlJson({ honeypotTriggered: true }) + '=';
      const protoTop = Buffer.from(
        '{"__proto__":{"fdPollutedTop":true},"honeypotTriggered":true}',
        'utf8'
      ).toString('base64url');
      const protoNested = Buffer.from(
        '{"utm":{"__proto__":{"fdPollutedNested":true},"source":"x"},"honeypotTriggered":true}',
        'utf8'
      ).toString('base64url');
      const constructorKey = Buffer.from(
        '{"constructor":{"prototype":{"fdPollutedCtor":true}},"honeypotTriggered":true}',
        'utf8'
      ).toString('base64url');
      const prototypeKey = Buffer.from(
        '{"prototype":{"fdPollutedProto":true},"honeypotTriggered":true}',
        'utf8'
      ).toString('base64url');

      const badPayloads = [
        { name: 'elapsedMs=-500', ctx: encodeBase64UrlJson({ elapsedMs: -500, honeypotTriggered: true }) },
        { name: 'elapsedMs=1e15', ctx: encodeBase64UrlJson({ elapsedMs: 1e15, honeypotTriggered: true }) },
        { name: 'elapsedMs=NaN literal', ctx: Buffer.from('{"elapsedMs":NaN,"honeypotTriggered":true}').toString('base64url') },
        { name: 'elapsedMs="100"', ctx: encodeBase64UrlJson({ elapsedMs: '100', honeypotTriggered: true }) },
        { name: 'oversized 50KB', ctx: oversized },
        { name: 'over 4096B', ctx: over4k },
        { name: 'invalid base64url chars', ctx: 'not+valid/base64!!' },
        { name: 'invalid JSON', ctx: Buffer.from('{broken json').toString('base64url') },
        { name: 'array JSON', ctx: encodeBase64UrlJson([{ honeypotTriggered: true }]) },
        { name: 'primitive string JSON', ctx: encodeBase64UrlJson('str') },
        { name: 'top-level __proto__', ctx: protoTop },
        { name: 'nested utm.__proto__', ctx: protoNested },
        { name: 'constructor pollution', ctx: constructorKey },
        { name: 'prototype pollution', ctx: prototypeKey },
        { name: 'non-canonical padding', ctx: badPadding },
      ];

      for (const bp of badPayloads) {
        const res = await fx.app.inject({
          method: 'POST',
          url: '/v1/verify',
          headers: {
            ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
            authorization: `Bearer ${fx.keysA1.secLive}`,
            'x-fd-event-ctx': bp.ctx,
          },
          payload: { triggerType: 'form_submit' },
        });
        expect(res.statusCode, bp.name).toBe(200);
        // Must not throw and must not pollute Object.prototype
        expect(({} as Record<string, unknown>).fdPollutedTop, bp.name).toBeUndefined();
        expect(({} as Record<string, unknown>).fdPollutedNested, bp.name).toBeUndefined();
        expect(({} as Record<string, unknown>).fdPollutedCtor, bp.name).toBeUndefined();
        expect(({} as Record<string, unknown>).fdPollutedProto, bp.name).toBeUndefined();
        // Invalid/rejected ctx must be ignored (no DEC_HONEYPOT_FILLED leaked from rejected payload)
        expect(res.json().reasonCodes, bp.name).not.toContain('DEC_HONEYPOT_FILLED');
      }
    });

    it('V-10b [SECURITY / ZERO-PII]: canary PII placed in eventCtx (formId, utm.campaign, utm.source, utm.medium) must NOT persist raw in stores or logs', async () => {
      fx = await createTestFixture({ failMode: 'fail_open' });
      const CANARY_NAME = 'CANARY_UTM_NAME_77';
      const CANARY_EMAIL = 'canary_form@test.invalid';
      const CANARY_PHONE = '+79015550199';

      const ctx = encodeBase64UrlJson({
        formId: `${CANARY_NAME}_${CANARY_EMAIL}_${CANARY_PHONE}`,
        utm: {
          campaign: `${CANARY_NAME}_camp_${CANARY_EMAIL}`,
          source: `${CANARY_NAME}_src_${CANARY_PHONE}`,
          medium: `${CANARY_EMAIL}_med`,
        },
      });

      const res = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
          'x-fd-event-ctx': ctx,
        },
        payload: { triggerType: 'form_submit' },
      });
      expect(res.statusCode).toBe(200);

      const dump = fx.dumpAllStores() + '\n' + fx.logger.rawText();
      for (const canary of [CANARY_NAME, CANARY_EMAIL, CANARY_PHONE]) {
        expect(dump.includes(canary), `Zero-PII leak of "${canary}" in stores/logs`).toBe(false);
      }
    });

    it('V-10c [SPEC-GAP]: duplicate X-FD-Event-Ctx headers (array) should not silently drop fraud signals', async () => {
      fx = await createTestFixture({ failMode: 'fail_open', initialNowMs: Date.now() });
      const { collect } = await runCollectFlow(fx);
      const validTrap = encodeBase64UrlJson({ honeypotTriggered: true });
      const benign = encodeBase64UrlJson({ honeypotTriggered: false });

      const res = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
          'x-fd-token': collect.sessionToken,
          'x-fd-event-ctx': [validTrap, benign] as unknown as string,
        },
        payload: { triggerType: 'form_submit' },
      });
      expect(res.statusCode).toBe(200);
      expect(res.json().reasonCodes).toContain('DEC_HONEYPOT_FILLED');
    });
  });

  // -------------------------------------------------------------------------
  // 5. No clientIp subnet hashing check
  // -------------------------------------------------------------------------
  describe('5. No clientIp Subnet Hashing Invariant', () => {
    it('sdk-server types.ts and verify.ts and collector-api public.ts do NOT accept or hash clientIp', () => {
      const files = [
        resolve(process.cwd(), '../../packages/sdk-server/src/types.ts'),
        resolve(process.cwd(), '../../packages/sdk-server/src/verify.ts'),
        resolve(process.cwd(), 'src/routes/public.ts'),
      ];
      for (const file of files) {
        const content = readFileSync(file, 'utf8');
        expect(content, file).not.toMatch(/\bclientIp\b/);
      }
    });
  });
});
