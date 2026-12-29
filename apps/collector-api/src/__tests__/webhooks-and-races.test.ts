import { afterEach, describe, expect, it } from 'vitest';
import type { FlowGraphDocument } from '@frown-detector/shared-types';
import { computeCompiledHash } from '@frown-detector/flow-engine';
import {
  generateDeviceId,
  generatePendingToken,
  signSessionToken,
  verifyWebhookSignature,
} from '@frown-detector/shared-types/crypto';
import { solvePow } from '@frown-detector/detection-engine';
import {
  buildSignedEdgeHeaders,
  createTestFixture,
  TEST_EDGE_KEY,
  TEST_INBOUND_SECRET,
  TEST_OUTBOUND_SECRET,
  TEST_SESSION_SECRET,
  TEST_TG_SECRET,
  type TestFixture,
} from './test-helpers.js';

describe('Inbound/Outbound Webhook Gateway, Replay Races & Session Hijacking', () => {
  let fx: TestFixture;

  afterEach(async () => {
    await fx?.app?.close();
  });

  async function setupWebhooks(
    fixture: TestFixture,
    opts?: { outboundSecretRef?: string; enabled?: boolean }
  ) {
    await fixture.controlPlane.upsertWebhookEndpoint({
      id: 'wh-in-1',
      projectId: fixture.projectA1.id,
      direction: 'inbound',
      name: 'Inbound Tilda',
      targetUrl: null,
      inboundSource: 'tilda',
      signingSecretRef: 'vault:inbound_a',
      fieldMappingJson: {},
      enabled: opts?.enabled ?? true,
      createdAt: new Date(fixture.nowMs()).toISOString(),
    });
    await fixture.controlPlane.upsertWebhookEndpoint({
      id: 'wh-out-1',
      projectId: fixture.projectA1.id,
      direction: 'outbound',
      name: 'Outbound CRM',
      targetUrl: 'https://crm.example.ru/hooks/frown',
      inboundSource: null,
      signingSecretRef: opts?.outboundSecretRef ?? 'vault:outbound_a',
      fieldMappingJson: {},
      enabled: true,
      createdAt: new Date(fixture.nowMs()).toISOString(),
    });
  }

  function makeValidSessionToken(fixture: TestFixture, projectId = fixture.projectA1.id, expOffsetSec = 600) {
    const nowSec = Math.floor(fixture.nowMs() / 1000);
    return signSessionToken(TEST_SESSION_SECRET, {
      sessionId: 'fds_valid_session_012345',
      projectId,
      deviceId: generateDeviceId(),
      clusterId: 'fd_cls_abcdef0123456789',
      riskScore: 5,
      iat: nowSec,
      exp: nowSec + expOffsetSec,
    });
  }

  // -------------------------------------------------------------------------
  // Inbound / Outbound Webhooks
  // -------------------------------------------------------------------------

  it('W-09: rejects invalid webhook secret and disabled endpoint with 401', async () => {
    fx = await createTestFixture();
    await setupWebhooks(fx);

    const bad = await fx.app.inject({
      method: 'POST',
      url: `/v1/inbound/${fx.projectA1.slug}/wrong-secret-value`,
      payload: { phone: '+79990001122' },
    });
    expect(bad.statusCode).toBe(401);
    expect(bad.json().error).toBe('INVALID_WEBHOOK_SECRET');

    await fx.controlPlane.upsertWebhookEndpoint({
      id: 'wh-in-1',
      projectId: fx.projectA1.id,
      direction: 'inbound',
      name: 'Inbound Tilda',
      targetUrl: null,
      inboundSource: 'tilda',
      signingSecretRef: 'vault:inbound_a',
      fieldMappingJson: {},
      enabled: false,
      createdAt: new Date(fx.nowMs()).toISOString(),
    });
    const disabled = await fx.app.inject({
      method: 'POST',
      url: `/v1/inbound/${fx.projectA1.slug}/${TEST_INBOUND_SECRET}`,
      payload: { phone: '+79990001122' },
    });
    expect(disabled.statusCode).toBe(401);
  });

  it('W-01: valid Tilda inbound forwards with valid X-FD-Signature HMAC, X-FD-Timestamp, and Idempotency-Key', async () => {
    const captured: Array<{ headers: Record<string, string>; body: string }> = [];
    fx = await createTestFixture({
      useTildaBlueprint: true,
      fetchImpl: async (_url, init) => {
        captured.push({
          headers: (init?.headers ?? {}) as Record<string, string>,
          body: String(init?.body ?? ''),
        });
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
    });
    await setupWebhooks(fx);
    const token = makeValidSessionToken(fx);

    const res = await fx.app.inject({
      method: 'POST',
      url: `/v1/inbound/${fx.projectA1.slug}/${TEST_INBOUND_SECRET}`,
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({
        Name: 'Test Lead',
        Phone: '+79991234567',
        _fd_token: token,
        utm_source: 'yandex',
        utm_medium: 'cpc',
      }).toString(),
    });
    expect(res.statusCode).toBe(200);
    expect(captured.length).toBe(1);
    const req = captured[0]!;
    const ts = Number(req.headers['X-FD-Timestamp']);
    const sig = req.headers['X-FD-Signature'];
    const idemKey = req.headers['Idempotency-Key'];
    expect(idemKey).toMatch(/^fd_dec_/);
    expect(
      verifyWebhookSignature(TEST_OUTBOUND_SECRET, ts, req.body, sig, 300, Math.floor(fx.nowMs() / 1000))
    ).toBe(true);
    expect(JSON.parse(req.body).frown.verdict).toBe('allow');
  });

  it('W-03: stripped _fd_token under fail_closed Tilda blueprint shadowbans silently (HTTP 200, 0 CRM fetch)', async () => {
    let calls = 0;
    fx = await createTestFixture({
      failMode: 'fail_closed',
      useTildaBlueprint: true,
      fetchImpl: async () => {
        calls++;
        return new Response('ok', { status: 200 });
      },
    });
    await setupWebhooks(fx);

    const res = await fx.app.inject({
      method: 'POST',
      url: `/v1/inbound/${fx.projectA1.slug}/${TEST_INBOUND_SECRET}`,
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({ Name: 'Bot', Phone: '+79991234567' }).toString(),
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().ok).toBe(true);
    expect(calls).toBe(0);
    const decisions = await fx.telemetry.queryDecisions({ tenantId: fx.tenantA1.id });
    expect(decisions[0]?.verdict).toBe('shadowban');
    expect(decisions[0]?.estSavedRub).toBe(fx.projectA1.avgCpaRub);
  });

  it('W-04 [ADVERSARIAL]: stripped _fd_token under fail_open Tilda blueprint MUST forward lead (not shadowban!)', async () => {
    let calls = 0;
    fx = await createTestFixture({
      failMode: 'fail_open',
      useTildaBlueprint: true,
      fetchImpl: async () => {
        calls++;
        return new Response('ok', { status: 200 });
      },
    });
    await setupWebhooks(fx);

    const res = await fx.app.inject({
      method: 'POST',
      url: `/v1/inbound/${fx.projectA1.slug}/${TEST_INBOUND_SECRET}`,
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({ Name: 'Privacy User', Phone: '+79991234567' }).toString(),
    });
    expect(res.statusCode).toBe(200);
    // BUG: inbound-webhook.ts caps riskScore at 35 for fail_open,
    // but leaves SCRIPT_STRIPPED_MISSING inside breakdown.reasonCodes,
    // so Tilda Blueprint's hard_trap node STILL shadowbans it!
    expect(calls).toBe(1);
    const decisions = await fx.telemetry.queryDecisions({ tenantId: fx.tenantA1.id });
    expect(decisions[0]?.coverageGaps).toContain('script_blocked');
    expect(decisions[0]?.verdict).not.toBe('shadowban');
  });

  it('W-05: filled honeypot triggers shadowban HTTP 200 with zero outbound fetch', async () => {
    let calls = 0;
    fx = await createTestFixture({
      useTildaBlueprint: true,
      fetchImpl: async () => {
        calls++;
        return new Response('ok', { status: 200 });
      },
    });
    await setupWebhooks(fx);
    const token = makeValidSessionToken(fx);

    const res = await fx.app.inject({
      method: 'POST',
      url: `/v1/inbound/${fx.projectA1.slug}/${TEST_INBOUND_SECRET}`,
      payload: { phone: '+79991234567', _fd_token: token, _fd_hp_9x: 'spam-bot-value' },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().ok).toBe(true);
    expect(calls).toBe(0);
  });

  it('W-07/W-08: outbound retry schedule [200, 800, 2000]ms, identical Idempotency-Key, and 502 on exhaustion', async () => {
    const idemKeys: string[] = [];
    let failCount = 2;
    fx = await createTestFixture({
      fetchImpl: async (_url, init) => {
        const hdrs = (init?.headers ?? {}) as Record<string, string>;
        idemKeys.push(hdrs['Idempotency-Key'] ?? '');
        if (failCount > 0) {
          failCount--;
          return new Response('fail', { status: 503 });
        }
        return new Response('ok', { status: 200 });
      },
    });
    await setupWebhooks(fx);
    const token = makeValidSessionToken(fx);

    const rRecover = await fx.app.inject({
      method: 'POST',
      url: `/v1/inbound/${fx.projectA1.slug}/${TEST_INBOUND_SECRET}`,
      payload: { phone: '+79991234567', _fd_token: token },
    });
    expect(rRecover.statusCode).toBe(200);
    expect(idemKeys.length).toBe(3);
    expect(new Set(idemKeys).size).toBe(1);
    expect(fx.sleepDelays).toEqual([200, 800]);

    // Exhaust all retries -> 502
    fx.sleepDelays.length = 0;
    failCount = 10;
    const rExhaust = await fx.app.inject({
      method: 'POST',
      url: `/v1/inbound/${fx.projectA1.slug}/${TEST_INBOUND_SECRET}`,
      payload: { phone: '+79991234567', _fd_token: makeValidSessionToken(fx) },
    });
    expect(rExhaust.statusCode).toBe(502);
    expect(rExhaust.json().error).toBe('UPSTREAM_CRM_UNREACHABLE');
    expect(fx.sleepDelays).toEqual([200, 800, 2000]);
  });

  it('W-11 [ADVERSARIAL]: missing outbound signing secret must NOT silently sign with empty string', async () => {
    let seenSig = '';
    let seenBody = '';
    let seenTs = 0;
    fx = await createTestFixture({
      fetchImpl: async (_url, init) => {
        const hdrs = (init?.headers ?? {}) as Record<string, string>;
        seenSig = hdrs['X-FD-Signature'] ?? '';
        seenTs = Number(hdrs['X-FD-Timestamp']);
        seenBody = String(init?.body ?? '');
        return new Response('ok', { status: 200 });
      },
    });
    await setupWebhooks(fx, { outboundSecretRef: 'vault:does_not_exist' });

    const res = await fx.app.inject({
      method: 'POST',
      url: `/v1/inbound/${fx.projectA1.slug}/${TEST_INBOUND_SECRET}`,
      payload: { phone: '+79991234567', _fd_token: makeValidSessionToken(fx) },
    });
    // Check actual HMAC with empty string secret directly (verifyWebhookSignature rejects empty secret by design)
    const { hmacSha256Hex } = await import('@frown-detector/shared-types/crypto');
    const emptySecretSig = `sha256=${hmacSha256Hex('', `${seenTs}.${seenBody}`)}`;
    const signedWithEmptySecret = seenSig !== '' && seenSig === emptySecretSig;
    expect(res.statusCode >= 500 && !signedWithEmptySecret, `status=${res.statusCode} signedWithEmptySecret=${signedWithEmptySecret}`).toBe(true);
  });

  it('W-12 [ADVERSARIAL]: inbound _fd_cls must be validated (reject spoofed arbitrary clusterId string)', async () => {
    fx = await createTestFixture({
      fetchImpl: async () => new Response(JSON.stringify({ ok: true }), { status: 200 }),
    });
    await setupWebhooks(fx);
    const res = await fx.app.inject({
      method: 'POST',
      url: `/v1/inbound/${fx.projectA1.slug}/${TEST_INBOUND_SECRET}`,
      payload: {
        phone: '+79991234567',
        _fd_cls: 'SPOOFED_NOT_A_CLUSTER_ID_<script>alert(1)</script>',
      },
    });
    expect(res.statusCode).toBe(200);
    const dec = (await fx.telemetry.queryDecisions({ tenantId: fx.tenantA1.id }))[0];
    expect(dec?.clusterId).toMatch(/^fd_cls_[0-9a-f]{16}$/);
  });

  // -------------------------------------------------------------------------
  // Concurrency & Replay Races
  // -------------------------------------------------------------------------

  it('C-01: 10 concurrent POST /v1/collect with same PoW nonce — strictly 1 passes (200), 9 fail (409)', async () => {
    fx = await createTestFixture();
    const edge = buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs());
    const ua = 'Mozilla/5.0 TestBrowser';

    const chRes = await fx.app.inject({
      method: 'GET',
      url: '/v1/challenge',
      headers: {
        ...edge,
        'user-agent': ua,
        authorization: `Bearer ${fx.keysA1.pubLive}`,
        origin: 'https://client.ru',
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

    const results = await Promise.all(
      Array.from({ length: 10 }, () =>
        fx.app.inject({
          method: 'POST',
          url: '/v1/collect',
          headers: {
            ...edge,
            'user-agent': ua,
            authorization: `Bearer ${fx.keysA1.pubLive}`,
            origin: 'https://client.ru',
          },
          payload: {
            nonce: ch.nonce,
            powSolution: solved!.solution,
            exp: ch.exp,
          },
        })
      )
    );
    const okCount = results.filter((r) => r.statusCode === 200).length;
    const conflictCount = results.filter((r) => r.statusCode === 409).length;
    expect(okCount).toBe(1);
    expect(conflictCount).toBe(9);
  });

  it('C-03: 10 concurrent POST /v1/challenge/resume with same pendingToken — strictly 1 passes (200), 9 fail (409)', async () => {
    let adapterValidateCalls = 0;
    fx = await createTestFixture({
      stepUpAdapters: {
        microUx: {
          verify: async () => {
            adapterValidateCalls++;
            await new Promise((r) => setTimeout(r, 15));
            return { ok: true };
          },
        },
      },
    });
    const microGraph: FlowGraphDocument = {
      schemaVersion: '1.0',
      flowId: 'flow-c03-micro',
      version: 1,
      name: 'C-03 Micro UX Flow',
      entryNodeId: 'trig',
      maxSteps: 10,
      nodes: [
        { id: 'trig', type: 'on_form_submit', label: 'Submit', position: { x: 0, y: 0 }, config: {} },
        {
          id: 'ch_micro',
          type: 'challenge_micro_ux',
          label: 'Micro UX',
          position: { x: 200, y: 0 },
          config: { provider: 'micro_ux', ttlSec: 600 },
        },
        {
          id: 'allow',
          type: 'allow_and_gate_pixel',
          label: 'Allow',
          position: { x: 400, y: -60 },
          config: { passTokenTtlSec: 300 },
        },
        {
          id: 'quarantine',
          type: 'quarantine_crm',
          label: 'Quarantine',
          position: { x: 400, y: 60 },
          config: { crmStage: 'quarantine', countSavedRub: false },
        },
      ],
      edges: [
        { id: 'e1', source: 'trig', sourceHandle: 'next', target: 'ch_micro' },
        { id: 'e2', source: 'ch_micro', sourceHandle: 'pass', target: 'allow' },
        { id: 'e3', source: 'ch_micro', sourceHandle: 'fail', target: 'quarantine' },
        { id: 'e4', source: 'ch_micro', sourceHandle: 'timeout', target: 'quarantine' },
      ],
    };
    await fx.controlPlane.upsertFlow({
      id: microGraph.flowId,
      projectId: fx.projectA1.id,
      name: microGraph.name,
      blueprintId: null,
      createdAt: new Date(fx.nowMs()).toISOString(),
    });
    const fv = await fx.controlPlane.upsertFlowVersion({
      id: 'fv-c03-micro-v1',
      flowId: microGraph.flowId,
      version: 1,
      status: 'published',
      graphJson: microGraph,
      compiledHash: computeCompiledHash(microGraph),
      createdBy: null,
      publishedAt: new Date(fx.nowMs()).toISOString(),
      createdAt: new Date(fx.nowMs()).toISOString(),
    });

    const pendingToken = generatePendingToken();
    await fx.hotState.setPending({
      pendingToken,
      projectId: fx.projectA1.id,
      tenantId: fx.tenantA1.id,
      flowVersionId: fv.id,
      nodeId: 'ch_micro',
      deviceId: generateDeviceId(),
      clusterId: 'fd_cls_0123456789abcdef',
      decisionId: 'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8YZ',
      executedNodeIds: ['trig'],
      payloadHashes: {},
      expiresAt: new Date(fx.nowMs() + 600_000).toISOString(),
    });

    const edge = buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs());
    const results = await Promise.all(
      Array.from({ length: 10 }, () =>
        fx.app.inject({
          method: 'POST',
          url: '/v1/challenge/resume',
          headers: {
            ...edge,
            authorization: `Bearer ${fx.keysA1.pubLive}`,
            origin: 'https://client.ru',
          },
          payload: {
            pendingToken,
            provider: 'micro_ux',
            providerResponse: { isTrusted: true, completed: true, durationMs: 1200, sampleCount: 10, entropy: 0.4 },
          },
        })
      )
    );
    expect(results.filter((r) => r.statusCode === 200).length).toBe(1);
    expect(results.filter((r) => r.statusCode === 409).length).toBe(9);
    // Check amplification: ideally adapter should be invoked only once (or at most once per consume)
    expect(adapterValidateCalls).toBe(1);
  });

  it('C-06: cross-project pendingToken hijack is rejected 403 WITHOUT consuming original token', async () => {
    fx = await createTestFixture();
    await fx.controlPlane.upsertProject({
      id: 'project-b1',
      tenantId: fx.tenantA1.id,
      name: 'Other Project',
      slug: 'other-project',
      allowedOrigins: ['https://other.ru'],
      cnameHost: null,
      failMode: 'fail_closed',
      avgCpaRub: 1000,
      activeFlowVersionId: null,
      shadowFlowVersionId: null,
      createdAt: new Date(fx.nowMs()).toISOString(),
    });

    const pendingToken = generatePendingToken();
    await fx.hotState.setPending({
      pendingToken,
      projectId: 'project-b1',
      tenantId: fx.tenantA1.id,
      flowVersionId: 'default_project-b1',
      nodeId: 'ch_micro',
      deviceId: generateDeviceId(),
      clusterId: 'fd_cls_0123456789abcdef',
      decisionId: 'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8YZ',
      executedNodeIds: ['trig'],
      payloadHashes: {},
      expiresAt: new Date(fx.nowMs() + 600_000).toISOString(),
    });

    const hijack = await fx.app.inject({
      method: 'POST',
      url: '/v1/challenge/resume',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
        authorization: `Bearer ${fx.keysA1.pubLive}`,
        origin: 'https://client.ru',
      },
      payload: {
        pendingToken,
        provider: 'micro_ux',
        providerResponse: { isTrusted: true, completed: true, durationMs: 1200, sampleCount: 10, entropy: 0.4 },
      },
    });
    expect(hijack.statusCode).toBe(403);
    // Original token MUST still exist in hotState!
    expect(await fx.hotState.getPending(pendingToken)).not.toBeNull();
  });

  it('C-05 [CRITICAL ADVERSARIAL]: /v1/verify with tampered, expired, or wrong-project sessionToken MUST trigger POW_INVALID_OR_MISSING', async () => {
    fx = await createTestFixture();
    const edge = buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs());
    const valid = makeValidSessionToken(fx);
    const tampered = valid.slice(0, -2) + (valid.endsWith('AA') ? 'BB' : 'AA');
    const expired = makeValidSessionToken(fx, fx.projectA1.id, -3600);
    const wrongProject = makeValidSessionToken(fx, 'other-project-id');

    for (const [label, tok] of [
      ['tampered', tampered],
      ['expired', expired],
      ['wrongProject', wrongProject],
    ] as const) {
      const res = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...edge,
          authorization: `Bearer ${fx.keysA1.secLive}`,
        },
        payload: { triggerType: 'form_submit', token: tok },
      });
      expect(res.statusCode, label).toBe(200);
      expect(res.json().reasonCodes, `Expected POW_INVALID_OR_MISSING for ${label} token`).toContain(
        'POW_INVALID_OR_MISSING'
      );
    }
  });

  it('C-05b: sessionToken replay on second /v1/verify triggers POW_TOKEN_REPLAY (score >= 95)', async () => {
    fx = await createTestFixture();
    const edge = buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs());
    const tok = makeValidSessionToken(fx);

    const r1 = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: { ...edge, authorization: `Bearer ${fx.keysA1.secLive}` },
      payload: { triggerType: 'form_submit', token: tok },
    });
    expect(r1.statusCode).toBe(200);
    expect(r1.json().reasonCodes).not.toContain('POW_TOKEN_REPLAY');

    const r2 = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: { ...edge, authorization: `Bearer ${fx.keysA1.secLive}` },
      payload: { triggerType: 'form_submit', token: tok },
    });
    expect(r2.statusCode).toBe(200);
    expect(r2.json().reasonCodes).toContain('POW_TOKEN_REPLAY');
    expect(r2.json().riskScore).toBeGreaterThanOrEqual(95);
    expect(r2.json().verdict).toBe('shadowban');
  });

  it('C-07 [CRITICAL ADVERSARIAL]: caller-supplied body.deviceId must NOT override signed tokenDid to hijack allow override', async () => {
    fx = await createTestFixture();
    const whitelistedDid = generateDeviceId();
    await fx.controlPlane.upsertDeviceOverride({
      id: 'ovr-allow-vip',
      tenantId: fx.tenantA1.id,
      projectId: fx.projectA1.id,
      targetType: 'device_id',
      targetValue: whitelistedDid,
      action: 'allow',
      reason: 'VIP Human',
      sourceDecId: null,
      expiresAt: null,
      createdBy: null,
      createdAt: new Date(fx.nowMs()).toISOString(),
    });

    // Attacker holds valid token for attackerDid, spoofs body.deviceId = whitelistedDid
    const attackerTok = makeValidSessionToken(fx);
    const res = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
        authorization: `Bearer ${fx.keysA1.secLive}`,
      },
      payload: {
        triggerType: 'form_submit',
        token: attackerTok,
        deviceId: whitelistedDid,
        honeypotFilled: true,
      },
    });
    expect(res.statusCode).toBe(200);
    // Should NOT be allowed by hijacking another device's whitelist override!
    expect(res.json().verdict).not.toBe('allow');
  });

  it('C-04: concurrent Telegram webhook duplicate deliveries resume pendingToken exactly once', async () => {
    fx = await createTestFixture();
    await fx.controlPlane.upsertStepUpConfig({
      id: 'tg-c04',
      tenantId: fx.tenantA1.id,
      provider: 'telegram_bot',
      credentialsRef: 'vault:tg_a',
      configJson: { botUsername: 'test_bot' },
      enabled: true,
      createdAt: new Date(fx.nowMs()).toISOString(),
    });
    const pendingToken = generatePendingToken();
    await fx.hotState.setPending({
      pendingToken,
      projectId: fx.projectA1.id,
      tenantId: fx.tenantA1.id,
      flowVersionId: 'default_project-a1',
      nodeId: 'ch_tg',
      deviceId: generateDeviceId(),
      clusterId: 'fd_cls_0123456789abcdef',
      decisionId: 'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8Y9',
      executedNodeIds: ['trig'],
      payloadHashes: {},
      expiresAt: new Date(fx.nowMs() + 600_000).toISOString(),
    });

    const results = await Promise.all(
      Array.from({ length: 5 }, () =>
        fx.app.inject({
          method: 'POST',
          url: `/v1/webhooks/telegram/${fx.tenantA1.slug}/${TEST_TG_SECRET}`,
          payload: {
            message: { text: `/start fd_${pendingToken}`, from: { id: 12345 } },
          },
        })
      )
    );
    expect(results.filter((r) => r.json().resumed === true).length).toBe(1);
    expect(results.filter((r) => r.json().resumed === false).length).toBe(4);
  });
});
