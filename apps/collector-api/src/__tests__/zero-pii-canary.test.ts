import { Writable } from 'node:stream';
import { afterEach, describe, expect, it } from 'vitest';
import {
  InMemoryControlPlaneStore,
  InMemoryHotStateStore,
  InMemoryTelemetryStore,
} from '@frown-detector/db';
import { createApp } from '../app.js';
import { createZeroPiiLoggerOptions } from '../logger.js';
import {
  buildSignedEdgeHeaders,
  createTestFixture,
  makeTestConfig,
  TEST_EDGE_KEY,
  TEST_FLASHCALL_CRED,
  TEST_INBOUND_SECRET,
  TEST_OUTBOUND_SECRET,
  TEST_SMARTCAPTCHA_SECRET,
  TEST_TG_SECRET,
  type TestFixture,
} from './test-helpers.js';
import {
  generateApiKey,
  generateDeviceId,
  generatePendingToken,
  hashZeroPii,
} from '@frown-detector/shared-types/crypto';
import { randomUUID } from 'node:crypto';
import { cloneBlueprintToFlow, computeCompiledHash, NEXTJS_B2B_FORM_BLUEPRINT } from '@frown-detector/flow-engine';

const CANARY_NAME = 'CANARY_NAME_9X7';
const CANARY_PHONE = '+79015550199';
const CANARY_PHONE_8 = '89015550199';
const CANARY_PHONE_10 = '9015550199';
const CANARY_EMAIL = 'canary9x7@test.invalid';
const CANARY_IP = '203.0.113.77';
const CANARY_SMART_TOKEN = 'smart_tok_canary_9x7_secret';
const CANARY_TG_USER_ID = '998877665544';
const CANARY_LANDLINE = '+74955550199';

const ALL_CANARIES = [
  CANARY_NAME,
  CANARY_PHONE,
  CANARY_PHONE_8,
  CANARY_PHONE_10,
  CANARY_EMAIL,
  CANARY_IP,
  CANARY_SMART_TOKEN,
  CANARY_TG_USER_ID,
  CANARY_LANDLINE,
];

function assertZeroCanaries(label: string, haystack: string, extraCanaries: string[] = []) {
  for (const canary of [...ALL_CANARIES, ...extraCanaries]) {
    expect(
      haystack.includes(canary),
      `[ZERO-PII LEAK] Found canary "${canary}" in ${label}`
    ).toBe(false);
  }
}

describe('Zero-PII Canary Leak Audit (152-FZ Strict Zero-PII Pass-Through)', () => {
  let fx: TestFixture;

  afterEach(async () => {
    await fx?.app?.close();
  });

  async function seedWebhookAndStepUps(fixture: TestFixture, crmUrl = 'https://crm.client.ru/hook') {
    await fixture.controlPlane.upsertWebhookEndpoint({
      id: 'wh-in-a1',
      projectId: fixture.projectA1.id,
      direction: 'inbound',
      name: 'Tilda Inbound',
      targetUrl: null,
      inboundSource: 'tilda',
      signingSecretRef: 'vault:inbound_a',
      fieldMappingJson: {},
      enabled: true,
      createdAt: new Date(fixture.nowMs()).toISOString(),
    });
    await fixture.controlPlane.upsertWebhookEndpoint({
      id: 'wh-out-a1',
      projectId: fixture.projectA1.id,
      direction: 'outbound',
      name: 'CRM Outbound',
      targetUrl: crmUrl,
      inboundSource: null,
      signingSecretRef: 'vault:outbound_a',
      fieldMappingJson: {},
      enabled: true,
      createdAt: new Date(fixture.nowMs()).toISOString(),
    });
    await fixture.controlPlane.upsertStepUpConfig({
      id: 'sc-a1',
      tenantId: fixture.tenantA1.id,
      provider: 'smartcaptcha',
      credentialsRef: 'vault:sc_a',
      configJson: { sitekey: 'sc_sitekey_pub' },
      enabled: true,
      createdAt: new Date(fixture.nowMs()).toISOString(),
    });
    await fixture.controlPlane.upsertStepUpConfig({
      id: 'fc-a1',
      tenantId: fixture.tenantA1.id,
      provider: 'flashcall_zvonok',
      credentialsRef: 'vault:fc_a',
      configJson: {},
      enabled: true,
      createdAt: new Date(fixture.nowMs()).toISOString(),
    });
    await fixture.controlPlane.upsertStepUpConfig({
      id: 'tg-a1',
      tenantId: fixture.tenantA1.id,
      provider: 'telegram_bot',
      credentialsRef: 'vault:tg_a',
      configJson: { botUsername: 'fd_test_verify_bot' },
      enabled: true,
      createdAt: new Date(fixture.nowMs()).toISOString(),
    });
  }

  it('P-01..P-06: ZERO canary leaks across /v1/verify, /v1/inbound (Tilda + Marquiz allow & 502 CRM-down), SmartCaptcha, FlashCall, Telegram', async () => {
    let crmCallCount = 0;
    let smartCaptchaReceivedIp: string | null = null;
    let flashCallReceivedPhone: string | null = null;
    let forceCrm502 = false;

    fx = await createTestFixture({
      useNextB2bBlueprint: true,
      globalThreatOptIn: true,
      fetchImpl: async (input, init) => {
        const url = String(input);
        if (url.includes('crm.client.ru')) {
          crmCallCount++;
          if (forceCrm502) {
            return new Response('CRM DOWN', { status: 503 });
          }
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        }
        if (url.includes('smartcaptcha.yandexcloud.net')) {
          const params = new URLSearchParams(String(init?.body ?? ''));
          smartCaptchaReceivedIp = params.get('ip');
          return new Response(JSON.stringify({ status: 'ok' }), { status: 200 });
        }
        if (url.includes('zvonok.com')) {
          const body = JSON.parse(String(init?.body ?? '{}')) as { phone?: string };
          flashCallReceivedPhone = body.phone ?? null;
          return new Response(JSON.stringify({ status: 'ok', call_id: 'call_123' }), { status: 200 });
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
    });
    await seedWebhookAndStepUps(fx);

    // P-01: POST /v1/verify with transient PII + transient IP + secret key
    const rVerify = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
        'x-fd-transient-ip': CANARY_IP,
        authorization: `Bearer ${fx.keysA1.secLive}`,
      },
      payload: {
        triggerType: 'form_submit',
        transientPii: { phone: CANARY_PHONE, email: CANARY_EMAIL },
        context: { utmSource: 'yandex', utmMedium: 'cpc', utmCampaign: 'cmp_test' },
      },
    });
    expect(rVerify.statusCode).toBe(200);

    // P-05: Seed real cross-tenant phone reputation in HotState so NextJS B2B flow triggers FlashCall step-up
    const gtgHashes = hashZeroPii({
      phone: CANARY_PHONE,
      tenantPepper: fx.config.defaultTenantPepper,
      globalPepper: fx.config.globalPepper,
    });
    for (const tId of ['other-tenant-1', 'other-tenant-2', 'other-tenant-3']) {
      await fx.hotState.recordGlobalPhoneTenant(gtgHashes.globalPhoneHmac!, tId, 172_800);
    }
    const rFlash = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, { asnType: 'datacenter' }, fx.nowMs()),
        'x-fd-transient-ip': CANARY_IP,
        authorization: `Bearer ${fx.keysA1.secLive}`,
      },
      payload: {
        triggerType: 'form_submit',
        transientPii: { phone: CANARY_PHONE, email: CANARY_EMAIL },
      },
    });
    expect(rFlash.statusCode).toBe(200);
    expect(rFlash.json().verdict).toBe('challenge');
    expect(rFlash.json().challenge?.provider).toBe('flashcall_sms');
    expect(flashCallReceivedPhone).toBe(CANARY_PHONE);

    // P-04: POST /v1/challenge/resume with SmartCaptcha + X-FD-Transient-IP
    const scPending = generatePendingToken();
    await fx.hotState.setPending({
      pendingToken: scPending,
      projectId: fx.projectA1.id,
      tenantId: fx.tenantA1.id,
      flowVersionId: 'fv-b2b-a1-v1',
      nodeId: 'ch_smartcaptcha',
      deviceId: generateDeviceId(),
      clusterId: 'fd_cls_0123456789abcdef',
      decisionId: 'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8YZ',
      executedNodeIds: ['trig_submit'],
      payloadHashes: {},
      expiresAt: new Date(fx.nowMs() + 600_000).toISOString(),
    });
    const rSc = await fx.app.inject({
      method: 'POST',
      url: '/v1/challenge/resume',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
        'x-fd-transient-ip': CANARY_IP,
        authorization: `Bearer ${fx.keysA1.pubLive}`,
        origin: 'https://client.ru',
      },
      payload: {
        pendingToken: scPending,
        provider: 'smartcaptcha',
        providerResponse: { token: CANARY_SMART_TOKEN },
      },
    });
    expect(rSc.statusCode).toBe(200);
    expect(smartCaptchaReceivedIp).toBe(CANARY_IP);

    // P-06: Telegram /start callback
    const tgPending = generatePendingToken();
    await fx.hotState.setPending({
      pendingToken: tgPending,
      projectId: fx.projectA1.id,
      tenantId: fx.tenantA1.id,
      flowVersionId: 'fv-b2b-a1-v1',
      nodeId: 'ch_smartcaptcha',
      deviceId: generateDeviceId(),
      clusterId: 'fd_cls_0123456789abcdef',
      decisionId: 'fd_dec_01JFX9K2M4P6Q8R0S2T4V6W8Y0',
      executedNodeIds: ['trig_submit'],
      payloadHashes: {},
      expiresAt: new Date(fx.nowMs() + 600_000).toISOString(),
    });
    const rTg = await fx.app.inject({
      method: 'POST',
      url: `/v1/webhooks/telegram/${fx.tenantA1.slug}/${TEST_TG_SECRET}`,
      payload: {
        update_id: 1,
        message: {
          text: `/start fd_${tgPending}`,
          from: { id: CANARY_TG_USER_ID },
          chat: { id: CANARY_TG_USER_ID },
        },
      },
    });
    expect(rTg.statusCode).toBe(200);
    expect(rTg.json().resumed).toBe(true);

    // P-02a: Tilda urlencoded inbound ALLOW
    const rTildaOk = await fx.app.inject({
      method: 'POST',
      url: `/v1/inbound/${fx.projectA1.slug}/${TEST_INBOUND_SECRET}`,
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({
        Name: CANARY_NAME,
        Phone: CANARY_PHONE,
        Email: CANARY_EMAIL,
        utm_source: 'yandex',
        utm_medium: 'cpc',
      }).toString(),
    });
    expect(rTildaOk.statusCode).toBe(200);

    // P-02b: Marquiz JSON inbound ALLOW
    const rMarquizOk = await fx.app.inject({
      method: 'POST',
      url: `/v1/inbound/${fx.projectA1.slug}/${TEST_INBOUND_SECRET}`,
      payload: {
        contacts: { name: CANARY_NAME, phone: CANARY_PHONE, email: CANARY_EMAIL },
        extra: { utm_source: 'vk', utm_medium: 'cpc' },
      },
    });
    expect(rMarquizOk.statusCode).toBe(200);

    // P-03: CRM-down 502 retry path (Tilda + Marquiz)
    forceCrm502 = true;
    const beforeRetries = crmCallCount;
    const rTilda502 = await fx.app.inject({
      method: 'POST',
      url: `/v1/inbound/${fx.projectA1.slug}/${TEST_INBOUND_SECRET}`,
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({
        Name: CANARY_NAME,
        Phone: CANARY_PHONE,
        Email: CANARY_EMAIL,
      }).toString(),
    });
    expect(rTilda502.statusCode).toBe(502);
    expect(crmCallCount - beforeRetries).toBe(4); // initial + 3 retries

    const rMarquiz502 = await fx.app.inject({
      method: 'POST',
      url: `/v1/inbound/${fx.projectA1.slug}/${TEST_INBOUND_SECRET}`,
      payload: {
        contacts: { name: CANARY_NAME, phone: CANARY_PHONE, email: CANARY_EMAIL },
      },
    });
    expect(rMarquiz502.statusCode).toBe(502);

    // Dump 100% of ALL stores + logger + audit events + 502 responses
    const storeDump = fx.dumpAllStores();
    const logDump = fx.logger.rawText();
    const extraSecrets = [
      fx.keysA1.secLive,
      fx.keysA1.secTest,
      TEST_INBOUND_SECRET,
      TEST_OUTBOUND_SECRET,
      TEST_TG_SECRET,
      TEST_SMARTCAPTCHA_SECRET,
      TEST_FLASHCALL_CRED,
    ];

    assertZeroCanaries('InMemory Stores + AuditEvents', storeDump, extraSecrets);
    assertZeroCanaries('Captured Fastify Logger', logDump, extraSecrets);
    assertZeroCanaries('Tilda 502 Response', rTilda502.body, extraSecrets);
    assertZeroCanaries('Marquiz 502 Response', rMarquiz502.body, extraSecrets);
    assertZeroCanaries('Telegram Response', rTg.body, extraSecrets);
  });

  it('P-07 [ADVERSARIAL]: forced unhandled error message with name/landline/IPv4/email/key MUST scrub ALL canaries', async () => {
    fx = await createTestFixture();

    // Register a test-only route BEFORE calling ready? No, create a dedicated app with throwing route.
    await fx.app.close();

    const logChunks: string[] = [];
    const sink = new Writable({
      write(chunk, _enc, cb) {
        logChunks.push(chunk.toString('utf8'));
        cb();
      },
    });
    const config = makeTestConfig();
    const controlPlane = new InMemoryControlPlaneStore();
    const hotState = new InMemoryHotStateStore();
    const telemetry = new InMemoryTelemetryStore();
    const secKey = generateApiKey('secret', 'live').plaintext;

    // Note: Fastify accepts logger.stream via pino options
    const app = await createApp({
      config,
      controlPlane,
      hotState,
      telemetry,
    });
    // Trigger error via real error handler by injecting a failing route on a child plugin
    const capLogger = fx.logger;
    capLogger.clear();
    await app.close();

    const fx2 = await createTestFixture({
      configOverrides: { logLevel: 'trace' },
    });
    fx = fx2;
    // Inject invalid JSON containing every canary string (hits Fastify's JSON parser error path!)
    const rBadJson = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
        authorization: `Bearer ${fx.keysA1.secLive}`,
        'content-type': 'application/json',
      },
      payload: `{"name":"${CANARY_NAME}","phone":"${CANARY_PHONE}","landline":"${CANARY_LANDLINE}","ip":"${CANARY_IP}","email":"${CANARY_EMAIL}", BROKEN`,
    });
    expect(rBadJson.statusCode).toBe(400);

    // Also trigger error handler directly with a message containing CANARY_NAME, CANARY_LANDLINE, CANARY_IP, CANARY_PHONE, CANARY_EMAIL, secKey
    fx.app.log.info('sep');
    const throwingControlPlane = new InMemoryControlPlaneStore();
    const origGetApiKeyByHash = throwingControlPlane.getApiKeyByHash.bind(throwingControlPlane);
    throwingControlPlane.getApiKeyByHash = async () => {
      throw new Error(
        `DB crash for ${CANARY_NAME} phone=${CANARY_PHONE} landline=${CANARY_LANDLINE} ip=${CANARY_IP} email=${CANARY_EMAIL} key=${secKey}`
      );
    };
    void origGetApiKeyByHash;

    const fx3Logs: string[] = [];
    const pinoOpts = createZeroPiiLoggerOptions('debug');
    void pinoOpts;
    void sink;
    void logChunks;

    const errApp = await createApp({
      config,
      controlPlane: throwingControlPlane,
      hotState,
      telemetry,
      loggerInstance: fx.logger.logger,
      now: fx.nowMs,
    });
    await errApp.ready();
    const rErr = await errApp.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
        authorization: `Bearer ${secKey}`,
      },
      payload: { triggerType: 'form_submit' },
    });
    expect(rErr.statusCode).toBe(500);
    expect(rErr.json().error).toBe('INTERNAL_SERVER_ERROR');
    await errApp.close();

    const combinedLogs = fx.logger.rawText() + '\n' + fx3Logs.join('\n');
    const leaked = [...ALL_CANARIES, secKey].filter((c) => combinedLogs.includes(c));
    expect(leaked, `Leaked canaries in error/JSON logs: ${JSON.stringify(leaked)}`).toEqual([]);
  });

  it('P-01b [PRODUCTION PINO]: default createZeroPiiLoggerOptions stream audit (invalid JSON, error handler, inbound 502)', async () => {
    const chunks: string[] = [];
    const dest = new Writable({
      write(chunk, _enc, cb) {
        chunks.push(chunk.toString('utf8'));
        cb();
      },
    });
    const config = makeTestConfig({ logLevel: 'trace' });
    const controlPlane = new InMemoryControlPlaneStore();
    const hotState = new InMemoryHotStateStore();
    const telemetry = new InMemoryTelemetryStore();
    const nowIso = new Date().toISOString();
    await controlPlane.upsertAgency({
      id: 'ag-p', name: 'Ag', brandDomain: null, brandLogoUrl: null, themeJson: {}, createdAt: nowIso,
    });
    await controlPlane.upsertTenant({
      id: 'tn-p', agencyId: 'ag-p', name: 'Tn', slug: 'tn-p', globalThreatOptIn: false, tenantHmacPepperRef: 'default', status: 'active', createdAt: nowIso,
    });
    await controlPlane.upsertProject({
      id: 'pr-p', tenantId: 'tn-p', name: 'Pr', slug: 'pr-p', allowedOrigins: ['https://client.ru'], cnameHost: null, failMode: 'fail_closed', avgCpaRub: 1000, activeFlowVersionId: null, shadowFlowVersionId: null, createdAt: nowIso,
    });
    const secKey = generateApiKey('secret', 'live');
    await controlPlane.upsertApiKey({
      id: 'ak-p', projectId: 'pr-p', keyType: 'secret', env: 'live', keyPrefix: secKey.prefix, keyHash: secKey.hash, label: 's', lastUsedAt: null, revokedAt: null, createdAt: nowIso,
    });
    await controlPlane.upsertWebhookEndpoint({
      id: 'wh-in-p', projectId: 'pr-p', direction: 'inbound', name: 'in', targetUrl: null, inboundSource: 'tilda', signingSecretRef: 'vault:inbound_a', fieldMappingJson: {}, enabled: true, createdAt: nowIso,
    });
    await controlPlane.upsertWebhookEndpoint({
      id: 'wh-out-p', projectId: 'pr-p', direction: 'outbound', name: 'out', targetUrl: 'https://crm.down.ru/hook', inboundSource: null, signingSecretRef: 'vault:outbound_a', fieldMappingJson: {}, enabled: true, createdAt: nowIso,
    });

    // Build Fastify using real createZeroPiiLoggerOptions piped to memory Writable
    const Fastify = (await import('fastify')).default;
    const pino = (await import('pino')).default;
    const pinoOpts = createZeroPiiLoggerOptions('trace');
    const realLogger = pino(pinoOpts as unknown as Record<string, unknown>, dest);

    const app = await createApp({
      config,
      controlPlane,
      hotState,
      telemetry,
      loggerInstance: realLogger as unknown as Parameters<typeof createApp>[0]['loggerInstance'],
      fetchImpl: async () => new Response('down', { status: 503 }),
      sleep: async () => {},
    });
    await app.ready();

    // 1. /v1/verify with canaries
    await app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, Date.now()),
        'x-fd-transient-ip': CANARY_IP,
        authorization: `Bearer ${secKey.plaintext}`,
      },
      payload: { triggerType: 'form_submit', transientPii: { phone: CANARY_PHONE, email: CANARY_EMAIL } },
    });

    // 2. /v1/inbound 502 CRM-down path
    const r502 = await app.inject({
      method: 'POST',
      url: `/v1/inbound/pr-p/${TEST_INBOUND_SECRET}`,
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: new URLSearchParams({ Name: CANARY_NAME, Phone: CANARY_PHONE, Email: CANARY_EMAIL }).toString(),
    });
    expect(r502.statusCode).toBe(502);

    // 3. Invalid JSON body with canaries
    await app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, Date.now()),
        authorization: `Bearer ${secKey.plaintext}`,
        'content-type': 'application/json',
      },
      payload: `{"name":"${CANARY_NAME}","phone":"${CANARY_PHONE}","landline":"${CANARY_LANDLINE}","ip":"${CANARY_IP}","email":"${CANARY_EMAIL}", BROKEN`,
    });

    // 4. Forced unhandled error containing name, landline, IPv4, 10-digit phone, mobile, email, key
    const throwCp = new InMemoryControlPlaneStore();
    throwCp.getApiKeyByHash = async () => {
      throw new Error(
        `DB crash for ${CANARY_NAME} phone=${CANARY_PHONE} phone10=${CANARY_PHONE_10} landline=${CANARY_LANDLINE} ip=${CANARY_IP} email=${CANARY_EMAIL} key=${secKey.plaintext}`
      );
    };
    const errChunks: string[] = [];
    const errDest = new Writable({
      write(chunk, _enc, cb) {
        errChunks.push(chunk.toString('utf8'));
        cb();
      },
    });
    const errLogger = pino(createZeroPiiLoggerOptions('trace') as unknown as Record<string, unknown>, errDest);
    const errApp = await createApp({
      config,
      controlPlane: throwCp,
      hotState,
      telemetry,
      loggerInstance: errLogger as unknown as Parameters<typeof createApp>[0]['loggerInstance'],
    });
    await errApp.ready();
    await errApp.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, Date.now()),
        authorization: `Bearer ${secKey.plaintext}`,
      },
      payload: { triggerType: 'form_submit' },
    });
    await errApp.close();

    await app.close();
    const logOut = chunks.join('') + '\n' + errChunks.join('');
    const leaked = [...ALL_CANARIES, secKey.plaintext, TEST_INBOUND_SECRET].filter((c) => logOut.includes(c));
    expect(leaked, `Leaked in real Pino + createZeroPiiLoggerOptions logs: ${JSON.stringify(leaked)}`).toEqual([]);
  });

  it('P-07b: createZeroPiiLoggerOptions strips inbound webhook secret & query string from logged URL', () => {
    const opts = createZeroPiiLoggerOptions('info');
    const reqSerializer = opts.serializers?.req as (req: {
      method: string;
      url: string;
      headers: Record<string, unknown>;
    }) => { method: string; url: string; headers: Record<string, string> };

    const out = reqSerializer({
      method: 'POST',
      url: `/v1/inbound/landing-a1/${TEST_INBOUND_SECRET}?phone=${encodeURIComponent(CANARY_PHONE)}`,
      headers: {
        'x-fd-transient-ip': CANARY_IP,
        authorization: `Bearer ${TEST_OUTBOUND_SECRET}`,
        cookie: 'fd_admin_token=secret123',
        'content-type': 'application/json',
      },
    });
    const serialized = JSON.stringify(out);
    expect(serialized).not.toContain(TEST_INBOUND_SECRET);
    expect(serialized).not.toContain(CANARY_PHONE);
    expect(serialized).not.toContain(CANARY_IP);
    expect(serialized).not.toContain(TEST_OUTBOUND_SECRET);
    expect(serialized).not.toContain('secret123');
    expect(out.url).toBe('/v1/inbound/landing-a1/[REDACTED]');
  });

  it('P-07c [SPEC CHECK]: FlashCall initiate must not persist raw phone in pendingState', async () => {
    fx = await createTestFixture({
      useNextB2bBlueprint: true,
      globalThreatOptIn: true,
      fetchImpl: async () =>
        new Response(JSON.stringify({ status: 'ok', call_id: 'fc_1' }), { status: 200 }),
    });
    await seedWebhookAndStepUps(fx);
    const gtgHashes = hashZeroPii({
      phone: CANARY_PHONE,
      tenantPepper: fx.config.defaultTenantPepper,
      globalPepper: fx.config.globalPepper,
    });
    for (const tId of ['other-t1', 'other-t2', 'other-t3']) {
      await fx.hotState.recordGlobalPhoneTenant(gtgHashes.globalPhoneHmac!, tId, 172_800);
    }
    const res = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
        authorization: `Bearer ${fx.keysA1.secLive}`,
      },
      payload: {
        triggerType: 'form_submit',
        transientPii: { phone: CANARY_PHONE },
      },
    });
    expect(res.statusCode).toBe(200);
    const pendingToken = res.json().challenge?.pendingToken;
    expect(pendingToken).toBeTruthy();
    const pending = await fx.hotState.getPending(pendingToken);
    expect(JSON.stringify(pending)).not.toContain(CANARY_PHONE);
    expect(JSON.stringify(pending)).not.toContain(CANARY_PHONE_10);
  });

  void randomUUID;
  void cloneBlueprintToFlow;
  void computeCompiledHash;
  void NEXTJS_B2B_FORM_BLUEPRINT;
});
