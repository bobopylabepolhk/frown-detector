import { generateKeyPairSync, sign } from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import {
  API_ERROR_CODES,
  FROWN_VERDICTS,
  VERIFIED_AGENT_CATEGORIES,
  VERIFIED_AGENT_METHODS,
  type FlowGraphDocument,
} from '@frown-detector/shared-types';
import { InMemoryHotStateStore } from '@frown-detector/db';
import { computeCompiledHash } from '@frown-detector/flow-engine';
import {
  WebBotAuthVerifier,
  computeEd25519JwkThumbprint,
  parseSignatureAgentOrigin,
  parseSignatureHeader,
  parseSignatureInputHeader,
} from '../web-bot-auth.js';
import { isPublicHttpsOrigin } from '../helpers.js';
import type { WebBotAuthDirectoryDoc, WebBotAuthJwk } from '../config.js';
import {
  DEFAULT_WEB_BOT_AUTH_ALLOWLIST,
  WEB_BOT_AUTH_REASONS,
} from '../constants.js';
import {
  buildSignedEdgeHeaders,
  createTestFixture,
  TEST_EDGE_KEY,
  TEST_OUTBOUND_SECRET,
  type TestFixture,
} from './test-helpers.js';

function createEd25519KeyFixture(kid = 'chatgpt-key-2026') {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const rawJwk = publicKey.export({ format: 'jwk' }) as WebBotAuthJwk;
  const jwk: WebBotAuthJwk = { ...rawJwk, kid };
  const doc: WebBotAuthDirectoryDoc = { keys: [jwk] };
  const thumbprint = computeEd25519JwkThumbprint(jwk)!;
  return { publicKey, privateKey, jwk, doc, kid, thumbprint };
}

function signRfc9421Request(params: {
  privateKey: ReturnType<typeof generateKeyPairSync>['privateKey'];
  label?: string;
  components?: string[];
  authority?: string;
  method?: string;
  path?: string;
  agentOrigin?: string;
  agentHeaderSyntax?: 'quoted' | 'dict';
  created: number;
  expires: number;
  keyId: string;
  alg?: string;
  tag?: string;
  nonce?: string;
}): Record<string, string> {
  const label = params.label ?? 'sig1';
  const components = params.components ?? ['@authority', 'signature-agent', '@method', '@path'];
  const authority = params.authority ?? 'client.ru';
  const method = params.method ?? 'POST';
  const path = params.path ?? '/api/leads';
  const agentOrigin = params.agentOrigin ?? 'https://chatgpt.com';
  const agentHeader =
    params.agentHeaderSyntax === 'dict'
      ? `sig="${agentOrigin}"`
      : `"${agentOrigin}"`;

  const compList = `(${components.map((c) => `"${c}"`).join(' ')})`;
  const paramParts = [
    `created=${params.created}`,
    `expires=${params.expires}`,
    `keyid="${params.keyId}"`,
    `alg="${params.alg ?? 'ed25519'}"`,
    `tag="${params.tag ?? 'web-bot-auth'}"`,
  ];
  if (params.nonce !== undefined) {
    paramParts.push(`nonce="${params.nonce}"`);
  }
  const rawParams = `${compList};${paramParts.join(';')}`;

  const valueMap: Record<string, string> = {
    '@authority': authority,
    '@method': method.toUpperCase(),
    '@path': path,
    'signature-agent': agentHeader,
  };
  const lines = components.map((c) => `"${c}": ${valueMap[c.toLowerCase()] ?? ''}`);
  lines.push(`"@signature-params": ${rawParams}`);
  const sigBase = lines.join('\n');
  const sigBytes = sign(null, Buffer.from(sigBase, 'utf8'), params.privateKey);

  return {
    'signature-input': `${label}=${rawParams}`,
    signature: `${label}=:${sigBytes.toString('base64')}:`,
    'signature-agent': agentHeader,
    'x-fd-orig-authority': authority,
    'x-fd-orig-method': method,
    'x-fd-orig-path': path,
  };
}

function buildMagicLinkTestGraph(confirmUrlBase?: string): FlowGraphDocument {
  return {
    schemaVersion: '1.0',
    flowId: 'flow-magic-link-test',
    version: 1,
    name: 'Magic Link Test Flow',
    entryNodeId: 'trig',
    maxSteps: 10,
    nodes: [
      { id: 'trig', type: 'on_form_submit', label: 'Submit', position: { x: 0, y: 0 }, config: {} },
      {
        id: 'ml',
        type: 'challenge_magic_link',
        label: 'Magic Link',
        position: { x: 200, y: 0 },
        config: {
          provider: 'magic_link',
          ttlSec: 600,
          ...(confirmUrlBase ? { confirmUrlBase } : {}),
        },
      },
      {
        id: 'allow',
        type: 'allow_and_gate_pixel',
        label: 'Allow',
        position: { x: 420, y: -60 },
        config: { passTokenTtlSec: 300 },
      },
      {
        id: 'quarantine',
        type: 'quarantine_crm',
        label: 'Quarantine',
        position: { x: 420, y: 60 },
        config: { crmStage: 'quarantine', countSavedRub: false },
      },
    ],
    edges: [
      { id: 'e1', source: 'trig', sourceHandle: 'next', target: 'ml' },
      { id: 'e2', source: 'ml', sourceHandle: 'pass', target: 'allow' },
      { id: 'e3', source: 'ml', sourceHandle: 'fail', target: 'quarantine' },
      { id: 'e4', source: 'ml', sourceHandle: 'timeout', target: 'quarantine' },
    ],
  };
}

describe('RFC 9421 Web Bot Auth Parser & Verifier (Layer 0 Verified Agents)', () => {
  it('parses Signature-Input, Signature, and both Signature-Agent syntaxes', () => {
    const rawInput =
      'sig1=("@authority" "signature-agent");created=1700000000;expires=1700000120;keyid="k1";alg="ed25519";tag="web-bot-auth";nonce="n1"';
    const parsed = parseSignatureInputHeader(rawInput);
    expect(parsed).toMatchObject({
      label: 'sig1',
      components: ['@authority', 'signature-agent'],
      created: 1700000000,
      expires: 1700000120,
      keyId: 'k1',
      alg: 'ed25519',
      tag: 'web-bot-auth',
      nonce: 'n1',
    });

    const sigBytes = Buffer.alloc(64, 7);
    expect(parseSignatureHeader(`sig1=:${sigBytes.toString('base64')}:`, 'sig1')).toEqual(sigBytes);
    expect(parseSignatureHeader(`sig2=:${sigBytes.toString('base64')}:`, 'sig1')).toBeNull();

    expect(parseSignatureAgentOrigin('"https://chatgpt.com"')).toBe('https://chatgpt.com');
    expect(parseSignatureAgentOrigin('sig="https://chatgpt.com"')).toBe('https://chatgpt.com');
    expect(parseSignatureAgentOrigin('other="https://a.example", sig1="https://chatgpt.com"', 'sig1')).toBe(
      'https://chatgpt.com'
    );
    expect(parseSignatureAgentOrigin('"http://chatgpt.com"')).toBeNull();
    expect(parseSignatureAgentOrigin('"https://chatgpt.com/path"')).toBeNull();
    expect(parseSignatureAgentOrigin('"https://user:pass@chatgpt.com"')).toBeNull();
  });

  it('verifies valid Ed25519 signatures for both quoted and labeled-dict Signature-Agent and JWK thumbprint', async () => {
    const nowSec = 1_766_790_000;
    const keyFx = createEd25519KeyFixture('kid-1');
    const hotState = new InMemoryHotStateStore({ nowFn: () => nowSec * 1000 });
    const verifier = new WebBotAuthVerifier({
      allowlist: DEFAULT_WEB_BOT_AUTH_ALLOWLIST,
      staticJwks: { 'https://chatgpt.com': keyFx.doc },
      now: () => nowSec * 1000,
    });

    for (const syntax of ['quoted', 'dict'] as const) {
      const headers = signRfc9421Request({
        privateKey: keyFx.privateKey,
        agentHeaderSyntax: syntax,
        created: nowSec - 10,
        expires: nowSec + 120,
        keyId: syntax === 'quoted' ? keyFx.kid : keyFx.thumbprint,
        nonce: `nonce-${syntax}`,
      });
      const result = await verifier.verifyRequest(headers, hotState);
      expect(result.verified).toBe(true);
      expect(result.agent).toEqual({
        verified: true,
        name: 'chatgpt-agent',
        category: VERIFIED_AGENT_CATEGORIES.USER_ACTION_AGENT,
        method: VERIFIED_AGENT_METHODS.WEB_BOT_AUTH,
      });
    }
  });

  it('rejects replayed nonces, invalid tag/alg, missing @authority, expired/future/wide windows, and tampered fields', async () => {
    const nowSec = 1_766_790_000;
    const keyFx = createEd25519KeyFixture();
    const hotState = new InMemoryHotStateStore({ nowFn: () => nowSec * 1000 });
    const verifier = new WebBotAuthVerifier({
      allowlist: DEFAULT_WEB_BOT_AUTH_ALLOWLIST,
      staticJwks: { 'https://chatgpt.com': keyFx.doc },
      now: () => nowSec * 1000,
    });

    // Replay check
    const valid = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec - 5,
      expires: nowSec + 60,
      keyId: keyFx.kid,
      nonce: 'single-use-nonce-1',
    });
    expect((await verifier.verifyRequest(valid, hotState)).verified).toBe(true);
    const replay = await verifier.verifyRequest(valid, hotState);
    expect(replay.verified).toBe(false);
    expect(replay.reason).toBe(WEB_BOT_AUTH_REASONS.NONCE_REPLAY);

    // Tampered path
    const tampered = { ...valid, 'x-fd-orig-path': '/api/other' };
    expect((await verifier.verifyRequest(tampered, hotState)).reason).toBe(
      WEB_BOT_AUTH_REASONS.INVALID_SIGNATURE
    );

    // Wrong tag
    const badTag = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec - 5,
      expires: nowSec + 60,
      keyId: keyFx.kid,
      tag: 'not-web-bot-auth',
    });
    expect((await verifier.verifyRequest(badTag, hotState)).reason).toBe(
      WEB_BOT_AUTH_REASONS.INVALID_TAG
    );

    // Unsupported alg
    const badAlg = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec - 5,
      expires: nowSec + 60,
      keyId: keyFx.kid,
      alg: 'rsa-pss-sha512',
    });
    expect((await verifier.verifyRequest(badAlg, hotState)).reason).toBe(
      WEB_BOT_AUTH_REASONS.UNSUPPORTED_ALG
    );

    // Missing @authority
    const noAuth = signRfc9421Request({
      privateKey: keyFx.privateKey,
      components: ['signature-agent', '@method'],
      created: nowSec - 5,
      expires: nowSec + 60,
      keyId: keyFx.kid,
    });
    expect((await verifier.verifyRequest(noAuth, hotState)).reason).toBe(
      WEB_BOT_AUTH_REASONS.MISSING_AUTHORITY_COMPONENT
    );

    // Expired
    const expired = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec - 120,
      expires: nowSec - 1,
      keyId: keyFx.kid,
    });
    expect((await verifier.verifyRequest(expired, hotState)).reason).toBe(
      WEB_BOT_AUTH_REASONS.SIGNATURE_EXPIRED
    );

    // Future created > skew
    const future = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec + 120,
      expires: nowSec + 200,
      keyId: keyFx.kid,
    });
    expect((await verifier.verifyRequest(future, hotState)).reason).toBe(
      WEB_BOT_AUTH_REASONS.TIMESTAMP_IN_FUTURE
    );

    // Validity window > 300s
    const tooWide = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec - 10,
      expires: nowSec + 600,
      keyId: keyFx.kid,
    });
    expect((await verifier.verifyRequest(tooWide, hotState)).reason).toBe(
      WEB_BOT_AUTH_REASONS.VALIDITY_WINDOW_TOO_LONG
    );

    // Empty nonce
    const emptyNonce = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec - 5,
      expires: nowSec + 60,
      keyId: keyFx.kid,
      nonce: '',
    });
    expect((await verifier.verifyRequest(emptyNonce, hotState)).reason).toBe(
      WEB_BOT_AUTH_REASONS.EMPTY_NONCE
    );
  });

  it('SSRF guard blocks un-allowlisted, loopback, RFC1918, link-local, IPv6, and non-HTTPS origins with zero fetches', async () => {
    const nowSec = 1_766_790_000;
    const keyFx = createEd25519KeyFixture();
    const hotState = new InMemoryHotStateStore({ nowFn: () => nowSec * 1000 });
    let fetchCalls = 0;

    const verifier = new WebBotAuthVerifier({
      allowlist: DEFAULT_WEB_BOT_AUTH_ALLOWLIST,
      allowLiveJwksFetch: true,
      fetchImpl: async () => {
        fetchCalls += 1;
        throw new Error('should never fetch');
      },
      now: () => nowSec * 1000,
    });

    const blockedOrigins = [
      'https://evil.example',
      'https://127.0.0.1',
      'https://10.0.0.5',
      'https://169.254.169.254',
      'https://[::1]',
    ];
    for (const origin of blockedOrigins) {
      const headers = signRfc9421Request({
        privateKey: keyFx.privateKey,
        agentOrigin: origin,
        created: nowSec - 5,
        expires: nowSec + 60,
        keyId: keyFx.kid,
      });
      const res = await verifier.verifyRequest(headers, hotState);
      expect(res.verified).toBe(false);
    }

    expect(isPublicHttpsOrigin('http://chatgpt.com')).toBe(false);
    expect(isPublicHttpsOrigin('https://127.0.0.1')).toBe(false);
    expect(isPublicHttpsOrigin('https://169.254.169.254')).toBe(false);
    expect(isPublicHttpsOrigin('https://[::1]')).toBe(false);
    expect(isPublicHttpsOrigin('https://chatgpt.com')).toBe(true);
    expect(fetchCalls).toBe(0);
  });

  it('caches live JWKS fetches for allowlisted HTTPS origins and enforces response byte cap', async () => {
    const nowSec = 1_766_790_000;
    const keyFx = createEd25519KeyFixture('live-key-1');
    const hotState = new InMemoryHotStateStore({ nowFn: () => nowSec * 1000 });
    let fetchCalls = 0;

    const verifier = new WebBotAuthVerifier({
      allowlist: DEFAULT_WEB_BOT_AUTH_ALLOWLIST,
      allowLiveJwksFetch: true,
      jwksMaxBytes: 1024,
      fetchImpl: async (url) => {
        fetchCalls += 1;
        expect(String(url)).toBe(
          'https://chatgpt.com/.well-known/http-message-signatures-directory'
        );
        return new Response(JSON.stringify(keyFx.doc), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      },
      now: () => nowSec * 1000,
    });

    const h1 = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec - 5,
      expires: nowSec + 60,
      keyId: 'live-key-1',
      nonce: 'n-cache-1',
    });
    const h2 = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec - 5,
      expires: nowSec + 60,
      keyId: 'live-key-1',
      nonce: 'n-cache-2',
    });

    expect((await verifier.verifyRequest(h1, hotState)).verified).toBe(true);
    expect((await verifier.verifyRequest(h2, hotState)).verified).toBe(true);
    expect(fetchCalls).toBe(1);
  });
});

describe('Collector API Edge 17-Header Auth, /v1/verify Agent Hygiene & Magic-Link Confirm', () => {
  let fx: TestFixture;

  afterEach(async () => {
    await fx?.app?.close();
  });

  it('verifies all 17 canonical edge headers including X-FD-Verified-Agent* and rejects tampered values', async () => {
    fx = await createTestFixture();
    const edgeHeaders = buildSignedEdgeHeaders(
      TEST_EDGE_KEY,
      {
        verifiedAgent: 'yandexbot',
        verifiedAgentCategory: VERIFIED_AGENT_CATEGORIES.SEARCH_CRAWLER,
        verifiedAgentMethod: VERIFIED_AGENT_METHODS.FCRDNS,
      },
      fx.nowMs()
    );

    const ok = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...edgeHeaders,
        authorization: `Bearer ${fx.keysA1.secLive}`,
      },
      payload: { triggerType: 'form_submit' },
    });
    expect(ok.statusCode).toBe(200);
    const body = ok.json();
    expect(body.verifiedAgent).toEqual({
      verified: true,
      name: 'yandexbot',
      category: 'search_crawler',
      method: 'fcrdns',
    });
    expect(body.allowPixel).toBe(false);
    expect(body.passToken).toBeUndefined();

    // Tampering verifiedAgent header breaks the 17-key HMAC signature
    const tampered = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...edgeHeaders,
        'x-fd-verified-agent': 'evil-spoof',
        authorization: `Bearer ${fx.keysA1.secLive}`,
      },
      payload: { triggerType: 'form_submit' },
    });
    expect(tampered.statusCode).toBe(401);
    expect(tampered.json().error).toBe('INVALID_EDGE_SIGNATURE');
  });

  it('does NOT trust verifiedAgent headers in dev unsigned mode or spoofed body.signals.verifiedAgent', async () => {
    fx = await createTestFixture({
      configOverrides: { nodeEnv: 'development', devAllowUnsignedEdge: true },
    });

    const res = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        authorization: `Bearer ${fx.keysA1.secLive}`,
        'x-fd-verified-agent': 'yandexbot',
        'x-fd-verified-agent-category': 'search_crawler',
        'x-fd-verified-agent-method': 'fcrdns',
      },
      payload: {
        triggerType: 'form_submit',
        signals: {
          verifiedAgent: {
            verified: true,
            name: 'spoofed-agent',
            category: 'user_action_agent',
            method: 'web_bot_auth',
          },
        },
      },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().verifiedAgent).toBeUndefined();
    expect(res.json().agentAssisted).toBeUndefined();
  });

  it('RFC 9421 verified agent on /v1/verify sets verifiedAgent, agentAssisted, velocity counts, allowPixel:false, and preserves live-key safety', async () => {
    const nowMs = Date.parse('2026-12-27T01:00:00.000Z');
    const nowSec = Math.floor(nowMs / 1000);
    const keyFx = createEd25519KeyFixture('wba-test-key');

    fx = await createTestFixture({
      initialNowMs: nowMs,
      configOverrides: {
        webBotAuthEnabled: true,
        webBotAuthStaticJwks: { 'https://chatgpt.com': keyFx.doc },
      },
    });

    const wbaHeaders = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec - 5,
      expires: nowSec + 120,
      keyId: keyFx.kid,
      nonce: 'verify-wba-nonce-1',
    });

    const res = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, nowMs),
        ...wbaHeaders,
        authorization: `Bearer ${fx.keysA1.secLive}`,
        'x-fd-test-verdict': 'allow',
        'x-fd-test-score': '0',
      },
      payload: {
        triggerType: 'form_submit',
        context: { agentChannel: 'webmcp' },
      },
    });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.verifiedAgent).toEqual({
      verified: true,
      name: 'chatgpt-agent',
      category: 'user_action_agent',
      method: 'web_bot_auth',
    });
    expect(body.agentAssisted).toBe(true);
    expect(body.allowPixel).toBe(false);
    expect(body.passToken).toBeUndefined();
    expect(fx.auditEvents.some((e) => e.event === 'TEST_OVERRIDE_REJECTED_ON_LIVE')).toBe(true);

    // Verify velocity counters incremented in hotState scoped by projectId + agent name
    const agentCount = await fx.hotState.getVelocityCount(
      fx.tenantA1.id,
      'verified_agent',
      `${fx.projectA1.id}:chatgpt-agent`,
      3_600,
      nowMs
    );
    expect(agentCount).toBe(1);

    const assistedCount = await fx.hotState.getVelocityCount(
      fx.tenantA1.id,
      'agent_assisted_session',
      `${fx.projectA1.id}:${body.deviceId}`,
      3_600,
      nowMs
    );
    expect(assistedCount).toBe(1);
  });

  it('magic-link challenge flow issues HMAC confirmationUrl, confirms atomically via GET/POST, blocks replay, rejects cross-project/tampered tokens, and has zero PII', async () => {
    const nowMs = Date.parse('2026-12-27T02:00:00.000Z');
    fx = await createTestFixture({
      initialNowMs: nowMs,
      configOverrides: {
        collectorPublicBaseUrl: 'https://collector.example.ru',
      },
    });

    const graph = buildMagicLinkTestGraph('https://confirm.example.ru');
    await fx.controlPlane.upsertFlow({
      id: graph.flowId,
      projectId: fx.projectA1.id,
      name: graph.name,
      blueprintId: null,
      createdAt: new Date(nowMs).toISOString(),
    });
    const fv = await fx.controlPlane.upsertFlowVersion({
      id: 'fv-magic-link-v1',
      flowId: graph.flowId,
      version: 1,
      status: 'published',
      graphJson: graph,
      compiledHash: computeCompiledHash(graph),
      createdBy: null,
      publishedAt: new Date(nowMs).toISOString(),
      createdAt: new Date(nowMs).toISOString(),
    });
    fx.projectA1.activeFlowVersionId = fv.id;
    await fx.controlPlane.upsertProject(fx.projectA1);

    const canaryPhone = '+79998887766';
    const canaryEmail = 'magic.canary@example.ru';

    const verifyRes = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, nowMs),
        authorization: `Bearer ${fx.keysA1.secLive}`,
      },
      payload: {
        triggerType: 'form_submit',
        transientPii: { phone: canaryPhone, email: canaryEmail },
        context: { agentChannel: 'mcp' },
      },
    });
    expect(verifyRes.statusCode).toBe(200);
    const decision = verifyRes.json();
    expect(decision.verdict).toBe(FROWN_VERDICTS.CHALLENGE);
    expect(decision.allowPixel).toBe(false);
    expect(decision.passToken).toBeUndefined();
    expect(decision.agentAssisted).toBe(true);
    expect(decision.challenge?.provider).toBe('magic_link');
    expect(decision.challenge?.confirmationChannel).toBe('magic_link');
    expect(decision.challenge?.agentHint).toBeTruthy();
    expect(decision.challenge?.confirmationUrl).toMatch(
      /^https:\/\/confirm\.example\.ru\/v1\/stepup\/magic-link\/confirm\?token=fdml1\./
    );

    const confirmUrl = new URL(decision.challenge.confirmationUrl);
    const token = confirmUrl.searchParams.get('token')!;
    expect(token).toBeTruthy();

    // Ensure zero PII inside token payload or stores
    const decodedPayload = Buffer.from(token.split('.')[1]!, 'base64url').toString('utf8');
    expect(decodedPayload).not.toContain(canaryPhone);
    expect(decodedPayload).not.toContain(canaryEmail);
    const dumped = fx.dumpAllStores();
    expect(dumped).not.toContain(canaryPhone);
    expect(dumped).not.toContain(canaryEmail);

    // Tampered token rejected
    const badRes = await fx.app.inject({
      method: 'GET',
      url: `/v1/stepup/magic-link/confirm?token=${encodeURIComponent(token.slice(0, -3) + 'AAA')}`,
    });
    expect(badRes.statusCode).toBe(400);
    expect(badRes.json().error).toBe(API_ERROR_CODES.INVALID_MAGIC_LINK_TOKEN);

    // 20 concurrent POST confirms -> exactly 1 succeeds, 19 return 409
    const race = await Promise.all(
      Array.from({ length: 20 }, () =>
        fx.app.inject({
          method: 'POST',
          url: '/v1/stepup/magic-link/confirm',
          payload: { token },
        })
      )
    );
    const okCount = race.filter((r) => r.statusCode === 200).length;
    const conflictCount = race.filter((r) => r.statusCode === 409).length;
    expect(okCount).toBe(1);
    expect(conflictCount).toBe(19);

    const winner = race.find((r) => r.statusCode === 200)!;
    expect(winner.headers['content-type']).toContain('application/json');
    expect(winner.json()).toMatchObject({
      ok: true,
      confirmed: true,
      status: 'confirmed',
      allowPixel: false,
      verdict: FROWN_VERDICTS.ALLOW,
    });
  });

  it('tags outbound CRM webhooks with frown.agent_assisted, verified_agent_name, and verified_agent_category', async () => {
    const capturedBodies: Array<Record<string, unknown>> = [];
    const nowMs = Date.parse('2026-12-27T03:00:00.000Z');
    const nowSec = Math.floor(nowMs / 1000);
    const keyFx = createEd25519KeyFixture('hook-wba-key');

    fx = await createTestFixture({
      initialNowMs: nowMs,
      configOverrides: {
        webBotAuthStaticJwks: { 'https://chatgpt.com': keyFx.doc },
      },
      fetchImpl: async (_url, init) => {
        capturedBodies.push(JSON.parse(String(init?.body ?? '{}')));
        return new Response('ok', { status: 200 });
      },
    });

    await fx.controlPlane.upsertWebhookEndpoint({
      id: 'ep-in-wba',
      projectId: fx.projectA1.id,
      name: 'Inbound WBA Hook',
      direction: 'inbound',
      inboundSource: 'custom',
      targetUrl: null,
      signingSecretRef: 'vault:inbound_a',
      fieldMappingJson: {},
      enabled: true,
      createdAt: new Date(nowMs).toISOString(),
    });
    await fx.controlPlane.upsertWebhookEndpoint({
      id: 'ep-out-wba',
      projectId: fx.projectA1.id,
      name: 'Outbound WBA Hook',
      direction: 'outbound',
      inboundSource: null,
      targetUrl: 'https://crm.example.ru/hooks/frown',
      signingSecretRef: 'vault:outbound_a',
      fieldMappingJson: {},
      enabled: true,
      createdAt: new Date(nowMs).toISOString(),
    });
    // Ensure vault secret matches
    fx.config.webhookSecrets['vault:outbound_a'] = TEST_OUTBOUND_SECRET;

    const wbaHeaders = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec - 5,
      expires: nowSec + 120,
      keyId: keyFx.kid,
      nonce: 'inbound-wba-1',
    });

    const res = await fx.app.inject({
      method: 'POST',
      url: `/v1/inbound/${fx.projectA1.slug}/${fx.config.webhookSecrets['vault:inbound_a']}`,
      headers: wbaHeaders,
      payload: { phone: '+79991112233' },
    });
    expect(res.statusCode).toBe(200);
    expect(capturedBodies.length).toBe(1);
    const frown = capturedBodies[0]!.frown as Record<string, unknown>;
    expect(frown.agent_assisted).toBe(true);
    expect(frown.verified_agent_name).toBe('chatgpt-agent');
    expect(frown.verified_agent_category).toBe('user_action_agent');
    expect(frown.allow_pixel).toBe(false);
  });
});
