import { generateKeyPairSync, sign } from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import {
  API_ERROR_CODES,
  FROWN_VERDICTS,
  VERIFIED_AGENT_CATEGORIES,
  VERIFIED_AGENT_METHODS,
  buildCanonicalEdgeSigningString,
  type FlowGraphDocument,
} from '@frown-detector/shared-types';
import { InMemoryHotStateStore } from '@frown-detector/db';
import { computeCompiledHash, GEO_AGENT_SAFE_BLUEPRINT, cloneBlueprintToFlow } from '@frown-detector/flow-engine';
import { hmacSha256Base64Url } from '@frown-detector/shared-types/crypto';
import { solvePow } from '@frown-detector/detection-engine';
import {
  WebBotAuthVerifier,
  computeEd25519JwkThumbprint,
  parseSignatureAgentOrigin,
} from '../web-bot-auth.js';
import { isPublicHttpsOrigin } from '../helpers.js';
import { loadConfig, type WebBotAuthDirectoryDoc, type WebBotAuthJwk } from '../config.js';
import {
  DEFAULT_WEB_BOT_AUTH_ALLOWLIST,
  WEB_BOT_AUTH_REASONS,
} from '../constants.js';
import { DefaultMagicLinkAdapter } from '../adapters/stepup.js';
import {
  buildSignedEdgeHeaders,
  createTestFixture,
  makeBotSignals,
  TEST_EDGE_KEY,
  TEST_OUTBOUND_SECRET,
  TEST_TG_SECRET,
  type TestFixture,
} from './test-helpers.js';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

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
  agentHeaderValue?: string;
  created: number;
  expires: number;
  keyId: string;
  alg?: string;
  tag?: string;
  omitTag?: boolean;
  nonce?: string;
  omitNonce?: boolean;
}): Record<string, string> {
  const label = params.label ?? 'sig1';
  const components = params.components ?? ['@authority', 'signature-agent', '@method', '@path'];
  const authority = params.authority ?? 'client.ru';
  const method = params.method ?? 'POST';
  const path = params.path ?? '/api/leads';
  const agentOrigin = params.agentOrigin ?? 'https://chatgpt.com';
  const agentHeader = params.agentHeaderValue ?? `"${agentOrigin}"`;

  const compList = `(${components.map((c) => `"${c}"`).join(' ')})`;
  const paramParts = [
    `created=${params.created}`,
    `expires=${params.expires}`,
    `keyid="${params.keyId}"`,
    `alg="${params.alg ?? 'ed25519'}"`,
  ];
  if (!params.omitTag) {
    paramParts.push(`tag="${params.tag ?? 'web-bot-auth'}"`);
  }
  if (!params.omitNonce && params.nonce !== undefined) {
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

async function activateFlow(
  fx: TestFixture,
  graph: FlowGraphDocument,
  versionId = `fv-${graph.flowId}-v1`
) {
  await fx.controlPlane.upsertFlow({
    id: graph.flowId,
    projectId: fx.projectA1.id,
    name: graph.name,
    blueprintId: null,
    createdAt: new Date(fx.nowMs()).toISOString(),
  });
  const fv = await fx.controlPlane.upsertFlowVersion({
    id: versionId,
    flowId: graph.flowId,
    version: 1,
    status: 'published',
    graphJson: graph,
    compiledHash: computeCompiledHash(graph),
    createdBy: null,
    publishedAt: new Date(fx.nowMs()).toISOString(),
    createdAt: new Date(fx.nowMs()).toISOString(),
  });
  fx.projectA1.activeFlowVersionId = fv.id;
  await fx.controlPlane.upsertProject(fx.projectA1);
  return fv;
}

function buildMagicLinkGraph(confirmUrlBase?: string): FlowGraphDocument {
  return {
    schemaVersion: '1.0',
    flowId: 'flow-adv-magic-link',
    version: 1,
    name: 'Adversarial Magic Link Flow',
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

function buildStepUpGraph(
  nodeType: 'challenge_smartcaptcha' | 'challenge_micro_ux' | 'challenge_flashcall_sms' | 'challenge_telegram_deeplink',
  provider: 'smartcaptcha' | 'micro_ux' | 'flashcall_sms' | 'telegram_deeplink'
): FlowGraphDocument {
  return {
    schemaVersion: '1.0',
    flowId: `flow-adv-${nodeType}`,
    version: 1,
    name: `Adversarial ${nodeType}`,
    entryNodeId: 'trig',
    maxSteps: 10,
    nodes: [
      { id: 'trig', type: 'on_form_submit', label: 'Submit', position: { x: 0, y: 0 }, config: {} },
      {
        id: 'step',
        type: nodeType,
        label: nodeType,
        position: { x: 200, y: 0 },
        config: { provider, ttlSec: 600 },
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
      { id: 'e1', source: 'trig', sourceHandle: 'next', target: 'step' },
      { id: 'e2', source: 'step', sourceHandle: 'pass', target: 'allow' },
      { id: 'e3', source: 'step', sourceHandle: 'fail', target: 'quarantine' },
      { id: 'e4', source: 'step', sourceHandle: 'timeout', target: 'quarantine' },
    ],
  };
}

function buildVerifiedAgentFlashCallGraph(limit = 5): FlowGraphDocument {
  return {
    schemaVersion: '1.0',
    flowId: 'flow-adv-agent-flashcall',
    version: 1,
    name: 'Agent Rate Limit Before FlashCall',
    entryNodeId: 'trig',
    maxSteps: 12,
    nodes: [
      { id: 'trig', type: 'on_form_submit', label: 'Submit', position: { x: 0, y: 0 }, config: {} },
      {
        id: 'agent_split',
        type: 'verified_agent_branch',
        label: 'Agent Split',
        position: { x: 180, y: 0 },
        config: {},
      },
      {
        id: 'vel_agent',
        type: 'velocity_gate',
        label: 'Verified Agent Cap',
        position: { x: 360, y: -60 },
        config: { dimension: 'verified_agent', limit, windowSec: 3600 },
      },
      {
        id: 'fc',
        type: 'challenge_flashcall_sms',
        label: 'FlashCall',
        position: { x: 560, y: -60 },
        config: { provider: 'flashcall_zvonok', ttlSec: 600 },
      },
      {
        id: 'quarantine_rl',
        type: 'quarantine_crm',
        label: 'Rate Limited',
        position: { x: 560, y: 60 },
        config: { crmStage: 'quarantine_agent_rate_limit', countSavedRub: false },
      },
      {
        id: 'allow',
        type: 'allow_and_gate_pixel',
        label: 'Allow',
        position: { x: 760, y: -60 },
        config: { passTokenTtlSec: 300 },
      },
    ],
    edges: [
      { id: 'e1', source: 'trig', sourceHandle: 'next', target: 'agent_split' },
      { id: 'e2', source: 'agent_split', sourceHandle: 'user_action_agent', target: 'vel_agent' },
      { id: 'e3', source: 'agent_split', sourceHandle: 'geo_crawler', target: 'allow' },
      { id: 'e4', source: 'agent_split', sourceHandle: 'ad_verifier', target: 'allow' },
      { id: 'e5', source: 'agent_split', sourceHandle: 'unverified', target: 'allow' },
      { id: 'e6', source: 'vel_agent', sourceHandle: 'ok', target: 'fc' },
      { id: 'e7', source: 'vel_agent', sourceHandle: 'exceeded', target: 'quarantine_rl' },
      { id: 'e8', source: 'fc', sourceHandle: 'pass', target: 'allow' },
      { id: 'e9', source: 'fc', sourceHandle: 'fail', target: 'quarantine_rl' },
      { id: 'e10', source: 'fc', sourceHandle: 'timeout', target: 'quarantine_rl' },
    ],
  };
}

// ---------------------------------------------------------------------------
// 1. RFC 9421 Web Bot Auth Adversarial Tests
// ---------------------------------------------------------------------------

describe('Agent-Safe Verification Adversarial — 1. RFC 9421 Web Bot Auth', () => {
  let fx: TestFixture | undefined;

  afterEach(async () => {
    await fx?.app?.close();
    fx = undefined;
  });

  it('WBA-01: rejects self-signed Sybil domain with valid Ed25519 signature & matching JWKS when not allowlisted', async () => {
    const nowSec = 1_766_790_000;
    const sybilKey = createEd25519KeyFixture('sybil-key');
    const hotState = new InMemoryHotStateStore({ nowFn: () => nowSec * 1000 });
    let fetchCalls = 0;

    const verifier = new WebBotAuthVerifier({
      allowlist: DEFAULT_WEB_BOT_AUTH_ALLOWLIST,
      staticJwks: { 'https://sybil-agent.example': sybilKey.doc },
      allowLiveJwksFetch: true,
      fetchImpl: async () => {
        fetchCalls += 1;
        return new Response(JSON.stringify(sybilKey.doc), { status: 200 });
      },
      now: () => nowSec * 1000,
    });

    const headers = signRfc9421Request({
      privateKey: sybilKey.privateKey,
      agentOrigin: 'https://sybil-agent.example',
      created: nowSec - 5,
      expires: nowSec + 60,
      keyId: sybilKey.kid,
      nonce: 'sybil-nonce-1',
    });

    const result = await verifier.verifyRequest(headers, hotState);
    expect(result.verified).toBe(false);
    expect(result.reason).toBe(WEB_BOT_AUTH_REASONS.ORIGIN_NOT_ALLOWLISTED);
    expect(fetchCalls).toBe(0);
  });

  it('WBA-02: blocks SSRF vectors via Signature-Agent (loopback, metadata, RFC1918, IPv6, userinfo, query, fragment, traversal, port)', async () => {
    const nowSec = 1_766_790_000;
    const keyFx = createEd25519KeyFixture();
    const hotState = new InMemoryHotStateStore({ nowFn: () => nowSec * 1000 });
    let fetchCalls = 0;

    const verifier = new WebBotAuthVerifier({
      allowlist: {
        ...DEFAULT_WEB_BOT_AUTH_ALLOWLIST,
        'https://127.0.0.1': { name: 'bad-loopback', category: 'user_action_agent' },
        'https://169.254.169.254': { name: 'bad-meta', category: 'user_action_agent' },
        'https://10.0.0.1': { name: 'bad-rfc1918', category: 'user_action_agent' },
        'https://[::1]': { name: 'bad-v6', category: 'user_action_agent' },
        'https://[::ffff:127.0.0.1]': { name: 'bad-v4mapped', category: 'user_action_agent' },
        'https://localhost': { name: 'bad-localhost', category: 'user_action_agent' },
        'https://metadata.google.internal': { name: 'bad-gcp', category: 'user_action_agent' },
      },
      allowLiveJwksFetch: true,
      fetchImpl: async () => {
        fetchCalls += 1;
        throw new Error('SSRF fetch attempted!');
      },
      now: () => nowSec * 1000,
    });

    const vectors = [
      'http://127.0.0.1',
      'https://127.0.0.1',
      'https://169.254.169.254',
      'https://10.0.0.1',
      'https://[::1]',
      'https://[::ffff:127.0.0.1]',
      'https://0x7f000001',
      'https://2130706433',
      'https://localhost',
      'https://metadata.google.internal',
      'https://user:pass@chatgpt.com',
      'https://chatgpt.com?foo=bar',
      'https://chatgpt.com#frag',
      'https://chatgpt.com/../admin',
      'https://chatgpt.com/subdir',
      'https://chatgpt.com:8443',
    ];

    for (const v of vectors) {
      const headers = signRfc9421Request({
        privateKey: keyFx.privateKey,
        agentOrigin: v,
        created: nowSec - 5,
        expires: nowSec + 60,
        keyId: keyFx.kid,
      });
      const res = await verifier.verifyRequest(headers, hotState);
      expect(res.verified, `vector must be rejected: ${v}`).toBe(false);
    }
    expect(fetchCalls).toBe(0);
  });

  it('WBA-02b [SECURITY]: isPublicHttpsOrigin must block trailing-dot localhost. and metadata.google.internal.', () => {
    expect(isPublicHttpsOrigin('https://localhost.')).toBe(false);
    expect(isPublicHttpsOrigin('https://sub.localhost.')).toBe(false);
    expect(isPublicHttpsOrigin('https://metadata.google.internal.')).toBe(false);
    expect(isPublicHttpsOrigin('https://internal.local.')).toBe(false);
  });

  it('WBA-03: passes redirect="error" and rejects 302 redirect to loopback without caching', async () => {
    const nowSec = 1_766_790_000;
    const keyFx = createEd25519KeyFixture('redir-key');
    const hotState = new InMemoryHotStateStore({ nowFn: () => nowSec * 1000 });
    let seenRedirectMode: string | undefined;
    let calls = 0;

    const verifier = new WebBotAuthVerifier({
      allowlist: DEFAULT_WEB_BOT_AUTH_ALLOWLIST,
      allowLiveJwksFetch: true,
      fetchImpl: async (_url, init) => {
        calls += 1;
        seenRedirectMode = init?.redirect;
        if (calls === 1) {
          return new Response(null, {
            status: 302,
            headers: { location: 'http://127.0.0.1/.well-known/http-message-signatures-directory' },
          });
        }
        return new Response(JSON.stringify(keyFx.doc), { status: 200 });
      },
      now: () => nowSec * 1000,
    });

    const headers = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec - 5,
      expires: nowSec + 60,
      keyId: 'redir-key',
      nonce: 'n-redir-1',
    });

    const res1 = await verifier.verifyRequest(headers, hotState);
    expect(res1.verified).toBe(false);
    expect(res1.reason).toBe(WEB_BOT_AUTH_REASONS.JWKS_UNAVAILABLE);
    expect(seenRedirectMode).toBe('error');

    // Cache was not poisoned by the 302; next valid response succeeds
    const res2 = await verifier.verifyRequest(headers, hotState);
    expect(res2.verified).toBe(true);
    expect(calls).toBe(2);
  });

  it('WBA-04: rejects oversized JWKS (>64KB) for both Content-Length and spoofed chunked stream', async () => {
    const nowSec = 1_766_790_000;
    const keyFx = createEd25519KeyFixture('big-key');
    const hotState = new InMemoryHotStateStore({ nowFn: () => nowSec * 1000 });
    const bigPayload = JSON.stringify({ keys: [keyFx.jwk], pad: 'A'.repeat(70_000) });

    // Case 1: honest oversized Content-Length
    const v1 = new WebBotAuthVerifier({
      allowlist: DEFAULT_WEB_BOT_AUTH_ALLOWLIST,
      allowLiveJwksFetch: true,
      fetchImpl: async () =>
        new Response(bigPayload, {
          status: 200,
          headers: { 'content-length': String(bigPayload.length) },
        }),
      now: () => nowSec * 1000,
    });
    const h = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec - 5,
      expires: nowSec + 60,
      keyId: 'big-key',
    });
    expect((await v1.verifyRequest(h, hotState)).reason).toBe(WEB_BOT_AUTH_REASONS.JWKS_UNAVAILABLE);

    // Case 2: spoofed small Content-Length with chunked body > 64KB
    const v2 = new WebBotAuthVerifier({
      allowlist: DEFAULT_WEB_BOT_AUTH_ALLOWLIST,
      allowLiveJwksFetch: true,
      fetchImpl: async () => {
        const enc = new TextEncoder();
        const stream = new ReadableStream({
          start(controller) {
            controller.enqueue(enc.encode(bigPayload.slice(0, 40_000)));
            controller.enqueue(enc.encode(bigPayload.slice(40_000)));
            controller.close();
          },
        });
        return new Response(stream, {
          status: 200,
          headers: { 'content-length': '10' },
        });
      },
      now: () => nowSec * 1000,
    });
    expect((await v2.verifyRequest(h, hotState)).reason).toBe(WEB_BOT_AUTH_REASONS.JWKS_UNAVAILABLE);
  });

  it('WBA-05: rejects framing, label mismatch, alg/tag downgrade, timestamp boundary, duplicate headers, and tampered signature/method/path', async () => {
    const nowSec = 1_766_790_000;
    const keyFx = createEd25519KeyFixture('matrix-key');
    const hotState = new InMemoryHotStateStore({ nowFn: () => nowSec * 1000 });
    const verifier = new WebBotAuthVerifier({
      allowlist: DEFAULT_WEB_BOT_AUTH_ALLOWLIST,
      staticJwks: { 'https://chatgpt.com': keyFx.doc },
      now: () => nowSec * 1000,
    });

    const base = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec - 5,
      expires: nowSec + 60,
      keyId: 'matrix-key',
      nonce: 'matrix-1',
    });

    // Missing tag
    const noTag = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec - 5,
      expires: nowSec + 60,
      keyId: 'matrix-key',
      omitTag: true,
    });
    expect((await verifier.verifyRequest(noTag, hotState)).verified).toBe(false);

    // hmac-sha256 alg
    const hmacAlg = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec - 5,
      expires: nowSec + 60,
      keyId: 'matrix-key',
      alg: 'hmac-sha256',
    });
    expect((await verifier.verifyRequest(hmacAlg, hotState)).reason).toBe(
      WEB_BOT_AUTH_REASONS.UNSUPPORTED_ALG
    );

    // Duplicate @authority
    const dupAuth = signRfc9421Request({
      privateKey: keyFx.privateKey,
      components: ['@authority', '@authority'],
      created: nowSec - 5,
      expires: nowSec + 60,
      keyId: 'matrix-key',
    });
    expect((await verifier.verifyRequest(dupAuth, hotState)).reason).toBe(
      WEB_BOT_AUTH_REASONS.INVALID_COVERED_COMPONENT
    );

    // @signature-params in covered components
    const sigParamsComp = signRfc9421Request({
      privateKey: keyFx.privateKey,
      components: ['@authority', '@signature-params'],
      created: nowSec - 5,
      expires: nowSec + 60,
      keyId: 'matrix-key',
    });
    expect((await verifier.verifyRequest(sigParamsComp, hotState)).reason).toBe(
      WEB_BOT_AUTH_REASONS.INVALID_COVERED_COMPONENT
    );

    // Boundary: nowSec === expires
    const exactExp = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec - 60,
      expires: nowSec,
      keyId: 'matrix-key',
    });
    expect((await verifier.verifyRequest(exactExp, hotState)).reason).toBe(
      WEB_BOT_AUTH_REASONS.SIGNATURE_EXPIRED
    );

    // Boundary: expires === created
    const zeroWin = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec,
      expires: nowSec,
      keyId: 'matrix-key',
    });
    expect((await verifier.verifyRequest(zeroWin, hotState)).reason).toBe(
      WEB_BOT_AUTH_REASONS.INVALID_TIMESTAMPS
    );

    // Boundary: created = nowSec + 61
    const futureEdge = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec + 61,
      expires: nowSec + 120,
      keyId: 'matrix-key',
    });
    expect((await verifier.verifyRequest(futureEdge, hotState)).reason).toBe(
      WEB_BOT_AUTH_REASONS.TIMESTAMP_IN_FUTURE
    );

    // Boundary: window = 301s
    const wideEdge = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec - 1,
      expires: nowSec + 300,
      keyId: 'matrix-key',
    });
    expect((await verifier.verifyRequest(wideEdge, hotState)).reason).toBe(
      WEB_BOT_AUTH_REASONS.VALIDITY_WINDOW_TOO_LONG
    );

    // Truncated 63-byte signature
    expect(
      (
        await verifier.verifyRequest(
          { ...base, signature: `sig1=:${Buffer.alloc(63, 1).toString('base64')}:` },
          hotState
        )
      ).reason
    ).toBe(WEB_BOT_AUTH_REASONS.MALFORMED_SIGNATURE);

    // Tampered Ed25519 signature bytes
    const rawB64 = base.signature.slice('sig1=:'.length, -1);
    const sigBuf = Buffer.from(rawB64, 'base64');
    sigBuf[0] = (sigBuf[0] ?? 0) ^ 0xff;
    expect(
      (
        await verifier.verifyRequest(
          { ...base, signature: `sig1=:${sigBuf.toString('base64')}:` },
          hotState
        )
      ).reason
    ).toBe(WEB_BOT_AUTH_REASONS.INVALID_SIGNATURE);

    // Label mismatch
    expect(
      (
        await verifier.verifyRequest(
          { ...base, signature: base.signature.replace('sig1=', 'sig2=') },
          hotState
        )
      ).reason
    ).toBe(WEB_BOT_AUTH_REASONS.MALFORMED_SIGNATURE);

    // Tampered @method
    expect(
      (await verifier.verifyRequest({ ...base, 'x-fd-orig-method': 'GET' }, hotState)).reason
    ).toBe(WEB_BOT_AUTH_REASONS.INVALID_SIGNATURE);

    // Tampered @path
    expect(
      (await verifier.verifyRequest({ ...base, 'x-fd-orig-path': '/other' }, hotState)).reason
    ).toBe(WEB_BOT_AUTH_REASONS.INVALID_SIGNATURE);

    // Folded duplicate quoted Signature-Agent
    expect(
      (
        await verifier.verifyRequest(
          {
            ...base,
            'signature-agent': '"https://chatgpt.com", "https://evil.example"',
          },
          hotState
        )
      ).reason
    ).toBe(WEB_BOT_AUTH_REASONS.MALFORMED_SIGNATURE_AGENT);

    // Missing @authority header value
    const missingAuthVal = { ...base };
    delete (missingAuthVal as Record<string, string | undefined>)['x-fd-orig-authority'];
    expect((await verifier.verifyRequest(missingAuthVal, hotState)).reason).toBe(
      WEB_BOT_AUTH_REASONS.MISSING_COVERED_VALUE
    );
  });

  it('WBA-06 [SECURITY]: cross-domain @authority replay (signed for attacker.example, replayed against client.ru project) MUST be rejected', async () => {
    const nowMs = Date.parse('2026-12-27T01:00:00.000Z');
    const nowSec = Math.floor(nowMs / 1000);
    const keyFx = createEd25519KeyFixture('xdom-key');

    fx = await createTestFixture({
      initialNowMs: nowMs,
      allowedOrigins: ['https://client.ru'],
      configOverrides: {
        webBotAuthEnabled: true,
        webBotAuthStaticJwks: { 'https://chatgpt.com': keyFx.doc },
      },
    });

    // Attacker harvests a legitimate chatgpt.com RFC 9421 signature made for attacker.example
    const harvestedForAttackerSite = signRfc9421Request({
      privateKey: keyFx.privateKey,
      authority: 'attacker.example',
      created: nowSec - 5,
      expires: nowSec + 120,
      keyId: keyFx.kid,
      nonce: 'xdom-nonce-1',
    });

    const res = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, nowMs),
        ...harvestedForAttackerSite,
        authorization: `Bearer ${fx.keysA1.secLive}`,
      },
      payload: { triggerType: 'form_submit' },
    });

    expect(res.statusCode).toBe(200);
    expect(res.json().verifiedAgent).toBeUndefined();
  });

  it('WBA-07 [SECURITY]: omitted nonce allows infinite replay of a signed RFC 9421 request within validity window', async () => {
    const nowSec = 1_766_790_000;
    const keyFx = createEd25519KeyFixture('no-nonce-key');
    const hotState = new InMemoryHotStateStore({ nowFn: () => nowSec * 1000 });
    const verifier = new WebBotAuthVerifier({
      allowlist: DEFAULT_WEB_BOT_AUTH_ALLOWLIST,
      staticJwks: { 'https://chatgpt.com': keyFx.doc },
      now: () => nowSec * 1000,
    });

    const noNonceHeaders = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec - 5,
      expires: nowSec + 120,
      keyId: keyFx.kid,
      omitNonce: true,
    });

    const first = await verifier.verifyRequest(noNonceHeaders, hotState);
    const second = await verifier.verifyRequest(noNonceHeaders, hotState);
    // Security expectation: second identical signed request MUST be rejected as replay (or nonce required)
    expect(first.verified && second.verified).toBe(false);
  });

  it('WBA-08 [SECURITY]: array-valued duplicate Signature-Agent headers MUST be rejected rather than reading index 0', async () => {
    const nowSec = 1_766_790_000;
    const keyFx = createEd25519KeyFixture('dup-hdr-key');
    const hotState = new InMemoryHotStateStore({ nowFn: () => nowSec * 1000 });
    const verifier = new WebBotAuthVerifier({
      allowlist: DEFAULT_WEB_BOT_AUTH_ALLOWLIST,
      staticJwks: { 'https://chatgpt.com': keyFx.doc },
      now: () => nowSec * 1000,
    });

    const headers = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec - 5,
      expires: nowSec + 60,
      keyId: keyFx.kid,
      nonce: 'dup-hdr-1',
    });

    const res = await verifier.verifyRequest(
      {
        ...headers,
        'signature-agent': ['"https://chatgpt.com"', '"https://evil.example"'],
      },
      hotState
    );
    expect(res.verified).toBe(false);
  });

  it('WBA-09 [SECURITY]: parseSignatureAgentOrigin must reject labeled dict when preferredLabel does not match any member', () => {
    expect(parseSignatureAgentOrigin('other="https://chatgpt.com"', 'sig1')).toBeNull();
  });

  it('WBA-10 [BUG]: findMatchingEd25519Key skips valid Ed25519 key when an earlier JWKS entry shares the same kid', async () => {
    const nowSec = 1_766_790_000;
    const keyFx = createEd25519KeyFixture('shared-kid');
    const hotState = new InMemoryHotStateStore({ nowFn: () => nowSec * 1000 });

    const docWithDuplicateKid: WebBotAuthDirectoryDoc = {
      keys: [
        { kty: 'RSA', kid: 'shared-kid', n: 'invalid', e: 'AQAB' },
        keyFx.jwk,
      ],
    };

    const verifier = new WebBotAuthVerifier({
      allowlist: DEFAULT_WEB_BOT_AUTH_ALLOWLIST,
      staticJwks: { 'https://chatgpt.com': docWithDuplicateKid },
      now: () => nowSec * 1000,
    });

    const headers = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec - 5,
      expires: nowSec + 60,
      keyId: 'shared-kid',
    });

    const res = await verifier.verifyRequest(headers, hotState);
    expect(res.verified).toBe(true);
  });

  it('WBA-11 [BUG]: live JWKS cache fails valid rotated key with key_not_found until 5-min TTL expires', async () => {
    let nowSec = 1_766_790_000;
    const oldKey = createEd25519KeyFixture('kid-old');
    const newKey = createEd25519KeyFixture('kid-new');
    const hotState = new InMemoryHotStateStore({ nowFn: () => nowSec * 1000 });
    let rotated = false;

    const verifier = new WebBotAuthVerifier({
      allowlist: DEFAULT_WEB_BOT_AUTH_ALLOWLIST,
      allowLiveJwksFetch: true,
      fetchImpl: async () =>
        new Response(JSON.stringify(rotated ? newKey.doc : oldKey.doc), { status: 200 }),
      now: () => nowSec * 1000,
    });

    // Warm cache with oldKey
    const hOld = signRfc9421Request({
      privateKey: oldKey.privateKey,
      created: nowSec - 5,
      expires: nowSec + 60,
      keyId: 'kid-old',
      nonce: 'rot-1',
    });
    expect((await verifier.verifyRequest(hOld, hotState)).verified).toBe(true);

    // Provider rotates to newKey 10s later (well within 300s cache TTL)
    rotated = true;
    nowSec += 10;
    const hNew = signRfc9421Request({
      privateKey: newKey.privateKey,
      created: nowSec - 5,
      expires: nowSec + 60,
      keyId: 'kid-new',
      nonce: 'rot-2',
    });
    const resNew = await verifier.verifyRequest(hNew, hotState);
    expect(resNew.verified).toBe(true);
  });

  it('WBA-12 [SPEC-GAP]: RFC 9421 §2.1 requires lowercase component names; uppercase "@AUTHORITY" should be rejected', async () => {
    const nowSec = 1_766_790_000;
    const keyFx = createEd25519KeyFixture('upper-comp');
    const hotState = new InMemoryHotStateStore({ nowFn: () => nowSec * 1000 });
    const verifier = new WebBotAuthVerifier({
      allowlist: DEFAULT_WEB_BOT_AUTH_ALLOWLIST,
      staticJwks: { 'https://chatgpt.com': keyFx.doc },
      now: () => nowSec * 1000,
    });

    const headers = signRfc9421Request({
      privateKey: keyFx.privateKey,
      components: ['@AUTHORITY', 'Signature-Agent'],
      created: nowSec - 5,
      expires: nowSec + 60,
      keyId: 'upper-comp',
    });
    const res = await verifier.verifyRequest(headers, hotState);
    expect(res.verified).toBe(false);
  });

  it('WBA-13: failed/corrupt live JWKS responses (500, invalid JSON, keys non-array) do NOT poison cache', async () => {
    const nowSec = 1_766_790_000;
    const keyFx = createEd25519KeyFixture('poison-key');
    const hotState = new InMemoryHotStateStore({ nowFn: () => nowSec * 1000 });
    const responses = [
      () => new Response('err', { status: 500 }),
      () => new Response('{not json', { status: 200 }),
      () => new Response('[]', { status: 200 }),
      () => new Response(JSON.stringify({ keys: 'nope' }), { status: 200 }),
      () => new Response(JSON.stringify(keyFx.doc), { status: 200 }),
    ];
    let idx = 0;

    const verifier = new WebBotAuthVerifier({
      allowlist: DEFAULT_WEB_BOT_AUTH_ALLOWLIST,
      allowLiveJwksFetch: true,
      fetchImpl: async () => responses[idx++]!(),
      now: () => nowSec * 1000,
    });

    const headers = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec - 5,
      expires: nowSec + 60,
      keyId: 'poison-key',
    });

    for (let i = 0; i < 4; i++) {
      expect((await verifier.verifyRequest(headers, hotState)).reason).toBe(
        WEB_BOT_AUTH_REASONS.JWKS_UNAVAILABLE
      );
    }
    expect((await verifier.verifyRequest(headers, hotState)).verified).toBe(true);
    expect(idx).toBe(5);
  });
});

// ---------------------------------------------------------------------------
// 2. Edge Auth & Spoofing
// ---------------------------------------------------------------------------

describe('Agent-Safe Verification Adversarial — 2. Edge Auth & Spoofing', () => {
  let fx: TestFixture | undefined;

  afterEach(async () => {
    await fx?.app?.close();
    fx = undefined;
  });

  it('EA-01: ignores spoofed X-FD-Verified-Agent* in unsigned dev mode, invalid HMAC, body.signals, and /v1/inbound', async () => {
    fx = await createTestFixture({
      configOverrides: { nodeEnv: 'development', devAllowUnsignedEdge: true },
    });

    // 1. Unsigned dev bypass + spoofed headers + spoofed body.signals.verifiedAgent
    const devRes = await fx.app.inject({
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
            name: 'spoofed',
            category: 'user_action_agent',
            method: 'web_bot_auth',
          },
        },
      },
    });
    expect(devRes.statusCode).toBe(200);
    expect(devRes.json().verifiedAgent).toBeUndefined();

    // 2. Invalid edge HMAC rejected with 401
    const badHmacRes = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
        'x-fd-edge-sig': '00'.repeat(32),
        'x-fd-verified-agent': 'yandexbot',
        'x-fd-verified-agent-category': 'search_crawler',
        'x-fd-verified-agent-method': 'fcrdns',
        authorization: `Bearer ${fx.keysA1.secLive}`,
      },
      payload: { triggerType: 'form_submit' },
    });
    expect(badHmacRes.statusCode).toBe(401);

    // 3. /v1/inbound ignores unsigned X-FD-Verified-Agent* headers
    await fx.controlPlane.upsertWebhookEndpoint({
      id: 'ep-in-spoof',
      projectId: fx.projectA1.id,
      name: 'Inbound',
      direction: 'inbound',
      inboundSource: 'custom',
      targetUrl: null,
      signingSecretRef: 'vault:inbound_a',
      fieldMappingJson: {},
      enabled: true,
      createdAt: new Date(fx.nowMs()).toISOString(),
    });
    const inboundRes = await fx.app.inject({
      method: 'POST',
      url: `/v1/inbound/${fx.projectA1.slug}/${fx.config.webhookSecrets['vault:inbound_a']}`,
      headers: {
        'x-fd-verified-agent': 'chatgpt-agent',
        'x-fd-verified-agent-category': 'user_action_agent',
        'x-fd-verified-agent-method': 'web_bot_auth',
      },
      payload: { phone: '+79991112233' },
    });
    expect(inboundRes.statusCode).toBe(200);
    const decisions = await fx.telemetry.queryDecisions({ tenantId: fx.tenantA1.id });
    expect(decisions.length).toBeGreaterThan(0);
    // Allow pixel is not suppressed because header was NOT verified
    expect(inboundRes.json().verdict).toBeDefined();
  });

  it('EA-02: verifies exact 17-key canonical edge signing string including verified-agent headers and CR/LF/BOM trimming', () => {
    const canonical = buildCanonicalEdgeSigningString({
      ts: '1700000000000',
      ja4: 't13d_a_b',
      ja4h: 'po20_c_d',
      h2: '1:65536',
      ja4t: '64240',
      tcpTtl: 128,
      tcpRttUs: 10000,
      tlsRttUs: 20000,
      ipHmac: 'ip_h',
      ipSubnetHmac: 'sub_h',
      asn: 25159,
      asnType: 'residential',
      geoCc: 'RU',
      geoRegion: 'RU-MOW',
      verifiedAgent: '  yandexbot\r\n',
      verifiedAgentCategory: '\ufeffsearch_crawler ',
      verifiedAgentMethod: 'fcrdns\n',
    });

    const lines = canonical.split('\n');
    expect(lines).toHaveLength(17);
    expect(lines).toEqual([
      'x-fd-asn:25159',
      'x-fd-asn-type:residential',
      'x-fd-edge-ts:1700000000000',
      'x-fd-geo-cc:RU',
      'x-fd-geo-region:RU-MOW',
      'x-fd-h2:1:65536',
      'x-fd-ip-hmac:ip_h',
      'x-fd-ip-subnet-hmac:sub_h',
      'x-fd-ja4:t13d_a_b',
      'x-fd-ja4h:po20_c_d',
      'x-fd-ja4t:64240',
      'x-fd-tcp-rtt-us:10000',
      'x-fd-tcp-ttl:128',
      'x-fd-tls-rtt-us:20000',
      'x-fd-verified-agent:yandexbot',
      'x-fd-verified-agent-category:search_crawler',
      'x-fd-verified-agent-method:fcrdns',
    ]);
  });

  it('EA-03 [SECURITY]: /v1/verify body.context.agentChannel="browser" MUST NOT shadow body.signals.agentChannel="mcp"', async () => {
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
        context: { agentChannel: 'browser' },
        signals: { agentChannel: 'mcp' },
      },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().agentAssisted).toBe(true);
    expect(res.json().allowPixel).toBe(false);
    expect(res.json().passToken).toBeUndefined();
  });

  it('EA-04 [SECURITY]: /v1/collect MUST NOT let caller overwrite edge.asnType or edge.verifiedAgent via body.signals.edge', async () => {
    fx = await createTestFixture();
    const edgeHeaders = buildSignedEdgeHeaders(
      TEST_EDGE_KEY,
      { asnType: 'datacenter', ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1' },
      fx.nowMs()
    );
    const chRes = await fx.app.inject({
      method: 'GET',
      url: '/v1/challenge',
      headers: {
        ...edgeHeaders,
        authorization: `Bearer ${fx.keysA1.pubLive}`,
        origin: 'https://client.ru',
      },
    });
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
      },
      payload: {
        nonce: ch.nonce,
        exp: ch.exp,
        powSolution: solved!.solution,
        signals: {
          edge: {
            asnType: 'residential',
          },
        },
      },
    });
    expect(colRes.statusCode).toBe(200);
    // Edge-signed datacenter ASN must NOT be suppressed by caller body.signals.edge.asnType='residential'
    expect(colRes.json().reasonCodes).toContain('NET_ASN_DATACENTER');
  });

  it('EA-05 [SECURITY]: duplicate X-FD-Verified-Agent header array MUST be rejected (parity with Go signer.Verify)', async () => {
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
    const res = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...edgeHeaders,
        'x-fd-verified-agent': ['yandexbot', 'evil-spoof'],
        authorization: `Bearer ${fx.keysA1.secLive}`,
      },
      payload: { triggerType: 'form_submit' },
    });
    expect(res.statusCode).toBe(401);
  });
});

// ---------------------------------------------------------------------------
// 3. challenge_magic_link & Resume Endpoints
// ---------------------------------------------------------------------------

describe('Agent-Safe Verification Adversarial — 3. Magic-Link & Resume Endpoints', () => {
  let fx: TestFixture | undefined;

  afterEach(async () => {
    await fx?.app?.close();
    fx = undefined;
  });

  it('ML-01: mixed 10 GET + 10 POST concurrent confirms allow AT MOST 1 winner with allowPixel=false and no passToken', async () => {
    fx = await createTestFixture({
      configOverrides: { collectorPublicBaseUrl: 'https://collector.example.ru' },
    });
    await activateFlow(fx, buildMagicLinkGraph());

    const vRes = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
        authorization: `Bearer ${fx.keysA1.secLive}`,
      },
      payload: { triggerType: 'form_submit', context: { agentChannel: 'mcp' } },
    });
    const token = new URL(vRes.json().challenge.confirmationUrl).searchParams.get('token')!;

    const requests = [
      ...Array.from({ length: 10 }, () =>
        fx!.app.inject({
          method: 'GET',
          url: `/v1/stepup/magic-link/confirm?token=${encodeURIComponent(token)}`,
        })
      ),
      ...Array.from({ length: 10 }, () =>
        fx!.app.inject({
          method: 'POST',
          url: '/v1/stepup/magic-link/confirm',
          payload: { token },
        })
      ),
    ];

    const results = await Promise.all(requests);
    const winners = results.filter((r) => r.statusCode === 200);
    const conflicts = results.filter((r) => r.statusCode === 409);

    expect(winners.length).toBe(1);
    expect(conflicts.length).toBe(19);
    const winBody = winners[0]!.json();
    expect(winBody.allowPixel).toBe(false);
    expect(winBody.passToken).toBeUndefined();
    expect(winBody.confirmed).toBe(true);
  });

  it('ML-02: GET/POST magic-link confirm rejects malformed, oversized, duplicate-param, cross-project, expired, and XSS tokens as safe JSON', async () => {
    fx = await createTestFixture({
      configOverrides: { collectorPublicBaseUrl: 'https://collector.example.ru' },
    });
    await activateFlow(fx, buildMagicLinkGraph());

    const xssPayload = '<script>alert(1)</script>';
    const xssRes = await fx.app.inject({
      method: 'GET',
      url: `/v1/stepup/magic-link/confirm?token=${encodeURIComponent(xssPayload)}`,
    });
    expect(xssRes.statusCode).toBe(400);
    expect(xssRes.headers['content-type']).toContain('application/json');
    expect(xssRes.body).not.toContain('<script>');
    expect(xssRes.json().error).toBe(API_ERROR_CODES.INVALID_MAGIC_LINK_TOKEN);

    const malformed = [
      'fdml1.',
      'fdml1.a.b',
      'fdml1.a.b.c',
      `fdml1.${'A'.repeat(1100)}.sig`,
      '',
    ];
    for (const tok of malformed) {
      const r = await fx.app.inject({
        method: 'GET',
        url: `/v1/stepup/magic-link/confirm?token=${encodeURIComponent(tok)}`,
      });
      expect(r.statusCode).toBe(400);
      expect(r.headers['content-type']).toContain('application/json');
    }

    // Duplicate query param (?token=a&token=b)
    const dupParam = await fx.app.inject({
      method: 'GET',
      url: '/v1/stepup/magic-link/confirm?token=fdml1.aaa.bbb&token=fdml1.ccc.ddd',
    });
    expect(dupParam.statusCode).toBe(400);

    // Cross-project token replay
    const vRes = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
        authorization: `Bearer ${fx.keysA1.secLive}`,
      },
      payload: { triggerType: 'form_submit', context: { agentChannel: 'webmcp' } },
    });
    const realToken = new URL(vRes.json().challenge.confirmationUrl).searchParams.get('token')!;
    const realPending = vRes.json().challenge.pendingToken as string;

    const adapter = new DefaultMagicLinkAdapter(fx.config.magicLinkTokenSecret);
    const foreignProjectToken = adapter.signToken({
      pendingToken: realPending,
      projectId: 'project-other-999',
      exp: Math.floor(fx.nowMs() / 1000) + 300,
    });
    const crossProj = await fx.app.inject({
      method: 'POST',
      url: '/v1/stepup/magic-link/confirm',
      payload: { token: foreignProjectToken },
    });
    expect(crossProj.statusCode).toBe(403);

    // Expired token
    fx.setNowMs(fx.nowMs() + 700_000);
    const expRes = await fx.app.inject({
      method: 'GET',
      url: `/v1/stepup/magic-link/confirm?token=${encodeURIComponent(realToken)}`,
    });
    expect(expRes.statusCode).toBe(400);
  });

  it('ML-03 [SPEC-GAP]: DefaultMagicLinkAdapter.verifyToken must reject signed tokens with extra unexpected claims (comment claims minimal zero-PII payload)', () => {
    const secret = 'test-ml-secret-123456';
    const adapter = new DefaultMagicLinkAdapter(secret);
    const payloadWithPii = {
      pendingToken: 'pendingToken123456',
      projectId: 'project-a1',
      exp: Math.floor(Date.now() / 1000) + 300,
      phone: '+79991234567',
    };
    const body = Buffer.from(JSON.stringify(payloadWithPii), 'utf8').toString('base64url');
    const sig = hmacSha256Base64Url(secret, `fdml1.${body}`);
    const token = `fdml1.${body}.${sig}`;

    expect(adapter.verifyToken(token)).toBeNull();
  });

  it('ML-04 [SECURITY]: confirmUrlBase must reject http://, loopback, userinfo, and query/fragment injection', async () => {
    fx = await createTestFixture({
      configOverrides: { collectorPublicBaseUrl: 'https://safe.frown.ru' },
    });

    const badBases = [
      'http://insecure.example.ru',
      'https://127.0.0.1:9999',
      'https://user:pass@evil.example.ru',
      'https://evil.example.ru/path?foo=bar#frag',
    ];

    for (let i = 0; i < badBases.length; i++) {
      const g = buildMagicLinkGraph(badBases[i]);
      g.flowId = `flow-bad-base-${i}`;
      await activateFlow(fx, g, `fv-bad-base-${i}`);

      const res = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
          authorization: `Bearer ${fx.keysA1.secLive}`,
        },
        payload: { triggerType: 'form_submit', context: { agentChannel: 'mcp' } },
      });
      const url: string = res.json().challenge.confirmationUrl;
      expect(url.startsWith('https://safe.frown.ru/v1/stepup/magic-link/confirm?token='), `bad base leaked: ${badBases[i]} -> ${url}`).toBe(true);
    }
  });

  it('ML-05 [SECURITY]: POST /v1/challenge/resume MUST NOT allow downgrading challenge_magic_link to provider="micro_ux"', async () => {
    fx = await createTestFixture();
    await activateFlow(fx, buildMagicLinkGraph());

    const vRes = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
        authorization: `Bearer ${fx.keysA1.secLive}`,
      },
      payload: { triggerType: 'form_submit', context: { agentChannel: 'mcp' } },
    });
    const pendingToken: string = vRes.json().challenge.pendingToken;
    expect(vRes.json().challenge.provider).toBe('magic_link');

    // Attacker ignores the magic link and sends provider="micro_ux" with self-attested JSON
    const bypassRes = await fx.app.inject({
      method: 'POST',
      url: '/v1/challenge/resume',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
        authorization: `Bearer ${fx.keysA1.secLive}`,
      },
      payload: {
        pendingToken,
        provider: 'micro_ux',
        providerResponse: {
          isTrusted: true,
          completed: true,
          durationMs: 1500,
          sampleCount: 12,
          entropy: 0.9,
        },
      },
    });
    expect(bypassRes.statusCode).toBe(200);
    // MUST NOT pass magic_link challenge using forged micro_ux payload!
    expect(bypassRes.json().verdict).not.toBe(FROWN_VERDICTS.ALLOW);
  });

  it('ML-06 [SECURITY]: POST /v1/challenge/resume MUST keep allowPixel=false and NO passToken for agentAssisted session after passing non-magic_link step-up (challenge_micro_ux)', async () => {
    fx = await createTestFixture();
    await activateFlow(fx, buildStepUpGraph('challenge_micro_ux', 'micro_ux'));

    const vRes = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
        authorization: `Bearer ${fx.keysA1.secLive}`,
      },
      payload: { triggerType: 'form_submit', context: { agentChannel: 'webmcp' } },
    });
    expect(vRes.json().agentAssisted).toBe(true);
    expect(vRes.json().allowPixel).toBe(false);
    const pendingToken: string = vRes.json().challenge.pendingToken;

    const resumeRes = await fx.app.inject({
      method: 'POST',
      url: '/v1/challenge/resume',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
        authorization: `Bearer ${fx.keysA1.secLive}`,
      },
      payload: {
        pendingToken,
        provider: 'micro_ux',
        providerResponse: {
          isTrusted: true,
          completed: true,
          durationMs: 1500,
          sampleCount: 12,
          entropy: 0.9,
        },
      },
    });
    expect(resumeRes.statusCode).toBe(200);
    expect(resumeRes.json().verdict).toBe(FROWN_VERDICTS.ALLOW);
    // Agent-Safe Pixel Hygiene: agentAssisted session MUST NEVER receive allowPixel:true or passToken!
    expect(resumeRes.json().allowPixel).toBe(false);
    expect(resumeRes.json().passToken).toBeUndefined();
  });

  it('ML-07 [SECURITY]: POST /v1/webhooks/telegram resume MUST keep allowPixel=false for agentAssisted session', async () => {
    fx = await createTestFixture();
    await fx.controlPlane.upsertStepUpConfig({
      id: 'sc-tg-adv',
      tenantId: fx.tenantA1.id,
      provider: 'telegram_bot',
      enabled: true,
      credentialsRef: 'vault:tg_a',
      configJson: { botUsername: 'frown_test_bot' },
      createdAt: new Date(fx.nowMs()).toISOString(),
    });
    await activateFlow(fx, buildStepUpGraph('challenge_telegram_deeplink', 'telegram_deeplink'));

    const vRes = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
        authorization: `Bearer ${fx.keysA1.secLive}`,
      },
      payload: { triggerType: 'form_submit', context: { agentChannel: 'mcp' } },
    });
    const pendingToken: string = vRes.json().challenge.pendingToken;

    const tgRes = await fx.app.inject({
      method: 'POST',
      url: `/v1/webhooks/telegram/${fx.tenantA1.slug}/${TEST_TG_SECRET}`,
      payload: {
        update_id: 1001,
        message: { text: `/start fd_${pendingToken}`, from: { id: 424242 } },
      },
    });
    expect(tgRes.statusCode).toBe(200);
    expect(tgRes.json().resumed).toBe(true);
    const tgDecisions = await fx.telemetry.queryDecisions({ tenantId: fx.tenantA1.id });
    const latestDecision = tgDecisions[0]!;
    expect(latestDecision.allowPixel).toBe(false);
  });

  it('ML-08: magic_link resumed via POST /v1/challenge/resume with valid token returns allowPixel=false and no passToken', async () => {
    fx = await createTestFixture();
    await activateFlow(fx, buildMagicLinkGraph());

    const vRes = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
        authorization: `Bearer ${fx.keysA1.secLive}`,
      },
      payload: { triggerType: 'form_submit', context: { agentChannel: 'mcp' } },
    });
    const pendingToken: string = vRes.json().challenge.pendingToken;
    const token = new URL(vRes.json().challenge.confirmationUrl).searchParams.get('token')!;

    const rRes = await fx.app.inject({
      method: 'POST',
      url: '/v1/challenge/resume',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
        authorization: `Bearer ${fx.keysA1.secLive}`,
      },
      payload: {
        pendingToken,
        provider: 'magic_link',
        providerResponse: { token },
      },
    });
    expect(rRes.statusCode).toBe(200);
    expect(rRes.json().allowPixel).toBe(false);
    expect(rRes.json().passToken).toBeUndefined();
  });

  it('ML-09 [SPEC-GAP]: production loadConfig silently reuses SESSION_TOKEN_SECRET when MAGIC_LINK_TOKEN_SECRET is omitted', () => {
    const cfg = loadConfig({
      NODE_ENV: 'production',
      INTERNAL_EDGE_HMAC_KEY: 'e',
      SESSION_TOKEN_SECRET: 'same-secret',
      PASS_TOKEN_SECRET: 'p',
      ADMIN_JWT_SECRET: 'a',
      GLOBAL_PEPPER: 'g',
      DAILY_IP_SALT: 'd',
      DEFAULT_TENANT_PEPPER: 't',
    });
    // Verify dedicated secret separation
    expect(cfg.magicLinkTokenSecret).not.toBe(cfg.sessionTokenSecret);
  });
});

// ---------------------------------------------------------------------------
// 4. Harsher Agent Rate Limits & Paid-Action Pumping
// ---------------------------------------------------------------------------

describe('Agent-Safe Verification Adversarial — 4. Agent Rate Limits & Paid-Action Pumping', () => {
  let fx: TestFixture | undefined;

  afterEach(async () => {
    await fx?.app?.close();
    fx = undefined;
  });

  it('RL-01: verified user_action_agent spamming past cap (5/h) is quarantined BEFORE dispatching FlashCall adapter', async () => {
    const nowMs = Date.parse('2026-12-27T04:00:00.000Z');
    const nowSec = Math.floor(nowMs / 1000);
    const keyFx = createEd25519KeyFixture('rl-fc-key');
    let flashCallDispatches = 0;

    fx = await createTestFixture({
      initialNowMs: nowMs,
      configOverrides: {
        webBotAuthStaticJwks: { 'https://chatgpt.com': keyFx.doc },
      },
      stepUpAdapters: {
        flashcall: {
          initiate: async () => {
            flashCallDispatches += 1;
            return { ok: true, challengeId: `call-${flashCallDispatches}` };
          },
          verify: async () => ({ ok: false }),
        },
      },
    });
    await fx.controlPlane.upsertStepUpConfig({
      id: 'fc-cfg-adv',
      tenantId: fx.tenantA1.id,
      provider: 'flashcall_zvonok',
      enabled: true,
      credentialsRef: 'vault:fc_a',
      configJson: {},
      createdAt: new Date(nowMs).toISOString(),
    });
    await activateFlow(fx, buildVerifiedAgentFlashCallGraph(5));

    const verdicts: string[] = [];
    for (let i = 1; i <= 8; i++) {
      const wba = signRfc9421Request({
        privateKey: keyFx.privateKey,
        created: nowSec - 5,
        expires: nowSec + 120,
        keyId: keyFx.kid,
        nonce: `rl-fc-nonce-${i}`,
      });
      const r = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, nowMs),
          ...wba,
          authorization: `Bearer ${fx.keysA1.secLive}`,
        },
        payload: {
          triggerType: 'form_submit',
          transientPii: { phone: `+7999000000${i}` },
        },
      });
      verdicts.push(r.json().verdict);
      expect(r.json().allowPixel).toBe(false);
    }

    expect(verdicts.slice(0, 5).every((v) => v === FROWN_VERDICTS.CHALLENGE)).toBe(true);
    expect(verdicts.slice(5).every((v) => v === FROWN_VERDICTS.QUARANTINE_CRM)).toBe(true);
    expect(flashCallDispatches).toBe(5);
  });

  it('RL-02: organic unverified agent spamming Blueprint 5 escalates to magic_link after 3/h with allowPixel=false', async () => {
    fx = await createTestFixture();
    const graph = cloneBlueprintToFlow(GEO_AGENT_SAFE_BLUEPRINT, {
      flowId: 'flow-geo-organic',
      name: 'GEO Organic',
    });
    await activateFlow(fx, graph);

    const deviceId = 'fd_did_AAAAAAAAAAAAAAAAAAAAAA';
    const verdicts: string[] = [];
    for (let i = 1; i <= 5; i++) {
      // Obtain a real session token with clean visitor JA4 so confidence >= 0.6
      const edgeHeaders = buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs());
      const chRes = await fx.app.inject({
        method: 'GET',
        url: '/v1/challenge',
        headers: {
          ...edgeHeaders,
          authorization: `Bearer ${fx.keysA1.pubLive}`,
          origin: 'https://client.ru',
        },
      });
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
        },
        payload: {
          nonce: ch.nonce,
          exp: ch.exp,
          powSolution: solved!.solution,
          deviceId,
          signals: { agentChannel: 'mcp' },
        },
      });
      const sessionToken: string = colRes.json().sessionToken;

      const r = await fx.app.inject({
        method: 'POST',
        url: '/v1/verify',
        headers: {
          ...edgeHeaders,
          authorization: `Bearer ${fx.keysA1.secLive}`,
        },
        payload: {
          triggerType: 'form_submit',
          token: sessionToken,
          deviceId,
          context: { agentChannel: 'mcp' },
        },
      });
      expect(r.json().allowPixel).toBe(false);
      expect(r.json().passToken).toBeUndefined();
      verdicts.push(r.json().verdict);
    }

    expect(verdicts.slice(0, 3).every((v) => v === FROWN_VERDICTS.ALLOW)).toBe(true);
    expect(verdicts.slice(3).every((v) => v === FROWN_VERDICTS.CHALLENGE)).toBe(true);
  });

  it('RL-03 [BUG]: spoofing agentChannel="mcp" on paid RSYA click with honeypot + bot signals (riskScore>=85) and no token is downgraded by lowConfidenceTo="gray" from shadowban to quarantine_crm', async () => {
    fx = await createTestFixture();
    const graph = cloneBlueprintToFlow(GEO_AGENT_SAFE_BLUEPRINT, {
      flowId: 'flow-geo-paid-spoof',
      name: 'GEO Paid Spoof',
    });
    await activateFlow(fx, graph);

    const r = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
        authorization: `Bearer ${fx.keysA1.secLive}`,
      },
      payload: {
        triggerType: 'form_submit',
        context: { utmMedium: 'rsya', yclid: '9988776655', agentChannel: 'mcp' },
        honeypotFilled: true,
        signals: makeBotSignals(),
      },
    });
    expect(r.statusCode).toBe(200);
    expect(r.json().verdict).toBe(FROWN_VERDICTS.SHADOWBAN);
    expect(r.json().riskScore).toBeGreaterThanOrEqual(85);
    expect(r.json().allowPixel).toBe(false);
  });

  it('RL-04 [SECURITY]: yclid-only paid click (without utm_medium=rsya) + agentChannel="mcp" should hit strict score_paid shadowban at score 75, NOT looser organic magic_link', async () => {
    fx = await createTestFixture();
    const graph = cloneBlueprintToFlow(GEO_AGENT_SAFE_BLUEPRINT, {
      flowId: 'flow-geo-yclid-only',
      name: 'GEO yclid only',
    });
    await activateFlow(fx, graph);

    // Trigger CDP leak (hard floor 70) + no utm_medium, only yclid present
    const r = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, fx.nowMs()),
        authorization: `Bearer ${fx.keysA1.secLive}`,
      },
      payload: {
        triggerType: 'form_submit',
        context: { yclid: '12345678901234', agentChannel: 'mcp' },
        signals: {
          browser: { cdpRuntimeLeak: true, cdpLeakConfirmCount: 2 },
        },
      },
    });
    expect(r.statusCode).toBe(200);
    // Strict paid threshold is >= 70 -> tarpit -> shadowban; organic routes 45..79 -> challenge
    expect(r.json().verdict).toBe(FROWN_VERDICTS.SHADOWBAN);
  });

  it('RL-05 [SECURITY]: /v1/inbound on fail_open project with geo-agent-safe MUST NOT silently convert verified agent magic_link challenge to allow', async () => {
    const nowMs = Date.parse('2026-12-27T05:00:00.000Z');
    const nowSec = Math.floor(nowMs / 1000);
    const keyFx = createEd25519KeyFixture('inb-fo-key');

    fx = await createTestFixture({
      initialNowMs: nowMs,
      failMode: 'fail_open',
      configOverrides: {
        webBotAuthStaticJwks: { 'https://chatgpt.com': keyFx.doc },
      },
      fetchImpl: async () => new Response('ok', { status: 200 }),
    });
    const graph = cloneBlueprintToFlow(GEO_AGENT_SAFE_BLUEPRINT, {
      flowId: 'flow-geo-inbound-fo',
      name: 'GEO Inbound FailOpen',
    });
    await activateFlow(fx, graph);

    await fx.controlPlane.upsertWebhookEndpoint({
      id: 'ep-in-fo',
      projectId: fx.projectA1.id,
      name: 'Inbound',
      direction: 'inbound',
      inboundSource: 'custom',
      targetUrl: null,
      signingSecretRef: 'vault:inbound_a',
      fieldMappingJson: {},
      enabled: true,
      createdAt: new Date(nowMs).toISOString(),
    });
    await fx.controlPlane.upsertWebhookEndpoint({
      id: 'ep-out-fo',
      projectId: fx.projectA1.id,
      name: 'Outbound',
      direction: 'outbound',
      inboundSource: null,
      targetUrl: 'https://crm.example.ru/hooks/frown',
      signingSecretRef: 'vault:outbound_a',
      fieldMappingJson: {},
      enabled: true,
      createdAt: new Date(nowMs).toISOString(),
    });
    fx.config.webhookSecrets['vault:outbound_a'] = TEST_OUTBOUND_SECRET;

    const wba = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec - 5,
      expires: nowSec + 120,
      keyId: keyFx.kid,
      nonce: 'inb-fo-1',
    });

    const r = await fx.app.inject({
      method: 'POST',
      url: `/v1/inbound/${fx.projectA1.slug}/${fx.config.webhookSecrets['vault:inbound_a']}`,
      headers: wba,
      payload: { phone: '+79991112233' },
    });
    expect(r.statusCode).toBe(200);
    // Must quarantine unconfirmed verified-agent lead rather than silently allowing it!
    expect(r.json().verdict).toBe(FROWN_VERDICTS.QUARANTINE_CRM);
  });
});

// ---------------------------------------------------------------------------
// 5. Zero-PII Canary Audit & Live-Key Safety
// ---------------------------------------------------------------------------

describe('Agent-Safe Verification Adversarial — 5. Zero-PII Canary Audit & Live-Key Safety', () => {
  let fx: TestFixture | undefined;

  afterEach(async () => {
    await fx?.app?.close();
    fx = undefined;
  });

  it('ZPI-01: ZERO raw canary values across collect -> verify -> magic_link confirm -> outbound webhook in stores, token, logs, or responses', async () => {
    const nowMs = Date.parse('2026-12-27T06:00:00.000Z');
    const nowSec = Math.floor(nowMs / 1000);
    const keyFx = createEd25519KeyFixture('zpi-key');
    const capturedWebhooks: string[] = [];

    fx = await createTestFixture({
      initialNowMs: nowMs,
      configOverrides: {
        collectorPublicBaseUrl: 'https://collector.example.ru',
        webBotAuthStaticJwks: { 'https://chatgpt.com': keyFx.doc },
      },
      fetchImpl: async (_url, init) => {
        capturedWebhooks.push(String(init?.body ?? ''));
        return new Response('ok', { status: 200 });
      },
    });
    await activateFlow(fx, buildMagicLinkGraph());

    const canaryPhone = '+79991234567';
    const canaryEmail = 'canary-adr009@example.com';
    const canaryName = 'Ivan Canary';
    const canaryIp = '203.0.113.42';

    const edgeHeaders = {
      ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, nowMs),
      'x-fd-transient-ip': canaryIp,
    };

    // 1. /v1/challenge
    const chRes = await fx.app.inject({
      method: 'GET',
      url: '/v1/challenge',
      headers: {
        ...edgeHeaders,
        authorization: `Bearer ${fx.keysA1.pubLive}`,
        origin: 'https://client.ru',
      },
    });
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

    // 2. /v1/collect
    const colRes = await fx.app.inject({
      method: 'POST',
      url: '/v1/collect',
      headers: {
        ...edgeHeaders,
        authorization: `Bearer ${fx.keysA1.pubLive}`,
        origin: 'https://client.ru',
      },
      payload: {
        nonce: ch.nonce,
        exp: ch.exp,
        powSolution: solved!.solution,
        signals: { agentChannel: 'webmcp' },
      },
    });
    expect(colRes.statusCode).toBe(200);
    const sessionToken: string = colRes.json().sessionToken;

    // 3. /v1/verify with verified RFC 9421 agent + canary PII
    const wba = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec - 5,
      expires: nowSec + 120,
      keyId: keyFx.kid,
      nonce: 'zpi-wba-1',
    });
    const verRes = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...edgeHeaders,
        ...wba,
        authorization: `Bearer ${fx.keysA1.secLive}`,
      },
      payload: {
        triggerType: 'form_submit',
        token: sessionToken,
        transientPii: { phone: canaryPhone, email: canaryEmail },
        context: { agentChannel: 'webmcp' },
      },
    });
    expect(verRes.statusCode).toBe(200);
    const confirmUrl = verRes.json().challenge.confirmationUrl as string;
    const mlToken = new URL(confirmUrl).searchParams.get('token')!;
    const mlPayloadDecoded = Buffer.from(mlToken.split('.')[1]!, 'base64url').toString('utf8');

    // 4. GET /v1/stepup/magic-link/confirm
    const confRes = await fx.app.inject({
      method: 'GET',
      url: `/v1/stepup/magic-link/confirm?token=${encodeURIComponent(mlToken)}`,
    });
    expect(confRes.statusCode).toBe(200);

    // 5. Inbound webhook relay with canary PII
    await fx.controlPlane.upsertWebhookEndpoint({
      id: 'ep-in-zpi',
      projectId: fx.projectA1.id,
      name: 'Inbound ZPI',
      direction: 'inbound',
      inboundSource: 'custom',
      targetUrl: null,
      signingSecretRef: 'vault:inbound_a',
      fieldMappingJson: {},
      enabled: true,
      createdAt: new Date(nowMs).toISOString(),
    });
    await fx.controlPlane.upsertWebhookEndpoint({
      id: 'ep-out-zpi',
      projectId: fx.projectA1.id,
      name: 'Outbound ZPI',
      direction: 'outbound',
      inboundSource: null,
      targetUrl: 'https://crm.example.ru/hooks/frown',
      signingSecretRef: 'vault:outbound_a',
      fieldMappingJson: {},
      enabled: true,
      createdAt: new Date(nowMs).toISOString(),
    });
    fx.config.webhookSecrets['vault:outbound_a'] = TEST_OUTBOUND_SECRET;

    await fx.app.inject({
      method: 'POST',
      url: `/v1/inbound/${fx.projectA1.slug}/${fx.config.webhookSecrets['vault:inbound_a']}`,
      headers: { 'x-fd-transient-ip': canaryIp },
      payload: {
        name: canaryName,
        phone: canaryPhone,
        email: canaryEmail,
      },
    });

    const canaries = [canaryPhone, '79991234567', canaryEmail, canaryName, canaryIp];
    const allSurfaces = [
      ['stores', fx.dumpAllStores()],
      ['logs', fx.logger.rawText()],
      ['mlToken', mlPayloadDecoded],
      ['collectResp', colRes.body],
      ['verifyResp', verRes.body],
      ['confirmResp', confRes.body],
      ['audit', JSON.stringify(fx.auditEvents)],
    ] as const;

    for (const [surface, content] of allSurfaces) {
      for (const canary of canaries) {
        expect(content, `canary "${canary}" leaked into ${surface}`).not.toContain(canary);
      }
    }
  });

  it('ZPI-02: fd_sec_live_* key strictly ignores X-FD-Test-Verdict/Score even with RFC 9421 verified agent & magic-link flow', async () => {
    const nowMs = Date.parse('2026-12-27T07:00:00.000Z');
    const nowSec = Math.floor(nowMs / 1000);
    const keyFx = createEd25519KeyFixture('live-safe-key');

    fx = await createTestFixture({
      initialNowMs: nowMs,
      configOverrides: {
        webBotAuthStaticJwks: { 'https://chatgpt.com': keyFx.doc },
      },
    });
    await activateFlow(fx, buildMagicLinkGraph());

    const wba = signRfc9421Request({
      privateKey: keyFx.privateKey,
      created: nowSec - 5,
      expires: nowSec + 120,
      keyId: keyFx.kid,
      nonce: 'live-safe-1',
    });

    const res = await fx.app.inject({
      method: 'POST',
      url: '/v1/verify',
      headers: {
        ...buildSignedEdgeHeaders(TEST_EDGE_KEY, {}, nowMs),
        ...wba,
        authorization: `Bearer ${fx.keysA1.secLive}`,
        'x-fd-test-verdict': 'allow',
        'x-fd-test-score': '0',
      },
      payload: {
        triggerType: 'form_submit',
        testOptions: { forceVerdict: 'allow', forceScore: 0 },
        context: { agentChannel: 'mcp' },
      },
    });

    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.verdict).toBe(FROWN_VERDICTS.CHALLENGE);
    expect(body.allowPixel).toBe(false);
    expect(body.passToken).toBeUndefined();
    expect(fx.auditEvents.some((e) => e.event === 'TEST_OVERRIDE_REJECTED_ON_LIVE')).toBe(true);
  });
});
