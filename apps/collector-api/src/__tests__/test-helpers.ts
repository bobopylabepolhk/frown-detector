import { randomUUID } from 'node:crypto';
import type { FastifyBaseLogger, FastifyInstance } from 'fastify';
import {
  InMemoryControlPlaneStore,
  InMemoryHotStateStore,
  InMemoryTelemetryStore,
} from '@frown-detector/db';
import {
  signEdgeHeaders,
  generateApiKey,
  generateDeviceId,
  sha256Hex,
} from '@frown-detector/shared-types/crypto';
import type {
  AgencyRecord,
  EdgeIngressSigningInput,
  ProjectRecord,
  TenantRecord,
  TenantRole,
  UserRecord,
} from '@frown-detector/shared-types';
import {
  NEXTJS_B2B_FORM_BLUEPRINT,
  TILDA_LEAD_SHIELD_BLUEPRINT,
  cloneBlueprintToFlow,
  computeCompiledHash,
} from '@frown-detector/flow-engine';
import { createApp } from '../app.js';
import { loadConfig, type CollectorConfig } from '../config.js';
import type { AuditEvent } from '../logger.js';
import { hashPassword, signAdminToken } from '../rbac.js';
import type { FetchLike, StepUpAdapterRegistry } from '../adapters/stepup.js';

export const TEST_EDGE_KEY = 'test-edge-hmac-secret-key-0123456789abcdef';
export const TEST_SESSION_SECRET = 'test-session-token-secret-0123456789abcdef';
export const TEST_PASS_SECRET = 'test-pass-token-secret-0123456789abcdef';
export const TEST_ADMIN_SECRET = 'test-admin-jwt-secret-0123456789abcdef';
export const TEST_GLOBAL_PEPPER = 'test-global-threat-pepper-0123456789abcdef';
export const TEST_TENANT_PEPPER = 'test-default-tenant-pepper-0123456789abcdef';
export const TEST_INBOUND_SECRET = 'test-inbound-webhook-secret-9876543210';
export const TEST_OUTBOUND_SECRET = 'test-outbound-webhook-secret-1122334455';
export const TEST_TG_SECRET = 'test-telegram-webhook-secret-5566778899';
export const TEST_SMARTCAPTCHA_SECRET = 'test-smartcaptcha-secret-key-abc123';
export const TEST_FLASHCALL_CRED = 'test-flashcall-api-token-xyz789';

export interface CapturingLogger {
  logger: FastifyBaseLogger;
  lines: string[];
  rawText: () => string;
  clear: () => void;
}

export function createCapturingLogger(): CapturingLogger {
  const lines: string[] = [];
  const push = (level: string, args: unknown[]) => {
    lines.push(JSON.stringify({ level, args }));
  };
  const make = (bindings: Record<string, unknown> = {}): FastifyBaseLogger => {
    const logger = {
      level: 'trace',
      silent: () => {},
      fatal: (...args: unknown[]) => push('fatal', [{ ...bindings }, ...args]),
      error: (...args: unknown[]) => push('error', [{ ...bindings }, ...args]),
      warn: (...args: unknown[]) => push('warn', [{ ...bindings }, ...args]),
      info: (...args: unknown[]) => push('info', [{ ...bindings }, ...args]),
      debug: (...args: unknown[]) => push('debug', [{ ...bindings }, ...args]),
      trace: (...args: unknown[]) => push('trace', [{ ...bindings }, ...args]),
      child: (childBindings: Record<string, unknown>) =>
        make({ ...bindings, ...childBindings }),
    } as unknown as FastifyBaseLogger;
    return logger;
  };
  return {
    logger: make(),
    lines,
    rawText: () => lines.join('\n'),
    clear: () => {
      lines.length = 0;
    },
  };
}

export function makeTestConfig(overrides: Partial<CollectorConfig> = {}): CollectorConfig {
  return {
    ...loadConfig({ NODE_ENV: 'test' }),
    nodeEnv: 'test',
    internalEdgeHmacKey: TEST_EDGE_KEY,
    sessionTokenSecret: TEST_SESSION_SECRET,
    passTokenSecret: TEST_PASS_SECRET,
    adminJwtSecret: TEST_ADMIN_SECRET,
    globalPepper: TEST_GLOBAL_PEPPER,
    dailyIpSalt: 'test-daily-ip-salt-0123456789abcdef',
    defaultTenantPepper: TEST_TENANT_PEPPER,
    edgeMaxSkewMs: 5_000,
    devAllowUnsignedEdge: false,
    adminBaseUrl: 'https://admin.frown-test.ru',
    outboundRetryDelaysMs: [200, 800, 2_000],
    outboundWebhookTimeoutMs: 1_000,
    webhookSecrets: {
      'vault:inbound_a': TEST_INBOUND_SECRET,
      'vault:outbound_a': TEST_OUTBOUND_SECRET,
    },
    stepUpCredentials: {
      'vault:tg_a': TEST_TG_SECRET,
      'vault:sc_a': TEST_SMARTCAPTCHA_SECRET,
      'vault:fc_a': TEST_FLASHCALL_CRED,
    },
    ...overrides,
  };
}

export function buildSignedEdgeHeaders(
  edgeKey: string,
  overrides: Partial<EdgeIngressSigningInput> = {},
  nowMs = Date.now()
): Record<string, string> {
  const input: EdgeIngressSigningInput = {
    ts: String(nowMs),
    ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
    ja4h: 'po20nn09ruru_a1b2c3d4e5f6_000000000000',
    h2: '1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p',
    ja4t: '64240_2-4-8-1-3_1460_7',
    tcpTtl: '128',
    tcpRttUs: '14200',
    tlsRttUs: '28000',
    ipHmac: 'ephemeral_ip_hmac_test_001',
    ipSubnetHmac: 'subnet_hmac_test_001',
    asn: '25159',
    asnType: 'residential',
    geoCc: 'RU',
    geoRegion: 'RU-MOW',
    ...overrides,
  };
  const { ts, sig } = signEdgeHeaders(edgeKey, input);
  const headers: Record<string, string> = {
    'x-fd-edge-ts': ts,
    'x-fd-edge-sig': sig,
  };
  if (input.ja4 !== undefined) headers['x-fd-ja4'] = input.ja4;
  if (input.ja4h !== undefined) headers['x-fd-ja4h'] = input.ja4h;
  if (input.h2 !== undefined) headers['x-fd-h2'] = input.h2;
  if (input.ja4t !== undefined) headers['x-fd-ja4t'] = input.ja4t;
  if (input.tcpTtl !== undefined) headers['x-fd-tcp-ttl'] = String(input.tcpTtl);
  if (input.tcpRttUs !== undefined) headers['x-fd-tcp-rtt-us'] = String(input.tcpRttUs);
  if (input.tlsRttUs !== undefined) headers['x-fd-tls-rtt-us'] = String(input.tlsRttUs);
  if (input.ipHmac !== undefined) headers['x-fd-ip-hmac'] = input.ipHmac;
  if (input.ipSubnetHmac !== undefined) headers['x-fd-ip-subnet-hmac'] = input.ipSubnetHmac;
  if (input.asn !== undefined) headers['x-fd-asn'] = String(input.asn);
  if (input.asnType !== undefined) headers['x-fd-asn-type'] = input.asnType;
  if (input.geoCc !== undefined) headers['x-fd-geo-cc'] = input.geoCc;
  if (input.geoRegion !== undefined) headers['x-fd-geo-region'] = input.geoRegion;
  if (input.verifiedAgent !== undefined) headers['x-fd-verified-agent'] = input.verifiedAgent;
  if (input.verifiedAgentCategory !== undefined) {
    headers['x-fd-verified-agent-category'] = input.verifiedAgentCategory;
  }
  if (input.verifiedAgentMethod !== undefined) {
    headers['x-fd-verified-agent-method'] = input.verifiedAgentMethod;
  }
  return headers;
}

export interface TestFixture {
  app: FastifyInstance;
  config: CollectorConfig;
  controlPlane: InMemoryControlPlaneStore;
  hotState: InMemoryHotStateStore;
  telemetry: InMemoryTelemetryStore;
  auditEvents: AuditEvent[];
  logger: CapturingLogger;
  sleepDelays: number[];
  agencyA: AgencyRecord;
  tenantA1: TenantRecord;
  projectA1: ProjectRecord;
  keysA1: {
    pubLive: string;
    pubTest: string;
    secLive: string;
    secTest: string;
    revokedSec: string;
  };
  nowMs: () => number;
  setNowMs: (ms: number) => void;
  dumpAllStores: () => string;
}

export async function createTestFixture(options?: {
  configOverrides?: Partial<CollectorConfig>;
  fetchImpl?: FetchLike;
  stepUpAdapters?: Partial<StepUpAdapterRegistry>;
  telemetryOverride?: InMemoryTelemetryStore;
  initialNowMs?: number;
  allowedOrigins?: string[];
  failMode?: 'fail_open' | 'fail_closed';
  useTildaBlueprint?: boolean;
  useNextB2bBlueprint?: boolean;
  globalThreatOptIn?: boolean;
  useRealPinoLogger?: boolean;
}): Promise<TestFixture> {
  let currentNowMs = options?.initialNowMs ?? Date.parse('2026-12-27T00:00:00.000Z');
  const nowFn = () => currentNowMs;

  const config = makeTestConfig(options?.configOverrides);
  const controlPlane = new InMemoryControlPlaneStore();
  const hotState = new InMemoryHotStateStore({ nowFn });
  const telemetry = options?.telemetryOverride ?? new InMemoryTelemetryStore();
  const auditEvents: AuditEvent[] = [];
  const sleepDelays: number[] = [];
  const logger = createCapturingLogger();

  const agencyA = await controlPlane.upsertAgency({
    id: 'agency-a',
    name: 'Agency Alpha',
    brandDomain: 'alpha.frown-test.ru',
    brandLogoUrl: null,
    themeJson: {},
    createdAt: new Date(currentNowMs).toISOString(),
  });

  const tenantA1 = await controlPlane.upsertTenant({
    id: 'tenant-a1',
    agencyId: agencyA.id,
    name: 'Client A1',
    slug: 'client-a1',
    globalThreatOptIn: options?.globalThreatOptIn ?? false,
    tenantHmacPepperRef: 'default',
    status: 'active',
    createdAt: new Date(currentNowMs).toISOString(),
  });

  const projectA1 = await controlPlane.upsertProject({
    id: 'project-a1',
    tenantId: tenantA1.id,
    name: 'Landing A1',
    slug: 'landing-a1',
    allowedOrigins: options?.allowedOrigins ?? ['https://client.ru', 'https://*.client.ru'],
    cnameHost: 'fd.client.ru',
    failMode: options?.failMode ?? 'fail_closed',
    avgCpaRub: 2500,
    activeFlowVersionId: null,
    shadowFlowVersionId: null,
    createdAt: new Date(currentNowMs).toISOString(),
  });

  if (options?.useTildaBlueprint) {
    const flowId = 'flow-tilda-a1';
    const graph = cloneBlueprintToFlow(TILDA_LEAD_SHIELD_BLUEPRINT, {
      flowId,
      name: 'Tilda Shield A1',
      version: 1,
    });
    await controlPlane.upsertFlow({
      id: flowId,
      projectId: projectA1.id,
      name: 'Tilda Shield A1',
      blueprintId: null,
      createdAt: new Date(currentNowMs).toISOString(),
    });
    const fv = await controlPlane.upsertFlowVersion({
      id: 'fv-tilda-a1-v1',
      flowId,
      version: 1,
      status: 'published',
      graphJson: graph,
      compiledHash: computeCompiledHash(graph),
      createdBy: null,
      publishedAt: new Date(currentNowMs).toISOString(),
      createdAt: new Date(currentNowMs).toISOString(),
    });
    projectA1.activeFlowVersionId = fv.id;
    await controlPlane.upsertProject(projectA1);
  } else if (options?.useNextB2bBlueprint) {
    const flowId = 'flow-b2b-a1';
    const graph = cloneBlueprintToFlow(NEXTJS_B2B_FORM_BLUEPRINT, {
      flowId,
      name: 'NextJS B2B A1',
      version: 1,
    });
    await controlPlane.upsertFlow({
      id: flowId,
      projectId: projectA1.id,
      name: 'NextJS B2B A1',
      blueprintId: null,
      createdAt: new Date(currentNowMs).toISOString(),
    });
    const fv = await controlPlane.upsertFlowVersion({
      id: 'fv-b2b-a1-v1',
      flowId,
      version: 1,
      status: 'published',
      graphJson: graph,
      compiledHash: computeCompiledHash(graph),
      createdBy: null,
      publishedAt: new Date(currentNowMs).toISOString(),
      createdAt: new Date(currentNowMs).toISOString(),
    });
    projectA1.activeFlowVersionId = fv.id;
    await controlPlane.upsertProject(projectA1);
  }

  const mkKey = async (
    keyType: 'publishable' | 'secret',
    env: 'live' | 'test',
    label: string,
    revoked = false
  ) => {
    const gen = generateApiKey(keyType, env);
    await controlPlane.upsertApiKey({
      id: randomUUID(),
      projectId: projectA1.id,
      keyType,
      env,
      keyPrefix: gen.prefix,
      keyHash: gen.hash,
      label,
      lastUsedAt: null,
      revokedAt: revoked ? new Date(currentNowMs).toISOString() : null,
      createdAt: new Date(currentNowMs).toISOString(),
    });
    return gen.plaintext;
  };

  const keysA1 = {
    pubLive: await mkKey('publishable', 'live', 'pub-live'),
    pubTest: await mkKey('publishable', 'test', 'pub-test'),
    secLive: await mkKey('secret', 'live', 'sec-live'),
    secTest: await mkKey('secret', 'test', 'sec-test'),
    revokedSec: await mkKey('secret', 'live', 'sec-revoked', true),
  };

  const app = await createApp({
    config,
    controlPlane,
    hotState,
    telemetry,
    fetchImpl: options?.fetchImpl,
    stepUpAdapters: options?.stepUpAdapters,
    onAuditEvent: (ev) => auditEvents.push(ev),
    loggerInstance: options?.useRealPinoLogger ? undefined : logger.logger,
    now: nowFn,
    sleep: async (ms) => {
      sleepDelays.push(ms);
    },
  });

  await app.ready();

  const dumpAllStores = (): string => {
    const dumpMap = (m: unknown): unknown => {
      if (m instanceof Map) {
        const out: Array<[unknown, unknown]> = [];
        for (const [k, v] of m.entries()) {
          out.push([k, dumpMap(v)]);
        }
        return out;
      }
      if (m instanceof Set) {
        return [...m.values()].map(dumpMap);
      }
      if (Array.isArray(m)) {
        return m.map(dumpMap);
      }
      if (m && typeof m === 'object') {
        const out: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(m as Record<string, unknown>)) {
          out[k] = dumpMap(v);
        }
        return out;
      }
      return m;
    };
    const safeReplacer = (_key: string, value: unknown) => {
      if (value instanceof Map || value instanceof Set) return dumpMap(value);
      return value;
    };
    return JSON.stringify(
      {
        controlPlane: dumpMap(controlPlane),
        hotState: dumpMap(hotState),
        telemetry: dumpMap(telemetry),
        auditEvents,
      },
      safeReplacer
    );
  };

  return {
    app,
    config,
    controlPlane,
    hotState,
    telemetry,
    auditEvents,
    logger,
    sleepDelays,
    agencyA,
    tenantA1,
    projectA1,
    keysA1,
    nowMs: nowFn,
    setNowMs: (ms) => {
      currentNowMs = ms;
    },
    dumpAllStores,
  };
}

export async function seedUserAndToken(
  controlPlane: InMemoryControlPlaneStore,
  adminSecret: string,
  params: {
    id: string;
    email: string;
    agencyId: string;
    tenantId: string | null;
    role: TenantRole;
    canEditFlows?: boolean;
    isSuperadmin?: boolean;
    password?: string;
    nowMs?: number;
    expOffsetSec?: number;
  }
): Promise<{ user: UserRecord; token: string }> {
  const nowMs = params.nowMs ?? Date.parse('2026-12-27T00:00:00.000Z');
  const user = await controlPlane.upsertUser({
    id: params.id,
    email: params.email,
    passwordHash: hashPassword(params.password ?? 'StrongPass!123'),
    fullName: `Test ${params.role}`,
    isSuperadmin: params.isSuperadmin ?? false,
    createdAt: new Date(nowMs).toISOString(),
  });
  await controlPlane.upsertMembership({
    id: randomUUID(),
    userId: user.id,
    agencyId: params.agencyId,
    tenantId: params.tenantId,
    role: params.role,
    canEditFlows: params.canEditFlows ?? false,
    createdAt: new Date(nowMs).toISOString(),
  });
  const iat = Math.floor(nowMs / 1000);
  const exp = iat + (params.expOffsetSec ?? 3600);
  const token = signAdminToken(adminSecret, {
    sub: user.id,
    email: user.email,
    fullName: user.fullName,
    isSuperadmin: user.isSuperadmin,
    iat,
    exp,
  });
  return { user, token };
}

export function makeBotSignals() {
  return {
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0',
    browser: {
      cdpRuntimeLeak: true,
      webdriver: true,
      webglSwiftShader: true,
      workerDiffDetected: true,
    },
    deception: {
      honeypotFilled: true,
      hiddenLinkTrapClicked: true,
    },
    behavior: {
      untrustedEventDetected: true,
      elapsedMs: 120,
    },
  };
}

export function makeValidDeviceId() {
  return generateDeviceId();
}

export function hashKey(plaintext: string) {
  return sha256Hex(plaintext);
}
